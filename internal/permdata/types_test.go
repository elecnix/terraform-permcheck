package permdata

import (
	"strings"
	"testing"
)

// TestEmbedded_SecurityHubAccountV2 checks that a resource type added in
// provider 6.x resolves from the embedded table. aws_securityhub_account_v2
// (internal/service/securityhub/account_v2.go) is a framework resource with
// @Tags: Create calls EnableSecurityHubV2, Read calls DescribeSecurityHubV2,
// Delete calls DisableSecurityHubV2, and transparent tagging lists tags on
// read and tags or untags on update. The resource has no Update method, so
// update holds only the tagging calls.
func TestEmbedded_SecurityHubAccountV2(t *testing.T) {
	s, err := Embedded().Resolve("aws_securityhub_account_v2")
	if err != nil {
		t.Fatalf("Resolve(aws_securityhub_account_v2): %v", err)
	}
	for op, want := range map[string][]string{
		"create": {"securityhub:EnableSecurityHubV2"},
		"read":   {"securityhub:DescribeSecurityHubV2", "securityhub:ListTagsForResource"},
		"update": {"securityhub:TagResource", "securityhub:UntagResource"},
		"delete": {"securityhub:DisableSecurityHubV2"},
	} {
		got := s.Actions(op)
		for _, action := range want {
			if !contains(got, action) {
				t.Errorf("%s = %v, want %s", op, got, action)
			}
		}
		for _, action := range got {
			if !strings.HasPrefix(action, "securityhub:") {
				t.Errorf("%s lists %s, want only securityhub actions", op, action)
			}
		}
	}
}

// TestEmbedded_GuardDutyDetectorFeature checks that aws_guardduty_detector_feature
// still resolves from the embedded table. Its file registers it under a
// function name the parser missed until #182.
func TestEmbedded_GuardDutyDetectorFeature(t *testing.T) {
	s, err := Embedded().Resolve("aws_guardduty_detector_feature")
	if err != nil {
		t.Fatalf("Resolve(aws_guardduty_detector_feature): %v", err)
	}
	for op, action := range map[string]string{
		"create": "guardduty:UpdateDetector",
		"read":   "guardduty:GetDetector",
		"update": "guardduty:UpdateDetector",
	} {
		if got := s.Actions(op); !contains(got, action) {
			t.Errorf("%s = %v, want %s", op, got, action)
		}
	}
}

// TestEmbedded_DataSourceRead checks that the embedded table holds data source
// types under a "data." key, with the IAM action the provider's read makes.
// data.aws_secretsmanager_secret_version calls secretsmanager:GetSecretValue,
// and data.aws_iam_policy_document reads locally and needs no permission, so
// its read is present and empty.
func TestEmbedded_DataSourceRead(t *testing.T) {
	s, err := Embedded().Resolve("data.aws_secretsmanager_secret_version")
	if err != nil {
		t.Fatalf("Resolve(data.aws_secretsmanager_secret_version): %v", err)
	}
	if got := s.Actions("read"); !contains(got, "secretsmanager:GetSecretValue") {
		t.Errorf("read = %v, want secretsmanager:GetSecretValue", got)
	}
	if ops := len(s.Ops); ops != 1 {
		t.Errorf("ops = %v, want read only", s.Ops)
	}

	local, err := Embedded().Resolve("data.aws_iam_policy_document")
	if err != nil {
		t.Fatalf("Resolve(data.aws_iam_policy_document): %v", err)
	}
	if reqs, ok := local.Requirements("read"); !ok || len(reqs) != 0 {
		t.Errorf("data.aws_iam_policy_document read = %v, %v; want a known empty read", reqs, ok)
	}

	// A data source and a resource of the same type are separate entries.
	res, err := Embedded().Resolve("aws_kms_key")
	if err != nil {
		t.Fatalf("Resolve(aws_kms_key): %v", err)
	}
	data, err := Embedded().Resolve("data.aws_kms_key")
	if err != nil {
		t.Fatalf("Resolve(data.aws_kms_key): %v", err)
	}
	if res.TypeName != "aws_kms_key" || data.TypeName != "data.aws_kms_key" {
		t.Errorf("TypeName = %q, %q; want aws_kms_key, data.aws_kms_key", res.TypeName, data.TypeName)
	}
}

// TestEmbedded_DataSourceCoverage pins how many of the provider's data source
// types the table holds. v6.72.0 has 689 data source types and the table holds
// all 689: 667 with read actions and 22 with an empty read. The v5.100.0 table
// holds all 608 of its types.
func TestEmbedded_DataSourceCoverage(t *testing.T) {
	tbl, err := Embedded().Table()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ref   string
		total int
		empty int
	}{
		{"v6.72.0", 689, 22},
		{"v5.100.0", 608, 23},
	} {
		schemas := tbl.Schemas[tc.ref]
		total, empty := 0, 0
		for key, s := range schemas {
			if !strings.HasPrefix(key, "data.") {
				continue
			}
			total++
			if reqs, ok := s.Ops["read"]; !ok {
				t.Errorf("%s %s: no read operation", tc.ref, key)
			} else if len(reqs) == 0 {
				empty++
			}
		}
		if total != tc.total {
			t.Errorf("%s holds %d data source types, want %d", tc.ref, total, tc.total)
		}
		if empty != tc.empty {
			t.Errorf("%s has %d data source types with an empty read, want %d", tc.ref, empty, tc.empty)
		}
		for _, key := range []string{"data.aws_eks_cluster_auth", "data.aws_iam_policy_document"} {
			s, ok := schemas[key]
			if !ok {
				t.Errorf("%s lacks %s, want it in the table", tc.ref, key)
				continue
			}
			if reqs, ok := s.Requirements("read"); !ok || len(reqs) != 0 {
				t.Errorf("%s %s read = %v, %v; want an empty known read", tc.ref, key, reqs, ok)
			}
			if len(s.Incomplete) != 0 {
				t.Errorf("%s %s incomplete = %v, want none", tc.ref, key, s.Incomplete)
			}
		}
	}
}
