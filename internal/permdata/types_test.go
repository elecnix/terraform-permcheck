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
// types the table holds. v6.72.0 has 689 data source types. The table holds
// 688 of them: data.aws_eks_cluster_auth presigns an STS GetCallerIdentity
// request, which the parser cannot read as an SDK call, so it is left out and
// reported unresolved rather than recorded as needing nothing.
func TestEmbedded_DataSourceCoverage(t *testing.T) {
	tbl, err := Embedded().Table()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := Embedded().Ref()
	if err != nil {
		t.Fatal(err)
	}
	schemas := tbl.Schemas[ref]
	v6 := 0
	empty := 0
	for key, s := range schemas {
		if !strings.HasPrefix(key, "data.") {
			continue
		}
		v6++
		if reqs, ok := s.Ops["read"]; !ok {
			t.Errorf("%s: no read operation", key)
		} else if len(reqs) == 0 {
			empty++
		}
	}
	if v6 != 688 {
		t.Errorf("%s holds %d data source types, want 688", ref, v6)
	}
	if empty != 21 {
		t.Errorf("%d data source types have an empty read, want 21", empty)
	}
	if _, ok := schemas["data.aws_eks_cluster_auth"]; ok {
		t.Error("data.aws_eks_cluster_auth is in the table, want it left out")
	}
}
