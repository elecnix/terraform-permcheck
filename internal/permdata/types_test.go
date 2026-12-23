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

// TestEmbedded_ActionInvoke checks that the embedded table holds the
// provider's action types under an "action." key, with the IAM action its
// Invoke method makes, that the two provider generations are kept apart (only
// 6.x has actions), and that an action never collides with a resource data
// source or ephemeral resource.
func TestEmbedded_ActionInvoke(t *testing.T) {
	s, err := Embedded().Resolve("action.aws_lambda_invoke")
	if err != nil {
		t.Fatalf("Resolve(action.aws_lambda_invoke): %v", err)
	}
	if got := s.Actions("invoke"); !contains(got, "lambda:InvokeFunction") {
		t.Errorf("invoke = %v, want lambda:InvokeFunction", got)
	}
	if ops := len(s.Ops); ops != 1 {
		t.Errorf("ops = %v, want invoke only", s.Ops)
	}

	publish, err := Embedded().Resolve("action.aws_sns_publish")
	if err != nil {
		t.Fatalf("Resolve(action.aws_sns_publish): %v", err)
	}
	if got := publish.Actions("invoke"); !contains(got, "sns:Publish") {
		t.Errorf("invoke = %v, want sns:Publish", got)
	}

	// The aws_lambda_invoke action is not the aws_lambda_invocation ephemeral
	// resource; they keep separate keys and operations.
	ephemeral, err := Embedded().Resolve("ephemeral.aws_lambda_invocation")
	if err != nil {
		t.Fatalf("Resolve(ephemeral.aws_lambda_invocation): %v", err)
	}
	if ephemeral.TypeName != "ephemeral.aws_lambda_invocation" || ephemeral.Ops["invoke"] != nil {
		t.Errorf("ephemeral.aws_lambda_invocation = %+v, want an open-only ephemeral entry", ephemeral)
	}

	tbl, err := Embedded().Table()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ref   string
		total int
	}{
		{"v6.72.0", 12},
		{"v5.100.0", 0},
	} {
		n := 0
		for key, s := range tbl.Schemas[tc.ref] {
			if !strings.HasPrefix(key, "action.") {
				continue
			}
			n++
			if reqs, ok := s.Requirements("invoke"); !ok {
				t.Errorf("%s %s: no invoke operation", tc.ref, key)
			} else if len(reqs) == 0 {
				t.Errorf("%s %s: empty invoke", tc.ref, key)
			}
		}
		if n != tc.total {
			t.Errorf("%s holds %d action types, want %d", tc.ref, n, tc.total)
		}
	}
	// Every action type of v6.72.0 is marked provider 6 only, so a root
	// locked to 5.x resolves none of them.
	for key := range tbl.Schemas["v6.72.0"] {
		if !strings.HasPrefix(key, "action.") {
			continue
		}
		if _, ok := tbl.Schemas["v5.100.0"][key]; ok {
			t.Errorf("v5.100.0 holds %s, want no action entry", key)
		}
	}
}

// TestEmbedded_ListQuery checks that the embedded table holds a list
// operation on the entry of each resource type the provider has a list
// resource for, that a call under request.IncludeResource carries the
// include_resource gate, and that only 6.x has list operations: 269 of the
// 273 list resources of v6.72.0 are read, and v5.100.0 has none. Four S3
// bucket property types route their List through a handler chosen at run
// time, so they keep no list operation.
func TestEmbedded_ListQuery(t *testing.T) {
	flowLog, err := Embedded().Resolve("aws_flow_log")
	if err != nil {
		t.Fatalf("Resolve(aws_flow_log): %v", err)
	}
	if got := flowLog.Actions("list"); !contains(got, "ec2:DescribeFlowLogs") {
		t.Errorf("list = %v, want ec2:DescribeFlowLogs", got)
	}

	ingress, err := Embedded().Resolve("aws_mailmanager_ingress_point")
	if err != nil {
		t.Fatalf("Resolve(aws_mailmanager_ingress_point): %v", err)
	}
	if got := ingress.Actions("list"); !contains(got, "ses:ListIngressPoints") {
		t.Errorf("list = %v, want ses:ListIngressPoints", got)
	}
	gates := ingress.Gates("list", "ses:GetIngressPoint")
	if len(gates) != 1 || gates[0].Attribute != "include_resource" {
		t.Errorf("ses:GetIngressPoint gates = %+v, want the include_resource gate", gates)
	}

	versioning, err := Embedded().Resolve("aws_s3_bucket_versioning")
	if err != nil {
		t.Fatalf("Resolve(aws_s3_bucket_versioning): %v", err)
	}
	if _, ok := versioning.Requirements("list"); ok {
		t.Errorf("aws_s3_bucket_versioning has a list operation, want none: its List is a run-time handler")
	}

	tbl, err := Embedded().Table()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ref   string
		total int
	}{
		{"v6.72.0", 269},
		{"v5.100.0", 0},
	} {
		n := 0
		for key, s := range tbl.Schemas[tc.ref] {
			if _, ok := s.Requirements("list"); !ok {
				continue
			}
			n++
			if strings.HasPrefix(key, "data.") || strings.HasPrefix(key, "ephemeral.") || strings.HasPrefix(key, "action.") {
				t.Errorf("%s %s: a prefixed type holds a list operation", tc.ref, key)
			}
		}
		if n != tc.total {
			t.Errorf("%s holds %d types with a list operation, want %d", tc.ref, n, tc.total)
		}
	}
}
