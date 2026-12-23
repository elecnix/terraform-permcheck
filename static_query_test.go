package main

import (
	"strings"
	"testing"
)

// TestStaticHCL_ChecksListBlock runs a `terraform query` list block end to
// end in static HCL mode: the list actions of its type are reported against
// the policy under the type, the block's label and the change list, with
// the file and line of the .tfquery.hcl file, and the type counts once.
func TestStaticHCL_ChecksListBlock(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
resource "aws_sqs_queue" "q" {
  name = "events"
}
`,
		"queries.tfquery.hcl": `
list "aws_flow_log" "logs" {
  provider = aws
}
`,
	})
	res := staticJSON(t, root, policy)

	if res["status"] != "gaps_found" {
		t.Fatalf("status = %v, want gaps_found; res = %v", res["status"], res)
	}
	if got, want := missingActions(res), []string{"ec2:DescribeFlowLogs"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("missing = %v, want %v", got, want)
	}
	missing, _ := res["missing"].([]any)
	entry, _ := missing[0].(map[string]any)
	if entry["resource_type"] != "aws_flow_log" {
		t.Errorf("resource_type = %v, want aws_flow_log", entry["resource_type"])
	}
	if entry["resource_name"] != "logs" {
		t.Errorf("resource_name = %v, want logs", entry["resource_name"])
	}
	if entry["change"] != "list" {
		t.Errorf("change = %v, want list", entry["change"])
	}
	if entry["file"] != "queries.tfquery.hcl" || entry["line"] == nil || entry["line"] == float64(0) {
		t.Errorf("file = %v, line = %v; want queries.tfquery.hcl with a line", entry["file"], entry["line"])
	}
	if res["checked"] != float64(2) {
		t.Errorf("checked = %v, want 2 (the flow log and the queue)", res["checked"])
	}
}

// TestStaticHCL_ListBlockIncludeResource checks that a list block with
// include_resource = true also needs the read actions of its type, while
// one without it needs only the list actions. The mailmanager ingress point
// lists with ses:ListIngressPoints and reads with ses:GetIngressPoint.
func TestStaticHCL_ListBlockIncludeResource(t *testing.T) {
	for _, tc := range []struct {
		name            string
		includeResource string
		want            []string
	}{
		{name: "identity only", want: []string{"ses:ListIngressPoints"}},
		{name: "include_resource true", includeResource: "  include_resource = true\n", want: []string{"ses:ListIngressPoints", "ses:GetIngressPoint", "ses:ListTagsForResource"}},
		{name: "include_resource false", includeResource: "  include_resource = false\n", want: []string{"ses:ListIngressPoints"}},
		{name: "include_resource unknown", includeResource: "  include_resource = var.full\n", want: []string{"ses:ListIngressPoints", "ses:GetIngressPoint", "ses:ListTagsForResource"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			policy := writeTree(t, root, map[string]string{
				"queries.tfquery.hcl": "list \"aws_mailmanager_ingress_point\" \"all\" {\n  provider = aws\n" + tc.includeResource + "}\n",
			})
			res := staticJSON(t, root, policy)
			if got := missingActions(res); strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("missing = %v, want %v; res = %v", got, tc.want, res)
			}
			if res["checked"] != float64(1) {
				t.Errorf("checked = %v, want 1", res["checked"])
			}
		})
	}
}

// TestStaticHCL_ListBlockGatedToZeroIsSkipped checks that a list block gated
// to zero by count is listed as skipped, as a resource block is, and needs
// no permission.
func TestStaticHCL_ListBlockGatedToZeroIsSkipped(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"queries.tfquery.hcl": `
list "aws_flow_log" "off" {
  provider = aws
  count    = 0
}
`,
	})
	res := staticJSON(t, root, policy)

	skipped := skippedByResource(t, res)
	entry, ok := skipped["aws_flow_log.off"]
	if !ok {
		t.Fatalf("skipped = %v, want aws_flow_log.off", res["skipped"])
	}
	reason, _ := entry["reason"].(string)
	if !strings.Contains(reason, "count = 0 is 0") {
		t.Errorf("reason = %q, want it to name count = 0", reason)
	}
	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", res["status"], res["missing"])
	}
}

// TestStaticHCL_ListBlockWithoutListOperationIsUnresolved checks that a list
// block whose type has no list operation in the table is reported as an
// unresolved type rather than falling back to the type's create calls.
// aws_s3_bucket_versioning has a list resource, but its List is a handler
// chosen at run time, so the parser cannot read it and the type holds no
// list operation.
func TestStaticHCL_ListBlockWithoutListOperationIsUnresolved(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"queries.tfquery.hcl": `
list "aws_s3_bucket_versioning" "all" {
  provider = aws
}
`,
	})
	res := staticJSON(t, root, policy)

	unresolved, _ := res["unresolved_types"].([]any)
	if len(unresolved) != 1 {
		t.Fatalf("unresolved_types = %v, want aws_s3_bucket_versioning", res["unresolved_types"])
	}
	entry, _ := unresolved[0].(map[string]any)
	if entry["resource_type"] != "aws_s3_bucket_versioning" {
		t.Errorf("resource_type = %v, want aws_s3_bucket_versioning", entry["resource_type"])
	}
	if missing, _ := res["missing"].([]any); len(missing) != 0 {
		t.Errorf("missing = %v, want none: a list never falls back to create", res["missing"])
	}
	if res["checked"] != float64(0) {
		t.Errorf("checked = %v, want 0", res["checked"])
	}
}
