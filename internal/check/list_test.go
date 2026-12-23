package check

import (
	"reflect"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// TestStaticChanges_ListBlockIsListChange verifies that a list block yields
// one list change of its own type, carries the include_resource attribute
// only when the block sets it, counts once as a checked type, and adds no
// create or update change.
func TestStaticChanges_ListBlockIsListChange(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Mode: "list", Type: "aws_flow_log", Name: "logs", Attributes: []string{"provider"}},
		{Mode: "list", Type: "aws_flow_log", Name: "full", IncludeResource: true},
		{Mode: "resource", Type: "aws_sqs_queue", Name: "q"},
	}
	resolver := fakePermResolver{
		"aws_flow_log":  {"list": {"ec2:DescribeFlowLogs"}, "read": {"ec2:DescribeFlowLogs"}},
		"aws_sqs_queue": {"create": {"sqs:CreateQueue"}},
	}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatalf("staticChanges: %v", err)
	}
	want := "aws_flow_log.list,aws_flow_log.list,aws_sqs_queue.create"
	if got := staticOpChanges(changes); strings.Join(got, ",") != want {
		t.Errorf("changes = %v, want [%s]", got, want)
	}
	if checked != 2 {
		t.Errorf("checked = %d, want 2 types", checked)
	}
	if changes[0].Attributes != nil || changes[0].IncludeResource {
		t.Errorf("identity-only list block carries attributes or include_resource: %v %v", changes[0].Attributes, changes[0].IncludeResource)
	}
	if changes[1].Attributes != nil || !changes[1].IncludeResource {
		t.Errorf("include_resource list block = %v, %v; want no attributes and IncludeResource", changes[1].Attributes, changes[1].IncludeResource)
	}
}

// TestRun_StaticChecksListBlock verifies that static HCL mode checks a list
// block's list actions, adds the type's read actions when the block sets
// include_resource, and labels the finding with the type, label and change
// list.
func TestRun_StaticChecksListBlock(t *testing.T) {
	resolver := fakePermResolver{
		"aws_mailmanager_ingress_point": {
			"list": {"ses:ListIngressPoints"},
			"read": {"ses:GetIngressPoint"},
		},
	}
	policy := allowing("ec2:DescribeRegions")

	res, err := Run(FromHCL([]hcl.ResourceBlock{
		{Mode: "list", Type: "aws_mailmanager_ingress_point", Name: "all"},
	}), policy, Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := actions(res.Missing), []string{"aws_mailmanager_ingress_point.list:ses:ListIngressPoints"}; !reflect.DeepEqual(got, want) {
		t.Errorf("missing = %v, want %v", got, want)
	}
	if got := addresses(res.Missing); len(got) != 1 || got[0] != "aws_mailmanager_ingress_point.all" {
		t.Fatalf("addresses = %v, want [aws_mailmanager_ingress_point.all]", got)
	}
	if res.Missing[0].Change != plan.List {
		t.Errorf("change = %q, want list", res.Missing[0].Change)
	}
	if res.Checked != 1 {
		t.Errorf("checked = %d, want 1", res.Checked)
	}

	full, err := Run(FromHCL([]hcl.ResourceBlock{
		{Mode: "list", Type: "aws_mailmanager_ingress_point", Name: "all", IncludeResource: true},
	}), policy, Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run with include_resource: %v", err)
	}
	if got, want := actions(full.Missing), []string{"aws_mailmanager_ingress_point.list:ses:ListIngressPoints", "aws_mailmanager_ingress_point.list:ses:GetIngressPoint"}; !reflect.DeepEqual(got, want) {
		t.Errorf("missing = %v, want %v", got, want)
	}

	covered, err := Run(FromHCL([]hcl.ResourceBlock{
		{Mode: "list", Type: "aws_mailmanager_ingress_point", Name: "all", IncludeResource: true},
	}), allowing("ses:ListIngressPoints", "ses:GetIngressPoint"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(covered.Missing) != 0 || covered.HasGaps() {
		t.Errorf("a policy granting the list and read actions has gaps: %+v", covered.Missing)
	}
}

// TestRun_StaticListWithoutListOperationIsUnresolved verifies that a list
// block of a type whose schema has no list operation is reported as
// unresolved rather than checked against the type's create actions.
func TestRun_StaticListWithoutListOperationIsUnresolved(t *testing.T) {
	resolver := fakePermResolver{
		"aws_s3_bucket_versioning": {
			"create": {"s3:PutBucketVersioning"},
			"read":   {"s3:GetBucketVersioning"},
		},
	}
	res, err := Run(FromHCL([]hcl.ResourceBlock{
		{Mode: "list", Type: "aws_s3_bucket_versioning", Name: "all"},
	}), allowing("ec2:DescribeRegions"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := addresses(res.Unresolved), []string{"aws_s3_bucket_versioning.all"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unresolved = %v, want %v", got, want)
	}
	if res.Unresolved[0].Change != plan.List || res.Checked != 0 {
		t.Errorf("change = %q, checked = %d; want list, 0", res.Unresolved[0].Change, res.Checked)
	}
	if len(res.Missing) != 0 {
		t.Errorf("missing = %+v, want none: a list never falls back to create", res.Missing)
	}
	if !res.HasGaps() {
		t.Error("an unresolved list type should fail the run")
	}
}
