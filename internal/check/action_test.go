package check

import (
	"reflect"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// TestStaticChanges_ActionBlockIsInvokeChange verifies that an action block
// yields one invoke change of its "action." type, counts once as a checked
// type, and never collides with a resource of the same name.
func TestStaticChanges_ActionBlockIsInvokeChange(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Mode: "action", Type: "aws_lambda_invoke", Name: "x"},
		{Mode: "resource", Type: "aws_sqs_queue", Name: "q"},
	}
	resolver := fakePermResolver{
		"action.aws_lambda_invoke": {"invoke": {"lambda:InvokeFunction"}},
		"aws_sqs_queue":            {"create": {"sqs:CreateQueue"}},
	}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatalf("staticChanges: %v", err)
	}
	want := "action.aws_lambda_invoke.invoke,aws_sqs_queue.create"
	if got := staticOpChanges(changes); strings.Join(got, ",") != want {
		t.Errorf("changes = %v, want [%s]", got, want)
	}
	if checked != 2 {
		t.Errorf("checked = %d, want 2 types", checked)
	}
}

// TestRun_StaticChecksActionInvoke verifies that static HCL mode checks an
// action block's invoke actions against the policy and labels the finding
// with the action address and change invoke.
func TestRun_StaticChecksActionInvoke(t *testing.T) {
	in := FromHCL([]hcl.ResourceBlock{
		{Mode: "action", Type: "aws_lambda_invoke", Name: "x"},
	})
	resolver := fakePermResolver{
		"action.aws_lambda_invoke": {"invoke": {"lambda:InvokeFunction"}},
	}

	res, err := Run(in, allowing("ec2:DescribeRegions"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := []string{"action.aws_lambda_invoke.invoke:lambda:InvokeFunction"}
	if got := actions(res.Missing); !reflect.DeepEqual(got, want) {
		t.Errorf("missing = %v, want %v", got, want)
	}
	if got := addresses(res.Missing); len(got) != 1 || got[0] != "action.aws_lambda_invoke.x" {
		t.Fatalf("addresses = %v, want [action.aws_lambda_invoke.x]", got)
	}
	if res.Missing[0].Change != plan.Invoke {
		t.Errorf("change = %q, want invoke", res.Missing[0].Change)
	}
	if res.Checked != 1 {
		t.Errorf("checked = %d, want 1", res.Checked)
	}

	covered, err := Run(in, allowing("lambda:InvokeFunction"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(covered.Missing) != 0 || covered.HasGaps() {
		t.Errorf("a policy granting the invoke action has gaps: %+v", covered.Missing)
	}
}

// TestRun_StaticUnresolvedAction verifies that an action type the table
// lacks is reported as unresolved under its action type.
func TestRun_StaticUnresolvedAction(t *testing.T) {
	in := FromHCL([]hcl.ResourceBlock{{Mode: "action", Type: "aws_unknown_service_thing", Name: "s"}})
	res, err := Run(in, allowing("ec2:DescribeRegions"), Options{Resolver: fakePermResolver{}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := addresses(res.Unresolved), []string{"action.aws_unknown_service_thing.s"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unresolved = %v, want %v", got, want)
	}
	if res.Unresolved[0].Change != plan.Invoke || res.Checked != 0 {
		t.Errorf("change = %q, checked = %d; want invoke, 0", res.Unresolved[0].Change, res.Checked)
	}
	if !res.HasGaps() {
		t.Error("an unresolved action type should fail the run")
	}
}
