package check

import (
	"reflect"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// TestStaticChanges_EphemeralBlockIsOpenChange verifies that an ephemeral
// block yields one open change of its "ephemeral." type, counts once as a
// checked type, and is not mistaken for a resource of the same name.
func TestStaticChanges_EphemeralBlockIsOpenChange(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Mode: "ephemeral", Type: "aws_secretsmanager_secret_version", Name: "s"},
		{Mode: "resource", Type: "aws_s3_bucket", Name: "b"},
	}
	resolver := fakePermResolver{
		"ephemeral.aws_secretsmanager_secret_version": {"open": {"secretsmanager:GetSecretValue"}},
		"aws_s3_bucket": {"create": {"s3:CreateBucket"}},
	}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatalf("staticChanges: %v", err)
	}
	want := "ephemeral.aws_secretsmanager_secret_version.open,aws_s3_bucket.create"
	if got := staticOpChanges(changes); strings.Join(got, ",") != want {
		t.Errorf("changes = %v, want [%s]", got, want)
	}
	if checked != 2 {
		t.Errorf("checked = %d, want 2 types", checked)
	}
}

// TestRun_StaticChecksEphemeralOpen verifies that static HCL mode checks an
// ephemeral block's open actions against the policy and labels the finding
// with the ephemeral address and change open.
func TestRun_StaticChecksEphemeralOpen(t *testing.T) {
	in := FromHCL([]hcl.ResourceBlock{
		{Mode: "ephemeral", Type: "aws_secretsmanager_secret_version", Name: "s", Attributes: []string{"secret_id"}},
	})
	resolver := fakePermResolver{
		"ephemeral.aws_secretsmanager_secret_version": {"open": {"secretsmanager:GetSecretValue"}},
	}

	res, err := Run(in, allowing("ec2:DescribeRegions"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := []string{"ephemeral.aws_secretsmanager_secret_version.open:secretsmanager:GetSecretValue"}
	if got := actions(res.Missing); !reflect.DeepEqual(got, want) {
		t.Errorf("missing = %v, want %v", got, want)
	}
	if got := addresses(res.Missing); len(got) != 1 || got[0] != "ephemeral.aws_secretsmanager_secret_version.s" {
		t.Errorf("addresses = %v, want [ephemeral.aws_secretsmanager_secret_version.s]", got)
	}
	if res.Checked != 1 {
		t.Errorf("checked = %d, want 1", res.Checked)
	}

	covered, err := Run(in, allowing("secretsmanager:GetSecretValue"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(covered.Missing) != 0 || covered.HasGaps() {
		t.Errorf("a policy granting the open action has gaps: %+v", covered.Missing)
	}
}

// TestRun_StaticUnresolvedEphemeral verifies that an ephemeral type the table
// lacks is reported as unresolved under its ephemeral type, not passed in
// silence.
func TestRun_StaticUnresolvedEphemeral(t *testing.T) {
	in := FromHCL([]hcl.ResourceBlock{{Mode: "ephemeral", Type: "aws_unknown_service_thing", Name: "s"}})
	res, err := Run(in, allowing("ec2:DescribeRegions"), Options{Resolver: fakePermResolver{}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := addresses(res.Unresolved), []string{"ephemeral.aws_unknown_service_thing.s"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unresolved = %v, want %v", got, want)
	}
	if res.Unresolved[0].Change != plan.Open || res.Checked != 0 {
		t.Errorf("change = %q, checked = %d; want open, 0", res.Unresolved[0].Change, res.Checked)
	}
	if !res.HasGaps() {
		t.Error("an unresolved ephemeral type should fail the run")
	}
}
