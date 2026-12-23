package iam

import (
	"reflect"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// TestValidate_EphemeralOpenKeepsDataPlaneActions verifies that an ephemeral
// resource's open is its own work: an action the rules class as data-plane,
// such as kms:Decrypt, stays required under the default filter instead of
// being dropped.
func TestValidate_EphemeralOpenKeepsDataPlaneActions(t *testing.T) {
	resolver := typeKeyedResolver{
		"ephemeral.aws_kms_secrets": actionsSchema(map[string][]string{"open": {"kms:Decrypt"}}),
	}
	changes := []*plan.ResourceChange{{Type: "ephemeral.aws_kms_secrets", Name: "s", Change: plan.Open}}

	missing, err := Validate(changes, grantNothing(), resolver, DefaultFilter())
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0].Action != "kms:Decrypt" {
		t.Fatalf("missing = %+v, want kms:Decrypt", missing)
	}
	if missing[0].Change != plan.Open || missing[0].Address() != "ephemeral.aws_kms_secrets.s" {
		t.Errorf("finding = %+v, want change open on ephemeral.aws_kms_secrets.s", missing[0])
	}
}

// TestValidate_OpenDoesNotFallBackToCreate verifies that an open checks the
// schema's open requirements only. A schema that records no open never runs
// the create actions an ephemeral resource cannot have.
func TestValidate_OpenDoesNotFallBackToCreate(t *testing.T) {
	resolver := typeKeyedResolver{
		"ephemeral.aws_demo_thing": actionsSchema(map[string][]string{"create": {"s3:CreateBucket"}}),
	}
	changes := []*plan.ResourceChange{{Type: "ephemeral.aws_demo_thing", Name: "d", Change: plan.Open}}

	missing, err := Validate(changes, grantNothing(), resolver, DefaultFilter())
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 0 {
		t.Errorf("missing = %+v, want none: an open is not a create", missing)
	}
}

// TestValidateExclusions_EphemeralOpen verifies that a config exclusion can
// name the ephemeral open, by ephemeral type and with "operations": ["open"].
func TestValidateExclusions_EphemeralOpen(t *testing.T) {
	exclusions := []Exclusion{{
		Permission: "secretsmanager:GetSecretValue",
		Resource:   "ephemeral.aws_secretsmanager_secret_version",
		Operations: []string{"open"},
		Reason:     "checked by hand",
	}}
	if err := ValidateExclusions(exclusions); err != nil {
		t.Fatalf("ValidateExclusions: %v", err)
	}
	m := MissingAction{
		ResourceType: "ephemeral.aws_secretsmanager_secret_version",
		ResourceName: "s",
		Change:       plan.Open,
		Action:       "secretsmanager:GetSecretValue",
		Class:        ClassManagement,
	}
	kept, excluded := ApplyExclusions([]MissingAction{m}, exclusions)
	if len(kept) != 0 || len(excluded) != 1 || !reflect.DeepEqual(excluded[0].MissingAction, m) {
		t.Errorf("kept = %v, excluded = %v; want the open finding excluded", kept, excluded)
	}
}
