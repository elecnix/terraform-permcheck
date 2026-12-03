package iam

import (
	"strings"
	"testing"
)

// TestValidateOutOfBand checks that a declaration needs a resource and a
// reason, and that a malformed pattern is refused.
func TestValidateOutOfBand(t *testing.T) {
	ok := []OutOfBand{{Resource: "aws_secretsmanager_secret.handoff", Reason: "operator applies it"}}
	if err := ValidateOutOfBand(ok); err != nil {
		t.Fatalf("valid declaration refused: %v", err)
	}
	for name, rules := range map[string][]OutOfBand{
		"no resource":  {{Reason: "operator applies it"}},
		"bad pattern":  {{Resource: "aws_[", Reason: "operator applies it"}},
		"no reason":    {{Resource: "aws_secretsmanager_secret.handoff"}},
		"blank reason": {{Resource: "aws_secretsmanager_secret.handoff", Reason: "  "}},
	} {
		if err := ValidateOutOfBand(rules); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestApplyOutOfBand_DropsCreateOnly drops a matching create, and keeps the
// same resource's other operations and every other resource.
func TestApplyOutOfBand_DropsCreateOnly(t *testing.T) {
	missing := []MissingAction{
		{ResourceType: "aws_secretsmanager_secret", ResourceName: "handoff", Change: "create", Action: "secretsmanager:CreateSecret"},
		{ResourceType: "aws_secretsmanager_secret", ResourceName: "handoff", Change: "update", Action: "secretsmanager:UpdateSecret"},
		{ResourceType: "aws_cloudtrail", ResourceName: "audit", Change: "create", Action: "s3:GetBucketAcl"},
	}
	rules := []OutOfBand{{Resource: "aws_secretsmanager_secret.handoff", Reason: "operator applies it"}}

	kept, out := ApplyOutOfBand(missing, rules)
	if len(out) != 1 {
		t.Fatalf("out_of_band = %d, want 1: %+v", len(out), out)
	}
	if out[0].Action != "secretsmanager:CreateSecret" || out[0].Reason != "operator applies it" {
		t.Errorf("out_of_band entry = %+v", out[0])
	}
	if len(kept) != 2 {
		t.Fatalf("kept = %d, want 2: %+v", len(kept), kept)
	}
	for _, m := range kept {
		if m.Change == "update" && m.ResourceName != "handoff" {
			t.Errorf("kept an unrelated finding: %+v", m)
		}
	}
}

// TestApplyOutOfBand_MatchesTypeInEveryModule matches a type glob against the
// resource type, so one declaration covers every module's copy.
func TestApplyOutOfBand_MatchesTypeInEveryModule(t *testing.T) {
	missing := []MissingAction{
		{ModuleAddress: "module.app", ResourceType: "aws_secretsmanager_secret", ResourceName: "handoff", Change: "create", Action: "secretsmanager:CreateSecret"},
	}
	_, out := ApplyOutOfBand(missing, []OutOfBand{{Resource: "aws_secretsmanager_secret", Reason: "operator applies it"}})
	if len(out) != 1 {
		t.Fatalf("out_of_band = %d, want 1", len(out))
	}
}

// TestApplyOutOfBand_StripsInstanceIndex matches an address that carries a
// for_each or count key, the way an exclusion does.
func TestApplyOutOfBand_StripsInstanceIndex(t *testing.T) {
	missing := []MissingAction{
		{ResourceType: "aws_secretsmanager_secret", ResourceName: `handoff["prod"]`, Change: "create", Action: "secretsmanager:CreateSecret"},
	}
	_, out := ApplyOutOfBand(missing, []OutOfBand{{Resource: "aws_secretsmanager_secret.handoff", Reason: "operator applies it"}})
	if len(out) != 1 {
		t.Fatalf("out_of_band = %d, want 1", len(out))
	}
}

// TestApplyOutOfBand_LeavesNeeds keeps a declared need: the declaration is
// about a resource, and a need names no terraform resource.
func TestApplyOutOfBand_LeavesNeeds(t *testing.T) {
	missing := []MissingAction{
		{Need: "s3-access", Change: "create", Action: "s3:GetObject"},
	}
	kept, out := ApplyOutOfBand(missing, []OutOfBand{{Resource: "aws_secretsmanager_secret", Reason: "operator applies it"}})
	if len(out) != 0 || len(kept) != 1 {
		t.Fatalf("kept = %d, out_of_band = %d; want 1 and 0", len(kept), len(out))
	}
}

// TestApplyOutOfBand_ReasonIsRecorded keeps the declaration's reason with the
// finding, so the report can say why the create was left out.
func TestApplyOutOfBand_ReasonIsRecorded(t *testing.T) {
	missing := []MissingAction{
		{ResourceType: "aws_secretsmanager_secret", ResourceName: "handoff", Change: "create", Action: "secretsmanager:CreateSecret"},
	}
	_, out := ApplyOutOfBand(missing, []OutOfBand{{Resource: "*", Reason: "a reason long enough to be useful"}})
	if len(out) != 1 || !strings.Contains(out[0].Reason, "useful") {
		t.Fatalf("out_of_band = %+v", out)
	}
}
