package iam

import (
	"reflect"
	"slices"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// requiredOf returns the required actions of changes, keyed "address action".
func requiredOf(t *testing.T, changes []*plan.ResourceChange, resolver Resolver, filter FilterConfig) map[string]RequiredAction {
	t.Helper()
	required, _, err := Requirements(changes, resolver, filter)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]RequiredAction, len(required))
	for _, r := range required {
		out[r.Address()+" "+r.Action] = r
	}
	return out
}

// TestRequirements_TargetsAreTheValidatedTargets checks that the resources a
// required action carries are the ARN patterns the validator checks the grant
// against: a role's own ARN forms, the role iam:PassRole passes, and "*" for
// an action with no derivable target.
func TestRequirements_TargetsAreTheValidatedTargets(t *testing.T) {
	resolver := typeKeyedResolver{
		"aws_iam_role":        actionsSchema(map[string][]string{"create": {"iam:CreateRole"}}),
		"aws_lambda_function": actionsSchema(map[string][]string{"create": {"lambda:CreateFunction"}}),
	}
	changes := []*plan.ResourceChange{
		{
			Type: "aws_iam_role", Name: "runner", Change: "create",
			AttributeValues: map[string]string{"name": "runner"},
		},
		{
			Type: "aws_lambda_function", Name: "fn", Change: "create",
			AttributeValues: map[string]string{"function_name": "fn"},
			Attributes:      map[string]bool{"role": true},
			References:      map[string][]string{"role": {"aws_iam_role.runner.arn"}},
		},
	}
	required := requiredOf(t, changes, resolver, DefaultFilter())

	role := required["aws_iam_role.runner iam:CreateRole"]
	wantRole := []string{"arn:*:iam::*:role/runner", "arn:*:iam::*:role/*/runner"}
	if !reflect.DeepEqual(role.Resources, wantRole) {
		t.Errorf("role targets = %v, want %v", role.Resources, wantRole)
	}
	if role.EveryResource {
		t.Errorf("a role's own actions must not be marked every-resource")
	}

	pass := required["aws_lambda_function.fn iam:PassRole"]
	if !slices.Equal(pass.Resources, wantRole) {
		t.Errorf("PassRole targets = %v, want the role's forms %v", pass.Resources, wantRole)
	}
	if pass.Class != ClassManagement {
		t.Errorf("PassRole class = %v, want management", pass.Class)
	}

	fn, ok := required["aws_lambda_function.fn lambda:CreateFunction"]
	if !ok {
		t.Fatalf("lambda:CreateFunction is not required: %v", required)
	}
	if len(fn.Resources) != 0 || fn.EveryResource {
		t.Errorf("a function's own actions have no derivable target, got resources %v every=%v", fn.Resources, fn.EveryResource)
	}
}

// TestRequirements_NoFilterKeepsOptionalAndConditional checks that the same
// gates and filters decide what is required as when a policy is checked.
func TestRequirements_NoFilterKeepsOptionalAndConditional(t *testing.T) {
	schema := fakeSchema{"create": {
		{Action: "kms:CreateGrant", Gate: Gate{Attribute: "kms_key_arn"}},
		{Action: "kms:DescribeKey", Gate: Gate{BestEffort: true}},
		{Action: "s3:CreateBucket"},
	}}
	changes := []*plan.ResourceChange{{Type: "aws_s3_bucket", Name: "b", Change: "create", Attributes: map[string]bool{"kms_key_arn": true}}}

	plain := requiredOf(t, changes, fakeResolver{schema}, DefaultFilter())
	if _, ok := plain["aws_s3_bucket.b kms:CreateGrant"]; !ok {
		t.Errorf("a conditional action is needed: its gate cannot be shown false")
	}
	if _, ok := plain["aws_s3_bucket.b kms:DescribeKey"]; ok {
		t.Errorf("the default filter drops a best-effort action")
	}

	strict := requiredOf(t, changes, fakeResolver{schema}, FilterConfig{ExcludeConditional: true})
	if _, ok := strict["aws_s3_bucket.b kms:CreateGrant"]; ok {
		t.Errorf("--only-required drops a conditional action")
	}

	all := requiredOf(t, changes, fakeResolver{schema}, FilterConfig{})
	if _, ok := all["aws_s3_bucket.b kms:DescribeKey"]; !ok {
		t.Errorf("--no-filter keeps a best-effort action")
	}
}

// TestRequirements_EveryResourceIsMarked checks the actions IAM authorizes on
// "*" whatever the ARN, and the dependent action, which has no target.
func TestRequirements_EveryResourceIsMarked(t *testing.T) {
	resolver := typeKeyedResolver{
		"aws_lambda_event_source_mapping": actionsSchema(map[string][]string{"delete": {"lambda:GetEventSourceMapping"}}),
		"aws_backup_vault":                actionsSchema(map[string][]string{"read": {"backup:ListRecoveryPointsByResource"}}),
	}
	changes := []*plan.ResourceChange{
		{Type: "aws_lambda_event_source_mapping", Name: "m", Change: "delete"},
		{Type: "aws_backup_vault", Name: "v", Change: "read"},
	}
	required := requiredOf(t, changes, resolver, FilterConfig{})

	if r := required["aws_lambda_event_source_mapping.m lambda:GetEventSourceMapping"]; !r.EveryResource {
		t.Errorf("lambda:GetEventSourceMapping acts on * after the mapping is gone and must be every-resource, got %+v", r)
	}
	dep, ok := required["aws_backup_vault.v backup:ListRecoveryPointsByBackupVault"]
	if !ok {
		t.Fatalf("the dependent action is required beside its parent")
	}
	if dep.DependsOn != "backup:ListRecoveryPointsByResource" || len(dep.Resources) != 0 {
		t.Errorf("dependent action = %+v, want dependsOn its parent and no target", dep)
	}
}

// TestRequirements_UnresolvedTypesComeBack: a type no schema knows is
// reported as unresolved and requires nothing.
func TestRequirements_UnresolvedTypesComeBack(t *testing.T) {
	changes := []*plan.ResourceChange{{Type: "aws_new_thing", Name: "a", Change: "create"}}
	required, unresolved, err := Requirements(changes, typeKeyedResolver{}, FilterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if len(required) != 0 {
		t.Errorf("required = %v, want none", required)
	}
	if len(unresolved) != 1 || !unresolved[0].Unresolved || unresolved[0].ResourceType != "aws_new_thing" {
		t.Errorf("unresolved = %+v, want the aws_new_thing change", unresolved)
	}
}

// TestRequirements_HiddenGateKeepsTheActionsTargets checks that an action the
// plan needs only through a hidden gate (aws_s3_bucket tags) is required when
// the plan sets the attribute and left out when it does not.
func TestRequirements_HiddenGateKeepsTheActionsTargets(t *testing.T) {
	resolver := typeKeyedResolver{
		"aws_s3_bucket": actionsSchema(map[string][]string{"create": {"s3:CreateBucket", "s3:PutBucketTagging"}}),
	}
	tagged := []*plan.ResourceChange{{
		Type: "aws_s3_bucket", Name: "b", Change: "create",
		Attributes: map[string]bool{"tags": true},
	}}
	if _, ok := requiredOf(t, tagged, resolver, DefaultFilter())["aws_s3_bucket.b s3:PutBucketTagging"]; !ok {
		t.Errorf("a tagged bucket needs s3:PutBucketTagging")
	}

	untagged := []*plan.ResourceChange{{
		Type: "aws_s3_bucket", Name: "b", Change: "create",
		Attributes: map[string]bool{"bucket": true},
	}}
	if _, ok := requiredOf(t, untagged, resolver, DefaultFilter())["aws_s3_bucket.b s3:PutBucketTagging"]; ok {
		t.Errorf("a bucket with no tags does not need s3:PutBucketTagging")
	}

	// With no attribute data, as in static HCL mode, the hidden gate holds;
	// the default filter still drops the optional action, since no block
	// shows the feature used, and no filter keeps it.
	static := []*plan.ResourceChange{{Type: "aws_s3_bucket", Name: "b", Change: "create"}}
	if _, ok := requiredOf(t, static, resolver, DefaultFilter())["aws_s3_bucket.b s3:PutBucketTagging"]; ok {
		t.Errorf("the default filter drops an unused optional action in static mode")
	}
	if _, ok := requiredOf(t, static, resolver, FilterConfig{})["aws_s3_bucket.b s3:PutBucketTagging"]; !ok {
		t.Errorf("with no filter the hidden-gated action is kept in static mode")
	}
}

// TestRequiredNeeds_TargetsAndDependents checks the declared needs a policy
// document covers: one entry per need resource, "*" marked every-resource, and
// the dependent action of a need on no target.
func TestRequiredNeeds_TargetsAndDependents(t *testing.T) {
	needs := []Need{
		{Sid: "Read", Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::logs/*"}},
		{Sid: "All", Actions: []string{"ecr:GetAuthorizationToken"}, Resources: []string{"*"}},
		{Sid: "Backup", Actions: []string{"backup:ListRecoveryPointsByResource"}},
	}
	got := RequiredNeeds(needs)
	type row struct {
		need, action, resource, dependsOn string
		every                             bool
	}
	var rows []row
	for _, r := range got {
		rows = append(rows, row{r.Need, r.Action, r.NeedResource, r.DependsOn, r.EveryResource})
	}
	want := []row{
		{"Read", "s3:GetObject", "arn:aws:s3:::logs/*", "", false},
		{"All", "ecr:GetAuthorizationToken", "*", "", true},
		{"Backup", "backup:ListRecoveryPointsByResource", "", "", false},
		{"Backup", "backup:ListRecoveryPointsByBackupVault", "", "backup:ListRecoveryPointsByResource", false},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("RequiredNeeds = %+v\nwant %+v", rows, want)
	}
}
