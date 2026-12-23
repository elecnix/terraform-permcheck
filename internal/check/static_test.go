package check

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// fakePermResolver resolves terraform resource types from a fixed table of
// operation → ungated actions.
type fakePermResolver map[string]map[string][]string

func (r fakePermResolver) Resolve(t string) (*iam.Schema, error) {
	perms, ok := r[t]
	if !ok {
		return nil, errors.New("unknown type " + t)
	}
	s := &iam.Schema{TypeName: t, Ops: make(map[string][]iam.Requirement, len(perms))}
	for op, actions := range perms {
		s.Ops[op] = iam.Unconditional(actions...)
	}
	return s, nil
}

// staticOpChanges collapses changes to "type.change" for readable assertions.
func staticOpChanges(changes []*plan.ResourceChange) []string {
	out := make([]string, 0, len(changes))
	for _, rc := range changes {
		out = append(out, rc.Type+"."+rc.Change)
	}
	return out
}

// TestStaticChanges_OnlyEmitsOperationsWithDistinctPermissions verifies that
// static mode emits a ResourceChange only for operations whose permissions add
// something the create check does not already cover. An operation identical to
// create would produce the same result, so three entries per resource type
// would be noise.
func TestStaticChanges_OnlyEmitsOperationsWithDistinctPermissions(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Type: "aws_kms_key", Name: "example", Attributes: []string{"description"}},
	}
	resolver := fakePermResolver{
		"aws_kms_key": {
			"create": {"kms:CreateKey", "kms:TagResource"},
			"read":   {"kms:DescribeKey"},
			"update": {"kms:CreateKey", "kms:TagResource", "kms:EnableKeyRotation"},
			"delete": {"kms:ScheduleKeyDeletion"},
		},
	}

	changes, checked, _, _ := staticChanges(blocks, resolver)

	want := []string{"aws_kms_key.create", "aws_kms_key.update", "aws_kms_key.delete"}
	got := staticOpChanges(changes)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("changes = %v, want %v", got, want)
	}
	// One resource type, three operations: the count reports types, not entries.
	if checked != 1 {
		t.Errorf("checked = %d, want 1 resource type", checked)
	}
}

// TestStaticChanges_SkipsOperationsCoveredByCreate verifies that operations
// whose permissions are empty or already contained in the create set produce
// no entry, so the output stays proportional.
func TestStaticChanges_SkipsOperationsCoveredByCreate(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Type: "aws_s3_bucket", Name: "logs"},
	}
	resolver := fakePermResolver{
		"aws_s3_bucket": {
			"create": {"s3:CreateBucket", "s3:PutBucketWebsite"},
			"update": {"s3:CreateBucket", "s3:PutBucketWebsite"},
			"delete": nil,
		},
	}

	changes, checked, _, _ := staticChanges(blocks, resolver)

	if got, want := staticOpChanges(changes), "aws_s3_bucket.create"; strings.Join(got, ",") != want {
		t.Errorf("changes = %v, want [%s]", got, want)
	}
	if checked != 1 {
		t.Errorf("checked = %d, want 1", checked)
	}
}

// TestStaticChanges_KeepsUnresolvableTypes verifies that a type the resolver
// cannot map yields one create entry per block, so validation reports each
// address as unresolved, and that it does not count as checked. A type
// repeated across several blocks still counts once.
func TestStaticChanges_KeepsUnresolvableTypes(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Type: "aws_s3_bucket", Name: "a"},
		{Type: "aws_s3_bucket", Name: "b"},
		{Type: "aws_unknown_service_thing", Name: "c"},
		{Type: "aws_unknown_service_thing", Name: "d"},
	}
	resolver := fakePermResolver{
		"aws_s3_bucket": {"create": {"s3:CreateBucket"}},
	}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatal(err)
	}

	want := "aws_s3_bucket.create,aws_s3_bucket.create,aws_unknown_service_thing.create,aws_unknown_service_thing.create"
	if got := staticOpChanges(changes); strings.Join(got, ",") != want {
		t.Fatalf("changes = %v, want [%s]", got, want)
	}
	if changes[2].Name != "c" || changes[3].Name != "d" {
		t.Errorf("unresolved names = %s, %s; want c, d", changes[2].Name, changes[3].Name)
	}
	if checked != 1 {
		t.Errorf("checked = %d, want 1 (only the resolvable type was checked)", checked)
	}
}

// TestStaticChanges_LookupFailure verifies that a failed lookup stops static
// mode with the error instead of dropping the type.
func TestStaticChanges_LookupFailure(t *testing.T) {
	blocks := []hcl.ResourceBlock{{Type: "aws_s3_bucket", Name: "a"}}
	_, _, _, err := staticChanges(blocks, failingResolver{})
	if !errors.Is(err, iam.ErrLookupFailed) {
		t.Fatalf("err = %v, want ErrLookupFailed", err)
	}
}

// TestStaticChanges_CarriesParsedAttributes verifies that every emitted entry
// carries the parsed top-level attributes, so conditional permission filtering
// works for update and delete as well as create.
func TestStaticChanges_CarriesParsedAttributes(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Type: "aws_dynamodb_table", Name: "items", Attributes: []string{"name", "tags"}},
	}
	resolver := fakePermResolver{
		"aws_dynamodb_table": {
			"create": {"dynamodb:CreateTable"},
			"delete": {"dynamodb:DeleteTable", "dynamodb:TagResource"},
		},
	}

	changes, _, _, _ := staticChanges(blocks, resolver)

	if len(changes) != 2 {
		t.Fatalf("changes = %v, want 2 entries", staticOpChanges(changes))
	}
	for _, rc := range changes {
		if !rc.Attributes["tags"] || !rc.Attributes["name"] || rc.Attributes["absent"] {
			t.Errorf("%s attributes = %v, want name and tags set", rc.Change, rc.Attributes)
		}
	}
}

// TestStaticChanges_EachBlockKeepsItsAttributes verifies that every block of
// a type is checked with its own attributes. A permission gated on an
// attribute only the second block sets must still be checked, and reported
// on that block.
func TestStaticChanges_EachBlockKeepsItsAttributes(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Mode: "resource", Type: "aws_api_gateway_rest_api", Name: "plain", Attributes: []string{"name"}},
		{Mode: "resource", Type: "aws_api_gateway_rest_api", Name: "openapi", Attributes: []string{"name", "body"}},
	}
	resolver := fakePermResolver{"aws_api_gateway_rest_api": {"create": {"apigateway:POST"}}}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || changes[0].Name != "plain" || changes[1].Name != "openapi" {
		t.Fatalf("changes = %v, want one create per block", staticOpChanges(changes))
	}
	if changes[0].Attributes["body"] || !changes[1].Attributes["body"] {
		t.Errorf("body presence = %v, %v; want false for plain, true for openapi",
			changes[0].Attributes["body"], changes[1].Attributes["body"])
	}
	if checked != 1 {
		t.Errorf("checked = %d, want 1 resource type", checked)
	}
}

// TestStaticChanges_DataBlockIsReadChange verifies that a data block yields
// one read change of its "data." type, the way a resource block yields its
// create, and counts once as a checked type.
func TestStaticChanges_DataBlockIsReadChange(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Mode: "data", Type: "aws_iam_policy_document", Name: "p"},
		{Mode: "resource", Type: "aws_s3_bucket", Name: "b"},
	}
	resolver := fakePermResolver{
		"data.aws_iam_policy_document": {"read": {}},
		"aws_s3_bucket":                {"create": {"s3:CreateBucket"}},
	}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := staticOpChanges(changes), "data.aws_iam_policy_document.read,aws_s3_bucket.create"; strings.Join(got, ",") != want {
		t.Errorf("changes = %v, want [%s]", got, want)
	}
	if checked != 2 {
		t.Errorf("checked = %d, want 2 types", checked)
	}
}

// TestRun_StaticChecksDataSourceRead verifies that static HCL mode checks the
// read actions of a data block against the policy, labels the finding with
// the data source address and change read, and counts the type once.
func TestRun_StaticChecksDataSourceRead(t *testing.T) {
	in := FromHCL([]hcl.ResourceBlock{
		{Mode: "data", Type: "aws_secretsmanager_secret_version", Name: "s", Attributes: []string{"secret_id"}},
	})
	resolver := fakePermResolver{
		"data.aws_secretsmanager_secret_version": {"read": {"secretsmanager:GetSecretValue"}},
	}

	res, err := Run(in, allowing("ec2:DescribeRegions"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := []string{"data.aws_secretsmanager_secret_version.read:secretsmanager:GetSecretValue"}
	if got := actions(res.Missing); !reflect.DeepEqual(got, want) {
		t.Errorf("missing = %v, want %v", got, want)
	}
	if got := addresses(res.Missing); len(got) != 1 || got[0] != "data.aws_secretsmanager_secret_version.s" {
		t.Errorf("addresses = %v, want [data.aws_secretsmanager_secret_version.s]", got)
	}
	if res.Checked != 1 {
		t.Errorf("checked = %d, want 1", res.Checked)
	}

	covered, err := Run(in, allowing("secretsmanager:GetSecretValue"), Options{Resolver: resolver})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(covered.Missing) != 0 || covered.HasGaps() {
		t.Errorf("a policy granting the read action has gaps: %+v", covered.Missing)
	}
}

// TestRun_StaticUnresolvedDataSource verifies that a data block whose type the
// table lacks is reported as an unresolved type, not passed in silence.
func TestRun_StaticUnresolvedDataSource(t *testing.T) {
	in := FromHCL([]hcl.ResourceBlock{{Mode: "data", Type: "aws_unknown_service_thing", Name: "s"}})
	res, err := Run(in, allowing("ec2:DescribeRegions"), Options{Resolver: fakePermResolver{}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := addresses(res.Unresolved), []string{"data.aws_unknown_service_thing.s"}; !reflect.DeepEqual(got, want) {
		t.Errorf("unresolved = %v, want %v", got, want)
	}
	if res.Unresolved[0].Change != plan.Read || res.Checked != 0 {
		t.Errorf("change = %q, checked = %d; want read, 0", res.Unresolved[0].Change, res.Checked)
	}
	if !res.HasGaps() {
		t.Error("an unresolved data source type should fail the run")
	}
}

// schemaResolver resolves terraform resource types to fixed schemas, gates
// included.
type schemaResolver map[string]*iam.Schema

func (r schemaResolver) Resolve(t string) (*iam.Schema, error) {
	s, ok := r[t]
	if !ok {
		return nil, errors.New("unknown type " + t)
	}
	return s, nil
}

// TestStaticChanges_ChecksAnOperationCreateReachesOnlyOnAnotherPath verifies
// that an operation whose actions create also lists, but on a gated or
// best-effort path, is still checked. The create of an aws_iam_role reaches
// iam:DeleteRole and iam:ListInstanceProfilesForRole only in the cleanup of
// a failed inline policy, which the default filter drops as optional. The
// delete reaches both on every path, so skipping it hides the actions a role
// delete needs (#240).
func TestStaticChanges_ChecksAnOperationCreateReachesOnlyOnAnotherPath(t *testing.T) {
	cleanup := iam.Gate{Attribute: "inline_policy", ValueGuarded: true, BestEffort: true}
	cases := []struct {
		name   string
		create []iam.Requirement
		want   string
	}{
		{
			name: "best-effort gated path",
			create: []iam.Requirement{
				{Action: "iam:CreateRole"},
				{Action: "iam:DeleteRole", Gate: cleanup},
				{Action: "iam:ListInstanceProfilesForRole", Gate: cleanup},
			},
			want: "aws_iam_role.create,aws_iam_role.delete",
		},
		{
			name: "gated path",
			create: []iam.Requirement{
				{Action: "iam:CreateRole"},
				{Action: "iam:DeleteRole", Gate: iam.Gate{Attribute: "inline_policy"}},
				{Action: "iam:ListInstanceProfilesForRole"},
			},
			want: "aws_iam_role.create,aws_iam_role.delete",
		},
		{
			name: "best-effort path",
			create: []iam.Requirement{
				{Action: "iam:CreateRole"},
				{Action: "iam:DeleteRole", Gate: iam.Gate{BestEffort: true}},
				{Action: "iam:ListInstanceProfilesForRole"},
			},
			want: "aws_iam_role.create,aws_iam_role.delete",
		},
		{
			name: "same paths",
			create: []iam.Requirement{
				{Action: "iam:CreateRole"},
				{Action: "iam:DeleteRole"},
				{Action: "iam:ListInstanceProfilesForRole"},
			},
			want: "aws_iam_role.create",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver := schemaResolver{"aws_iam_role": {TypeName: "aws_iam_role", Ops: map[string][]iam.Requirement{
				"create": tc.create,
				"delete": iam.Unconditional("iam:DeleteRole", "iam:ListInstanceProfilesForRole"),
			}}}
			changes, _, _, _ := staticChanges([]hcl.ResourceBlock{{Type: "aws_iam_role", Name: "r"}}, resolver)
			if got := strings.Join(staticOpChanges(changes), ","); got != tc.want {
				t.Errorf("changes = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestStaticChanges_ImportBlock verifies that an import block produces one
// import change for its type, alongside the resource block it targets, and
// that an import of a type with no read or import requirements produces none.
func TestStaticChanges_ImportBlock(t *testing.T) {
	blocks := []hcl.ResourceBlock{
		{Type: "aws_kms_key", Name: "a", Mode: "resource"},
		{Type: "aws_kms_key", Name: "a", Mode: "import"},
		{Type: "aws_s3_bucket", Name: "logs", Mode: "import"},
	}
	resolver := fakePermResolver{
		"aws_kms_key": {
			"create": {"kms:CreateKey"},
			"read":   {"kms:DescribeKey"},
		},
		"aws_s3_bucket": {
			"create": {"s3:CreateBucket"},
		},
	}

	changes, checked, _, err := staticChanges(blocks, resolver)
	if err != nil {
		t.Fatal(err)
	}
	want := "aws_kms_key.create,aws_kms_key.import"
	if got := staticOpChanges(changes); strings.Join(got, ",") != want {
		t.Errorf("changes = %v, want [%s]", got, want)
	}
	if checked != 1 {
		t.Errorf("checked = %d, want 1 (one resource type)", checked)
	}
}
