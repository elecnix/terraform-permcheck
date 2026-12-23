package iam

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// The two S3 name spaces that reach the rules. The CloudFormation
// registry resolves aws_s3_bucket when the provider checkout is unavailable,
// and the provider-source parser resolves the aws_s3_bucket_* sub-resources.
// Both fixtures are golden copies, so these tests stay hermetic.
const (
	cfnS3BucketFixture      = "../../testdata/cfn/aws-s3-bucket.json"
	parserS3BucketFixture   = "../../testdata/provider-aws/s3-bucket-actions.json"
	parserS3ParentFixtureID = "aws_s3_bucket"
)

// s3RequiredActions lists the S3 actions that stay [required]: the bucket's
// own lifecycle and location, its ACL, and the object-level calls of
// aws_s3_bucket_object.
// Every other S3 action either side emits is an optional bucket feature.
var s3RequiredActions = map[string]bool{
	"s3:CreateBucket":      true,
	"s3:DeleteBucket":      true,
	"s3:GetBucketLocation": true,
	"s3:ListBucket":        true,
	"s3:ListAllMyBuckets":  true,
	// ListDirectoryBuckets lists S3 Express directory buckets, as
	// ListAllMyBuckets lists general purpose ones; the directory bucket list
	// resource and the lifecycle configuration list call it.
	"s3:ListDirectoryBuckets": true,
	"s3:GetBucketAcl":         true,
	"s3:PutBucketAcl":         true,
	"iam:PassRole":            true,
	"s3:PutObjectLegalHold":   true,
	"s3:PutObjectRetention":   true,
}

// cfnS3BucketHandlers returns the handler permissions of AWS::S3::Bucket,
// keyed by operation.
func cfnS3BucketHandlers(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(cfnS3BucketFixture)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Handlers map[string]struct {
			Permissions []string `json:"permissions"`
		} `json:"handlers"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	perms := make(map[string][]string, len(doc.Handlers))
	for op, h := range doc.Handlers {
		perms[op] = h.Permissions
	}
	return perms
}

// parserS3BucketResources returns the actions the provider-source parser
// emits for each aws_s3_bucket* type, keyed by type, then operation.
func parserS3BucketResources(t *testing.T) map[string]map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(parserS3BucketFixture)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Resources map[string]map[string][]string `json:"resources"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Resources
}

// actionSet flattens per-operation action lists into a set.
func actionSet(perms map[string][]string) map[string]bool {
	set := make(map[string]bool)
	for _, actions := range perms {
		for _, a := range actions {
			set[a] = true
		}
	}
	return set
}

// emittedS3Actions returns every action either name space emits for the
// aws_s3_bucket family.
func emittedS3Actions(t *testing.T) map[string]bool {
	t.Helper()
	set := actionSet(cfnS3BucketHandlers(t))
	for _, perms := range parserS3BucketResources(t) {
		for a := range actionSet(perms) {
			set[a] = true
		}
	}
	return set
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// subresourceTypes returns the types that own an S3 action.
func subresourceTypes() []string {
	set := make(map[string]bool)
	for _, r := range rules {
		if r.ownedBy != "" {
			set[r.ownedBy] = true
		}
	}
	return sortedKeys(set)
}

// A rule matches its exact name only, so a longer name is not optional by
// accident.
func TestS3Rules_MatchExactNames(t *testing.T) {
	for _, a := range []string{"s3:GetBucketPolicyStatus", "s3:PutBucketTaggingSomethingElse"} {
		if got := actionClass(a); got != ClassManagement {
			t.Errorf("actionClass(%q) = %d, want ClassManagement", a, got)
		}
	}
}

// Every S3 action that either name space emits for the bucket family is an
// optional feature, data-plane, or on the short required list.
func TestSchemaEmittedS3Actions_AreClassified(t *testing.T) {
	for _, a := range sortedKeys(emittedS3Actions(t)) {
		if s3RequiredActions[a] {
			if got := actionClass(a); got != ClassManagement {
				t.Errorf("actionClass(%q) = %d, want ClassManagement", a, got)
			}
			continue
		}
		if got := actionClass(a); got != ClassOptional && got != ClassDataPlane {
			t.Errorf("actionClass(%q) = %d, want ClassOptional or ClassDataPlane", a, got)
		}
	}
}

// A dedicated aws_s3_bucket_* resource exists to make its configuration call,
// so on that resource the call is [required], not [optional].
func TestS3SubresourceActions_AreRequiredOnTheSubresource(t *testing.T) {
	for tfType, perms := range parserS3BucketResources(t) {
		if tfType == parserS3ParentFixtureID {
			continue
		}
		for _, a := range sortedKeys(actionSet(perms)) {
			// aws_s3_bucket_object is the object resource, not a bucket-feature
			// configurator: its s3:PutObjectAcl is data-plane on purpose, so it
			// is excluded by name. Every aws_s3_bucket_* configurator exists to
			// make its call, which is [required] and nothing else.
			if tfType == "aws_s3_bucket_object" {
				continue
			}
			got := decide(tfType, a, false, false, nil).class
			if got != ClassManagement {
				t.Errorf("decide(%q, %q).class = %q, want %q", tfType, a, got, ClassManagement)
			}
		}
	}
}

// Absorption removes a parent action because a sub-resource owns it, so each
// owned name must be one the parent schema emits or that the sub-resource
// itself emits (the parser's spelling of the same call).
func TestS3OwnedRules_MatchASchemaName(t *testing.T) {
	parent := actionSet(cfnS3BucketHandlers(t))
	parser := parserS3BucketResources(t)
	for _, r := range rules {
		if r.ownedBy == "" {
			continue
		}
		if !parent[r.action] && !actionSet(parser[r.ownedBy])[r.action] {
			t.Errorf("rule %q is owned by %s, but neither the parent schema nor the sub-resource emits it", r.action, r.ownedBy)
		}
	}
}

// A sub-resource that emits a bucket feature's action configures that
// feature, so it owns the action: with the sub-resource in the plan,
// aws_s3_bucket leaves the action to it.
func TestS3OptionalRules_OwnedByTheSubresourceThatEmitsThem(t *testing.T) {
	for tfType, perms := range parserS3BucketResources(t) {
		if tfType == parserS3ParentFixtureID {
			continue
		}
		for _, a := range sortedKeys(actionSet(perms)) {
			r, ok := ruleIndex[a]
			if !ok || r.class != ClassOptional {
				continue
			}
			if r.ownedBy != tfType {
				t.Errorf("%s emits %q, which is owned by %q", tfType, a, r.ownedBy)
			}
		}
	}
}

// TestValidate_BareS3Bucket reproduces issue #75: a bucket with only a name,
// resolved through the CloudFormation schema, against an empty policy.
func TestValidate_BareS3Bucket(t *testing.T) {
	resolver := fakeResolver{actionsSchema(cfnS3BucketHandlers(t))}
	tests := []struct {
		change string
		want   []string
	}{
		{"create", []string{"iam:PassRole", "s3:CreateBucket", "s3:GetBucketAcl", "s3:ListBucket"}},
		{"delete", []string{"s3:DeleteBucket", "s3:ListBucket"}},
	}
	for _, tt := range tests {
		t.Run(tt.change, func(t *testing.T) {
			changes := []*plan.ResourceChange{{Type: "aws_s3_bucket", Name: "logs", Change: tt.change}}
			missing, err := Validate(changes, grantNothing(), resolver, DefaultFilter())
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[string]bool)
			for _, m := range missing {
				got[m.Action] = true
				if m.Class != ClassManagement {
					t.Errorf("%s: class %s, want [required]", m.Action, m.Class)
				}
			}
			if strings.Join(sortedKeys(got), ",") != strings.Join(tt.want, ",") {
				t.Errorf("missing = %v, want %v", sortedKeys(got), tt.want)
			}
		})
	}
}

// A dedicated sub-resource still reports its own call as [required] under the
// default filter, even though the same call is optional on aws_s3_bucket.
func TestValidate_S3SubresourceKeepsItsOwnAction(t *testing.T) {
	resolver := fakeResolver{actionsSchema(map[string][]string{
		"update": {"s3:PutBucketVersioning"},
	})}
	changes := []*plan.ResourceChange{{Type: "aws_s3_bucket_versioning", Name: "logs", Change: "update"}}
	missing, err := Validate(changes, grantNothing(), resolver, DefaultFilter())
	if err != nil {
		t.Fatal(err)
	}
	if len(missing) != 1 || missing[0].Action != "s3:PutBucketVersioning" || missing[0].Class != ClassManagement {
		t.Errorf("missing = %+v, want s3:PutBucketVersioning [required]", missing)
	}
}

// With every sub-resource in the plan, the parent bucket's update keeps only
// the actions that no sub-resource owns. Optional actions are kept here, so
// absorption alone has to remove the CloudFormation spellings.
func TestValidate_S3SubresourcesAbsorbParentSchemaNames(t *testing.T) {
	resolver := typeKeyedResolver{"aws_s3_bucket": actionsSchema(cfnS3BucketHandlers(t))}
	changes := []*plan.ResourceChange{{Type: "aws_s3_bucket", Name: "logs", Change: "update"}}
	for _, subType := range subresourceTypes() {
		changes = append(changes, &plan.ResourceChange{Type: subType, Name: "logs", Change: "update"})
	}
	missing, err := Validate(changes, grantNothing(), resolver, FilterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool)
	for _, m := range missing {
		if m.ResourceType == "aws_s3_bucket" && m.Service == "s3" {
			got[m.Action] = true
		}
	}
	// aws_s3_bucket_abac and aws_s3_bucket_metadata_configuration (provider
	// 6.x) take the ABAC and metadata table calls, so only the bucket listing
	// and the tag calls stay on the parent.
	want := []string{
		"s3:ListBucket",
		"s3:PutBucketTagging",
		"s3:TagResource",
		"s3:UntagResource",
	}
	if strings.Join(sortedKeys(got), ",") != strings.Join(want, ",") {
		t.Errorf("parent actions left = %v, want %v", sortedKeys(got), want)
	}
}
