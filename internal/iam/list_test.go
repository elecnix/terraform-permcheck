package iam

import (
	"reflect"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// TestValidate_ListBlockNeedsListAndRead verifies that a list change needs a
// type's list actions, adds its read actions only when the block sets
// include_resource, and never falls back to create.
func TestValidate_ListBlockNeedsListAndRead(t *testing.T) {
	resolver := typeKeyedResolver{
		"aws_mailmanager_ingress_point": actionsSchema(map[string][]string{
			"list":   {"ses:ListIngressPoints"},
			"read":   {"ses:GetIngressPoint"},
			"create": {"ses:CreateIngressPoint"},
		}),
	}
	policy := grantActions("ec2:DescribeRegions")

	identity, err := Validate([]*plan.ResourceChange{
		{Type: "aws_mailmanager_ingress_point", Name: "all", Change: plan.List},
	}, policy, resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := listActions(identity); !reflect.DeepEqual(got, []string{"ses:ListIngressPoints"}) {
		t.Errorf("missing = %v, want [ses:ListIngressPoints]", got)
	}
	if identity[0].Change != plan.List {
		t.Errorf("change = %q, want list", identity[0].Change)
	}

	full, err := Validate([]*plan.ResourceChange{
		{Type: "aws_mailmanager_ingress_point", Name: "all", Change: plan.List, Attributes: map[string]bool{"include_resource": true}},
	}, policy, resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := listActions(full); !reflect.DeepEqual(got, []string{"ses:ListIngressPoints", "ses:GetIngressPoint"}) {
		t.Errorf("missing = %v, want [ses:ListIngressPoints ses:GetIngressPoint]", got)
	}
}

// TestValidate_ListBlockWithoutListOperationIsUnresolved verifies that a list
// change on a type whose schema has no list operation is an unresolved
// finding, not the type's create actions.
func TestValidate_ListBlockWithoutListOperationIsUnresolved(t *testing.T) {
	resolver := typeKeyedResolver{
		"aws_s3_bucket_versioning": actionsSchema(map[string][]string{
			"create": {"s3:PutBucketVersioning"},
		}),
	}
	missing, err := Validate([]*plan.ResourceChange{
		{Type: "aws_s3_bucket_versioning", Name: "all", Change: plan.List},
	}, grantActions("s3:PutBucketVersioning"), resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(missing) != 1 || !missing[0].Unresolved || missing[0].Change != plan.List {
		t.Fatalf("missing = %+v, want one unresolved list finding", missing)
	}
}

// TestValidate_ListBlockKeepsDataPlaneAction verifies that a list block's
// list is its own work, so an action the rules class as data-plane stays
// required under the default filter.
func TestValidate_ListBlockKeepsDataPlaneAction(t *testing.T) {
	// s3:ListBucketVersions is classed data-plane in rules.
	resolver := typeKeyedResolver{
		"aws_s3_bucket": actionsSchema(map[string][]string{
			"list": {"s3:ListBucketVersions"},
		}),
	}
	missing, err := Validate([]*plan.ResourceChange{
		{Type: "aws_s3_bucket", Name: "all", Change: plan.List},
	}, grantActions("ec2:DescribeRegions"), resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if got := listActions(missing); !reflect.DeepEqual(got, []string{"s3:ListBucketVersions"}) {
		t.Errorf("missing = %v, want [s3:ListBucketVersions]", got)
	}
}

func listActions(missing []MissingAction) []string {
	out := make([]string, 0, len(missing))
	for _, m := range missing {
		out = append(out, m.Action)
	}
	return out
}
