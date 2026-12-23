package iam

import (
	"reflect"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// TestValidate_ActionInvokeKeepsDataPlaneAction verifies that an action's
// invoke is the type's own work: lambda:InvokeFunction, which the rules class
// as data-plane on a resource, stays required under the default filter, and
// an action never falls back to create actions.
func TestValidate_ActionInvokeKeepsDataPlaneAction(t *testing.T) {
	resolver := typeKeyedResolver{
		"action.aws_lambda_invoke": actionsSchema(map[string][]string{
			"invoke": {"lambda:InvokeFunction"},
		}),
		"action.aws_sns_publish": actionsSchema(map[string][]string{
			"invoke": {"sns:Publish"},
			"create": {"sns:CreateTopic"},
		}),
	}
	changes := []*plan.ResourceChange{
		{Type: "action.aws_lambda_invoke", Name: "x", Change: plan.Invoke},
		{Type: "action.aws_sns_publish", Name: "p", Change: plan.Invoke},
	}

	missing, err := Validate(changes, grantActions("ec2:DescribeRegions"), resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	got := map[string]bool{}
	for _, m := range missing {
		got[m.Action] = true
		if m.Change != plan.Invoke {
			t.Errorf("change = %q, want invoke", m.Change)
		}
	}
	want := map[string]bool{"lambda:InvokeFunction": true, "sns:Publish": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("missing = %v, want %v", got, want)
	}
}

// TestValidate_ActionInvokeScopesLambdaTarget verifies that a grant of
// lambda:InvokeFunction scoped to another function does not cover the action,
// reading the function name from the action's config values.
func TestValidate_ActionInvokeScopesLambdaTarget(t *testing.T) {
	resolver := typeKeyedResolver{
		"action.aws_lambda_invoke": actionsSchema(map[string][]string{
			"invoke": {"lambda:InvokeFunction"},
		}),
	}
	rc := &plan.ResourceChange{
		Type:            "action.aws_lambda_invoke",
		Name:            "x",
		Change:          plan.Invoke,
		AttributeValues: map[string]string{"function_name": "my_function"},
	}
	doc := mustPolicy(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"lambda:InvokeFunction","Resource":"arn:aws:lambda:us-east-1:111122223333:function:other"}]}`)
	missing, err := Validate([]*plan.ResourceChange{rc}, doc, resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(missing) != 1 || missing[0].Action != "lambda:InvokeFunction" {
		t.Fatalf("missing = %+v, want lambda:InvokeFunction scoped elsewhere", missing)
	}

	covered, err := Validate([]*plan.ResourceChange{rc}, grantActions("lambda:InvokeFunction"), resolver, DefaultFilter())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(covered) != 0 {
		t.Errorf("missing = %+v, want covered on Resource *", covered)
	}
}
