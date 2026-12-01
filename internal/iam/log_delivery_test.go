package iam_test

import (
	"slices"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/permdata"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// Issue #229: a stage with access_log_settings makes API Gateway set up a
// CloudWatch Logs delivery on the caller's behalf. AWS checks the logs:
// actions on the caller, though the provider calls only CreateStage or
// UpdateStage. The service authorization reference lists no resource type
// for any of them, so IAM authorizes them on Resource "*".

// logDeliveryActions are the actions the API Gateway Developer Guide lists
// for turning on access logging of an HTTP API, less logs:CreateLogGroup:
// the destination group must already exist.
var logDeliveryActions = []string{
	"logs:CreateLogDelivery",
	"logs:GetLogDelivery",
	"logs:UpdateLogDelivery",
	"logs:DeleteLogDelivery",
	"logs:ListLogDeliveries",
	"logs:PutResourcePolicy",
	"logs:DescribeResourcePolicies",
}

const stageLogGroup = "arn:aws:logs:us-east-1:111122223333:log-group:example-access-logs"

// stageChange is an aws_apigatewayv2_stage change of op. logs says whether
// the stage sets access_log_settings, and changed whether the change
// touches it.
func stageChange(op string, logs, changed bool) []*plan.ResourceChange {
	return []*plan.ResourceChange{{
		Type: "aws_apigatewayv2_stage", Name: "default", Change: op,
		Attributes:        map[string]bool{"api_id": true, "name": true, "access_log_settings": logs},
		ChangedAttributes: map[string]bool{"access_log_settings": changed, "stage_variables": !changed},
		AttributeValues:   map[string]string{"api_id": "a1b2c3", "name": "$default"},
	}}
}

// missingLogActions returns the logs: actions of the findings, sorted.
func missingLogActions(missing []iam.MissingAction) []string {
	var out []string
	for _, m := range missing {
		if len(m.Action) > 5 && m.Action[:5] == "logs:" {
			out = append(out, m.Action)
		}
	}
	slices.Sort(out)
	return out
}

func sortedLogDeliveryActions() []string {
	want := slices.Clone(logDeliveryActions)
	slices.Sort(want)
	return want
}

// TestValidate_StageAccessLogsNeedLogDelivery is the issue's reproduction:
// an update that turns on access logging, with the logs: actions granted
// only on the destination log group.
func TestValidate_StageAccessLogsNeedLogDelivery(t *testing.T) {
	doc := parsePolicy(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"apigateway:*","Resource":"*"},
		{"Effect":"Allow","Action":"logs:*","Resource":["`+stageLogGroup+`","`+stageLogGroup+`:*"]}]}`)

	for _, op := range []string{"create", "update"} {
		missing, err := iam.Validate(stageChange(op, true, true), doc, permdata.Embedded(), iam.DefaultFilter())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := missingLogActions(missing), sortedLogDeliveryActions(); !slices.Equal(got, want) {
			t.Errorf("%s: access logging must need %v on every resource, got %v", op, want, got)
		}
		for _, m := range missing {
			if m.ConditionAttribute != "access_log_settings" {
				t.Errorf("%s: %s must be conditional on access_log_settings, got %q", op, m.Action, m.ConditionAttribute)
			}
		}
	}
}

// TestValidate_StageAccessLogsCoveredOnEveryResource grants the actions on
// "*", as the Developer Guide's example policy does.
func TestValidate_StageAccessLogsCoveredOnEveryResource(t *testing.T) {
	doc := parsePolicy(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"apigateway:*","Resource":"*"},
		{"Effect":"Allow","Action":["logs:CreateLogDelivery","logs:GetLogDelivery","logs:UpdateLogDelivery","logs:DeleteLogDelivery","logs:ListLogDeliveries","logs:PutResourcePolicy","logs:DescribeResourcePolicies"],"Resource":"*"}]}`)

	for _, op := range []string{"create", "update"} {
		missing, err := iam.Validate(stageChange(op, true, true), doc, permdata.Embedded(), iam.DefaultFilter())
		if err != nil {
			t.Fatal(err)
		}
		if len(missing) != 0 {
			t.Errorf("%s: a grant on every resource covers access logging, got %+v", op, missing)
		}
	}
}

// TestValidate_StageWithoutAccessLogsNeedsNoLogDelivery covers the paths on
// which the provider sends no AccessLogSettings: a stage that does not set
// access_log_settings, an update that leaves it alone, and a delete.
func TestValidate_StageWithoutAccessLogsNeedsNoLogDelivery(t *testing.T) {
	doc := parsePolicy(t, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":"apigateway:*","Resource":"*"}]}`)

	cases := []struct {
		name          string
		op            string
		logs, changed bool
	}{
		{"create without access logs", "create", false, false},
		{"update without access logs", "update", false, true},
		{"update that leaves access logs alone", "update", true, false},
		{"delete", "delete", true, false},
	}
	for _, c := range cases {
		missing, err := iam.Validate(stageChange(c.op, c.logs, c.changed), doc, permdata.Embedded(), iam.DefaultFilter())
		if err != nil {
			t.Fatal(err)
		}
		if got := missingLogActions(missing); len(got) != 0 {
			t.Errorf("%s: no logs: action is needed, got %v", c.name, got)
		}
	}
}
