package plan

import (
	"os"
	"testing"
)

// TestParse_ActionCapture verifies that Parse reads the action invocations of
// a plan terraform wrote with an action_trigger (testdata/action_capture was
// made with terraform 1.17.3 and provider 6.72.0): the invoked action is an
// action.aws_lambda_invoke change with change invoke and its config values,
// and the action gated to zero by count is not invoked, so it yields no
// change.
func TestParse_ActionCapture(t *testing.T) {
	raw, err := os.ReadFile("testdata/action_capture/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	changes, err := Parse(raw, "aws_")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var action *ResourceChange
	for _, rc := range changes {
		if rc.Type == "action.aws_lambda_invoke" {
			action = rc
		}
		if rc.Type == "action.aws_sns_publish" {
			t.Errorf("gated action yielded a change: %+v", rc)
		}
	}
	if action == nil {
		t.Fatalf("changes = %+v, want action.aws_lambda_invoke", changes)
	}
	if action.Name != "x" || action.Change != Invoke || action.Address != "action.aws_lambda_invoke.x" {
		t.Errorf("action = %+v, want action.aws_lambda_invoke.x (invoke)", action)
	}
	if action.InstanceName() != "x" {
		t.Errorf("InstanceName = %q, want x", action.InstanceName())
	}
	if got := action.AttributeValues["function_name"]; got != "my_function" {
		t.Errorf("AttributeValues[function_name] = %q, want my_function", got)
	}
	if !action.Attributes["function_name"] {
		t.Errorf("Attributes = %v, want function_name set", action.Attributes)
	}
}

// TestParse_ActionInvocationShapes verifies the shapes an action invocation
// takes in a plan: a for_each key in the name, a module address, a deferred
// invocation, and a lifecycle trigger.
func TestParse_ActionInvocationShapes(t *testing.T) {
	raw := []byte(`{
		"format_version": "1.2",
		"terraform_version": "1.17.3",
		"action_invocations": [
			{
				"address": "action.aws_lambda_invoke.each[\"a\"]",
				"type": "aws_lambda_invoke",
				"name": "each",
				"config_values": {"function_name": "fn_a", "qualifier": "live"},
				"config_unknown": {},
				"provider_name": "registry.terraform.io/hashicorp/aws",
				"lifecycle_action_trigger": {"triggering_resource_address": "aws_sqs_queue.q", "action_trigger_event": "AfterCreate", "action_trigger_block_index": 0, "actions_list_index": 0}
			},
			{
				"address": "module.m.action.aws_sns_publish.mod",
				"type": "aws_sns_publish",
				"name": "mod",
				"config_values": {"topic_arn": "arn:aws:sns:us-east-1:111122223333:t", "message": "hi"},
				"invoke_action_trigger": {}
			},
			{
				"address": "module.action.action.aws_lambda_invoke.named",
				"type": "aws_lambda_invoke",
				"name": "named",
				"config_values": {"function_name": "fn"},
				"invoke_action_trigger": {}
			}
		],
		"deferred_action_invocations": [
			{
				"reason": "resource_config_unknown",
				"action_invocation": {
					"address": "action.aws_cloudfront_create_invalidation.later",
					"type": "aws_cloudfront_create_invalidation",
					"name": "later",
					"config_values": {"distribution_id": "EDFDVBD6EXAMPLE"},
					"lifecycle_action_trigger": {"triggering_resource_address": "aws_sqs_queue.q", "action_trigger_event": "AfterUpdate", "action_trigger_block_index": 0, "actions_list_index": 0}
				}
			}
		]
	}`)
	changes, err := Parse(raw, "aws_")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	want := map[string]struct {
		module, name, change string
		attr, value          string
	}{
		"action.aws_lambda_invoke.each[\"a\"]":            {"", `each["a"]`, Invoke, "qualifier", "live"},
		"module.m.action.aws_sns_publish.mod":             {"module.m", "mod", Invoke, "topic_arn", "arn:aws:sns:us-east-1:111122223333:t"},
		"module.action.action.aws_lambda_invoke.named":    {"module.action", "named", Invoke, "function_name", "fn"},
		"action.aws_cloudfront_create_invalidation.later": {"", "later", Invoke, "distribution_id", "EDFDVBD6EXAMPLE"},
	}
	if len(changes) != len(want) {
		t.Fatalf("changes = %+v, want %d", changes, len(want))
	}
	for _, rc := range changes {
		key := rc.Address
		w, ok := want[key]
		if !ok {
			t.Errorf("unexpected change %+v", rc)
			continue
		}
		if rc.ModuleAddress != w.module || rc.InstanceName() != w.name || rc.Change != w.change {
			t.Errorf("%s = module %q name %q change %q; want %q %q %q", key, rc.ModuleAddress, rc.InstanceName(), rc.Change, w.module, w.name, w.change)
		}
		if got := rc.AttributeValues[w.attr]; got != w.value {
			t.Errorf("%s AttributeValues[%s] = %q, want %q", key, w.attr, got, w.value)
		}
	}
}
