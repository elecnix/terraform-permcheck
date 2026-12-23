package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStaticHCL_ChecksActionInvoke runs an action block end to end in static
// HCL mode: a resource's lifecycle action_trigger invokes the action, so its
// invoke actions are reported against the policy under the action type and
// address, with the file and line from the location map, and the type counts
// once.
func TestStaticHCL_ChecksActionInvoke(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
    payload       = "{}"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	res := staticJSON(t, root, policy)

	if res["status"] != "gaps_found" {
		t.Fatalf("status = %v, want gaps_found; res = %v", res["status"], res)
	}
	var found bool
	missing, _ := res["missing"].([]any)
	for _, m := range missing {
		entry, _ := m.(map[string]any)
		if entry["missing_action"] != "lambda:InvokeFunction" {
			continue
		}
		found = true
		if entry["resource_type"] != "action.aws_lambda_invoke" {
			t.Errorf("resource_type = %v, want action.aws_lambda_invoke", entry["resource_type"])
		}
		if entry["resource_name"] != "x" {
			t.Errorf("resource_name = %v, want x", entry["resource_name"])
		}
		if entry["change"] != "invoke" {
			t.Errorf("change = %v, want invoke", entry["change"])
		}
		if entry["file"] != "main.tf" || entry["line"] == nil || entry["line"] == float64(0) {
			t.Errorf("file = %v, line = %v; want main.tf with a line", entry["file"], entry["line"])
		}
	}
	if !found {
		t.Fatalf("missing = %v, want lambda:InvokeFunction for the action block", res["missing"])
	}
	if res["checked"] != float64(2) {
		t.Errorf("checked = %v, want 2 (the action and the queue)", res["checked"])
	}
}

// TestStaticHCL_ActionWithNoTriggerIsSkipped checks that an action block no
// resource's action_trigger invokes is reported as skipped, with its reason,
// and does not require its invoke actions: an apply of this configuration
// runs no action, and terraform plan -invoke can still run one.
func TestStaticHCL_ActionWithNoTriggerIsSkipped(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}
`,
	})
	res := staticJSON(t, root, policy)

	skipped := skippedByResource(t, res)
	entry, ok := skipped["action.aws_lambda_invoke.x"]
	if !ok {
		t.Fatalf("skipped = %v, want action.aws_lambda_invoke.x", res["skipped"])
	}
	reason, _ := entry["reason"].(string)
	if !strings.Contains(reason, "action_trigger") {
		t.Errorf("reason = %q, want it to name action_trigger", reason)
	}
	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", res["status"], res["missing"])
	}
}

// TestStaticHCL_ActionGatedToZeroIsSkipped checks that an action block gated
// to zero by count or for_each is listed as skipped, as a resource block is.
func TestStaticHCL_ActionGatedToZeroIsSkipped(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "off" {
  count = 0
  config {
    function_name = "my_function"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.off]
    }
  }
}
`,
	})
	res := staticJSON(t, root, policy)

	skipped := skippedByResource(t, res)
	entry, ok := skipped["action.aws_lambda_invoke.off"]
	if !ok {
		t.Fatalf("skipped = %v, want action.aws_lambda_invoke.off", res["skipped"])
	}
	reason, _ := entry["reason"].(string)
	if !strings.Contains(reason, "count = 0 is 0") {
		t.Errorf("reason = %q, want it to name count = 0", reason)
	}
	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", res["status"], res["missing"])
	}
}

// TestStaticHCL_ActionTriggeredByNonAWSResourceIsChecked checks that an action
// invoked from a terraform_data resource's action_trigger is checked, since a
// resource of any provider can run an action.
func TestStaticHCL_ActionTriggeredByNonAWSResourceIsChecked(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}

resource "terraform_data" "d" {
  input = "hello"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	res := staticJSON(t, root, policy)

	if res["status"] != "gaps_found" {
		t.Fatalf("status = %v, want gaps_found; res = %v", res["status"], res)
	}
	found := false
	for _, a := range missingActions(res) {
		if a == "lambda:InvokeFunction" {
			found = true
		}
	}
	if !found {
		t.Errorf("missing = %v, want lambda:InvokeFunction", res["missing"])
	}
}

// TestStaticHCL_ActionExcludedOnInvoke checks that a config exclusion can
// name the action's invoke: it excludes the finding and the run passes.
func TestStaticHCL_ActionExcludedOnInvoke(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	config := writePermcheckConfig(t, `{
  "exclude": [{
    "permission": "lambda:InvokeFunction",
    "resource": "action.aws_lambda_invoke",
    "operations": ["invoke"],
    "reason": "invoked by hand"
  }]
}`)
	out := captureStdout(t, func() {
		err := run([]string{"validate",
			"--terraform-root", root,
			"--policy-file", policy,
			"--config", config,
			"--cloud", "aws",
			"--only-required",
			"--format", "json",
			"--show-excluded",
		})
		if err != nil && !errors.Is(err, errGapsFound) {
			t.Fatalf("validate: %v", err)
		}
	})
	if strings.Contains(out, `"status": "gaps_found"`) {
		t.Fatalf("json = %s, want the invocation excluded", out)
	}
	if !strings.Contains(out, `"change": "invoke"`) || !strings.Contains(out, `"resource_type": "action.aws_lambda_invoke"`) {
		t.Errorf("json = %s, want the excluded invoke of action.aws_lambda_invoke", out)
	}
}

// TestStaticHCL_ActionUnknownTypeIsUnresolved checks that an action type the
// table lacks is reported as unresolved under its action type.
func TestStaticHCL_ActionUnknownTypeIsUnresolved(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_unknown_service_thing" "s" {
  config {
    name = "demo"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_unknown_service_thing.s]
    }
  }
}
`,
	})
	res := staticJSON(t, root, policy)

	unresolved, _ := res["unresolved_types"].([]any)
	var found bool
	for _, u := range unresolved {
		entry, _ := u.(map[string]any)
		if entry["resource_type"] != "action.aws_unknown_service_thing" {
			continue
		}
		found = true
		resources, _ := entry["resources"].([]any)
		if len(resources) != 1 {
			t.Fatalf("resources = %v, want one change", entry["resources"])
		}
		r, _ := resources[0].(map[string]any)
		if r["change"] != "invoke" {
			t.Errorf("change = %v, want invoke", r["change"])
		}
	}
	if !found {
		t.Fatalf("unresolved_types = %v, want action.aws_unknown_service_thing", res["unresolved_types"])
	}
	if res["status"] != "gaps_found" {
		t.Errorf("status = %v, want gaps_found", res["status"])
	}
}

// TestPlanMode_ChecksActionInvocation runs a plan that terraform made with an
// action_trigger (internal/plan/testdata/action_capture): the plan lists the
// invocation in action_invocations, so plan mode checks its invoke actions
// and reports the action address with its change.
func TestPlanMode_ChecksActionInvocation(t *testing.T) {
	dir := filepath.Join("internal", "plan", "testdata", "action_capture")
	planFile := filepath.Join(dir, "plan.json")
	policy := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policy, []byte(sqsOnlyPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		err := run([]string{"validate",
			"--plan-file", planFile,
			"--terraform-root", dir,
			"--policy-file", policy,
			"--cloud", "aws",
			"--format", "json",
		})
		if err != nil && !errors.Is(err, errGapsFound) {
			t.Fatalf("validate: %v", err)
		}
	})
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if res["status"] != "gaps_found" {
		t.Fatalf("status = %v, want gaps_found; res = %v", res["status"], res)
	}
	var found bool
	missing, _ := res["missing"].([]any)
	for _, m := range missing {
		entry, _ := m.(map[string]any)
		if entry["missing_action"] != "lambda:InvokeFunction" {
			continue
		}
		found = true
		if entry["resource_type"] != "action.aws_lambda_invoke" || entry["resource_name"] != "x" || entry["change"] != "invoke" {
			t.Errorf("finding = %v, want action.aws_lambda_invoke.x (invoke)", entry)
		}
		if file, _ := entry["file"].(string); !strings.HasSuffix(file, filepath.Join("action_capture", "main.tf")) {
			t.Errorf("file = %v, want it to end in action_capture/main.tf", entry["file"])
		}
	}
	if !found {
		t.Fatalf("missing = %v, want lambda:InvokeFunction for the action", res["missing"])
	}
}

// TestStaticHCL_ActionFindingText checks that the text report names the
// action's address with the invoke change, as it names a resource change.
func TestStaticHCL_ActionFindingText(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
  }
}

resource "aws_sqs_queue" "q" {
  name = "events"
  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
`,
	})
	var stderr string
	captureStdout(t, func() {
		stderr = captureStderr(t, func() {
			err := run([]string{"validate",
				"--terraform-root", root,
				"--policy-file", policy,
				"--cloud", "aws",
				"--only-required",
			})
			if err != nil && !errors.Is(err, errGapsFound) {
				t.Fatalf("validate: %v", err)
			}
		})
	})
	if !strings.Contains(stderr, "lambda:InvokeFunction") || !strings.Contains(stderr, "action.aws_lambda_invoke.x (invoke)") {
		t.Errorf("stderr = %q, want lambda:InvokeFunction on action.aws_lambda_invoke.x (invoke)", stderr)
	}
}

// TestPlanMode_ActionInvocationCovered checks that a plan-mode run with a
// policy that grants the action's invoke passes, counting the invocation as a
// change beside the resource trigger.
func TestPlanMode_ActionInvocationCovered(t *testing.T) {
	dir := filepath.Join("internal", "plan", "testdata", "action_capture")
	policy := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policy, []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*","lambda:InvokeFunction"],"Resource":"*"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() {
		err := run([]string{"validate",
			"--plan-file", filepath.Join(dir, "plan.json"),
			"--policy-file", policy,
			"--cloud", "aws",
			"--format", "json",
		})
		if err != nil {
			t.Fatalf("validate: %v", err)
		}
	})
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; res = %v", res["status"], res)
	}
	if res["checked"] != float64(2) {
		t.Errorf("checked = %v, want 2 (the invocation and the queue)", res["checked"])
	}
}
