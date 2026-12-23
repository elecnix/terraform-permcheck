package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gatedModule is a module that creates a role and its inline policy only when
// the caller passes reader_role. The trust policy document is gated the same
// way, and the role reads it through a [0] index.
const gatedModule = `
variable "name" {
  type = string
}

variable "reader_role" {
  type = object({
    name           = string
    principal_arns = list(string)
  })
  default = null
}

resource "aws_sqs_queue" "events" {
  name = var.name
}

data "aws_iam_policy_document" "reader_trust" {
  count = var.reader_role == null ? 0 : 1

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.reader_role.principal_arns
    }
  }
}

resource "aws_iam_role" "reader" {
  count              = var.reader_role == null ? 0 : 1
  name               = var.reader_role.name
  assume_role_policy = data.aws_iam_policy_document.reader_trust[0].json
  tags = {
    Purpose = "reader"
  }
}

resource "aws_iam_role_policy" "reader" {
  count = var.reader_role == null ? 0 : 1
  name  = "read-events"
  role  = aws_iam_role.reader[0].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sqs:ReceiveMessage"], Resource = aws_sqs_queue.events.arn }]
  })
}
`

// envWithoutReader calls the module without reader_role.
const envWithoutReader = `
module "reader" {
  source = "../../modules/reader"
  name   = "app"
}
`

// envWithReader calls the module with reader_role.
const envWithReader = `
module "reader" {
  source = "../../modules/reader"
  name   = "audit"
  reader_role = {
    name           = "audit-reader"
    principal_arns = ["arn:aws:iam::111111111111:root"]
  }
}
`

// sqsOnlyPolicy grants every SQS action and nothing else, so any IAM action
// the check requires is reported missing.
const sqsOnlyPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}`

// writeTree writes files, keyed by their path relative to root, and a
// policy file outside the tree. It returns the policy path.
func writeTree(t *testing.T, root string, files map[string]string) string {
	t.Helper()
	for rel, body := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	policy := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policy, []byte(sqsOnlyPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	return policy
}

// staticJSON runs a static check of root in the shape of a CI step that
// stages an env and its modules: json, required actions only, excluded
// findings shown.
func staticJSON(t *testing.T, root, policy string) map[string]any {
	t.Helper()
	out := captureStdout(t, func() {
		err := run([]string{"validate",
			"--terraform-root", root,
			"--policy-file", policy,
			"--cloud", "aws",
			"--only-required",
			"--format", "json",
			"--show-excluded",
		})
		if err != nil && !errors.Is(err, errGapsFound) {
			t.Fatalf("validate: %v", err)
		}
	})
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	return res
}

// missingActions lists the actions of a json report's missing array.
func missingActions(res map[string]any) []string {
	var out []string
	missing, _ := res["missing"].([]any)
	for _, m := range missing {
		entry, _ := m.(map[string]any)
		action, _ := entry["missing_action"].(string)
		out = append(out, action)
	}
	return out
}

// skippedByResource indexes a json report's skipped array by resource.
func skippedByResource(t *testing.T, res map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	skipped, _ := res["skipped"].([]any)
	for _, s := range skipped {
		entry, ok := s.(map[string]any)
		if !ok {
			t.Fatalf("skipped entry %v is not an object", s)
		}
		name, _ := entry["resource"].(string)
		out[name] = entry
	}
	return out
}

// TestStaticHCL_SkipsResourcesGatedToZeroByAnAbsentModuleInput is the case a
// hand-written exclusion list used to cover: the env passes no reader_role,
// so the role, its inline policy and its trust document have count 0, and
// the check must not demand the IAM actions that would create them.
func TestStaticHCL_SkipsResourcesGatedToZeroByAnAbsentModuleInput(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"envs/app/main.tf":       envWithoutReader,
		"modules/reader/main.tf": gatedModule,
	})

	res := staticJSON(t, root, policy)

	for _, a := range missingActions(res) {
		if strings.HasPrefix(a, "iam:") {
			t.Errorf("missing %s, but the module creates no role for this env", a)
		}
	}
	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", res["status"], missingActions(res))
	}

	skipped := skippedByResource(t, res)
	for _, name := range []string{"aws_iam_role.reader", "aws_iam_role_policy.reader"} {
		entry, ok := skipped[name]
		if !ok {
			t.Errorf("skipped has no %s; skipped = %v", name, res["skipped"])
			continue
		}
		if file, _ := entry["file"].(string); file != filepath.Join("modules", "reader", "main.tf") {
			t.Errorf("%s file = %q, want modules/reader/main.tf", name, file)
		}
		if line, _ := entry["line"].(float64); line == 0 {
			t.Errorf("%s has no line", name)
		}
		reason, _ := entry["reason"].(string)
		for _, want := range []string{"count", "var.reader_role == null ? 0 : 1", "reader_role", "null", "envs/app/main.tf"} {
			if !strings.Contains(reason, want) {
				t.Errorf("%s reason %q does not mention %q", name, reason, want)
			}
		}
	}
	if _, ok := skipped["aws_sqs_queue.events"]; ok {
		t.Errorf("the queue has no count and is created, but it is skipped")
	}
}

// TestStaticHCL_KeepsGatedResourcesWhenACallSetsTheInput checks the other
// side: one call that passes reader_role creates the role, so a run over a
// tree with that call still requires the role's IAM actions.
func TestStaticHCL_KeepsGatedResourcesWhenACallSetsTheInput(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"envs/app/main.tf":       envWithoutReader,
		"envs/audit/main.tf":     envWithReader,
		"modules/reader/main.tf": gatedModule,
	})

	res := staticJSON(t, root, policy)

	got := strings.Join(missingActions(res), ",")
	for _, want := range []string{"iam:CreateRole", "iam:PutRolePolicy"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing = %s, want %s: envs/audit creates the role", got, want)
		}
	}
	if skipped := skippedByResource(t, res); len(skipped) != 0 {
		t.Errorf("skipped = %v, want none", res["skipped"])
	}
}

// TestStaticHCL_TextReportSaysWhyItSkipped checks that the text report names
// each skipped resource with its file, line and reason.
func TestStaticHCL_TextReportSaysWhyItSkipped(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"envs/app/main.tf":       envWithoutReader,
		"modules/reader/main.tf": gatedModule,
	})

	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			err := run([]string{"validate",
				"--terraform-root", root,
				"--policy-file", policy,
				"--cloud", "aws",
				"--only-required",
			})
			if err != nil {
				t.Fatalf("validate: %v", err)
			}
		})
	})

	for _, want := range []string{
		"Skipped, no instance is created (3):",
		"data.aws_iam_policy_document.reader_trust [" + filepath.Join("modules", "reader", "main.tf") + ":",
		"aws_iam_role.reader [" + filepath.Join("modules", "reader", "main.tf") + ":",
		"aws_iam_role_policy.reader [",
		"var.reader_role == null ? 0 : 1",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not contain %q:\n%s", want, stderr)
		}
	}
}
