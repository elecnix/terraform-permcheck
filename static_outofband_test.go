package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// roleEnv declares one role the policy's principal never creates, the shape a
// shared env has when an operator owns a resource that CI must not write.
const roleEnv = `
resource "aws_iam_role" "ci" {
  name               = "ci"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [] })
}
`

// roleReadsPolicy grants every SQS action plus the IAM reads, updates and
// deletes the static run requires for a role it finds, so the only gap left
// is the create. The declaration covers the create alone, so a delete action
// it lacked would stay a gap.
const roleReadsPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sqs:*","iam:GetRole","iam:ListRolePolicies","iam:ListAttachedRolePolicies","iam:DeleteRole","iam:ListInstanceProfilesForRole","iam:DetachRolePolicy","iam:DeleteRolePolicy"],"Resource":"*"}]}`

// grantRoleReads replaces the fixture policy with one that grants the role's
// non-create calls, modelling a principal that holds the reads but not the
// create.
func grantRoleReads(t *testing.T, policy string) string {
	t.Helper()
	if err := os.WriteFile(policy, []byte(roleReadsPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	return policy
}

// writePermcheckConfig writes a config file and returns its path.
func writePermcheckConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "permcheck.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// staticJSONWithConfig runs the static check with a config file.
func staticJSONWithConfig(t *testing.T, root, policy, config string) map[string]any {
	t.Helper()
	out := captureStdout(t, func() {
		err := run([]string{"validate",
			"--terraform-root", root,
			"--policy-file", policy,
			"--config", config,
			"--cloud", "aws",
			"--only-required",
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
	return res
}

// TestStaticHCL_OutOfBandDropsTheCreate is the case the hand-written
// per-action exclusions used to cover: the principal never creates the role,
// so its create findings move to out_of_band with the reason, and the run
// passes.
func TestStaticHCL_OutOfBandDropsTheCreate(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{"envs/app/main.tf": roleEnv})
	policy = grantRoleReads(t, policy)

	without := staticJSON(t, root, policy)
	if len(missingActions(without)) == 0 {
		t.Fatalf("without a declaration the run reports nothing; fixture is wrong")
	}
	if without["status"] != "gaps_found" {
		t.Errorf("status without the declaration = %v, want gaps_found", without["status"])
	}

	config := writePermcheckConfig(t, `{"out_of_band":[{"resource":"aws_iam_role.ci","reason":"an operator apply creates this role"}]}`)
	with := staticJSONWithConfig(t, root, policy, config)

	for _, a := range missingActions(with) {
		if strings.HasPrefix(a, "iam:") {
			t.Errorf("missing %s, but the declaration covers aws_iam_role.ci", a)
		}
	}
	if with["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", with["status"], missingActions(with))
	}
	entries, _ := with["out_of_band"].([]any)
	if len(entries) == 0 {
		t.Fatalf("out_of_band is empty; report = %v", with)
	}
	found := false
	for _, raw := range entries {
		entry, _ := raw.(map[string]any)
		if entry["resource_type"] == "aws_iam_role" && entry["resource_name"] == "ci" {
			if entry["excluded_action"] == "iam:CreateRole" {
				found = true
				if entry["reason"] != "an operator apply creates this role" {
					t.Errorf("reason = %v", entry["reason"])
				}
				if entry["change"] != "create" {
					t.Errorf("change = %v, want create", entry["change"])
				}
			} else if entry["change"] != "create" {
				t.Errorf("entry for a non-create change: %v", entry)
			}
		}
	}
	if !found {
		t.Errorf("out_of_band has no aws_iam_role.ci entry: %v", entries)
	}
}

// TestStaticHCL_OutOfBandLeavesOtherResources keeps the findings of every
// resource the declaration does not name.
func TestStaticHCL_OutOfBandLeavesOtherResources(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{"envs/app/main.tf": roleEnv})
	policy = grantRoleReads(t, policy)

	config := writePermcheckConfig(t, `{"out_of_band":[{"resource":"aws_sqs_queue.events","reason":"an operator apply creates this queue"}]}`)
	res := staticJSONWithConfig(t, root, policy, config)

	kept := false
	for _, a := range missingActions(res) {
		if a == "iam:CreateRole" {
			kept = true
		}
	}
	if !kept {
		t.Errorf("iam:CreateRole was dropped for a resource the declaration does not name; missing = %v", missingActions(res))
	}
	if raw, _ := res["out_of_band"].([]any); len(raw) != 0 {
		t.Errorf("out_of_band = %v, want none", raw)
	}
}

// TestStaticHCL_OutOfBandNoticeNamesTheReason shows the declaration in the
// annotations format, so a CI reader sees what the check left out and why.
func TestStaticHCL_OutOfBandNoticeNamesTheReason(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{"envs/app/main.tf": roleEnv})
	policy = grantRoleReads(t, policy)
	config := writePermcheckConfig(t, `{"out_of_band":[{"resource":"aws_iam_role.ci","reason":"an operator apply creates this role"}]}`)

	out := captureStdout(t, func() {
		err := run([]string{"validate",
			"--terraform-root", root,
			"--policy-file", policy,
			"--config", config,
			"--cloud", "aws",
			"--only-required",
			"--format", "github-annotations",
		})
		if err != nil && !errors.Is(err, errGapsFound) {
			t.Fatalf("validate: %v", err)
		}
	})
	if !strings.Contains(out, "::notice title=Created outside this principal::") {
		t.Fatalf("no out-of-band notice:\n%s", out)
	}
	for _, want := range []string{"iam:CreateRole", "aws_iam_role.ci", "an operator apply creates this role"} {
		if !strings.Contains(out, want) {
			t.Errorf("notice does not mention %q:\n%s", want, out)
		}
	}
}

// TestConfig_OutOfBandNeedsAReason refuses a declaration without one, before
// any check runs.
func TestConfig_OutOfBandNeedsAReason(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{"envs/app/main.tf": roleEnv})
	policy = grantRoleReads(t, policy)
	config := writePermcheckConfig(t, `{"out_of_band":[{"resource":"aws_iam_role.ci"}]}`)

	err := run([]string{"validate",
		"--terraform-root", root,
		"--policy-file", policy,
		"--config", config,
		"--cloud", "aws",
		"--only-required",
		"--format", "json",
	})
	if err == nil || !strings.Contains(err.Error(), "reason is required") {
		t.Fatalf("error = %v, want a missing-reason refusal", err)
	}
}
