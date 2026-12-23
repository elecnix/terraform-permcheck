package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStaticHCL_ChecksEphemeralOpen checks an ephemeral block end to end in
// static HCL mode: its open actions are reported against the policy under the
// ephemeral type and address, its file and line come from the location map,
// and the type counts once.
func TestStaticHCL_ChecksEphemeralOpen(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
ephemeral "aws_secretsmanager_secret_version" "s" {
  secret_id     = "app/db"
  version_stage = "AWSCURRENT"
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
		if entry["missing_action"] != "secretsmanager:GetSecretValue" {
			continue
		}
		found = true
		if entry["resource_type"] != "ephemeral.aws_secretsmanager_secret_version" {
			t.Errorf("resource_type = %v, want ephemeral.aws_secretsmanager_secret_version", entry["resource_type"])
		}
		if entry["resource_name"] != "s" {
			t.Errorf("resource_name = %v, want s", entry["resource_name"])
		}
		if entry["change"] != "open" {
			t.Errorf("change = %v, want open", entry["change"])
		}
		if entry["file"] != "main.tf" || entry["line"] == nil || entry["line"] == float64(0) {
			t.Errorf("file = %v, line = %v; want main.tf with a line", entry["file"], entry["line"])
		}
	}
	if !found {
		t.Fatalf("missing = %v, want secretsmanager:GetSecretValue for the ephemeral block", res["missing"])
	}
	if res["checked"] != float64(1) {
		t.Errorf("checked = %v, want 1", res["checked"])
	}
}

// TestStaticHCL_EphemeralEKSClusterAuthNeedsNoAction checks that an ephemeral
// resource Terraform opens without an AWS call, aws_eks_cluster_auth, passes
// in static HCL mode: the table records it with an empty open list rather
// than leaving it out as unresolved.
func TestStaticHCL_EphemeralEKSClusterAuthNeedsNoAction(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
ephemeral "aws_eks_cluster_auth" "cluster" {
  name = "demo"
}
`,
	})
	res := staticJSON(t, root, policy)

	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v, unresolved = %v", res["status"], res["missing"], res["unresolved_types"])
	}
	if res["checked"] != float64(1) {
		t.Errorf("checked = %v, want 1", res["checked"])
	}
}

// TestStaticHCL_EphemeralUnknownTypeIsUnresolved checks that an ephemeral
// type the table lacks is reported as unresolved, not skipped in silence.
func TestStaticHCL_EphemeralUnknownTypeIsUnresolved(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
ephemeral "aws_unknown_service_thing" "s" {
  name = "demo"
}
`,
	})
	res := staticJSON(t, root, policy)

	unresolved, _ := res["unresolved_types"].([]any)
	if len(unresolved) != 1 {
		t.Fatalf("unresolved_types = %v, want one type", res["unresolved_types"])
	}
	entry, _ := unresolved[0].(map[string]any)
	if entry["resource_type"] != "ephemeral.aws_unknown_service_thing" {
		t.Errorf("resource_type = %v, want ephemeral.aws_unknown_service_thing", entry["resource_type"])
	}
	resources, _ := entry["resources"].([]any)
	if len(resources) != 1 {
		t.Fatalf("resources = %v, want one change", entry["resources"])
	}
	r, _ := resources[0].(map[string]any)
	if r["change"] != "open" {
		t.Errorf("change = %v, want open", r["change"])
	}
	if res["status"] != "gaps_found" {
		t.Errorf("status = %v, want gaps_found", res["status"])
	}
}

// TestStaticHCL_EphemeralGatedToZeroIsSkipped checks that an ephemeral block
// gated to zero by count is listed as skipped, as a resource block is.
func TestStaticHCL_EphemeralGatedToZeroIsSkipped(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
ephemeral "aws_kms_secrets" "off" {
  count = 0
  secret {
    name    = "app"
    payload = "eA=="
  }
}
`,
	})
	res := staticJSON(t, root, policy)

	skipped := skippedByResource(t, res)
	entry, ok := skipped["ephemeral.aws_kms_secrets.off"]
	if !ok {
		t.Fatalf("skipped = %v, want ephemeral.aws_kms_secrets.off", res["skipped"])
	}
	reason, _ := entry["reason"].(string)
	if !strings.Contains(reason, "count = 0 is 0") {
		t.Errorf("reason = %q, want it to name count = 0", reason)
	}
	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", res["status"], res["missing"])
	}
}

// TestStaticHCL_EphemeralExcludedOnOpen checks that a config exclusion can
// name the ephemeral open: it excludes the finding and the run passes.
func TestStaticHCL_EphemeralExcludedOnOpen(t *testing.T) {
	root := t.TempDir()
	policy := writeTree(t, root, map[string]string{
		"main.tf": `
ephemeral "aws_secretsmanager_secret_version" "s" {
  secret_id = "app/db"
}
`,
	})
	config := writePermcheckConfig(t, `{
  "exclude": [{
    "permission": "secretsmanager:GetSecretValue",
    "resource": "ephemeral.aws_secretsmanager_secret_version",
    "operations": ["open"],
    "reason": "read by hand"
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
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}

	if res["status"] != "ok" {
		t.Errorf("status = %v, want ok; missing = %v", res["status"], res["missing"])
	}
	excluded, _ := res["excluded"].([]any)
	if len(excluded) != 1 {
		t.Fatalf("excluded = %v, want one finding", res["excluded"])
	}
	entry, _ := excluded[0].(map[string]any)
	if entry["excluded_action"] != "secretsmanager:GetSecretValue" || entry["change"] != "open" {
		t.Errorf("excluded finding = %v, want secretsmanager:GetSecretValue on open", entry)
	}
}

// TestPlanMode_TextReportSaysEphemeralIsNotVisible checks that the text report
// of a plan-mode run says ephemeral resources are not visible to it and that
// static HCL mode covers them, since terraform's plan JSON lists no ephemeral
// resource (see internal/plan/testdata/ephemeral_capture).
func TestPlanMode_TextReportSaysEphemeralIsNotVisible(t *testing.T) {
	planFile := filepath.Join("internal", "plan", "testdata", "ephemeral_capture", "plan.json")
	policyFile := filepath.Join("testdata", "policy_allow_all.json")
	stderr := captureStderr(t, func() {
		captureStdout(t, func() {
			err := run([]string{"validate",
				"--plan-file", planFile,
				"--policy-file", policyFile,
				"--cloud", "aws",
			})
			if err != nil {
				t.Fatalf("validate: %v", err)
			}
		})
	})
	for _, want := range []string{"ephemeral", "not visible", "static"} {
		if !strings.Contains(strings.ToLower(stderr), want) {
			t.Errorf("stderr = %q, want it to mention %q", stderr, want)
		}
	}
	// The notice belongs to plan mode only: a static run of the same
	// configuration says nothing of it.
	root, _ := filepath.Abs(filepath.Join("internal", "plan", "testdata", "ephemeral_capture"))
	src, err := os.ReadFile(filepath.Join(root, "main.tf"))
	if err != nil {
		t.Fatal(err)
	}
	staticRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticRoot, "main.tf"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	static := captureStderr(t, func() {
		captureStdout(t, func() {
			_ = run([]string{"validate", "--terraform-root", staticRoot, "--policy-file", policyFile, "--cloud", "aws"})
		})
	})
	if strings.Contains(strings.ToLower(static), "not visible") {
		t.Errorf("static stderr = %q, want no plan-mode notice", static)
	}
}
