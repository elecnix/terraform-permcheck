package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// policyJSON is the part of the json report that the several-policies and
// boundary tests read.
type policyJSON struct {
	Status  string `json:"status"`
	Missing []struct {
		Need          string `json:"need"`
		MissingAction string `json:"missing_action"`
		Boundary      string `json:"boundary"`
	} `json:"missing"`
}

const (
	dynamodbPolicy   = "testdata/policies/dynamodb.json"
	iamPolicy        = "testdata/policies/iam.json"
	backupPolicy     = "testdata/policies/backup.json"
	denyUntagPolicy  = "testdata/policies/deny_iam_untag_role.json"
	boundaryNoIAM    = "testdata/policies/boundary_no_iam.json"
	allowAllPolicy   = "testdata/policy_allow_all.json"
	providerVersion6 = "6"
)

// runPlanJSON runs a plan-mode check of testdata/plan.json in json format.
func runPlanJSON(t *testing.T, args ...string) (policyJSON, error) {
	t.Helper()
	full := append([]string{"--plan-file", "testdata/plan.json", "--aws-provider-version", providerVersion6, "--format", "json"}, args...)
	stdout, stderr, err := runValidate(t, full...)
	var out policyJSON
	if jerr := json.Unmarshal([]byte(stdout), &out); jerr != nil {
		t.Fatalf("invalid JSON (run error %v): %v\nstdout:\n%s\nstderr:\n%s", err, jerr, stdout, stderr)
	}
	return out, err
}

// actions lists the action of each finding, sorted.
func (p policyJSON) actions() []string {
	var out []string
	for _, m := range p.Missing {
		out = append(out, m.MissingAction)
	}
	return out
}

// TestPlan_SeveralPolicyFilesEvaluateAsOne checks that the plan check reads
// each --policy-file and grants what any of them grants, as AWS does with
// several identity policies attached to a role. Each file alone leaves the
// other services' actions missing; all three together cover plan.json.
func TestPlan_SeveralPolicyFilesEvaluateAsOne(t *testing.T) {
	r, err := runPlanJSON(t,
		"--policy-file", dynamodbPolicy,
		"--policy-file", iamPolicy,
		"--policy-file", backupPolicy)
	if err != nil {
		t.Fatalf("run with three policy files: %v", err)
	}
	if r.Status != "ok" || len(r.Missing) != 0 {
		t.Errorf("three policy files: status %q, missing %v; want all covered", r.Status, r.actions())
	}

	for _, c := range []struct {
		name string
		file string
		want string // an action the file does not grant
	}{
		{"dynamodb only", dynamodbPolicy, "iam:CreateRole"},
		{"iam only", iamPolicy, "dynamodb:CreateTable"},
		{"backup only", backupPolicy, "dynamodb:CreateTable"},
	} {
		r, err := runPlanJSON(t, "--policy-file", c.file)
		if !errors.Is(err, errGapsFound) {
			t.Fatalf("%s: run error = %v, want errGapsFound", c.name, err)
		}
		acts := r.actions()
		found := false
		for _, a := range acts {
			if a == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: missing %v does not hold %s", c.name, acts, c.want)
		}
	}
}

// TestPlan_SeveralPolicyFilesDenyOverridesAllow checks that a Deny in one
// document overrides an Allow in another, as AWS's identity-policy
// evaluation does.
func TestPlan_SeveralPolicyFilesDenyOverridesAllow(t *testing.T) {
	r, err := runPlanJSON(t,
		"--policy-file", dynamodbPolicy,
		"--policy-file", iamPolicy,
		"--policy-file", backupPolicy,
		"--policy-file", denyUntagPolicy)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("run error = %v, want errGapsFound", err)
	}
	if got, want := strings.Join(r.actions(), ","), "iam:UntagRole"; got != want {
		t.Errorf("missing = %s, want only %s", got, want)
	}
	for _, m := range r.Missing {
		if m.Boundary != "" {
			t.Errorf("finding %s names boundary %q, want none", m.MissingAction, m.Boundary)
		}
	}
}

// TestPlan_BoundaryLimitsPolicies checks that the plan check applies a
// permissions boundary: an action the policy files grant and the boundary
// does not is missing, and the finding names the boundary file in every
// format.
func TestPlan_BoundaryLimitsPolicies(t *testing.T) {
	args := []string{
		"--policy-file", dynamodbPolicy,
		"--policy-file", iamPolicy,
		"--policy-file", backupPolicy,
		"--boundary-file", boundaryNoIAM,
	}
	r, err := runPlanJSON(t, args...)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("run error = %v, want errGapsFound", err)
	}
	if len(r.Missing) == 0 {
		t.Fatal("no findings, want the iam actions the boundary does not allow")
	}
	for _, m := range r.Missing {
		if !strings.HasPrefix(m.MissingAction, "iam:") {
			t.Errorf("finding %s: the boundary allows dynamodb and backup, so only iam: actions should be missing", m.MissingAction)
		}
		if m.Boundary != boundaryNoIAM {
			t.Errorf("finding %s: boundary = %q, want %q", m.MissingAction, m.Boundary, boundaryNoIAM)
		}
	}

	full := append([]string{"--plan-file", "testdata/plan.json", "--aws-provider-version", providerVersion6}, args...)
	_, text, err := runValidate(t, append(append([]string{}, full...), "--format", "text")...)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("text run error = %v, want errGapsFound", err)
	}
	if want := "not allowed by the permissions boundary " + boundaryNoIAM; !strings.Contains(text, want) {
		t.Errorf("text report does not hold %q:\n%s", want, text)
	}
	stdout, _, err := runValidate(t, append(append([]string{}, full...), "--format", "github-annotations")...)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("annotations run error = %v, want errGapsFound", err)
	}
	if want := "; not allowed by the permissions boundary " + boundaryNoIAM; !strings.Contains(stdout, want) {
		t.Errorf("annotations do not hold %q:\n%s", want, stdout)
	}
}

// TestPlan_BoundaryAllowsKeepsCovered checks that a boundary that allows
// every action the policy files grant changes no verdict, and that a
// boundary's own Deny denies an action the policy files allow.
func TestPlan_BoundaryAllowsKeepsCovered(t *testing.T) {
	r, err := runPlanJSON(t,
		"--policy-file", allowAllPolicy,
		"--boundary-file", allowAllPolicy)
	if err != nil {
		t.Fatalf("run with an allowing boundary: %v", err)
	}
	if len(r.Missing) != 0 {
		t.Errorf("allowing boundary: missing %v, want all covered", r.actions())
	}

	deny := filepath.Join(t.TempDir(), "boundary.json")
	body := `{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"*","Resource":"*"},
	  {"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}]}`
	if err := os.WriteFile(deny, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, t.TempDir(), `{"needs":[{"sid":"ReadData","actions":["s3:GetObject"],"resources":["arn:aws:s3:::app-data/report.csv"]}]}`)
	r, err = runPlanJSON(t, "--policy-file", allowAllPolicy, "--boundary-file", deny, "--config", cfg)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("run with a denying boundary error = %v, want errGapsFound", err)
	}
	if len(r.Missing) != 1 || r.Missing[0].Need != "ReadData" || r.Missing[0].Boundary != deny {
		t.Errorf("missing = %+v, want the ReadData need missing because of %s", r.Missing, deny)
	}
}

// TestConfig_PolicyFilesAndBoundaryFile checks the config keys policy_files
// and boundary_file, and that the flags override them.
func TestConfig_PolicyFilesAndBoundaryFile(t *testing.T) {
	cfg := writeConfig(t, t.TempDir(), `{
	  "policy_files": ["`+dynamodbPolicy+`", "`+iamPolicy+`", "`+backupPolicy+`"],
	  "boundary_file": "`+boundaryNoIAM+`"
	}`)
	r, err := runPlanJSON(t, "--config", cfg)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("config run error = %v, want the boundary's gaps", err)
	}
	if len(r.Missing) == 0 || r.Missing[0].Boundary != boundaryNoIAM {
		t.Fatalf("config run missing = %+v, want findings naming %s", r.Missing, boundaryNoIAM)
	}

	// The flags override both config keys: the boundary flag replaces the
	// config's boundary, and the policy-file flags replace its file list.
	r, err = runPlanJSON(t,
		"--config", cfg,
		"--policy-file", allowAllPolicy,
		"--boundary-file", allowAllPolicy)
	if err != nil || len(r.Missing) != 0 {
		t.Errorf("flags override config: err %v, missing %v; want all covered", err, r.actions())
	}
}

// TestScan_StaticSeveralPolicyFiles checks that static HCL mode reads every
// --policy-file and the boundary, as plan mode does.
func TestScan_StaticSeveralPolicyFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"main.tf": `
resource "aws_sqs_queue" "q" {
  name = "app-queue"
}
resource "aws_sns_topic" "t" {
  name = "app-topic"
}
`})
	dir := t.TempDir()
	sqs := filepath.Join(dir, "sqs.json")
	sns := filepath.Join(dir, "sns.json")
	boundary := filepath.Join(dir, "boundary.json")
	writeTestFile(t, sqs, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}`)
	writeTestFile(t, sns, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sns:*","Resource":"*"}]}`)
	writeTestFile(t, boundary, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sqs:*","Resource":"*"}]}`)

	var stdout, stderr string
	stdout, stderr = captureStreams(t, func() {
		if err := run([]string{"validate", "--terraform-root", root, "--cloud", "aws",
			"--policy-file", sqs, "--policy-file", sns}); err != nil {
			t.Errorf("static run with two policy files: %v", err)
		}
	})
	if !strings.Contains(stdout+stderr, "All required permissions covered") {
		t.Errorf("static run with two policy files:\n%s\n%s", stdout, stderr)
	}

	_, stderr = captureStreams(t, func() {
		err := run([]string{"validate", "--terraform-root", root, "--cloud", "aws",
			"--policy-file", sqs, "--policy-file", sns, "--boundary-file", boundary})
		if !errors.Is(err, errGapsFound) {
			t.Errorf("static run with boundary: %v, want errGapsFound", err)
		}
	})
	if !strings.Contains(stderr, "not allowed by the permissions boundary "+boundary) {
		t.Errorf("static boundary report does not name the boundary:\n%s", stderr)
	}
}

// TestValidate_BoundaryNeedsPolicy checks that a boundary with no policy to
// limit is a usage error, since a boundary alone grants nothing.
func TestValidate_BoundaryNeedsPolicy(t *testing.T) {
	_, _, err := runValidate(t, "--plan-file", "testdata/plan.json", "--boundary-file", boundaryNoIAM)
	if err == nil || errors.Is(err, errGapsFound) || !strings.Contains(err.Error(), "boundary") {
		t.Errorf("run with a boundary and no policy = %v, want a usage error naming the boundary", err)
	}
}

// writeTestFile writes body to path, failing the test on error.
func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
