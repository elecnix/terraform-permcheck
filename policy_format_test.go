package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// policyDocument is the IAM policy --format policy prints, reduced to what
// the tests read: each statement's Sid, actions and resources.
type policyDocument struct {
	Version   string            `json:"Version"`
	Statement []policyStatement `json:"Statement"`
}

type policyStatement struct {
	Sid      string   `json:"Sid"`
	Effect   string   `json:"Effect"`
	Resource []string `json:"Resource"`
	Action   []string `json:"Action"`
}

// actions returns every action of every statement, sorted and without
// duplicates.
func (p policyDocument) actions() []string {
	var out []string
	for _, s := range p.Statement {
		out = append(out, s.Action...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// runPolicyFormat runs validate in the policy format and decodes the document
// it printed. It fails the test when stdout holds anything but the document.
func runPolicyFormat(t *testing.T, args ...string) (policyDocument, string, error) {
	t.Helper()
	stdout, stderr, err := runValidate(t, append(args, "--format", "policy")...)
	var doc policyDocument
	if jerr := json.Unmarshal([]byte(stdout), &doc); jerr != nil {
		t.Fatalf("stdout is not a policy document (run error %v): %v\nstdout:\n%s\nstderr:\n%s", err, jerr, stdout, stderr)
	}
	return doc, stderr, err
}

// missingActionsOf runs validate with --format json and returns the actions
// of the findings.
func missingActionsOf(t *testing.T, args ...string) []string {
	t.Helper()
	var report struct {
		Missing []struct {
			MissingAction string `json:"missing_action"`
			Unresolved    bool   `json:"-"`
		} `json:"missing"`
		UnresolvedTypes []struct {
			ResourceType string `json:"resource_type"`
		} `json:"unresolved_types"`
	}
	stdout, stderr, err := runValidate(t, append(args, "--format", "json")...)
	if jerr := json.Unmarshal([]byte(stdout), &report); jerr != nil {
		t.Fatalf("invalid JSON report (run error %v): %v\nstdout:\n%s\nstderr:\n%s", err, jerr, stdout, stderr)
	}
	var out []string
	for _, m := range report.Missing {
		out = append(out, m.MissingAction)
	}
	for _, u := range report.UnresolvedTypes {
		out = append(out, u.ResourceType)
	}
	return out
}

// writePolicyFile writes doc to a file and returns its path.
func writePolicyFile(t *testing.T, dir, name string, raw string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// TestPolicyFormat_RoundTripPlan: the policy format prints a document that
// grants every action a run with a gap lacks, and a run that checks the
// document against the same plan finds nothing missing.
func TestPolicyFormat_RoundTripPlan(t *testing.T) {
	plan := "testdata/plan.json"
	partial := "testdata/policy_partial.json"

	missing := missingActionsOf(t, "--plan-file", plan, "--policy-file", partial)
	if len(missing) == 0 {
		t.Fatalf("the partial policy should leave gaps on %s", plan)
	}

	doc, stderr, err := runPolicyFormat(t, "--plan-file", plan)
	if err != nil {
		t.Fatalf("run --format policy: %v", err)
	}
	if !onlyNotices(stderr) {
		t.Errorf("stderr should hold notices only in the policy format, got:\n%s", stderr)
	}
	granted := doc.actions()
	for _, a := range missing {
		if !slices.Contains(granted, a) {
			t.Errorf("the document does not grant %s, which the partial policy lacks", a)
		}
	}

	dir := t.TempDir()
	path := writePolicyFile(t, dir, "printed.json", mustJSON(t, doc))
	if err := runQuiet(t, "--plan-file", plan, "--policy-file", path); err != nil {
		t.Errorf("a run with the printed document as its policy should pass, got %v", err)
	}
	if err := runQuiet(t, "--plan-file", plan, "--policy-file", path, "--strict-resources"); err != nil {
		t.Errorf("a run with the printed document under --strict-resources should pass, got %v", err)
	}
}

// TestPolicyFormat_RoundTripTargets: an action whose target the plan derives
// is printed on that target's ARN pattern, not on "*", and the printed
// document still covers the plan under --strict-resources, where a grant
// scoped elsewhere would not cover it.
func TestPolicyFormat_RoundTripTargets(t *testing.T) {
	plan := "testdata/verdict-iam/passrole_name_plan.json"
	doc, _, err := runPolicyFormat(t, "--plan-file", plan)
	if err != nil {
		t.Fatalf("run --format policy: %v", err)
	}
	found := false
	for _, st := range doc.Statement {
		if slices.Contains(st.Action, "iam:PassRole") {
			found = true
			if !slices.Contains(st.Resource, "arn:*:iam::*:role/app") {
				t.Errorf("iam:PassRole is printed on %v, want the role's ARN pattern", st.Resource)
			}
		}
		if slices.Contains(st.Action, "iam:CreateRole") && !slices.Equal(st.Resource, []string{"arn:*:iam::*:role/app"}) {
			t.Errorf("iam:CreateRole is printed on %v, want the role's ARN pattern", st.Resource)
		}
	}
	if !found {
		t.Fatalf("the document grants no iam:PassRole:\n%s", mustJSON(t, doc))
	}
	dir := t.TempDir()
	path := writePolicyFile(t, dir, "printed.json", mustJSON(t, doc))
	if err := runQuiet(t, "--plan-file", plan, "--policy-file", path, "--strict-resources"); err != nil {
		t.Errorf("a run with the printed document under --strict-resources should pass, got %v", err)
	}
}

// TestPolicyFormat_RoundTripStaticHCL is the round trip of static HCL mode,
// where the plan supplies no ARN and every action falls back to "*".
func TestPolicyFormat_RoundTripStaticHCL(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.tf"), []byte(`
resource "aws_dynamodb_table" "items" {
  name         = "items"
  hash_key     = "id"
  attribute    { name = "id"; type = "S" }
  billing_mode = "PAY_PER_REQUEST"
  tags         = { Env = "test" }
}

resource "aws_iam_role" "runner" {
  name = "runner"
}

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = aws_iam_role.runner.arn
  runtime       = "python3.12"
  handler       = "index.handler"
}
`), 0o644); err != nil {
		t.Fatalf("write main.tf: %v", err)
	}
	partial := writePolicyFile(t, root, "partial.json", `{"Version":"2012-10-17","Statement":[{"Sid":"OnlyCreate","Effect":"Allow","Action":["dynamodb:CreateTable","dynamodb:DescribeTable"],"Resource":"*"}]}`)

	missing := missingActionsOf(t, "--terraform-root", root, "--policy-file", partial)
	if len(missing) == 0 {
		t.Fatalf("the partial policy should leave gaps on %s", root)
	}

	doc, stderr, err := runPolicyFormat(t, "--terraform-root", root)
	if err != nil {
		t.Fatalf("run --format policy: %v", err)
	}
	if !onlyNotices(stderr) {
		t.Errorf("stderr should hold notices only in the policy format, got:\n%s", stderr)
	}
	granted := doc.actions()
	for _, a := range missing {
		if !slices.Contains(granted, a) {
			t.Errorf("the document does not grant %s, which the partial policy lacks", a)
		}
	}

	if err := runQuiet(t, "--terraform-root", root, "--policy-file", writePolicyFile(t, root, "printed.json", mustJSON(t, doc))); err != nil {
		t.Errorf("a run with the printed document as its policy should pass, got %v", err)
	}
}

// onlyNotices reports whether stderr holds nothing but the notices the
// tool prefixes with its name, such as the provider version it chose.
func onlyNotices(stderr string) bool {
	for _, line := range strings.Split(strings.TrimSpace(stderr), "\n") {
		if line != "" && !strings.HasPrefix(line, "terraform-permcheck: ") {
			return false
		}
	}
	return true
}

// mustJSON returns doc as the JSON text a policy file holds.
func mustJSON(t *testing.T, doc policyDocument) string {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		t.Fatalf("encode policy document: %v", err)
	}
	return buf.String()
}

// runQuiet runs validate and discards its output.
func runQuiet(t *testing.T, args ...string) error {
	t.Helper()
	_, _, err := runValidate(t, args...)
	return err
}

// TestPolicyFormat_Deterministic: two runs on one plan print the same bytes.
func TestPolicyFormat_Deterministic(t *testing.T) {
	first, _, _ := runValidate(t, "--plan-file", "testdata/plan.json", "--format", "policy")
	second, _, _ := runValidate(t, "--plan-file", "testdata/plan.json", "--format", "policy")
	if first != second {
		t.Errorf("two runs printed different documents:\n%s\n---\n%s", first, second)
	}
	if !strings.HasSuffix(first, "\n") {
		t.Errorf("the document should end with a newline")
	}
}

// TestPolicyFormat_PolicySourceIsUsageError: the policy format prints a
// policy, so a flag that names one to check is a usage error with exit code 2.
func TestPolicyFormat_PolicySourceIsUsageError(t *testing.T) {
	for _, args := range [][]string{
		{"--plan-file", "testdata/plan.json", "--policy-file", "testdata/policy_full.json"},
		{"--plan-file", "testdata/plan_with_output.json", "--policy-from-plan-output", "deploy_policy_json"},
		{"--plan-file", "testdata/plan.json", "--boundary-file", "testdata/policies/iam.json"},
	} {
		_, _, err := runValidate(t, append(args, "--format", "policy")...)
		if exitCode(err) != 2 {
			t.Errorf("%v: exit code = %d, want 2 (error %v)", args, exitCode(err), err)
		}
	}
}

// TestPolicyFormat_IgnoresLimitPolicyFiles: the policy format reads no
// policy, so it reads none of the limit policy files of the config either. A
// config whose scp_files, session_policy_files and resource_control_policies
// name files that don't exist still prints the document, because the run
// leaves the needs of mapped principals out and with them every limit.
func TestPolicyFormat_IgnoresLimitPolicyFiles(t *testing.T) {
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {
			"address": "aws_iam_role.task",
			"scp_files": ["no-such-scp.json"],
			"session_policy_files": ["no-such-session.json"],
			"session_policy_arns": ["arn:aws:iam::123456789012:policy/no-such-policy"],
			"vpc_endpoints": ["aws_vpc_endpoint.no_such_endpoint"]
		}},
		"needs": [{"sid": "Fetch", "principal": "task", "actions": ["s3:GetObject"]}],
		"resource_control_policies": {"123456789012": ["no-such-rcp.json"]}
	}`)
	doc, stderr, err := runPolicyFormat(t, "--plan-file", "testdata/plan.json", "--config", config)
	if err != nil {
		t.Fatalf("policy format with limit policy files: %v\nstderr:\n%s", err, stderr)
	}
	if len(doc.Statement) == 0 {
		t.Errorf("policy format printed no statement:\n%+v", doc)
	}
}

// TestPolicyFormat_UnresolvedFailsWithDocument: a run with an unresolved
// resource type still prints the document, fails with exit code 1, and names
// the type on stderr.
func TestPolicyFormat_UnresolvedFailsWithDocument(t *testing.T) {
	_, _, err := runPolicyFormat(t, "--plan-file", "testdata/plan_unresolved.json")
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("want errGapsFound, got %v", err)
	}
	stdout, stderr, _ := runValidate(t, "--plan-file", "testdata/plan_unresolved.json", "--format", "policy")
	if !strings.Contains(stderr, "aws_permcheckwidget") {
		t.Errorf("stderr should name the unresolved type, got:\n%s\nstdout:\n%s", stderr, stdout)
	}
	_, _, err = runValidate(t, "--plan-file", "testdata/plan_unresolved.json", "--format", "policy", "--allow-unresolved-types")
	if err != nil {
		t.Errorf("an allowed unresolved type should not fail the run, got %v", err)
	}
}

// TestPolicyFormat_FlagsKeepTheirMeaning: --only-required drops the
// conditional actions, --no-filter adds the optional ones, and a config
// exclusion leaves an action out.
func TestPolicyFormat_FlagsKeepTheirMeaning(t *testing.T) {
	plan := "testdata/plan.json"
	doc, _, err := runPolicyFormat(t, "--plan-file", plan)
	if err != nil {
		t.Fatal(err)
	}
	required, _, err := runPolicyFormat(t, "--plan-file", plan, "--only-required")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range required.actions() {
		if !slices.Contains(doc.actions(), a) {
			t.Errorf("--only-required added %s", a)
		}
	}
	if slices.Contains(required.actions(), "dynamodb:TagResource") {
		t.Errorf("--only-required kept the conditional dynamodb:TagResource")
	}
	if !slices.Contains(doc.actions(), "dynamodb:TagResource") {
		t.Errorf("the default document lacks the conditional dynamodb:TagResource")
	}

	unfiltered, _, err := runPolicyFormat(t, "--plan-file", plan, "--no-filter")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range doc.actions() {
		if !slices.Contains(unfiltered.actions(), a) {
			t.Errorf("--no-filter dropped %s", a)
		}
	}
	if reflect.DeepEqual(unfiltered.actions(), doc.actions()) {
		t.Errorf("--no-filter should add the optional actions")
	}

	dir := t.TempDir()
	config := writePolicyFile(t, dir, "permcheck.json", `{"exclude":[{"permission":"dynamodb:RestoreTable*"}]}`)
	excluded, _, err := runPolicyFormat(t, "--plan-file", plan, "--config", config)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(excluded.actions(), "dynamodb:RestoreTableFromBackup") {
		t.Errorf("an excluded action is still in the document")
	}
}
