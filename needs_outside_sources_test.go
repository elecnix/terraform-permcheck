package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A permissions boundary of a principal outside the plan (issue #216). The
// plan can't show the boundary of a role or user that it doesn't contain,
// so a principals entry gives its ARN in boundary_arn. The ARN resolves as
// the permissions_boundary of a role in the plan does: from an
// aws_iam_policy of the plan or from a data "aws_iam_policy" source.
//
// outsideBoundaryPlan holds:
//
//   - The inline policy ops_all of the role ops-admin, which the plan
//     doesn't contain. It allows every action.
//   - Both exclusive resources of ops-admin, so the plan lists every policy
//     of the role and no implicit source covers a need.
//   - aws_iam_policy.ops_boundary, whose ARN is opsBoundaryARN. It allows
//     logs:* only.
const (
	opsBoundaryARN       = "arn:aws:iam::123456789012:policy/ops-boundary"
	opsLogsOnlyPolicyARN = "arn:aws:iam::123456789012:policy/ops-logs-only"
	opsAllPolicy         = `{"address": "aws_iam_role_policy.ops_all", "type": "aws_iam_role_policy", "name": "ops_all",
		"change": {"actions": ["create"], "after": {"name": "ops-all", "role": "ops-admin",
		"policy": "{\"Statement\":[{\"Action\":\"*\",\"Effect\":\"Allow\",\"Resource\":\"*\"}]}"}, "after_unknown": {"id": true}}}`
	opsAllPoliciesExclusive = `{"address": "aws_iam_role_policies_exclusive.ops", "type": "aws_iam_role_policies_exclusive", "name": "ops",
		"change": {"actions": ["create"], "after": {"role_name": "ops-admin", "policy_names": ["ops-all"]}, "after_unknown": {}}}`
	opsAllBoundaryPolicy = `{"address": "aws_iam_policy.ops_boundary", "type": "aws_iam_policy", "name": "ops_boundary",
		"change": {"actions": ["create"], "after": {"name": "ops-boundary", "arn": "` + opsBoundaryARN + `",
		"policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Action\":\"logs:*\",\"Effect\":\"Allow\",\"Resource\":\"*\"}]}"}, "after_unknown": {}}}`
)

// outsideBoundaryPlan is outsideBoundaryPlan with the given extra resource
// changes.
func outsideBoundaryPlan(t *testing.T, extra ...string) string {
	t.Helper()
	return writePlan(t, append([]string{opsAllPolicy, opsAllPoliciesExclusive, opsAttachmentsExclusive(`, "policy_arns": []`, ``)}, extra...)...)
}

// outsideBoundaryConfig maps ops to ops-admin with the entry keys extra, and
// gives it a need for logs:PutLogEvents, which the boundary allows, and one
// for ssm:GetParameter, which it doesn't.
func outsideBoundaryConfig(t *testing.T, extra string) string {
	t.Helper()
	if extra != "" {
		extra = ", " + extra
	}
	return writeConfig(t, t.TempDir(), `{
		"principals": {"ops": {"name": "ops-admin"`+extra+`}},
		"needs": [
			{"sid": "PutLogs", "principal": "ops", "actions": ["logs:PutLogEvents"], "resources": ["arn:aws:logs:us-east-1:123456789012:log-group:ops:*"]},
			{"sid": "ReadParams", "principal": "ops", "actions": ["ssm:GetParameter"], "resources": ["arn:aws:ssm:us-east-1:123456789012:parameter/app/*"]}
		]
	}`)
}

// outsideBoundaryNotice is the notice of a role outside the plan whose
// permissions boundary the plan can't show.
const outsideBoundaryNotice = `notice: role ops-admin is outside the plan, so the plan doesn't show whether it has a permissions boundary; needs of "ops" may be limited by it; a "boundary_arn" on its entry gives PermCheck the text of the boundary`

// Without boundary_arn the plan shows every policy of the role and no
// boundary, so the identity policy covers both needs. A notice says that the
// role's boundary may limit them.
func TestOutsideBoundary_UnknownBoundaryIsANotice(t *testing.T) {
	_, stderr, err := runValidate(t, "--plan-file", outsideBoundaryPlan(t), "--config", outsideBoundaryConfig(t, ""))
	if err != nil {
		t.Fatalf("want a pass, got %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(stderr, outsideBoundaryNotice+"\n") {
		t.Errorf("stderr has no notice for the unknown boundary:\n%s", stderr)
	}
}

// With boundary_arn the boundary limits the role as it limits a role in the
// plan. logs:PutLogEvents stays covered and ssm:GetParameter is missing, and
// the finding names the boundary. The notice goes away.
func TestOutsideBoundary_ARNFromThePlan(t *testing.T) {
	planPath := outsideBoundaryPlan(t, opsAllBoundaryPolicy)
	config := outsideBoundaryConfig(t, `"boundary_arn": "`+opsBoundaryARN+`"`)
	r, err := runValidateJSON(t, "--plan-file", planPath, "--config", config, "--format", "json")
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("want errGapsFound, got %v", err)
	}
	if got := verdicts(r); strings.Join(got, "\n") != "ReadParams ssm:GetParameter" {
		t.Errorf("findings = %q, want ReadParams ssm:GetParameter", got)
	}
	_, stderr, _ := runValidate(t, "--plan-file", planPath, "--config", config)
	if line := "      not allowed by the permissions boundary aws_iam_policy.ops_boundary\n"; !strings.Contains(stderr, line) {
		t.Errorf("text report has no line %q:\n%s", line, stderr)
	}
	if strings.Contains(stderr, "may be limited by it") {
		t.Errorf("stderr has a notice for a boundary whose text the plan holds:\n%s", stderr)
	}
	stdout, _, _ := runValidate(t, "--plan-file", planPath, "--config", config, "--format", "json")
	var out struct {
		Missing []struct {
			Boundary string `json:"boundary"`
		} `json:"missing"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil || len(out.Missing) != 1 || out.Missing[0].Boundary != "aws_iam_policy.ops_boundary" {
		t.Errorf("json boundary = %+v (err %v), want aws_iam_policy.ops_boundary", out.Missing, err)
	}
}

// A boundary_arn that the plan doesn't hold is an unknown source that may
// allow every action: a need it may allow is unverified with policy_unknown
// under --strict-resources, and a notice gives the fix.
func TestOutsideBoundary_UnknownText(t *testing.T) {
	config := outsideBoundaryConfig(t, `"boundary_arn": "`+opsLogsOnlyPolicyARN+`"`)
	r, err := runValidateJSON(t, "--plan-file", outsideBoundaryPlan(t), "--config", config, "--strict-resources")
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("want errGapsFound, got %v", err)
	}
	want := "PutLogs logs:PutLogEvents unverified policy_unknown\nReadParams ssm:GetParameter unverified policy_unknown"
	if got := verdicts(r); strings.Join(got, "\n") != want {
		t.Errorf("findings = %q, want %q", got, want)
	}
	_, stderr, _ := runValidate(t, "--plan-file", outsideBoundaryPlan(t), "--config", config)
	line := `notice: ` + opsLogsOnlyPolicyARN + `: ` + opsLogsOnlyPolicyARN + ` is a managed policy that the plan doesn't contain; needs of "ops" may be limited by it; a data "aws_iam_policy" block with this arn gives PermCheck its text`
	if !strings.Contains(stderr, line+"\n") {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
}

// The boundary of a boundary_arn comes from a data "aws_iam_policy" block
// whose prior_state holds the policy, as for a role in the plan.
func TestOutsideBoundary_FromDataSource(t *testing.T) {
	planPath := t.TempDir() + "/plan.json"
	if err := writeFile(planPath, `{
		"format_version": "1.2",
		"resource_changes": [`+opsAllPolicy+`,`+opsAllPoliciesExclusive+`,`+opsAttachmentsExclusive(`, "policy_arns": []`, ``)+`],
		"prior_state": {"values": {"root_module": {"resources": [
			{"address": "data.aws_iam_policy.ops_boundary", "mode": "data", "type": "aws_iam_policy", "name": "ops_boundary",
			 "values": {"arn": "`+opsBoundaryARN+`", "policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Action\":\"logs:*\",\"Effect\":\"Allow\",\"Resource\":\"*\"}]}"}}
		]}}}
	}`); err != nil {
		t.Fatal(err)
	}
	config := outsideBoundaryConfig(t, `"boundary_arn": "`+opsBoundaryARN+`"`)
	_, stderr, _ := runValidate(t, "--plan-file", planPath, "--config", config)
	line := "      not allowed by the permissions boundary data.aws_iam_policy.ops_boundary\n"
	if !strings.Contains(stderr, line) {
		t.Errorf("text report has no line %q:\n%s", line, stderr)
	}
}

// boundary_arn is for a principal outside the plan, and it must be the ARN
// of a managed policy.
func TestOutsideBoundary_Validation(t *testing.T) {
	addressConfig := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task", "boundary_arn": "`+opsBoundaryARN+`"}},
		"needs": [{"sid": "ReadParams", "principal": "task", "actions": ["ssm:GetParameter"]}]
	}`)
	_, _, err := runValidate(t, "--plan-file", writePlan(t, change("aws_iam_role.task", `"name": "app-task"`)), "--config", addressConfig)
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "boundary_arn is for a principal outside the plan") {
		t.Errorf("address entry: want a usage error, got %v", err)
	}
	badConfig := outsideBoundaryConfig(t, `"boundary_arn": "arn:aws:iam::123456789012:role/ops"`)
	_, _, err = runValidate(t, "--plan-file", outsideBoundaryPlan(t), "--config", badConfig)
	if exitCode(err) != 2 || !strings.Contains(err.Error(), "is not the ARN of an IAM managed policy") {
		t.Errorf("bad arn: want a usage error, got %v", err)
	}
}

// Identity policies attached outside the plan (issue #219). A role or user in
// the plan is taken to hold every policy the plan lists, unless the config
// key policies_outside_plan says other stacks may attach more. Then a need no
// listed policy grants is an unknown source, covered by default and
// unverified with policy_unknown under --strict-resources, until the plan has
// the exclusive resources of every kind of policy.
func TestPoliciesOutsidePlan_InPlanRole(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task"`)
	logsPolicy := change("aws_iam_role_policy.task_logs", `"name": "logs", "role": "app-task", "policy": "`+policyText("Allow", "logs:PutLogEvents")+`"`)
	inlineExclusive := change("aws_iam_role_policies_exclusive.task", `"role_name": "app-task", "policy_names": ["logs"]`)
	managedExclusive := change("aws_iam_role_policy_attachments_exclusive.task", `"role_name": "app-task", "policy_arns": []`)
	needs := `{"sid": "WriteLogs", "principal": "task", "actions": ["logs:PutLogEvents"], "resources": ["arn:aws:logs:us-east-1:123456789012:log-group:app:*"]},
		{"sid": "ReadParams", "principal": "task", "actions": ["ssm:GetParameter"], "resources": ["arn:aws:ssm:us-east-1:123456789012:parameter/app/*"]}`
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task", "policies_outside_plan": true}},
		"needs": [`+needs+`]
	}`)
	// Without the key the plan lists every policy of the role: the need is
	// provably missing.
	plain := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task"}},
		"needs": [`+needs+`]
	}`)
	assertVerdicts(t, "without the key", strictVerdicts(t, writePlan(t, role, logsPolicy), plain), []string{"ReadParams ssm:GetParameter"})
	assertVerdicts(t, "with the key", strictVerdicts(t, writePlan(t, role, logsPolicy), config), []string{"ReadParams ssm:GetParameter unverified policy_unknown"})
	assertVerdicts(t, "with the key, default mode", verdicts(runOutsideJSON(t, "--plan-file", writePlan(t, role, logsPolicy), "--config", config)), nil)
	// One exclusive resource leaves the other kind open.
	assertVerdicts(t, "inline exclusive only", strictVerdicts(t, writePlan(t, role, logsPolicy, inlineExclusive), config), []string{"ReadParams ssm:GetParameter unverified policy_unknown"})
	// Both make the plan list every policy of the role.
	assertVerdicts(t, "both exclusives", strictVerdicts(t, writePlan(t, role, logsPolicy, inlineExclusive, managedExclusive), config), []string{"ReadParams ssm:GetParameter"})

	_, stderr, _ := runValidate(t, "--plan-file", writePlan(t, role, logsPolicy), "--config", config)
	line := `notice: aws_iam_role.task: the config says other stacks may attach inline and managed policies to the role; needs of "task" may be granted by them; an aws_iam_role_policies_exclusive and an aws_iam_role_policy_attachments_exclusive for the role make the plan list every policy of that kind`
	if !strings.Contains(stderr, line+"\n") {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
	_, stderr, _ = runValidate(t, "--plan-file", writePlan(t, role, logsPolicy, inlineExclusive, managedExclusive), "--config", config)
	if strings.Contains(stderr, "may be granted by them") {
		t.Errorf("with both exclusives: stderr has a notice for attached policies:\n%s", stderr)
	}
	// The json report gives complete false for the principal, and true with
	// both exclusives, as it does for a principal outside the plan.
	r := outsideReport(t, "--plan-file", writePlan(t, role, logsPolicy), "--config", config)
	if p := r.PolicySources[0]; p.Complete == nil || *p.Complete {
		t.Errorf("complete = %v, want false", p.Complete)
	}
	r = outsideReport(t, "--plan-file", writePlan(t, role, logsPolicy, inlineExclusive, managedExclusive), "--config", config)
	if p := r.PolicySources[0]; p.Complete == nil || !*p.Complete {
		t.Errorf("complete with both exclusives = %v, want true", p.Complete)
	}
}

// runOutsideJSON runs the validate command with --format json and returns the
// decoded report, failing the test on a usage error.
func runOutsideJSON(t *testing.T, args ...string) principalsJSON {
	t.Helper()
	r, err := runValidateJSON(t, args...)
	if err != nil && !errors.Is(err, errGapsFound) {
		t.Fatalf("run failed: %v", err)
	}
	return r
}

// A user in the plan with policies_outside_plan never completes: other
// stacks may add it to groups, and no resource lists every group of a user.
func TestPoliciesOutsidePlan_InPlanUser(t *testing.T) {
	user := change("aws_iam_user.ci", `"name": "ci", "arn": "arn:aws:iam::123456789012:user/ci"`)
	policies := []string{user,
		change("aws_iam_user_policy.ci_logs", `"name": "logs", "user": "ci", "policy": "`+policyText("Allow", "logs:PutLogEvents")+`"`),
		change("aws_iam_user_policies_exclusive.ci", `"user_name": "ci", "policy_names": ["logs"]`),
		change("aws_iam_user_policy_attachments_exclusive.ci", `"user_name": "ci", "policy_arns": []`)}
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"ci": {"address": "aws_iam_user.ci", "policies_outside_plan": true}},
		"needs": [{"sid": "ReadParams", "principal": "ci", "actions": ["ssm:GetParameter"], "resources": ["arn:aws:ssm:us-east-1:123456789012:parameter/app/*"]}]
	}`)
	assertVerdicts(t, "with both exclusives", strictVerdicts(t, writePlan(t, policies...), config), []string{"ReadParams ssm:GetParameter unverified policy_unknown"})
	r := outsideReport(t, "--plan-file", writePlan(t, policies...), "--config", config)
	if p := r.PolicySources[0]; p.Complete == nil || *p.Complete {
		t.Errorf("complete = %v, want false", p.Complete)
	}
	_, stderr, _ := runValidate(t, "--plan-file", writePlan(t, policies...), "--config", config)
	line := `notice: aws_iam_user.ci: the config says other stacks may add it to groups; needs of "ci" may be granted by them`
	if !strings.Contains(stderr, line+"\n") {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
}
