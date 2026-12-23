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

// A same-account resource policy outside the plan (issue #218). PermCheck
// reads the resource policies of Secrets Manager, S3, SQS, SNS and ECR only
// when the plan has them. By default the plan is assumed to list every
// policy, so a resource that the plan doesn't contain has no resource policy
// and the identity policies decide. With resource_policies_outside_plan on a
// principals entry, a need of the principal on a resource that the plan
// doesn't contain is an unknown source instead: covered by default, and
// unverified with policy_unknown under --strict-resources. A resource that
// the plan contains keeps the closed-world rule, and a data source that reads
// the policy gives its text, Denies included.
func TestResourcePolicyOutsidePlan_ConfigKey(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task"`)
	policy := change("aws_iam_role_policy.task", `"name": "logs", "role": "app-task", "policy": "`+policyTextMulti("Allow", []string{"logs:PutLogEvents", "s3:GetObject"}, []string{"*", "arn:aws:s3:::app-granted/*"})+`"`)
	bucket := change("aws_s3_bucket.app_data", `"bucket": "app-data"`)
	bucketACL := `{"address": "aws_s3_bucket_ownership_controls.app_data", "type": "aws_s3_bucket_ownership_controls", "name": "app_data",
		"change": {"actions": ["no-op"], "after": {"bucket": "app-data", "rule": [{"object_ownership": "BucketOwnerEnforced"}]}, "after_unknown": {}}}`
	needs := `{"sid": "PutLogs", "principal": "task", "actions": ["logs:PutLogEvents"], "resources": ["arn:aws:logs:us-east-1:123456789012:log-group:app:*"]},
		{"sid": "ReadObject", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]},
		{"sid": "ReadSecret", "principal": "task", "actions": ["secretsmanager:GetSecretValue"], "resources": ["arn:aws:secretsmanager:us-east-1:123456789012:secret:app-db-AbCdEf"]},
		{"sid": "ReadParams", "principal": "task", "actions": ["ssm:GetParameter"], "resources": ["arn:aws:ssm:us-east-1:123456789012:parameter/app/*"]},
		{"sid": "ListBuckets", "principal": "task", "actions": ["s3:ListAllMyBuckets"], "resources": ["*"]},
		{"sid": "AnySqs", "principal": "task", "actions": ["sqs:SendMessage"]},
		{"sid": "ReadGranted", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-granted/report.csv"]}`
	configWith := func(extra string) string {
		if extra != "" {
			extra = ", " + extra
		}
		return writeConfig(t, t.TempDir(), `{
			"principals": {"task": {"address": "aws_iam_role.task"`+extra+`}},
			"needs": [`+needs+`]
		}`)
	}
	config := configWith(`"resource_policies_outside_plan": true`)
	plain := configWith("")

	// Without the key, the plan is assumed to list every policy, and a need
	// that no policy grants is missing.
	assertVerdicts(t, "without the key", strictVerdicts(t, writePlan(t, role, policy), plain), []string{
		"ReadObject s3:GetObject",
		"ReadSecret secretsmanager:GetSecretValue",
		"ReadParams ssm:GetParameter",
		"ListBuckets s3:ListAllMyBuckets",
		"AnySqs sqs:SendMessage",
	})

	// With the key, the plan holds no S3 bucket and no secret: both needs are
	// unverified under --strict-resources, and the other needs keep their
	// verdicts: a need on "*" and a need without resources act on no
	// particular resource, and a service without resource policies has none.
	assertVerdicts(t, "no resource in the plan", strictVerdicts(t, writePlan(t, role, policy), config), []string{
		"ReadObject s3:GetObject unverified policy_unknown",
		"ReadSecret secretsmanager:GetSecretValue unverified policy_unknown",
		"ReadParams ssm:GetParameter",
		"ListBuckets s3:ListAllMyBuckets",
		"AnySqs sqs:SendMessage",
	})
	_, stderr, _ := runValidate(t, "--plan-file", writePlan(t, role, policy), "--config", config)
	if line := `notice: arn:aws:s3:::app-data/report.csv isn't in the plan, so the plan doesn't show its resource policy, which another stack may set; needs of "task" on it may be granted by that policy`; !strings.Contains(stderr, line+"\n") {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}

	// The plan has the bucket and no policy for it: the plan's bucket policy
	// is empty, and the need is missing. The bucket enforces bucket owner
	// ownership, so no object ACL applies (see TestS3ObjectACL).
	assertVerdicts(t, "bucket in the plan", strictVerdicts(t, writePlan(t, role, policy, bucket, bucketACL), config), []string{
		"ReadObject s3:GetObject",
		"ReadSecret secretsmanager:GetSecretValue unverified policy_unknown",
		"ReadParams ssm:GetParameter",
		"ListBuckets s3:ListAllMyBuckets",
		"AnySqs sqs:SendMessage",
	})

	// The json report lists the implicit source of each outside resource,
	// once per resource: the two S3 resources and the secret.
	r := outsideReport(t, "--plan-file", writePlan(t, role, policy), "--config", config, "--strict-resources")
	var outside []string
	for _, s := range r.PolicySources[0].Sources {
		if s.UnknownReason == "outside_plan" && s.Address == "" {
			outside = append(outside, s.Kind+" "+s.Text+" "+s.UnknownReason+" "+s.Link)
		}
	}
	assertVerdicts(t, "implicit sources", outside, []string{
		"resource unknown outside_plan yes",
		"resource unknown outside_plan yes",
		"resource unknown outside_plan yes",
	})
}

// planWithData writes a plan with the resource changes and the prior_state
// data sources given.
func planWithData(t *testing.T, resources, dataSources string) string {
	t.Helper()
	path := t.TempDir() + "/plan.json"
	if err := writeFile(path, `{
		"format_version": "1.2",
		"resource_changes": [`+resources+`],
		"prior_state": {"values": {"root_module": {"resources": [`+dataSources+`]}}}
	}`); err != nil {
		t.Fatal(err)
	}
	return path
}

// A data source supplies the resource policy of a resource that the plan
// doesn't contain: data "aws_s3_bucket_policy" for a bucket and
// data "aws_secretsmanager_secret" for a secret. Its policy grants and denies
// as a resource policy of the plan does, even without the config key.
func TestResourcePolicyOutsidePlan_DataSource(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task"`)
	taskARN := "arn:aws:iam::123456789012:role/app-task"
	// The identity policy denies nothing and grants s3:PutObject only.
	policy := change("aws_iam_role_policy.task", `"name": "logs", "role": "app-task", "policy": "`+policyText("Allow", "s3:PutObject")+`"`)
	escape := func(s string) string {
		raw, _ := json.Marshal(s)
		return string(raw[1 : len(raw)-1])
	}
	s3Data := func(policy string) string {
		return `{"address": "data.aws_s3_bucket_policy.app_data", "mode": "data", "type": "aws_s3_bucket_policy", "name": "app_data",
			"values": {"bucket": "app-data", "policy": "` + escape(policy) + `"}}`
	}
	secretData := func(policy string) string {
		return `{"address": "data.aws_secretsmanager_secret.app_db", "mode": "data", "type": "aws_secretsmanager_secret", "name": "app_db",
			"values": {"arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:app-db-AbCdEf", "policy": "` + escape(policy) + `"}}`
	}
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task"}},
		"needs": [
			{"sid": "ReadObject", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]},
			{"sid": "WriteObject", "principal": "task", "actions": ["s3:PutObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]},
			{"sid": "ReadSecret", "principal": "task", "actions": ["secretsmanager:GetSecretValue"], "resources": ["arn:aws:secretsmanager:us-east-1:123456789012:secret:app-db-AbCdEf"]}
		]
	}`)
	grantObject := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + taskARN + `"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::app-data/*"}]}`
	denyObject := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::app-data/*"}]}`
	grantSecret := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + taskARN + `"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`

	// The data sources grant the reads and deny the write.
	plan := planWithData(t,
		role+`,`+policy,
		s3Data(grantObject)+`,`+s3Data(denyObject)+`,`+secretData(grantSecret))
	assertVerdicts(t, "data source grants and denies", strictVerdicts(t, plan, config), []string{
		"WriteObject s3:PutObject",
	})
	assertVerdicts(t, "data source grants and denies, missing", missingVerdicts(t, plan, config), []string{
		"WriteObject s3:PutObject",
	})

	// A data source that reads the policy of another bucket decides nothing
	// about the need's bucket: without the config key the need is missing.
	otherPlan := planWithData(t, role+`,`+policy, strings.ReplaceAll(s3Data(grantObject), `"app-data"`, `"other-data"`))
	assertVerdicts(t, "data source of another bucket", strictVerdicts(t, otherPlan, config), []string{
		"ReadObject s3:GetObject",
		"ReadSecret secretsmanager:GetSecretValue",
	})

	// A deferred read leaves the policy text unknown: covered by default and
	// unverified with policy_unknown, with a notice.
	deferred := `{"address": "data.aws_s3_bucket_policy.app_data", "mode": "data", "type": "aws_s3_bucket_policy", "name": "app_data",
		"change": {"actions": ["read"], "after": {"bucket": "app-data"}, "after_unknown": {"policy": true}}}`
	deferredPlan := t.TempDir() + "/plan.json"
	if err := writeFile(deferredPlan, `{"format_version": "1.2", "resource_changes": [`+role+`,`+policy+`,`+deferred+`]}`); err != nil {
		t.Fatal(err)
	}
	assertVerdicts(t, "deferred read", strictVerdicts(t, deferredPlan, config), []string{
		"ReadObject s3:GetObject unverified policy_unknown",
		"ReadSecret secretsmanager:GetSecretValue",
	})
}

// missingVerdicts runs the validate command in the default mode and returns
// its findings.
func missingVerdicts(t *testing.T, planPath, config string) []string {
	t.Helper()
	r := runOutsideJSON(t, "--plan-file", planPath, "--config", config)
	return verdicts(r)
}

// policyTextMulti returns an escaped policy with one Allow or Deny statement
// per action on its resource.
func policyTextMulti(effect string, actions, resources []string) string {
	var stmts []string
	for i := range actions {
		stmts = append(stmts, `{\"Effect\":\"`+effect+`\",\"Action\":\"`+actions[i]+`\",\"Resource\":\"`+resources[i]+`\"}`)
	}
	return `{\"Version\":\"2012-10-17\",\"Statement\":[` + strings.Join(stmts, ",") + `]}`
}

// S3 object ACLs outside the plan (issue #224). PermCheck assumes that the
// bucket's account owns every object in it, as the bucket owner enforced
// setting of Object Ownership guarantees. A need on an object in a bucket
// without that setting may be granted or denied by the object's ACL, which
// the plan doesn't show: covered by default and unverified with
// policy_unknown under --strict-resources, with a notice.
func TestS3ObjectACL_BucketOwnerEnforced(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task"`)
	policy := change("aws_iam_role_policy.task", `"name": "logs", "role": "app-task", "policy": "`+policyTextMulti("Allow", []string{"s3:GetObject", "s3:ListBucket", "s3:GetObject"}, []string{"arn:aws:s3:::app-data/*", "arn:aws:s3:::app-data", "arn:aws:s3:::other-data/*"})+`"`)
	bucket := change("aws_s3_bucket.app_data", `"bucket": "app-data"`)
	otherBucket := change("aws_s3_bucket.other", `"bucket": "other-data"`)
	controls := func(ownership string) string {
		return `{"address": "aws_s3_bucket_ownership_controls.app_data", "type": "aws_s3_bucket_ownership_controls", "name": "app_data",
			"change": {"actions": ["create"], "after": {"bucket": "app-data", "rule": [{"object_ownership": "` + ownership + `"}]}, "after_unknown": {"id": true}}}`
	}
	computedControls := `{"address": "aws_s3_bucket_ownership_controls.app_data", "type": "aws_s3_bucket_ownership_controls", "name": "app_data",
		"change": {"actions": ["create"], "after": {"bucket": "app-data"}, "after_unknown": {"id": true, "rule": true}}}`
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task"}},
		"needs": [
			{"sid": "ReadObject", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]},
			{"sid": "ListBucket", "principal": "task", "actions": ["s3:ListBucket"], "resources": ["arn:aws:s3:::app-data"]},
			{"sid": "ReadOther", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::other-data/report.csv"]}
		]
	}`)

	// No ownership controls in the plan, and the object needs are unverified
	// under --strict-resources. The need on the bucket itself isn't on an
	// object, so it stays covered.
	assertVerdicts(t, "no controls", strictVerdicts(t, writePlan(t, role, policy, bucket), config), []string{
		"ReadObject s3:GetObject unverified policy_unknown",
	})
	_, stderr, _ := runValidate(t, "--plan-file", writePlan(t, role, policy, bucket), "--config", config)
	line := `notice: aws_s3_bucket.app_data: the bucket's object ownership isn't bucket owner enforced, so the ACL of arn:aws:s3:::app-data/report.csv, which the plan doesn't show, may grant or deny needs of "task" on it; set object_ownership to BucketOwnerEnforced in an aws_s3_bucket_ownership_controls for the bucket to check them`
	if !strings.Contains(stderr, line+"\n") {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
	// The default mode passes, with the notice.
	if _, _, err := runValidate(t, "--plan-file", writePlan(t, role, policy, bucket), "--config", config); err != nil {
		t.Errorf("default mode: want a pass, got %v", err)
	}

	// Bucket owner enforced makes the assumption true: covered, no notice.
	enforcedPlan := writePlan(t, role, policy, bucket, controls("BucketOwnerEnforced"))
	assertVerdicts(t, "bucket owner enforced", strictVerdicts(t, enforcedPlan, config), nil)
	_, stderr, _ = runValidate(t, "--plan-file", enforcedPlan, "--config", config)
	if strings.Contains(stderr, "object ownership") {
		t.Errorf("bucket owner enforced: stderr has a notice for the ACL:\n%s", stderr)
	}

	// Another setting, computed controls, controls for another bucket: the
	// assumption doesn't hold.
	for name, extra := range map[string]func() string{
		"object writer":          func() string { return controls("ObjectWriter") },
		"bucket owner preferred": func() string { return controls("BucketOwnerPreferred") },
		"computed controls":      func() string { return computedControls },
		"controls of another bucket": func() string {
			return strings.ReplaceAll(controls("BucketOwnerEnforced"), `"app-data"`, `"other-data"`)
		},
	} {
		plan := writePlan(t, role, policy, bucket, otherBucket, extra())
		want := []string{"ReadObject s3:GetObject unverified policy_unknown"}
		if name != "controls of another bucket" {
			want = append(want, "ReadOther s3:GetObject unverified policy_unknown")
		}
		assertVerdicts(t, name, strictVerdicts(t, plan, config), want)
	}

	// A need the identity policy denies explicitly, and an ACL enabled: a deny
	// stays missing.
	denyPolicy := change("aws_iam_role_policy.task_deny", `"role": "app-task", "policy": "`+policyText("Deny", "s3:GetObject")+`"`)
	assertVerdicts(t, "explicit deny", strictVerdicts(t, writePlan(t, role, policy, denyPolicy, bucket), config), []string{
		"ReadObject s3:GetObject",
		"ReadOther s3:GetObject",
	})

	// The json report names the source and the reason.
	r := outsideReport(t, "--plan-file", writePlan(t, role, policy, bucket), "--config", config, "--strict-resources")
	var acl []string
	for _, s := range r.PolicySources[0].Sources {
		if s.UnknownReason == "outside_plan" && s.Address == "aws_s3_bucket.app_data" {
			acl = append(acl, s.Address+" "+s.Kind+" "+s.Text+" "+s.UnknownReason)
		}
	}
	assertVerdicts(t, "acl source", acl, []string{"aws_s3_bucket.app_data resource unknown outside_plan"})
}

// KMS grants that the plan doesn't show (issue #224). With
// kms_grants_outside_plan on a principals entry, a need on a key may be
// granted by a grant that an AWS service or another stack creates, so a need
// the plan's policies don't grant is an unknown source, covered by default
// and unverified with policy_unknown under --strict-resources. A need the
// plan's policies grant stays covered.
func TestKMSGrantsOutsidePlan(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task"`)
	policy := change("aws_iam_role_policy.task", `"role": "app-task", "policy": "`+policyText("Allow", "kms:Decrypt")+`"`)
	key := "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	kmsKey := change("aws_kms_key.app", `"key_id": "1234abcd-12ab-34cd-56ef-1234567890ab", "arn": "`+key+`"`)
	needs := `{"sid": "Decrypt", "principal": "task", "actions": ["kms:Decrypt"], "resources": ["` + key + `"]},
		{"sid": "Encrypt", "principal": "task", "actions": ["kms:Encrypt"], "resources": ["` + key + `"]}`
	configWith := func(extra string) string {
		if extra != "" {
			extra = ", " + extra
		}
		return writeConfig(t, t.TempDir(), `{
			"principals": {"task": {"address": "aws_iam_role.task"`+extra+`}},
			"needs": [`+needs+`]
		}`)
	}
	plain := configWith("")
	config := configWith(`"kms_grants_outside_plan": true`)
	planPath := writePlan(t, role, policy, kmsKey)
	assertVerdicts(t, "without the key", strictVerdicts(t, planPath, plain), []string{"Encrypt kms:Encrypt"})
	assertVerdicts(t, "with the key", strictVerdicts(t, planPath, config), []string{"Encrypt kms:Encrypt unverified policy_unknown"})
	_, stderr, _ := runValidate(t, "--plan-file", planPath, "--config", config)
	line := `notice: KMS key ` + key + ` may have grants that the plan doesn't show; needs of "task" on it may be granted by them`
	if !strings.Contains(stderr, line+"\n") {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
	// The json report names the implicit source once for the key.
	r := outsideReport(t, "--plan-file", planPath, "--config", config, "--strict-resources")
	var grants []string
	for _, s := range r.PolicySources[0].Sources {
		if s.UnknownReason == "outside_plan" && s.Address == "" {
			grants = append(grants, s.Kind+" "+s.Text+" "+s.UnknownReason)
		}
	}
	assertVerdicts(t, "grant source", grants, []string{"resource unknown outside_plan"})
}

// A permissions boundary doesn't limit a resource policy grant to a session
// of the role. A resource policy outside the plan may hold such a grant, so a
// need on an outside resource that the boundary doesn't allow is covered by
// default and unverified under --strict-resources, not missing at the
// boundary.
func TestResourcePolicyOutsidePlan_BoundaryDoesNotLimitSessionGrant(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task", "permissions_boundary": "`+opsLogsOnlyPolicyARN+`"`)
	boundary := change("aws_iam_policy.ops_boundary", `"name": "ops-boundary", "arn": "`+opsLogsOnlyPolicyARN+`", "policy": "`+policyText("Allow", "logs:*")+`"`)
	policy := change("aws_iam_role_policy.task", `"role": "app-task", "policy": "`+policyText("Allow", "s3:GetObject")+`"`)
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task", "resource_policies_outside_plan": true}},
		"needs": [{"sid": "ReadObject", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::other-bucket/key"]}]
	}`)
	assertVerdicts(t, "with the boundary", strictVerdicts(t, writePlan(t, role, boundary, policy), config), []string{
		"ReadObject s3:GetObject unverified policy_unknown",
	})
}

// A deferred read of a policy data source whose bucket or secret the plan
// doesn't know may attach to any resource of its type: its source is an
// unknown source, and it may apply to the resource of the need.
func TestResourcePolicyOutsidePlan_DeferredUnknownTarget(t *testing.T) {
	role := change("aws_iam_role.task", `"name": "app-task", "arn": "arn:aws:iam::123456789012:role/app-task"`)
	policy := change("aws_iam_role_policy.task", `"role": "app-task", "policy": "`+policyText("Allow", "logs:PutLogEvents")+`"`)
	deferred := `{"address": "data.aws_s3_bucket_policy.app_data", "mode": "data", "type": "aws_s3_bucket_policy", "name": "app_data",
		"change": {"actions": ["read"], "after": {}, "after_unknown": {"bucket": true, "policy": true}}}`
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"address": "aws_iam_role.task"}},
		"needs": [{"sid": "ReadObject", "principal": "task", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]}]
	}`)
	planPath := t.TempDir() + "/plan.json"
	if err := writeFile(planPath, `{"format_version": "1.2", "resource_changes": [`+role+`,`+policy+`,`+deferred+`]}`); err != nil {
		t.Fatal(err)
	}
	assertVerdicts(t, "deferred unknown target", strictVerdicts(t, planPath, config), []string{
		"ReadObject s3:GetObject unverified policy_unknown",
	})
	r := outsideReport(t, "--plan-file", planPath, "--config", config, "--strict-resources")
	var found bool
	for _, s := range r.PolicySources[0].Sources {
		if s.Address == "data.aws_s3_bucket_policy.app_data" && s.Link == "maybe" {
			found = true
		}
	}
	if !found {
		t.Errorf("the deferred source doesn't carry a may link: %+v", r.PolicySources[0].Sources)
	}
}
