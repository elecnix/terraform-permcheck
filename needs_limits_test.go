package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The limit policy cases: a policy that can only remove permissions, given
// from the config or read from the plan, that every mapped need must also
// pass. The plan is testdata/principals/limits.json
// (testdata/principals/limits_capture.py writes it): the role worker holds
// an inline policy that allows s3:GetObject on app-data, sqs:SendMessage on
// app-jobs, logs:PutLogEvents on app, and iam:ListRoles on every resource.
const limitsPlan = "testdata/principals/limits.json"

// The needs of the limit cases.
const (
	limitReadData  = `"actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]`
	limitSendJobs  = `"actions": ["sqs:SendMessage"], "resources": ["arn:aws:sqs:us-east-1:123456789012:app-jobs"]`
	limitWriteLogs = `"actions": ["logs:PutLogEvents"], "resources": ["arn:aws:logs:us-east-1:123456789012:log-group:app:*"]`
	limitListRoles = `"actions": ["iam:ListRoles"], "resources": ["*"]`
	// listQueuesNeed asks for an action of a service RCPs apply to, on every
	// resource, which no RCP of an account covers.
	listQueuesNeed = `"actions": ["sqs:ListQueues"], "resources": ["*"]`
)

// limitFinding is one finding of a limit test.
type limitFinding struct {
	sid, action, unverified, limitKind, limitName string
}

// limitConfig writes a config for one mapped principal with extra keys on
// its entry, optional top-level keys, and the needs, each a sid and its need
// body.
func limitConfig(t *testing.T, label, entry, top string, needs ...[2]string) string {
	t.Helper()
	var list []string
	for _, n := range needs {
		list = append(list, `{"sid": "`+n[0]+`", "principal": "`+label+`", `+n[1]+`}`)
	}
	extra := ""
	if entry != "" {
		extra = ", " + entry
	}
	if top != "" {
		top = ", " + top
	}
	return writeConfig(t, t.TempDir(), `{
		"principals": {"`+label+`": {"address": "aws_iam_role.`+label+`"`+extra+`}},
		"needs": [`+strings.Join(list, ",")+`]`+top+`
	}`)
}

// writeLimitFile writes a policy document to a file under dir and returns
// its path.
func writeLimitFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0644); err != nil {
		t.Fatalf("write policy file: %v", err)
	}
	return p
}

// allowOnly is a policy document that allows the listed actions on every
// resource.
func allowOnly(actions ...string) string {
	quoted := make([]string, len(actions))
	for i, a := range actions {
		quoted[i] = `"` + a + `"`
	}
	return `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": [` + strings.Join(quoted, ", ") + `], "Resource": "*"}]}`
}

// allowOn is a policy document that allows action on resource.
func allowOn(action, resource string) string {
	return `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "` + action + `", "Resource": "` + resource + `"}]}`
}

// denyOn is a policy document that allows every action but denies action on
// resource.
func denyOn(action, resource string) string {
	return `{"Version": "2012-10-17", "Statement": [` +
		`{"Effect": "Allow", "Action": "*", "Resource": "*"},` +
		`{"Effect": "Deny", "Action": "` + action + `", "Resource": "` + resource + `"}]}`
}

// limitFindings runs the limits plan with the config in json format, in the
// default mode or under --strict-resources, and returns the findings and the
// report.
func limitFindings(t *testing.T, config string, strict bool) ([]limitFinding, principalsJSON, string) {
	t.Helper()
	args := []string{"--plan-file", limitsPlan, "--config", config, "--format", "json"}
	if strict {
		args = append(args, "--strict-resources")
	}
	stdout, stderr, err := runValidate(t, args...)
	if err != nil && !errors.Is(err, errGapsFound) {
		t.Fatalf("strict %v: %v\nstderr:\n%s", strict, err, stderr)
	}
	var out struct {
		Missing []struct {
			Need          string `json:"need"`
			MissingAction string `json:"missing_action"`
			Unverified    string `json:"unverified"`
			LimitKind     string `json:"limit_kind"`
			LimitName     string `json:"limit_name"`
		} `json:"missing"`
	}
	if jerr := json.Unmarshal([]byte(stdout), &out); jerr != nil {
		t.Fatalf("invalid JSON: %v\nstdout:\n%s", jerr, stdout)
	}
	var got []limitFinding
	for _, m := range out.Missing {
		got = append(got, limitFinding{m.Need, m.MissingAction, m.Unverified, m.LimitKind, m.LimitName})
	}
	var report principalsJSON
	if jerr := json.Unmarshal([]byte(stdout), &report); jerr != nil {
		t.Fatalf("invalid JSON: %v\nstdout:\n%s", jerr, stdout)
	}
	return got, report, stderr
}

// formatLimitFindings collapses findings to "sid action [unverified reason]
// [limit kind name]".
func formatLimitFindings(findings []limitFinding) []string {
	var out []string
	for _, f := range findings {
		s := f.sid + " " + f.action
		if f.unverified != "" {
			s += " unverified " + f.unverified
		}
		if f.limitKind != "" {
			s += " limit " + f.limitKind + " " + f.limitName
		}
		out = append(out, s)
	}
	return out
}

// checkLimitCase checks the findings of one config in both modes.
func checkLimitCase(t *testing.T, config string, want, wantStrict []string) []limitFinding {
	t.Helper()
	got, _, _ := limitFindings(t, config, false)
	if s := strings.Join(formatLimitFindings(got), "\n"); s != strings.Join(want, "\n") {
		t.Errorf("default findings =\n%s\nwant\n%s", s, strings.Join(want, "\n"))
	}
	gotStrict, _, _ := limitFindings(t, config, true)
	if s := strings.Join(formatLimitFindings(gotStrict), "\n"); s != strings.Join(wantStrict, "\n") {
		t.Errorf("strict findings =\n%s\nwant\n%s", s, strings.Join(wantStrict, "\n"))
	}
	return got
}

// A service control policy applies to the principal whatever resource policy
// grants the request: the enforcement code checks the SCPs before
// resource-based policies, and denies when they hold no Allow
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// The identity policy allows s3:GetObject and logs:PutLogEvents, and the SCP
// allows logs:PutLogEvents only, so ReadData is missing and WriteLogs is
// covered. The finding names the file that denies it.
func TestSCP_LimitMakesNeedMissing(t *testing.T) {
	dir := t.TempDir()
	scp := writeLimitFile(t, dir, "logs-only.json", allowOnly("logs:PutLogEvents"))
	config := limitConfig(t, "worker", `"scp_files": ["`+scp+`"]`, "",
		[2]string{"ReadData", limitReadData}, [2]string{"WriteLogs", limitWriteLogs})
	checkLimitCase(t, config,
		[]string{"ReadData s3:GetObject limit scp " + scp},
		[]string{"ReadData s3:GetObject limit scp " + scp})

	// The text report names the document that caused the finding.
	_, text, err := runValidate(t, "--plan-file", limitsPlan, "--config", config)
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("text: want errGapsFound, got %v", err)
	}
	if line := "      not allowed by the service control policy " + scp + "\n"; !strings.Contains(text, line) {
		t.Errorf("text report has no line %q:\n%s", line, text)
	}
	if strings.Contains(text, "granted only on") {
		t.Errorf("text report lists the resources the identity policy grants, which cover the need:\n%s", text)
	}
	stdout, _, _ := runValidate(t, "--plan-file", limitsPlan, "--config", config, "--format", "github-annotations")
	if note := "; not allowed by the service control policy " + scp; !strings.Contains(stdout, note) {
		t.Errorf("annotations have no %q:\n%s", note, stdout)
	}
}

// Several SCP documents apply, and the need must pass each one.
func TestSCP_EveryDocumentMustAllow(t *testing.T) {
	dir := t.TempDir()
	s3 := writeLimitFile(t, dir, "s3.json", allowOnly("s3:GetObject", "sqs:SendMessage", "logs:PutLogEvents"))
	sqs := writeLimitFile(t, dir, "sqs.json", allowOnly("s3:GetObject", "logs:PutLogEvents"))
	config := limitConfig(t, "worker", `"scp_files": ["`+s3+`", "`+sqs+`"]`, "",
		[2]string{"ReadData", limitReadData}, [2]string{"SendJobs", limitSendJobs}, [2]string{"WriteLogs", limitWriteLogs})
	checkLimitCase(t, config,
		[]string{"SendJobs sqs:SendMessage limit scp " + sqs},
		[]string{"SendJobs sqs:SendMessage limit scp " + sqs})
}

// A condition on an SCP statement that the tool cannot evaluate means the
// statement may apply: it counts as allowing, and strict mode reports the
// need unverified, never missing.
func TestSCP_UnknownConditionIsUnverified(t *testing.T) {
	dir := t.TempDir()
	scp := writeLimitFile(t, dir, "tagged.json", `{"Version": "2012-10-17", "Statement": [
		{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
		 "Condition": {"StringEquals": {"aws:PrincipalTag/team": "app"}}}]}`)
	config := limitConfig(t, "worker", `"scp_files": ["`+scp+`"]`, "", [2]string{"ReadData", limitReadData})
	checkLimitCase(t, config, nil, []string{"ReadData s3:GetObject unverified condition"})
}

// An SCP that does not allow s3:GetObject denies the need even when the
// resource policy grants the session ARN directly: the session exception of
// a permissions boundary and a session policy does not reach an SCP, which
// the enforcement code checks before resource-based policies.
func TestSCP_LimitsGrantToSession(t *testing.T) {
	dir := t.TempDir()
	scp := writeLimitFile(t, dir, "s3-deny.json", denyOn("s3:GetObject", "arn:aws:s3:::app-shared/*"))
	config := limitConfig(t, "session_reader", `"scp_files": ["`+scp+`"]`, "", [2]string{"ReadShared", readShared})
	checkLimitCase(t, config,
		[]string{"ReadShared s3:GetObject limit scp " + scp},
		[]string{"ReadShared s3:GetObject limit scp " + scp})
}

// A resource control policy limits requests on the resources it covers. The
// config keys each RCP by the account or the ARN pattern of the resources it
// covers. The worker's policy allows sqs:SendMessage on app-jobs; the RCP
// covers that queue and allows logs only, so the need is missing and the
// finding names the RCP file.
func TestRCP_LimitOnMatchingResource(t *testing.T) {
	dir := t.TempDir()
	rcp := writeLimitFile(t, dir, "rcp.json", allowOnly("logs:PutLogEvents"))
	byARN := limitConfig(t, "worker", "", `"resource_control_policies": {"arn:aws:sqs:us-east-1:123456789012:*": ["`+rcp+`"]}`,
		[2]string{"SendJobs", limitSendJobs}, [2]string{"WriteLogs", limitWriteLogs}, [2]string{"ReadData", limitReadData})
	want := []limitFinding{{"SendJobs", "sqs:SendMessage", "", "rcp", rcp}}
	if got, _, _ := limitFindings(t, byARN, false); strings.Join(formatLimitFindings(got), "\n") != strings.Join(formatLimitFindings(want), "\n") {
		t.Errorf("by ARN pattern: findings =\n%s\nwant\n%s", strings.Join(formatLimitFindings(got), "\n"), strings.Join(formatLimitFindings(want), "\n"))
	}
	byAccount := limitConfig(t, "worker", "", `"resource_control_policies": {"123456789012": ["`+rcp+`"]}`,
		[2]string{"SendJobs", limitSendJobs}, [2]string{"WriteLogs", limitWriteLogs}, [2]string{"ReadData", limitReadData})
	if got, _, _ := limitFindings(t, byAccount, false); strings.Join(formatLimitFindings(got), "\n") != strings.Join(formatLimitFindings(want), "\n") {
		t.Errorf("by account: findings =\n%s\nwant\n%s", strings.Join(formatLimitFindings(got), "\n"), strings.Join(formatLimitFindings(want), "\n"))
	}
	// The text report names the RCP the finding comes from.
	_, text, _ := runValidate(t, "--plan-file", limitsPlan, "--config", byARN)
	if line := "      not allowed by the resource control policy " + rcp + "\n"; !strings.Contains(text, line) {
		t.Errorf("text report has no line %q:\n%s", line, text)
	}
}

// An RCP whose key names another account, or a resource of another ARN,
// doesn't cover the need. An RCP that allows the need changes nothing.
func TestRCP_OnlyMatchingResourcesAndAllowedUnchanged(t *testing.T) {
	dir := t.TempDir()
	rcp := writeLimitFile(t, dir, "rcp.json", allowOnly("logs:PutLogEvents"))
	otherAccount := limitConfig(t, "worker", "", `"resource_control_policies": {"999999999999": ["`+rcp+`"]}`,
		[2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, otherAccount, nil, nil)
	otherARN := limitConfig(t, "worker", "", `"resource_control_policies": {"arn:aws:sqs:us-east-1:123456789012:other-queue": ["`+rcp+`"]}`,
		[2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, otherARN, nil, nil)
	allows := writeLimitFile(t, dir, "allows.json", allowOnly("sqs:SendMessage"))
	allowed := limitConfig(t, "worker", "", `"resource_control_policies": {"123456789012": ["`+allows+`"]}`,
		[2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, allowed, nil, nil)
}

// RCPs apply to the services that support them only, and to a need on a
// resource that names an account or ARN: a need on "*" acts on no
// particular resource, and an S3 ARN has no account field.
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)
func TestRCP_ServiceListAndUnscopedNeeds(t *testing.T) {
	dir := t.TempDir()
	rcp := writeLimitFile(t, dir, "rcp.json", allowOnly("s3:GetObject"))
	// IAM is not a service RCPs apply to, so the RCP doesn't limit iam:ListRoles.
	iam := limitConfig(t, "worker", "", `"resource_control_policies": {"123456789012": ["`+rcp+`"]}`,
		[2]string{"ListRoles", limitListRoles})
	checkLimitCase(t, iam, nil, nil)
	// The need on "*" acts on no resource of the account, so no RCP applies.
	star := limitConfig(t, "worker", "", `"resource_control_policies": {"123456789012": ["`+rcp+`"]}`,
		[2]string{"ListQueues", listQueuesNeed})
	checkLimitCase(t, star, nil, nil)
	// A need on an S3 bucket ARN names a resource whose account the plan
	// doesn't know, because the ARN has no account field. An RCP keyed by an
	// account may cover it: covered by default, unverified resource_scope
	// under --strict-resources.
	unknownAccount := limitConfig(t, "worker", "", `"resource_control_policies": {"123456789012": ["`+rcp+`"]}`,
		[2]string{"ReadData", limitReadData})
	checkLimitCase(t, unknownAccount, nil, []string{"ReadData s3:GetObject unverified resource_scope"})
}

// An RCP key that is an ARN pattern with a cross-segment wildcard does not
// decide whether it covers the need. The need is covered by default and
// unverified with the reason resource_scope under --strict-resources, since a
// Missing verdict must stay provable.
func TestRCP_UndecidablePatternIsUnverified(t *testing.T) {
	dir := t.TempDir()
	rcp := writeLimitFile(t, dir, "rcp.json", allowOnly("logs:PutLogEvents"))
	config := limitConfig(t, "worker", "", `"resource_control_policies": {"arn:aws:*": ["`+rcp+`"]}`,
		[2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, config, nil, []string{"SendJobs sqs:SendMessage unverified resource_scope"})
}

// A session policy limits the permissions that the identity policies and a
// resource policy for the role's ARN grant
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session).
// The session policy allows s3:GetObject only, so SendJobs and WriteLogs are
// missing, and each finding names the file.
func TestSessionPolicy_FileLimitsNeeds(t *testing.T) {
	dir := t.TempDir()
	sp := writeLimitFile(t, dir, "session.json", allowOnly("s3:GetObject"))
	config := limitConfig(t, "worker", `"session_policy_files": ["`+sp+`"]`, "",
		[2]string{"ReadData", limitReadData}, [2]string{"SendJobs", limitSendJobs}, [2]string{"WriteLogs", limitWriteLogs})
	checkLimitCase(t, config,
		[]string{"SendJobs sqs:SendMessage limit session_policy " + sp, "WriteLogs logs:PutLogEvents limit session_policy " + sp},
		[]string{"SendJobs sqs:SendMessage limit session_policy " + sp, "WriteLogs logs:PutLogEvents limit session_policy " + sp})
	_, text, _ := runValidate(t, "--plan-file", limitsPlan, "--config", config)
	if line := "      not allowed by the session policy " + sp + "\n"; !strings.Contains(text, line) {
		t.Errorf("text report has no line %q:\n%s", line, text)
	}
}

// A session policy given as managed policy ARNs takes its text from the
// plan: aws_iam_policy.session_s3 allows s3:GetObject only, so SendJobs is
// missing and the finding names the policy resource.
func TestSessionPolicy_ManagedARNFromPlan(t *testing.T) {
	config := limitConfig(t, "worker",
		`"session_policy_arns": ["arn:aws:iam::123456789012:policy/app-session-s3"]`, "",
		[2]string{"ReadData", limitReadData}, [2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, config,
		[]string{"SendJobs sqs:SendMessage limit session_policy aws_iam_policy.session_s3"},
		[]string{"SendJobs sqs:SendMessage limit session_policy aws_iam_policy.session_s3"})
}

// A session policy ARN whose text the plan doesn't hold may limit the need
// but can't prove a gap: covered by default, unverified with the reason
// policy_unknown under --strict-resources, with a notice that gives the fix.
func TestSessionPolicy_UnknownText(t *testing.T) {
	outer := limitConfig(t, "worker",
		`"session_policy_arns": ["arn:aws:iam::123456789012:policy/outside-plan"]`, "",
		[2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, outer, nil, []string{"SendJobs sqs:SendMessage unverified policy_unknown"})
	_, stderr, _ := runValidate(t, "--plan-file", limitsPlan, "--config", outer)
	line := `notice: arn:aws:iam::123456789012:policy/outside-plan: arn:aws:iam::123456789012:policy/outside-plan is a managed policy that the plan doesn't contain; needs of "worker" may be limited by it; a data "aws_iam_policy" block with this arn gives PermCheck its text` + "\n"
	if !strings.Contains(stderr, line) {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
	computed := limitConfig(t, "worker",
		`"session_policy_arns": ["arn:aws:iam::123456789012:policy/app-session-computed"]`, "",
		[2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, computed, nil, []string{"SendJobs sqs:SendMessage unverified policy_unknown"})
	_, stderr, _ = runValidate(t, "--plan-file", limitsPlan, "--config", computed)
	line = `notice: aws_iam_policy.session_computed: the text of aws_iam_policy.session_computed is known only after apply; needs of "worker" may be limited by it` + "\n"
	if !strings.Contains(stderr, line) {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
}

// A session policy doesn't limit a resource policy statement that grants the
// session ARN directly: "the resource-based policy permissions are not
// limited by the session policy"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session).
// The boundary case session_reader has an empty identity policy, and the
// bucket policy grants the session ARN. A session policy that allows nothing
// the need asks for doesn't deny it.
func TestSessionPolicy_DoesNotLimitGrantToSession(t *testing.T) {
	dir := t.TempDir()
	sp := writeLimitFile(t, dir, "logs-only.json", allowOnly("logs:PutLogEvents"))
	config := limitConfig(t, "session_reader", `"session_policy_files": ["`+sp+`"]`, "", [2]string{"ReadShared", readShared})
	checkLimitCase(t, config, nil, []string{"ReadShared s3:GetObject unverified condition"})
}

// A resource policy grant to a session ARN is not limited by a session
// policy, whether or not the principal has a permissions boundary. The worker
// role has no permissions boundary, and the bucket policy of app-worker-session
// grants a session of it. The session policy allows logs only and doesn't deny
// the need: covered by default, unverified with the reason condition under
// --strict-resources, as for a session grant to a role without a session
// policy.
func TestSessionPolicy_DoesNotLimitSessionGrantWithoutBoundary(t *testing.T) {
	dir := t.TempDir()
	sp := writeLimitFile(t, dir, "logs-only.json", allowOnly("logs:PutLogEvents"))
	readWorkerSession := `"actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-worker-session/report.csv"]`
	withSP := limitConfig(t, "worker", `"session_policy_files": ["`+sp+`"]`, "", [2]string{"ReadSession", readWorkerSession})
	checkLimitCase(t, withSP, nil, []string{"ReadSession s3:GetObject unverified condition"})
	noSP := limitConfig(t, "worker", "", "", [2]string{"ReadSession", readWorkerSession})
	checkLimitCase(t, noSP, nil, []string{"ReadSession s3:GetObject unverified condition"})
}

// A need that an SCP or another limit already makes missing stays missing
// when a session policy is also configured, even when a resource policy
// grants the session ARN: the session policy's beyond-boundary rule doesn't
// reach the other limits. The SCP allows logs only, the shared bucket policy
// grants the session ARN of session_reader, and the session policy allows
// logs only. The finding names the SCP.
func TestSessionPolicy_KeepsEarlierLimitVerdict(t *testing.T) {
	dir := t.TempDir()
	scp := writeLimitFile(t, dir, "scp-logs.json", allowOnly("logs:PutLogEvents"))
	sp := writeLimitFile(t, dir, "session-logs.json", allowOnly("logs:PutLogEvents"))
	withSP := limitConfig(t, "session_reader",
		`"scp_files": ["`+scp+`"], "session_policy_files": ["`+sp+`"]`, "", [2]string{"ReadShared", readShared})
	checkLimitCase(t, withSP,
		[]string{"ReadShared s3:GetObject limit scp " + scp},
		[]string{"ReadShared s3:GetObject limit scp " + scp})
}

// An explicit Deny in the permissions boundary still denies a need that a
// resource policy grants to a session ARN, whatever the session policy
// allows. The worker_denied role's boundary denies s3:GetObject on
// app-worker-denied-session, and the bucket policy grants a session of the
// role. The finding names the boundary.
func TestSessionPolicy_BoundaryDenyStillDenies(t *testing.T) {
	dir := t.TempDir()
	sp := writeLimitFile(t, dir, "logs-only.json", allowOnly("logs:PutLogEvents"))
	readDenied := `"actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-worker-denied-session/report.csv"]`
	config := limitConfig(t, "worker_denied", `"session_policy_files": ["`+sp+`"]`, "", [2]string{"ReadDenied", readDenied})
	got, _, _ := limitFindings(t, config, false)
	if s := strings.Join(formatLimitFindings(got), "\n"); s != "ReadDenied s3:GetObject" {
		t.Errorf("default findings = %q, want the need missing", s)
	}
	stdout, _, _ := runValidate(t, "--plan-file", limitsPlan, "--config", config, "--format", "json")
	if !strings.Contains(stdout, `"boundary": "aws_iam_policy.deny_worker_session"`) {
		t.Errorf("finding doesn't name the boundary:\n%s", stdout)
	}
}

// The session policy is a boundary like the permissions boundary, so an
// explicit Deny in it denies the need, and it limits a grant to the role's
// ARN.
func TestSessionPolicy_DenyAndRoleARN(t *testing.T) {
	dir := t.TempDir()
	sp := writeLimitFile(t, dir, "deny-s3.json", denyOn("s3:GetObject", "arn:aws:s3:::app-data/*"))
	config := limitConfig(t, "worker", `"session_policy_files": ["`+sp+`"]`, "", [2]string{"ReadData", limitReadData})
	checkLimitCase(t, config,
		[]string{"ReadData s3:GetObject limit session_policy " + sp},
		[]string{"ReadData s3:GetObject limit session_policy " + sp})
	// The bucket policy of app-worker-data grants the worker role's ARN,
	// which a session policy limits as a boundary does. Without a session
	// policy the grant covers the need.
	roleSP := writeLimitFile(t, dir, "logs-only.json", allowOnly("logs:PutLogEvents"))
	readWorkerData := `"actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-worker-data/report.csv"]`
	plainReader := limitConfig(t, "worker", "", "", [2]string{"ReadWorkerData", readWorkerData})
	checkLimitCase(t, plainReader, nil, nil)
	reader := limitConfig(t, "worker", `"session_policy_files": ["`+roleSP+`"]`, "", [2]string{"ReadWorkerData", readWorkerData})
	checkLimitCase(t, reader,
		[]string{"ReadWorkerData s3:GetObject limit session_policy " + roleSP},
		[]string{"ReadWorkerData s3:GetObject limit session_policy " + roleSP})
}

// A VPC endpoint policy limits the requests of its service that go through
// the endpoint
// (https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html).
// The sqs endpoint's policy allows sqs:ReceiveMessage only, so SendJobs is
// missing and the finding names the endpoint. A need of another service
// doesn't go through that endpoint.
func TestVPCEndpoint_LimitForItsService(t *testing.T) {
	config := limitConfig(t, "worker", `"vpc_endpoints": ["aws_vpc_endpoint.sqs"]`, "",
		[2]string{"SendJobs", limitSendJobs}, [2]string{"ReadData", limitReadData}, [2]string{"WriteLogs", limitWriteLogs})
	checkLimitCase(t, config,
		[]string{"SendJobs sqs:SendMessage limit vpc_endpoint_policy aws_vpc_endpoint.sqs"},
		[]string{"SendJobs sqs:SendMessage limit vpc_endpoint_policy aws_vpc_endpoint.sqs"})
	_, text, _ := runValidate(t, "--plan-file", limitsPlan, "--config", config)
	if line := "      not allowed by the policy of VPC endpoint aws_vpc_endpoint.sqs\n"; !strings.Contains(text, line) {
		t.Errorf("text report has no line %q:\n%s", line, text)
	}
}

// An endpoint of a dotted service name covers the needs of its action
// service prefix: the ECR Docker endpoint, com.amazonaws.us-east-1.ecr.dkr,
// limits ecr actions. An endpoint for an endpoint service of another
// provider, com.amazonaws.vpce.<region>.<id>, has no endpoint policy effect.
func TestVPCEndpoint_ServiceNames(t *testing.T) {
	ecr := limitConfig(t, "worker", `"vpc_endpoints": ["aws_vpc_endpoint.ecr_dkr"]`, "",
		[2]string{"EcrAuth", `"actions": ["ecr:GetAuthorizationToken"], "resources": ["*"]`})
	checkLimitCase(t, ecr,
		[]string{"EcrAuth ecr:GetAuthorizationToken limit vpc_endpoint_policy aws_vpc_endpoint.ecr_dkr"},
		[]string{"EcrAuth ecr:GetAuthorizationToken limit vpc_endpoint_policy aws_vpc_endpoint.ecr_dkr"})
	gwlb := limitConfig(t, "worker", `"vpc_endpoints": ["aws_vpc_endpoint.gwlb"]`, "",
		[2]string{"ReadData", limitReadData})
	checkLimitCase(t, gwlb, nil, nil)
}

// An endpoint policy whose text is known only after apply may limit the
// need: covered by default, unverified with policy_unknown under strict. An
// endpoint without a configured policy has AWS's default policy, which
// allows full access, so it limits nothing.
func TestVPCEndpoint_ComputedAndDefaultPolicy(t *testing.T) {
	computed := limitConfig(t, "worker", `"vpc_endpoints": ["aws_vpc_endpoint.logs_computed"]`, "",
		[2]string{"WriteLogs", limitWriteLogs})
	checkLimitCase(t, computed, nil, []string{"WriteLogs logs:PutLogEvents unverified policy_unknown"})
	_, stderr, _ := runValidate(t, "--plan-file", limitsPlan, "--config", computed)
	line := `notice: aws_vpc_endpoint.logs_computed: the text of aws_vpc_endpoint.logs_computed is known only after apply; needs of "worker" may be limited by it` + "\n"
	if !strings.Contains(stderr, line) {
		t.Errorf("stderr has no line %q:\n%s", line, stderr)
	}
	def := limitConfig(t, "worker", `"vpc_endpoints": ["aws_vpc_endpoint.s3_default"]`, "",
		[2]string{"ReadData", limitReadData})
	checkLimitCase(t, def, nil, nil)
	findings, _, stderr := limitFindings(t, def, false)
	if len(findings) != 0 {
		t.Errorf("default endpoint policy: findings = %v", findings)
	}
	if strings.Contains(stderr, "aws_vpc_endpoint.s3_default") {
		t.Errorf("default endpoint policy: stderr = %s", stderr)
	}
}

// An endpoint policy statement with a Principal that doesn't match the
// principal's ARN doesn't allow it. A Deny statement in the endpoint policy
// denies it.
func TestVPCEndpoint_PrincipalAndDeny(t *testing.T) {
	other := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "*", "Resource": "*"}]}`
	// An endpoint policy is an attribute of the aws_vpc_endpoint resource of
	// the plan, so the test uses a plan of its own.
	plan := writeEndpointPlan(t, other, "")
	config := writeConfig(t, t.TempDir(), `{
		"principals": {"worker": {"address": "aws_iam_role.worker", "vpc_endpoints": ["aws_vpc_endpoint.self"]}},
		"needs": [{"sid": "SendJobs", "principal": "worker", `+limitSendJobs+`}]
	}`)
	stdout, _, err := runValidate(t, "--plan-file", plan, "--config", config, "--format", "json")
	if !errors.Is(err, errGapsFound) {
		t.Fatalf("want errGapsFound, got %v\nstdout:\n%s", err, stdout)
	}
	if !strings.Contains(stdout, `"limit_kind": "vpc_endpoint_policy"`) {
		t.Errorf("finding doesn't name the endpoint policy:\n%s", stdout)
	}
	denyPlan := writeEndpointPlan(t, "", `{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*"}]}`)
	config = writeConfig(t, t.TempDir(), `{
		"principals": {"worker": {"address": "aws_iam_role.worker", "vpc_endpoints": ["aws_vpc_endpoint.self"]}},
		"needs": [{"sid": "SendJobs", "principal": "worker", `+limitSendJobs+`}]
	}`)
	if _, _, err := runValidate(t, "--plan-file", denyPlan, "--config", config, "--format", "json"); !errors.Is(err, errGapsFound) {
		t.Fatalf("deny: want errGapsFound, got %v", err)
	}
}

// writeEndpointPlan writes a plan with the worker role and one
// aws_vpc_endpoint.self whose policy is allow (when set) or deny (when set),
// and returns its path.
func writeEndpointPlan(t *testing.T, allow, deny string) string {
	t.Helper()
	policy := allow
	if policy == "" {
		policy = deny
	}
	quoted, _ := json.Marshal(policy)
	body := `{"format_version": "1.2", "resource_changes": [
		{"address": "aws_iam_role.worker", "mode": "managed", "type": "aws_iam_role", "name": "worker",
		 "change": {"actions": ["no-op"], "after": {
			"name": "app-worker", "arn": "arn:aws:iam::123456789012:role/app-worker", "id": "app-worker",
			"assume_role_policy": "{}", "inline_policy": [], "managed_policy_arns": []}, "after_unknown": {}}},
		{"address": "aws_iam_role_policy.worker", "mode": "managed", "type": "aws_iam_role_policy", "name": "worker",
		 "change": {"actions": ["no-op"], "after": {"name": "worker", "role": "app-worker", "id": "w",
			"policy": ` + string(quotedPolicy(t, allowOnly("sqs:SendMessage", "s3:GetObject"))) + `}, "after_unknown": {}}},
		{"address": "aws_vpc_endpoint.self", "mode": "managed", "type": "aws_vpc_endpoint", "name": "self",
		 "change": {"actions": ["no-op"], "after": {"service_name": "com.amazonaws.us-east-1.sqs", "id": "vpce-0",
			"policy": ` + string(quoted) + `}, "after_unknown": {}}}
	]}`
	p := filepath.Join(t.TempDir(), "endpoint.json")
	if err := os.WriteFile(p, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

// quotedPolicy returns a policy document as a JSON string.
func quotedPolicy(t *testing.T, text string) []byte {
	t.Helper()
	b, err := json.Marshal(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A kind that the config supplies leaves not_evaluated, and its documents
// appear in the policy_sources of the principal with their own kind. A kind
// the config doesn't supply stays in not_evaluated as before.
func TestLimits_ReportNotEvaluatedAndSources(t *testing.T) {
	dir := t.TempDir()
	scp := writeLimitFile(t, dir, "scp.json", allowOnly("s3:GetObject", "sqs:SendMessage", "logs:PutLogEvents"))
	sp := writeLimitFile(t, dir, "session.json", allowOnly("s3:GetObject", "sqs:SendMessage", "logs:PutLogEvents"))
	rcp := writeLimitFile(t, dir, "rcp.json", allowOnly("s3:GetObject", "sqs:SendMessage", "logs:PutLogEvents"))
	config := limitConfig(t, "worker",
		`"scp_files": ["`+scp+`"], "session_policy_files": ["`+sp+`"], "vpc_endpoints": ["aws_vpc_endpoint.sqs"]`,
		`"resource_control_policies": {"123456789012": ["`+rcp+`"]}`,
		[2]string{"ReadData", limitReadData})
	_, r, _ := limitFindings(t, config, false)
	// Every kind is supplied, so not_evaluated is absent.
	stdout, _, _ := runValidate(t, "--plan-file", limitsPlan, "--config", config, "--format", "json")
	if strings.Contains(stdout, "not_evaluated") {
		t.Errorf("not_evaluated is present when the config supplies every kind:\n%s", stdout)
	}
	var kinds []string
	for _, p := range r.PolicySources {
		for _, s := range p.Sources {
			kinds = append(kinds, s.Kind+" "+s.Address)
		}
	}
	want := []string{
		"identity aws_iam_role_policy.worker",
		"scp " + scp,
		"session_policy " + sp,
		"vpc_endpoint_policy aws_vpc_endpoint.sqs",
		"rcp " + rcp,
	}
	if strings.Join(kinds, "\n") != strings.Join(want, "\n") {
		t.Errorf("sources =\n%s\nwant\n%s", strings.Join(kinds, "\n"), strings.Join(want, "\n"))
	}

	// With one kind supplied, the other three stay in not_evaluated.
	onlySCP := limitConfig(t, "worker", `"scp_files": ["`+scp+`"]`, "", [2]string{"ReadData", limitReadData})
	_, _, _ = limitFindings(t, onlySCP, false)
	stdout, _, _ = runValidate(t, "--plan-file", limitsPlan, "--config", onlySCP, "--format", "json")
	var out struct {
		NotEvaluated []string `json:"not_evaluated"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(out.NotEvaluated, ","), "rcp,session_policy,vpc_endpoint_policy"; got != want {
		t.Errorf("not_evaluated = %s, want %s", got, want)
	}

	// A config without any limit key keeps the full list, and the limits
	// change no verdict.
	none := limitConfig(t, "worker", "", "",
		[2]string{"ReadData", limitReadData}, [2]string{"SendJobs", limitSendJobs})
	checkLimitCase(t, none, nil, nil)
}

// A config key that names a missing file, a policy document that doesn't
// parse, an endpoint that the plan doesn't contain or that isn't an
// aws_vpc_endpoint, and an invalid key of the new config keys are errors
// (exit code 2), so a limit the check can't read never passes as allowing.
func TestLimits_Errors(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"missing scp file": `{"principals": {"worker": {"address": "aws_iam_role.worker", "scp_files": ["` + filepath.Join(dir, "absent.json") + `"]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
		"missing session file": `{"principals": {"worker": {"address": "aws_iam_role.worker", "session_policy_files": ["` + filepath.Join(dir, "absent.json") + `"]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
		"bad scp document": `{"principals": {"worker": {"address": "aws_iam_role.worker", "scp_files": ["` + writeLimitFile(t, dir, "bad.json", "{not json") + `"]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
		"bad session ARN": `{"principals": {"worker": {"address": "aws_iam_role.worker", "session_policy_arns": ["arn:aws:s3:::app-data/*"]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
		"empty session ARN": `{"principals": {"worker": {"address": "aws_iam_role.worker", "session_policy_arns": [""]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
		"endpoint type": `{"principals": {"worker": {"address": "aws_iam_role.worker", "vpc_endpoints": ["aws_iam_role.worker"]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
		"endpoint not in plan": `{"principals": {"worker": {"address": "aws_iam_role.worker", "vpc_endpoints": ["aws_vpc_endpoint.absent"]}},
			"needs": [{"sid": "S", "principal": "worker", ` + limitReadData + `}]}`,
	} {
		config := writeConfig(t, t.TempDir(), body)
		_, _, err := runValidate(t, "--plan-file", limitsPlan, "--config", config)
		if err == nil || errors.Is(err, errGapsFound) {
			t.Errorf("%s: want a config or input error, got %v", name, err)
		}
	}
	// A policy file that a resource control policy key names is read the
	// same way.
	rcpConfig := limitConfig(t, "worker", "", `"resource_control_policies": {"123456789012": ["`+filepath.Join(dir, "absent.json")+`"]}`,
		[2]string{"SendJobs", limitSendJobs})
	if _, _, err := runValidate(t, "--plan-file", limitsPlan, "--config", rcpConfig); err == nil || errors.Is(err, errGapsFound) {
		t.Errorf("missing rcp file: want an error, got %v", err)
	}
}
