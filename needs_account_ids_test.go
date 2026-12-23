package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The account ids of issue #217. A request across accounts needs an Allow
// from the identity side and from the resource policy of the other account.
// The plan doesn't say which account a role it creates is in, and an S3 ARN
// has no account field, so the config gives both: the account of a mapped
// principal, and the account of a resource whose ARN has none. The config
// also gives the resource policy of a resource in another account, by ARN.
//
// testdata/principals/account_ids.json holds the role aws_iam_role.task,
// whose ARN the plan computes, with an inline policy that allows s3:GetObject
// and dynamodb:GetItem on every resource. The cross-account plans hold the
// role with its known ARN arn:aws:iam::111122223333:role/app-task
// (see needs_cross_account_test.go).
const (
	accountIDsPlan         = "testdata/principals/account_ids.json"
	principalAccount       = "111122223333"
	resourceAccount        = "444455556666"
	otherAccountBucket     = "arn:aws:s3:::app-data"
	readReport             = `"sid": "ReadReport", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::app-data/report.csv"]`
	readReportF            = "ReadReport s3:GetObject"
	crossAccountBucketFile = "bucket-policy.json"
)

// accountIDsConfig writes a config that maps the task role by address with
// the keys of principals, and adds the top-level keys of extra, to a JSON
// object. needs are JSON objects of needs without their principal. The
// files map gives policy files the config names, written next to the config.
func accountIDsConfig(t *testing.T, entry, extra string, files map[string]string, needs ...string) string {
	t.Helper()
	if entry == "" {
		entry = `"address": "aws_iam_role.task"`
	}
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
		extra = strings.ReplaceAll(extra, `"`+name+`"`, `"`+path+`"`)
	}
	for i, n := range needs {
		needs[i] = `{"principal": "task", ` + n + `}`
	}
	body := `{"principals": {"task": {` + entry + `}}, "needs": [` + strings.Join(needs, ",") + `]`
	if extra != "" {
		body += ", " + extra
	}
	body += "}"
	var check map[string]any
	if err := json.Unmarshal([]byte(body), &check); err != nil {
		t.Fatalf("the config doesn't parse: %v\n%s", err, body)
	}
	return writeConfig(t, dir, body)
}

// wantError runs validate and checks that it fails with a message that has
// want.
func wantError(t *testing.T, want string, args ...string) {
	t.Helper()
	_, _, err := runValidate(t, args...)
	if err == nil {
		t.Fatalf("want an error that has %q, and the run passed", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %q, want one that has %q", err, want)
	}
}

// The principal's account makes a need on a resource whose ARN has another
// account cross-account. The identity side must then allow it on its own.
func TestAccountIDs_PrincipalAccount(t *testing.T) {
	principal := `"address": "aws_iam_role.task", "account": "` + principalAccount + `"`
	for _, c := range []resourcePolicyCase{{
		name:   "resource policy grants the role",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, principal, "", nil, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", otherSecret("app-db"))),
	}, {
		name:       "resource policy grants another role",
		plan:       accountIDsPlan,
		config:     accountIDsConfig(t, principal, "", nil, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", otherSecret("other-db"))),
		want:       []string{fetchSecrets},
		wantStrict: []string{fetchSecrets},
	}, {
		name:       "no resource policy in the plan",
		plan:       accountIDsPlan,
		config:     accountIDsConfig(t, principal, "", nil, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", otherSecret("absent-db"))),
		wantStrict: []string{fetchSecrets + " unverified cross_account"},
	}, {
		// The identity policy denies GetSecretValue on id-denied-*, while the
		// secret policy grants the role.
		name:       "identity policy denies the secret",
		plan:       accountIDsPlan,
		config:     accountIDsConfig(t, principal, "", nil, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", otherSecret("id-denied-db"))),
		want:       []string{fetchSecrets},
		wantStrict: []string{fetchSecrets},
	}} {
		t.Run(c.name, c.check)
	}
}

// The account of a resource whose ARN has none, given by ARN, makes a need
// on the resource and on the objects it holds cross-account. Without the
// key, the account stays unknown and the same-account rule applies.
func TestAccountIDs_ResourceAccount(t *testing.T) {
	principal := `"address": "aws_iam_role.task", "account": "` + principalAccount + `"`
	accounts := `"resource_accounts": {"` + otherAccountBucket + `": "` + resourceAccount + `"}`
	for _, c := range []resourcePolicyCase{{
		name:       "bucket in another account",
		plan:       accountIDsPlan,
		config:     accountIDsConfig(t, principal, accounts, nil, readReport),
		wantStrict: []string{readReportF + " unverified cross_account"},
	}, {
		name:   "account of the bucket alone",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, "", accounts, nil, readReport),
	}, {
		name:   "account of the principal alone",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, principal, "", nil, readReport),
	}, {
		// The key names another bucket.
		name:   "another bucket",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, principal, `"resource_accounts": {"arn:aws:s3:::app-logs": "`+resourceAccount+`"}`, nil, readReport),
	}} {
		t.Run(c.name, c.check)
	}
}

// The config gives the resource policy of a resource in another account.
// The need's resource side is then that policy: an Allow in it covers the
// need under --strict-resources, an explicit Deny makes the need missing,
// and a policy that grants another principal leaves the identity side alone
// to decide.
func TestAccountIDs_ResourcePolicyOfOtherAccount(t *testing.T) {
	allow := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::` + principalAccount + `:role/app-task"}, "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}`
	deny := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "secretsmanager:*", "Resource": "*"}, {"Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::` + principalAccount + `:role/app-task"}, "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}`
	absent := otherSecret("absent-db")
	policies := `"resource_policies": {"` + absent + `": "%s"}`
	for _, c := range []resourcePolicyCase{{
		name:   "policy allows the role",
		plan:   crossAccountPlan,
		config: accountIDsConfig(t, "", strings.Replace(policies, "%s", "allow.json", 1), map[string]string{"allow.json": allow}, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", absent)),
	}, {
		name:   "policy denies the role",
		plan:   crossAccountPlan,
		config: accountIDsConfig(t, "", strings.Replace(policies, "%s", "deny.json", 1), map[string]string{"deny.json": deny}, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", absent)),
		want:   []string{fetchSecrets},
	}, {
		name:       "policy allows another role",
		plan:       crossAccountPlan,
		config:     accountIDsConfig(t, "", strings.Replace(policies, "%s", "allow.json", 1), map[string]string{"allow.json": strings.ReplaceAll(allow, principalAccount+":role/app-task", "999988887777:role/app-task")}, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", absent)),
		want:       []string{fetchSecrets},
		wantStrict: []string{fetchSecrets},
	}} {
		c.wantStrict = c.want
		t.Run(c.name, c.check)
	}

	// The policy of a bucket covers the objects in it. The role's account is
	// unknown here, so the same-account rule applies and the Deny in the
	// policy denies the need.
	principal := `"address": "aws_iam_role.task", "account": "` + principalAccount + `"`
	accounts := `"resource_accounts": {"` + otherAccountBucket + `": "` + resourceAccount + `"}`
	bucketDeny := `{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": "` + otherAccountBucket + `/*"}]}`
	for _, c := range []resourcePolicyCase{{
		name:   "bucket policy allows the objects",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, principal, accounts+`, "resource_policies": {"`+otherAccountBucket+`": "`+crossAccountBucketFile+`"}`, map[string]string{crossAccountBucketFile: strings.ReplaceAll(bucketDeny, `"Deny"`, `"Allow"`)}, readReport),
	}, {
		name:   "bucket policy denies the objects",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, principal, accounts+`, "resource_policies": {"`+otherAccountBucket+`": "`+crossAccountBucketFile+`"}`, map[string]string{crossAccountBucketFile: bucketDeny}, readReport),
		want:   []string{readReportF},
	}, {
		// A Deny on the bucket itself applies to no object, and the policy
		// allows the object nothing: the resource side of the cross-account
		// need has no grant.
		name:   "bucket policy denies the bucket only",
		plan:   accountIDsPlan,
		config: accountIDsConfig(t, principal, accounts+`, "resource_policies": {"`+otherAccountBucket+`": "`+crossAccountBucketFile+`"}`, map[string]string{crossAccountBucketFile: strings.ReplaceAll(bucketDeny, otherAccountBucket+`/*`, otherAccountBucket)}, readReport),
		want:   []string{readReportF},
	}} {
		c.wantStrict = c.want
		t.Run(c.name, c.check)
	}
}

// A cross-account need gets the notice of its resource once per principal
// and resource, whichever input gave the accounts. The json report lists a
// resource policy of the config as a source of the principal, with the file
// path as its address.
func TestAccountIDs_NoticeAndPolicySource(t *testing.T) {
	principal := `"address": "aws_iam_role.task", "account": "` + principalAccount + `"`
	accounts := `"resource_accounts": {"` + otherAccountBucket + `": "` + resourceAccount + `"}`
	config := accountIDsConfig(t, principal, accounts, nil, readReport)
	_, stderr, err := runValidate(t, "--plan-file", accountIDsPlan, "--config", config, "--strict-resources")
	if err != nil && !errors.Is(err, errGapsFound) {
		t.Fatal(err)
	}
	notice := "notice: arn:aws:s3:::app-data/report.csv is outside the account of \"task\", and its resource policy isn't in the plan; needs of \"task\" on it depend on that policy"
	if n := strings.Count(stderr, notice); n != 1 {
		t.Errorf("stderr has %d notices for the object, want 1:\n%s", n, stderr)
	}

	absent := otherSecret("absent-db")
	allow := `{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::` + principalAccount + `:role/app-task"}, "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}`
	config = accountIDsConfig(t, "", `"resource_policies": {"`+absent+`": "absent-policy.json"}`, map[string]string{"absent-policy.json": allow}, crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", absent))
	_, stderr, err = runValidate(t, "--plan-file", crossAccountPlan, "--config", config, "--strict-resources")
	if err != nil {
		t.Fatalf("the policy of the config allows the need, and the run failed: %v\nstderr:\n%s", err, stderr)
	}
	if strings.Contains(stderr, crossAccountNotice(absent)) {
		t.Errorf("the need has its resource policy, and stderr prints the cross-account notice:\n%s", stderr)
	}
	r, err := runValidateJSON(t, "--plan-file", crossAccountPlan, "--config", config, "--format", "json", "--strict-resources")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range r.PolicySources {
		for _, s := range p.Sources {
			if strings.HasSuffix(s.Address, "absent-policy.json") {
				got = append(got, strings.Join([]string{filepath.Base(s.Address), s.Kind, s.Text, s.Link}, " "))
			}
		}
	}
	want := []string{"absent-policy.json resource known yes"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("sources of the config =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The keys must be sound: an account id has 12 digits, the account of an arn
// entry agrees with the ARN, the key of resource_accounts is an ARN with no
// account field, the key of resource_policies is one ARN, and its policy
// file is there and parses.
func TestAccountIDs_ConfigErrors(t *testing.T) {
	plan := []string{"--plan-file", crossAccountPlan}
	need := crossNeed("FetchSecrets", "secretsmanager:GetSecretValue", otherSecret("app-db"))
	for _, c := range []struct {
		name, want, entry, extra string
		files                    map[string]string
	}{
		{"short account", `principals["task"]: account "12345" is not a 12-digit account id`, `"address": "aws_iam_role.task", "account": "12345"`, "", nil},
		{"account on an arn entry", `principals["task"]: account "999988887777" differs from the account of the arn`, `"arn": "arn:aws:iam::111122223333:role/app-task", "account": "999988887777"`, "", nil},
		{"key is not an ARN", `resource_accounts["app-data"]: a key must be an ARN whose account field is empty`, "", `"resource_accounts": {"app-data": "` + resourceAccount + `"}`, nil},
		{"key has an account", `resource_accounts["arn:aws:sqs:us-east-1:111122223333:jobs"]: a key must be an ARN whose account field is empty`, "", `"resource_accounts": {"arn:aws:sqs:us-east-1:111122223333:jobs": "` + resourceAccount + `"}`, nil},
		{"value is not an account id", `resource_accounts["` + otherAccountBucket + `"]: "12345" is not a 12-digit account id`, "", `"resource_accounts": {"` + otherAccountBucket + `": "12345"}`, nil},
		{"account differs from the plan role", `principals["task"]: account "999988887777" differs from the account of aws_iam_role.task`, `"address": "aws_iam_role.task", "account": "999988887777"`, "", nil},
		{"policy key is not an ARN", `resource_policies["absent-db"]: a key must be one ARN, without a wildcard`, "", `"resource_policies": {"absent-db": "p.json"}`, map[string]string{"p.json": "{}"}},
		{"policy key has a wildcard", `resource_policies["arn:aws:s3:::app-*"]: a key must be one ARN, without a wildcard`, "", `"resource_policies": {"arn:aws:s3:::app-*": "p.json"}`, map[string]string{"p.json": "{}"}},
		{"policy path is empty", `resource_policies["` + otherAccountBucket + `"]: path is required`, "", `"resource_policies": {"` + otherAccountBucket + `": " "}`, nil},
		{"policy file is missing", `resource_policies["` + otherAccountBucket + `"]: read`, "", `"resource_policies": {"` + otherAccountBucket + `": "missing.json"}`, nil},
		{"policy file doesn't parse", `resource_policies["` + otherAccountBucket + `"]: parse`, "", `"resource_policies": {"` + otherAccountBucket + `": "bad.json"}`, map[string]string{"bad.json": `{"Statement": "nope"}`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantError(t, c.want, append(plan, "--config", accountIDsConfig(t, c.entry, c.extra, c.files, need))...)
		})
	}
	// An account that agrees with the arn entry, and a policy file that
	// parses, pass validation.
	ok := writeConfig(t, t.TempDir(), `{
		"principals": {"task": {"name": "ops-admin", "account": "444455556666"}},
		"needs": [{"sid": "FetchSecrets", "principal": "task", "actions": ["secretsmanager:GetSecretValue"], "resources": ["`+otherSecret("app-db")+`"]}]
	}`)
	if _, _, err := runValidate(t, "--plan-file", crossAccountPlan, "--config", ok); err != nil {
		t.Errorf("a sound config fails: %v", err)
	}
	// A name entry whose account differs from the same-named role in the plan
	// names another role, so it doesn't fail as that role.
	otherAccount := writeConfig(t, t.TempDir(), `{
		"principals": {"other": {"name": "app-task", "account": "444455556666"}},
		"needs": [{"sid": "FetchSecrets", "principal": "other", "actions": ["secretsmanager:GetSecretValue"], "resources": ["`+otherSecret("app-db")+`"]}]
	}`)
	if _, _, err := runValidate(t, "--plan-file", crossAccountPlan, "--config", otherAccount); err != nil {
		t.Errorf("a name entry of another account fails: %v", err)
	}
}
