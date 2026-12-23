package report

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/check"
	"github.com/elecnix/terraform-permcheck/internal/iam"
)

// policyOf renders the policy document of required.
func policyOf(t *testing.T, required ...iam.RequiredAction) policyDocument {
	t.Helper()
	r := New(check.Result{Required: required}, nil, false)
	var doc policyDocument
	if err := json.Unmarshal([]byte(r.policy()), &doc); err != nil {
		t.Fatalf("policy output is not JSON: %v\n%s", err, r.policy())
	}
	return doc
}

// required builds one required action of a resource change.
func required(typ, name, action string, resources ...string) iam.RequiredAction {
	return iam.RequiredAction{
		MissingAction: iam.MissingAction{ResourceType: typ, ResourceName: name, Change: "create", Action: action, Class: iam.ClassManagement},
		Resources:     resources,
	}
}

func TestPolicy_ValidDocumentWithGroups(t *testing.T) {
	doc := policyOf(t,
		required("aws_s3_bucket", "logs", "s3:PutBucketTagging", "arn:*:s3:::logs"),
		required("aws_s3_bucket", "logs", "s3:CreateBucket", "arn:*:s3:::logs"),
		required("aws_s3_bucket", "logs", "s3:PutBucketTagging", "arn:*:s3:::logs"),
		required("aws_dynamodb_table", "t", "dynamodb:CreateTable"),
	)
	if doc.Version != "2012-10-17" {
		t.Errorf("Version = %q, want 2012-10-17", doc.Version)
	}
	if len(doc.Statement) != 2 {
		t.Fatalf("statements = %d, want one per source and target: %+v", len(doc.Statement), doc.Statement)
	}

	table, bucket := doc.Statement[0], doc.Statement[1]
	if bucket.Sid != "AwsS3BucketLogs" || bucket.Effect != "Allow" {
		t.Errorf("bucket statement = %+v", bucket)
	}
	if want := []string{"s3:CreateBucket", "s3:PutBucketTagging"}; !reflect.DeepEqual(bucket.Action, want) {
		t.Errorf("bucket actions = %v, want sorted and deduplicated %v", bucket.Action, want)
	}
	if want := []string{"arn:*:s3:::logs"}; !reflect.DeepEqual(bucket.Resource, want) {
		t.Errorf("bucket resources = %v, want %v", bucket.Resource, want)
	}
	if table.Sid != "AwsDynamodbTableT" || !reflect.DeepEqual(table.Resource, []string{"*"}) {
		t.Errorf("table statement = %+v, want its actions on * where the plan has no target", table)
	}
}

func TestPolicy_OneSourceWithTwoTargetsNamesBoth(t *testing.T) {
	doc := policyOf(t,
		required("aws_lambda_function", "f", "lambda:CreateFunction"),
		required("aws_lambda_function", "f", "iam:PassRole", "arn:*:iam::*:role/runner", "arn:*:iam::*:role/*/runner"),
		required("aws_secretsmanager_secret_version", "v", "sqs:ReceiveMessage", "arn:*:sqs:*:*:q"),
		required("aws_secretsmanager_secret_version", "v", "sns:Publish", "arn:*:sns:*:*:t"),
	)
	sids := map[string][]string{}
	for _, s := range doc.Statement {
		sids[s.Sid] = s.Resource
	}
	want := map[string][]string{
		"AwsLambdaFunctionFOnAll":              {"*"},
		"AwsLambdaFunctionFOnIam":              {"arn:*:iam::*:role/*/runner", "arn:*:iam::*:role/runner"},
		"AwsSecretsmanagerSecretVersionVOnSqs": {"arn:*:sqs:*:*:q"},
		"AwsSecretsmanagerSecretVersionVOnSns": {"arn:*:sns:*:*:t"},
	}
	if !reflect.DeepEqual(sids, want) {
		t.Errorf("statements = %v\nwant %v", sids, want)
	}
}

func TestPolicy_SidIsAlphanumericAndUnique(t *testing.T) {
	doc := policyOf(t,
		required("aws_iam_role", `r["a-b"]`, "iam:CreateRole"),
		required("aws_secretsmanager_secret_version", "v", "sqs:ReceiveMessage", "arn:*:sqs:*:*:one"),
		required("aws_secretsmanager_secret_version", "v", "sqs:GetQueueAttributes", "arn:*:sqs:*:*:two"),
		iam.RequiredAction{MissingAction: iam.MissingAction{ModuleAddress: "module.m", ResourceType: "aws_sqs_queue", ResourceName: "q[0]", Change: "create", Action: "sqs:CreateQueue", Class: iam.ClassManagement}},
	)
	seen := map[string]bool{}
	for _, s := range doc.Statement {
		if s.Sid == "" || strings.Trim(s.Sid, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
			t.Errorf("Sid %q is not alphanumeric", s.Sid)
		}
		if seen[s.Sid] {
			t.Errorf("Sid %q is used twice", s.Sid)
		}
		seen[s.Sid] = true
	}
	for _, want := range []string{"AwsIamRoleRAB", "ModuleMAwsSqsQueueQ0"} {
		if !seen[want] {
			t.Errorf("missing Sid %q in %v", want, seen)
		}
	}
}

// TestPolicy_SidFitsIAMsLimit: the Sid of a long source and target is cut to
// the 128 characters IAM accepts, and a counter that makes it unique fits too.
// The name is long enough that the composed Sid of the two target groups of
// one source exceeds the limit before the cut, so a cap applied to the source
// and the target apart, which allowed 202-character Sids, fails the test.
func TestPolicy_SidFitsIAMsLimit(t *testing.T) {
	longName := "aws_" + strings.Repeat("very_long_resource_name_", 10)
	composed := policySidBase("aws_iam_role."+longName+"a") + "On" + policySidBase("iam")
	if len(composed) <= maxSidLen {
		t.Fatalf("the test needs a composed Sid longer than %d characters, got %d", maxSidLen, len(composed))
	}
	doc := policyOf(t,
		required("aws_iam_role", longName+"a", "iam:CreateRole"),
		required("aws_iam_role", longName+"a", "iam:PassRole", "arn:*:iam::*:role/x"),
		required("aws_iam_role", longName+"a", "iam:AttachRolePolicy", "arn:*:iam::*:role/y"),
		required("aws_iam_role", longName+"b", "iam:CreateRole"),
	)
	seen := map[string]bool{}
	for _, s := range doc.Statement {
		if len(s.Sid) != maxSidLen {
			t.Errorf("Sid %q has %d characters, want it cut to %d", s.Sid, len(s.Sid), maxSidLen)
		}
		if seen[s.Sid] {
			t.Errorf("Sid %q is used twice", s.Sid)
		}
		seen[s.Sid] = true
		if strings.Trim(s.Sid, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
			t.Errorf("Sid %q is not alphanumeric", s.Sid)
		}
	}
	if len(seen) != 4 {
		t.Errorf("statements = %d, want 4 distinct Sids", len(seen))
	}
}

func TestPolicy_NeedsAndEveryResource(t *testing.T) {
	need := iam.RequiredAction{MissingAction: iam.MissingAction{Need: "EcrVerify", Action: "ecr:DescribeImages", Class: iam.ClassManagement}}
	every := required("aws_dynamodb_table", "t", "dynamodb:CreateTable")
	every.EveryResource = true
	every.Resources = []string{"arn:*:dynamodb:*:*:table/t"}
	doc := policyOf(t, need, every)
	if len(doc.Statement) != 2 {
		t.Fatalf("statements = %+v", doc.Statement)
	}
	if got := doc.Statement[0]; got.Sid != "AwsDynamodbTableT" || !reflect.DeepEqual(got.Resource, []string{"*"}) {
		t.Errorf("every-resource action = %+v, want it on *", got)
	}
	if got := doc.Statement[1]; got.Sid != "NeedsEcrVerify" || !reflect.DeepEqual(got.Resource, []string{"*"}) {
		t.Errorf("need statement = %+v", got)
	}
}

func TestPolicy_EmptyRunPrintsEmptyStatementList(t *testing.T) {
	out := New(check.Result{}, nil, false).policy()
	if !strings.Contains(out, `"Statement": []`) {
		t.Errorf("an empty run should print an empty Statement list, got:\n%s", out)
	}
}

func TestPolicy_UnresolvedNoteNamesTheType(t *testing.T) {
	r := New(check.Result{Unresolved: []iam.MissingAction{
		{ResourceType: "aws_new_thing", ResourceName: "a", Change: "create", Unresolved: true},
	}}, nil, false)
	note := r.unresolvedPolicyNote()
	if !strings.Contains(note, "aws_new_thing") || !strings.Contains(note, "aws_new_thing.a") {
		t.Errorf("note = %q, want it to name the type and its address", note)
	}
	if got := New(check.Result{}, nil, false).unresolvedPolicyNote(); got != "" {
		t.Errorf("note without unresolved types = %q, want empty", got)
	}
}
