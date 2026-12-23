package plan

import (
	"encoding/json"
	"strings"
	"testing"
)

// testARNPatterns is a small stand-in for iam.ResourceARNPatterns, which the
// plan package can't import. It derives patterns for the two resource types
// these tests use.
func testARNPatterns(rc *ResourceChange) []string {
	name := rc.AttributeValues["name"]
	switch {
	case rc.Type == "aws_ecr_repository" && name != "":
		return []string{"arn:*:ecr:*:*:repository/" + name}
	case rc.Type == "aws_iam_role" && name != "":
		return []string{"arn:*:iam::*:role/" + name}
	}
	return nil
}

// computedDocPlan builds a plan with a role, an ECR repository, a deferred
// aws_iam_policy_document whose state and configuration are given, and an
// aws_iam_role_policy that reads its json.
func computedDocPlan(docState, docUnknown, docConfig string) string {
	return `{
		"resource_changes": [
			{"address": "aws_iam_role.task", "mode": "managed", "type": "aws_iam_role", "name": "task",
			 "change": {"actions": ["create"], "after": {"name": "app-task"}, "after_unknown": {"arn": true}}},
			{"address": "aws_ecr_repository.app", "mode": "managed", "type": "aws_ecr_repository", "name": "app",
			 "change": {"actions": ["create"], "after": {"name": "app"}, "after_unknown": {"arn": true}}},
			{"address": "data.aws_iam_policy_document.doc", "mode": "data", "type": "aws_iam_policy_document", "name": "doc",
			 "change": {"actions": ["read"], "after": ` + docState + `, "after_unknown": ` + docUnknown + `}},
			{"address": "aws_iam_role_policy.p", "mode": "managed", "type": "aws_iam_role_policy", "name": "p",
			 "change": {"actions": ["create"], "after": {"name": "computed", "role": "app-task"}, "after_unknown": {"policy": true}}}
		],
		"configuration": {"root_module": {"resources": [
			{"address": "aws_iam_role.task", "mode": "managed", "type": "aws_iam_role", "name": "task",
			 "expressions": {"name": {"constant_value": "app-task"}}},
			{"address": "aws_ecr_repository.app", "mode": "managed", "type": "aws_ecr_repository", "name": "app",
			 "expressions": {"name": {"constant_value": "app"}}},
			{"address": "data.aws_iam_policy_document.doc", "mode": "data", "type": "aws_iam_policy_document", "name": "doc",
			 "expressions": ` + docConfig + `},
			{"address": "aws_iam_role_policy.p", "mode": "managed", "type": "aws_iam_role_policy", "name": "p",
			 "expressions": {
				"name": {"constant_value": "computed"},
				"policy": {"references": ["data.aws_iam_policy_document.doc.json", "data.aws_iam_policy_document.doc"]},
				"role": {"references": ["aws_iam_role.task.name", "aws_iam_role.task"]}
			 }}
		]}}
	}`
}

// evaluatedSource parses the plan, evaluates what it can, and returns the
// aws_iam_role_policy source.
func evaluatedSource(t *testing.T, raw string) PolicySource {
	t.Helper()
	changes, err := Parse([]byte(raw), "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := ParseDataSources([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	sources := sourcesAt(PolicySources(changes, data, testARNPatterns), "aws_iam_role_policy.p")
	if len(sources) != 1 {
		t.Fatalf("sources = %+v, want one", sources)
	}
	return sources[0]
}

// A deferred aws_iam_policy_document whose only unknown is the ARN of an ECR
// repository of the plan is evaluated, with the repository pattern in place
// of the ARN.
func TestComputedDocument_Evaluated(t *testing.T) {
	raw := computedDocPlan(
		`{"statement": [{"actions": ["ecr:DescribeImages"], "condition": [], "effect": "Allow",
			"not_actions": null, "not_principals": [], "not_resources": null, "principals": [],
			"resources": [null], "sid": "Verify"}], "version": null,
			"source_json": null, "override_json": null, "source_policy_documents": null, "override_policy_documents": null, "policy_id": null}`,
		`{"id": true, "json": true, "minified_json": true, "statement": [{"actions": [false], "condition": [],
			"not_principals": [], "principals": [], "resources": [true]}]}`,
		`{"statement": [{"actions": {"constant_value": ["ecr:DescribeImages"]},
			"effect": {"constant_value": "Allow"},
			"sid": {"constant_value": "Verify"},
			"resources": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app"]}}]}`,
	)
	s := evaluatedSource(t, raw)
	if s.Unknown || s.Text == "" {
		t.Fatalf("source = %+v, want an evaluated text", s)
	}
	if s.EvaluatedDocument != "data.aws_iam_policy_document.doc" {
		t.Errorf("EvaluatedDocument = %q, want data.aws_iam_policy_document.doc", s.EvaluatedDocument)
	}
	if len(s.ComputedARNs) != 1 || s.ComputedARNs[0] != "arn:*:ecr:*:*:repository/app" {
		t.Errorf("ComputedARNs = %q, want the repository pattern", s.ComputedARNs)
	}
	var doc struct {
		Version   string `json:"Version"`
		Statement []struct {
			Sid      string `json:"Sid"`
			Effect   string `json:"Effect"`
			Action   any    `json:"Action"`
			Resource any    `json:"Resource"`
		} `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(s.Text), &doc); err != nil {
		t.Fatalf("text is not JSON: %v\n%s", err, s.Text)
	}
	if doc.Version != "2012-10-17" || len(doc.Statement) != 1 {
		t.Fatalf("doc = %+v", doc)
	}
	st := doc.Statement[0]
	if st.Sid != "Verify" || st.Effect != "Allow" || st.Resource != "arn:*:ecr:*:*:repository/app" {
		t.Errorf("statement = %+v", st)
	}
	if st.Action != "ecr:DescribeImages" {
		t.Errorf("Action = %v, want ecr:DescribeImages", st.Action)
	}
}

// A computed document that stays unknown: each case has one unknown value
// that is not the ARN of a managed resource of the plan.
func TestComputedDocument_StaysUnknown(t *testing.T) {
	stmt := func(resourcesAfter, resourcesUnknown string, extraCondition string, condUnknown string) (string, string) {
		return `{"statement": [{"actions": ["secretsmanager:GetSecretValue"], "condition": [` + extraCondition + `], "effect": "Allow",
			"not_actions": null, "not_principals": [], "not_resources": null, "principals": [],
			"resources": ` + resourcesAfter + `, "sid": "Read"}], "version": null}`,
			`{"id": true, "json": true, "minified_json": true, "statement": [{"actions": [false], "condition": [` + condUnknown + `],
			"not_principals": [], "principals": [], "resources": ` + resourcesUnknown + `}]}`
	}
	cases := []struct {
		name, after, unknown, config string
	}{
		{
			name: "a resource with no ARN pattern",
			after: func() string {
				a, _ := stmt(`[null]`, `[true]`, "", "")
				return a
			}(),
			unknown: func() string {
				_, u := stmt(`[null]`, `[true]`, "", "")
				return u
			}(),
			config: `{"statement": [{"actions": {"constant_value": ["secretsmanager:GetSecretValue"]},
				"effect": {"constant_value": "Allow"}, "sid": {"constant_value": "Read"},
				"resources": {"references": ["aws_ssm_parameter.p.arn", "aws_ssm_parameter.p"]}}]}`,
		},
		{
			name: "an unknown condition value",
			after: func() string {
				a, _ := stmt(`["*"]`, `[false]`, `{"test": "StringEquals", "variable": "aws:PrincipalArn", "values": [null]}`, ``)
				return a
			}(),
			unknown: func() string {
				_, u := stmt(`["*"]`, `[false]`, "", `{"values": [true]}`)
				return u
			}(),
			config: `{"statement": [{"actions": {"constant_value": ["secretsmanager:GetSecretValue"]},
				"effect": {"constant_value": "Allow"}, "sid": {"constant_value": "Read"},
				"condition": [{"test": {"constant_value": "StringEquals"}, "variable": {"constant_value": "aws:PrincipalArn"},
					"values": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app"]}}],
				"resources": {"constant_value": ["*"]}}]}`,
		},
		{
			name: "an unknown action",
			after: func() string {
				a, _ := stmt(`["*"]`, `[false]`, "", "")
				return strings.Replace(a, `"actions": ["secretsmanager:GetSecretValue"]`, `"actions": [null]`, 1)
			}(),
			unknown: func() string {
				_, u := stmt(`["*"]`, `[false]`, "", "")
				return strings.Replace(u, `"actions": [false]`, `"actions": [true]`, 1)
			}(),
			config: `{"statement": [{"actions": {"references": ["var.actions"]},
				"effect": {"constant_value": "Allow"}, "sid": {"constant_value": "Read"},
				"resources": {"constant_value": ["*"]}}]}`,
		},
		{
			name: "references to two resources",
			after: func() string {
				a, _ := stmt(`[null]`, `[true]`, "", "")
				return a
			}(),
			unknown: func() string {
				_, u := stmt(`[null]`, `[true]`, "", "")
				return u
			}(),
			config: `{"statement": [{"actions": {"constant_value": ["secretsmanager:GetSecretValue"]},
				"effect": {"constant_value": "Allow"}, "sid": {"constant_value": "Read"},
				"resources": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app", "aws_iam_role.task.arn", "aws_iam_role.task"]}}]}`,
		},
		{
			name:    "a statement terraform computes whole",
			after:   `{"statement": [null], "version": null}`,
			unknown: `{"id": true, "json": true, "minified_json": true, "statement": [true]}`,
			config: `{"statement": [{"actions": {"constant_value": ["secretsmanager:GetSecretValue"]},
				"effect": {"constant_value": "Allow"}, "sid": {"constant_value": "Read"},
				"resources": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app"]}}]}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := evaluatedSource(t, computedDocPlan(c.after, c.unknown, c.config))
			if !s.Unknown || s.Text != "" || s.EvaluatedDocument != "" || len(s.ComputedARNs) != 0 {
				t.Errorf("source = %+v, want unknown with no evaluated document", s)
			}
		})
	}
}

// A source_policy_documents element that is a known JSON string merges before
// the document's own statements, and one that is unknown evaluates the data
// source its expression names.
func TestComputedDocument_SourceDocuments(t *testing.T) {
	srcJSON := `{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"iam:Delete*\",\"Resource\":\"*\"}]}`
	raw := computedDocPlan(
		`{"statement": [{"actions": ["ecr:DescribeImages"], "condition": [], "effect": "Allow",
			"not_actions": null, "not_principals": [], "not_resources": null, "principals": [],
			"resources": [null], "sid": null}], "version": null,
			"source_policy_documents": ["`+srcJSON+`", null]}`,
		`{"id": true, "json": true, "minified_json": true, "statement": [{"actions": [false], "condition": [],
			"not_principals": [], "principals": [], "resources": [true]}],
			"source_policy_documents": [false, true]}`,
		`{"source_policy_documents": {"references": ["data.aws_iam_policy_document.src.json", "data.aws_iam_policy_document.src"]},
		  "statement": [{"actions": {"constant_value": ["ecr:DescribeImages"]}, "effect": {"constant_value": "Allow"},
			"resources": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app"]}}]}`,
	)
	// Add the source data source the second element names.
	raw = strings.Replace(raw, `"resource_changes": [`, `"resource_changes": [
		{"address": "data.aws_iam_policy_document.src", "mode": "data", "type": "aws_iam_policy_document", "name": "src",
		 "change": {"actions": ["read"], "after": {"statement": [{"actions": ["s3:ListBucket"], "effect": "Allow",
			"principals": [], "condition": [], "resources": [null], "sid": "List"}], "version": null},
			"after_unknown": {"id": true, "json": true, "minified_json": true,
			"statement": [{"actions": [false], "condition": [], "principals": [], "resources": [true]}]}}},`, 1)
	raw = strings.Replace(raw, `"configuration": {"root_module": {"resources": [`, `"configuration": {"root_module": {"resources": [
		{"address": "data.aws_iam_policy_document.src", "mode": "data", "type": "aws_iam_policy_document", "name": "src",
		 "expressions": {"statement": [{"actions": {"constant_value": ["s3:ListBucket"]}, "effect": {"constant_value": "Allow"},
			"sid": {"constant_value": "List"},
			"resources": {"references": ["aws_iam_role.task.arn", "aws_iam_role.task"]}}]}},`, 1)
	s := evaluatedSource(t, raw)
	if s.Unknown {
		t.Fatalf("source = %+v, want evaluated", s)
	}
	wantPatterns := []string{"arn:*:iam::*:role/app-task", "arn:*:ecr:*:*:repository/app"}
	if strings.Join(s.ComputedARNs, ",") != strings.Join(wantPatterns, ",") {
		t.Errorf("ComputedARNs = %q, want %q", s.ComputedARNs, wantPatterns)
	}
	for _, want := range []string{"iam:Delete*", "s3:ListBucket", "ecr:DescribeImages", "arn:*:iam::*:role/app-task", "arn:*:ecr:*:*:repository/app"} {
		if !strings.Contains(s.Text, want) {
			t.Errorf("text does not hold %q:\n%s", want, s.Text)
		}
	}
}

// An aws_iam_policy whose policy attribute is a computed document gets its
// text evaluated too, so an attachment of it is a known source.
func TestComputedDocument_ManagedPolicy(t *testing.T) {
	raw := `{
		"resource_changes": [
			{"address": "aws_ecr_repository.app", "mode": "managed", "type": "aws_ecr_repository", "name": "app",
			 "change": {"actions": ["create"], "after": {"name": "app"}, "after_unknown": {"arn": true}}},
			{"address": "data.aws_iam_policy_document.doc", "mode": "data", "type": "aws_iam_policy_document", "name": "doc",
			 "change": {"actions": ["read"],
				"after": {"statement": [{"actions": ["ecr:DescribeImages"], "condition": [], "effect": "Allow",
					"not_actions": null, "not_principals": [], "not_resources": null, "principals": [], "resources": [null], "sid": null}], "version": null},
				"after_unknown": {"id": true, "json": true, "minified_json": true,
					"statement": [{"actions": [false], "condition": [], "not_principals": [], "principals": [], "resources": [true]}]}}},
			{"address": "aws_iam_policy.m", "mode": "managed", "type": "aws_iam_policy", "name": "m",
			 "change": {"actions": ["create"], "after": {"name": "m"}, "after_unknown": {"arn": true, "policy": true}}},
			{"address": "aws_iam_role_policy_attachment.a", "mode": "managed", "type": "aws_iam_role_policy_attachment", "name": "a",
			 "change": {"actions": ["create"], "after": {"role": "task"}, "after_unknown": {"policy_arn": true}}}
		],
		"configuration": {"root_module": {"resources": [
			{"address": "aws_ecr_repository.app", "mode": "managed", "type": "aws_ecr_repository", "name": "app",
			 "expressions": {"name": {"constant_value": "app"}}},
			{"address": "data.aws_iam_policy_document.doc", "mode": "data", "type": "aws_iam_policy_document", "name": "doc",
			 "expressions": {"statement": [{"actions": {"constant_value": ["ecr:DescribeImages"]},
				"effect": {"constant_value": "Allow"},
				"resources": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app"]}}]}},
			{"address": "aws_iam_policy.m", "mode": "managed", "type": "aws_iam_policy", "name": "m",
			 "expressions": {"name": {"constant_value": "m"},
				"policy": {"references": ["data.aws_iam_policy_document.doc.json", "data.aws_iam_policy_document.doc"]}}},
			{"address": "aws_iam_role_policy_attachment.a", "mode": "managed", "type": "aws_iam_role_policy_attachment", "name": "a",
			 "expressions": {"role": {"constant_value": "task"},
				"policy_arn": {"references": ["aws_iam_policy.m.arn", "aws_iam_policy.m"]}}}
		]}}
	}`
	changes, err := Parse([]byte(raw), "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := ParseDataSources([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	sources := sourcesAt(PolicySources(changes, data, testARNPatterns), "aws_iam_role_policy_attachment.a")
	if len(sources) != 1 {
		t.Fatalf("sources = %+v, want one", sources)
	}
	s := sources[0]
	if s.Unknown || s.EvaluatedDocument != "data.aws_iam_policy_document.doc" {
		t.Errorf("source = %+v, want an evaluated document", s)
	}
	if s.Policy != "aws_iam_policy.m" {
		t.Errorf("Policy = %q, want aws_iam_policy.m", s.Policy)
	}
}

// An inline_policy block of an aws_iam_role that reads a computed document is
// evaluated too: the expression is found at the nested attribute path
// inline_policy.0.policy.
func TestComputedDocument_InlinePolicyBlock(t *testing.T) {
	raw := `{
		"resource_changes": [
			{"address": "aws_ecr_repository.app", "mode": "managed", "type": "aws_ecr_repository", "name": "app",
			 "change": {"actions": ["create"], "after": {"name": "app"}, "after_unknown": {"arn": true}}},
			{"address": "data.aws_iam_policy_document.doc", "mode": "data", "type": "aws_iam_policy_document", "name": "doc",
			 "change": {"actions": ["read"],
				"after": {"statement": [{"actions": ["ecr:DescribeImages"], "condition": [], "effect": "Allow",
					"not_actions": null, "not_principals": [], "not_resources": null, "principals": [], "resources": [null], "sid": null}], "version": null},
				"after_unknown": {"id": true, "json": true, "minified_json": true,
					"statement": [{"actions": [false], "condition": [], "not_principals": [], "principals": [], "resources": [true]}]}}},
			{"address": "aws_iam_role.task", "mode": "managed", "type": "aws_iam_role", "name": "task",
			 "change": {"actions": ["create"], "after": {"name": "app-task", "inline_policy": [{"name": "image"}]},
				"after_unknown": {"arn": true, "inline_policy": [{"policy": true}]}}}
		],
		"configuration": {"root_module": {"resources": [
			{"address": "aws_ecr_repository.app", "mode": "managed", "type": "aws_ecr_repository", "name": "app",
			 "expressions": {"name": {"constant_value": "app"}}},
			{"address": "data.aws_iam_policy_document.doc", "mode": "data", "type": "aws_iam_policy_document", "name": "doc",
			 "expressions": {"statement": [{"actions": {"constant_value": ["ecr:DescribeImages"]},
				"effect": {"constant_value": "Allow"},
				"resources": {"references": ["aws_ecr_repository.app.arn", "aws_ecr_repository.app"]}}]}},
			{"address": "aws_iam_role.task", "mode": "managed", "type": "aws_iam_role", "name": "task",
			 "expressions": {"name": {"constant_value": "app-task"},
				"inline_policy": [{"name": {"constant_value": "image"},
					"policy": {"references": ["data.aws_iam_policy_document.doc.json", "data.aws_iam_policy_document.doc"]}}]}}
		]}}
	}`
	changes, err := Parse([]byte(raw), "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := ParseDataSources([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	sources := sourcesAt(PolicySources(changes, data, testARNPatterns), "aws_iam_role.task")
	var inline []PolicySource
	for _, s := range sources {
		if s.Path == "inline_policy.0.policy" {
			inline = append(inline, s)
		}
	}
	if len(inline) != 1 {
		t.Fatalf("sources = %+v, want the inline policy", sources)
	}
	s := inline[0]
	if s.Unknown || s.EvaluatedDocument != "data.aws_iam_policy_document.doc" || !strings.Contains(s.Text, "arn:*:ecr:*:*:repository/app") {
		t.Errorf("inline source = %+v, want an evaluated document", s)
	}
}
