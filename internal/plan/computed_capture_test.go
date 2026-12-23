package plan

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

// TestComputedDocumentCapture reads a plan captured from terraform 1.15.6
// with provider aws 6.0.0. It pins what the plan JSON holds for the
// expressions of a computed aws_iam_policy_document, which is the evidence
// that the check cannot tell what the applied policy says.
//
// For a statement resources value, a bare reference to aws_s3_bucket.b.arn, a
// template that appends /* or *, join, format and a template that names two
// buckets all give the same expression shape: a references list and no
// constant_value. The after value is null and after_unknown is true for each
// of them. Likewise the policy attribute of an aws_iam_role_policy gives the
// same references whether it reads data.aws_iam_policy_document.shapes.json
// directly, wraps it in replace or trimspace, or puts it in a template.
func TestComputedDocumentCapture(t *testing.T) {
	raw, err := os.ReadFile("testdata/computed_document_capture/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		ResourceChanges []struct {
			Address string `json:"address"`
			Change  struct {
				After        json.RawMessage `json:"after"`
				AfterUnknown json.RawMessage `json:"after_unknown"`
			} `json:"change"`
		} `json:"resource_changes"`
		Configuration struct {
			RootModule struct {
				Resources []struct {
					Address     string                     `json:"address"`
					Expressions map[string]json.RawMessage `json:"expressions"`
				} `json:"resources"`
			} `json:"root_module"`
		} `json:"configuration"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}

	oneBucket := []string{"aws_s3_bucket.b.arn", "aws_s3_bucket.b"}
	wantRefs := [][]string{oneBucket, oneBucket, oneBucket, oneBucket, oneBucket,
		{"aws_s3_bucket.a.arn", "aws_s3_bucket.a", "aws_s3_bucket.b.arn", "aws_s3_bucket.b"}}
	wantSids := []string{"Bare", "TemplateSlashStar", "TemplateStar", "Join", "Format", "TwoRefs"}

	var docExprs map[string]json.RawMessage
	for _, r := range plan.Configuration.RootModule.Resources {
		if r.Address == "data.aws_iam_policy_document.shapes" {
			docExprs = r.Expressions
		}
	}
	if docExprs == nil {
		t.Fatal("no configuration entry for data.aws_iam_policy_document.shapes")
	}
	var stmts []map[string]json.RawMessage
	if err := json.Unmarshal(docExprs["statement"], &stmts); err != nil {
		t.Fatal(err)
	}
	for i, st := range stmts {
		var resources struct {
			References []string `json:"references"`
			Constant   any      `json:"constant_value"`
		}
		if err := json.Unmarshal(st["resources"], &resources); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(resources.References, wantRefs[i]) {
			t.Errorf("%s (%s): references = %q, want %q", wantSids[i], string(st["sid"]), resources.References, wantRefs[i])
		}
		if resources.Constant != nil {
			t.Errorf("%s (%s): expression has constant_value %v, want none", wantSids[i], string(st["sid"]), resources.Constant)
		}
		var sid string
		if err := json.Unmarshal(st["sid"], &sid); err == nil && sid != wantSids[i] {
			t.Errorf("statement %d: sid = %q, want %q", i, sid, wantSids[i])
		}
	}

	for _, rc := range plan.ResourceChanges {
		if rc.Address != "data.aws_iam_policy_document.shapes" {
			continue
		}
		var after struct {
			Statement []struct {
				Sid       string `json:"sid"`
				Resources []any  `json:"resources"`
			} `json:"statement"`
		}
		if err := json.Unmarshal(rc.Change.After, &after); err != nil {
			t.Fatal(err)
		}
		if len(after.Statement) != len(wantRefs) {
			t.Fatalf("after has %d statements, want %d", len(after.Statement), len(wantRefs))
		}
		for i, st := range after.Statement {
			if len(st.Resources) != 1 || st.Resources[0] != nil {
				t.Errorf("%s: after resources = %v, want [null]", wantSids[i], st.Resources)
			}
		}
		// after_unknown holds true for every statement's resources value.
		var rawUnknown struct {
			Statement []map[string]json.RawMessage `json:"statement"`
		}
		if err := json.Unmarshal(rc.Change.AfterUnknown, &rawUnknown); err != nil {
			t.Fatal(err)
		}
		for i, st := range rawUnknown.Statement {
			var got []any
			if err := json.Unmarshal(st["resources"], &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != true {
				t.Errorf("%s: after_unknown resources = %v, want [true]", wantSids[i], got)
			}
		}
	}

	// Every role policy that reads the document's json attribute has the same
	// policy expression references, whatever function wraps the attribute.
	policyRefs := []string{"data.aws_iam_policy_document.shapes.json", "data.aws_iam_policy_document.shapes"}
	for _, name := range []string{"direct", "replaced", "trimmed", "templated", "shapes"} {
		addr := "aws_iam_role_policy." + name
		var found bool
		for _, r := range plan.Configuration.RootModule.Resources {
			if r.Address != addr {
				continue
			}
			found = true
			var policy struct {
				References []string `json:"references"`
				Constant   any      `json:"constant_value"`
			}
			if err := json.Unmarshal(r.Expressions["policy"], &policy); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(policy.References, policyRefs) || policy.Constant != nil {
				t.Errorf("%s: policy expression = %s, want references %q and no constant_value", addr, r.Expressions["policy"], policyRefs)
			}
		}
		if !found {
			t.Errorf("no configuration entry for %s", addr)
		}
	}
}
