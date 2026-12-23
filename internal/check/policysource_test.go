package check

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicySource_Validate(t *testing.T) {
	cases := []struct {
		name   string
		src    PolicySource
		static bool
		err    string
	}{
		{"file", PolicySource{Files: []string{"p.json"}}, false, ""},
		{"plan output", PolicySource{PlanOutput: "out"}, false, ""},
		{"state output", PolicySource{StateOutput: "out"}, false, ""},
		{"none", PolicySource{}, false, "one of --policy-file, --policy-from-plan-output, or --policy-from-state-output is required"},
		{"none, optional", PolicySource{Optional: true}, false, ""},
		{"two, optional", PolicySource{Files: []string{"p.json"}, PlanOutput: "out", Optional: true}, false, "only one of"},
		{"two", PolicySource{Files: []string{"p.json"}, PlanOutput: "out"}, false, "only one of"},
		{"static file", PolicySource{Files: []string{"p.json"}}, true, ""},
		{"static none", PolicySource{}, true, ""},
		{"static plan output", PolicySource{PlanOutput: "out"}, true, "not applicable in static HCL mode"},
		{"static state output", PolicySource{StateOutput: "out"}, true, "not applicable in static HCL mode"},
		{"several files", PolicySource{Files: []string{"a.json", "b.json"}}, false, ""},
		{"boundary with policy", PolicySource{Files: []string{"p.json"}, BoundaryFile: "b.json"}, false, ""},
		{"boundary alone", PolicySource{BoundaryFile: "b.json"}, false, "needs a policy to limit"},
		{"boundary, optional", PolicySource{BoundaryFile: "b.json", Optional: true}, false, "needs a policy to limit"},
		{"static boundary alone", PolicySource{BoundaryFile: "b.json"}, true, "needs a policy to limit"},
	}
	for _, c := range cases {
		err := c.src.Validate(c.static)
		switch {
		case c.err == "" && err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)):
			t.Errorf("%s: error %v, want one containing %q", c.name, err, c.err)
		}
	}
}

func TestPolicySource_Load(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(file, []byte(`{"Statement":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state.json")
	if err := os.WriteFile(state, []byte(`{"outputs":{"p":{"value":"{\"Statement\":[]}"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	plan := []byte(`{"planned_values":{"outputs":{"p":{"value":{"Statement":[]}}}}}`)
	noStdin := func() ([]byte, error) { t.Fatal("stdin read"); return nil, nil }

	for name, src := range map[string]PolicySource{
		"file":         {Files: []string{file}},
		"plan output":  {PlanOutput: "p"},
		"state output": {StateOutput: "p", StateFile: state},
	} {
		got, err := src.Load(plan, noStdin)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(got.Policies) != 1 || strings.ReplaceAll(string(got.Policies[0].Raw), " ", "") != `{"Statement":[]}` {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	if _, err := (PolicySource{Files: []string{filepath.Join(dir, "absent.json")}}).Load(nil, noStdin); err == nil || !strings.HasPrefix(err.Error(), "read policy: ") {
		t.Errorf("absent file: error %v, want a read policy error", err)
	}

	// Several files give several documents, in order, and a boundary file
	// gives the boundary, named by its path.
	second := filepath.Join(dir, "second.json")
	if err := os.WriteFile(second, []byte(`{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	boundary := filepath.Join(dir, "boundary.json")
	if err := os.WriteFile(boundary, []byte(`{"Statement":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := PolicySource{Files: []string{file, second}, BoundaryFile: boundary}.Load(nil, noStdin)
	if err != nil {
		t.Fatalf("several files: %v", err)
	}
	if len(got.Policies) != 2 || got.Policies[0].Name != file || got.Policies[1].Name != second {
		t.Errorf("documents = %+v, want %s then %s", got.Policies, file, second)
	}
	if got.Boundary == nil || got.Boundary.Name != boundary || !strings.Contains(string(got.Boundary.Raw), "Statement") {
		t.Errorf("boundary = %+v, want the text of %s", got.Boundary, boundary)
	}
	if _, err := (PolicySource{Files: []string{file, filepath.Join(dir, "absent.json")}}).Load(nil, noStdin); err == nil || !strings.Contains(err.Error(), "absent.json") {
		t.Errorf("absent second file: error %v, want it to name the file", err)
	}
	if _, err := (PolicySource{Files: []string{file}, BoundaryFile: filepath.Join(dir, "absent.json")}).Load(nil, noStdin); err == nil || !strings.HasPrefix(err.Error(), "read boundary: ") {
		t.Errorf("absent boundary: error %v, want a read boundary error", err)
	}
}

func TestCloudPrefix(t *testing.T) {
	if p, err := CloudPrefix("aws"); err != nil || p != "aws_" {
		t.Errorf("CloudPrefix(aws) = %q, %v", p, err)
	}
	if _, err := CloudPrefix(""); err == nil || err.Error() != "--cloud is required (supported: aws)" {
		t.Errorf("CloudPrefix(\"\") error = %v", err)
	}
	if _, err := CloudPrefix("gcp"); err == nil || err.Error() != `unsupported cloud "gcp" (supported: aws)` {
		t.Errorf("CloudPrefix(gcp) error = %v", err)
	}
}
