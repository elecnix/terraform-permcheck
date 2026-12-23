package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runFlags runs action/flags.sh with env and returns the flags it builds,
// one per line.
func runFlags(t *testing.T, env ...string) string {
	t.Helper()
	script := `. "$1/action/flags.sh"
permcheck_flags
printf '%s\n' "${flags[@]}"`
	// The runner runs a bash step as `bash -e`, so a flag that a blank line
	// or an empty input leaves out fails here too.
	cmd := exec.Command("bash", "-eo", "pipefail", "-c", script, "bash", ".")
	cmd.Env = append([]string{
		"PATH=" + os.Getenv("PATH"),
		"INPUT_CLOUD=aws",
		"INPUT_FORMAT=github-annotations",
	}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash flags.sh: %v\n%s", err, out)
	}
	return string(out)
}

// TestActionFlags_PolicyFilesAndBoundary checks that the action's policy-file
// input gives one --policy-file flag per line, so one path with spaces keeps
// working and several lines name several policies, and that boundary-file
// gives --boundary-file.
func TestActionFlags_PolicyFilesAndBoundary(t *testing.T) {
	got := runFlags(t, "INPUT_POLICY_FILE=deploy policy.json")
	want := "validate\n--cloud\naws\n--format\ngithub-annotations\n--policy-file\ndeploy policy.json\n"
	if got != want {
		t.Errorf("one policy file with a space:\ngot:\n%s\nwant:\n%s", got, want)
	}

	got = runFlags(t, "INPUT_POLICY_FILE=\n  policies/core.json  \n\npolicies/backup.json\n", "INPUT_BOUNDARY_FILE=policies/boundary.json")
	want = "validate\n--cloud\naws\n--format\ngithub-annotations\n--policy-file\npolicies/core.json\n--policy-file\npolicies/backup.json\n--boundary-file\npolicies/boundary.json\n"
	if got != want {
		t.Errorf("two policy files and a boundary:\ngot:\n%s\nwant:\n%s", got, want)
	}

	got = runFlags(t)
	want = "validate\n--cloud\naws\n--format\ngithub-annotations\n"
	if got != want {
		t.Errorf("no policy files:\ngot:\n%s\nwant:\n%s", got, want)
	}

	// An empty policy-file input, and one whose last line is blank as a YAML
	// `|` block sends it, still give every flag that follows.
	got = runFlags(t, "INPUT_POLICY_FILE=", "INPUT_BOUNDARY_FILE=b.json", "INPUT_PRINCIPAL=deploy")
	want = "validate\n--cloud\naws\n--format\ngithub-annotations\n--boundary-file\nb.json\n--principal\ndeploy\n"
	if got != want {
		t.Errorf("empty policy file:\ngot:\n%s\nwant:\n%s", got, want)
	}
	got = runFlags(t, "INPUT_POLICY_FILE=a.json\nb.json\n\n", "INPUT_BOUNDARY_FILE=b.json")
	want = "validate\n--cloud\naws\n--format\ngithub-annotations\n--policy-file\na.json\n--policy-file\nb.json\n--boundary-file\nb.json\n"
	if got != want {
		t.Errorf("policy file with a blank last line:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

// TestActionYAML_WiresNewInputs checks that action.yml declares the
// boundary-file input, passes both new inputs into the check step, and
// builds the flags with action/flags.sh.
func TestActionYAML_WiresNewInputs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(".", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"\n  boundary-file:\n",
		"INPUT_BOUNDARY_FILE: ${{ inputs.boundary-file }}",
		"INPUT_POLICY_FILE: ${{ inputs.policy-file }}",
		"ACTION_PATH: ${{ github.action_path }}",
		`source "$ACTION_PATH/action/flags.sh"`,
		"permcheck_flags",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("action.yml does not hold %q", want)
		}
	}
}
