package check

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// Document is one IAM policy document as a source gives it: the raw JSON and
// the name that a finding or an error calls it by, such as the file path or
// the name of the output it came from.
type Document struct {
	Name string
	Raw  []byte
}

// Documents are the policy documents a run checks: the identity policies, in
// the order they were given, and the permissions boundary, when one is given.
// An empty Boundary leaves the boundary out, as AWS does for a role that has
// none.
type Documents struct {
	Policies []Document
	Boundary *Document
}

// PolicySource says where the validate command reads the policy: one or more
// files, an output of the plan, or an output of a state. At most one of
// Files, PlanOutput and StateOutput is set. BoundaryFile names the
// permissions boundary document, if the role has one.
type PolicySource struct {
	Files       []string // --policy-file, repeatable
	PlanOutput  string   // --policy-from-plan-output
	StateOutput string   // --policy-from-state-output
	// StateFile is the state JSON StateOutput reads (--state-file). Empty
	// or "-" means stdin.
	StateFile string
	// BoundaryFile is the permissions boundary document the policies are
	// limited by (--boundary-file).
	BoundaryFile string
	// Optional lets a plan-mode run go without a source, because every
	// need it selects is a mapped need (see MappedOnly). Such a run skips
	// the plan's resources.
	Optional bool
}

// Given reports whether a --policy-* flag names a source.
func (s PolicySource) Given() bool {
	return len(s.Files) > 0 || s.PlanOutput != "" || s.StateOutput != ""
}

// stateFromStdin reports whether the policy comes from a state read from
// stdin.
func (s PolicySource) stateFromStdin() bool {
	return s.StateOutput != "" && (s.StateFile == "" || s.StateFile == "-")
}

// Validate checks the selection rules. Plan mode needs exactly one source,
// or none when Optional is set. Static HCL mode has no plan or state, so
// only Files applies there. Static mode reads Files only when there is
// something to check, so they may be empty. A boundary needs a policy to
// limit: a boundary alone grants nothing, so it is a usage error.
func (s PolicySource) Validate(static bool) error {
	if static {
		if s.PlanOutput != "" || s.StateOutput != "" {
			return fmt.Errorf("--policy-from-plan/output not applicable in static HCL mode (no plan available)")
		}
		if s.BoundaryFile != "" && len(s.Files) == 0 {
			return fmt.Errorf("--boundary-file needs a policy to limit: pass --policy-file")
		}
		return nil
	}
	n := 0
	for _, given := range []bool{len(s.Files) > 0, s.PlanOutput != "", s.StateOutput != ""} {
		if given {
			n++
		}
	}
	switch {
	case n == 0 && s.BoundaryFile != "":
		return fmt.Errorf("--boundary-file needs a policy to limit: pass --policy-file, --policy-from-plan-output, or --policy-from-state-output")
	case n == 0 && s.Optional:
		return nil
	case n == 0:
		return fmt.Errorf("one of --policy-file, --policy-from-plan-output, or --policy-from-state-output is required")
	case n > 1:
		return fmt.Errorf("only one of --policy-file, --policy-from-plan-output, or --policy-from-state-output may be specified")
	}
	return nil
}

// Load reads the policy documents. planRaw is the plan the PlanOutput is read
// from. readStdin reads the state when StateFile is empty or "-". An output
// may hold the policy as a JSON string or as an object. Each --policy-file
// gives one document, in the order given, and BoundaryFile one boundary.
func (s PolicySource) Load(planRaw []byte, readStdin func() ([]byte, error)) (Documents, error) {
	var docs Documents
	if s.BoundaryFile != "" {
		raw, err := os.ReadFile(s.BoundaryFile)
		if err != nil {
			return Documents{}, fmt.Errorf("read boundary: %w", err)
		}
		docs.Boundary = &Document{Name: s.BoundaryFile, Raw: raw}
	}
	switch {
	case s.PlanOutput != "":
		v, err := plan.ParseOutput(planRaw, s.PlanOutput)
		if err != nil {
			return Documents{}, fmt.Errorf("read policy from plan output: %w", err)
		}
		docs.Policies = []Document{{Name: s.PlanOutput, Raw: unwrapJSONString(v)}}
		return docs, nil
	case s.StateOutput != "":
		var stateRaw []byte
		var err error
		if s.stateFromStdin() {
			stateRaw, err = readStdin()
		} else {
			stateRaw, err = os.ReadFile(s.StateFile)
		}
		if err != nil {
			return Documents{}, fmt.Errorf("read state: %w", err)
		}
		v, err := plan.ParseStateOutput(stateRaw, s.StateOutput)
		if err != nil {
			return Documents{}, fmt.Errorf("read policy from state output: %w", err)
		}
		docs.Policies = []Document{{Name: s.StateOutput, Raw: unwrapJSONString(v)}}
		return docs, nil
	default:
		for _, f := range s.Files {
			raw, err := os.ReadFile(f)
			if err != nil {
				if len(s.Files) == 1 {
					return Documents{}, fmt.Errorf("read policy: %w", err)
				}
				return Documents{}, fmt.Errorf("read policy %s: %w", f, err)
			}
			docs.Policies = append(docs.Policies, Document{Name: f, Raw: raw})
		}
		return docs, nil
	}
}

// unwrapJSONString returns the string a JSON string value holds, such as
// the output of jsonencode, or any other value as it is.
func unwrapJSONString(raw json.RawMessage) []byte {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return []byte(s)
	}
	return raw
}

// CloudPrefix checks the --cloud name and returns the resource type prefix
// of that cloud. Only aws is supported.
func CloudPrefix(name string) (string, error) {
	switch name {
	case "":
		return "", fmt.Errorf("--cloud is required (supported: aws)")
	case "aws":
		return "aws_", nil
	}
	return "", fmt.Errorf("unsupported cloud %q (supported: aws)", name)
}
