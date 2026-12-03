package iam

import (
	"fmt"
	"path"
	"strings"
)

// OutOfBand declares a resource whose creation the run's principal never
// performs, such as a secret an operator applies by hand. Static HCL mode has
// no state, so without the declaration it reports every create action the
// policy lacks for that resource. The declaration drops those findings and
// reports them separately, with the reason, so a reader still sees what the
// check left out. Plan mode ignores it: a plan shows when the resource does
// not exist yet, so a create it lists is real.
type OutOfBand struct {
	// Resource matches the resource type ("aws_secretsmanager_secret"), or
	// the type and name with its module
	// ("module.app.aws_secretsmanager_secret.handoff"), with the same glob
	// rules as an exclusion's resource. Required.
	Resource string `json:"resource"`
	// Reason says why the principal never creates the resource, for the
	// audit trail. Required.
	Reason string `json:"reason"`
}

// ValidateOutOfBand checks the out_of_band list of a config file.
func ValidateOutOfBand(rules []OutOfBand) error {
	for i := range rules {
		r := &rules[i]
		if strings.TrimSpace(r.Resource) == "" {
			return fmt.Errorf("out_of_band[%d]: resource is required", i)
		}
		if _, err := path.Match(r.Resource, ""); err != nil {
			return fmt.Errorf("out_of_band[%d]: invalid resource pattern %q: %w", i, r.Resource, err)
		}
		if strings.TrimSpace(r.Reason) == "" {
			return fmt.Errorf("out_of_band[%d]: reason is required", i)
		}
	}
	return nil
}

// ApplyOutOfBand drops the create findings of resources a declaration covers,
// and returns them with the declaration's reason. Input order is preserved.
// A finding from a declared need, and a finding for any change other than a
// create, stays: the declaration says this principal never creates the
// resource, not that it never touches it.
func ApplyOutOfBand(missing []MissingAction, rules []OutOfBand) (kept []MissingAction, outOfBand []ExcludedAction) {
	for _, m := range missing {
		if o, ok := matchOutOfBand(m, rules); ok {
			outOfBand = append(outOfBand, ExcludedAction{MissingAction: m, Reason: o.Reason})
			continue
		}
		kept = append(kept, m)
	}
	return kept, outOfBand
}

// matchOutOfBand returns the first declaration that covers m's create, if any.
func matchOutOfBand(m MissingAction, rules []OutOfBand) (OutOfBand, bool) {
	if m.Change != "create" || m.Need != "" {
		return OutOfBand{}, false
	}
	for _, o := range rules {
		if resourceMatches(o.Resource, m) {
			return o, true
		}
	}
	return OutOfBand{}, false
}
