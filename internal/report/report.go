// Package report renders a check result as the text, github-annotations or
// json report of the validate command.
//
// New groups the findings once and resolves each finding's file location
// once. Every format renders from that one Report, so the counts in a report
// always match the groups it lists.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/check"
	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/principal"
)

// Format names an output format of the validate command.
type Format string

// The supported formats.
const (
	Text              Format = "text"
	GitHubAnnotations Format = "github-annotations"
	JSON              Format = "json"
	Policy            Format = "policy"
)

// ParseFormat returns the Format named s, or an error when s names none.
func ParseFormat(s string) (Format, error) {
	switch f := Format(s); f {
	case Text, GitHubAnnotations, JSON, Policy:
		return f, nil
	}
	return "", fmt.Errorf("unsupported format %q (supported: text, github-annotations, json, policy)", s)
}

// finding is a missing action with its file location resolved.
type finding struct {
	iam.MissingAction
	loc *hcl.Location // nil when the location is unknown
}

// findingKey groups the findings that differ only in what needs them.
type findingKey struct {
	action     string
	class      iam.Class
	condition  string
	unverified iam.UnverifiedReason
}

// excludedKey groups excluded actions by permission and reason.
type excludedKey struct {
	action string
	reason string
}

// group is a key and the items that share it.
type group[K comparable, T any] struct {
	key   K
	items []T
}

// groupBy partitions items by key. Groups come in the order their key first
// appears, and each group keeps its items in input order. Input order is plan
// order, which is stable for a given plan, so groupBy must not sort: the
// golden files in testdata/report pin the order.
func groupBy[K comparable, T any](items []T, key func(T) K) []group[K, T] {
	var groups []group[K, T]
	index := make(map[K]int)
	for _, it := range items {
		k := key(it)
		i, ok := index[k]
		if !ok {
			i = len(groups)
			index[k] = i
			groups = append(groups, group[K, T]{key: k})
		}
		groups[i].items = append(groups[i].items, it)
	}
	return groups
}

// Report is a check result grouped and located, ready to render.
type Report struct {
	// findings are in input order. The json report lists them one by one,
	// so its missing array counts findings, not groups.
	findings []finding
	// groups holds every finding group in first-seen order. missing and
	// unverified split it in two, keeping that order. The text headers and
	// the summary line count these two slices.
	groups     []group[findingKey, finding]
	missing    []group[findingKey, finding]
	unverified []group[findingKey, finding]

	// excluded is empty unless the report shows excluded findings.
	excluded       []iam.ExcludedAction
	excludedGroups []group[excludedKey, iam.ExcludedAction]

	// unresolved holds one group per resource type no schema source knows,
	// in first-seen order, each with the changes of that type.
	// unresolvedAllowed reports that they do not fail the run.
	unresolved        []group[string, finding]
	unresolvedAllowed bool
	// excludedUnresolved counts the unresolved types a config exclusion
	// covers, whether or not the report shows excluded findings.
	excludedUnresolved int

	checked int
	label   string // what checked counts
	needs   int    // declared needs checked
	// hasGaps reports that the result fails the run. It sets the json
	// status.
	hasGaps bool

	// principals are the mapped principals the run checked, with the
	// policy sources that may apply to their needs.
	principals []check.PrincipalSources
	// resourcesSkipped reports that the run checked mapped needs only,
	// without a --policy-* source.
	resourcesSkipped bool

	// skipped are the static-mode resource blocks that create no instance,
	// with the reason. They are reported in every format: a reader of the
	// report must be able to see what the check left out.
	skipped []check.Skipped

	// outOfBand are the static-mode create findings a config out_of_band
	// declaration covered, with the reason. They are reported in every
	// format, like skipped.
	outOfBand []iam.ExcludedAction

	// ephemeralHidden reports that the run checked a plan, whose JSON lists
	// no ephemeral resource, so no ephemeral block was checked. The text
	// report says so and points at static HCL mode.
	ephemeralHidden bool

	// required are the actions the run needs, which the policy format
	// prints. It is set only when the run asked for them.
	required []iam.RequiredAction
}

// New builds the report of res. locations gives the file and line of each
// resource block; it may be nil. Excluded findings appear in the report only
// when showExcluded is set.
func New(res check.Result, locations Locations, showExcluded bool) *Report {
	r := &Report{checked: res.Checked, label: res.Label, needs: res.Needs, unresolvedAllowed: res.UnresolvedAllowed, hasGaps: res.HasGaps(),
		principals: res.Principals, resourcesSkipped: res.PlanResourcesSkipped, skipped: res.Skipped,
		outOfBand: res.OutOfBand, ephemeralHidden: res.EphemeralNotVisible,
		required: res.Required}
	locate := func(m iam.MissingAction) finding {
		f := finding{MissingAction: m}
		if loc, ok := locations.Of(m); ok {
			f.loc = &loc
		}
		return f
	}
	for _, m := range res.Missing {
		r.findings = append(r.findings, locate(m))
	}
	var unresolved []finding
	for _, m := range res.Unresolved {
		unresolved = append(unresolved, locate(m))
	}
	r.unresolved = groupBy(unresolved, func(f finding) string { return f.ResourceType })
	excludedTypes := make(map[string]bool)
	for _, e := range res.Excluded {
		if e.Unresolved {
			excludedTypes[e.ResourceType] = true
		}
	}
	r.excludedUnresolved = len(excludedTypes)
	r.groups = groupBy(r.findings, func(f finding) findingKey {
		return findingKey{action: f.Action, class: f.Class, condition: f.ConditionAttribute, unverified: f.unverifiedReason()}
	})
	for _, g := range r.groups {
		if g.key.unverified != iam.ReasonNone {
			r.unverified = append(r.unverified, g)
		} else {
			r.missing = append(r.missing, g)
		}
	}
	if showExcluded {
		r.excluded = res.Excluded
		r.excludedGroups = groupBy(r.excluded, func(e iam.ExcludedAction) excludedKey {
			return excludedKey{action: excludedLabel(e.MissingAction), reason: e.Reason}
		})
	}
	return r
}

// Write renders the report in format f. The json and github-annotations
// reports go to stdout, where a CI step or the workflow runner reads them.
// The text report writes its findings to stderr, for a person, and its
// all-clear line to stdout. A report with an unresolved resource type never
// prints the all-clear line, even when the type is allowed or excluded: the
// tool did not check that type.
//
// Every format but json and policy starts stderr with the notices of a run
// with mapped principals (see notices). The json report carries the same
// facts in its policy_sources and plan_resources_skipped keys, and the policy
// format reads no policy and checks no mapped need. The policy format prints
// the policy document on stdout and nothing on stderr but the note naming the
// resource types it grants nothing for.
func (r *Report) Write(f Format, stdout, stderr io.Writer) {
	if f != JSON && f != Policy {
		fmt.Fprint(stderr, r.notices())
	}
	switch f {
	case Policy:
		fmt.Fprint(stdout, r.policy())
		fmt.Fprint(stderr, r.unresolvedPolicyNote())
	case JSON:
		fmt.Fprint(stdout, r.json())
	case GitHubAnnotations:
		if r.allCovered() {
			fmt.Fprintln(stdout, r.allClear())
		} else {
			if a := r.annotations(); a != "" {
				fmt.Fprintf(stdout, "%s\n", a)
			}
			fmt.Fprintln(stdout, r.summary())
			// The notice says the annotation list is longer than what
			// GitHub shows, so it goes after the summary and before the
			// excluded notices, which stay grouped at the end.
			if n := r.truncationNotice(); n != "" {
				fmt.Fprintln(stdout, n)
			}
		}
		fmt.Fprint(stdout, r.excludedAnnotations())
		fmt.Fprint(stdout, r.skippedAnnotations())
		fmt.Fprint(stdout, r.outOfBandAnnotations())
	default:
		if r.allCovered() {
			fmt.Fprintln(stdout, r.allClear())
		} else {
			if t := r.text(); t != "" {
				fmt.Fprintf(stderr, "%s\n", t)
			}
			fmt.Fprintln(stderr, r.summary())
		}
		fmt.Fprint(stderr, r.excludedText())
		fmt.Fprint(stderr, r.skippedText())
		fmt.Fprint(stderr, r.outOfBandText())
		fmt.Fprint(stderr, r.ephemeralText())
	}
}

// allCovered reports whether the report may say every required permission
// is covered: nothing is missing or unverified, and every resource type was
// resolved.
func (r *Report) allCovered() bool {
	return len(r.findings) == 0 && len(r.unresolved) == 0 && r.excludedUnresolved == 0
}

// allowedUnresolved counts the unresolved types that do not fail the run:
// those the run allows and those a config exclusion covers.
func (r *Report) allowedUnresolved() int {
	n := r.excludedUnresolved
	if r.unresolvedAllowed {
		n += len(r.unresolved)
	}
	return n
}

// checkedCount is the checked count in words, with what it counts and the
// declared needs: "1 resource change", "4 resource changes, 2 declared
// needs". The json report carries the plain label, so only the text lines
// use this.
func (r *Report) checkedCount() string {
	s := fmt.Sprintf("%d %s", r.checked, countNoun(r.checked, r.label))
	switch {
	case r.needs == 1:
		s += ", 1 declared need"
	case r.needs > 1:
		s += fmt.Sprintf(", %d declared needs", r.needs)
	}
	return s
}

// countNoun returns label for a count of n. A label is a plural noun with
// an optional note, as in "resource types (static HCL mode)", so a count of
// one drops the noun's final s.
func countNoun(n int, label string) string {
	if n != 1 {
		return label
	}
	noun, note, hasNote := strings.Cut(label, " (")
	noun = strings.TrimSuffix(noun, "s")
	if hasNote {
		return noun + " (" + note
	}
	return noun
}

// summary is the closing line of a report that is not all clear. It
// mentions unverified findings and unresolved types only when there are
// some. An unresolved type is allowed when the run allows them, and
// excluded when a config exclusion covers it.
func (r *Report) summary() string {
	permissions := "permissions"
	if len(r.missing) == 1 {
		permissions = "permission"
	}
	line := fmt.Sprintf("%s checked, %d distinct missing %s found", r.checkedCount(), len(r.missing), permissions)
	if len(r.unverified) > 0 {
		line += fmt.Sprintf(", %d unverified (%s)", len(r.unverified), r.unverifiedReasons())
	}
	if n := len(r.unresolved); n > 0 {
		line += ", " + resourceTypes(n) + " unresolved"
		if r.unresolvedAllowed {
			line += " (allowed)"
		}
	}
	if n := r.excludedUnresolved; n > 0 {
		line += ", " + resourceTypes(n) + " unresolved (excluded)"
	}
	return line + "."
}

// unverifiedReasons names the reasons the unverified findings carry, in the
// order they first appear, so the summary line says why the tool could not
// check them: "condition", "resource scope" or "condition, resource scope".
func (r *Report) unverifiedReasons() string {
	var reasons []string
	seen := map[string]bool{}
	for _, g := range r.unverified {
		name := g.key.unverified.String()
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		reasons = append(reasons, name)
	}
	return strings.Join(reasons, ", ")
}

// resourceTypes counts resource types in words: "1 resource type", "2
// resource types".
func resourceTypes(n int) string {
	if n == 1 {
		return "1 resource type"
	}
	return fmt.Sprintf("%d resource types", n)
}

// unresolvedTag marks a resource type no schema source knows.
const unresolvedTag = "[unresolved: no permission data]"

// excludedLabel names an excluded finding: its action, or for an unresolved
// type, the type and the unresolved tag.
func excludedLabel(m iam.MissingAction) string {
	if m.Unresolved {
		return m.ResourceType + " " + unresolvedTag
	}
	return m.Action
}

// allClear is the line of a report with no findings. A run that checked
// nothing covered nothing either, so it says so.
func (r *Report) allClear() string {
	if r.checked == 0 && r.needs == 0 {
		return "No resources to check."
	}
	return fmt.Sprintf("All required permissions covered (%s checked).", r.checkedCount())
}

// source names what needs the action: the terraform resource change, or the
// declared need and the resource it is on. A dependent action names the
// action AWS requires it with. The reason of the need follows in
// parentheses, so a reader sees why the action was wanted.
func source(m iam.MissingAction) string {
	var s string
	if m.Need == "" {
		s = fmt.Sprintf("%s (%s)", m.Address(), m.Change)
	} else {
		s = fmt.Sprintf("needs %q", m.Need)
		if m.Principal != "" {
			s += " of " + m.Principal
		}
		if m.NeedResource != "" {
			s += " on " + m.NeedResource
		}
		if m.Reason != "" {
			s += " (" + m.Reason + ")"
		}
	}
	if m.DependsOn != "" {
		s += ", required with " + m.DependsOn
	}
	return s
}

// grantNote says which resources the policy grants the action on, for a
// finding whose action the policy grants only on other resources. It is
// empty for a finding the policy does not grant at all.
func grantNote(m iam.MissingAction) string {
	if len(m.GrantedOn) == 0 {
		return ""
	}
	return "granted only on " + strings.Join(m.GrantedOn, ", ")
}

// boundaryNote says which limit policy makes the finding's action missing
// while the principal's other policies allow it: the permissions boundary of
// a plan check or a mapped principal, or a service control policy, a resource
// control policy, a session policy or a VPC endpoint policy the config
// supplies. It is empty for a finding that no limit causes.
func boundaryNote(m iam.MissingAction) string {
	switch {
	case m.Boundary != "":
		return "not allowed by the permissions boundary " + m.Boundary
	case m.LimitKind == principal.KindVPCEndpointPolicy:
		return "not allowed by the policy of VPC endpoint " + m.LimitName
	case m.LimitKind == principal.KindSCP:
		return "not allowed by the service control policy " + m.LimitName
	case m.LimitKind == principal.KindRCP:
		return "not allowed by the resource control policy " + m.LimitName
	case m.LimitKind == principal.KindSessionPolicy:
		return "not allowed by the session policy " + m.LimitName
	}
	return ""
}

// classTag is the tag of a permission class in every format. The json
// report keeps the brackets, as it always has. A finding with no action has
// no tag.
func classTag(c iam.Class) string {
	switch c {
	case iam.ClassManagement:
		return "[required]"
	case iam.ClassOptional:
		return "[optional]"
	case iam.ClassDataPlane:
		return "[data-plane]"
	default:
		return ""
	}
}

// unverifiedReason returns why the tool could not check the finding's grant,
// or iam.ReasonNone when it could.
func (f finding) unverifiedReason() iam.UnverifiedReason {
	switch {
	case f.ConditionUnverified:
		return iam.ReasonCondition
	case f.ResourceScopeUnverified:
		return iam.ReasonResourceScope
	case f.PolicyUnknownUnverified:
		return iam.ReasonPolicyUnknown
	case f.CrossAccountUnverified:
		return iam.ReasonCrossAccount
	default:
		return iam.ReasonNone
	}
}

// unverifiedTag marks a finding whose coverage depends on a grant the tool
// cannot check: a resource scope it cannot derive, a condition it cannot
// evaluate, a policy source whose text the plan does not show, or a resource
// policy in another account (--strict-resources).
func unverifiedTag(reason iam.UnverifiedReason) string {
	if reason == iam.ReasonNone {
		return ""
	}
	return "[unverified: " + reason.String() + "]"
}
