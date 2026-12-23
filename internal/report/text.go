package report

import (
	"fmt"
	"strings"
)

// text renders the findings for a person. Each group is one action line
// followed by the resources that need it. Unverified groups get a section of
// their own after the missing ones, and unresolved resource types one after
// that. A resource with a known location gets its file and line.
func (r *Report) text() string {
	var b strings.Builder
	if len(r.missing) > 0 {
		fmt.Fprintf(&b, "Missing IAM permissions (%d):\n", len(r.missing))
		writeGroups(&b, r.missing)
	}
	if len(r.unverified) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "Unverified IAM permissions (%d), granted only where the tool cannot check the grant:\n", len(r.unverified))
		writeGroups(&b, r.unverified)
	}
	if len(r.unresolved) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		allowed := ""
		if r.unresolvedAllowed {
			allowed = " (allowed)"
		}
		fmt.Fprintf(&b, "Unresolved resource types (%d), no permission data%s:\n", len(r.unresolved), allowed)
		for _, g := range r.unresolved {
			fmt.Fprintf(&b, "  %s\n", g.key)
			writeSources(&b, g.items)
		}
	}
	return b.String()
}

// writeGroups writes one action line per group, each followed by the
// resources that need the action. A condition tag replaces the class tag.
func writeGroups(b *strings.Builder, groups []group[findingKey, finding]) {
	for _, g := range groups {
		line := g.key.action
		if g.key.condition != "" {
			line += fmt.Sprintf(" [conditional: %s]", g.key.condition)
		} else if tag := classTag(g.key.class); tag != "" {
			line += " " + tag
		}
		if tag := unverifiedTag(g.key.unverified); tag != "" {
			line += " " + tag
		}
		fmt.Fprintf(b, "  %s\n", line)
		writeSources(b, g.items)
	}
}

// writeSources writes one line per finding naming what needs it, with its
// file and line when known.
func writeSources(b *strings.Builder, findings []finding) {
	for _, f := range findings {
		resourceLine := "    → " + source(f.MissingAction)
		if f.loc != nil {
			resourceLine += fmt.Sprintf(" [%s:%d]", f.loc.Path, f.loc.Line)
		}
		b.WriteString(resourceLine + "\n")
		if note := grantNote(f.MissingAction); note != "" {
			b.WriteString("      " + note + "\n")
		}
		if note := boundaryNote(f.MissingAction); note != "" {
			b.WriteString("      " + note + "\n")
		}
	}
}

// excludedText renders the excluded findings, one entry per (action, reason)
// group. It is empty when the report shows no excluded findings.
func (r *Report) excludedText() string {
	if len(r.excludedGroups) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Excluded (per config) (%d):\n", len(r.excludedGroups))
	for _, g := range r.excludedGroups {
		fmt.Fprintf(&b, "  %s\n", g.key.action)
		if g.key.reason != "" {
			fmt.Fprintf(&b, "    reason: %s\n", g.key.reason)
		}
		for _, e := range g.items {
			fmt.Fprintf(&b, "    → %s\n", source(e.MissingAction))
		}
	}
	return b.String()
}

// skippedText renders the resource blocks that create no instance, one
// entry each, with the reason the parser worked out. It is empty when no
// block was skipped.
func (r *Report) skippedText() string {
	if len(r.skipped) == 0 {
		return ""
	}
	var b strings.Builder
	if len(r.skipped) == 1 {
		b.WriteString("Skipped, no instance is created (1):\n")
	} else {
		fmt.Fprintf(&b, "Skipped, no instance is created (%d):\n", len(r.skipped))
	}
	for _, s := range r.skipped {
		where := ""
		if s.File != "" {
			where = fmt.Sprintf(" [%s:%d]", s.File, s.Line)
		}
		fmt.Fprintf(&b, "  %s%s\n", s.Resource, where)
		if s.Reason != "" {
			fmt.Fprintf(&b, "    reason: %s\n", s.Reason)
		}
	}
	return b.String()
}

// ephemeralText is the notice a plan-mode text report ends with: terraform's
// plan JSON lists no ephemeral resource, in resource_changes or in the
// configuration section, so a plan-mode check cannot see an ephemeral block.
// Static HCL mode checks one. It is empty in every other run.
func (r *Report) ephemeralText() string {
	if !r.ephemeralHidden {
		return ""
	}
	return "Note: ephemeral resources are not visible to plan mode; terraform's plan JSON lists none. " +
		"Run static HCL mode (--terraform-root without --plan-file) to check them.\n"
}

// outOfBandText renders the create findings a config out_of_band declaration
// covered, one entry each, with the declaration's reason. It is empty when no
// finding matched.
func (r *Report) outOfBandText() string {
	if len(r.outOfBand) == 0 {
		return ""
	}
	var b strings.Builder
	if len(r.outOfBand) == 1 {
		b.WriteString("Created outside this principal (1):\n")
	} else {
		fmt.Fprintf(&b, "Created outside this principal (%d):\n", len(r.outOfBand))
	}
	for _, e := range r.outOfBand {
		fmt.Fprintf(&b, "  %s on %s (%s)\n", e.Action, e.Address(), e.Change)
		if e.Reason != "" {
			fmt.Fprintf(&b, "    reason: %s\n", e.Reason)
		}
	}
	return b.String()
}
