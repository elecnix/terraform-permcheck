package report

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/iam"
)

// Policy document.
//
// The policy format prints the IAM policy document a run needs, so a user who
// starts from nothing can attach it to the deploy role and refine it. Each
// statement grants the actions one source needs on one target, named the way
// the config's needs name a statement in its sid. The output is deterministic:
// statements come in Sid order, and each statement's actions and resources
// are sorted and without duplicates.

// policyVersion is the IAM policy language version of every document printed.
const policyVersion = "2012-10-17"

// policyDocument is the IAM policy document the policy format prints.
type policyDocument struct {
	Version   string            `json:"Version"`
	Statement []policyStatement `json:"Statement"`
}

// policyStatement is one statement of the printed document: an Allow of the
// statement's actions on its resources.
type policyStatement struct {
	Sid      string   `json:"Sid"`
	Effect   string   `json:"Effect"`
	Action   []string `json:"Action"`
	Resource []string `json:"Resource"`
}

// policy is the document of the run's required actions.
func (r *Report) policy() string {
	doc := policyDocument{Version: policyVersion, Statement: []policyStatement{}}

	// A group is one source and one target: the resources the statement
	// grants on. A target the plan does not show, and an action IAM
	// authorizes on "*", group under "*".
	type groupKey struct{ source, resources string }
	type group struct {
		key     groupKey
		source  string
		actions []string
		res     []string
	}
	var groups []*group
	index := make(map[groupKey]*group)
	for _, req := range r.required {
		source := requiredSource(req.MissingAction)
		res := requiredResources(req)
		k := groupKey{source: source, resources: strings.Join(res, "\x00")}
		g, ok := index[k]
		if !ok {
			g = &group{key: k, source: source, res: res}
			index[k] = g
			groups = append(groups, g)
		}
		g.actions = append(g.actions, req.Action)
	}

	// A source with one target names its one statement; a source with several
	// adds the service of each target, so the Sid tells the statements apart.
	perSource := make(map[string]int, len(groups))
	for _, g := range groups {
		perSource[g.source]++
	}
	used := make(map[string]bool, len(groups))
	for _, g := range groups {
		base := policySidBase(g.source)
		if perSource[g.source] > 1 {
			base += "On" + policySidBase(targetLabel(g.res))
		}
		doc.Statement = append(doc.Statement, policyStatement{
			Sid:      uniqueSid(base, used),
			Effect:   "Allow",
			Action:   sortedUnique(g.actions),
			Resource: g.res,
		})
	}
	slices.SortFunc(doc.Statement, func(a, b policyStatement) int { return strings.Compare(a.Sid, b.Sid) })

	out, _ := json.MarshalIndent(doc, "", "  ")
	return string(out) + "\n"
}

// requiredSource names what needs an action: the terraform address of the
// resource change, or the sid of the declared need.
func requiredSource(m iam.MissingAction) string {
	if m.Need != "" {
		return "needs." + m.Need
	}
	if addr := m.Address(); addr != "" {
		return addr
	}
	return "statement"
}

// requiredResources returns the resources the statement that grants req
// lists, sorted and without duplicates: "*" when the plan shows no target or
// IAM authorizes the action on every resource, and the forms of the targets'
// ARNs otherwise.
func requiredResources(req iam.RequiredAction) []string {
	if req.EveryResource || len(req.Resources) == 0 {
		return []string{"*"}
	}
	return sortedUnique(req.Resources)
}

// sortedUnique returns the strings of list, sorted and without duplicates.
func sortedUnique(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

// policySidBase turns a name into the alphanumeric part of a Sid: IAM rejects
// a Sid with any other character, so a terraform address such as
// "module.prod.aws_sqs_queue.q[0]" becomes "ModuleProdAwsSqsQueueQ0".
func policySidBase(name string) string {
	var b strings.Builder
	upper := true
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			if upper && r >= 'a' && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			upper = false
		default:
			upper = true
		}
	}
	if b.Len() == 0 {
		return "Statement"
	}
	return b.String()
}

// maxSidLen is the longest Sid IAM accepts.
const maxSidLen = 128

// targetLabel names a statement's target for a Sid suffix: the service of the
// first ARN form, such as "Iam" for "arn:*:iam::*:role/app", or "All" for "*".
func targetLabel(resources []string) string {
	if len(resources) == 0 || resources[0] == "*" {
		return "all"
	}
	parts := strings.SplitN(resources[0], ":", 4)
	if len(parts) < 3 || parts[0] != "arn" || parts[2] == "" {
		return "target"
	}
	return parts[2]
}

// uniqueSid returns base, or base with the first counter that makes it unique
// among the document's statements. The result is cut to the length IAM
// accepts, room for the counter included: the suffix and a counter are added
// after the source and the target are named, so the length is capped here and
// nowhere else.
func uniqueSid(base string, used map[string]bool) string {
	sid := truncateSid(base, "")
	for n := 2; used[sid]; n++ {
		suffix := fmt.Sprintf("%d", n)
		sid = truncateSid(base, suffix) + suffix
	}
	used[sid] = true
	return sid
}

// truncateSid returns base cut to leave room for suffix within maxSidLen.
func truncateSid(base, suffix string) string {
	if len(base)+len(suffix) <= maxSidLen {
		return base
	}
	return base[:maxSidLen-len(suffix)]
}

// unresolvedPolicyNote tells a reader of the policy format which resource
// types the document grants nothing for, since their type is unknown to every
// schema source.
func (r *Report) unresolvedPolicyNote() string {
	if len(r.unresolved) == 0 {
		return ""
	}
	var b strings.Builder
	for _, g := range r.unresolved {
		var addresses []string
		for _, f := range g.items {
			addresses = append(addresses, f.Address())
		}
		fmt.Fprintf(&b, "Note: no permission data for resource type %s (%s); the document grants nothing for it.\n", g.key, strings.Join(addresses, ", "))
	}
	return b.String()
}
