// Package check runs the validate pipeline once for both input modes: parse
// the policy, resolve each resource type's schema, validate the resource
// changes against the policy, check the declared needs, and apply config
// exclusions. The caller reads
// the input and renders the Result; check does neither.
package check

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/elecnix/terraform-permcheck/internal/cloud"
	"github.com/elecnix/terraform-permcheck/internal/hcl"
	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/permdata"
	"github.com/elecnix/terraform-permcheck/internal/plan"
	"github.com/elecnix/terraform-permcheck/internal/policy"
	"github.com/elecnix/terraform-permcheck/internal/principal"
	"github.com/elecnix/terraform-permcheck/internal/provideraws"
)

// ProviderSource names where the default chain reads provider-source
// requirements from.
type ProviderSource string

const (
	// SourceEmbedded reads the table built into the binary. It needs no
	// clone and no parse. It is the default.
	SourceEmbedded ProviderSource = "embedded"
	// SourceLive clones terraform-provider-aws at the chosen provider ref
	// into the provider cache and parses its Go source, as releases before
	// the embedded table did. It is for developing the parser.
	SourceLive ProviderSource = "live"
)

// ProviderSourceEnv names the environment variable that selects the provider
// source when --provider-source is not given.
const ProviderSourceEnv = "PERMCHECK_PROVIDER_SOURCE"

// ParseProviderSource reads a provider source name. The empty string means
// SourceEmbedded.
func ParseProviderSource(s string) (ProviderSource, error) {
	switch ProviderSource(strings.ToLower(s)) {
	case "", SourceEmbedded:
		return SourceEmbedded, nil
	case SourceLive:
		return SourceLive, nil
	}
	return "", fmt.Errorf("unknown provider source %q (supported: %s, %s)", s, SourceEmbedded, SourceLive)
}

// ResolverFor returns the resolver chain of a provider source for provider
// ref, one of the embedded table's refs, or "" for the newest. Each chain is
// built on the first call and shared for the life of the process, so the
// table is decoded, or the provider source parsed, once however many checks
// run. The live chain reads the provider cache directory when it is built.
func ResolverFor(src ProviderSource, ref string) iam.Resolver {
	resolvers.mu.Lock()
	defer resolvers.mu.Unlock()
	key := resolverKey{src, ref}
	if r, ok := resolvers.chains[key]; ok {
		return r
	}
	if resolvers.chains == nil {
		resolvers.chains = make(map[resolverKey]iam.Resolver)
	}
	r := cloud.NewChainProvider(providers(src, ref)...)
	resolvers.chains[key] = r
	return r
}

// providers lists the chain of a provider source for provider ref, most
// precise first. The live parse replaces the embedded table rather than
// following it. Both list the same operations, so a live parse after the
// table would fill the table's incomplete operations with the same calls,
// mark them complete, and keep CloudFormation from filling them.
func providers(src ProviderSource, ref string) []iam.Resolver {
	var first iam.Resolver = permdata.Embedded()
	if ref != "" {
		first = permdata.Embedded().At(ref)
	}
	if src == SourceLive {
		if ref == "" {
			ref = provideraws.DefaultProviderRef
		}
		first = provideraws.NewSourceProviderAt(ref)
	}
	return []iam.Resolver{first, cloud.NewAWSProvider()}
}

type resolverKey struct {
	src ProviderSource
	ref string
}

var resolvers struct {
	mu     sync.Mutex
	chains map[resolverKey]iam.Resolver
}

// Filter holds the filter settings of the validate command.
type Filter struct {
	// NoFilter reports every permission class (--no-filter).
	NoFilter bool
	// OnlyRequired drops conditional permissions (--only-required).
	OnlyRequired bool
	// StrictResources reports a grant scoped to a target the tool cannot
	// derive as unverified (--strict-resources or the strict_resources
	// config key). Static mode has no ARNs, so there it checks every scoped
	// grant.
	StrictResources bool
}

// config maps the settings onto an iam.FilterConfig. OnlyRequired and
// StrictResources apply on top of NoFilter, so both flags together still
// drop conditional permissions.
func (f Filter) config() iam.FilterConfig {
	cfg := iam.DefaultFilter()
	if f.NoFilter {
		cfg = iam.FilterConfig{} // all zero values = no filtering
	}
	if f.OnlyRequired {
		cfg.ExcludeConditional = true
	}
	cfg.StrictResources = f.StrictResources
	return cfg
}

// Input is what a check runs over: the resource changes of a terraform plan,
// or the resource blocks of a terraform root in static HCL mode.
type Input struct {
	changes []*plan.ResourceChange
	data    []plan.DataSource
	blocks  []hcl.ResourceBlock
	static  bool
}

// FromPlan returns the input for plan mode.
func FromPlan(changes []*plan.ResourceChange) Input {
	return Input{changes: changes}
}

// WithDataSources returns the input with the data sources of the plan (see
// plan.ParseDataSources). The needs of a mapped principal read the text of
// a managed policy outside the plan from a data "aws_iam_policy" source.
func (in Input) WithDataSources(data []plan.DataSource) Input {
	in.data = data
	return in
}

// FromHCL returns the input for static HCL mode. Static mode does not know
// what terraform would change, so it checks every resource type it finds,
// except a block that creates no instance: hcl.ParseDir marks a block whose
// count or for_each is zero for every module call absent, with the reason.
// An import block is checked as an import of the type its to address names.
func FromHCL(blocks []hcl.ResourceBlock) Input {
	return Input{blocks: blocks, static: true}
}

// label names what the input counts, for the report.
func (in Input) label() string {
	if in.static {
		return "resource types (static HCL mode)"
	}
	return "resource changes"
}

// empty reports whether the input has nothing to check. A plan of no-op
// changes has none.
func (in Input) empty() bool {
	return countResources(in.changes) == 0 && len(in.blocks) == 0
}

// countResources counts the resources whose changes need a check. A replace
// is checked as a delete and a create of one resource, so it counts once. A
// no-op is not checked and does not count.
func countResources(changes []*plan.ResourceChange) int {
	seen := make(map[string]bool, len(changes))
	n := 0
	for i, rc := range changes {
		if !rc.Checked() {
			continue
		}
		// A change without an address (a test, say) counts on its own.
		key := rc.Address
		if key == "" {
			key = fmt.Sprint(i)
		}
		if !seen[key] {
			seen[key] = true
			n++
		}
	}
	return n
}

// Options configure a check.
type Options struct {
	Filter Filter
	// Exclusions are the config exclusions. Matching gaps move from
	// Result.Missing to Result.Excluded.
	Exclusions []iam.Exclusion
	// OutOfBand are the config's out_of_band declarations. In static mode a
	// matching create finding moves from Result.Missing to
	// Result.OutOfBand.
	OutOfBand []iam.OutOfBand
	// Resolver supplies schemas. Nil means ResolverFor(SourceEmbedded): the
	// embedded provider-source table, then the CloudFormation schema registry.
	Resolver iam.Resolver
	// Needs are the declared needs from the config. Run checks the ones that
	// Principal selects (see iam.SelectNeeds).
	Needs []iam.Need
	// Principal selects the needs declared for one principal (--principal).
	Principal string
	// Principals is the config's principals map. A need whose principal
	// label is a key of it is a mapped need: it is checked against the
	// policies the plan attaches to the role, not against the --policy-*
	// document. Without Principal, Run checks the needs of every mapped
	// principal.
	Principals map[string]principal.Entry
	// ResourceControlPolicies is the config's resource_control_policies
	// map: the account id or ARN pattern of the resources an RCP covers to
	// the files of its policy documents. A mapped need on a matching
	// resource must also pass them.
	ResourceControlPolicies map[string][]string
	// ResourceAccounts is the config's resource_accounts map: the ARN of a
	// resource whose ARN has no account field to the account that holds it.
	ResourceAccounts map[string]string
	// ResourcePolicies is the config's resource_policies map: the ARN of a
	// resource to the file of its resource policy.
	ResourcePolicies map[string]string
	// AllowUnresolvedTypes keeps unresolved resource types from failing the
	// run (--allow-unresolved-types or the allow_unresolved_types config
	// key). They are still reported.
	AllowUnresolvedTypes bool
	// RequirementsOnly fills Result.Required with the actions the run needs
	// and checks no policy: Result.Missing stays empty, the policy is never
	// loaded, and the needs of mapped principals are left out, since those
	// belong to another role. The policy format (--format policy) sets it.
	RequirementsOnly bool
}

// Result is the outcome of a check, ready for the report layer.
type Result struct {
	// Missing are the gaps that remain after exclusions.
	Missing []iam.MissingAction
	// Excluded are the gaps a config exclusion matched.
	Excluded []iam.ExcludedAction
	// OutOfBand are the create findings a config out_of_band declaration
	// covered, with its reason. Static mode only.
	OutOfBand []iam.ExcludedAction
	// Checked counts the resources with a change in plan mode and distinct
	// resource types in static mode. Neither count includes an unresolved type.
	Checked int
	// Label names what Checked counts.
	Label string
	// Needs counts the declared needs checked.
	Needs int
	// Unresolved are the resource changes whose type no schema source
	// knows, after exclusions. The tool has no permission data for them.
	Unresolved []iam.MissingAction
	// UnresolvedAllowed reports that unresolved types do not fail the run.
	UnresolvedAllowed bool
	// Principals are the mapped principals whose needs the run checked, in
	// label order, with the policy sources that may apply to those needs.
	// It is empty when the run checked no mapped need.
	Principals []PrincipalSources
	// PlanResourcesSkipped reports that the run had no --policy-* source,
	// so it checked the needs of mapped principals only and not the
	// plan's resources.
	PlanResourcesSkipped bool
	// Skipped are the resource blocks of a static run that create no
	// instance, because their count or for_each is zero for every module
	// call that reaches them. Each carries the reason, and none of them
	// needs a permission to create.
	Skipped []Skipped
	// EphemeralNotVisible reports that the run is a plan-mode run, whose plan
	// JSON lists no ephemeral resource, so it checked no ephemeral block.
	// Static HCL mode checks them.
	EphemeralNotVisible bool
	// Required are the actions the run needs, after the config's exclusions
	// and out_of_band declarations. It is set only when
	// Options.RequirementsOnly asks for it.
	Required []iam.RequiredAction
}

// Skipped is a resource block that no module call creates.
type Skipped struct {
	// Resource is the block's type and name, such as aws_iam_role.reader.
	Resource string
	// File is the path of the block's file, relative to the terraform root,
	// and Line is where the block starts.
	File string
	Line int
	// Reason is why the block creates no instance, worked out from the
	// module calls and the variable values they pass.
	Reason string
}

// PrincipalSources is a mapped principal and the policy sources that may
// apply to its checked needs.
type PrincipalSources struct {
	// Label is the principal's key in the principals map.
	Label string
	// Address is the terraform address of its role or user. It is empty for
	// a principal outside the plan.
	Address string
	// Name and ARN are the name or the ARN that the principals map gives a
	// role or user outside the plan. Exactly one of Address, Name and ARN is
	// set.
	Name, ARN string
	// User is true when the principal is an IAM user, and false for a role.
	User bool
	// Complete is true when the plan shows every policy of the principal
	// (see principal.Result.Complete).
	Complete bool
	// BoundaryUnknown is true for a principal outside the plan whose entry
	// gives no boundary_arn (see principal.Result.BoundaryUnknown).
	BoundaryUnknown bool
	// PoliciesOutsidePlan is true when the config's policies_outside_plan
	// says the plan isn't the whole set of the principal's identity policies
	// (see principal.Entry.PoliciesOutsidePlan).
	PoliciesOutsidePlan bool
	// LimitKinds are the kinds of limit policy the config supplies for the
	// principal (see principal.Result.LimitKinds).
	LimitKinds []string
	// Sources are in the order of principal.Result.Sources.
	Sources []principal.Applied
}

// HasGaps reports whether the result should fail the run: a missing or
// unverified permission remains, or a resource type is unresolved and not
// allowed.
func (r Result) HasGaps() bool {
	return len(r.Missing) > 0 || (len(r.Unresolved) > 0 && !r.UnresolvedAllowed)
}

// MappedOnly reports whether the needs that the options select are all
// mapped needs, of principals that the principals map gives a role. Such a
// run needs no --policy-* source in plan mode: the needs read the plan's
// policies, and without a policy the run skips the plan's resources.
func MappedOnly(opts Options) bool {
	if len(opts.Principals) == 0 {
		return false
	}
	needs, err := iam.SelectNeeds(opts.Needs, opts.Principal, mappedLabels(opts.Principals))
	if err != nil || len(needs) == 0 {
		return false
	}
	for _, n := range needs {
		if _, ok := opts.Principals[n.Principal]; !ok {
			return false
		}
	}
	return true
}

// mappedLabels returns the keys of a principals map as a set.
func mappedLabels(entries map[string]principal.Entry) map[string]bool {
	out := make(map[string]bool, len(entries))
	for l := range entries {
		out[l] = true
	}
	return out
}

// Run checks the input and the selected needs against the policy documents
// that loadPolicy returns. When there is nothing to check, Run returns an
// empty Result without loading the policy. Run returns loadPolicy's error
// unchanged and wraps a parse error. A schema lookup that fails
// (iam.ErrLookupFailed) is an error too, since the result would not say what
// was checked. The documents apply as AWS applies several identity policies
// and a permissions boundary: an Allow in any identity policy grants, a
// definite Deny in any of them overrides it, and a permissions boundary
// grants nothing by itself and limits every grant to what it allows.
//
// A mapped need (see Options.Principals) is checked against the policies the
// plan attaches to its principal, and never against the policy. A nil
// loadPolicy means the run has no --policy-* source: Run then checks the
// mapped needs only, skips the input's resources, and fails when the options
// select a need that isn't mapped. Static HCL mode has no plan, so a mapped
// need there is an error.
func Run(in Input, loadPolicy func() (Documents, error), opts Options) (Result, error) {
	selected, err := iam.SelectNeeds(opts.Needs, opts.Principal, mappedLabels(opts.Principals))
	if err != nil {
		return Result{}, err
	}
	var needs []iam.Need
	mapped := map[string][]iam.Need{}
	for _, n := range selected {
		if _, ok := opts.Principals[n.Principal]; ok {
			// A mapped need belongs to its principal's role, not to the role
			// a policy document is printed for.
			if opts.RequirementsOnly {
				continue
			}
			mapped[n.Principal] = append(mapped[n.Principal], n)
		} else {
			needs = append(needs, n)
		}
	}
	if in.static && len(mapped) > 0 {
		label := slices.Sorted(maps.Keys(mapped))[0]
		return Result{}, fmt.Errorf("principal %q is mapped in the config's principals, and static HCL mode has no plan to read its policies from: pass --plan-file, or select an unmapped principal with --principal", label)
	}
	if loadPolicy == nil && len(needs) > 0 && !opts.RequirementsOnly {
		return Result{}, fmt.Errorf("one of --policy-file, --policy-from-plan-output, or --policy-from-state-output is required")
	}

	res := Result{Label: in.label(), Needs: len(selected), UnresolvedAllowed: opts.AllowUnresolvedTypes, EphemeralNotVisible: !in.static}
	if in.empty() && len(selected) == 0 {
		return res, nil
	}

	var missing []iam.MissingAction
	switch {
	case opts.RequirementsOnly:
		missing, err = checkRequirements(in, needs, opts, &res)
	case loadPolicy == nil:
		res.PlanResourcesSkipped = true
	default:
		missing, err = checkPolicy(in, loadPolicy, needs, opts, &res)
	}
	if err != nil {
		return Result{}, err
	}

	if len(mapped) > 0 {
		sources := plan.PolicySources(in.changes, in.data)
		exclusives := plan.Exclusives(in.changes)
		groups := plan.ParseGroups(in.changes, sources, exclusives)
		resourceIndex := resourcePolicyIndex(in.changes)
		rcpLimitsOf, err := rcpLimits(opts.ResourceControlPolicies)
		if err != nil {
			return Result{}, err
		}
		configPolicies, err := configResourcePolicies(opts.ResourcePolicies)
		if err != nil {
			return Result{}, err
		}
		resourceAccounts := resourceAccountsConfig(opts.ResourceAccounts)
		for _, label := range slices.Sorted(maps.Keys(mapped)) {
			entry := opts.Principals[label]
			p := principal.Principal{Label: label, Groups: groups, PoliciesOutsidePlan: entry.PoliciesOutsidePlan, ResourcePoliciesOutsidePlan: entry.ResourcePoliciesOutsidePlan, KMSGrantsOutsidePlan: entry.KMSGrantsOutsidePlan, ResourcePolicyIndex: resourceIndex,
				Account: entry.Account, ResourceAccounts: resourceAccounts, ConfigResourcePolicies: configPolicies,
				S3Buckets: plan.S3Buckets(in.changes, iam.ResourceARNPatterns)}
			if entry.Address != "" {
				change, err := principal.Find(in.changes, label, entry.Address)
				if err != nil {
					return Result{}, err
				}
				if entry.Account != "" {
					if arn := change.AttributeValues["arn"]; arn != "" {
						if parts := strings.SplitN(arn, ":", 6); len(parts) == 6 && parts[4] != entry.Account {
							return Result{}, fmt.Errorf("principals[%q]: account %q differs from the account of %s (%q)", label, entry.Account, change.Address, arn)
						}
					}
				}
				p.Change = change
			} else {
				if err := principal.FindOutside(in.changes, label, entry); err != nil {
					return Result{}, err
				}
				outside := entry.Outside()
				p.Outside = &outside
				if entry.BoundaryARN != "" {
					src := outsideBoundary(entry, in.changes, in.data)
					p.Boundary = &src
				}
			}
			limits, err := principalLimits(label, entry, rcpLimitsOf, in.changes, in.data)
			if err != nil {
				return Result{}, err
			}
			p.Limits = limits
			pr, err := principal.Check(p, mapped[label], sources, exclusives, opts.Filter.StrictResources)
			if err != nil {
				return Result{}, err
			}
			missing = append(missing, pr.Missing...)
			res.Principals = append(res.Principals, PrincipalSources{Label: label, Address: entry.Address, Name: entry.Name, ARN: entry.ARN,
				User: entry.User(), Complete: pr.Complete, BoundaryUnknown: pr.BoundaryUnknown, PoliciesOutsidePlan: entry.PoliciesOutsidePlan, LimitKinds: limitKinds(limits), Sources: pr.Sources})
		}
	}

	kept, excluded := iam.ApplyExclusions(missing, opts.Exclusions)
	res.Excluded = excluded
	if in.static && len(opts.OutOfBand) > 0 {
		kept, res.OutOfBand = iam.ApplyOutOfBand(kept, opts.OutOfBand)
	}
	for _, m := range kept {
		if m.Unresolved {
			res.Unresolved = append(res.Unresolved, m)
		} else {
			res.Missing = append(res.Missing, m)
		}
	}
	return res, nil
}

// checkPolicy checks the input's resources and the unmapped needs against
// the policy documents that loadPolicy returns, and sets the checked count
// of res. The identity policies merge into one document, and the boundary,
// when there is one, is the boundary of the set that decides each action
// (see principal.Set). With one policy and no boundary the merged document
// is that policy itself, so the verdicts and findings are those of the
// document alone.
func checkPolicy(in Input, loadPolicy func() (Documents, error), needs []iam.Need, opts Options, res *Result) ([]iam.MissingAction, error) {
	docs, err := loadPolicy()
	if err != nil {
		return nil, err
	}
	parsed := make([]*policy.Document, len(docs.Policies))
	for i, d := range docs.Policies {
		doc, err := policy.Parse(d.Raw)
		if err != nil {
			if len(docs.Policies) == 1 {
				return nil, fmt.Errorf("parse policy: %w", err)
			}
			return nil, fmt.Errorf("parse policy %s: %w", d.Name, err)
		}
		parsed[i] = doc
	}
	set := principal.Set{}
	switch len(parsed) {
	case 0:
	case 1:
		set.Policies = parsed[0]
	default:
		set.Policies = policy.Merge(parsed...)
	}
	if set.Policies == nil {
		set.Policies = policy.Merge()
	}
	if docs.Boundary != nil {
		boundary, err := policy.Parse(docs.Boundary.Raw)
		if err != nil {
			return nil, fmt.Errorf("parse boundary %s: %w", docs.Boundary.Name, err)
		}
		set.Boundary = boundary
		set.BoundaryName = docs.Boundary.Name
	}
	var grantor iam.Grants = set

	resolver := opts.Resolver
	if resolver == nil {
		resolver = ResolverFor(SourceEmbedded, "")
	}
	resolver = newMemoResolver(resolver)

	changes, err := changesFor(in, resolver, res)
	if err != nil {
		return nil, err
	}

	missing, err := iam.Validate(changes, grantor, resolver, opts.Filter.config())
	if err != nil {
		return nil, err
	}
	if !in.static {
		dropUnresolvedFromChecked(changes, missing, res)
	}
	return append(missing, iam.CheckNeedsWith(needs, func(string, string) iam.Grants { return grantor }, opts.Filter.StrictResources)...), nil
}

// dropUnresolvedFromChecked takes the changes whose type no schema source
// knows out of the checked count of a plan-mode run: a type that was not
// resolved was not checked, whether or not a config exclusion hides it. Static
// mode leaves an unresolved type out of the count already (see staticChanges).
func dropUnresolvedFromChecked(changes []*plan.ResourceChange, missing []iam.MissingAction, res *Result) {
	unresolved := make(map[string]bool)
	for _, m := range missing {
		if m.Unresolved {
			unresolved[m.ResourceType] = true
		}
	}
	if len(unresolved) == 0 {
		return
	}
	var resolved []*plan.ResourceChange
	for _, rc := range changes {
		if !unresolved[rc.Type] {
			resolved = append(resolved, rc)
		}
	}
	res.Checked = countResources(resolved)
}

// changesFor returns the changes to check and sets the checked count, and in
// static mode the skipped blocks. Static mode resolves every type before
// validation, so an unknown type is reported once per block.
func changesFor(in Input, resolver iam.Resolver, res *Result) ([]*plan.ResourceChange, error) {
	changes := in.changes
	res.Checked = countResources(changes)
	if in.static {
		var err error
		changes, res.Checked, res.Skipped, err = staticChanges(in.blocks, resolver)
		if err != nil {
			return nil, err
		}
	}
	return changes, nil
}

// checkRequirements fills res.Required with the actions the input and the
// unmapped needs require, after the config's exclusions and out_of_band
// declarations, and returns the unresolved resource types as findings. It
// checks no policy.
func checkRequirements(in Input, needs []iam.Need, opts Options, res *Result) ([]iam.MissingAction, error) {
	resolver := opts.Resolver
	if resolver == nil {
		resolver = ResolverFor(SourceEmbedded, "")
	}
	resolver = newMemoResolver(resolver)

	changes, err := changesFor(in, resolver, res)
	if err != nil {
		return nil, err
	}
	required, unresolved, err := iam.Requirements(changes, resolver, opts.Filter.config())
	if err != nil {
		return nil, err
	}
	required = append(required, iam.RequiredNeeds(needs)...)
	// An exclusion says the provider does not need the action, and an
	// out_of_band declaration says this principal never creates the
	// resource, so neither action belongs in the policy a run prints.
	kept := make([]iam.RequiredAction, 0, len(required))
	for _, r := range required {
		if _, ok := iam.MatchExclusion(r.MissingAction, opts.Exclusions); ok {
			continue
		}
		if in.static {
			if _, ok := iam.MatchOutOfBand(r.MissingAction, opts.OutOfBand); ok {
				continue
			}
		}
		kept = append(kept, r)
	}
	res.Required = kept
	if !in.static {
		dropUnresolvedFromChecked(changes, unresolved, res)
	}
	return unresolved, nil
}

// memoResolver remembers each lookup of a run, error included, so a type
// that many changes share is fetched once. Static mode resolves each type
// before validation and validation resolves it again, so an unknown type
// would otherwise query the CloudFormation registry twice.
type memoResolver struct {
	next  iam.Resolver
	cache map[string]memoEntry
}

type memoEntry struct {
	schema *iam.Schema
	err    error
}

func newMemoResolver(next iam.Resolver) *memoResolver {
	return &memoResolver{next: next, cache: make(map[string]memoEntry)}
}

func (m *memoResolver) Resolve(tfType string) (*iam.Schema, error) {
	if e, ok := m.cache[tfType]; ok {
		return e.schema, e.err
	}
	s, err := m.next.Resolve(tfType)
	m.cache[tfType] = memoEntry{s, err}
	return s, err
}
