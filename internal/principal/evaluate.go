package principal

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/plan"
	"github.com/elecnix/terraform-permcheck/internal/policy"
)

// Principal is a role or user that the config's principals map gives a
// label, as the plan shows it. Exactly one of Change and Outside is set.
type Principal struct {
	// Label is the key of the principals map, which the needs of the
	// principal use as their principal.
	Label string
	// Change is the change of the role or user in the plan (see Find). It is
	// nil for a principal outside the plan.
	Change *plan.ResourceChange
	// Outside is the role or user outside the plan that a name or arn entry
	// gives. It is nil for a principal in the plan.
	Outside *plan.OutsidePrincipal
	// Groups are the groups and memberships of the plan (see
	// plan.ParseGroups). A user gets the policies of each group it belongs
	// to. They play no part for a role.
	Groups plan.Groups
	// Limits are the limit policies the config gives the principal (see
	// Limit). Every need must also pass each of them.
	Limits []Limit
	// Boundary is the permissions boundary of a role or user outside the
	// plan, from the boundary_arn of its entry. It is nil for a principal in
	// the plan, whose boundary is a source of the plan, and for an outside
	// principal whose entry gives none.
	Boundary *plan.PolicySource
	// PoliciesOutsidePlan is true when the config's policies_outside_plan
	// says the plan isn't the whole set of the principal's identity policies
	// (see Entry.PoliciesOutsidePlan).
	PoliciesOutsidePlan bool
	// ResourcePoliciesOutsidePlan is true when the config's
	// resource_policies_outside_plan says another stack may set the resource
	// policy of a resource that the plan doesn't contain (see
	// Entry.ResourcePoliciesOutsidePlan).
	ResourcePoliciesOutsidePlan bool
	// KMSGrantsOutsidePlan is true when the config's kms_grants_outside_plan
	// says an AWS service or another stack may create a grant on the keys of
	// the principal's needs (see Entry.KMSGrantsOutsidePlan).
	KMSGrantsOutsidePlan bool
	// S3Buckets are the S3 buckets of the plan and whether they enforce
	// bucket owner ownership of their objects (see plan.S3Buckets).
	S3Buckets []plan.S3Bucket
	// ResourcePolicyIndex holds the ARN patterns of the plan's resources
	// whose resource policies the check reads (see ResourcePolicyIndex).
	ResourcePolicyIndex ResourcePolicyIndex
	// Account is the account id of the principal from the config (see
	// Entry.Account). It is used when the plan doesn't know the principal's
	// ARN, such as for a role that the plan creates.
	Account string
	// ResourceAccounts are the accounts that the config gives for resources
	// whose ARN has no account field, such as an S3 bucket (see CrossAccount).
	ResourceAccounts []ResourceAccount
	// ConfigResourcePolicies are the resource policies that the config gives
	// by resource ARN, such as the policy of a resource in another account
	// that the plan doesn't contain. They are sources of the principal, after
	// the sources of the plan and its boundary.
	ConfigResourcePolicies []plan.PolicySource
}

// ResourceAccount is the account id of a resource whose ARN has no account
// field, as the config gives it, and the ARN patterns of the resource and of
// what it holds, such as the objects of a bucket.
type ResourceAccount struct {
	Patterns []string
	Account  string
}

// resourceType returns the resource type of the principal: aws_iam_role or
// aws_iam_user.
func (p Principal) resourceType() string {
	switch {
	case p.Outside != nil:
		return p.Outside.Type
	case p.Change != nil:
		return p.Change.Type
	}
	return roleType
}

// user reports whether the principal is an IAM user.
func (p Principal) user() bool {
	return p.resourceType() == userType
}

// direct reports whether a policy link points to the principal itself.
func (p Principal) direct(l plan.PolicyLink) plan.LinkMatch {
	if p.Outside != nil {
		return l.MatchOutside(*p.Outside)
	}
	return l.Match(p.Change)
}

// link reports whether a policy link points to the principal. A link to a
// group points to a user through the memberships of the plan (see
// plan.Groups.Member).
func (p Principal) link(l plan.PolicyLink) plan.LinkMatch {
	m, _ := p.linkGroup(l)
	return m
}

// linkGroup is link, and it also returns the group that a link to a group
// reaches the user through.
func (p Principal) linkGroup(l plan.PolicyLink) (plan.LinkMatch, string) {
	if l.Type == groupType {
		if !p.user() {
			return plan.LinkNo, ""
		}
		return p.Groups.Member(l, p.direct)
	}
	return p.direct(l), ""
}

// sameByName reports whether two links of a principal outside the plan that
// its entry gives by ARN provably name one role or user: both name it by its
// name. The provider resolves both names in the account of its credentials,
// so they name the same principal, while the plan doesn't show whether that
// account is the one in the entry's ARN (see plan.PolicyLink.MatchOutside).
func (p Principal) sameByName(a, b plan.PolicyLink) bool {
	if p.Outside == nil || p.Outside.ARN == "" {
		return false
	}
	byName := plan.OutsidePrincipal{Type: p.Outside.Type, Name: p.Outside.Name}
	return a.MatchOutside(byName) == plan.LinkYes && b.MatchOutside(byName) == plan.LinkYes
}

// Identity returns what the plan shows of the principal, for matching the
// Principal and NotPrincipal elements of a resource policy. A role or user
// in the plan gives its known arn and name, and whether it sets a
// permissions boundary. A principal outside the plan gives the name or ARN
// of its entry.
func (p Principal) Identity() policy.Principal {
	kind := policy.KindRole
	if p.user() {
		kind = policy.KindUser
	}
	if p.Outside != nil {
		return policy.Principal{Kind: kind, ARN: p.Outside.ARN, Name: p.Outside.Name, Account: p.Account, PermissionsBoundary: p.Boundary != nil}
	}
	out := policy.Principal{Kind: kind}
	if p.Change != nil {
		out.ARN = p.Change.AttributeValues["arn"]
		out.Name = p.Change.AttributeValues["name"]
		out.Path = p.Change.AttributeValues["path"]
		out.PermissionsBoundary = p.Change.AttributeValues["permissions_boundary"] != "" || p.Change.Attributes["permissions_boundary"]
	}
	if out.ARN == "" {
		// The plan doesn't give the principal's ARN, so the config may give
		// its account. When the ARN is known it decides the account.
		out.Account = p.Account
	}
	return out
}

// The kinds of policy that the plan may not show completely for a role or
// user outside the plan, as Applied.Unlisted names them. UnlistedGroups is
// the policies of the groups that other stacks may add a user to.
const (
	UnlistedInline  = "inline"
	UnlistedManaged = "managed"
	UnlistedGroups  = "groups"
)

// The kinds of policy that can only remove permissions, as the json report
// and the findings name them. See Limit.
const (
	KindSCP               = "scp"
	KindRCP               = "rcp"
	KindSessionPolicy     = "session_policy"
	KindVPCEndpointPolicy = "vpc_endpoint_policy"
)

// LimitMatch says whether a limit policy applies to a need.
type LimitMatch int

const (
	// LimitNo means the limit doesn't apply to the need.
	LimitNo LimitMatch = iota
	// LimitYes means the limit applies to the need.
	LimitYes
	// LimitMaybe means the plan doesn't decide whether the limit applies.
	LimitMaybe
)

// Limit is a policy document that can only remove permissions, and that a
// mapped need must also pass, as it must pass a permissions boundary. The
// config supplies service control policies, resource control policies,
// session policies and VPC endpoint policies (see Check and Set.Limits).
//
// AWS evaluates each kind at a different point of the policy evaluation
// logic (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html):
//
//   - A service control policy ("scp") applies to the principals of the
//     account it is attached to, and denies a request that holds no Allow in
//     it. The enforcement code evaluates it before resource-based policies,
//     so it limits every grant, including a resource policy grant to a
//     session of the role
//     (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html).
//   - A resource control policy ("rcp") applies to the resources of the
//     account it is attached to and of the services that support RCPs, and
//     denies a request that holds no Allow in it. It limits every grant
//     (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html).
//   - A session policy ("session_policy") limits the identity policies and
//     a resource policy grant to the principal's ARN, and doesn't limit a
//     resource policy grant to a session ARN: its rule is the permissions
//     boundary's
//     (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session).
//   - A VPC endpoint policy ("vpc_endpoint_policy") applies to the requests
//     of its service that go through the endpoint, and a request through the
//     endpoint must also pass it
//     (https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html).
//
// Each limit can only remove permissions, so a Missing verdict stays
// provable. A limit whose text the plan doesn't show may allow any action,
// so it never makes a need missing; under --strict-resources it makes the
// need unverified with the reason policy_unknown. A limit the plan can't
// decide applies to a need for the same reason: under --strict-resources the
// need is unverified with the reason resource_scope.
type Limit struct {
	// Kind is the kind of policy: KindSCP, KindRCP, KindSessionPolicy or
	// KindVPCEndpointPolicy.
	Kind string
	// Source is the document: the config file path of a service control
	// policy, a session policy file or a resource control policy, the
	// aws_iam_policy or the ARN of a session policy given as a managed policy
	// ARN, or the aws_vpc_endpoint of an endpoint policy. Text holds the
	// document unless Unknown is true.
	Source plan.PolicySource
	// Doc is the parsed document of Source.Text, set by Check. It is nil
	// when Source.Unknown is true.
	Doc *policy.Document
	// Session is true for a session policy, whose rule is the permissions
	// boundary's (see Set).
	Session bool
	// Maybe is true when the plan doesn't decide whether the limit applies
	// to the need (see LimitMatch), set by Check.
	Maybe bool
	// Covers says whether the limit applies to a need's action and
	// resource: LimitYes when it applies, LimitMaybe when the plan doesn't
	// decide, LimitNo when it doesn't. A nil Covers applies the limit to
	// every need.
	Covers func(action, resource string) LimitMatch
}

// match reports whether the limit applies to a need's action and resource.
func (l Limit) match(action, resource string) LimitMatch {
	if l.Covers == nil {
		return LimitYes
	}
	return l.Covers(action, resource)
}

// RCP returns the limit of the resource control policy document in source,
// which the config keys by key: a 12-digit account id or an ARN pattern of
// the resources the policy covers. It applies to the needs of the services
// that support RCPs, on resources the key covers. A need on "*" or without
// resources acts on no particular resource of the account, so no RCP applies
// to it.
func RCP(key string, source plan.PolicySource) Limit {
	return Limit{Kind: KindRCP, Source: source, Covers: func(action, resource string) LimitMatch {
		return rcpCovers(key, action, resource)
	}}
}

// Endpoint returns the limit of the policy of a VPC endpoint of service. It
// applies to the needs of that service, whose requests take the path through
// the endpoint.
func Endpoint(service string, source plan.PolicySource) Limit {
	return Limit{Kind: KindVPCEndpointPolicy, Source: source, Covers: func(action, _ string) LimitMatch {
		s, _, _ := strings.Cut(action, ":")
		if strings.EqualFold(s, service) {
			return LimitYes
		}
		return LimitNo
	}}
}

// rcpServices are the service prefixes of the actions that RCPs apply to,
// from the list of services that support RCPs
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html).
// An action of any other service is not limited by an RCP, so a service that
// AWS adds to the list stays unverified until the list here names it.
var rcpServices = map[string]bool{
	"appflow": true, "app-integrations": true, "appstream": true, "dsql": true,
	"bedrock-agentcore": true, "clouddirectory": true, "cloudfront": true, "cloudsearch": true,
	"cloudwatch": true, "internetmonitor": true, "logs": true, "networkmonitor": true,
	"rum": true, "cognito-identity": true, "cognito-idp": true, "comprehend": true,
	"comprehendmedical": true, "firehose": true, "devops-guru": true, "dynamodb": true,
	"dax": true, "autoscaling": true, "ebs": true, "ecr": true, "ecr-public": true,
	"elasticfilesystem": true, "schemas": true, "gamelift": true, "inspector-scan": true,
	"kendra": true, "kinesisvideo": true, "macie2": true, "managedblockchain": true,
	"grafana": true, "memorydb": true, "aoss": true, "personalize": true, "polly": true,
	"s3": true, "securitylake": true, "sns": true, "swf": true, "sqs": true,
	"textract": true, "timestream-influxdb": true, "transcribe": true, "translate": true,
	"workspaces": true, "agent-registry": true, "amplify": true, "appconfig": true,
	"application-autoscaling": true, "auditmanager": true, "autoscaling-plans": true,
	"backup": true, "budgets": true, "cleanrooms": true, "servicediscovery": true,
	"cloudtrail-data": true, "codeartifact": true, "codebuild": true, "codecommit": true,
	"codepipeline": true, "compute-optimizer": true, "cost-optimization-hub": true,
	"events": true, "fms": true, "fis": true, "health": true, "rolesanywhere": true,
	"kms": true, "refactor-spaces": true, "opensearch": true, "pricing": true,
	"pca-connector-ad": true, "acm-pca": true, "resiliencehub": true, "resource-groups": true,
	"secretsmanager": true, "ssm-incidents": true, "sts": true, "signin": true,
	"signer": true, "support": true, "transfer": true, "notifications": true,
	"wafv2": true, "xray": true,
}

// rcpCovers reports whether the RCP keyed by key covers a need of action on
// resource, as RCP does. A key with a 12-digit account id covers the
// resources of that account. An ARN pattern key covers the resources its
// patterns share an ARN with (see policy.ARNOverlap). RCPs don't apply to
// kms:RetireGrant, and a principal that is a service-linked role is not
// limited by one; PermCheck assumes the mapped principal is not a
// service-linked role.
func rcpCovers(key, action, resource string) LimitMatch {
	service, name, _ := strings.Cut(action, ":")
	if !rcpServices[strings.ToLower(service)] {
		return LimitNo
	}
	if strings.EqualFold(service, "kms") && strings.EqualFold(name, "retiregrant") {
		return LimitNo
	}
	if resource == "" || resource == "*" {
		return LimitNo
	}
	if len(key) == 12 && strings.Trim(key, "0123456789") == "" {
		switch account := arnAccount(resource); {
		case account == key:
			return LimitYes
		case account == "":
			// The plan doesn't say which account holds the resource, as for
			// an S3 bucket ARN whose account field is empty (see
			// crossAccount). The RCP may cover it.
			return LimitMaybe
		default:
			return LimitNo
		}
	}
	overlap, decidable := policy.ARNOverlap(resource, key)
	switch {
	case !overlap:
		return LimitNo
	case decidable:
		return LimitYes
	default:
		return LimitMaybe
	}
}

// ResourcePolicyIndex holds the ARN patterns of the plan's resources whose
// resource policy the check reads, by service prefix. A nil slice stands for
// a resource whose ARN patterns the plan doesn't know, which may be any
// resource of the service.
type ResourcePolicyIndex map[string][][]string

// Contains reports whether the plan has a resource of service whose resource
// policy the check reads that is or may be the resource a need names. When it
// doesn't, the resource is outside the plan: another stack may set its
// resource policy, so a need on it is an unknown source (see Check).
func (x ResourcePolicyIndex) Contains(service, resource string) bool {
	for _, patterns := range x[service] {
		if patterns == nil {
			return true
		}
		if _, m := resourceMatch(resource, patterns); m != plan.LinkMaybe && m != plan.LinkYes {
			continue
		}
		return true
	}
	return false
}

// resourcePolicyServices are the service prefixes whose resource policies
// the check reads, apart from KMS and STS, whose resource policy must allow a
// need anyway (see requiredResourcePolicy). A need of one of these services
// on a resource outside the plan is an unknown source.
var resourcePolicyServices = map[string]bool{
	"secretsmanager":    true,
	"s3":                true,
	"sqs":               true,
	"sns":               true,
	"ecr":               true,
	"dynamodb":          true,
	"elasticfilesystem": true,
}

// s3ObjectBucket returns the bucket of the plan that an S3 need acts on the
// objects of, when the plan doesn't enforce bucket owner ownership of them.
// The need is on the objects when its ARN matches the bucket's "/*" pattern
// and not the bucket's own pattern, as a bucket policy on the bucket itself
// grants the bucket only (see resourcePolicy).
func (p Principal) s3ObjectBucket(resource string) (plan.S3Bucket, bool) {
	for _, b := range p.S3Buckets {
		if b.BucketOwnerEnforced {
			continue
		}
		if b.Patterns == nil {
			// The plan doesn't know the bucket's name, so the need may act on
			// an object in it.
			return b, true
		}
		for _, pattern := range b.Patterns {
			if !strings.HasSuffix(pattern, "/*") {
				continue
			}
			if _, m := resourceMatch(resource, []string{pattern}); m == plan.LinkNo {
				continue
			}
			if _, m := resourceMatch(resource, []string{strings.TrimSuffix(pattern, "/*")}); m == plan.LinkYes {
				continue
			}
			return b, true
		}
	}
	return plan.S3Bucket{}, false
}

// Applied is a policy source that may apply to a checked need of a
// principal.
type Applied struct {
	plan.PolicySource
	// Match says whether the source attaches to the principal. A source
	// whose attached ARN may name another policy (see
	// plan.PolicySource.PolicyMaybe) is LinkMaybe, and so is a source that
	// an exclusive resource of the role may remove (see Check). A resource
	// policy is LinkYes when its resource is the resource of a checked need,
	// and LinkMaybe when it may be (see resourcePolicy). A resource policy of
	// a type this version doesn't read yet is LinkMaybe.
	Match plan.LinkMatch
	// Unlisted is set on the implicit source of a role or user outside the
	// plan: the policies that other stacks attach to it. It names the kinds
	// of policy that the plan may not show, UnlistedInline, UnlistedManaged
	// and, for a user, UnlistedGroups. This source has no address and
	// unknown text.
	Unlisted []string
	// Group is set on a group policy of a user: the group the policy
	// reaches the user through, as the address of an aws_iam_group or the
	// name of a group outside the plan. It is also set on the source of a
	// group outside the plan that a membership puts the user in (see
	// OutsideGroup).
	Group string
	// OutsideGroup is set on the source of a group that a membership may put
	// the user in, and whose policies the plan doesn't show (see
	// plan.Groups.OutsideGroups). Its address is the membership's, and its
	// Group is the group's name, or empty when the plan doesn't know it.
	OutsideGroup bool
	// ResourceOutside is set on the implicit source of a resource whose
	// resource policy must allow a need and that the plan doesn't show, such
	// as a KMS key outside the plan (see requiredResourcePolicy), or a
	// resource in another account (see CrossAccount). This source has no
	// address and unknown text.
	ResourceOutside bool
	// CrossAccount is set on the implicit source of a resource in another
	// account than the principal's, whose resource policy the plan doesn't
	// show (see crossAccount). It implies ResourceOutside.
	CrossAccount bool
	// ResourcePolicyOutside is set on the implicit source of a resource that
	// the plan doesn't contain, of a service whose resource policies the
	// check reads (see ResourcePolicyIndex). A resource policy of another
	// stack may grant or deny the need. This source has no address and
	// unknown text.
	ResourcePolicyOutside bool
	// ObjectACL is set on the implicit source of the object ACL of an S3
	// object in a bucket of the plan whose object ownership isn't bucket
	// owner enforced. The ACL may grant or deny the need. Its address is the
	// bucket's.
	ObjectACL bool
	// KMSGrantOutside is set on the implicit source of the KMS grants that
	// the plan doesn't show, on the key of a need (see
	// Entry.KMSGrantsOutsidePlan). It may grant the need. This source has no
	// address and unknown text.
	KMSGrantOutside bool
	// Resource is the need's resource of a source with ResourceOutside. It
	// is empty for a need without resources, which may act on any resource
	// of the service.
	Resource string
	// Limit is the kind of limit policy that the source is (see Limit):
	// "scp", "rcp", "session_policy" or "vpc_endpoint_policy". It is empty
	// for every source of the plan. The json report gives it as the source's
	// kind.
	Limit string
}

// Result is the outcome of Check.
type Result struct {
	// Missing are the need actions that the policies don't grant, or that
	// they grant only where the tool can't check the grant. Each one
	// carries the principal's label.
	Missing []iam.MissingAction
	// Sources are the policy sources that may apply to at least one checked
	// action: the sources of the plan in plan order, then the inline
	// policies that an exclusive resource lists and the plan doesn't define,
	// then the groups outside the plan of a user, then the implicit source
	// of a principal outside the plan.
	Sources []Applied
	// Complete is true when the plan shows every policy of the principal.
	// The check assumes it for a role or user in the plan whose entry
	// doesn't set policies_outside_plan. A role outside the plan has it when
	// the plan has both exclusive resources for the role, and so does a
	// role in the plan whose entry sets policies_outside_plan. A user never
	// has it, since other stacks may add it to groups.
	Complete bool
	// BoundaryUnknown is true for a role or user outside the plan whose
	// entry gives no boundary_arn: the plan can't show whether it has a
	// permissions boundary, or what that boundary allows. The check counts
	// the boundary as allowing, as it counts an unknown limit policy, so a
	// Missing verdict stays provable.
	BoundaryUnknown bool
	// LimitKinds are the kinds of limit policy the config supplies for the
	// principal, in the order of its Limits: "scp", "rcp",
	// "session_policy" and "vpc_endpoint_policy".
	LimitKinds []string
}

// Check checks the needs of the principal against the policy sources of the
// plan. It is the one entry point for the evaluation of a principal's
// policies: for each action and resource of a need, it builds the
// principal's policy set (see Set) and runs the action through
// iam.CheckNeedsWith, the path the needs of a --policy-* document take.
//
// The identity policies of a user include the policies of each group it
// belongs to: "For an IAM user, these include user policies and policies
// from groups to which the user belongs"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// A group policy reaches the user in two hops, from the policy to the group
// and from a membership to the user (see plan.Groups.Member). A group that
// a membership may put the user in, and whose policies the plan doesn't show,
// is an unknown source (see plan.Groups.OutsideGroups).
//
// exclusives are the exclusive resources of the plan (see plan.Exclusives).
// For a role or user in the plan, the check assumes that the plan shows
// every policy and every group membership of the principal, with or without
// them. A role or user outside the plan may have policies that other stacks
// attach, so it gets an implicit unknown source, unless the plan has an
// exclusive resource of each kind for it, such as an
// aws_iam_role_policies_exclusive and an
// aws_iam_role_policy_attachments_exclusive for a role. With one of them,
// the implicit source covers the other kind only. Other stacks may also add
// a user outside the plan to groups, and no resource rules that out, so the
// implicit source of such a user always covers its groups.
//
// For any principal, an exclusive resource of the principal or of a group
// of a user changes the sources in two ways. An inline policy that its list
// names and that the plan doesn't define is an unknown source. A source of
// the kind it lists, which its list may omit, gets LinkMaybe: the provider
// removes it after the apply, unless terraform attaches it again afterwards,
// so it may not apply. Its Allows count as grants the tool can't check, and
// its Denies don't. Dropping the source would turn its grants into a gap
// that the apply may disprove.
//
// The permissions boundary of a role or user in the plan is a policy source
// of the kind plan.KindBoundary (see Set). The plan doesn't show whether a
// principal outside the plan has a boundary, or what it allows. The check
// treats it as it treats a service control policy or a session policy: as
// allowing. A boundary can only remove permissions, so a missing verdict
// stays provable, and a covered verdict means covered by the policies the
// plan shows.
//
// It returns an error when the plan shows a policy text that doesn't parse.
func Check(p Principal, needs []iam.Need, sources []plan.PolicySource, exclusives []plan.Exclusive, strict bool) (Result, error) {
	if p.Boundary != nil || len(p.ConfigResourcePolicies) > 0 {
		sources = slices.Clone(sources)
		if p.Boundary != nil {
			// The boundary of a principal outside the plan comes from the
			// config, after the sources of the plan.
			sources = append(sources, *p.Boundary)
		}
		// The resource policies that the config gives by ARN come next, so
		// the check reads them as it reads the resource policies of the plan.
		sources = append(sources, p.ConfigResourcePolicies...)
	}
	docs := make([]*policy.Document, len(sources))
	for i, s := range sources {
		if s.Unknown || s.DefaultKeyPolicy {
			continue
		}
		doc, err := policy.Parse([]byte(s.Text))
		if err != nil {
			return Result{}, fmt.Errorf("principals[%q]: parse the policy of %s (%s): %w", p.Label, s.Address, s.Path, err)
		}
		docs[i] = doc
	}
	// Parse the limit policy documents once, before the needs are checked.
	// An endpoint policy is a resource-based policy, so its Principal and
	// NotPrincipal elements decide which statements apply to the principal
	// (see policy.Document.ForPrincipal). The other limit kinds are identity
	// policy documents with no Principal element.
	limits := make([]Limit, len(p.Limits))
	copy(limits, p.Limits)
	identity := p.Identity()
	for i := range limits {
		if limits[i].Source.Unknown {
			continue
		}
		doc, err := policy.Parse([]byte(limits[i].Source.Text))
		if err != nil {
			return Result{}, fmt.Errorf("principals[%q]: parse the %s policy of %s: %w", p.Label, limits[i].Kind, limits[i].Source.Address, err)
		}
		if limits[i].Kind == KindVPCEndpointPolicy {
			doc = doc.ForPrincipal(identity)
		}
		limits[i].Doc = doc
	}

	// The link of an identity or boundary source is the same for every
	// action.
	links := make([]plan.LinkMatch, len(sources))
	groups := make([]string, len(sources))
	for i, s := range sources {
		if s.Kind != plan.KindResource {
			links[i], groups[i] = p.identityLink(s)
		}
	}
	extra, complete := applyExclusives(p, sources, links, exclusives)

	applied := make([]plan.LinkMatch, len(sources))
	var outside []Applied
	outsideSeen := map[string]bool{}
	grantsFor := func(action, resource string) iam.Grants {
		var set Set
		var merged, resourceSide, beyond, boundaries []*policy.Document
		var boundaryNames []string
		mayDeny := false
		service, _, _ := strings.Cut(action, ":")
		service = strings.ToLower(service)
		required := requiresResourcePolicy(action) && resource != "*"
		cross := crossAccount(identity, resource, p.resourceAccount)
		twoSided := required || cross
		found := false
		for i, s := range sources {
			m := links[i]
			var resourceDoc *policy.Document
			if s.Kind == plan.KindResource {
				r := resourcePolicy(s, docs[i], identity, action, resource, required, cross)
				m, resourceDoc = r.match, r.principalSide
				resourceSide = append(resourceSide, r.resourceSide)
				beyond = append(beyond, r.beyondBoundary)
				found = found || r.on
			}
			if m == plan.LinkNo {
				continue
			}
			if applied[i] == plan.LinkNo || m == plan.LinkYes {
				applied[i] = m
			}
			switch {
			case s.Kind == plan.KindBoundary:
				boundaries = append(boundaries, boundaryDoc(s, docs[i], m))
				if name := boundaryName(s); !slices.Contains(boundaryNames, name) {
					boundaryNames = append(boundaryNames, name)
				}
			case s.Kind == plan.KindResource:
				merged = append(merged, resourceDoc)
			case s.Unknown:
				merged = append(merged, policy.UnknownSource())
			case m == plan.LinkMaybe:
				// The source may not apply to the principal. Its Allows count
				// as grants the tool can't check, with the reason condition,
				// and its Denies don't (design of issue #175, "Undecidable
				// overlaps in the new cases").
				merged = append(merged, docs[i].MayGrant(policy.ReasonCondition))
			default:
				merged = append(merged, docs[i])
			}
		}
		// Each extra source is an identity source with unknown text.
		for range extra {
			merged = append(merged, policy.UnknownSource())
		}
		if twoSided && !found {
			// The plan doesn't show the resource's policy. For a required
			// resource policy in the principal's account, it may grant the
			// principal itself (see requiredResourcePolicy). Across
			// accounts, it may allow the resource side only (see
			// crossAccount).
			if cross {
				resourceSide = append(resourceSide, policy.CrossAccountSource())
			} else {
				merged = append(merged, policy.UnknownSource())
				resourceSide = append(resourceSide, policy.UnknownSource())
				beyond = append(beyond, policy.UnknownSource())
			}
			if !outsideSeen[resource] {
				outsideSeen[resource] = true
				match := plan.LinkYes
				if resource == "" {
					match = plan.LinkMaybe
				}
				outside = append(outside, Applied{
					PolicySource:    plan.PolicySource{Kind: plan.KindResource, Service: service, Unknown: true, OutsidePlan: true},
					Match:           match,
					ResourceOutside: true,
					CrossAccount:    cross,
					Resource:        resource,
				})
			}
		}
		if !twoSided && p.ResourcePoliciesOutsidePlan && resource != "" && resource != "*" && resourcePolicyServices[service] && !found && !p.ResourcePolicyIndex.Contains(service, resource) {
			// The plan doesn't contain the need's resource, so another stack
			// may set its resource policy, which may grant (or deny) the
			// need. The plan's resources of the service keep the closed-world
			// rule: their policy is the plan's, or empty when it sets none.
			// A resource policy grant to a session of the role escapes the
			// permissions boundary, as a source the plan doesn't hold does
			// (see resourcePolicy).
			merged = append(merged, policy.UnknownSource())
			beyond = append(beyond, policy.UnknownSource())
			if !outsideSeen[resource] {
				outsideSeen[resource] = true
				outside = append(outside, Applied{
					PolicySource:          plan.PolicySource{Kind: plan.KindResource, Service: service, Unknown: true, OutsidePlan: true},
					Match:                 plan.LinkYes,
					ResourcePolicyOutside: true,
					Resource:              resource,
				})
			}
		}
		if required && p.KMSGrantsOutsidePlan && service == "kms" && resource != "" && resource != "*" {
			// An AWS service or another stack may create a grant on the key,
			// which joins both sides of a key's check as a grant of the plan
			// does (see requiredResourcePolicy).
			merged = append(merged, policy.UnknownSource())
			resourceSide = append(resourceSide, policy.UnknownSource())
			beyond = append(beyond, policy.UnknownSource())
			if key := "kmsgrant:" + resource; !outsideSeen[key] {
				outsideSeen[key] = true
				outside = append(outside, Applied{
					PolicySource:    plan.PolicySource{Kind: plan.KindResource, Service: "kms", Unknown: true, OutsidePlan: true},
					Match:           plan.LinkYes,
					KMSGrantOutside: true,
					Resource:        resource,
				})
			}
		}
		knownPolicies := policy.Merge(merged...)
		if service == "s3" && resource != "" && resource != "*" {
			if bucket, ok := p.s3ObjectBucket(resource); ok {
				set.GrantedPolicies = knownPolicies
				// The bucket doesn't enforce bucket owner ownership, so the
				// object's ACL, which the plan doesn't show, may grant the need
				// or deny it. A resource policy grant to a session of the role
				// escapes the permissions boundary.
				merged = append(merged, policy.UnknownSource())
				beyond = append(beyond, policy.UnknownSource())
				mayDeny = true
				if key := "acl:" + resource; !outsideSeen[key] {
					outsideSeen[key] = true
					outside = append(outside, Applied{
						PolicySource: plan.PolicySource{Address: bucket.Address, Kind: plan.KindResource, Service: "s3", Unknown: true, OutsidePlan: true},
						Match:        plan.LinkYes,
						ObjectACL:    true,
						Resource:     resource,
					})
				}
			}
		}
		set.Policies = policy.Merge(merged...)
		set.MayDeny = mayDeny
		if twoSided {
			set.ResourceSide = policy.Merge(resourceSide...)
		}
		if len(boundaries) > 0 {
			set.Boundary = policy.Merge(boundaries...)
			set.BoundaryName = strings.Join(boundaryNames, " or ")
		}
		// BeyondBoundary holds the resource policy grants that neither a
		// permissions boundary nor a session policy limits. A session policy
		// reads it whether or not the principal has a permissions boundary.
		set.BeyondBoundary = policy.Merge(beyond...)
		for _, l := range limits {
			switch l.match(action, resource) {
			case LimitNo:
				continue
			case LimitMaybe:
				l.Maybe = true
			}
			set.Limits = append(set.Limits, l)
		}
		return set
	}

	missing := iam.CheckNeedsWith(needs, grantsFor, strict)
	for i := range missing {
		missing[i].Principal = p.Label
	}
	res := Result{Missing: missing, Complete: complete, BoundaryUnknown: p.Outside != nil && p.Boundary == nil}
	for i, m := range applied {
		if m != plan.LinkNo {
			res.Sources = append(res.Sources, Applied{PolicySource: sources[i], Match: m, Group: groups[i]})
		}
	}
	for _, l := range limits {
		src := l.Source
		src.Kind = plan.PolicyKind(l.Kind)
		res.Sources = append(res.Sources, Applied{PolicySource: src, Match: plan.LinkYes, Limit: l.Kind})
		if !slices.Contains(res.LimitKinds, l.Kind) {
			res.LimitKinds = append(res.LimitKinds, l.Kind)
		}
	}
	if len(needs) > 0 {
		res.Sources = append(res.Sources, extra...)
	}
	res.Sources = append(res.Sources, outside...)
	return res, nil
}

// requiredResourcePolicy lists the services whose resource policy must allow
// a request before an identity policy has any effect, with the actions it
// applies to, or nil for every action of the service. For most resources an
// Allow in an identity policy or in a resource policy is enough, and "KMS
// key policies are exceptions to this logic, because they must explicitly
// allow access for principals"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// Check evaluates a need of such a service on two sides, and the need is
// covered only when both allow it (see Set.ResourceSide):
//
//   - The principal side merges the identity policies with the statements
//     of the resource policies that allow the principal itself, and with
//     the KMS grants of the plan.
//   - The resource side merges the resource policies, where a statement
//     for the principal's account grants too (see policy.ResourceSide), and
//     the grants.
//
// A definite Deny in either side makes the need missing. The two sides give
// AWS's rule for a key: a key policy statement for the principal grants by
// itself, and a statement for the account grants only the actions it
// allows, and only when an identity policy allows them too. "Unless the key
// policy explicitly allows it, you cannot use IAM policies to allow access
// to a KMS key"
// (https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html),
// and an account statement lets the account "use IAM policies to delegate
// the permissions specified in the key policy"
// (https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements).
//
// A grant allows access "along with key policies and IAM policies"
// (https://docs.aws.amazon.com/kms/latest/developerguide/grants.html), so
// it joins both sides. The check can't tell whether a grant is still in
// place when the need runs, since its retiring principal may retire it, so
// a grant's Allow is a grant the tool can't check, with the reason
// condition.
//
// Every key has a key policy, so the closed-world assumption of the other
// services, "no policy in the plan means no resource policy", doesn't hold
// for a key. When the need's resource is no key of the plan, or the need has
// no resources, the key policy is an unknown source on both sides: it may
// allow the principal itself. Such a need is covered by default unless a
// definite Deny applies, and unverified with the reason policy_unknown under
// --strict-resources, even when an identity policy allows it. A need on "*"
// acts on no particular key, such as kms:CreateKey, which a key policy can't
// control
// (https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html),
// so the identity policies decide it.
//
// A role's trust policy follows the same rule for the actions that start a
// session of the role. The enforcement-code page names it beside the key
// policy: "IAM role trust policies and KMS key policies are exceptions to
// this logic, because they must explicitly allow access for principals"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// In the role's own account, a trust policy statement for the caller grants
// by itself: "When a resource-based policy grants access to a principal in
// the same account, no additional identity-based policy is required"
// (https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html).
// For a role in another account, crossAccount moves the trust policy to the
// resource side, so the identity policies must allow the action too. A
// statement for the caller's account "delegates authority to the account", whose
// identity policies then decide
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html).
// The session actions are those a trust policy allows beside sts:AssumeRole
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html,
// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html).
// sts:AssumeRoleWithSAML and sts:AssumeRoleWithWebIdentity take no identity
// policy, since their caller has no AWS identity, so no need models them.
// Every role has a trust policy, so a role outside the plan has an unknown
// one, as a key outside the plan has an unknown key policy.
var requiredResourcePolicy = map[string][]string{
	"kms": nil,
	"sts": {"assumerole", "tagsession", "setsourceidentity", "setcontext"},
}

// requiresResourcePolicy reports whether the resource policy must allow
// action before an identity policy has any effect (see
// requiredResourcePolicy).
func requiresResourcePolicy(action string) bool {
	service, name, _ := strings.Cut(strings.ToLower(action), ":")
	actions, ok := requiredResourcePolicy[service]
	return ok && (actions == nil || slices.Contains(actions, name))
}

// crossAccount reports whether a need's resource is in another account than
// the principal's. That is so when the tool knows both account ids and they
// differ: the account of the resource's ARN, and the account of the
// principal's known ARN.
//
// For a request across accounts, "AWS performs two evaluations" and "The
// request is allowed only if both evaluations return a decision of Allow"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html).
// Check evaluates such a need on two sides, as it does a need with a
// required resource policy (see Set.ResourceSide):
//
//   - The identity side is the principal's identity policies and its
//     boundary, with no statement of a resource policy. "The principal's
//     identity-based policy must allow the requested access to the resource
//     in the trusting service" (same page), so a provable gap there makes the
//     need missing, whatever the resource policy says.
//   - The resource side is the resource policies of the plan whose resource
//     may be the need's resource, read with policy.ResourceSide: "the
//     resource-based policy in AccountB must allow the requester in AccountA
//     to access the resource" (same page), and a statement for the
//     principal's account allows it, since the identity side checks the
//     account's IAM policies. A provable gap there makes the need missing
//     too. When the plan has a policy source for the resource, the check
//     reads it as the resource's whole policy.
//   - When the plan has no policy source for the resource, the resource
//     side is an unknown source with the reason cross_account (see
//     policy.CrossAccountSource). This covers the services whose resource
//     policies the tool doesn't read, such as a role's trust policy for
//     sts:AssumeRole, or a DynamoDB table. The need is covered by default
//     when the identity side allows it, and unverified under
//     --strict-resources.
//
// In one account, a resource policy that grants a session of the role is
// not limited by a permissions boundary (see Set). The enforcement-code page
// states that exception "Within the same account", and says that "For single
// account policy evaluation requests, resource-based policy logic differs"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// So across accounts no resource policy grant joins the identity side, and
// the boundary limits the identity side as in one account.
//
// A KMS key in another account follows the same two sides. "Cross-account
// access requires permission in the key policy of the KMS key and in an IAM
// policy in the external user's account", and users and roles named in the
// key policy "cannot use the KMS key until IAM administrators in the
// external account attach the proper IAM policies to their identities"
// (https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html).
// So a key policy statement for the role grants the resource side only. The
// same page says they can't use the key "until you attach IAM policies that
// delegate those permissions, or use grants to manage access to the KMS
// key", so a KMS grant still joins both sides. The default key policy
// allows the account that owns the key only, so it allows nothing to a
// principal of another account.
//
// The tool doesn't know an account id in three cases, and then the
// same-account rule applies. It allows more than the cross-account rule, so
// a wrong guess can hide a gap and can't report a false one:
//
//   - The principal's ARN is unknown, as for a role that the plan creates.
//   - The need has no resources, or its resource is "*" or has a wildcard in
//     the account field.
//   - The resource's ARN has no account field. S3 bucket and object ARNs,
//     such as arn:aws:s3:::app-data/*, are such ARNs. The plan creates a
//     bucket through a provider, which may assume a role in another
//     account, and the plan JSON doesn't say which account a provider alias
//     uses. So the tool never knows a bucket's account.
//
// The config may give an account that the plan leaves out: the account of
// the principal (see Principal.Account), and the account of a resource whose
// ARN has no account field, such as a bucket (see ResourceAccounts). A key of
// resource_accounts applies when the need's resource provably overlaps one of
// its patterns (see resourceMatch); when the match isn't provable, the
// account stays unknown and the same-account rule applies.
func crossAccount(identity policy.Principal, resource string, accountOf func(string) string) bool {
	own := identity.Account
	if own == "" {
		own = arnAccount(identity.ARN)
	}
	other := arnAccount(resource)
	if other == "" && accountOf != nil {
		other = accountOf(resource)
	}
	return own != "" && other != "" && own != other
}

// resourceAccount returns the account that the config gives for a resource
// whose ARN has no account field, or "" when it gives none or the need's
// resource doesn't provably match one of its patterns.
func (p Principal) resourceAccount(resource string) string {
	if resource == "" || resource == "*" {
		// A need without resources, or on every resource, acts on no one
		// resource, so no resource account applies to it.
		return ""
	}
	for _, ra := range p.ResourceAccounts {
		if _, m := resourceMatch(resource, ra.Patterns); m == plan.LinkYes {
			return ra.Account
		}
	}
	return ""
}

// arnAccount returns the account id in the account field of an ARN, or ""
// when the field is empty, holds a wildcard, or isn't an account id.
func arnAccount(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || len(parts[4]) != 12 || strings.Trim(parts[4], "0123456789") != "" {
		return ""
	}
	return parts[4]
}

// identityLink reports whether an identity or boundary source applies to
// the principal: its link matches the role or user, or a group of the user.
// It also returns the group of a group policy (see Principal.linkGroup).
func (p Principal) identityLink(s plan.PolicySource) (plan.LinkMatch, string) {
	m, group := p.linkGroup(s.Link)
	if m == plan.LinkYes && s.PolicyMaybe {
		// The principal attaches the ARN, and the ARN may name another
		// policy.
		return plan.LinkMaybe, group
	}
	return m, group
}

// appliedResourcePolicy is what a resource policy source adds to the
// check of one action and one resource of a need (see resourcePolicy).
type appliedResourcePolicy struct {
	// match says whether the source applies to the need.
	match plan.LinkMatch
	// principalSide holds the statements that join the principal's
	// policies. It is nil across accounts, apart from a KMS grant.
	principalSide *policy.Document
	// resourceSide holds the statements of the resource side of a service
	// whose resource policy is required (see requiredResourcePolicy), or of a
	// need on a resource in another account (see crossAccount). It is nil
	// for any other need.
	resourceSide *policy.Document
	// beyondBoundary holds the Allow statements of principalSide whose grant
	// a permissions boundary of the principal doesn't limit (see
	// policy.BeyondBoundary).
	beyondBoundary *policy.Document
	// on is true when the need's resource is provably the resource that
	// the source attaches to, and the source is a policy of that resource,
	// not a grant.
	on bool
}

// resourcePolicy returns whether a resource policy source applies to a need
// of the principal, for one action and one resource of the need, and the
// statements it adds to the check. It applies the same-account rule of the
// design of issue #175: an Allow in an identity policy or in a resource
// policy grants, and an explicit Deny in either overrides it
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-rdp).
// Secrets Manager applies the same rule to a secret's resource policy
// (https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html).
// The table of source types in package plan cites the page of each other
// service it reads. When required is set, the service's resource policy
// must allow the need too, and the source also gives the statements of the
// resource side (see requiredResourcePolicy). When cross is set, the need's
// resource is in another account than the principal's: the source gives the
// resource side only, apart from a KMS grant, and no statement of the
// principal side (see crossAccount).
//
// A source of another service doesn't apply. A source of a type this version
// doesn't read yet applies to every action of its service, as an unknown
// source. For a read type:
//
//  1. The need's resource selects the resources of the source, and the
//     patterns of each resource that it may share an ARN with (see
//     resourceMatch). A bucket has a pattern for itself and one for its
//     objects, so a need on objects keeps the statements on objects only,
//     and a need on the bucket keeps the statements on the bucket only. A
//     statement on the bucket ARN doesn't grant its objects. A need on "*"
//     needs a grant on every resource, which
//     the policy of one resource can't give, and a Deny on one resource
//     doesn't deny every resource. So no resource policy applies to it, and
//     the identity policies decide it. A need may name a KMS key by an
//     alias that the plan points to the key (see
//     plan.AttachedResource.AliasMatch).
//  2. A source whose text the plan doesn't show is an unknown source.
//  3. Otherwise the statements whose Principal or NotPrincipal may match the
//     principal are kept (see policy.Document.ForPrincipal), and each one is
//     rewritten to apply to the attached resource only (see
//     policy.Document.OnResource).
//  4. When the attached resource may not be the need's resource, its Allows
//     are grants the tool can't check, with the reason resource_scope, and
//     its Denies are dropped (see policy.Document.MayGrant). For a need
//     without resources, the target is unknown, and Coverage applies a Deny
//     only when it denies every resource, which a rewritten Deny never does.
//  5. A source that may not be the resource's policy (see
//     plan.PolicySource.PolicyMaybe), and a KMS grant, give grants the tool
//     can't check, with the reason condition. The default key policy of a
//     KMS key gives the resource side an Allow of every action, and the
//     principal side nothing (see plan's keyPolicyOfKey).
//
// The plan is taken to list every policy, of principals and of resources. A
// resource that the plan doesn't contain, or whose policy no source of the
// plan sets, has no resource policy that the check can see, so the identity
// policies decide its needs. A required resource policy is the exception
// (see requiredResourcePolicy).
func resourcePolicy(s plan.PolicySource, doc *policy.Document, identity policy.Principal, action, resource string, required, cross bool) appliedResourcePolicy {
	service, _, _ := strings.Cut(action, ":")
	twoSided := required || cross
	switch {
	case !strings.EqualFold(service, s.Service):
		return appliedResourcePolicy{}
	case s.Unread:
		return appliedResourcePolicy{match: plan.LinkMaybe, principalSide: sideOf(!cross, policy.UnknownSource()), beyondBoundary: sideOf(!cross, policy.UnknownSource()), resourceSide: sideOf(twoSided, policy.UnknownSource())}
	case resource == "*":
		return appliedResourcePolicy{}
	}
	attached := s.Resources
	if s.ResourceUnknown {
		attached = []plan.AttachedResource{{Match: plan.LinkMaybe}}
	}
	out := appliedResourcePolicy{}
	var principalSide, resourceSide, beyond []*policy.Document
	for _, a := range attached {
		patterns := attachedPatterns(s.Link.Type, a)
		m := a.Match
		as := patterns
		on := false
		switch {
		case resource == "":
			// The need acts on an unknown resource.
			m = plan.LinkMaybe
		case a.AliasMatch(resource) != plan.LinkNo:
			// The need names the key by an alias that the plan points to
			// the key.
			if a.AliasMatch(resource) == plan.LinkMaybe {
				m = plan.LinkMaybe
			}
			patterns, as = []string{resource}, []string{resource}
			on = m == plan.LinkYes
		case patterns == nil:
			// The resource's ARN and pattern are both unknown.
			m = plan.LinkMaybe
		default:
			var rm plan.LinkMatch
			patterns, rm = resourceMatch(resource, patterns)
			if rm == plan.LinkNo {
				continue
			}
			if rm == plan.LinkMaybe {
				m = plan.LinkMaybe
			}
			if m == plan.LinkYes {
				// The need's resource is the attached resource, so a
				// statement on the whole resource is a statement on the
				// need's resource.
				as = []string{resource}
				on = true
			}
		}
		if out.match == plan.LinkNo || m == plan.LinkYes {
			out.match = m
		}
		out.on = out.on || (on && !s.Grant)
		if s.Unknown {
			continue
		}
		shape := func(d *policy.Document) *policy.Document {
			switch {
			case patterns == nil:
				d = d.MayGrant(policy.ReasonResourceScope)
			case resource != "" && m == plan.LinkMaybe:
				d = d.OnResource(patterns, nil).MayGrant(policy.ReasonResourceScope)
			default:
				d = d.OnResource(patterns, as)
			}
			if s.PolicyMaybe || s.Grant {
				d = d.MayGrant(policy.ReasonCondition)
			}
			return d
		}
		switch {
		case s.DefaultKeyPolicy && cross:
			// The default key policy allows the account that owns the key
			// only (see crossAccount).
		case s.DefaultKeyPolicy:
			resourceSide = append(resourceSide, shape(defaultKeyPolicy))
		case s.Grant:
			// A grant's grantee may be an account, which a grant
			// allows as a key policy statement does.
			d := shape(doc.ForPrincipal(identity, policy.ResourceSide()))
			principalSide = append(principalSide, d)
			resourceSide = append(resourceSide, d)
			beyond = append(beyond, shape(doc.ForPrincipal(identity, policy.BeyondBoundary())))
		default:
			if !cross {
				principalSide = append(principalSide, shape(doc.ForPrincipal(identity)))
				beyond = append(beyond, shape(doc.ForPrincipal(identity, policy.BeyondBoundary())))
			}
			if twoSided {
				resourceSide = append(resourceSide, shape(doc.ForPrincipal(identity, policy.ResourceSide())))
			}
		}
	}
	switch {
	case out.match == plan.LinkNo:
		return appliedResourcePolicy{}
	case s.Unknown:
		out.principalSide = sideOf(!cross, policy.UnknownSource())
		out.beyondBoundary = sideOf(!cross, policy.UnknownSource())
		out.resourceSide = sideOf(twoSided, policy.UnknownSource())
	default:
		out.principalSide = policy.Merge(principalSide...)
		out.beyondBoundary = policy.Merge(beyond...)
		out.resourceSide = sideOf(twoSided, policy.Merge(resourceSide...))
	}
	return out
}

// sideOf returns the document when the side it belongs to takes part in the
// check, and nil otherwise.
func sideOf(present bool, d *policy.Document) *policy.Document {
	if !present {
		return nil
	}
	return d
}

// defaultKeyPolicy is the resource side of AWS's default key policy, which
// "gives the AWS account that owns the KMS key permission to use IAM
// policies to allow access to all AWS KMS operations on the KMS key"
// (https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html).
// Its one statement allows the account every action, and the check assumes
// that the key is in the principal's account, as the same-account rule
// does. It allows the principal nothing by itself.
var defaultKeyPolicy = mustParse(`{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "kms:*", "Resource": "*"}]}`)

// mustParse parses a policy text of this package.
func mustParse(text string) *policy.Document {
	d, err := policy.Parse([]byte(text))
	if err != nil {
		panic(err)
	}
	return d
}

// attachedPatterns returns the ARN patterns of a resource of type typ that a
// resource policy attaches to: the known ARN of the link attribute, the
// patterns that another known value of the link attribute gives (see
// iam.LinkValueARNPatterns), or the ARN or target pattern of the resource in
// the plan (see iam.ResourceARNPatterns). It returns nil when none is known.
func attachedPatterns(typ string, a plan.AttachedResource) []string {
	switch {
	case a.ARN != "":
		return iam.ARNPatternsOf(a.ARN)
	case a.Value != "":
		return iam.LinkValueARNPatterns(typ, a.Value)
	case a.Change != nil:
		return iam.ResourceARNPatterns(a.Change)
	}
	return nil
}

// resourceMatch compares a resource of a need with the ARN patterns of the
// resource a policy is attached to. It is LinkYes when they provably share
// an ARN, LinkNo when they provably share none, and LinkMaybe when the
// overlap is undecidable (see policy.ARNOverlap). It also returns the
// patterns that decide the answer: those that provably share an ARN with the
// need's resource, or for LinkMaybe those that may.
func resourceMatch(resource string, patterns []string) ([]string, plan.LinkMatch) {
	var yes, maybe []string
	for _, p := range patterns {
		overlap, decidable := policy.ARNOverlap(resource, p)
		switch {
		case overlap && decidable:
			yes = append(yes, p)
		case overlap:
			maybe = append(maybe, p)
		}
	}
	switch {
	case yes != nil:
		return yes, plan.LinkYes
	case maybe != nil:
		return maybe, plan.LinkMaybe
	}
	return nil, plan.LinkNo
}

// applyExclusives applies the exclusive resources of the principal, and of
// the groups of a user, to the links of its sources (see Check). It returns
// the extra sources: the inline policies that a list names and the plan
// doesn't define, the groups outside the plan that a membership may put a
// user in, and the implicit source of a principal outside the plan. It also
// reports whether the plan shows every policy of the principal.
func applyExclusives(p Principal, sources []plan.PolicySource, links []plan.LinkMatch, exclusives []plan.Exclusive) ([]Applied, bool) {
	var extra []Applied
	inline, managed := false, false
	for _, ex := range exclusives {
		m, group := p.linkGroup(ex.Link)
		if m == plan.LinkNo {
			continue
		}
		// owned reports whether a source provably belongs to the role, user
		// or group whose policies the list names.
		owned := func(i int) bool {
			s := sources[i]
			switch {
			case s.Kind != plan.KindIdentity || s.Link.Type != ex.Link.Type:
				return false
			case ex.Link.Type == groupType:
				return p.Groups.Same(ex.Link, s.Link) == plan.LinkYes
			}
			return links[i] == plan.LinkYes || p.sameByName(ex.Link, s.Link)
		}
		if ex.Kind == plan.ExclusiveInline {
			extra = append(extra, undefinedInline(ex, m, group, sources, owned)...)
		}
		if m != plan.LinkYes {
			// The resource may list the policies of another principal or
			// group.
			continue
		}
		listed := listedPolicies(ex, sources)
		for i, s := range sources {
			if links[i] != plan.LinkYes || !owned(i) || s.Address == ex.Address {
				continue
			}
			switch {
			case ex.Kind == plan.ExclusiveInline && !s.Managed && !ex.ListsInline(s):
				links[i] = plan.LinkMaybe
			case ex.Kind == plan.ExclusiveManaged && s.Managed && !listed[s.PolicyARN] && !listed[s.Policy]:
				links[i] = plan.LinkMaybe
			}
		}
		if ex.Link.Type == groupType {
			continue
		}
		if ex.Kind == plan.ExclusiveInline {
			inline = true
		} else {
			managed = true
		}
	}
	if p.user() {
		for _, g := range p.Groups.OutsideGroups(p.direct, sources, exclusives) {
			extra = append(extra, Applied{
				PolicySource: plan.PolicySource{
					Address:     g.Membership.Address,
					Path:        g.Membership.Groups.Attribute,
					Kind:        plan.KindIdentity,
					Unknown:     true,
					OutsidePlan: true,
					Link:        g.Membership.Groups,
				},
				Match:        g.Match,
				Group:        g.Name,
				OutsideGroup: true,
			})
		}
	}
	if p.Outside == nil && !p.PoliciesOutsidePlan {
		return extra, true
	}
	var unlisted []string
	if !inline {
		unlisted = append(unlisted, UnlistedInline)
	}
	if !managed {
		unlisted = append(unlisted, UnlistedManaged)
	}
	if p.user() {
		// No resource lists every group of a user (see package plan's
		// Membership), so other stacks may add the user to groups.
		unlisted = append(unlisted, UnlistedGroups)
	}
	if len(unlisted) == 0 {
		return extra, true
	}
	implicit := Applied{
		PolicySource: plan.PolicySource{Kind: plan.KindIdentity, Unknown: true},
		Match:        plan.LinkYes,
		Unlisted:     unlisted,
	}
	return append(extra, implicit), false
}

// listedPolicies returns the managed policies that the list of an
// aws_iam_role_policy_attachments_exclusive provably names: its known ARNs,
// and the address of each aws_iam_policy or data source whose text a source
// of the list reads. It is empty for the list of inline policies.
func listedPolicies(ex plan.Exclusive, sources []plan.PolicySource) map[string]bool {
	out := map[string]bool{}
	if ex.Kind != plan.ExclusiveManaged {
		return out
	}
	for _, arn := range ex.Entries {
		if arn != "" {
			out[arn] = true
		}
	}
	for _, s := range sources {
		if s.Address == ex.Address && s.Policy != "" && !s.PolicyMaybe {
			out[s.Policy] = true
		}
	}
	delete(out, "")
	return out
}

// undefinedInline returns an unknown source for each inline policy that the
// list of an exclusive resource of inline policies names and the plan
// doesn't define for its role, user or group: the principal keeps that
// policy, and the plan doesn't show its text. An inline policy is defined
// when a source that owned reports has its name. An entry that terraform
// computes at apply time is defined when the list references inline
// policies of the plan only, such as aws_iam_role_policy resources. The
// sources get the link m of the exclusive resource, and the group a group's
// resource reaches a user through.
func undefinedInline(ex plan.Exclusive, m plan.LinkMatch, group string, sources []plan.PolicySource, owned func(int) bool) []Applied {
	defined := map[string]bool{}
	for i, s := range sources {
		if owned(i) && !s.Managed && s.PolicyName != "" {
			defined[s.PolicyName] = true
		}
	}
	var out []Applied
	computed := ex.Computed
	for i, name := range ex.Entries {
		switch {
		case name == "":
			computed = true
		case !defined[name]:
			out = append(out, Applied{Match: m, Group: group, PolicySource: plan.PolicySource{
				Address:     ex.Address,
				Path:        ex.Attribute + "." + strconv.Itoa(i),
				Kind:        plan.KindIdentity,
				Unknown:     true,
				OutsidePlan: true,
				PolicyName:  name,
				Link:        ex.Link,
			}})
		}
	}
	if computed && !ex.EntriesFromPlan(ex.InlineType) {
		out = append(out, Applied{Match: m, Group: group, PolicySource: plan.PolicySource{
			Address: ex.Address,
			Path:    ex.Attribute,
			Kind:    plan.KindIdentity,
			Unknown: true,
			Link:    ex.Link,
		}})
	}
	return out
}

// boundaryDoc returns the document that a boundary source adds to the
// boundary of the principal. The boundary is one policy, so the documents of
// its sources merge into one: each source is a policy that the boundary's
// ARN may name (see plan.PolicySource.PolicyMaybe). A boundary allows an
// action when one of them may allow it.
//
// A source whose text the plan doesn't show is an unknown source, which may
// allow anything. A source that may not be the boundary gives its Allows as
// grants the tool can't check, with the reason condition, and its Denies
// don't count.
func boundaryDoc(s plan.PolicySource, doc *policy.Document, m plan.LinkMatch) *policy.Document {
	switch {
	case s.Unknown:
		return policy.UnknownSource()
	case m == plan.LinkMaybe:
		return doc.MayGrant(policy.ReasonCondition)
	}
	return doc
}

// boundaryName names a boundary source in a finding: the address of the
// aws_iam_policy or data "aws_iam_policy" that holds its text, or else the
// ARN of the policy.
func boundaryName(s plan.PolicySource) string {
	switch {
	case s.Policy != "":
		return s.Policy
	case s.PolicyARN != "":
		return s.PolicyARN
	}
	return s.Address
}

// Set is the policies that decide one action of a principal in one account.
// Policies merges the identity policies of the principal with the resource
// policies that may apply.
//
// AWS allows a request in one account when an identity or a resource policy
// allows it and none denies it
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-rdp),
// which policy.Merge computes.
//
// Boundary is the permissions boundary of the principal, or nil when it has
// none. The identity policies and the boundary give "the intersection of the
// two categories"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-bound).
// The boundary also limits a resource policy grant to the role's ARN, but not
// a grant to a session of the role or to an IAM user's ARN
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
// BeyondBoundary holds the grants of the resource policies that the boundary
// doesn't limit (see policy.BeyondBoundary). So the set allows an action in
// two ways, and its verdict is the better of the two:
//
//   - Policies and Boundary both allow it.
//   - BeyondBoundary allows it, and no Deny of Policies or Boundary denies
//     it. "If the enforcement code finds even one explicit deny that
//     applies, the enforcement code returns a final decision of Deny"
//     (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html).
//
// A missing verdict that only the boundary causes names the boundary with
// BoundaryName (see policy.Result.Boundary).
//
// ResourceSide holds the resource policies that must allow the action as
// well, apart from the merged policies, such as a KMS key policy (see
// requiredResourcePolicy) or the policy of a resource in another account
// (see crossAccount). Across accounts, Policies holds the identity side
// only, and BeyondBoundary holds no resource policy statement. It is nil
// when the action needs no such Allow.
// When it is set, Set's verdict is also no better than its verdict. The KMS
// documentation doesn't say how a boundary combines with a key policy, so the
// check applies the IAM rule above to the principal side: a key policy
// statement for the role's ARN, and an account statement through the
// identity policies, are limited by the boundary, and a statement for a
// session of the role isn't.
type Set struct {
	Policies       *policy.Document
	ResourceSide   *policy.Document
	Boundary       *policy.Document
	BoundaryName   string
	BeyondBoundary *policy.Document
	// Limits are the limit policies that apply to the action and resource,
	// each of which can only remove permissions: the verdict allows no more
	// than any of them allows (see Limit and applyLimits). Check sets them
	// for each action and resource of a need.
	Limits []Limit
	// MayDeny is true when a source that the plan doesn't show may deny any
	// action of the set, as the object ACL of an S3 bucket that doesn't
	// enforce bucket owner ownership may. Under --strict-resources the
	// verdict is then no better than Unverified with the reason
	// policy_unknown; a Missing verdict stays missing.
	MayDeny bool
	// GrantedPolicies is the merged policy document without the unknown
	// source of an object ACL (see ObjectACL). A finding that the policies
	// make missing lists the resources that these policies grant the action
	// on, not the "*" of an unknown source.
	GrantedPolicies *policy.Document
}

// Coverage reports whether the set grants action on a resource matching any
// of the target ARN patterns (see Set).
func (s Set) Coverage(action string, targets []string, conds policy.Conditions, strict bool) policy.Result {
	return s.verdict(func(d *policy.Document) policy.Result {
		return d.Coverage(action, targets, conds, strict)
	}, strict)
}

// CoverageOfEveryResource reports whether the set grants action on every
// resource (see Set).
func (s Set) CoverageOfEveryResource(action string, strict bool) policy.Result {
	return s.verdict(func(d *policy.Document) policy.Result {
		return d.CoverageOfEveryResource(action, strict)
	}, strict)
}

// WorstVerdict reports whether the set grants action on every one of targets,
// which is the worst of its verdicts over the targets (see Set). With no
// targets the action alone decides, as in Coverage.
//
// A Missing verdict names the boundary only when the boundary is why every
// target that is missing falls short. When the identity policies grant the
// action on no target, or miss a target of their own, that gap is what the
// finding must point at: the boundary changed nothing there, so the result
// keeps the identity policies' verdict and names no boundary.
func (s Set) WorstVerdict(action string, targets [][]string, conds policy.Conditions, strict bool) policy.Result {
	if len(targets) == 0 {
		return s.Coverage(action, nil, conds, strict)
	}
	worst := policy.Result{Verdict: policy.Covered}
	missing := false // worst is Missing, and every missing target so far is the boundary's
	for _, forms := range targets {
		res := s.Coverage(action, forms, conds, strict)
		switch res.Verdict {
		case policy.Missing:
			if res.Boundary == "" && res.LimitKind == "" {
				return res
			}
			if !missing {
				worst, missing = res, true
			}
		case policy.Unverified:
			if !missing {
				worst = res
			}
		}
	}
	return worst
}

// verdict combines the verdicts that coverage gives for each document of the
// set, as Set describes.
func (s Set) verdict(coverage func(*policy.Document) policy.Result, strict bool) policy.Result {
	policies := coverage(s.Policies)
	res := policies
	if s.Boundary != nil {
		bounded := worst(policies, coverage(s.Boundary))
		beyond := coverage(policy.Merge(s.BeyondBoundary, s.Policies.Denies(), s.Boundary.Denies()))
		res = best(bounded, beyond)
		if res.Verdict == policy.Missing && policies.Verdict != policy.Missing {
			res.Boundary = s.BoundaryName
		}
	}
	if s.ResourceSide != nil {
		res = worst(res, coverage(s.ResourceSide))
	}
	res = s.applyLimits(res, coverage, strict)
	if s.MayDeny && strict {
		res = worst(res, policy.Result{Verdict: policy.Unverified, Reason: policy.ReasonPolicyUnknown})
	}
	return res
}

// applyLimits applies the limit policies of the set to res: a need must also
// pass each limit that applies to it, so the verdict allows no more than any
// limit allows (see Limit). A limit that makes the verdict missing while the
// other policies allow the need is named, as the boundary is. A limit the
// plan doesn't decide applies to the need is reported unverified with the
// reason resource_scope under strict mode: it can't prove a gap.
func (s Set) applyLimits(res policy.Result, coverage func(*policy.Document) policy.Result, strict bool) policy.Result {
	// Session policies go first: each limits the base verdict with the
	// beyond-boundary rule, and the verdict they produce is then only made
	// worse by the other limits. Applying a session policy after an SCP, RCP
	// or endpoint policy would let its beyond-boundary grants discard the
	// Missing that limit already gave.
	res = s.applySessionLimits(res, coverage)
	for _, l := range s.Limits {
		if l.Session {
			continue
		}
		if l.Maybe {
			if strict {
				res = worst(res, policy.Result{Verdict: policy.Unverified, Reason: policy.ReasonResourceScope})
			}
			continue
		}
		doc := l.Doc
		if l.Source.Unknown {
			// The text of the limit is unknown: it may allow anything, so
			// it covers the need by default and is unverified under strict
			// mode.
			doc = policy.UnknownSource()
		}
		// An SCP, an RCP and an endpoint policy are checked before the
		// resource-based policy logic, so they limit every grant, including
		// a resource policy grant to a session of the role.
		res = namedLimit(res, worst(res, coverage(doc)), l)
	}
	return res
}

// applySessionLimits applies the session policy limits of the set to res. A
// session policy limits the identity policies and a resource policy grant to
// the principal's ARN, as a permissions boundary does, and doesn't limit a
// resource policy grant to a session of the role. An explicit Deny in the
// permissions boundary or in any session policy still denies the need. See
// the rule of Set.Boundary.
func (s Set) applySessionLimits(res policy.Result, coverage func(*policy.Document) policy.Result) policy.Result {
	cur := res
	for _, l := range s.Limits {
		if !l.Session || l.Maybe {
			continue
		}
		doc := l.Doc
		if l.Source.Unknown {
			doc = policy.UnknownSource()
		}
		docs := []*policy.Document{s.BeyondBoundary, s.Policies.Denies(), doc.Denies()}
		if s.Boundary != nil {
			docs = append(docs, s.Boundary.Denies())
		}
		for _, other := range s.Limits {
			if other.Session && !other.Maybe && other.Doc != nil && !other.Source.Unknown {
				docs = append(docs, other.Doc.Denies())
			}
		}
		bounded := worst(cur, coverage(doc))
		beyond := coverage(policy.Merge(docs...))
		cur = namedLimit(cur, best(bounded, beyond), l)
	}
	return cur
}

// namedLimit records the limit that makes after missing when before allowed
// the need.
func namedLimit(before, after policy.Result, l Limit) policy.Result {
	if after.Verdict == policy.Missing && before.Verdict != policy.Missing && after.Boundary == "" && after.LimitKind == "" {
		after.LimitKind, after.LimitName = l.Kind, l.Source.Address
	}
	return after
}

// GrantedResources lists the resources the merged policies grant action
// on, when they grant it only on some. A boundary grants nothing by itself,
// so it adds none.
func (s Set) GrantedResources(action string) []string {
	if s.GrantedPolicies != nil {
		return s.GrantedPolicies.GrantedResources(action)
	}
	return s.Policies.GrantedResources(action)
}

// best returns the result that allows more: Covered before Unverified before
// Missing. Between two unverified results it keeps the first.
func best(a, b policy.Result) policy.Result {
	if rank(b.Verdict) < rank(a.Verdict) {
		return b
	}
	return a
}

// worst returns the result that allows less: Missing before Unverified
// before Covered. Between two unverified results it keeps the first, so the
// reason of the merged policies comes before the boundary's and the resource
// side's.
func worst(a, b policy.Result) policy.Result {
	if rank(b.Verdict) > rank(a.Verdict) {
		return b
	}
	return a
}

// rank orders the verdicts for worst. A higher rank allows less.
func rank(v policy.Verdict) int {
	switch v {
	case policy.Missing:
		return 2
	case policy.Unverified:
		return 1
	default:
		return 0
	}
}
