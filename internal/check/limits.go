package check

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/plan"
	"github.com/elecnix/terraform-permcheck/internal/policy"
	"github.com/elecnix/terraform-permcheck/internal/principal"
)

// resourcePolicyIndex collects the ARN patterns of the resources of the plan
// whose resource policy the check reads, by the service prefix of their
// actions (see principal.ResourcePolicyIndex). A delete adds nothing, since
// the resource goes away.
func resourcePolicyIndex(changes []*plan.ResourceChange) principal.ResourcePolicyIndex {
	out := principal.ResourcePolicyIndex{}
	for _, rc := range changes {
		if rc.Change == "delete" {
			continue
		}
		service, patterns, ok := iam.ResourcePolicyResource(rc)
		if !ok {
			continue
		}
		out[service] = append(out[service], patterns)
	}
	return out
}

// principalLimits returns the limit policies of the mapped principal label:
// the documents its principals entry names, then the resource control
// policies whose key covers resources, which are the same for every
// principal. A policy file that can't be read is an error, since a limit the
// check can't read may not limit the needs.
func principalLimits(label string, entry principal.Entry, rcpLimits []principal.Limit, changes []*plan.ResourceChange, data []plan.DataSource) ([]principal.Limit, error) {
	var limits []principal.Limit
	for _, path := range entry.SCPFiles {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("principals[%q]: scp_files: read %s: %w", label, path, err)
		}
		limits = append(limits, principal.Limit{
			Kind:   principal.KindSCP,
			Source: plan.PolicySource{Address: path, Path: "policy", Text: string(raw)},
		})
	}
	for _, path := range entry.SessionPolicyFiles {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("principals[%q]: session_policy_files: read %s: %w", label, path, err)
		}
		limits = append(limits, principal.Limit{
			Kind:    principal.KindSessionPolicy,
			Session: true,
			Source:  plan.PolicySource{Address: path, Path: "policy", Text: string(raw)},
		})
	}
	for _, arn := range entry.SessionPolicyARNs {
		address, text, found := plan.ManagedPolicyText(arn, changes, data)
		src := plan.PolicySource{Address: arn, Path: "policy_arn", PolicyARN: arn}
		switch {
		case !found:
			// The plan doesn't hold the managed policy's text.
			src.Unknown, src.OutsidePlan = true, true
		case text == "":
			// The plan holds the policy, and terraform computes its text at
			// apply time.
			src.Address, src.Policy, src.Unknown = address, address, true
		default:
			src.Address, src.Policy, src.Text = address, address, text
		}
		limits = append(limits, principal.Limit{Kind: principal.KindSessionPolicy, Session: true, Source: src})
	}
	for _, address := range entry.VPCEndpoints {
		rc, err := principal.Find(changes, label, address)
		if err != nil {
			return nil, err
		}
		if rc.Type != principal.VPCEndpointType {
			return nil, fmt.Errorf("principals[%q]: vpc_endpoints: address %s has the type %s, and must be an %s", label, address, rc.Type, principal.VPCEndpointType)
		}
		service, applies, err := endpointService(rc.AttributeValues["service_name"])
		if err != nil {
			return nil, fmt.Errorf("principals[%q]: vpc_endpoints: %w of %s, so the check can't tell which needs take the path through it", label, err, address)
		}
		if !applies {
			// AWS gives the endpoint policy of an endpoint service of another
			// provider no effect, so the endpoint limits nothing.
			continue
		}
		text := rc.AttributeValues["policy"]
		var src plan.PolicySource
		switch {
		case text != "":
			src = plan.PolicySource{Address: address, Path: "policy", Text: text}
		case rc.Attributes["policy"]:
			// The configuration sets the endpoint's policy, and terraform
			// computes its text at apply time.
			src = plan.PolicySource{Address: address, Path: "policy", Policy: address, Unknown: true}
		default:
			// No policy configured: AWS attaches the default endpoint policy,
			// which allows full access to the endpoint
			// (https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html),
			// so the endpoint limits nothing.
			continue
		}
		limits = append(limits, principal.Endpoint(service, src))
	}
	return append(limits, rcpLimits...), nil
}

// outsideBoundary returns the permissions boundary of a role or user outside
// the plan whose entry gives its ARN. The ARN resolves as the
// permissions_boundary of a role in the plan does: an aws_iam_policy of the
// plan or a data "aws_iam_policy" block with the same ARN gives its text,
// and a policy the plan doesn't hold is an unknown source that may allow
// every action.
func outsideBoundary(entry principal.Entry, changes []*plan.ResourceChange, data []plan.DataSource) plan.PolicySource {
	arn := entry.BoundaryARN
	outside := entry.Outside()
	address, text, found := plan.ManagedPolicyText(arn, changes, data)
	src := plan.PolicySource{
		Address:   arn,
		Path:      "boundary_arn",
		Kind:      plan.KindBoundary,
		PolicyARN: arn,
		Link:      plan.PolicyLink{Type: entry.Outside().Type, Outside: &outside},
	}
	switch {
	case !found:
		// The plan doesn't hold the managed policy's text.
		src.Unknown, src.OutsidePlan = true, true
	case text == "":
		// The plan holds the policy, and terraform computes its text at
		// apply time.
		src.Address, src.Policy, src.Unknown = address, address, true
	default:
		src.Address, src.Policy, src.Text = address, address, text
	}
	return src
}

// rcpLimits returns the resource control policy limits of the config's
// resource_control_policies key, in key order and then file order.
func rcpLimits(rcps map[string][]string) ([]principal.Limit, error) {
	var out []principal.Limit
	for _, key := range slices.Sorted(maps.Keys(rcps)) {
		for _, path := range rcps[key] {
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("resource_control_policies[%q]: read %s: %w", key, path, err)
			}
			out = append(out, principal.RCP(key, plan.PolicySource{Address: path, Path: "policy", Text: string(raw)}))
		}
	}
	return out, nil
}

// resourceAccountsConfig returns the resource accounts that the config's
// resource_accounts key gives, in key order, as the patterns of each resource
// and of what it holds, such as the objects of a bucket.
func resourceAccountsConfig(accounts map[string]string) []principal.ResourceAccount {
	var out []principal.ResourceAccount
	for _, arn := range slices.Sorted(maps.Keys(accounts)) {
		patterns := iam.ResourceAccountPatterns(arn)
		if patterns == nil {
			// Not an ARN with an empty account field. The config rejects
			// such a key, and a pattern it gave nothing to match applies to
			// no need.
			continue
		}
		out = append(out, principal.ResourceAccount{Patterns: patterns, Account: accounts[arn]})
	}
	return out
}

// configResourcePolicies reads the resource policies that the config's
// resource_policies key gives by resource ARN, in key order. Each policy is a
// resource policy source of the resource its key names, in the service of
// that resource's ARN. An ARN of an IAM role names the role's trust policy,
// whose actions are the sts actions. A policy file that can't be read or
// doesn't parse is an error, since the policy decides the resource side of a
// cross-account need.
func configResourcePolicies(policies map[string]string) ([]plan.PolicySource, error) {
	var out []plan.PolicySource
	for _, arn := range slices.Sorted(maps.Keys(policies)) {
		path := policies[arn]
		parts := strings.SplitN(arn, ":", 6)
		if len(parts) != 6 || parts[0] != "arn" || parts[1] == "" || parts[2] == "" || parts[5] == "" {
			return nil, fmt.Errorf("resource_policies[%q]: a key must be one ARN, such as arn:aws:s3:::app-data", arn)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("resource_policies[%q]: read %s: %w", arn, path, err)
		}
		if _, err := policy.Parse(raw); err != nil {
			return nil, fmt.Errorf("resource_policies[%q]: parse %s: %w", arn, path, err)
		}
		service := parts[2]
		if service == "iam" {
			// An IAM ARN names a role's trust policy, whose needs are sts
			// actions (see requiredResourcePolicy).
			service = "sts"
		}
		var attached []plan.AttachedResource
		for _, pattern := range iam.ARNPatternsOf(arn) {
			attached = append(attached, plan.AttachedResource{ARN: pattern, Match: plan.LinkYes})
		}
		out = append(out, plan.PolicySource{
			Address:   path,
			Path:      "policy",
			Kind:      plan.KindResource,
			Service:   service,
			Text:      string(raw),
			Resources: attached,
		})
	}
	return out, nil
}

// endpointServicePrefixes maps the service label of the AWS VPC endpoint
// service names whose action service prefix differs from their label: the
// label is the rest of service_name after the region, before its first dot.
// Each entry follows the service name that AWS PrivateLink documents and the
// service prefix of the IAM action tables: CloudWatch's endpoint is
// monitoring, Kinesis Data Streams is kinesis-streams, Data Firehose is
// kinesis-firehose, CodeCommit is git-codecommit, Price List is api.pricing
// and SES is email-smtp.
var endpointServicePrefixes = map[string]string{
	"monitoring":       "cloudwatch",
	"kinesis-streams":  "kinesis",
	"kinesis-firehose": "firehose",
	"git-codecommit":   "codecommit",
	"api.pricing":      "pricing",
	"email-smtp":       "ses",
}

// endpointService returns the action service prefix of the AWS service that a
// VPC endpoint's service_name names, and whether an endpoint policy applies
// to it at all. It returns an error when the plan doesn't know the name or
// it isn't an AWS service name. The name of an AWS service is
// com.amazonaws.<region>.<service>, and the service part may hold several
// labels: com.amazonaws.us-east-1.ecr.dkr is the ECR Docker endpoint, whose
// needs are ecr actions. A label in endpointServicePrefixes names its prefix,
// such as cloudwatch for monitoring; any other label is its own prefix, as
// sqs is. An endpoint for an endpoint service of another provider
// (com.amazonaws.vpce.<region>.<id>) has no service prefix, and AWS allows
// full access through it whatever its policy says
// (https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html).
// An AWS service whose endpoint name differs from its action prefix and isn't
// listed in endpointServicePrefixes is not matched by its needs, so its
// endpoint policy limits nothing; that leaves a need covered, never missing.
func endpointService(serviceName string) (service string, applies bool, err error) {
	name := strings.ToLower(strings.TrimSpace(serviceName))
	if name == "" {
		return "", false, fmt.Errorf("the plan doesn't know the service_name")
	}
	name = strings.TrimPrefix(name, "cn.")
	rest, ok := strings.CutPrefix(name, "com.amazonaws.")
	if !ok {
		return "", false, fmt.Errorf("service_name %q is not an AWS service name, such as com.amazonaws.us-east-1.sqs", serviceName)
	}
	if strings.HasPrefix(rest, "vpce.") {
		return "", false, nil
	}
	// rest is <region>.<service>.
	_, svc, found := strings.Cut(rest, ".")
	if !found || svc == "" {
		return "", false, fmt.Errorf("service_name %q is not an AWS service name, such as com.amazonaws.us-east-1.sqs", serviceName)
	}
	if prefix, ok := endpointServicePrefixes[svc]; ok {
		return prefix, true, nil
	}
	first, _, _ := strings.Cut(svc, ".")
	if prefix, ok := endpointServicePrefixes[first]; ok {
		return prefix, true, nil
	}
	return first, true, nil
}

// limitKinds returns the kinds of the limits in the order of their first
// appearance.
func limitKinds(limits []principal.Limit) []string {
	var out []string
	for _, l := range limits {
		if !slices.Contains(out, l.Kind) {
			out = append(out, l.Kind)
		}
	}
	return out
}
