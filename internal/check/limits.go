package check

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/plan"
	"github.com/elecnix/terraform-permcheck/internal/principal"
)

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
		service := endpointService(rc.AttributeValues["service_name"])
		if service == "" {
			return nil, fmt.Errorf("principals[%q]: vpc_endpoints: the plan doesn't know the service_name of %s, so the check can't tell which needs take the path through it", label, address)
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

// endpointService returns the service prefix of a VPC endpoint's service
// name, such as sqs for com.amazonaws.us-east-1.sqs, or "" when the plan
// doesn't know the name.
func endpointService(serviceName string) string {
	i := strings.LastIndex(serviceName, ".")
	if i < 0 || i == len(serviceName)-1 {
		return ""
	}
	return strings.ToLower(serviceName[i+1:])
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
