// Package principal checks the needs of a mapped principal against the
// policies that the plan attaches to it.
//
// The config's principals map gives a need's principal label an IAM role or
// user, by its address in the plan, or by its name or ARN for a principal
// outside the plan. A need with such a label is a mapped need. It reads its
// policies from the plan, not from the --policy-* document of the run.
package principal

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/plan"
)

// Entry is the value of one key of the config's principals map: the role or
// user that the label stands for. An entry sets exactly one of Address, Name
// and ARN. Address gives a role or user that the plan creates or keeps. Name
// and ARN give a role or user outside the plan.
type Entry struct {
	// Address is the terraform instance address of the role or user, as
	// `terraform show -json` prints it, such as aws_iam_role.task or
	// module.app["eu"].aws_iam_user.ci[0].
	Address string `json:"address,omitempty"`
	// Name is the name of a role or user that the plan doesn't contain, such
	// as ops-admin.
	Name string `json:"name,omitempty"`
	// ARN is the ARN of a role or user that the plan doesn't contain, such as
	// arn:aws:iam::123456789012:role/ops-admin or
	// arn:aws:iam::123456789012:user/ci.
	ARN string `json:"arn,omitempty"`
	// Type is "role" or "user". A name entry needs it for a user, since a
	// name alone doesn't say which kind of principal it is, and it is a role
	// when Type is empty. An address or an ARN already gives the kind, and a
	// Type that differs from it is an error.
	Type string `json:"type,omitempty"`
	// SCPFiles are the service control policy documents that apply to the
	// principal, as paths to JSON files. Every need of the principal must
	// also pass each of them.
	SCPFiles []string `json:"scp_files,omitempty"`
	// SessionPolicyFiles are the session policy documents that the caller
	// passes when it creates the principal's session, as paths to JSON
	// files.
	SessionPolicyFiles []string `json:"session_policy_files,omitempty"`
	// SessionPolicyARNs are managed policies that the caller passes as
	// session policies when it creates the principal's session, by ARN.
	// PermCheck reads the text of each policy from the plan.
	SessionPolicyARNs []string `json:"session_policy_arns,omitempty"`
	// VPCEndpoints are the terraform addresses of the aws_vpc_endpoint
	// resources that the principal's requests go through. PermCheck checks
	// each need of an endpoint's service against the endpoint's policy.
	VPCEndpoints []string `json:"vpc_endpoints,omitempty"`
	// BoundaryARN is the ARN of the permissions boundary of a role or user
	// outside the plan, as arn:aws:iam::123456789012:policy/ops-boundary.
	// PermCheck resolves its text as it resolves the permissions_boundary of
	// a role in the plan: from an aws_iam_policy of the plan or a
	// data "aws_iam_policy" block with the same ARN.
	BoundaryARN string `json:"boundary_arn,omitempty"`
	// ResourcePoliciesOutsidePlan says that another stack may set the
	// resource policy of a resource that the plan doesn't contain. A need of
	// the principal on such a resource, of a service whose resource policies
	// PermCheck reads, is then an unknown source: covered by default, and
	// unverified with policy_unknown under --strict-resources.
	ResourcePoliciesOutsidePlan bool `json:"resource_policies_outside_plan,omitempty"`
	// KMSGrantsOutsidePlan says that the plan doesn't list every grant on the
	// KMS keys the principal's needs act on: an AWS service or another stack
	// may create a grant that the plan doesn't show. A need on a key is then
	// an unknown source, covered by default and unverified with
	// policy_unknown under --strict-resources.
	KMSGrantsOutsidePlan bool `json:"kms_grants_outside_plan,omitempty"`
	// Account is the account id of the principal: the account that its role
	// or user lives in. The plan gives it when the principal's ARN is known.
	// For a role or user whose ARN the plan doesn't know, such as a role the
	// plan creates, the config may give the account, so that the check can
	// tell when a need crosses accounts (see principal.CrossAccount).
	// An entry that gives an arn may set Account to the account of that ARN,
	// and no other.
	Account string `json:"account,omitempty"`
	// PoliciesOutsidePlan says that the plan is not the whole set of the
	// principal's identity policies: other stacks or a person attach inline
	// or managed policies to it, or add a user to groups. A need of the
	// principal that no listed policy grants is then an unknown source,
	// covered by default and unverified with policy_unknown under
	// --strict-resources, unless the plan has the exclusive resources of
	// every kind of policy.
	PoliciesOutsidePlan bool `json:"policies_outside_plan,omitempty"`
}

// VPCEndpointType is the resource type of a VPC endpoint.
const VPCEndpointType = "aws_vpc_endpoint"

// The values of Entry.Type.
const (
	TypeRole = "role"
	TypeUser = "user"
)

// User reports whether the entry gives an IAM user.
func (e Entry) User() bool {
	return e.kind() == TypeUser
}

// kind returns the kind of principal the entry gives: TypeRole or TypeUser.
func (e Entry) kind() string {
	switch {
	case e.Address != "":
		if typ, _ := plan.AddressType(e.Address); typ == userType {
			return TypeUser
		}
		return TypeRole
	case e.ARN != "":
		if parts := strings.SplitN(e.ARN, ":", 6); len(parts) == 6 && strings.HasPrefix(parts[5], "user/") {
			return TypeUser
		}
		return TypeRole
	case e.Type == TypeUser:
		return TypeUser
	}
	return TypeRole
}

// resourceType returns the resource type of the principal the entry gives:
// aws_iam_role or aws_iam_user.
func (e Entry) resourceType() string {
	if e.kind() == TypeUser {
		return userType
	}
	return roleType
}

// Outside returns the role or user outside the plan that a name or arn entry
// gives. A principal known by its ARN has the last part of the ARN's path as
// its name.
func (e Entry) Outside() plan.OutsidePrincipal {
	if e.ARN != "" {
		return plan.OutsidePrincipal{Type: e.resourceType(), Name: e.ARN[strings.LastIndex(e.ARN, "/")+1:], ARN: e.ARN}
	}
	return plan.OutsidePrincipal{Type: e.resourceType(), Name: e.Name}
}

// roleType is the resource type of an IAM role.
const roleType = "aws_iam_role"

// userType is the resource type of an IAM user.
const userType = "aws_iam_user"

// groupType is the resource type of an IAM group.
const groupType = "aws_iam_group"

// Validate checks the principals map of a config file against its needs.
// Each entry sets exactly one of the address of an aws_iam_role or
// aws_iam_user, the name of a role or user, and the ARN of a role or user,
// and some need must use each key as its principal, as an unknown
// --principal is an error.
func Validate(entries map[string]Entry, needs []iam.Need) error {
	used := map[string]bool{}
	for _, n := range needs {
		used[n.Principal] = true
	}
	for _, label := range slices.Sorted(maps.Keys(entries)) {
		e := entries[label]
		if label == "" {
			return fmt.Errorf("principals: a key must be the principal label of a need, not empty")
		}
		if err := validateEntry(label, e); err != nil {
			return err
		}
		if !used[label] {
			return fmt.Errorf("principals[%q]: no need has the principal %q", label, label)
		}
	}
	return nil
}

// validateEntry checks one entry of the principals map.
func validateEntry(label string, e Entry) error {
	set := 0
	for _, v := range []string{e.Address, e.Name, e.ARN} {
		if v != "" {
			set++
		}
	}
	switch {
	case set == 0:
		return fmt.Errorf("principals[%q]: address is required, or name or arn for a role or user outside the plan", label)
	case set > 1:
		return fmt.Errorf("principals[%q]: set only one of address, name and arn", label)
	case e.Type != "" && e.Type != TypeRole && e.Type != TypeUser:
		return fmt.Errorf("principals[%q]: type %q must be %q or %q", label, e.Type, TypeRole, TypeUser)
	case e.Name != "":
		if err := validateName(label, e.Name); err != nil {
			return err
		}
		if err := validateAccount(label, e.Account); err != nil {
			return err
		}
		return validateLimitPolicies(label, e)
	case e.ARN != "":
		if err := validateARN(label, e.ARN); err != nil {
			return err
		}
		if err := validateType(label, e, "arn", e.ARN); err != nil {
			return err
		}
		if err := validateAccount(label, e.Account); err != nil {
			return err
		}
		if parts := strings.SplitN(e.ARN, ":", 6); len(parts) == 6 && e.Account != "" && e.Account != parts[4] {
			return fmt.Errorf("principals[%q]: account %q differs from the account of the arn %q", label, e.Account, e.ARN)
		}
		return validateLimitPolicies(label, e)
	}
	typ, ok := plan.AddressType(e.Address)
	switch {
	case !ok:
		return fmt.Errorf("principals[%q]: address %q is not the terraform address of a resource, such as aws_iam_role.task", label, e.Address)
	case typ != roleType && typ != userType:
		return fmt.Errorf("principals[%q]: address %q has the type %s, and a principal must be an %s or an %s", label, e.Address, typ, roleType, userType)
	}
	if err := validateType(label, e, "address", e.Address); err != nil {
		return err
	}
	if e.BoundaryARN != "" {
		return fmt.Errorf("principals[%q]: boundary_arn is for a principal outside the plan: set permissions_boundary on %s instead", label, e.Address)
	}
	if err := validateAccount(label, e.Account); err != nil {
		return err
	}
	return validateLimitPolicies(label, e)
}

// validateAccount checks the account of a principals entry: empty, when the
// config doesn't give it, or a 12-digit AWS account id.
func validateAccount(label, account string) error {
	if account == "" || (len(account) == 12 && strings.Trim(account, "0123456789") == "") {
		return nil
	}
	return fmt.Errorf("principals[%q]: account %q is not a 12-digit account id", label, account)
}

// validateLimitPolicies checks the limit policy keys of an entry: a file
// path that is not empty, a session policy ARN of an IAM managed policy, and
// the terraform address of an aws_vpc_endpoint.
func validateLimitPolicies(label string, e Entry) error {
	for i, p := range e.SCPFiles {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("principals[%q]: scp_files[%d]: path is required", label, i)
		}
	}
	for i, p := range e.SessionPolicyFiles {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("principals[%q]: session_policy_files[%d]: path is required", label, i)
		}
	}
	for i, arn := range e.SessionPolicyARNs {
		if !isManagedPolicyARN(arn) {
			return fmt.Errorf("principals[%q]: session_policy_arns[%d]: %q is not the ARN of an IAM managed policy, such as arn:aws:iam::123456789012:policy/session-scope", label, i, arn)
		}
	}
	for i, address := range e.VPCEndpoints {
		typ, ok := plan.AddressType(address)
		if !ok || typ != VPCEndpointType {
			return fmt.Errorf("principals[%q]: vpc_endpoints[%d]: %q is not the terraform address of an %s, such as %s.sqs", label, i, address, VPCEndpointType, VPCEndpointType)
		}
	}
	if e.BoundaryARN != "" && !isManagedPolicyARN(e.BoundaryARN) {
		return fmt.Errorf("principals[%q]: boundary_arn: %q is not the ARN of an IAM managed policy, such as arn:aws:iam::123456789012:policy/ops-boundary", label, e.BoundaryARN)
	}
	return nil
}

// isManagedPolicyARN reports whether s has the shape of the ARN of an IAM
// managed policy, such as arn:aws:iam::123456789012:policy/session-scope or
// arn:aws:iam::aws:policy/ReadOnlyAccess. An IAM ARN has no region and always
// has an account field, which is the account id or aws for an AWS managed
// policy
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-arns).
func isManagedPolicyARN(s string) bool {
	parts := strings.SplitN(s, ":", 6)
	return len(parts) == 6 && parts[0] == "arn" && parts[1] != "" && parts[2] == "iam" &&
		parts[3] == "" && parts[4] != "" &&
		strings.HasPrefix(parts[5], "policy/") && len(parts[5]) > len("policy/") && !strings.ContainsAny(s, "*?")
}

// validateType checks that the type of an address or arn entry, when the
// entry sets one, is the kind of principal the address or ARN gives.
func validateType(label string, e Entry, key, value string) error {
	if e.Type != "" && e.Type != e.kind() {
		return fmt.Errorf("principals[%q]: %s %q gives an IAM %s, and type is %q: drop type, or set it to %q", label, key, value, e.kind(), e.Type, e.kind())
	}
	return nil
}

// validateName checks the name of an entry. A name gives one role or user,
// so it can't hold a wildcard, and it has no path.
func validateName(label, name string) error {
	switch {
	case strings.HasPrefix(name, "arn:"):
		return fmt.Errorf("principals[%q]: name %q is an ARN: set it as arn", label, name)
	case strings.ContainsAny(name, "*?"):
		return fmt.Errorf("principals[%q]: name %q has a wildcard, and an entry gives one role or user", label, name)
	case strings.Contains(name, "/"):
		return fmt.Errorf("principals[%q]: name %q has a path: give the name alone, or the arn", label, name)
	}
	return nil
}

// validateARN checks the ARN of an entry: arn:PARTITION:iam::ACCOUNT:role/NAME
// or arn:PARTITION:iam::ACCOUNT:user/NAME, with an optional path before the
// name
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-arns).
func validateARN(label, arn string) error {
	if strings.ContainsAny(arn, "*?") {
		return fmt.Errorf("principals[%q]: arn %q has a wildcard, and an entry gives one role or user", label, arn)
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) == 6 && parts[0] == "arn" && parts[1] != "" && parts[2] == "iam" && parts[3] == "" && parts[4] != "" {
		resource := parts[5]
		if (strings.HasPrefix(resource, "role/") || strings.HasPrefix(resource, "user/")) && !strings.HasSuffix(resource, "/") {
			return nil
		}
	}
	return fmt.Errorf("principals[%q]: arn %q is not the ARN of an IAM role or user, such as arn:aws:iam::123456789012:role/ops-admin", label, arn)
}

// FindOutside checks that the role or user a name or arn entry gives is
// outside the plan. A principal of the plan has one way to be named, its
// address, so FindOutside returns an error that gives the address when a
// change of the plan of the entry's type has the entry's known ARN, or the
// entry's known name. A principal of the plan whose known ARN differs from
// the entry's ARN is another one, in another account or with another path.
func FindOutside(changes []*plan.ResourceChange, label string, e Entry) error {
	r := e.Outside()
	for _, rc := range changes {
		if rc.Type != r.Type {
			continue
		}
		arn, name := rc.AttributeValues["arn"], rc.AttributeValues["name"]
		if name == "" && arn != "" {
			name = arn[strings.LastIndex(arn, "/")+1:]
		}
		same := false
		switch {
		case r.ARN != "" && arn != "":
			same = strings.EqualFold(arn, r.ARN)
		default:
			same = name != "" && strings.EqualFold(name, r.Name)
		}
		if same {
			if e.Account != "" && r.ARN == "" && arn != "" && arnAccount(arn) != e.Account {
				// The entry names the account of another role with the same
				// name, so the plan's role is a different role.
				same = false
			}
		}
		if same {
			given := `"name": ` + fmt.Sprintf("%q", e.Name)
			if e.ARN != "" {
				given = `"arn": ` + fmt.Sprintf("%q", e.ARN)
			}
			return fmt.Errorf("principals[%q]: the %s of %s is in the plan as %s: map it with \"address\": %q", label, e.kind(), given, rc.Address, rc.Address)
		}
	}
	return nil
}

// Find returns the change of the role or user at address in the plan. A
// replace has a delete and a create at one address, and Find returns the
// create, whose planned state the principal has after the apply. It returns
// an error when the plan has no change at address, so a typo does not pass
// as a principal with no policies, and when the plan deletes the principal.
func Find(changes []*plan.ResourceChange, label, address string) (*plan.ResourceChange, error) {
	deleted := false
	for _, rc := range changes {
		if rc.Address != address {
			continue
		}
		if rc.Change == "delete" {
			deleted = true
			continue
		}
		return rc, nil
	}
	if deleted {
		return nil, fmt.Errorf("principals[%q]: the plan deletes %s, so it has no policies to check the needs of %q against", label, address, label)
	}
	return nil, fmt.Errorf("principals[%q]: address %s matches no resource change in the plan", label, address)
}
