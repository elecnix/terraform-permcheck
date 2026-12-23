// Package config reads the permcheck config file, permcheck.json.
package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/principal"
	"github.com/elecnix/terraform-permcheck/internal/providerversion"
)

// Config is the permcheck config file schema (permcheck.json).
type Config struct {
	Exclude []iam.Exclusion `json:"exclude"`
	// StrictResources turns on --strict-resources. The flag, when given,
	// overrides it.
	StrictResources bool `json:"strict_resources,omitempty"`
	// Needs declares permissions a principal needs beyond what the terraform
	// resources imply. They are checked against the same policy.
	Needs []iam.Need `json:"needs,omitempty"`
	// Principals maps a need's principal label to a role, by its address in
	// the plan, or by its name or ARN for a role outside the plan. A need
	// whose label is a key of the map is checked against the policies the
	// plan attaches to that role, not against the --policy-* document.
	Principals map[string]principal.Entry `json:"principals,omitempty"`
	// OutOfBand declares resources the principal never creates, such as a
	// secret an operator applies by hand. Static HCL mode drops their create
	// findings and reports them separately, with the reason. Plan mode
	// ignores the declarations.
	OutOfBand []iam.OutOfBand `json:"out_of_band,omitempty"`
	// AllowUnresolvedTypes turns on --allow-unresolved-types: a resource
	// type no schema source knows is reported but does not fail the run.
	// The flag, when given, overrides it.
	AllowUnresolvedTypes bool `json:"allow_unresolved_types,omitempty"`
	// AWSProviderVersion sets --aws-provider-version: the AWS provider
	// version whose requirements the check reads, such as "5" or
	// "5.100.0". The flag, when given, overrides it.
	AWSProviderVersion string `json:"aws_provider_version,omitempty"`
	// PolicyFiles lists the identity policy documents the plan check reads
	// (--policy-file), one per attached policy. Any --policy-file flag
	// replaces the list. Paths resolve from the working directory.
	PolicyFiles []string `json:"policy_files,omitempty"`
	// BoundaryFile is the permissions boundary that limits the policies
	// (--boundary-file). The flag, when given, overrides it.
	BoundaryFile string `json:"boundary_file,omitempty"`
	// ResourceControlPolicies maps the account id or the ARN pattern of the
	// resources that a resource control policy covers to the files of its
	// policy documents. A mapped need on a matching resource must also pass
	// them.
	ResourceControlPolicies map[string][]string `json:"resource_control_policies,omitempty"`
}

// isRCPKey reports whether key of resource_control_policies is a 12-digit
// account id or an ARN pattern of the resources an RCP covers.
func isRCPKey(key string) bool {
	if len(key) == 12 && strings.Trim(key, "0123456789") == "" {
		return true
	}
	return strings.HasPrefix(key, "arn:") && len(key) > len("arn:")
}

// Load reads and validates the config file at filePath.
func Load(filePath string) (*Config, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	return parse(raw)
}

// parse unmarshals and validates config JSON.
func parse(raw []byte) (*Config, error) {
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := iam.ValidateExclusions(c.Exclude); err != nil {
		return nil, err
	}
	if err := iam.ValidateOutOfBand(c.OutOfBand); err != nil {
		return nil, err
	}
	if err := iam.ValidateNeeds(c.Needs); err != nil {
		return nil, err
	}
	if err := principal.Validate(c.Principals, c.Needs); err != nil {
		return nil, err
	}
	for i, p := range c.PolicyFiles {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("policy_files[%d]: path is required", i)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(c.ResourceControlPolicies)) {
		if !isRCPKey(key) {
			return nil, fmt.Errorf("resource_control_policies[%q]: a key must be a 12-digit account id or an ARN pattern of the resources the policy covers, such as 123456789012 or arn:aws:sqs:us-east-1:123456789012:*", key)
		}
		files := c.ResourceControlPolicies[key]
		if len(files) == 0 {
			return nil, fmt.Errorf("resource_control_policies[%q]: at least one policy file is required", key)
		}
		for i, p := range files {
			if strings.TrimSpace(p) == "" {
				return nil, fmt.Errorf("resource_control_policies[%q][%d]: path is required", key, i)
			}
		}
	}
	if v := c.AWSProviderVersion; v != "" {
		if _, ok := providerversion.Major(v); !ok {
			return nil, fmt.Errorf("aws_provider_version %q: want a provider version such as 5 or 5.100.0", v)
		}
	}
	return &c, nil
}
