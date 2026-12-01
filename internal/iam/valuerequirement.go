package iam

import "github.com/elecnix/terraform-permcheck/internal/plan"

// Attribute-gated cross-service requirements.
//
// Some resource types make AWS check an action in a second service on the
// caller, though the provider never calls it and no schema lists it. The
// check applies only when an attribute holds a given value, or when the
// request carries the attribute at all.
//
// Enabling enhanced scanning in an ECR registry is Inspector scanning, so AWS
// checks inspector2:ListAccountPermissions when scan_type is ENHANCED and does
// not when it is BASIC.
//
// An API Gateway v2 stage with access_log_settings makes API Gateway set up a
// CloudWatch Logs delivery to the destination group on the caller's behalf, so
// AWS checks the logs: delivery actions whenever the request carries the
// settings.

// valueRequirement is an action AWS checks on the caller when an attribute
// holds a value, or is set.
type valueRequirement struct {
	// action is the action AWS checks.
	action string
	// attribute is the top-level attribute that gates the action.
	attribute string
	// value is the value of attribute that makes AWS check the action. Empty
	// means any value: AWS checks the action when the request carries the
	// attribute. A create carries it when it is set, and an update when it
	// is set and changed, since the provider sends it only then.
	value string
	// everyResource marks an action IAM authorizes on Resource "*": only a
	// grant on every resource covers it.
	everyResource bool
}

// valueRequirements returns the requirements of resource change rc whose
// attribute holds the gating value. An attribute the plan does not show, such
// as one computed at apply time, may hold it, so the action stays required.
// Only a create or an update applies the value: a delete applies none.
func valueRequirements(rc *plan.ResourceChange) []targeted {
	if rc.Change != "create" && rc.Change != "update" {
		return nil
	}
	var reqs []targeted
	for _, v := range resourceRules[rc.Type].valueRequirements {
		req := Requirement{Action: v.action}
		if v.value == "" {
			req.Gate = Gate{Attribute: v.attribute}
			if rc.Change == "update" {
				req.Gate.Changed = v.attribute
			}
		} else if got := rc.AttributeValues[v.attribute]; got != "" && got != v.value {
			continue
		}
		reqs = append(reqs, targeted{Requirement: req, everyResource: v.everyResource})
	}
	return reqs
}
