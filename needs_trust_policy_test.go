package main

import "testing"

// A role's trust policy is a resource policy that must allow sts:AssumeRole
// and the other session actions, as a KMS key policy must allow a key
// action: a statement for the caller grants by itself, and a statement for
// the caller's account lets the identity policies grant (#220). Each fixture
// maps the role aws_iam_role.task and has the role aws_iam_role.target,
// whose ARN the plan knows.

// trustTarget is the ARN of aws_iam_role.target in the trust fixtures.
const trustTarget = "arn:aws:iam::123456789012:role/app-target"

// trustCases runs each case of one plan.
func trustCases(t *testing.T, plan string, cases []resourcePolicyCase) {
	t.Helper()
	for _, c := range cases {
		c.plan = plan
		t.Run(c.name, c.check)
	}
}

// A trust policy that allows only a service doesn't let the task role assume
// the target, though its identity policy allows it.
func TestTrust_ServiceOnly(t *testing.T) {
	trustCases(t, "testdata/principals/trust_service_only.json", []resourcePolicyCase{{
		name:       "sts:AssumeRole",
		config:     serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", trustTarget)),
		want:       []string{"Assume sts:AssumeRole"},
		wantStrict: []string{"Assume sts:AssumeRole"},
	}, {
		name:       "sts:TagSession",
		config:     serviceConfig(t, kmsNeed("Tag", "sts:TagSession", trustTarget)),
		want:       []string{"Tag sts:TagSession"},
		wantStrict: []string{"Tag sts:TagSession"},
	}, {
		// An action on no particular role, so the identity policies decide.
		name:   "sts:GetCallerIdentity on every resource",
		config: serviceConfig(t, kmsNeed("Who", "sts:GetCallerIdentity", "*")),
	}, {
		// A role outside the plan has a trust policy the plan doesn't show,
		// which may allow the task role.
		name:       "a role outside the plan",
		config:     serviceConfig(t, kmsNeed("Outside", "sts:AssumeRole", "arn:aws:iam::123456789012:role/outside-ops")),
		wantStrict: []string{"Outside sts:AssumeRole unverified policy_unknown"},
	}})
}

// A trust policy statement for the task role's ARN grants by itself, without
// an identity grant.
func TestTrust_RoleARN(t *testing.T) {
	trustCases(t, "testdata/principals/trust_role_arn.json", []resourcePolicyCase{{
		name:   "sts:AssumeRole",
		config: serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", trustTarget)),
	}, {
		name:   "sts:TagSession",
		config: serviceConfig(t, kmsNeed("Tag", "sts:TagSession", trustTarget)),
	}, {
		name:       "an action the statement doesn't allow",
		config:     serviceConfig(t, kmsNeed("Source", "sts:SetSourceIdentity", trustTarget)),
		want:       []string{"Source sts:SetSourceIdentity"},
		wantStrict: []string{"Source sts:SetSourceIdentity"},
	}})
}

// A statement for the account delegates to the identity policies: the need
// is covered only for the actions both allow.
func TestTrust_AccountDelegation(t *testing.T) {
	for _, plan := range []string{"testdata/principals/trust_account.json", "testdata/principals/trust_account_id.json"} {
		t.Run(plan, func(t *testing.T) {
			trustCases(t, plan, []resourcePolicyCase{{
				name:   "delegated and granted",
				config: serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", trustTarget)),
			}, {
				// The identity policy allows sts:AssumeRole only.
				name:       "delegated, not granted",
				config:     serviceConfig(t, kmsNeed("Tag", "sts:TagSession", trustTarget)),
				want:       []string{"Tag sts:TagSession"},
				wantStrict: []string{"Tag sts:TagSession"},
			}})
		})
	}
}

// A Deny in the trust policy makes the need missing.
func TestTrust_Deny(t *testing.T) {
	trustCases(t, "testdata/principals/trust_deny.json", []resourcePolicyCase{{
		name:       "sts:AssumeRole",
		config:     serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", trustTarget)),
		want:       []string{"Assume sts:AssumeRole"},
		wantStrict: []string{"Assume sts:AssumeRole"},
	}})
}

// A trust policy that terraform computes at apply time is an unknown source.
func TestTrust_Computed(t *testing.T) {
	plan := "testdata/principals/trust_computed.json"
	config := serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", trustTarget))
	trustCases(t, plan, []resourcePolicyCase{{
		name:       "identity grant",
		config:     config,
		wantStrict: []string{"Assume sts:AssumeRole unverified policy_unknown"},
	}})
	checkNotice(t, plan, config, "aws_iam_role.target", true)
}

// A target role that the plan creates reads its planned trust policy.
func TestTrust_CreatedTarget(t *testing.T) {
	trustCases(t, "testdata/principals/trust_created_target.json", []resourcePolicyCase{{
		name:   "sts:AssumeRole",
		config: serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", trustTarget)),
	}})
}

// A statement for the task role's ARN in the trust policy of a role in
// another account grants only the resource side. The identity policies must
// allow the action too, as AWS evaluates a cross-account request in both
// accounts (see crossAccount).
func TestTrust_CrossAccount(t *testing.T) {
	target := "arn:aws:iam::210987654321:role/app-target"
	trustCases(t, "testdata/principals/trust_cross_account.json", []resourcePolicyCase{{
		name:   "trusted and granted",
		config: serviceConfig(t, kmsNeed("Assume", "sts:AssumeRole", target)),
	}, {
		// The identity policy allows sts:AssumeRole only.
		name:       "trusted, not granted",
		config:     serviceConfig(t, kmsNeed("Tag", "sts:TagSession", target)),
		want:       []string{"Tag sts:TagSession"},
		wantStrict: []string{"Tag sts:TagSession"},
	}, {
		// A role outside the plan in another account has a trust policy the
		// plan doesn't show: the reason is cross_account, not policy_unknown.
		name:       "a role outside the plan",
		config:     serviceConfig(t, kmsNeed("Outside", "sts:AssumeRole", "arn:aws:iam::210987654321:role/outside-ops")),
		wantStrict: []string{"Outside sts:AssumeRole unverified cross_account"},
	}})
}
