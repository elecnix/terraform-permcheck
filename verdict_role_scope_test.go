package main

import (
	"errors"
	"strings"
	"testing"
)

// TestValidate_RoleResourceScope checks that a grant of a role action covers
// a role change only when its Resource matches that role's ARN. IAM
// authorizes iam:ListInstanceProfilesForRole and the other role actions on
// the role, so a grant on an instance profile or on another role does not
// cover them. iam:RemoveRoleFromInstanceProfile is the exception: IAM
// authorizes it on the instance profile.
func TestValidate_RoleResourceScope(t *testing.T) {
	const dir = "testdata/verdict-role-scope/"
	cases := []planVerdictCase{
		{
			name: "delete: a grant on instance profiles does not cover the role's list",
			args: roleScopeArgs(dir, "delete_plan.json", "profile_scope_policy.json"),
			gaps: true,
			want: []string{"iam:ListInstanceProfilesForRole [required]\n    → aws_iam_role.r (delete)"},
		},
		{
			name: "delete: a grant on another role covers none of the role's actions",
			args: roleScopeArgs(dir, "delete_plan.json", "other_role_policy.json"),
			gaps: true,
			want: []string{
				"iam:DeleteRole [required]\n    → aws_iam_role.r (delete)",
				"iam:ListInstanceProfilesForRole [required]\n    → aws_iam_role.r (delete)",
			},
		},
		{
			name: "delete: a grant on the role covers it",
			args: roleScopeArgs(dir, "delete_plan.json", "own_role_policy.json"),
			want: []string{"All required permissions covered"},
		},
		{
			name: "delete under a path: a grant on the role's path covers it",
			args: roleScopeArgs(dir, "delete_path_plan.json", "own_role_policy.json"),
			want: []string{"All required permissions covered"},
		},
		{
			name: "delete under a path: a grant on the root path does not cover it",
			args: roleScopeArgs(dir, "delete_path_plan.json", "other_role_policy.json"),
			gaps: true,
			want: []string{"iam:DeleteRole [required]\n    → aws_iam_role.r (delete)"},
		},
		{
			// The co-deleted profile makes the role delete call
			// iam:RemoveRoleFromInstanceProfile, which IAM authorizes on the
			// instance profile, so a grant there covers it.
			name:     "delete with a profile: a grant on instance profiles covers the detach",
			args:     roleScopeArgs(dir, "delete_profile_plan.json", "own_role_policy.json"),
			want:     []string{"All required permissions covered"},
			wantNone: []string{"iam:RemoveRoleFromInstanceProfile"},
		},
		{
			name: "update: a grant on another role does not cover it",
			args: roleScopeArgs(dir, "update_plan.json", "create_policy_other_role.json"),
			gaps: true,
			want: []string{"→ aws_iam_role.r (update)"},
		},
		{
			name: "update: a grant on the role covers it",
			args: roleScopeArgs(dir, "update_plan.json", "create_policy_own_role.json"),
			want: []string{"All required permissions covered"},
		},
		{
			name: "create: a grant on another role does not cover it",
			args: roleScopeArgs(dir, "create_plan.json", "create_policy_other_role.json"),
			gaps: true,
			want: []string{"iam:CreateRole [required]\n    → aws_iam_role.r (create)"},
		},
		{
			name: "create: a grant on the role covers it",
			args: roleScopeArgs(dir, "create_plan.json", "create_policy_own_role.json"),
			want: []string{"All required permissions covered"},
		},
		{
			name: "create under a path: a grant on the root path does not cover it",
			args: roleScopeArgs(dir, "create_path_plan.json", "create_policy_own_role.json"),
			gaps: true,
			want: []string{"iam:CreateRole [required]\n    → aws_iam_role.r (create)"},
		},
		{
			name: "create under a path: a grant on the role's path covers it",
			args: roleScopeArgs(dir, "create_path_plan.json", "create_policy_own_role_under_path.json"),
			want: []string{"All required permissions covered"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var runErr error
			stdout, stderr := captureStreams(t, func() { runErr = run(tc.args) })
			out := stdout + stderr
			if tc.gaps != errors.Is(runErr, errGapsFound) {
				t.Fatalf("run error = %v, want gaps=%v\n%s", runErr, tc.gaps, out)
			}
			if !tc.gaps && runErr != nil {
				t.Fatalf("run error = %v\n%s", runErr, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("report lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.wantNone {
				if strings.Contains(out, w) {
					t.Errorf("report holds %q:\n%s", w, out)
				}
			}
		})
	}
}

// roleScopeArgs returns the validate arguments for a plan and a policy under
// dir, on provider 6.
func roleScopeArgs(dir, plan, policy string) []string {
	return []string{"validate", "--plan-file", dir + plan, "--policy-file", dir + policy, "--cloud", "aws", "--aws-provider-version", "6"}
}
