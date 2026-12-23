package plan

import "testing"

// principalSources returns sources without the trust policies of roles, for
// a test of the sources that attach to a principal. A role's trust policy is
// a resource policy source of every aws_iam_role (see
// TestPolicySources_RoleTrustPolicy).
func principalSources(sources []PolicySource) []PolicySource {
	var out []PolicySource
	for _, s := range sources {
		if s.Kind == KindResource && s.Service == "sts" {
			continue
		}
		out = append(out, s)
	}
	return out
}

// TestPolicySources_RoleTrustPolicy checks that each aws_iam_role gives its
// assume_role_policy as a resource policy source of sts, whose resource is
// the role: a known text, a text computed at apply time, and none for a
// delete, whose policy goes away.
func TestPolicySources_RoleTrustPolicy(t *testing.T) {
	const trust = `{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::123456789012:role/app-task\"},\"Action\":\"sts:AssumeRole\"}]}`
	changes := parseRaw(t, `{"resource_changes": [
		{"address": "aws_iam_role.known", "mode": "managed", "type": "aws_iam_role", "name": "known",
		 "change": {"actions": ["create"], "after": {"name": "app-known", "assume_role_policy": "`+trust+`"}, "after_unknown": {"arn": true}}},
		{"address": "aws_iam_role.computed", "mode": "managed", "type": "aws_iam_role", "name": "computed",
		 "change": {"actions": ["create"], "after": {"name": "app-computed"}, "after_unknown": {"arn": true, "assume_role_policy": true}}},
		{"address": "aws_iam_role.gone", "mode": "managed", "type": "aws_iam_role", "name": "gone",
		 "change": {"actions": ["delete"], "before": {"name": "app-gone", "assume_role_policy": "`+trust+`"}, "after": null}}
	]}`)
	var trustSources []PolicySource
	for _, s := range PolicySources(changes, nil, nil) {
		if s.Service == "sts" {
			trustSources = append(trustSources, s)
		}
	}
	if len(trustSources) != 2 {
		t.Fatalf("got %d trust sources, want 2 (none for the delete): %+v", len(trustSources), trustSources)
	}
	for i, want := range []struct {
		address string
		unknown bool
	}{{"aws_iam_role.known", false}, {"aws_iam_role.computed", true}} {
		s := trustSources[i]
		if s.Address != want.address || s.Path != "assume_role_policy" || s.Kind != KindResource || s.Unknown != want.unknown {
			t.Errorf("source %d = %s %s %s unknown=%v, want %s assume_role_policy resource unknown=%v", i, s.Address, s.Path, s.Kind, s.Unknown, want.address, want.unknown)
		}
		if len(s.Resources) != 1 || s.Resources[0].Change == nil || s.Resources[0].Change.Address != want.address || s.Resources[0].Match != LinkYes {
			t.Errorf("source %d resources = %+v, want the role itself", i, s.Resources)
		}
	}
	if trustSources[0].Text == "" {
		t.Error("the known trust policy has no text")
	}
}
