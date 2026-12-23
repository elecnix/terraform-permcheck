package plan

import "testing"

// TestManagedPolicyText_EmptyARN pins that an empty ARN matches no policy,
// not an aws_iam_policy whose ARN terraform computes at apply time (its
// AttributeValues has no arn key, which reads as "").
func TestManagedPolicyText_EmptyARN(t *testing.T) {
	computed := &ResourceChange{Type: "aws_iam_policy", Address: "aws_iam_policy.computed", Change: "create",
		AttributeValues: map[string]string{"policy": `{"Version": "2012-10-17", "Statement": []}`}}
	if _, _, found := ManagedPolicyText("", []*ResourceChange{computed}, nil); found {
		t.Fatal("ManagedPolicyText(\"\", ...) found a policy with an ARN the plan doesn't know")
	}
	if address, text, found := ManagedPolicyText("arn:aws:iam::123456789012:policy/x", []*ResourceChange{{
		Type: "aws_iam_policy", Address: "aws_iam_policy.x", Change: "no-op",
		AttributeValues: map[string]string{"arn": "arn:aws:iam::123456789012:policy/x", "policy": "{}"},
	}}, nil); !found || address != "aws_iam_policy.x" || text != "{}" {
		t.Errorf("ManagedPolicyText = (%q, %q, %v)", address, text, found)
	}
}
