package plan

import (
	"os"
	"testing"
)

// TestParse_EphemeralCaptureRecordedNowhere verifies that terraform's plan
// JSON does not list an ephemeral resource: the capture in
// testdata/ephemeral_capture was made with terraform 1.17.3 and provider
// 6.72.0 from a root holding an ephemeral "aws_eks_cluster_auth" block and an
// aws_sqs_queue, and the plan lists the queue only, in resource_changes and in
// the configuration section, with no mention of the ephemeral block anywhere.
// Plan mode cannot see ephemeral blocks; static mode covers them.
func TestParse_EphemeralCaptureRecordedNowhere(t *testing.T) {
	raw, err := os.ReadFile("testdata/ephemeral_capture/plan.json")
	if err != nil {
		t.Fatal(err)
	}
	changes, err := Parse(raw, "aws_")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(changes) != 1 || changes[0].Type != "aws_sqs_queue" || changes[0].Name != "q" {
		t.Fatalf("changes = %+v, want only the aws_sqs_queue", changes)
	}
	for _, rc := range changes {
		if rc.Type == "ephemeral.aws_eks_cluster_auth" {
			t.Fatalf("parse found an ephemeral change: %+v", rc)
		}
	}
}
