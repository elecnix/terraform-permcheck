package check

import (
	"strings"
	"testing"
)

// TestEndpointService covers the service names of the AWS VPC endpoints that
// endpoint policies read, and the endpoint services of other providers, whose
// endpoint policies AWS doesn't apply.
func TestEndpointService(t *testing.T) {
	for name, want := range map[string]struct {
		service string
		applies bool
		wantErr string
	}{
		"com.amazonaws.us-east-1.sqs":                {"sqs", true, ""},
		"com.amazonaws.us-east-1.s3":                 {"s3", true, ""},
		"com.amazonaws.us-east-1.logs":               {"logs", true, ""},
		"com.amazonaws.us-east-1.ecr.dkr":            {"ecr", true, ""},
		"com.amazonaws.us-east-1.kinesis-streams":    {"kinesis", true, ""},
		"com.amazonaws.us-east-1.kinesis-firehose":   {"firehose", true, ""},
		"com.amazonaws.us-east-1.git-codecommit":     {"codecommit", true, ""},
		"com.amazonaws.us-east-1.api.pricing":        {"pricing", true, ""},
		"com.amazonaws.us-east-1.email-smtp":         {"ses", true, ""},
		"com.amazonaws.us-east-1.ecr.api":            {"ecr", true, ""},
		"com.amazonaws.us-east-1.monitoring":         {"cloudwatch", true, ""},
		"com.amazonaws.us-west-2.execute-api":        {"execute-api", true, ""},
		"cn.com.amazonaws.cn-north-1.sqs":            {"sqs", true, ""},
		"com.amazonaws.vpce.us-east-1.vpce-svc-0abc": {"", false, ""},
		"":                         {"", false, "doesn't know the service_name"},
		"example.com":              {"", false, "is not an AWS service name"},
		"com.amazonaws.us-east-1":  {"", false, "is not an AWS service name"},
		"com.amazonaws.us-east-1.": {"", false, "is not an AWS service name"},
	} {
		got, applies, err := endpointService(name)
		switch {
		case want.wantErr != "":
			if err == nil || !strings.Contains(err.Error(), want.wantErr) {
				t.Errorf("endpointService(%q) error = %v, want one containing %q", name, err, want.wantErr)
			}
		case err != nil:
			t.Errorf("endpointService(%q): %v", name, err)
		case got != want.service || applies != want.applies:
			t.Errorf("endpointService(%q) = (%q, %v), want (%q, %v)", name, got, applies, want.service, want.applies)
		}
	}
}
