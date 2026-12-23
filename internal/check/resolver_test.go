package check

import (
	"os"
	"reflect"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/cloud"
	"github.com/elecnix/terraform-permcheck/internal/iam"
	"github.com/elecnix/terraform-permcheck/internal/permdata"
	"github.com/elecnix/terraform-permcheck/internal/provideraws"
)

func TestParseProviderSource(t *testing.T) {
	for in, want := range map[string]ProviderSource{
		"":         SourceEmbedded,
		"embedded": SourceEmbedded,
		"live":     SourceLive,
		"LIVE":     SourceLive,
	} {
		got, err := ParseProviderSource(in)
		if err != nil || got != want {
			t.Errorf("ParseProviderSource(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseProviderSource("git"); err == nil {
		t.Error(`ParseProviderSource("git"): want an error`)
	}
}

// TestProviders_Order checks each source's chain. The embedded table comes
// first by default. The live parse replaces it rather than following it:
// both hold the same operations, so a live parse after the table would mark
// the table's incomplete operations complete and hide CloudFormation.
func TestProviders_Order(t *testing.T) {
	embedded := providers(SourceEmbedded, "")
	if len(embedded) != 2 {
		t.Fatalf("embedded chain has %d providers, want 2", len(embedded))
	}
	if embedded[0] != iam.Resolver(permdata.Embedded()) {
		t.Errorf("embedded chain starts with %T, want the embedded table", embedded[0])
	}
	if _, ok := embedded[1].(*cloud.AWSProvider); !ok {
		t.Errorf("embedded chain ends with %T, want *cloud.AWSProvider", embedded[1])
	}

	live := providers(SourceLive, "")
	if len(live) != 2 {
		t.Fatalf("live chain has %d providers, want 2", len(live))
	}
	if _, ok := live[0].(*provideraws.SourceProvider); !ok {
		t.Errorf("live chain starts with %T, want *provideraws.SourceProvider", live[0])
	}
	if _, ok := live[1].(*cloud.AWSProvider); !ok {
		t.Errorf("live chain ends with %T, want *cloud.AWSProvider", live[1])
	}
}

// TestResolverFor_EmbeddedNoClone resolves a common type through the embedded
// resolver and checks that nothing was cloned into the provider cache.
func TestResolverFor_EmbeddedNoClone(t *testing.T) {
	cache := t.TempDir()
	t.Setenv(provideraws.CacheDirEnv, cache)

	schema, err := ResolverFor(SourceEmbedded, "").Resolve("aws_s3_bucket")
	if err != nil {
		t.Fatal(err)
	}
	reqs, ok := schema.Requirements("create")
	if !ok || len(reqs) == 0 {
		t.Fatalf("aws_s3_bucket create = %v, %v", reqs, ok)
	}
	// CloudFormation lists no gates, so a gated requirement shows the table
	// answered.
	gated := false
	for _, r := range reqs {
		gated = gated || !r.Ungated()
	}
	if !gated {
		t.Errorf("aws_s3_bucket create has no gated requirement; the embedded table did not answer: %v", reqs)
	}
	entries, err := os.ReadDir(cache)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("default resolver wrote %q to the provider cache", e.Name())
	}
}

func TestResolverFor_SharedPerSource(t *testing.T) {
	if ResolverFor(SourceLive, "") != ResolverFor(SourceLive, "") {
		t.Error("ResolverFor(live) built a new resolver on the second call")
	}
	if ResolverFor(SourceLive, "") == ResolverFor(SourceEmbedded, "") {
		t.Error("live and embedded share one resolver")
	}
}

// withoutList returns a copy of ops without the list operation.
func withoutList(ops map[string][]iam.Requirement) map[string][]iam.Requirement {
	out := make(map[string][]iam.Requirement, len(ops))
	for op, reqs := range ops {
		if op != "list" {
			out[op] = reqs
		}
	}
	return out
}

// TestEmbedded_CurrentNamesOfAliasedTypes checks that the embedded table
// holds each type a provider file declares under a second @SDKResource name,
// such as aws_lb_listener beside aws_alb_listener, with the same schema as
// its twin. A missing name falls through to the CloudFormation registry.
func TestEmbedded_CurrentNamesOfAliasedTypes(t *testing.T) {
	table := permdata.Embedded()
	for current, alias := range map[string]string{
		"aws_lb":                         "aws_alb",
		"aws_lb_listener":                "aws_alb_listener",
		"aws_lb_listener_certificate":    "aws_alb_listener_certificate",
		"aws_lb_listener_rule":           "aws_alb_listener_rule",
		"aws_lb_target_group":            "aws_alb_target_group",
		"aws_lb_target_group_attachment": "aws_alb_target_group_attachment",
	} {
		got, err := table.Resolve(current)
		if err != nil {
			t.Errorf("embedded table does not resolve %s: %v", current, err)
			continue
		}
		want, err := table.Resolve(alias)
		if err != nil {
			t.Errorf("embedded table does not resolve %s: %v", alias, err)
			continue
		}
		// The provider declares a list resource for the current name only, so
		// the alias keeps no list operation; the plan-mode operations must
		// match.
		gotOps, wantOps := withoutList(got.Ops), withoutList(want.Ops)
		if !reflect.DeepEqual(gotOps, wantOps) {
			t.Errorf("%s ops = %v, want those of %s: %v", current, gotOps, alias, wantOps)
		}
	}
}
