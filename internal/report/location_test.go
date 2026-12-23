package report

import (
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/iam"
)

func TestWithoutIndex(t *testing.T) {
	for name, want := range map[string]string{
		"a":              "a",
		"a[0]":           "a",
		`b["us-east-1"]`: "b",
		`c["key[with]"]`: "c",
	} {
		if got := withoutIndex(name); got != want {
			t.Errorf("withoutIndex(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestLocations_Of(t *testing.T) {
	l := Locations{"aws_s3_bucket.a": {Path: "main.tf", Line: 3}}
	if loc, ok := l.Of(iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "a[1]"}); !ok || loc.Line != 3 {
		t.Errorf("indexed address: got %+v, %v", loc, ok)
	}
	// A need finding names no resource block, even when its sid looks like one.
	if _, ok := l.Of(iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "a", Need: "x"}); ok {
		t.Error("a need finding must have no location")
	}
	if _, ok := Locations(nil).Of(iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "a"}); ok {
		t.Error("a nil map must find nothing")
	}
	// A list block keeps its own entry, apart from a resource of the same type
	// and name and from a list block of another type with the same label.
	query := Locations{
		"aws_flow_log.logs":       {Path: "main.tf", Line: 3},
		"list.aws_flow_log.logs":  {Path: "queries.tfquery.hcl", Line: 2},
		"list.aws_s3_bucket.logs": {Path: "other.tfquery.hcl", Line: 7},
	}
	if loc, ok := query.Of(iam.MissingAction{ResourceType: "aws_flow_log", ResourceName: "logs", Change: "list"}); !ok || loc.Path != "queries.tfquery.hcl" || loc.Line != 2 {
		t.Errorf("list block: got %+v, %v; want queries.tfquery.hcl:2", loc, ok)
	}
	if loc, ok := query.Of(iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "logs", Change: "list"}); !ok || loc.Path != "other.tfquery.hcl" || loc.Line != 7 {
		t.Errorf("second list block: got %+v, %v; want other.tfquery.hcl:7", loc, ok)
	}
	if loc, ok := query.Of(iam.MissingAction{ResourceType: "aws_flow_log", ResourceName: "logs", Change: "create"}); !ok || loc.Path != "main.tf" {
		t.Errorf("resource: got %+v, %v; want main.tf", loc, ok)
	}
}

// A finding in a module has the address module.<name>.<type>.<name>. The map
// holds root-module blocks, so the same type and name there is another
// resource.
func TestLocations_OfModuleFinding(t *testing.T) {
	l := Locations{"aws_s3_bucket.a": {Path: "main.tf", Line: 3}}
	if loc, ok := l.Of(iam.MissingAction{ModuleAddress: "module.app", ResourceType: "aws_s3_bucket", ResourceName: "a"}); ok {
		t.Errorf("a module finding must have no location, got %+v", loc)
	}
}
