package principal

import (
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/policy"
)

// TestSet_WorstVerdictBlamesBoundaryOnlyWhenItIsTheCause checks that a set
// whose identity policies miss one target and whose boundary alone misses
// another names the boundary only when the boundary is why every missing
// target falls short.
func TestSet_WorstVerdictBlamesBoundaryOnlyWhenItIsTheCause(t *testing.T) {
	policies := mustParse(`{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"s3:GetObject","Resource":["arn:aws:s3:::a/*","arn:aws:s3:::b/*"]}]}`)
	boundary := mustParse(`{"Version":"2012-10-17","Statement":[
	  {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::a/*"}]}`)
	set := Set{Policies: policies, Boundary: boundary, BoundaryName: "boundary.json"}
	a := []string{"arn:aws:s3:::a/x"}
	b := []string{"arn:aws:s3:::b/x"}
	c := []string{"arn:aws:s3:::c/x"} // neither the policies nor the boundary allow it

	// The boundary alone makes b missing, so the finding names it.
	res := set.WorstVerdict("s3:GetObject", [][]string{b}, nil, false)
	if res.Verdict != policy.Missing || res.Boundary != "boundary.json" {
		t.Errorf("target b alone: %+v, want missing with boundary boundary.json", res)
	}
	// The policies grant nothing on c, so a finding on c names no boundary,
	// whichever order the targets come in.
	for _, targets := range [][][]string{{b, c}, {c, b}, {a, b, c}} {
		res := set.WorstVerdict("s3:GetObject", targets, nil, false)
		if res.Verdict != policy.Missing || res.Boundary != "" {
			t.Errorf("targets %v: %+v, want missing with no boundary", targets, res)
		}
	}
	if res := set.WorstVerdict("s3:GetObject", [][]string{a}, nil, false); res.Verdict != policy.Covered {
		t.Errorf("target a: %+v, want covered", res)
	}
}
