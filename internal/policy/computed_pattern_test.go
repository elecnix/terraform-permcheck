package policy

import "testing"

// computedDoc parses a document whose Allow of ssm:GetParameter is on the
// pattern, marks the pattern as standing for an ARN terraform computes at
// apply time, and checks coverage of that action on a target.
func computedDoc(t *testing.T, statement string, patterns []string) *Document {
	t.Helper()
	doc, err := Parse([]byte(`{"Version": "2012-10-17", "Statement": [` + statement + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return doc.MarkComputedPatterns(patterns)
}

// Soundness of the ARN-pattern replacement. An unknown ARN is one ARN of the
// pattern's set. A grant on the pattern proves a need missing only when the
// two share no ARN, and proves it covered only when the need's resource
// contains every ARN the pattern stands for. Anything in between is coverage
// by default and unverified with the reason resource_scope under strict.
func TestComputedPattern_Coverage(t *testing.T) {
	const pattern = "arn:*:ecr:*:*:repository/app"
	const allow = `{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "` + pattern + `"}`
	doc := computedDoc(t, allow, []string{pattern})

	cases := []struct {
		name    string
		target  string
		strict  bool
		verdict Verdict
		reason  UnverifiedReason
	}{
		{
			name:    "another repository does not overlap",
			target:  "arn:aws:ecr:us-east-1:123456789012:repository/other",
			verdict: Missing,
		},
		{
			name:    "a target containing the pattern is covered",
			target:  pattern,
			strict:  true,
			verdict: Covered,
		},
		{
			name:    "a wider target contains the pattern",
			target:  "arn:*:ecr:*:*:repository/*",
			strict:  true,
			verdict: Covered,
		},
		{
			// A grant on the pattern covers the target by overlap, but the
			// real grant is one ARN of the pattern, which may be another
			// repository in the same region and account.
			name:    "a concrete target the pattern overlaps is unverified",
			target:  "arn:aws:ecr:us-east-1:123456789012:repository/app",
			strict:  true,
			verdict: Unverified,
			reason:  ReasonResourceScope,
		},
		{
			name:    "a concrete target the pattern overlaps is covered by default",
			target:  "arn:aws:ecr:us-east-1:123456789012:repository/app",
			verdict: Covered,
		},
		{
			// A target inside the pattern: the real ARN could be the target,
			// so it is never missing, and it is not verified either.
			name:    "a target inside the pattern is unverified",
			target:  "arn:*:ecr:us-east-1:*:repository/app",
			strict:  true,
			verdict: Unverified,
			reason:  ReasonResourceScope,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := doc.Coverage("ssm:GetParameter", []string{c.target}, nil, c.strict)
			if got.Verdict != c.verdict || got.Reason != c.reason {
				t.Errorf("Coverage(%q, strict=%v) = %v/%v, want %v/%v", c.target, c.strict, got.Verdict, got.Reason, c.verdict, c.reason)
			}
		})
	}
}

// The same check without the computed marking keeps today's verdict: a
// literal grant on a pattern covers a target it overlaps, verified.
func TestComputedPattern_LiteralUnchanged(t *testing.T) {
	const pattern = "arn:*:ecr:*:*:repository/app"
	doc, err := Parse([]byte(`{"Version": "2012-10-17", "Statement": [
		{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "` + pattern + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := doc.Coverage("ssm:GetParameter", []string{"arn:aws:ecr:us-east-1:123456789012:repository/app"}, nil, true)
	if got.Verdict != Covered || got.Reason != ReasonNone {
		t.Errorf("literal pattern coverage = %v/%v, want covered with no reason", got.Verdict, got.Reason)
	}
}

// A Deny on a computed Resource pattern is never definite: the real ARN is
// one ARN of the pattern, so the Deny cannot be shown to deny every ARN of a
// target it overlaps. A Deny on a computed NotResource pattern is definite
// when the pattern shares no ARN with the target.
func TestComputedPattern_Deny(t *testing.T) {
	const pattern = "arn:*:ecr:*:*:repository/app"
	const allowAll = `{"Effect": "Allow", "Action": "ssm:GetParameter", "Resource": "*"}`
	allowDeny := computedDoc(t, allowAll+`,{"Effect": "Deny", "Action": "ssm:GetParameter", "Resource": "`+pattern+`"}`, []string{pattern})
	got := allowDeny.Coverage("ssm:GetParameter", []string{"arn:aws:ecr:us-east-1:123456789012:repository/app"}, nil, true)
	if got.Verdict != Covered || got.Reason != ReasonNone {
		t.Errorf("Deny on a computed Resource = %v/%v, want covered with no reason", got.Verdict, got.Reason)
	}

	notResource := computedDoc(t, allowAll+`,{"Effect": "Deny", "Action": "ssm:GetParameter", "NotResource": "`+pattern+`"}`, []string{pattern})
	got = notResource.Coverage("ssm:GetParameter", []string{"arn:aws:ecr:us-east-1:123456789012:repository/other"}, nil, true)
	if got.Verdict != Missing {
		t.Errorf("Deny with a computed NotResource disjoint from the target = %v, want missing", got.Verdict)
	}
	got = notResource.Coverage("ssm:GetParameter", []string{"arn:aws:ecr:us-east-1:123456789012:repository/app"}, nil, true)
	if got.Verdict != Covered {
		t.Errorf("Deny with a computed NotResource that overlaps the target = %v, want covered", got.Verdict)
	}
}

// An Allow whose NotResource is a computed pattern applies unless the pattern
// shares no ARN with the target, and is never verified when it overlaps: the
// real NotResource is one ARN of the pattern.
func TestComputedPattern_NotResourceAllow(t *testing.T) {
	const pattern = "arn:*:ecr:*:*:repository/app"
	doc := computedDoc(t, `{"Effect": "Allow", "Action": "ssm:GetParameter", "NotResource": "`+pattern+`"}`, []string{pattern})
	got := doc.Coverage("ssm:GetParameter", []string{"arn:aws:ecr:us-east-1:123456789012:repository/other"}, nil, true)
	if got.Verdict != Covered || got.Reason != ReasonNone {
		t.Errorf("NotResource disjoint from the target = %v/%v, want covered with no reason", got.Verdict, got.Reason)
	}
	got = doc.Coverage("ssm:GetParameter", []string{"arn:aws:ecr:us-east-1:123456789012:repository/app"}, nil, true)
	if got.Verdict != Unverified || got.Reason != ReasonResourceScope {
		t.Errorf("NotResource overlapping the target = %v/%v, want unverified/resource_scope", got.Verdict, got.Reason)
	}
}

// OnResource keeps the computed marking when it rewrites a statement of a
// resource policy to the attached resource.
func TestComputedPattern_OnResource(t *testing.T) {
	const bucket = "arn:*:s3:::app-data"
	doc := computedDoc(t, `{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "`+bucket+`"}`, []string{bucket})
	on := doc.OnResource([]string{bucket}, nil)
	got := on.Coverage("s3:GetObject", []string{"arn:aws:s3:::app-data"}, nil, true)
	if got.Verdict != Unverified || got.Reason != ReasonResourceScope {
		t.Errorf("OnResource of a computed Resource = %v/%v, want unverified/resource_scope", got.Verdict, got.Reason)
	}
}
