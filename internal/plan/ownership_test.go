package plan

import "testing"

// bucketChange is an aws_s3_bucket with a known name.
func bucketChange(addr, bucket string) string {
	return `{"address": "` + addr + `", "type": "aws_s3_bucket", "name": "data",
		"change": {"actions": ["create"], "after": {"bucket": "` + bucket + `"}, "after_unknown": {"id": true}}}`
}

// controlsChange is an aws_s3_bucket_ownership_controls whose bucket attribute
// holds bucket and whose rule list is rule.
func controlsChange(addr, bucket, rule, unknown string) string {
	return `{"address": "` + addr + `", "type": "aws_s3_bucket_ownership_controls", "name": "data",
		"change": {"actions": ["no-op"], "after": {"bucket": ` + bucket + `, "rule": ` + rule + `}, "after_unknown": {` + unknown + `}}}`
}

// TestS3Buckets_ObjectOwnership checks how the plan shows whether a bucket
// enforces bucket owner ownership of its objects: the rule's
// object_ownership setting, by the bucket's name or a reference to the
// aws_s3_bucket, and undefined when the setting is computed.
func TestS3Buckets_ObjectOwnership(t *testing.T) {
	rule := func(setting string) string {
		return `[{"object_ownership": "` + setting + `"}]`
	}
	for _, c := range []struct {
		name        string
		changes     []string
		expressions map[string]string
		want        bool
	}{
		{name: "enforced", changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"app-data"`, rule("BucketOwnerEnforced"), "")}, want: true},
		{name: "object writer", changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"app-data"`, rule("ObjectWriter"), "")}},
		{name: "bucket owner preferred", changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"app-data"`, rule("BucketOwnerPreferred"), "")}},
		{name: "no controls"},
		{
			name:        "reference to the bucket",
			changes:     []string{controlsChange("aws_s3_bucket_ownership_controls.data", `null`, rule("BucketOwnerEnforced"), "")},
			expressions: map[string]string{"aws_s3_bucket_ownership_controls.data": `"bucket": {"references": ["aws_s3_bucket.data.id", "aws_s3_bucket.data"]}`},
			want:        true,
		},
		{
			name:    "controls of another bucket",
			changes: []string{controlsChange("aws_s3_bucket_ownership_controls.other", `"other-data"`, rule("BucketOwnerEnforced"), "")},
		},
		{
			name:    "bucket named by its ARN",
			changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"arn:aws:s3:::app-data"`, rule("BucketOwnerEnforced"), "")},
			want:    true,
		},
		{
			name:    "another bucket's ARN",
			changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"arn:aws:s3:::other-data"`, rule("BucketOwnerEnforced"), "")},
		},
		{
			name:    "computed rule",
			changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"app-data"`, `[]`, `"rule": true`)},
		},
		{
			name:    "computed setting",
			changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"app-data"`, `[{}]`, `"rule.0.object_ownership": true`)},
		},
		{
			name: "enforced in the second rule",
			changes: []string{controlsChange("aws_s3_bucket_ownership_controls.data", `"app-data"`,
				`[{"object_ownership": "ObjectWriter"}, {"object_ownership": "BucketOwnerEnforced"}]`, "")},
			want: true,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			changes := append([]string{bucketChange("aws_s3_bucket.data", "app-data")}, c.changes...)
			buckets := S3Buckets(kmsPlan(t, changes, c.expressions), nil)
			if len(buckets) != 1 || buckets[0].Address != "aws_s3_bucket.data" {
				t.Fatalf("buckets = %+v, want aws_s3_bucket.data", buckets)
			}
			if buckets[0].BucketOwnerEnforced != c.want {
				t.Errorf("BucketOwnerEnforced = %v, want %v", buckets[0].BucketOwnerEnforced, c.want)
			}
		})
	}
}
