package plan

import (
	"strconv"
	"strings"
)

// Object ownership controls of S3 buckets.
//
// An S3 object that another account owns needs a grant from that owner
// through the object ACL, when the bucket has ACLs on. PermCheck assumes that
// the bucket's account owns every object in it, which the bucket owner
// enforced setting of Object Ownership guarantees
// (https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html).
// The plan sets that setting in the rule block of an
// aws_s3_bucket_ownership_controls resource for the bucket
// (https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_ownership_controls).

// The resource types and setting of S3 object ownership.
const (
	s3BucketType           = "aws_s3_bucket"
	s3OwnershipControlType = "aws_s3_bucket_ownership_controls"
	// bucketOwnerEnforced is the object_ownership setting that makes the
	// bucket's account the owner of every object in it.
	bucketOwnerEnforced = "BucketOwnerEnforced"
)

// S3Bucket is an aws_s3_bucket of the plan, with whether the plan sets its
// object ownership to bucket owner enforced.
type S3Bucket struct {
	// Address is the terraform address of the aws_s3_bucket.
	Address string
	// Patterns are the ARN patterns of the bucket and of its objects, or nil
	// when the plan doesn't know the bucket's name.
	Patterns []string
	// BucketOwnerEnforced is true when an aws_s3_bucket_ownership_controls of
	// the plan provably sets the bucket's object_ownership to
	// BucketOwnerEnforced. A rule that terraform computes at apply time, or
	// that sets another value, leaves it false.
	BucketOwnerEnforced bool
}

// S3Buckets returns the aws_s3_bucket resources of the plan, in plan order,
// with whether the plan sets bucket owner enforced ownership for each. It
// takes the ARN patterns from patterns, which builds them for a bucket
// change.
func S3Buckets(changes []*ResourceChange, patterns func(*ResourceChange) []string) []S3Bucket {
	var out []S3Bucket
	for _, rc := range changes {
		if rc.Type != s3BucketType || rc.Change == "delete" {
			continue
		}
		b := S3Bucket{Address: rc.Address, BucketOwnerEnforced: bucketOwnerEnforcedBy(rc, changes)}
		if patterns != nil {
			b.Patterns = patterns(rc)
		}
		out = append(out, b)
	}
	return out
}

// bucketOwnerEnforcedBy reports whether an aws_s3_bucket_ownership_controls
// of the plan provably sets the object ownership of bucket to
// BucketOwnerEnforced.
func bucketOwnerEnforcedBy(bucket *ResourceChange, changes []*ResourceChange) bool {
	for _, c := range changes {
		if c.Type != s3OwnershipControlType || c.Change == "delete" {
			continue
		}
		if ownershipOfBucket(bucket, c) != LinkYes {
			continue
		}
		if ownershipControlsEnforce(c) {
			return true
		}
	}
	return false
}

// ownershipOfBucket reports whether an aws_s3_bucket_ownership_controls
// attaches to bucket through its bucket attribute, which holds the bucket's
// name or ARN, or references the aws_s3_bucket resource.
func ownershipOfBucket(bucket, controls *ResourceChange) LinkMatch {
	l := attributeLink("bucket", s3BucketType)(controls)
	if m, decided := l.matchReferences(bucket); decided {
		return m
	}
	if l.Value == "" {
		return LinkMaybe
	}
	if strings.HasPrefix(l.Value, "arn:") {
		if arn := bucket.AttributeValues["arn"]; arn != "" {
			if strings.EqualFold(l.Value, arn) {
				return LinkYes
			}
			return LinkNo
		}
		// A bucket ARN is arn:partition:s3:::name. The plan may know the
		// bucket's name when it doesn't know its ARN yet.
		parts := strings.SplitN(l.Value, ":", 6)
		name := bucket.AttributeValues["bucket"]
		switch {
		case len(parts) != 6 || parts[0] != "arn" || parts[2] != "s3" || parts[3] != "" || parts[4] != "", name == "":
			return LinkMaybe
		case strings.EqualFold(parts[5], name):
			return LinkYes
		}
		return LinkNo
	}
	known := bucket.AttributeValues["bucket"]
	switch {
	case known == "":
		return LinkMaybe
	case l.Value == known:
		return LinkYes
	}
	return LinkNo
}

// ownershipControlsEnforce reports whether the rule of an
// aws_s3_bucket_ownership_controls provably sets object_ownership to
// BucketOwnerEnforced. A rule that terraform computes at apply time, or one
// of another setting, doesn't enforce it.
func ownershipControlsEnforce(rc *ResourceChange) bool {
	if rc.paths == nil {
		return false
	}
	state, _ := walk(rc.paths.state, "rule")
	items, _ := state.([]any)
	for i := range items {
		path := "rule." + strconv.Itoa(i) + ".object_ownership"
		if unknownAlong(rc.paths.unknown, path) {
			continue
		}
		v, _ := walk(rc.paths.state, path)
		if s, _ := v.(string); strings.EqualFold(s, bucketOwnerEnforced) {
			return true
		}
	}
	return false
}
