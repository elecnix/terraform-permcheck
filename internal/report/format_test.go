package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/elecnix/terraform-permcheck/internal/check"
	"github.com/elecnix/terraform-permcheck/internal/iam"
)

// The helpers below render one part of a report, so each test can look at
// the part it is about.

func formatMissing(missing []iam.MissingAction, locations Locations) string {
	return New(check.Result{Missing: missing}, locations, false).text()
}

func formatGitHubAnnotations(missing []iam.MissingAction, locations Locations) string {
	return New(check.Result{Missing: missing}, locations, false).annotations()
}

func formatJSON(missing []iam.MissingAction, excluded []iam.ExcludedAction, checked int, label string, locations Locations) string {
	res := check.Result{Missing: missing, Excluded: excluded, Checked: checked, Label: label}
	return New(res, locations, excluded != nil).json()
}

func formatExcluded(excluded []iam.ExcludedAction) string {
	return New(check.Result{Excluded: excluded}, nil, true).excludedText()
}

func formatExcludedAnnotations(excluded []iam.ExcludedAction) string {
	return New(check.Result{Excluded: excluded}, nil, true).excludedAnnotations()
}

// missingActions builds n findings, each with its own action, so each one
// lands in a group of its own and gets a ::warning line of its own.
func missingActions(n int) []iam.MissingAction {
	out := make([]iam.MissingAction, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, iam.MissingAction{
			ResourceType: "aws_s3_bucket",
			ResourceName: fmt.Sprintf("b%d", i),
			Change:       "create",
			Action:       fmt.Sprintf("s3:Action%d", i),
			Class:        iam.ClassManagement,
		})
	}
	return out
}

func distinctCount(missing []iam.MissingAction) int {
	return len(New(check.Result{Missing: missing}, nil, false).groups)
}

func unverifiedCount(missing []iam.MissingAction) int {
	return len(New(check.Result{Missing: missing}, nil, false).unverified)
}

const repoA = "arn:aws:ecr:us-east-1:111111111111:repository/app-a"

func TestFormatMissing_Grouped(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "logs", Change: "delete", Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket", ResourceName: "data", Change: "delete", Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket_public_access_block", ResourceName: "logs_block", Change: "delete", Action: "s3:DeletePublicAccessBlock", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket_public_access_block", ResourceName: "data_block", Change: "delete", Action: "s3:DeletePublicAccessBlock", Class: iam.ClassManagement},
		{ResourceType: "aws_cloudwatch_log_group", ResourceName: "api", Change: "delete", Action: "cloudwatchlogs:TagResource", Class: iam.ClassManagement},
	}

	got := formatMissing(missing, nil)

	// Header: count should be distinct actions (3), not total items (5)
	if !strings.Contains(got, "Missing IAM permissions (3):") {
		t.Errorf("header should show distinct count 3, got:\n%s", got)
	}

	// Each distinct action should appear exactly once as a group header
	if !strings.Contains(got, "s3:HeadBucket [required]\n") {
		t.Error("expected s3:HeadBucket [required] group header")
	}
	if !strings.Contains(got, "s3:DeletePublicAccessBlock [required]\n") {
		t.Error("expected s3:DeletePublicAccessBlock [required] group header")
	}
	if !strings.Contains(got, "cloudwatchlogs:TagResource [required]\n") {
		t.Error("expected cloudwatchlogs:TagResource [required] group header")
	}

	// Each resource should appear under its action group
	if !strings.Contains(got, "  → aws_s3_bucket.logs (delete)\n") {
		t.Error("expected → aws_s3_bucket.logs (delete)")
	}
	if !strings.Contains(got, "  → aws_s3_bucket.data (delete)\n") {
		t.Error("expected → aws_s3_bucket.data (delete)")
	}
	if !strings.Contains(got, "  → aws_s3_bucket_public_access_block.logs_block (delete)\n") {
		t.Error("expected → aws_s3_bucket_public_access_block.logs_block (delete)")
	}
	if !strings.Contains(got, "  → aws_s3_bucket_public_access_block.data_block (delete)\n") {
		t.Error("expected → aws_s3_bucket_public_access_block.data_block (delete)")
	}
	if !strings.Contains(got, "  → aws_cloudwatch_log_group.api (delete)\n") {
		t.Error("expected → aws_cloudwatch_log_group.api (delete)")
	}

	// Should not contain old format
	if strings.Contains(got, " needs ") {
		t.Error("output should not use old 'needs' format")
	}
}

func TestFormatMissing_SingleResource(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_iam_role", ResourceName: "deploy", Change: "delete", Action: "iam:RemoveRoleFromInstanceProfile", Class: iam.ClassManagement},
	}

	got := formatMissing(missing, nil)

	if !strings.Contains(got, "Missing IAM permissions (1):") {
		t.Errorf("header should show count 1, got:\n%s", got)
	}
	if !strings.Contains(got, "iam:RemoveRoleFromInstanceProfile [required]\n") {
		t.Error("expected iam:RemoveRoleFromInstanceProfile group header")
	}
	if !strings.Contains(got, "  → aws_iam_role.deploy (delete)\n") {
		t.Error("expected → aws_iam_role.deploy (delete)")
	}
}

func TestFormatMissing_Empty(t *testing.T) {
	got := formatMissing(nil, nil)
	if got != "" {
		t.Errorf("expected empty string for nil, got %q", got)
	}

	got = formatMissing([]iam.MissingAction{}, nil)
	if got != "" {
		t.Errorf("expected empty string for empty slice, got %q", got)
	}
}

func TestDistinctCount(t *testing.T) {
	missing := []iam.MissingAction{
		{Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{Action: "s3:DeletePublicAccessBlock", Class: iam.ClassManagement},
		{Action: "cloudwatchlogs:TagResource", Class: iam.ClassManagement},
		{Action: "backup:CreateBackupVault", Class: iam.ClassOptional},
	}

	got := distinctCount(missing)
	if got != 4 {
		t.Errorf("DistinctCount = %d, want 4", got)
	}

	// Different class = different group
	missing2 := []iam.MissingAction{
		{Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{Action: "s3:HeadBucket", Class: iam.ClassOptional},
	}
	if distinctCount(missing2) != 2 {
		t.Error("same action with different classes should be distinct")
	}

	// Empty
	if distinctCount(nil) != 0 {
		t.Error("empty should return 0")
	}
}

func TestFormatGitHubAnnotations_Grouped(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "logs", Change: "delete", Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket", ResourceName: "data", Change: "delete", Action: "s3:HeadBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket_public_access_block", ResourceName: "logs_block", Change: "delete", Action: "s3:DeletePublicAccessBlock", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket_public_access_block", ResourceName: "data_block", Change: "delete", Action: "s3:DeletePublicAccessBlock", Class: iam.ClassManagement},
		{ResourceType: "aws_cloudwatch_log_group", ResourceName: "api", Change: "delete", Action: "cloudwatchlogs:TagResource", Class: iam.ClassManagement},
	}

	got := formatGitHubAnnotations(missing, nil)

	// Each distinct action should emit a single ::warning:: line
	s3HeadCount := strings.Count(got, "::warning ")
	if s3HeadCount != 3 {
		t.Errorf("expected 3 ::warning lines (one per distinct action), got %d:\n%s", s3HeadCount, got)
	}

	// Verify the ::warning format: ::warning title=...::message
	if !strings.Contains(got, "::warning title=Missing IAM permission::") {
		t.Error("expected ::warning title=Missing IAM permission:: prefix")
	}

	// Should list affected resource types
	if !strings.Contains(got, "aws_s3_bucket") {
		t.Error("expected aws_s3_bucket in annotations")
	}
	if !strings.Contains(got, "aws_cloudwatch_log_group") {
		t.Error("expected aws_cloudwatch_log_group in annotations")
	}

	// Each warning should include the action name
	if !strings.Contains(got, "cloudwatchlogs:TagResource") {
		t.Error("expected cloudwatchlogs:TagResource in annotations")
	}
}

func TestFormatGitHubAnnotations_Empty(t *testing.T) {
	got := formatGitHubAnnotations(nil, nil)
	if got != "" {
		t.Errorf("expected empty string for nil, got %q", got)
	}

	got = formatGitHubAnnotations([]iam.MissingAction{}, nil)
	if got != "" {
		t.Errorf("expected empty string for empty slice, got %q", got)
	}
}

func TestFormatGitHubAnnotations_Conditional(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_backup_vault", ResourceName: "main", Change: "create", Action: "kms:CreateGrant", Class: iam.ClassManagement, ConditionAttribute: "kms_key_arn"},
	}

	got := formatGitHubAnnotations(missing, nil)

	if !strings.Contains(got, "::warning title=Missing IAM permission::") {
		t.Error("expected ::warning prefix")
	}
	// Should mention both the action and the attribute
	if !strings.Contains(got, "kms:CreateGrant") {
		t.Error("expected kms:CreateGrant in annotation")
	}
	if !strings.Contains(got, "kms_key_arn") {
		t.Error("expected conditional attribute kms_key_arn in annotation")
	}
}

func TestFormatMissing_ConditionalAttribute(t *testing.T) {
	// Conditional permissions should show [conditional: <attr>]
	missing := []iam.MissingAction{
		{ResourceType: "aws_backup_vault", ResourceName: "main", Change: "create", Action: "kms:CreateGrant", Class: iam.ClassManagement, ConditionAttribute: "kms_key_arn"},
		{ResourceType: "aws_backup_vault", ResourceName: "main", Change: "create", Action: "kms:CreateKey", Class: iam.ClassManagement, ConditionAttribute: ""},
	}
	got := formatMissing(missing, nil)
	if !strings.Contains(got, "kms:CreateGrant [conditional: kms_key_arn]") {
		t.Errorf("expected conditional tag, got:\n%s", got)
	}
	if !strings.Contains(got, "kms:CreateKey [required]") {
		t.Errorf("expected [required] tag for unconditional action, got:\n%s", got)
	}
}

func TestFormatGitHubAnnotations_WithFileLocation(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "cloudtrail", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket_public_access_block", ResourceName: "cloudtrail", Change: "create", Action: "s3:PutPublicAccessBlock", Class: iam.ClassManagement},
	}

	locations := Locations{
		"aws_s3_bucket.cloudtrail":                     {Path: "modules/datadog-cloudtrail/main.tf", Line: 10},
		"aws_s3_bucket_public_access_block.cloudtrail": {Path: "modules/datadog-cloudtrail/main.tf", Line: 82},
	}

	got := formatGitHubAnnotations(missing, locations)

	// First action (s3:CreateBucket) should have file=...line=10
	if !strings.Contains(got, "::warning file=modules/datadog-cloudtrail/main.tf,line=10,title=Missing IAM permission::") {
		t.Errorf("expected file= and line=10 in output, got:\n%s", got)
	}

	// Second action (s3:PutPublicAccessBlock) should have file=...line=82
	if !strings.Contains(got, "::warning file=modules/datadog-cloudtrail/main.tf,line=82,title=Missing IAM permission::") {
		t.Errorf("expected file= and line=82 in output, got:\n%s", got)
	}
}

func TestFormatGitHubAnnotations_PartialFileLocation(t *testing.T) {
	// Some resources have locations, some don't.
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "cloudtrail", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket", ResourceName: "unknown_bucket", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
	}

	locations := Locations{
		"aws_s3_bucket.cloudtrail": {Path: "main.tf", Line: 5},
	}

	got := formatGitHubAnnotations(missing, locations)

	// The group contains cloudtrail (has location) and unknown_bucket (no location).
	// First resource with a location wins → should have file=...
	if !strings.Contains(got, "::warning file=main.tf,line=5,title=Missing IAM permission::") {
		t.Errorf("expected file= for group with partial locations, got:\n%s", got)
	}
}

func TestFormatGitHubAnnotations_NoLocations(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "logs", Change: "delete", Action: "s3:HeadBucket", Class: iam.ClassManagement},
	}

	// nil map → behavior unchanged
	got := formatGitHubAnnotations(missing, nil)

	if !strings.Contains(got, "::warning title=Missing IAM permission::") {
		t.Error("expected ::warning without file= when locations is nil")
	}
	if strings.Contains(got, "file=") {
		t.Error("should not include file= when locations is nil")
	}

	// Empty map → same behavior
	got = formatGitHubAnnotations(missing, Locations{})

	if !strings.Contains(got, "::warning title=Missing IAM permission::") {
		t.Error("expected ::warning without file= when locations is empty")
	}
	if strings.Contains(got, "file=") {
		t.Error("should not include file= when locations is empty")
	}
}

func TestFormatGitHubAnnotations_StripIndexForLookup(t *testing.T) {
	// Resource names with count/for_each indices should be stripped before lookup.
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "cloudtrail[0]", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket", ResourceName: `config["us-east-1"]`, Change: "create", Action: "s3:PutBucketPolicy", Class: iam.ClassManagement},
	}

	locations := Locations{
		"aws_s3_bucket.cloudtrail": {Path: "main.tf", Line: 10},
		"aws_s3_bucket.config":     {Path: "config.tf", Line: 42},
	}

	got := formatGitHubAnnotations(missing, locations)

	if !strings.Contains(got, "::warning file=main.tf,line=10,title=Missing IAM permission::") {
		t.Errorf("expected file=main.tf,line=10 for cloudtrail[0], got:\n%s", got)
	}
	if !strings.Contains(got, "::warning file=config.tf,line=42,title=Missing IAM permission::") {
		t.Errorf("expected file=config.tf,line=42 for config[\"us-east-1\"], got:\n%s", got)
	}
}

func TestFormatMissing_WithFileLocation(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "cloudtrail", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_s3_bucket", ResourceName: "logs", Change: "delete", Action: "s3:HeadBucket", Class: iam.ClassManagement},
	}

	locations := Locations{
		"aws_s3_bucket.cloudtrail": {Path: "main.tf", Line: 10},
		// logs has NO location
	}

	got := formatMissing(missing, locations)

	// cloudtrail should have the file location appended
	if !strings.Contains(got, "    → aws_s3_bucket.cloudtrail (create) [main.tf:10]\n") {
		t.Errorf("expected file location for cloudtrail, got:\n%s", got)
	}

	// logs should NOT have a file location
	if !strings.Contains(got, "    → aws_s3_bucket.logs (delete)\n") {
		t.Errorf("expected no file location for logs, got:\n%s", got)
	}
	if strings.Contains(got, "aws_s3_bucket.logs (delete) [") {
		t.Error("logs should not have file location")
	}
}

func TestFormatMissing_StripIndexForLookup(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "cloudtrail[0]", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
	}

	locations := Locations{
		"aws_s3_bucket.cloudtrail": {Path: "main.tf", Line: 10},
	}

	got := formatMissing(missing, locations)

	if !strings.Contains(got, "    → aws_s3_bucket.cloudtrail[0] (create) [main.tf:10]\n") {
		t.Errorf("expected stripped index lookup with file location, got:\n%s", got)
	}
}

func TestFormatMissing_WithClassification(t *testing.T) {
	missing := []iam.MissingAction{
		{
			ResourceType: "aws_backup_vault",
			ResourceName: "this",
			Change:       "create",
			Action:       "backup:CreateBackupVault",
			Service:      "backup",
			Class:        iam.ClassManagement,
		},
		{
			ResourceType: "aws_backup_vault",
			ResourceName: "this",
			Change:       "create",
			Action:       "backup:PutBackupVaultAccessPolicy",
			Service:      "backup",
			Class:        iam.ClassOptional,
		},
		{
			ResourceType: "aws_backup_vault",
			ResourceName: "this",
			Change:       "create",
			Action:       "kms:CreateGrant",
			Service:      "kms",
			Class:        iam.ClassManagement,
		},
	}

	output := formatMissing(missing, nil)

	// Check header — shows distinct action count
	if !strings.Contains(output, "Missing IAM permissions (3)") {
		t.Errorf("expected header with count, got: %s", output)
	}

	// Check grouped action lines with tags
	checks := []string{
		"backup:CreateBackupVault [required]\n",
		"backup:PutBackupVaultAccessPolicy [optional]\n",
		"kms:CreateGrant [required]\n",
	}
	for _, want := range checks {
		if !strings.Contains(output, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, output)
		}
	}

	// Check resource references under each action
	resourceChecks := []string{
		"    → aws_backup_vault.this (create)\n",
	}
	for _, want := range resourceChecks {
		if !strings.Contains(output, want) {
			t.Errorf("expected output to contain %q, got:\n%s", want, output)
		}
	}
}

func TestFormatMissing_NoClass(t *testing.T) {
	missing := []iam.MissingAction{
		{
			ResourceType: "aws_backup_vault",
			ResourceName: "this",
			Change:       "create",
			Action:       "backup:CreateBackupVault",
			Service:      "backup",
			Class:        iam.ClassUnknown,
		},
	}

	output := formatMissing(missing, nil)

	// Action line should have no class tag, followed by resource
	if !strings.Contains(output, "  backup:CreateBackupVault\n") {
		t.Errorf("expected action line without class tag, got:\n%s", output)
	}
	if !strings.Contains(output, "    → aws_backup_vault.this (create)\n") {
		t.Errorf("expected resource line, got:\n%s", output)
	}
}

func TestFormatMissing_UnverifiedSection(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "b", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
		{ResourceType: "aws_lambda_function", ResourceName: "fn", Change: "create", Action: "lambda:CreateFunction", Class: iam.ClassManagement, ResourceScopeUnverified: true},
	}
	out := formatMissing(missing, nil)
	if !strings.Contains(out, "Missing IAM permissions (1):\n  s3:CreateBucket [required]\n") {
		t.Errorf("missing section wrong:\n%s", out)
	}
	if !strings.Contains(out, "Unverified IAM permissions (1)") ||
		!strings.Contains(out, "  lambda:CreateFunction [required] [unverified: resource scope]\n    → aws_lambda_function.fn (create)") {
		t.Errorf("unverified section wrong:\n%s", out)
	}
	if got := unverifiedCount(missing); got != 1 {
		t.Errorf("UnverifiedCount = %d, want 1", got)
	}
	if got := distinctCount(missing); got != 2 {
		t.Errorf("DistinctCount = %d, want 2", got)
	}

	only := formatMissing(missing[1:], nil)
	if strings.Contains(only, "Missing IAM permissions") {
		t.Errorf("no missing section expected when every finding is unverified:\n%s", only)
	}
}

func TestFormatGitHubAnnotations_Unverified(t *testing.T) {
	out := formatGitHubAnnotations([]iam.MissingAction{
		{ResourceType: "aws_lambda_function", ResourceName: "fn", Change: "create", Action: "lambda:CreateFunction", Class: iam.ClassManagement, ResourceScopeUnverified: true},
	}, nil)
	want := "::warning title=Unverified IAM permission::lambda:CreateFunction [unverified: resource scope] needed by: aws_lambda_function.fn (create)\n"
	if out != want {
		t.Errorf("got  %q\nwant %q", out, want)
	}
}

func TestFormatJSON_Unverified(t *testing.T) {
	out := formatJSON([]iam.MissingAction{
		{ResourceType: "aws_lambda_function", ResourceName: "fn", Change: "create", Action: "lambda:CreateFunction", Class: iam.ClassManagement, ResourceScopeUnverified: true},
		{ResourceType: "aws_s3_bucket", ResourceName: "b", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
	}, nil, 2, "resource changes", nil)
	var res struct {
		Status  string                   `json:"status"`
		Missing []map[string]interface{} `json:"missing"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Status != "gaps_found" {
		t.Errorf("status = %q, want gaps_found", res.Status)
	}
	if res.Missing[0]["unverified"] != "resource_scope" {
		t.Errorf("unverified = %v, want resource_scope", res.Missing[0]["unverified"])
	}
	if _, ok := res.Missing[1]["unverified"]; ok {
		t.Errorf("a plain gap must omit unverified, got %v", res.Missing[1])
	}
}

// TestFormatExcluded groups by (action, reason) and includes the reason line.
func TestFormatExcluded(t *testing.T) {
	excluded := []iam.ExcludedAction{
		{MissingAction: iam.MissingAction{ResourceType: "aws_cloudtrail", ResourceName: "audit", Change: "create", Action: "s3:DeleteBucketPublicAccessBlock"}, Reason: "audit role"},
	}
	got := formatExcluded(excluded)
	for _, want := range []string{"Excluded (per config) (1):", "s3:DeleteBucketPublicAccessBlock", "reason: audit role", "→ aws_cloudtrail.audit (create)"} {
		if !strings.Contains(got, want) {
			t.Errorf("FormatExcluded missing %q\ngot:\n%s", want, got)
		}
	}
	if formatExcluded(nil) != "" {
		t.Error("formatExcluded(nil) should be empty")
	}
}

// TestFormatExcludedAnnotations emits a ::notice:: per group.
func TestFormatExcludedAnnotations(t *testing.T) {
	excluded := []iam.ExcludedAction{
		{MissingAction: iam.MissingAction{ResourceType: "aws_cloudtrail", ResourceName: "audit", Change: "create", Action: "s3:DeleteBucketPublicAccessBlock"}, Reason: "audit role"},
	}
	got := formatExcludedAnnotations(excluded)
	if !strings.Contains(got, "::notice title=Excluded IAM permission::") {
		t.Errorf("missing ::notice:: line\ngot: %s", got)
	}
	if !strings.Contains(got, "audit role") {
		t.Errorf("missing reason\ngot: %s", got)
	}
}

// TestFormatExcluded_Operations names the operation in the report line.
func TestFormatExcluded_Operations(t *testing.T) {
	excluded := []iam.ExcludedAction{
		{MissingAction: iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "locked", Change: "delete", Action: "s3:PutBucketEncryption"}, Reason: "no delete by design"},
	}
	got := formatExcluded(excluded)
	if !strings.Contains(got, "→ aws_s3_bucket.locked (delete)") {
		t.Errorf("missing operation in line\ngot:\n%s", got)
	}
}

// TestFormat_NeedSource verifies every format names the need as the source.
func TestFormat_NeedSource(t *testing.T) {
	missing := []iam.MissingAction{{Action: "ecr:DescribeImages", Service: "ecr", Class: iam.ClassManagement, Need: "EcrImageVerification", NeedResource: repoA}}

	if got := formatMissing(missing, nil); !strings.Contains(got, `→ needs "EcrImageVerification" on `+repoA) {
		t.Errorf("FormatMissing:\n%s", got)
	}
	if got := formatGitHubAnnotations(missing, nil); !strings.Contains(got, `ecr:DescribeImages needed by: needs "EcrImageVerification" on `+repoA) {
		t.Errorf("FormatGitHubAnnotations:\n%s", got)
	}
	got := formatJSON(missing, nil, 0, "resource changes", nil)
	for _, want := range []string{`"need": "EcrImageVerification"`, `"need_resource": "` + repoA + `"`} {
		if !strings.Contains(got, want) {
			t.Errorf("FormatJSON missing %s:\n%s", want, got)
		}
	}
	if strings.Contains(got, `"resource_type"`) {
		t.Errorf("FormatJSON should omit the empty resource fields of a need:\n%s", got)
	}
	excluded := []iam.ExcludedAction{{MissingAction: missing[0], Reason: "later"}}
	if got := formatExcluded(excluded); !strings.Contains(got, `→ needs "EcrImageVerification"`) {
		t.Errorf("FormatExcluded:\n%s", got)
	}
	if got := formatExcludedAnnotations(excluded); !strings.Contains(got, `for: needs "EcrImageVerification"`) {
		t.Errorf("FormatExcludedAnnotations:\n%s", got)
	}
}

// TestFormat_NeedReason verifies that the reason of a declared need reaches
// every format, and that a finding without a reason is unchanged.
func TestFormat_NeedReason(t *testing.T) {
	withReason := []iam.MissingAction{{Action: "ecr:DescribeImages", Service: "ecr", Class: iam.ClassManagement, Need: "EcrImageVerification", NeedResource: repoA, Reason: "CI verifies images before deploy"}}
	withoutReason := []iam.MissingAction{{Action: "ecr:DescribeImages", Service: "ecr", Class: iam.ClassManagement, Need: "EcrImageVerification", NeedResource: repoA}}

	if got := formatMissing(withReason, nil); !strings.Contains(got, "CI verifies images before deploy") {
		t.Errorf("FormatMissing does not carry the reason:\n%s", got)
	}
	if got := formatGitHubAnnotations(withReason, nil); !strings.Contains(got, "CI verifies images before deploy") {
		t.Errorf("FormatGitHubAnnotations does not carry the reason:\n%s", got)
	}
	got := formatJSON(withReason, nil, 0, "resource changes", nil)
	if !strings.Contains(got, `"reason": "CI verifies images before deploy"`) {
		t.Errorf("FormatJSON does not carry the reason:\n%s", got)
	}

	// A finding without a reason is unchanged: no reason in any format.
	if got := formatMissing(withoutReason, nil); strings.Contains(got, "reason") {
		t.Errorf("FormatMissing adds a reason to a finding without one:\n%s", got)
	}
	if got := formatGitHubAnnotations(withoutReason, nil); strings.Contains(got, "reason") {
		t.Errorf("FormatGitHubAnnotations adds a reason to a finding without one:\n%s", got)
	}
	got = formatJSON(withoutReason, nil, 0, "resource changes", nil)
	if strings.Contains(got, `"reason"`) {
		t.Errorf("FormatJSON adds a reason to a finding without one:\n%s", got)
	}
}

// TestFormatJSON_ReasonKey checks the json contract: the reason key appears
// for a need finding and is absent for a resource-change finding.
func TestFormatJSON_ReasonKey(t *testing.T) {
	out := formatJSON([]iam.MissingAction{
		{Action: "ecr:DescribeImages", Class: iam.ClassManagement, Need: "EcrImageVerification", Reason: "CI verifies images"},
		{ResourceType: "aws_s3_bucket", ResourceName: "b", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
	}, nil, 1, "resource changes", nil)
	var res struct {
		Missing []map[string]interface{} `json:"missing"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Missing) != 2 {
		t.Fatalf("got %d findings, want 2", len(res.Missing))
	}
	if got := res.Missing[0]["reason"]; got != "CI verifies images" {
		t.Errorf("reason = %v, want \"CI verifies images\"", got)
	}
	if _, ok := res.Missing[1]["reason"]; ok {
		t.Errorf("a resource-change finding must omit the reason, got %v", res.Missing[1])
	}
}

// TestFormat_NeedReasonDiffersFromExclusionReason keeps the two reasons
// apart: the need says why the action was wanted, the exclusion says why the
// gap was suppressed.
func TestFormat_NeedReasonDiffersFromExclusionReason(t *testing.T) {
	missing := iam.MissingAction{Action: "ecr:DescribeImages", Class: iam.ClassManagement, Need: "EcrImageVerification", Reason: "CI verifies images before deploy"}
	excluded := []iam.ExcludedAction{{MissingAction: missing, Reason: "checked by hand"}}

	got := formatExcluded(excluded)
	if !strings.Contains(got, "Excluded (per config)") {
		t.Errorf("the exclusion is not labelled:\n%s", got)
	}
	if !strings.Contains(got, "reason: checked by hand") {
		t.Errorf("the exclusion does not carry its own reason:\n%s", got)
	}
	if !strings.Contains(got, `→ needs "EcrImageVerification" (CI verifies images before deploy)`) {
		t.Errorf("the need does not carry its own reason:\n%s", got)
	}
	if strings.Contains(got, "reason: CI verifies images before deploy") {
		t.Errorf("the need's reason must not read as the exclusion's reason:\n%s", got)
	}

	if got := formatExcludedAnnotations(excluded); !strings.Contains(got, "excluded (per config): checked by hand") {
		t.Errorf("the exclusion does not carry its own reason:\n%s", got)
	}
}

// A workflow command ends at a newline, and its properties end at a comma.
// The renderer escapes them as the Actions toolkit does, so a file name or a
// reason cannot split the command or start another one.
func TestFormatGitHubAnnotations_EscapesCommandValues(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_s3_bucket", ResourceName: "b", Change: "create", Action: "s3:CreateBucket", Class: iam.ClassManagement},
	}
	locations := Locations{"aws_s3_bucket.b": {Path: "a,line=9:x%\r\n::error::y.tf", Line: 3}}
	got := formatGitHubAnnotations(missing, locations)
	want := "::warning file=a%2Cline=9%3Ax%25%0D%0A%3A%3Aerror%3A%3Ay.tf,line=3,title=Missing IAM permission::s3:CreateBucket needed by: aws_s3_bucket.b (create)\n"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	excluded := []iam.ExcludedAction{
		{MissingAction: iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "b", Change: "create", Action: "s3:CreateBucket"}, Reason: "50%\n::error::x"},
	}
	got = formatExcludedAnnotations(excluded)
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "50%25%0A::error::x") {
		t.Errorf("reason not escaped as message data:\n%q", got)
	}
}

// GitHub keeps a limited number of annotations of one type per step, and
// drops the rest without a sign. The report must say so when it writes more
// warning lines than the cap allows, so a reader of the annotation list does
// not take it for the whole report.
func TestFormatGitHubAnnotations_TruncationNotice(t *testing.T) {
	unresolved := iam.MissingAction{ResourceType: "aws_new_thing", ResourceName: "a", Change: "create", Unresolved: true}

	tests := []struct {
		name      string
		res       check.Result
		cap       int
		wantNot   bool
		wantMsg   string
		wantWarns int
	}{
		{
			name:      "at the cap",
			res:       check.Result{Missing: missingActions(githubAnnotationCap)},
			cap:       githubAnnotationCap,
			wantNot:   false,
			wantWarns: githubAnnotationCap,
		},
		{
			name:      "over the cap",
			res:       check.Result{Missing: missingActions(githubAnnotationCap + 1)},
			cap:       githubAnnotationCap,
			wantNot:   true,
			wantMsg:   "11 findings, GitHub shows at most 10 annotations per step; see the full report",
			wantWarns: githubAnnotationCap + 1,
		},
		{
			// The count is the number of warning lines the report writes,
			// not the number of missing permissions: the unresolved type
			// writes a warning line of its own. A cap of 3 puts the report
			// over it, so the notice appears and names 4, not 3.
			name: "unresolved type counts as a finding",
			res: check.Result{
				Missing:    missingActions(3),
				Unresolved: []iam.MissingAction{unresolved},
			},
			cap:       3,
			wantNot:   true,
			wantMsg:   "4 findings, GitHub shows at most 3 annotations per step; see the full report",
			wantWarns: 4,
		},
		{
			name:    "all clear",
			res:     check.Result{Checked: 3, Label: "resource changes"},
			cap:     githubAnnotationCap,
			wantNot: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := New(tc.res, nil, false)
			got := r.truncationNoticeWithCap(tc.cap)
			if !tc.wantNot {
				if got != "" {
					t.Errorf("notice = %q, want none", got)
				}
				return
			}
			if strings.Count(got, "\n") != 0 {
				t.Errorf("notice must be one line, got %q", got)
			}
			if !strings.HasPrefix(got, "::notice ") {
				t.Errorf("notice = %q, want a ::notice command", got)
			}
			if !strings.Contains(got, tc.wantMsg) {
				t.Errorf("notice = %q, want it to name %q", got, tc.wantMsg)
			}
			if w := strings.Count(r.annotations(), "::warning "); w != tc.wantWarns {
				t.Errorf("%d warning lines, want %d", w, tc.wantWarns)
			}
		})
	}
}

// The notice is a workflow command, so its message is escaped as data: a
// newline in it cannot end the command and start another one.
func TestFormatGitHubAnnotations_TruncationNoticeEscapesMessage(t *testing.T) {
	got := noticeCommand("Annotation limit reached", "11 findings\n::error::x")
	want := "::notice title=Annotation limit reached::11 findings%0A::error::x"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if strings.Count(got, "\n") != 0 {
		t.Errorf("notice must not contain a newline, got %q", got)
	}
}

// The notice goes after the summary line and before the excluded notices,
// so the excluded notices stay grouped at the end.
func TestFormatGitHubAnnotations_TruncationNoticePlacement(t *testing.T) {
	res := check.Result{
		Missing: missingActions(githubAnnotationCap + 1),
		Excluded: []iam.ExcludedAction{
			{MissingAction: iam.MissingAction{ResourceType: "aws_s3_bucket", ResourceName: "a", Change: "delete", Action: "s3:DeleteBucket"}, Reason: "bucket is retained"},
		},
		Checked: 11, Label: "resource changes",
	}
	r := New(res, nil, true)
	var out, errOut strings.Builder
	r.Write(GitHubAnnotations, &out, &errOut)
	got := out.String()

	summary := r.summary()
	notice := r.truncationNotice()
	excluded := r.excludedAnnotations()
	si := strings.Index(got, summary)
	ni := strings.Index(got, notice)
	ei := strings.Index(got, excluded)
	if si < 0 || ni < 0 || ei < 0 {
		t.Fatalf("missing a part of the output:\n%s", got)
	}
	if !(si < ni && ni < ei) {
		t.Errorf("want summary, then notice, then excluded notices; got:\n%s", got)
	}
}

// The notice counts the warning lines the report writes, which include the
// unverified groups the summary line leaves out.
func TestFormatGitHubAnnotations_TruncationNoticeCountsUnverified(t *testing.T) {
	missing := append(missingActions(githubAnnotationCap), iam.MissingAction{
		ResourceType: "aws_sqs_queue", ResourceName: "q", Change: "create",
		Action: "sqs:CreateQueue", Class: iam.ClassManagement, ResourceScopeUnverified: true,
	})
	r := New(check.Result{Missing: missing}, nil, false)
	if r.warningCount() != githubAnnotationCap+1 {
		t.Fatalf("warningCount = %d, want %d", r.warningCount(), githubAnnotationCap+1)
	}
	got := r.truncationNotice()
	if !strings.Contains(got, "11 findings") {
		t.Errorf("notice = %q, want it to name 11 findings", got)
	}
}

func TestClassTag(t *testing.T) {
	tests := []struct {
		class iam.Class
		tag   string
	}{
		{iam.ClassManagement, "[required]"},
		{iam.ClassOptional, "[optional]"},
		{iam.ClassDataPlane, "[data-plane]"},
		{iam.ClassUnknown, ""},
	}
	for _, tt := range tests {
		if got := classTag(tt.class); got != tt.tag {
			t.Errorf("classTag(%v) = %q, want %q", tt.class, got, tt.tag)
		}
	}
}

// TestFormatMissing_UnverifiedConditionSection checks the condition reason:
// its own tag, and the same shape as the resource scope one.
func TestFormatMissing_UnverifiedConditionSection(t *testing.T) {
	missing := []iam.MissingAction{
		{ResourceType: "aws_lambda_event_source_mapping", ResourceName: "events", Change: "create", Action: "lambda:CreateEventSourceMapping", Class: iam.ClassManagement, ConditionUnverified: true},
		{ResourceType: "aws_lambda_function", ResourceName: "fn", Change: "create", Action: "lambda:CreateFunction", Class: iam.ClassManagement, ResourceScopeUnverified: true},
	}
	out := formatMissing(missing, nil)
	if !strings.Contains(out, "Unverified IAM permissions (2)") {
		t.Errorf("unverified section wrong:\n%s", out)
	}
	if !strings.Contains(out, "  lambda:CreateEventSourceMapping [required] [unverified: condition]\n    → aws_lambda_event_source_mapping.events (create)") {
		t.Errorf("the condition tag is wrong:\n%s", out)
	}
	if !strings.Contains(out, "  lambda:CreateFunction [required] [unverified: resource scope]\n    → aws_lambda_function.fn (create)") {
		t.Errorf("the resource scope tag is wrong:\n%s", out)
	}
}

// TestFormatGitHubAnnotations_UnverifiedCondition checks the annotation
// carries the condition tag.
func TestFormatGitHubAnnotations_UnverifiedCondition(t *testing.T) {
	out := formatGitHubAnnotations([]iam.MissingAction{
		{ResourceType: "aws_lambda_event_source_mapping", ResourceName: "events", Change: "create", Action: "lambda:CreateEventSourceMapping", Class: iam.ClassManagement, ConditionUnverified: true},
	}, nil)
	want := "::warning title=Unverified IAM permission::lambda:CreateEventSourceMapping [unverified: condition] needed by: aws_lambda_event_source_mapping.events (create)\n"
	if out != want {
		t.Errorf("got  %q\nwant %q", out, want)
	}
}

// TestFormatJSON_UnverifiedCondition checks the json discriminator of the
// condition reason.
func TestFormatJSON_UnverifiedCondition(t *testing.T) {
	out := formatJSON([]iam.MissingAction{
		{ResourceType: "aws_lambda_event_source_mapping", ResourceName: "events", Change: "create", Action: "lambda:CreateEventSourceMapping", Class: iam.ClassManagement, ConditionUnverified: true},
	}, nil, 2, "resource changes", nil)
	var res struct {
		Missing []map[string]interface{} `json:"missing"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	if res.Missing[0]["unverified"] != "condition" {
		t.Errorf("unverified = %v, want condition", res.Missing[0]["unverified"])
	}
}

// TestFormat_DependentActionNamesParent verifies every format names the
// action a dependent action is required with.
func TestFormat_DependentActionNamesParent(t *testing.T) {
	missing := []iam.MissingAction{{
		Action: "backup:ListRecoveryPointsByBackupVault", Service: "backup", Class: iam.ClassManagement,
		Need: "ListBackups", DependsOn: "backup:ListRecoveryPointsByResource",
	}}
	const want = `needs "ListBackups", required with backup:ListRecoveryPointsByResource`

	if got := formatMissing(missing, nil); !strings.Contains(got, "→ "+want) {
		t.Errorf("text:\n%s", got)
	}
	if got := formatGitHubAnnotations(missing, nil); !strings.Contains(got, "needed by: "+want) {
		t.Errorf("annotations:\n%s", got)
	}
	if got := formatJSON(missing, nil, 0, "resource changes", nil); !strings.Contains(got, `"depends_on": "backup:ListRecoveryPointsByResource"`) {
		t.Errorf("json:\n%s", got)
	}
}

const slrARN = "arn:aws:iam::*:role/aws-service-role/securityhubv2.amazonaws.com/AWSServiceRoleForSecurityHubV2"

func narrowNeed(granted []string) []iam.MissingAction {
	return []iam.MissingAction{{
		Need: "SecurityHubAccount", NeedResource: "*", Reason: "enable Security Hub",
		Action: "iam:CreateServiceLinkedRole", Class: iam.ClassManagement, GrantedOn: granted,
	}}
}

func TestFormat_NarrowGrantNamesGrantedResources(t *testing.T) {
	missing := narrowNeed([]string{slrARN})

	wantText := "    → needs \"SecurityHubAccount\" on * (enable Security Hub)\n      granted only on " + slrARN + "\n"
	if got := formatMissing(missing, nil); !strings.Contains(got, wantText) {
		t.Errorf("text lacks %q:\n%s", wantText, got)
	}
	wantAnn := "needs \"SecurityHubAccount\" on * (enable Security Hub); granted only on " + slrARN
	if got := formatGitHubAnnotations(missing, nil); !strings.Contains(got, wantAnn) {
		t.Errorf("annotation lacks %q:\n%s", wantAnn, got)
	}
	var out struct {
		Missing []struct {
			GrantedOn []string `json:"granted_on"`
		} `json:"missing"`
	}
	if err := json.Unmarshal([]byte(formatJSON(missing, nil, 1, "", nil)), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Missing) != 1 || len(out.Missing[0].GrantedOn) != 1 || out.Missing[0].GrantedOn[0] != slrARN {
		t.Errorf("json granted_on = %+v, want [%s]", out.Missing, slrARN)
	}
}

func TestFormat_NoGrantKeepsOutput(t *testing.T) {
	missing := narrowNeed(nil)

	wantText := "Missing IAM permissions (1):\n  iam:CreateServiceLinkedRole [required]\n    → needs \"SecurityHubAccount\" on * (enable Security Hub)\n"
	if got := formatMissing(missing, nil); got != wantText {
		t.Errorf("text = %q, want %q", got, wantText)
	}
	wantAnn := "::warning title=Missing IAM permission::iam:CreateServiceLinkedRole needed by: needs \"SecurityHubAccount\" on * (enable Security Hub)\n"
	if got := formatGitHubAnnotations(missing, nil); got != wantAnn {
		t.Errorf("annotation = %q, want %q", got, wantAnn)
	}
	if got := formatJSON(missing, nil, 1, "", nil); strings.Contains(got, "granted_on") {
		t.Errorf("json carries granted_on without a grant:\n%s", got)
	}
}

// TestFormat_UnverifiedPolicySourceReasons checks the tag and the json
// discriminator of the two reasons that come from policy sources.
func TestFormat_UnverifiedPolicySourceReasons(t *testing.T) {
	cases := []struct {
		finding iam.MissingAction
		tag     string
		value   string
	}{
		{iam.MissingAction{Need: "ReadParams", Action: "ssm:GetParameter", Class: iam.ClassManagement, PolicyUnknownUnverified: true},
			"[unverified: policy unknown]", "policy_unknown"},
		{iam.MissingAction{Need: "ReadParams", Action: "ssm:GetParameter", Class: iam.ClassManagement, CrossAccountUnverified: true},
			"[unverified: cross account]", "cross_account"},
	}
	for _, c := range cases {
		missing := []iam.MissingAction{c.finding}
		if out := formatMissing(missing, nil); !strings.Contains(out, "Unverified IAM permissions (1)") || !strings.Contains(out, "ssm:GetParameter [required] "+c.tag) {
			t.Errorf("%s: text report wrong:\n%s", c.value, out)
		}
		var res struct {
			Missing []map[string]interface{} `json:"missing"`
		}
		if err := json.Unmarshal([]byte(formatJSON(missing, nil, 2, "resource changes", nil)), &res); err != nil {
			t.Fatal(err)
		}
		if res.Missing[0]["unverified"] != c.value {
			t.Errorf("unverified = %v, want %s", res.Missing[0]["unverified"], c.value)
		}
	}
}

// TestFormat_DataSourceRead names a data source read in every format: the
// address carries the data. prefix, the change is read, the GitHub annotation
// says (read), and the json report carries the data source type and change
// with the same checked count as the text summary.
func TestFormat_DataSourceRead(t *testing.T) {
	m := iam.MissingAction{ResourceType: "data.aws_secretsmanager_secret_version", ResourceName: "s", Change: "read", Action: "secretsmanager:GetSecretValue", Class: iam.ClassManagement}
	locs := Locations{"data.aws_secretsmanager_secret_version.s": {Path: "secrets.tf", Line: 4}}

	text := formatMissing([]iam.MissingAction{m}, locs)
	if !strings.Contains(text, "  → data.aws_secretsmanager_secret_version.s (read) [secrets.tf:4]\n") {
		t.Errorf("text = %q, want the data source address, change read, and location", text)
	}

	ann := formatGitHubAnnotations([]iam.MissingAction{m}, locs)
	if !strings.Contains(ann, "needed by: data.aws_secretsmanager_secret_version.s (read)") || !strings.Contains(ann, "file=secrets.tf,line=4") {
		t.Errorf("annotations = %q", ann)
	}

	raw := formatJSON([]iam.MissingAction{m}, nil, 1, "resource changes", locs)
	var out JSONResult
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Missing) != 1 {
		t.Fatalf("json missing = %+v, want one finding", out.Missing)
	}
	got := out.Missing[0]
	if got.ResourceType != "data.aws_secretsmanager_secret_version" || got.ResourceName != "s" || got.Change != "read" || got.MissingAction != "secretsmanager:GetSecretValue" {
		t.Errorf("json missing[0] = %+v", got)
	}
	if got.File != "secrets.tf" || got.Line != 4 {
		t.Errorf("json location = %s:%d, want secrets.tf:4", got.File, got.Line)
	}
	if out.Checked != 1 || out.Label != "resource changes" || out.Status != "gaps_found" {
		t.Errorf("json status/checked/label = %q/%d/%q, want gaps_found/1/resource changes", out.Status, out.Checked, out.Label)
	}
}

// TestFormat_ListBlock names a terraform query list block in every format:
// the address carries the type and the block label, the change is list, the
// GitHub annotation says (list), and the json report carries the type and
// change with the same checked count as the text summary.
func TestFormat_ListBlock(t *testing.T) {
	m := iam.MissingAction{ResourceType: "aws_flow_log", ResourceName: "logs", Change: "list", Action: "ec2:DescribeFlowLogs", Class: iam.ClassManagement}
	locs := Locations{"list.aws_flow_log.logs": {Path: "queries.tfquery.hcl", Line: 2}}

	text := formatMissing([]iam.MissingAction{m}, locs)
	if !strings.Contains(text, "  → aws_flow_log.logs (list) [queries.tfquery.hcl:2]\n") {
		t.Errorf("text = %q, want the list address, change list, and location", text)
	}

	ann := formatGitHubAnnotations([]iam.MissingAction{m}, locs)
	if !strings.Contains(ann, "needed by: aws_flow_log.logs (list)") || !strings.Contains(ann, "file=queries.tfquery.hcl,line=2") {
		t.Errorf("annotations = %q", ann)
	}

	raw := formatJSON([]iam.MissingAction{m}, nil, 1, "resource types (static HCL mode)", locs)
	var out JSONResult
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Missing) != 1 {
		t.Fatalf("json missing = %+v, want one finding", out.Missing)
	}
	got := out.Missing[0]
	if got.ResourceType != "aws_flow_log" || got.ResourceName != "logs" || got.Change != "list" || got.MissingAction != "ec2:DescribeFlowLogs" {
		t.Errorf("json missing[0] = %+v", got)
	}
	if got.File != "queries.tfquery.hcl" || got.Line != 2 {
		t.Errorf("json location = %s:%d, want queries.tfquery.hcl:2", got.File, got.Line)
	}
	if out.Checked != 1 || out.Label != "resource types (static HCL mode)" || out.Status != "gaps_found" {
		t.Errorf("json status/checked/label = %q/%d/%q", out.Status, out.Checked, out.Label)
	}
}
