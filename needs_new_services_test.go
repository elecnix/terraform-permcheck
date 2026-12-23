package main

import (
	"strings"
	"testing"
)

// Resource policies of DynamoDB tables and EFS file systems (issue #221).
// Each fixture maps the role aws_iam_role.task, whose ARN the plan knows, so
// a statement that names the role's ARN grants it under --strict-resources
// too. The role's inline policy allows logs only, so only the resource
// policy can grant the needs.
const (
	svcRole = `{"address": "aws_iam_role.task", "mode": "managed", "type": "aws_iam_role", "name": "task",
		"change": {"actions": ["no-op"],
			"before": {"name": "app-task", "path": "/", "arn": "arn:aws:iam::123456789012:role/app-task"},
			"after": {"name": "app-task", "path": "/", "arn": "arn:aws:iam::123456789012:role/app-task",
				"assume_role_policy": "{\"Version\": \"2012-10-17\", \"Statement\": []}"},
			"after_unknown": {}}}`
	svcRolePolicy = `{"address": "aws_iam_role_policy.task", "mode": "managed", "type": "aws_iam_role_policy", "name": "task",
		"change": {"actions": ["no-op"],
			"before": {"name": "task", "role": "app-task", "policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Action\": [\"logs:PutLogEvents\"], \"Resource\": \"*\"}]}"},
			"after": {"name": "task", "role": "app-task", "policy": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Action\": [\"logs:PutLogEvents\"], \"Resource\": \"*\"}]}"},
			"after_unknown": {}}}`
)

// svcPlan writes a plan with the task role and its inline policy, and the
// resources given.
func svcPlan(t *testing.T, resources ...string) string {
	t.Helper()
	return writePlan(t, append([]string{svcRole, svcRolePolicy}, resources...)...)
}

// svcPolicy returns a resource policy statement for the role, with effect
// and action on name, as the policy attribute of a resource.
func svcPolicy(effect, action, resource, principal string) string {
	if principal == "" {
		principal = "arn:aws:iam::123456789012:role/app-task"
	}
	return `{"Version": "2012-10-17", "Statement": [{"Effect": "` + effect + `", "Principal": {"AWS": "` + principal + `"}, "Action": "` + action + `", "Resource": "` + resource + `"}]}`
}

const (
	tableARN      = "arn:aws:dynamodb:us-east-1:123456789012:table/app"
	tableIndexARN = "arn:aws:dynamodb:us-east-1:123456789012:table/app/index/by-date"
	fsARN         = "arn:aws:elasticfilesystem:us-east-1:123456789012:file-system/fs-01234567"
)

func TestServicePolicies_DynamoDB(t *testing.T) {
	need := `"sid": "ReadItem", "actions": ["dynamodb:GetItem"], "resources": ["` + tableARN + `"]`
	config := serviceConfig(t, need)
	missing := []string{"ReadItem dynamodb:GetItem"}
	table := func(extra string) string {
		return `{"address": "aws_dynamodb_table.app", "mode": "managed", "type": "aws_dynamodb_table", "name": "app",
			"change": {"actions": ["create"], "after": {"name": "app"` + extra + `}, "after_unknown": {"arn": true}}}`
	}
	resPolicy := func(table, effect string) string {
		return `{"address": "aws_dynamodb_resource_policy.app", "mode": "managed", "type": "aws_dynamodb_resource_policy", "name": "app",
			"change": {"actions": ["create"], "after": {"resource_arn": "` + table + `", "policy": "` + strings.ReplaceAll(svcPolicy(effect, "dynamodb:GetItem", "*", ""), `"`, `\"`) + `"}, "after_unknown": {}}}`
	}
	for _, c := range []resourcePolicyCase{{
		name: "table resource policy grants the role",
		plan: svcPlan(t, table(""), resPolicy(tableARN, "Allow")),
	}, {
		// The table sets its resource policy itself.
		name: "resource_policy attribute of the table",
		plan: svcPlan(t, table(`, "resource_policy": "`+strings.ReplaceAll(svcPolicy("Allow", "dynamodb:GetItem", "*", ""), `"`, `\"`)+`"`)),
	}, {
		name:       "table resource policy Deny for every principal",
		plan:       svcPlan(t, table(""), resPolicy(tableARN, "Deny")),
		want:       missing,
		wantStrict: missing,
	}, {
		name:       "no table resource policy",
		plan:       svcPlan(t, table("")),
		want:       missing,
		wantStrict: missing,
	}, {
		name:       "policy of another table",
		plan:       svcPlan(t, table(""), resPolicy("arn:aws:dynamodb:us-east-1:123456789012:table/other", "Allow")),
		want:       missing,
		wantStrict: missing,
	}} {
		c.config = config
		t.Run(c.name, c.check)
	}

	// The resource policy of a table covers its indexes: a statement on the
	// index grants an index need, and one on the table alone doesn't.
	indexNeed := `"sid": "ReadIndex", "actions": ["dynamodb:Query"], "resources": ["` + tableIndexARN + `"]`
	indexConfig := serviceConfig(t, indexNeed)
	indexMissing := []string{"ReadIndex dynamodb:Query"}
	indexPolicy := func(resource string) string {
		return `{"address": "aws_dynamodb_resource_policy.app", "mode": "managed", "type": "aws_dynamodb_resource_policy", "name": "app",
			"change": {"actions": ["create"], "after": {"resource_arn": "` + tableARN + `", "policy": "` + strings.ReplaceAll(svcPolicy("Allow", "dynamodb:Query", resource, ""), `"`, `\"`) + `"}, "after_unknown": {}}}`
	}
	for _, c := range []resourcePolicyCase{{
		name: "statement on the index",
		plan: svcPlan(t, table(""), indexPolicy("arn:aws:dynamodb:us-east-1:123456789012:table/app/index/*")),
	}, {
		name: "statement on the table alone",
		plan: svcPlan(t, table(""), indexPolicy(tableARN)),
		want: indexMissing, wantStrict: indexMissing,
	}, {
		name: "no resource policy",
		plan: svcPlan(t, table("")),
		want: indexMissing, wantStrict: indexMissing,
	}} {
		c.config = indexConfig
		t.Run("index/"+c.name, c.check)
	}
}

func TestServicePolicies_EFS(t *testing.T) {
	need := `"sid": "WriteFiles", "actions": ["elasticfilesystem:ClientWrite"], "resources": ["` + fsARN + `"]`
	config := serviceConfig(t, need)
	missing := []string{"WriteFiles elasticfilesystem:ClientWrite"}
	fileSystem := func(extra string) string {
		return `{"address": "aws_efs_file_system.data", "mode": "managed", "type": "aws_efs_file_system", "name": "data",
			"change": {"actions": ["no-op"], "before": {"id": "fs-01234567", "arn": "` + fsARN + `"}, "after": {"id": "fs-01234567", "arn": "` + fsARN + `"` + extra + `}, "after_unknown": {}}}`
	}
	fsPolicy := func(ref, effect string) string {
		return `{"address": "aws_efs_file_system_policy.data", "mode": "managed", "type": "aws_efs_file_system_policy", "name": "data",
			"change": {"actions": ["create"], "after": {"file_system_id": "` + ref + `", "policy": "` + strings.ReplaceAll(svcPolicy(effect, "elasticfilesystem:ClientWrite", "*", ""), `"`, `\"`) + `"}, "after_unknown": {}}}`
	}
	for _, c := range []resourcePolicyCase{{
		name: "file system policy grants the role",
		plan: svcPlan(t, fileSystem(""), fsPolicy("fs-01234567", "Allow")),
	}, {
		// The file system sets its policy itself.
		name: "policy attribute of the file system",
		plan: svcPlan(t, fileSystem(`, "policy": "`+strings.ReplaceAll(svcPolicy("Allow", "elasticfilesystem:ClientWrite", "*", ""), `"`, `\"`)+`"`)),
	}, {
		name:       "file system policy Deny for every principal",
		plan:       svcPlan(t, fileSystem(""), fsPolicy("fs-01234567", "Deny")),
		want:       missing,
		wantStrict: missing,
	}, {
		name:       "no file system policy",
		plan:       svcPlan(t, fileSystem("")),
		want:       missing,
		wantStrict: missing,
	}, {
		name:       "policy of another file system",
		plan:       svcPlan(t, fileSystem(""), fsPolicy("fs-99999999", "Allow")),
		want:       missing,
		wantStrict: missing,
	}} {
		c.config = config
		t.Run(c.name, c.check)
	}
}
