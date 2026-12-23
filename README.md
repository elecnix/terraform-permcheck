# PermCheck

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/elecnix/terraform-permcheck)

**Pre-apply IAM policy validation for Terraform — cloud-agnostic.**

PermCheck ensures your Terraform deploy role has the permissions required
by **every resource** in the plan, **before** `terraform apply` touches a
single cloud API. It cross-references the plan's resource types against your
declared IAM policies using each cloud's native schema registry.

```
terraform plan -out=plan.tfplan
terraform show -json plan.tfplan | terraform-permcheck validate \
  --policy-file deploy_policy.json --cloud aws
```

`deploy_policy.json` is the IAM policy document of the deploy role. To check a
policy that the plan itself defines, pass `--policy-from-plan-output NAME` in
place of `--policy-file`. See [Usage](#usage) for every input mode.

If your deploy role is missing `kms:CreateGrant` for a `aws_backup_vault`, you
find out at plan time — not 3 failed deploys later.

## Motivation

Writing least-privilege IAM policies for a Terraform deploy role is tedious and
error-prone. Every new resource type needs its own set of API permissions, and
those permissions are scattered across AWS/GCP/Azure docs. PermCheck automates
the cross-reference:

1. Parses the `terraform plan -json` to extract every resource type being
   created, updated, or deleted.
2. Maps each terraform resource type to its cloud-native equivalent (e.g.,
   `aws_backup_vault` → `AWS::Backup::BackupVault`).
3. Fetches the required IAM permissions from the cloud's schema registry
   (CloudFormation Resource Schema for AWS, Resource Manager for GCP,
   Resource Provider schemas for Azure).
4. Diffs against your declared IAM policy documents.
5. Fails the pipeline if any required permission is missing.

### Provider source first, CloudFormation second

For AWS, PermCheck first looks up the SDK calls that each resource's create,
read, update and delete functions make in the terraform-provider-aws source.
The parser follows calls into helper functions, retry closures and
paginators, in any file of the service package and in other service packages.
The binary embeds the result of that parse as a table, so a run doesn't clone
or parse the provider (see [Embedded permissions table](#embedded-permissions-table)).
When a type is missing from the table, PermCheck uses the CloudFormation
schema.

The parser reads both kinds of provider resource. An `@SDKResource` binds its
functions in a `schema.Resource` literal. An `@FrameworkResource`, such as
`aws_s3_bucket_lifecycle_configuration`, implements `Create`, `Read`, `Update`
and `Delete` as methods of the type its constructor builds. For those methods,
a guard such as `!data.Policy.IsNull()` gates a call on the attribute that the
field's `tfsdk` tag gives, and `!new.X.Equal(old.X)` gates it on a change.
The else branch of `data.Policy.IsNull()` takes the same gate. PermCheck
reports a call under any other guard as required.

Sometimes the source parse comes back incomplete. A create or delete function
uses an SDK client, yet the parser finds no call that changes anything. A read
function finds no call at all. PermCheck then adds the CloudFormation
permissions for that operation to what the parse found. A function that never
touches a client, such as a delete that only logs that the resource can't be
destroyed, counts as complete.

### Unresolved resource types

PermCheck can't check a resource type that neither the embedded table nor the CloudFormation registry knows. This happens for a resource type newer than the pinned tag of the provider version the run checks, and for a Plugin Framework resource that the registry lacks. PermCheck reports each such type as unresolved, with the resources of that type, and counts it as a gap. The checked count in the summary line leaves out the resources of an unresolved type, in plan mode and in static mode. The run fails with exit code 1 and never prints `All required permissions covered`.

A data source read is reported the same way, under the type `data.` followed by the data source type, such as `data.aws_eks_cluster_auth`. No schema source fills a data source type the table lacks, because the CloudFormation registry has no data sources, so such a type stays unresolved rather than passing in silence.

An ephemeral resource is reported the same way, under the type `ephemeral.` followed by the ephemeral resource type, such as `ephemeral.aws_kms_secrets`. The CloudFormation registry has no ephemeral resources either, so an ephemeral resource type the table lacks stays unresolved rather than passing in silence.

An action is reported the same way, under the type `action.` followed by the action type, such as `action.aws_lambda_invoke`. The CloudFormation registry has no actions either, so an action type the table lacks stays unresolved rather than passing in silence. Provider 5.x has no action types, so on a root locked to 5.x every action block is reported unresolved instead of failing to resolve the table.

A `terraform query` list block is reported the same way when its type's entry has no `list` operation, under the resource type itself, such as `aws_s3_bucket_versioning`. A query never falls back to the type's `create` actions, and the CloudFormation registry fills a list operation only where its own handler lists permissions, so a type whose list the parser could not read stays unresolved rather than passing in silence. Provider 5.x has no list resources, so on a root locked to 5.x every list block is reported unresolved.

Each output format reports unresolved types:

- `text` lists them under `Unresolved resource types (N), no permission data:`, one entry per type, followed by its resources.
- `github-annotations` writes one `::warning` per type, titled `Unresolved resource type`, with the file and line of its first resource when `--terraform-root` gives locations.
- `json` lists them in a top-level `unresolved_types` array. Each entry has `resource_type`, `allowed`, and `resources`, with `resource_name`, `change`, and the file and line when known. The `missing` array keeps its old content.

To accept the gap for every unresolved type, pass `--allow-unresolved-types` or set `"allow_unresolved_types": true` in the config file. A flag, `true` or `false`, overrides the config. To accept it for one type, add an exclusion with `"permission": "*"` and a `resource` pattern that matches the type, such as `{"permission": "*", "resource": "aws_example_widget", "reason": "checked by hand"}`. A narrower permission pattern, such as `s3:*`, doesn't match an unresolved type. In both cases PermCheck still reports the type in place of the all-clear line. The summary line ends with `N resource types unresolved (allowed)` for the flag, and with `N resource types unresolved (excluded)` for an exclusion. In `json`, `unresolved_allowed` gives the sum of both counts.

PermCheck retries a registry request that fails with an HTTP 5xx, a 429 or a dropped connection, up to three attempts per key. It waits one second, then two, with jitter, and honors the `Retry-After` header of a 429 up to 30 seconds. It doesn't retry a request that hits the 30-second timeout. A lookup that still fails, or fails for another reason, stops the run with exit code 2. PermCheck can't tell whether such a type exists, so it neither checks it nor reports it as unresolved. Run the check again once the registry answers. The registry answers 403 or 404 for a type it doesn't hold, and PermCheck reads both as unresolved.

### Plan actions

PermCheck checks each managed resource change in the plan by its action:

- A replace runs a delete of the old object and a create of the new one. PermCheck checks both. The delete reads the prior state and the create reads the planned state, and the report lists each with its own change (`aws_sqs_queue.q (delete)` and `aws_sqs_queue.q (create)`). The summary counts the replaced resource once.
- A `forget` (a `removed` block with `destroy = false`) drops the object from state without an API call, so PermCheck skips it.
- A data source read (`data.aws_secretsmanager_secret_version.s`) needs the IAM actions the provider's read function makes, such as `secretsmanager:GetSecretValue`. Terraform reads a data source during the plan when its arguments are known and no dependency has a pending change, and the plan then lists it in `prior_state`. When an argument is known only after apply, or a `depends_on` names a resource with a pending change, Terraform defers the read to the apply and lists it in `resource_changes` with mode `data`. PermCheck checks both, and reports the finding as `data.aws_secretsmanager_secret_version.s (read)`, with `"resource_type": "data.aws_secretsmanager_secret_version"` and `"change": "read"` in `json`. A data source read is the type's own work, so an action the rules class as data-plane on a resource, such as `s3:GetObject` for `data.aws_s3_object`, is required on a data source read. In static HCL mode PermCheck checks a `data` block the same way, with its type as `data.` followed by the data source type. A data source type the table lacks is reported as an unresolved type (see [Unresolved resource types](#unresolved-resource-types)).
- An ephemeral resource (`ephemeral "aws_kms_secrets" "s"`) needs the IAM actions the provider's `Open` method makes, such as `kms:Decrypt`, and the actions its `Renew` and `Close` methods make where the type implements them itself. Terraform's plan JSON lists no ephemeral resource: it appears neither in `resource_changes` nor in the configuration section, and the plan holds not even the word (see `internal/plan/testdata/ephemeral_capture`). Plan mode therefore checks no ephemeral block, and the stderr of its text report ends with a note that says so and names static HCL mode. Static HCL mode checks each `ephemeral` block, reporting `ephemeral.aws_kms_secrets.s (open)` with `"resource_type": "ephemeral.aws_kms_secrets"` and `"change": "open"` in `json`. An ephemeral open is the type's own work, so an action the rules class as data-plane on a resource, such as `kms:Decrypt` or `secretsmanager:GetSecretValue`, is required on it. A block gated to zero by `count` or `for_each` is listed as skipped, as a resource block is. An ephemeral resource type the table lacks is reported as an unresolved type.
- An action (`action "aws_lambda_invoke" "x"`) needs the IAM actions the provider's `Invoke` method makes, such as `lambda:InvokeFunction`, and the polling reads its wait makes, such as `dynamodb:DescribeBackup`. Terraform runs an action during apply when a resource's `lifecycle` `action_trigger` names it, or from the command line with `terraform plan -invoke` or `terraform apply -invoke`. Its plan lists each action it will invoke in `action_invocations`, with the `lifecycle_action_trigger` or `invoke_action_trigger` that runs it, and one it defers to the apply in `deferred_action_invocations` (see `internal/plan/testdata/action_capture`). PermCheck checks each listed invocation and reports it as `action.aws_lambda_invoke.x (invoke)`, with `"resource_type": "action.aws_lambda_invoke"` and `"change": "invoke"` in `json`. An action's invoke is the type's own work, so an action the rules class as data-plane on a resource, such as `lambda:InvokeFunction`, `sns:Publish`, `events:PutEvents` or `ses:SendEmail`, is required on it. An action block that no trigger invokes is not in `action_invocations`, because applying the plan runs none of its calls, so plan mode checks it not at all; static HCL mode covers it as follows. Static HCL mode checks each `action` block whose module holds a live resource whose `lifecycle` `action_trigger` names it, reporting `action.aws_lambda_invoke.x (invoke)`. A block gated to zero by `count` or `for_each` is listed as skipped, as a resource block is, and so is an action block that no live resource's `action_trigger` in its module invokes: applying that configuration runs no action, and the reason names `terraform plan -invoke` and `terraform apply -invoke` as the ways it can still run. Terraform validates an action block without a trigger, so the configuration is legal; the action simply runs only when invoked by name. An action type the table lacks is reported as an unresolved type (see [Unresolved resource types](#unresolved-resource-types)).
- A no-op doesn't need a permission. PermCheck keeps its values so that a change referencing it can derive its target ARN.
- An import (a resource change with `change.importing`) needs the type's `read` actions, because the import function reads the object and the provider refreshes it, and the `import` actions where the permissions table records what the import function itself calls. Terraform lists an import as a no-op or beside an update or replace, and PermCheck reports the import on its own (`aws_iam_access_key.ci (import)`). The summary counts the resource once.
- A delete runs for a resource whose block is gone from the configuration. A plan lists that delete, and PermCheck checks it. Static HCL mode reads only the blocks the configuration declares, so it can't see that delete. Check a change that removes a resource with a plan.
- In static HCL mode PermCheck checks the delete of each block whose delete needs a call that its create doesn't already need on the same path. The create of an `aws_iam_role` calls `iam:DeleteRole` and `iam:ListInstanceProfilesForRole` only to clean up a failed inline policy, and ignores their errors there. Its delete always calls both, so static mode checks the delete and reports them.
- In static HCL mode an `import` block is checked as an import of the type its `to` address names, with the same read and import actions a planned import needs.

Each finding gives the full resource address, with its module and its `count` or `for_each` index: `module.prod.aws_sqs_queue.q[0] (delete)`. In `json` the module is in `module_address`, absent for the root module.

### Terraform query

`terraform query` reads `list` blocks from `.tfquery.hcl` files and asks the provider to list the existing resources of one type, so that a user can import them. It writes no plan, so plan mode never sees a `list` block. Static HCL mode reads the `.tfquery.hcl` files under `--terraform-root` beside the `.tf` files, and a root with no `.tfquery.hcl` file behaves exactly as it does without this.

A `list` block names one resource type and one label, as in `list "aws_flow_log" "logs" { provider = aws }`. It needs the type's `list` actions, the calls the provider's list resource makes, such as `ec2:DescribeFlowLogs`. When the block sets `include_resource = true`, the provider returns the full resource of each result, so the block also needs the type's `read` actions, such as `ses:GetIngressPoint` for `aws_mailmanager_ingress_point`; a value the files do not settle, such as a variable, counts as `true`. PermCheck reports the finding as `aws_flow_log.logs (list)`, with `"resource_type": "aws_flow_log"`, `"resource_name": "logs"` and `"change": "list"` in `json`, and the file and line of the `.tfquery.hcl` file in the location fields. A list is the block's own work, so an action the rules class as data-plane on a resource stays required on it, and a list never falls back to the type's `create` actions. A block gated to zero by `count` or `for_each` is listed as skipped, as a resource block is.

A list block of a type whose entry has no `list` operation is reported as an unresolved type (see [Unresolved resource types](#unresolved-resource-types)). A config exclusion can name a list finding by the resource type and `"operations": ["list"]`.

### Resources an input gates to zero

A module often creates a group of resources only when its caller passes an
input. A shared module, for example, may declare an optional `reader_role`
object whose default is `null`, and gate a trust policy document, an
`aws_iam_role` and an `aws_iam_role_policy` on it:

```hcl
variable "reader_role" {
  type    = object({ name = string })
  default = null
}

resource "aws_iam_role" "reader" {
  count = var.reader_role == null ? 0 : 1
  name  = var.reader_role.name
}
```

An environment that omits the input creates none of those resources, so the
deploy role needs none of the actions that would create them. Static HCL mode
works that out. It follows the local `source` of every module call, binds the
variables of the called module from the arguments of the call, and evaluates
`count` and `for_each` for every call that reaches the module. A block whose
gate is zero for every call creates no instance, so the check skips it, and
the report says why, naming the call and the input that decided it.

An action block gated to zero by `count` or `for_each` is skipped the same way,
and so is an action block that no live resource's `lifecycle` `action_trigger`
in its module invokes: applying that configuration runs no action, though
`terraform plan -invoke` and `terraform apply -invoke` can still run it.

The report lists each skipped block in every format. The text report names the
file, the line and the reason:

```
Skipped, no instance is created (1):
  aws_iam_role.reader [modules/reader/main.tf:6]
    reason: count = var.reader_role == null ? 0 : 1 is 0 for module "reader" (envs/app/main.tf:1), which passes no reader_role, so it takes the default null
```

The json report carries the same facts in `skipped`, and the
github-annotations report writes one notice per block.

A run over a tree that holds several environments keeps a block as soon as one
call creates it. The evaluator reads literals, comparisons, the conditional
operator, `length`, `tolist`, `toset`, `tomap`, `concat`, `coalesce`, `try`,
`can`, and the variables and locals they read. Anything else, such as a
resource attribute or a value the provider computes, is unknown, and a block
with an unknown gate stays checked, because the configuration does not rule it
out. A variable of the root module is unknown too: `-var`, a tfvars file and
`TF_VAR` can set it, and none of them is in the tree.

A module call that is itself gated by `count = 0` or an empty `for_each`
creates no instance of its module, so nothing inside that module is checked.
Static mode follows a local module source that sits outside `--terraform-root`,
and leaves a source that names no directory in the tree, such as a registry
module, alone.

### Resources created outside the principal

A root can declare a resource that its principal never creates, such as a
secret an operator applies once by hand. The principal may still read it, and
its policy may deliberately withhold the write so a pipeline cannot overwrite
a live credential. Static HCL mode has no state, so it reports the actions the
resource's create needs as missing, and the only way to pass the run is one
hand-written exclusion per action.

`out_of_band` names the resource once, with the reason:

```json
{
  "out_of_band": [
    {
      "resource": "aws_secretsmanager_secret.handoff",
      "reason": "An operator apply creates this secret; the principal's policy grants no Secrets Manager write."
    }
  ]
}
```

A matching create finding moves out of `missing` and into `out_of_band`, with
the declaration's reason, and does not fail the run. The report lists each one
in every format, and the github-annotations report writes one notice per
finding, so a reader still sees what the check left out and why. `resource`
matches a resource type in every module, or a type and name with its module,
with the same glob rules as an exclusion's `resource`; an address with a
`count` or `for_each` index matches after the index is stripped. A declaration
covers creates only: a planned update or delete of the resource stays a
finding, because the declaration says the principal never creates it, not that
it never changes it.

Plan mode ignores `out_of_band`. A plan shows when the resource does not exist
yet, so a create it lists is real, and the declaration would hide a genuine
gap.

### Conditional & side-effect permissions

Some permissions are only needed when a particular attribute is set. The AWS
provider, for example, makes an extra `kms:TagResource` call when an
`aws_kms_key` declares a `tags` block — a side effect that isn't part of the
primary `kms:CreateKey` action. PermCheck reads the planned attribute values
and only requires such permissions when their gating attribute is actually
present, so you neither miss them (when tags are set) nor get false positives
(when they aren't). An attribute computed at apply time (known after apply),
such as `parent_id = aws_organizations_organizational_unit.ou.id`, counts as set
when the configuration writes it. The check applies to a top-level attribute and
to one inside a nested block. The provider reads a value for it at apply time,
so PermCheck still requires the permission. An attribute the configuration leaves out
is unknown only because the provider computes it, so it counts as unset.
`tags_all` never counts, because it reads as unknown on every taggable resource.
The `policy` format includes a conditional action, since a plan cannot prove the
condition is false (see [Printing the policy a run needs](#printing-the-policy-a-run-needs)).

In static HCL mode PermCheck checks each resource block with the attributes
that block writes, and checks each `data` block for the actions the data
source's read needs. When one of two `aws_api_gateway_rest_api` blocks sets
`body`, PermCheck reports the permission that depends on `body` for that block.

Some actions configure a feature that most resources don't use, such as the
bucket policy, website or CORS rules of an `aws_s3_bucket`. PermCheck classes
them `[optional]`, and the default filter drops them. When the plan sets the
attribute that gates such a call, the apply makes the call, so PermCheck
reports it as required, tagged `[conditional: <attr>]`. An `aws_s3_bucket` with
a `policy` needs `s3:PutBucketPolicy` unless the plan also has an
`aws_s3_bucket_policy`, which then takes the action over. An update that
removes the `policy` needs `s3:DeleteBucketPolicy` instead. In static HCL mode an
attribute written in the block counts as set. A block that writes no attribute
leaves the feature optional. The provider tags a bucket only when it has tags,
so `s3:PutBucketTagging` is required when `tags` or `tags_all` is set.

### Permissions gated on a change

Other permissions are only needed when an attribute **changes**. The provider
calls `iam:PutRolePermissionsBoundary` for an `aws_iam_role` only when
`permissions_boundary` changes, and calls `iam:DeleteRolePermissionsBoundary`
only when a set boundary is removed. A plan that updates `assume_role_policy`
alone needs neither call.

In plan mode PermCheck compares the prior value of the attribute with the
planned value and requires the permission only when the two differ. An
attribute computed at apply time counts as changed, because the provider
applies a diff for it. Static HCL mode has no prior state, so it reports those
permissions; `--only-required` suppresses them.

Each branch of an `if` takes the gate that its own outcome implies. The else
branch of `if _, ok := d.GetOk("snapshot_identifier"); ok` runs when the
attribute is not set, so it has no gate: a plain `aws_rds_cluster` still needs
`rds:CreateDBCluster`. The else branch of a negated guard, such as
`if !d.HasChange("x")`, runs only when `x` changes, so it takes that gate. A
guard on several attributes, such as `d.HasChanges("a", "b")` or
`nameOk || arnOk`, requires the permission when any one of them holds.

A guard that compares the attribute's value rather than its presence — a set
that must be non-empty, say — reads a value the provider's own default already
fills. Deleting an `aws_secretsmanager_secret_version` whose `version_stages`
was never written still shows `["AWSCURRENT"]` in the prior state, and the
provider skips `UpdateSecretVersionStage` for that label, so presence alone
reported a permission the apply never needs. For those guards PermCheck reads
the plan's configuration section instead: an attribute the configuration does
not write is one holding a default, and the call does not run. With no
configuration to read — static HCL mode — both kinds of guard fall back to
presence and the permission is reported.

Some calls can fail without failing the apply. The provider discards their
error (`out, _ := conn.GetX(...)`, `if v, err := f(); err == nil`), swallows it
(`if err != nil { return sseList }`), or makes the call only to clean up after
an earlier call failed (`if err != nil { deleteRole(...); return err }`). The
`aws_dynamodb_table` read, for example, looks up the account's default
DynamoDB KMS key and keeps its state as it is when the lookup fails. PermCheck
reports these calls as `[optional]`, so the default filter drops them and
`--no-filter` shows them.

### Calls that need an earlier call's result

A few calls only run when an earlier call returned a non-empty list. The
provider lists a role's instance profiles, then loops over the result, so it
makes `RemoveRoleFromInstanceProfile` only when the loop body runs. A plan
cannot show a runtime list, so no plan attribute describes that condition.

PermCheck leaves these calls out of the generated table by hand, in
`schemaCorrections` in `internal/provideraws/source.go`, and adds the permission
back when the plan holds evidence: a co-deleted `aws_iam_instance_profile` that
references the role. `docs/runtime-empty-gates.md` records the pattern, the
provider sites that share it, and why a new gate kind would not fix it.

### API Gateway actions by HTTP verb

API Gateway checks the HTTP verb of each call, under the `apigateway` prefix,
for both the v1 (REST) and v2 (HTTP and WebSocket) APIs. IAM has no
`apigatewayv2` prefix. PermCheck reports `apigateway:POST` for
`CreateDomainName`, `apigateway:GET` for `GetApiMapping`, `apigateway:PATCH`
for an update and `apigateway:DELETE` for a delete. Tagging follows the route
of each API: v1 `TagResource` is `apigateway:PUT`, v2 `TagResource` is
`apigateway:POST`, and `UntagResource` is `apigateway:DELETE`. PermCheck
matches the verb only. It does not check the path-style resource ARN, such as
`arn:aws:apigateway:us-east-1::/domainnames/*`.

### Cross-service callback permissions

Some AWS APIs require an IAM action from a *different* service than the one the
Terraform provider calls. `aws_wafv2_web_acl_association` calls
`wafv2:AssociateWebACL`, but AWS WAFv2 then calls into the target service to
attach the ACL — so associating a Web ACL with an **ALB** additionally requires
`elasticloadbalancing:SetWebACL`, an **API Gateway stage** requires
`apigateway:SetWebACL`, an **AppSync API** requires `appsync:SetWebACL`, a
**Cognito user pool** requires `cognito-idp:AssociateWebACL`, an **App Runner
service** requires `apprunner:AssociateWebAcl`, and a **Verified Access
instance** requires `ec2:AssociateVerifiedAccessInstanceWebAcl`. These callbacks are invisible to both the CloudFormation schema and the
provider source, so PermCheck adds them explicitly:

- When the target's `resource_arn` is a known ARN, only the callback for that
  ARN's service is required.
- When terraform computes `resource_arn` at apply time from a reference such
  as `aws_lb.web.arn`, PermCheck reads the target's service from the
  referenced type. It accepts `aws_lb`, `aws_alb`, `aws_api_gateway_stage`,
  `aws_appsync_graphql_api`, `aws_cognito_user_pool`, `aws_apprunner_service`
  and `aws_verifiedaccess_instance`, as resources or data sources. It then
  requires only the callback for that service.
- When the reference does not tell the type (a variable or a module output,
  say) or you're in static HCL mode, PermCheck can't tell which target
  applies. It over-approximates and reports every candidate callback tagged
  `[conditional: resource_arn]`. Use `--only-required` to suppress that
  over-approximation.

### Dependent actions

AWS authorizes a few actions only when the caller also holds a second action.
`backup:ListRecoveryPointsByResource` fails with an "Insufficient privileges"
error unless the caller also holds `backup:ListRecoveryPointsByBackupVault`,
even with the first action granted on `*`. The Service Authorization Reference
calls these pairs "dependent actions", but neither its machine-readable form
nor its HTML pages list them, so PermCheck keeps a hand-curated table in
`internal/iam/dependent.go`. Each row cites its evidence.

Wherever PermCheck requires an action, from a resource type or from a declared
need, it also requires that action's dependent actions, under the same gate and
class. The finding names the action it depends on (`required with <action>` in
the text and annotation formats, `depends_on` in JSON). The dependency acts on
a resource the plan does not name, so it follows the rules of an action with an
unknown target: a grant limited to some resources covers it, or is unverified
under `--strict-resources`.

### Resource-scoped grants

Some IAM grants are scoped to a specific resource ARN rather than the whole
service. A policy that grants `secretsmanager:PutSecretValue` on one secret's
ARN does **not** authorize putting a version on a different secret — yet a
pure action-name check reports it covered, and the apply fails with
`AccessDeniedException`. When the target resource's ARN is derivable from the
plan, PermCheck checks the grant's `Resource` patterns against that ARN
rather than only the action name:

- `aws_secretsmanager_secret_version` derives its target from the referenced
  secret's configured `name` (or a literal ARN `secret_id`).
- `aws_secretsmanager_secret` derives its own ARN from its `name`.
- `aws_sqs_queue` derives its own ARN from its `name`.
- `aws_iam_role` derives its own ARN, `role/<path><name>`, from its `name`
  and `path`. With no known `path`, the role can sit at the root or under any
  path. IAM authorizes `iam:RemoveRoleFromInstanceProfile`, which a role
  delete calls for each instance profile, on the instance profile, so the
  action name alone decides that one.
- `aws_cloudwatch_log_group` derives its own ARN from its `name`, in both the
  `log-group:<name>` and `log-group:<name>:*` forms that policies grant.
- `aws_cloudwatch_log_stream` derives its group's ARN from `log_group_name`
  (a known value, or a reference to an `aws_cloudwatch_log_group` with a known
  `name`), plus the stream's own `log-stream:<name>` ARN.
- `iam:PassRole` is required for resources that hand a role to a service
  (`aws_lambda_function`, `aws_sfn_state_machine`, `aws_codebuild_project`,
  `aws_ecs_task_definition`, `aws_cloudwatch_event_target`,
  `aws_apigatewayv2_integration`, `aws_scheduler_schedule`, `aws_pipes_pipe`,
  `aws_glue_job`, `aws_cloudtrail`, `aws_flow_log`, `aws_eks_cluster`,
  `aws_api_gateway_integration`, `aws_cloudwatch_event_rule`,
  `aws_sagemaker_notebook_instance`, `aws_batch_compute_environment`). The role comes from a literal ARN in the
  `role` or `role_arn` attribute, or from a reference to an `aws_iam_role`
  with a known `name`. When the plan shows that the attribute is set but not
  which role it holds, a policy with no `iam:PassRole` grant at all is
  reported missing.
  A grant whose `iam:PassedToService` condition names another service doesn't
  cover the resource: each type is checked against the principal that receives
  the role (`lambda.amazonaws.com` for `aws_lambda_function`,
  `events.amazonaws.com` for `aws_cloudwatch_event_target`, and so on). That
  holds for the condition operators PermCheck evaluates (`ArnEquals`,
  `ArnLike`, `StringEquals`, `StringLike`). An operator it does not model — a
  `ForAnyValue:` or `ForAllValues:` prefix, say — is still a grant under the
  default verdict, so a wrong-service condition written that way reads as
  coverage; see [Policy evaluation](#policy-evaluation).
- `iam:CreateServiceLinkedRole` is required when a create makes the service
  build its service-linked role on first use (`aws_apigatewayv2_domain_name`,
  `aws_inspector2_enabler`, `aws_cloudwatch_event_connection`, `aws_ecs_cluster`,
  `aws_autoscaling_group`, `aws_lb`, `aws_db_instance`, `aws_rds_cluster`,
  `aws_eks_cluster`). The target is the role path
  `role/aws-service-role/<service principal>/*`. AWS creates the role only
  when the account has none, so a policy without the grant can pass for a long
  time and fail on the first apply in a fresh account.
- `inspector2:ListAccountPermissions` is required for an
  `aws_ecr_registry_scanning_configuration` whose `scan_type` is `ENHANCED`,
  because enhanced scanning is Inspector scanning and AWS checks the action on
  the caller. `BASIC` needs no Inspector action, and neither does a delete. A
  `scan_type` the plan cannot show stays required.
- The CloudWatch Logs delivery actions `logs:CreateLogDelivery`,
  `GetLogDelivery`, `UpdateLogDelivery`, `DeleteLogDelivery`,
  `ListLogDeliveries`, `PutResourcePolicy` and `DescribeResourcePolicies` are
  required for an `aws_apigatewayv2_stage` that sets `access_log_settings`,
  because API Gateway sets up the log delivery on the caller's behalf. A create
  needs them when the stage sets the block, and an update when it sets the
  block and changes it. IAM authorizes these actions on `"*"`, so only a grant
  on every resource covers them, and a grant on the log group's ARN does not.
- `secretsmanager:` actions are required on the secret a service creates for a
  resource. An `aws_cloudwatch_event_connection` makes EventBridge create
  `events!connection/<name>/<id>`: a create needs `CreateSecret`,
  `GetSecretValue` and `PutSecretValue`, and an update adds `UpdateSecret`.
  A grant on `events!connection/*` covers it.
- PermCheck checks cross-service callbacks, such as
  `elasticloadbalancing:SetWebACL`, against the `resource_arn` of
  `aws_wafv2_web_acl_association`. The target is a literal ARN, or the
  referenced resource's ARN: its known `arn`, the `name` of an `aws_lb`, or
  the `rest_api_id` and `stage_name` of an `aws_api_gateway_stage`.
- A delete of an `aws_lambda_event_source_mapping` needs
  `lambda:GetEventSourceMapping` on `Resource: "*"`. After the delete call,
  the provider polls `GetEventSourceMapping` until Lambda reports the mapping
  gone, and IAM then authorizes the poll on `"*"`. A grant on
  `event-source-mapping:*` ARNs leaves the apply failing after AWS has already
  deleted the mapping, so PermCheck reports the action missing and lists the
  scoped grant.

A grant whose `Resource` provably cannot apply to the target is reported
missing (e.g. `PutSecretValue` on `example-b` with a grant on `example-a-*`).
Where the target ARN is unknown — the value is computed at apply time with no
reference to a managed resource, or you're in static HCL mode — PermCheck
falls back to today's action-only match rather than risk a false positive.

Resource types without a rule above get an action-name check only. For
example, a policy that grants `lambda:*` on one function still passes for a
different function, and the apply then fails with `AccessDenied`. A passing
report is a lower bound for those cases.

### Strict resource scope

Pass `--strict-resources` to stop counting those unchecked grants as coverage.
With it, PermCheck reports an action as unverified when both hold:

- PermCheck can't derive the target ARN from the plan. The resource type has
  no rule above, or its rule can't build the ARN because terraform computes a
  value at apply time.
- Every `Allow` statement that grants the action limits it to some resources.
  A `Resource` list without `"*"` or `"arn:*"` limits it, and so does any
  `NotResource` list.

A grant on `"*"` still covers the action. So does a grant checked against a
derived ARN. The same rule applies to `iam:PassRole` when the role ARN is
unknown, and to cross-service callbacks when `resource_arn` is unknown.

A grant the tool cannot check because of its `Condition` is unverified for
the same reason. PermCheck evaluates the condition keys the plan can supply
(see [Policy evaluation](#policy-evaluation)); when a condition names a key
the plan does not supply, or an operator PermCheck does not model, the grant
may or may not apply, so `--strict-resources` reports it unverified with the
tag `[unverified: condition]`.

Unverified findings count as gaps: they fail the run unless you pass
`--exit-zero`, and config exclusions apply to them. Each output format tags
them:

- `text` lists them under their own heading, `Unverified IAM permissions`,
  with the tag `[unverified: resource scope]` or `[unverified: condition]` on
  each action, and the summary line names the reasons it found.
- `github-annotations` writes a `::warning` titled `Unverified IAM permission`
  with the same tag.
- `json` sets `"unverified": "resource_scope"` or `"unverified": "condition"`
  on each entry in `missing`.

Static HCL mode reads `.tf` files and has no ARNs at all. With
`--strict-resources`, every action that the policy grants only on some
resources gets the unverified tag there.

You can also turn the check on in the config file with
`"strict_resources": true`. A `--strict-resources` or
`--strict-resources=false` flag overrides the config.

### Policy evaluation

PermCheck reads the policy documents a run names: one or more identity
policies, each from its own file, and an optional permissions boundary. The
identity policies combine as several policies attached to one role do in
AWS: an `Allow` in any of them grants, and an explicit `Deny` in any of them
overrides every `Allow`
([policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
PermCheck merges them into one document and checks every action against it.
A permissions boundary grants nothing by itself and limits each grant to what
it allows (see [Permissions boundaries](#permissions-boundaries)).

`Statement` may be one object or an array. `Action`, `NotAction`, `Resource` and `NotResource` may each be a
string or a list. `Effect` must be `Allow` or `Deny`, spelled with that case.
AWS rejects any other value, and so does PermCheck.

Action patterns accept `*` and `?` anywhere, so `secretsmanager:*SecretValue`
grants `secretsmanager:PutSecretValue`. Action names match without regard to
case, as in IAM. Resource ARNs match with case.

A `Deny` that matches the action overrides any `Allow`, but only when it
provably applies:

- The `Deny` has no `Condition`. A conditional `Deny` might never apply, so
  PermCheck never reports one, even when the condition names a value the
  plan shows.
- The `Deny` covers the whole target. When PermCheck doesn't know the target
  ARN, only a `Resource` that matches every ARN counts, such as `"*"`,
  `"arn:*"` or `"arn:aws:*"`. When it knows the target, a `Resource`
  pattern must contain the target pattern, or no `NotResource` pattern may
  overlap it. A `Deny` on one region or account doesn't count against a target
  that could be in any region or account.
- The plan doesn't show the partition. PermCheck takes the policy to be
  written for the partition it deploys to, so a `Deny` on
  `arn:aws:sqs:*:*:*` covers every queue in the plan. For an action that
  takes no resource, AWS matches the `Deny` against `"*"`, which an `arn:`
  pattern doesn't match. PermCheck can't tell those actions apart, so it may
  report such an action as missing.

An `Allow` with a `Condition` is a grant, but PermCheck checks the condition
when the plan shows the value it names. The clearest case is
`lambda:CreateEventSourceMapping`: IAM authorizes it on `Resource: "*"`, so
a least-privilege policy scopes it with the `lambda:FunctionArn` condition
key. The plan shows that value — it is the mapping's `function_name` — so
PermCheck compares the two. An `ArnLike` or `StringEquals` that cannot match
the planned function means the grant does not apply, and the action is
reported missing.

PermCheck models the `ArnEquals`, `ArnLike`, `StringEquals` and `StringLike`
operators. `ArnEquals` and `ArnLike` compare the six colon-delimited
components of an ARN one by one, and `StringEquals` compares the whole
string, so those can show that a condition cannot match. `StringLike` allows
a wildcard anywhere, and no test can show two wildcard patterns are
disjoint, so it never proves a mismatch. Every other operator — `Bool`,
`NumericEquals`, `DateEquals`, the `...IfExists` variants and the
`ForAnyValue:` and `ForAllValues:` prefixes — is one PermCheck does not
model.

A condition PermCheck cannot evaluate is still a grant, so the default
output does not change for policies that were not provably wrong. With
`--strict-resources` it is unverified instead. The same goes for a condition
on a key the plan does not supply, and for a value the plan does not show:
terraform's `function_name` may hold a bare function name rather than an
ARN, and a value computed at apply time is absent from the plan.

`NotAction` grants or
denies every action outside its list. A `NotResource` grant covers any target
outside its list, and doesn't cover a target that a listed pattern contains.

The check of the plan's resources against the `--policy-*` document applies
the permissions boundary that `--boundary-file` names, when there is one, and
leaves out resource-based policies, service control policies, resource
control policies, session policies and VPC endpoint policies. The needs of a
mapped role or user read the permissions boundary and the resource policies
that the plan attaches to its role instead of the `--boundary-file`, and
they count each limit kind as allowing unless the config supplies it (see
[Limit policies from the config](#limit-policies-from-the-config)).

### Excluding known false positives

Some reported gaps are correct but unactionable — a least-privilege deploy role
may intentionally lack a permission for a resource it never manages (e.g. a role
scoped to application resources that can't touch a separate audit/CloudTrail
module's S3 buckets). Those findings are noise. PermCheck reads an exclusion
list from a config file (`permcheck.json`, auto-discovered in the working
directory, or pointed at with `--config`):

```json
{
  "exclude": [
    {
      "permission": "s3:DeleteBucketPublicAccessBlock",
      "reason": "CloudTrail bucket lifecycle managed by a separate audit role"
    },
    {
      "permission": "secretsmanager:UpdateSecretVersionStage",
      "resource": "aws_secretsmanager_secret.forwarder",
      "reason": "Forwarder key version stages managed out-of-band"
    },
    {
      "permission": "s3:DeleteBucketEncryption",
      "resource": "aws_s3_bucket_server_side_encryption_configuration.*",
      "operations": ["delete"],
      "reason": "Buckets under object lock must never lose their encryption config"
    }
  ]
}
```

The `policy` format leaves out an action an exclusion matches, since an
exclusion says the provider does not need it.

- **`permission`** (required) — the IAM action to suppress. Supports glob
  patterns, e.g. `s3:*`.
- **`resource`** (optional) — scopes the exclusion to matching terraform
  resources. Supports globs like `aws_secretsmanager_*`. Omit to apply the
  exclusion to every resource. PermCheck matches a pattern against:
  - the resource type (`aws_secretsmanager_secret`), which matches the type in
    every module.
  - the address with its module, as terraform prints it. A pattern without a
    module matches the root module only: `aws_sqs_queue.q` and
    `aws_sqs_queue.*` leave `module.prod.aws_sqs_queue.q` reported. Write
    `module.prod.aws_sqs_queue.q` for one module, `module.*.aws_sqs_queue.q`
    for every module, or `*aws_sqs_queue.q` for the root and every module.
  - the address without `count` and `for_each` keys, so `aws_s3_bucket.logs`
    matches `aws_s3_bucket.logs[0]` and `module.app.aws_s3_bucket.logs`
    matches `module.app["eu"].aws_s3_bucket.logs`.
  - a data source by its type or address, such as
    `data.aws_secretsmanager_secret_version` or
    `data.aws_secretsmanager_secret_version.s`, which leaves a resource of
    the same name unmatched.
  - an ephemeral resource by its type or address, such as
    `ephemeral.aws_secretsmanager_secret_version` or
    `ephemeral.aws_secretsmanager_secret_version.s`, which leaves a resource
    or data source of the same name unmatched.
  - for a declared need, `needs.<sid>`. A run without `--principal` checks
    the needs of every mapped principal, and two of them may use the same
    sid. `needs.<sid>` matches that sid for each principal. The need of a
    mapped principal also matches `needs.<label>.<sid>`, so
    `needs.deploy.Read` hides the `Read` need of `deploy` and keeps the `Read`
    need of `task`.
- **`operations`** (optional) — limits the exclusion to the named terraform
  operations: `create`, `update`, `delete`, `read`, `import`, `open`, `invoke`
  or `list`. `open` is the operation of an ephemeral resource, `invoke` of an
  action and `list` of a `terraform query` list block. Omit to apply the
  exclusion to every operation.
- **`reason`** (optional) — a note kept for the audit trail.

The config file also accepts `"strict_resources": true` at the top level. It
turns on `--strict-resources`, described in
[Strict resource scope](#strict-resource-scope). Likewise,
`"allow_unresolved_types": true` turns on `--allow-unresolved-types`, described
in [Unresolved resource types](#unresolved-resource-types). And
`"aws_provider_version": "5"` sets `--aws-provider-version`, described in
[Which provider version a run checks](#which-provider-version-a-run-checks).

`"policy_files"` lists the identity policy documents the plan check reads,
one per attached policy, and `"boundary_file"` names the permissions boundary
that limits them (see [Usage](#usage) and
[Permissions boundaries](#permissions-boundaries)):

```json
{
  "policy_files": ["deploy_core.json", "deploy_backup.json"],
  "boundary_file": "deploy_boundary.json"
}
```

A path resolves from the working directory. A flag overrides the config key
it matches: any `--policy-file` flag replaces the whole `policy_files` list,
and `--boundary-file` replaces `boundary_file`.

`operations` lets you suppress a permission for one operation only, so a role
that must never delete a resource still gets checked on create and update. An
unknown operation name is a config error, so a typo fails the run instead of
silently excluding nothing.

Excluded permissions are dropped from the gap report and no longer fail the run,
but the suppression is **not** silent by default — pass `--show-excluded` to
list what was suppressed (and why) so reviewers can audit it. In `--format json`
the suppressed entries appear under an `excluded` array; in `github-annotations`
mode they surface as `::notice::` lines.

### Permissions a principal needs beyond terraform

Terraform resources do not show every permission a role needs. A CI workflow
may call `aws ecr describe-images` before it deploys. An application may read a
secret when it starts. Declare these permissions in the `needs` list of the
config file, and PermCheck checks them against the same policy as the plan:

```json
{
  "needs": [
    {
      "sid": "EcrAuth",
      "actions": ["ecr:GetAuthorizationToken"],
      "resources": ["*"],
      "reason": "docker login in the deploy workflow"
    },
    {
      "sid": "EcrImageVerification",
      "principal": "deploy",
      "actions": ["ecr:DescribeImages"],
      "resources": ["arn:aws:ecr:us-east-1:123456789012:repository/my-app"],
      "reason": "CI verifies images before deploy"
    },
    {
      "sid": "FetchSecrets",
      "principal": "task",
      "actions": ["secretsmanager:GetSecretValue"],
      "resources": ["arn:aws:secretsmanager:us-east-1:123456789012:secret:my-app-*"]
    }
  ]
}
```

- **`sid`** (required) names the need in the report. Needs that run together
  must have different sids. A need without a principal runs on every run, so
  no other need may reuse its sid. Needs under two different principals may
  share a sid.
- **`actions`** (required) lists the IAM actions, each a single
  `service:Action` name without wildcards.
- **`resources`** (optional) lists the ARNs or ARN patterns the actions act
  on. The policy must cover each one. PermCheck uses the same resource-scoped
  check as for plan resources, so a Deny on the resource counts. `"*"` means
  the policy must grant the action on every resource, so a grant limited to
  some resources is a gap even without `--strict-resources`, with or without
  a condition. A grant on every resource whose condition PermCheck cannot
  evaluate counts as covered, as for a plan resource, and
  `--strict-resources` reports it unverified. Without `resources`, any
  grant of the action counts, as for a resource whose ARN the plan does not
  show. `--strict-resources` then reports a grant limited to some resources as
  unverified.
- **`principal`** (optional) is a label for the role or user the need belongs
  to. A need without a principal applies on every run. The `--policy-*`
  document is the policy of one principal, so a need with a label outside the
  `principals` map applies only when `--principal` selects it. An unknown
  `--principal` value is an error. When the `principals` map of the config
  gives the label a role or a user, the need is a mapped need. PermCheck
  checks it against that role's or user's policies in the plan, and a run
  without `--principal` checks it too (see
  [Needs of a role or user in the plan](#needs-of-a-role-or-user-in-the-plan)).
- **`reason`** (optional) is a note for reviewers. PermCheck shows it with
  every finding the need produces: in the `text` and `github-annotations`
  formats it follows the need in parentheses, and in `json` it is the
  `reason` key of the finding. It is the reason the need wanted the action,
  not the reason an exclusion suppressed the gap: an exclusion's own reason
  is labelled "Excluded (per config)" in the report.

With the config above, check the deploy role and the task role in two runs:

```bash
terraform-permcheck validate --plan-file plan.json --cloud aws \
  --policy-from-plan-output deploy_policy_json --principal deploy
terraform-permcheck validate --plan-file plan.json --cloud aws \
  --policy-from-plan-output task_policy_json --principal task
```

A missing need is reported like any other gap, with the need as its source
and its reason in parentheses:

```
::warning title=Missing IAM permission::ecr:DescribeImages needed by: needs "EcrImageVerification" on arn:aws:ecr:us-east-1:123456789012:repository/my-app (CI verifies images before deploy)
```

When the policy grants the action, but only on resources that do not cover the
need's resource, the finding says so and lists the resources the policy grants
the action on, sorted. A need on `"*"` that meets a narrow grant is the usual
case: the fix is to narrow the need to that resource.

```
  iam:CreateServiceLinkedRole [required]
    → needs "SecurityHubAccount" on * (enable Security Hub)
      granted only on arn:aws:iam::*:role/aws-service-role/securityhubv2.amazonaws.com/AWSServiceRoleForSecurityHubV2
```

The `github-annotations` format appends `; granted only on <resources>` to the
need, and `json` adds a `granted_on` list to the finding. A plan resource whose
ARN the grant does not cover gets the same detail. An action the policy does not
grant at all keeps the plain message, with no `granted_on`.

In `--format json`, the finding carries `need` and `need_resource` in place of
`resource_type`, `resource_name` and `change`, plus the need's `reason`. A
missing need fails the run unless `--exit-zero` is set. An exclusion can
suppress it: its `permission` matches the action, and its `resource` matches
`needs.<sid>`. For the need of a mapped principal, it also matches
`needs.<label>.<sid>` (see
[Excluding known false positives](#excluding-known-false-positives)).

Without a `principals` map, PermCheck checks the needs against the one
`--policy-*` document it's given. With the map, it checks the needs of a
mapped role or user against the policies of the plan (see
[Needs of a role or user in the plan](#needs-of-a-role-or-user-in-the-plan)).

#### Needs of a role or user in the plan

A role or a user that the plan creates gets its permissions from the policies
the plan attaches to it. The `principals` map of the config file gives a
need's `principal` label that role or user. PermCheck then checks the need
against the role's or user's policies in the plan, its permissions boundary,
and the resource policies of the need's resource. It doesn't use the
`--policy-*` document for that need:

```json
{
  "principals": { "task": { "address": "aws_iam_role.task" } },
  "needs": [
    {
      "sid": "FetchSecrets",
      "principal": "task",
      "actions": ["secretsmanager:GetSecretValue"],
      "resources": ["arn:aws:secretsmanager:us-east-1:123456789012:secret:app-db-*"]
    }
  ]
}
```

```bash
terraform-permcheck validate --plan-file plan.json --cloud aws
```

The diagram shows how PermCheck reaches the verdict of a mapped need in one
account:

```mermaid
flowchart LR
  need["Need: actions on a resource"] --> principal["Mapped role or user"]
  principal --> identity["Identity policies"]
  principal --> boundary["Permissions boundary"]
  need --> resource["Resource policies of the need's resource"]
  identity -->|"any Allow grants, a definite Deny overrides"| verdict{"Verdict"}
  resource -->|"any Allow grants, a definite Deny overrides"| verdict
  boundary -->|"must also allow"| verdict
  unknown["Unknown source"] -->|"may grant"| verdict
  verdict -->|"a policy grants it"| covered["Covered"]
  verdict -->|"only an unknown source may grant it"| unverified["Unverified under --strict-resources, covered by default"]
  verdict -->|"no grant, or a definite Deny"| missing["Missing"]
```

The diagram leaves out two rules. A need on a KMS key or on a resource in
another account needs an `Allow` on both sides. Service control policies,
resource control policies, session policies and VPC endpoint policies can
only remove permissions, so PermCheck counts each as allowing unless the
config supplies the document (see
[Limit policies from the config](#limit-policies-from-the-config)).

##### The `principals` map

Each value of the map sets exactly one of `address`, `name` and `arn`. For a
role or user that the plan creates or keeps, `address` is the terraform
instance address of its `aws_iam_role` or `aws_iam_user`, as
`terraform show -json` prints it. For a role or user outside the plan, such as
one that another stack creates, set `name` or `arn` instead:

```json
{ "principals": { "ops": { "name": "ops-admin" } } }
{ "principals": { "ops": { "arn": "arn:aws:iam::123456789012:role/ops-admin" } } }
{ "principals": { "ci": { "arn": "arn:aws:iam::123456789012:user/ci" } } }
{ "principals": { "ci": { "name": "ci", "type": "user" } } }
```

An `arn` must be the ARN of an IAM role or user, without a wildcard. PermCheck
reads the name from the last part of the ARN's path.

The resources of a plan give a role or user by its name, such as the `role` of
an `aws_iam_role_policy`. The provider looks the name up in the account of its
credentials, and the plan doesn't show that account. A `name` entry is a role
or user of that account, so a resource with the same name attaches to it. For
an `arn` entry, the same name may be a role or user of another account. Its
policies then count as grants PermCheck can't check, with the reason
`condition`, and PermCheck ignores their `Deny` statements. The exclusive
resources don't make the plan list every policy of an `arn` entry either. Use a
`name` entry for a role or user in the account that the plan runs in. A name alone doesn't say
whether it's a role or a user, so a `name` entry is a role unless it sets
`"type": "user"`. The optional `type` is `role` or `user`. An `address` or an
`arn` already gives the kind.

An `account` key gives the account id of the role or user, which the plan
does not show when it creates them and AWS assigns the ARN at apply time. With
the account known, PermCheck can tell when a need crosses accounts (see
[Needs on a resource in another account](#needs-on-a-resource-in-another-account)).
On an `arn` entry, `account` must equal the account of the ARN.

An entry may also name policies the plan can't show. `boundary_arn` gives the
permissions boundary of a role or user outside the plan (see
[Permissions boundaries](#permissions-boundaries)). `policies_outside_plan`
says that the plan isn't the whole set of the principal's identity policies.
`resource_policies_outside_plan` says that another stack may set the resource
policy of a resource the plan doesn't contain, and `kms_grants_outside_plan`
that a KMS grant the plan doesn't show may grant the principal's needs (see
[Assumptions and limits](#assumptions-and-limits)):

```json
{
  "principals": {
    "ops": { "name": "ops-admin", "boundary_arn": "arn:aws:iam::123456789012:policy/ops-boundary", "policies_outside_plan": true },
    "task": { "address": "aws_iam_role.task", "account": "123456789012", "resource_policies_outside_plan": true, "kms_grants_outside_plan": true }
  },
  "resource_accounts": { "arn:aws:s3:::partner-data": "444455556666" },
  "resource_policies": { "arn:aws:s3:::partner-data": "policies/partner-data.json" }
}
```

A need whose label is a key of the map is a mapped need. Without
`--principal`, a run checks the needs of every mapped principal and the needs
without a principal. `--principal NAME` checks the needs labelled NAME and the
needs without a principal, as before. A label that isn't in the map runs only
when `--principal` selects it, and PermCheck checks it against the
`--policy-*` document.

A run whose selected needs are all mapped works without a `--policy-*` source.
It checks those needs and skips the plan's resources, and a notice on stderr
says so. Its `json` report has `"plan_resources_skipped": true`. A run without
a `--policy-*` source that selects an unmapped need fails as before.

A run fails with exit code 2 in these cases:

- A key of the map isn't the label of a need.
- An `address` isn't the address of an `aws_iam_role` or an `aws_iam_user`,
  such as the address of an `aws_iam_group`.
- An `address` matches no resource change in the plan.
- A `type` differs from the kind that the `address` or the `arn` gives.
- A role or user of the plan has the known name or ARN that the entry gives.
  The error gives its address to use instead, so each role or user in the plan
  has one entry form.
- The run is in static HCL mode, which has no plan, and selects a mapped need.
- A limit policy file can't be read or doesn't parse, or a
  `session_policy_arns` entry isn't the ARN of an IAM managed policy.
- A `vpc_endpoints` address matches no resource change in the plan, isn't an
  `aws_vpc_endpoint`, or is an endpoint whose `service_name` the plan doesn't
  know.
- A `boundary_arn` isn't the ARN of an IAM managed policy, or it is on an
  `address` entry, whose boundary the plan shows as `permissions_boundary`.
- An `account` isn't a 12-digit account id, or it differs from the account of
  an `arn` entry.
- A key of `resource_accounts` isn't an ARN with an empty account field and
  no wildcard, or a value isn't a 12-digit account id.
- A key of `resource_policies` isn't one ARN without a wildcard, a path is
  empty, or the policy file can't be read or doesn't parse.

Releases from v0.11.0 on read `principals`. An older release ignores the key and
checks every need against the `--policy-*` document.

##### Limit policies from the config

A policy that can only remove permissions can deny a need that the identity
policies, the permissions boundary and a resource policy would grant. The
plan doesn't show these policies, so PermCheck counts them as allowing
unless the config supplies them. The config supplies them in three places:
files or managed policy ARNs on a `principals` entry, the `vpc_endpoints` of
an entry, and the top-level `resource_control_policies` map:

```json
{
  "principals": {
    "task": {
      "address": "aws_iam_role.task",
      "scp_files": ["org/baseline.json", "org/no-s3-writes.json"],
      "session_policy_files": ["session-scope.json"],
      "session_policy_arns": ["arn:aws:iam::123456789012:policy/session-scope"],
      "vpc_endpoints": ["aws_vpc_endpoint.sqs"]
    }
  },
  "resource_control_policies": {
    "123456789012": ["org/rcp.json"],
    "arn:aws:sqs:us-east-1:123456789012:*": ["org/rcp-sqs.json"]
  }
}
```

Paths resolve from the working directory, as `policy_files` does. Every
mapped need must also pass each document that applies to it, as it must pass
a permissions boundary. A limit that can't be read or doesn't parse is an
error, since it would otherwise pass as allowing. A limit that can only
remove permissions never turns a Missing verdict into a covered one, so a
Missing verdict stays provable.

**Service control policies (`scp_files`).** A service control policy applies
to the IAM users and roles of the accounts it is attached to, and a request
is denied when the applicable SCPs hold no `Allow` for it
([SCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)).
The enforcement code evaluates SCPs before resource-based policies
([enforcement code logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)),
so an SCP limits every grant, including a resource policy grant to a session
of the role. Each need must pass each named document: the document must
allow the action on the need's resource, and a need on `*` needs an `Allow`
on every resource. A document the plan doesn't show as applying is taken to
apply because the config names it for the principal. PermCheck assumes the
principal isn't a service-linked role, which no SCP restricts, and doesn't
know whether it runs in the management account, which SCPs don't affect.

**Resource control policies (`resource_control_policies`).** An RCP applies
to the resources of the accounts it is attached to, and a request on them is
denied when the applicable RCPs hold no `Allow` for it. It limits every
grant, including one to a principal from another account
([RCPs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)).
Each key of the map is a 12-digit account id or an ARN pattern of the
resources the documents cover. A need on a resource the key doesn't cover
isn't checked against them. An ARN pattern the plan can't decide covers the
need, such as one with a cross-segment wildcard, makes the need unverified
with the reason `resource_scope` under `--strict-resources`, and so does an
account key when the need's resource ARN has no account field, such as an S3
bucket ARN, since the plan doesn't say which account holds that resource.
Both keep a Missing verdict provable. The RCP list names the services that
support RCPs; a need of any other service isn't checked against them, and
neither is `kms:RetireGrant`. A need on `*` or without resources acts on no
particular resource of the account, so no RCP applies to it. PermCheck
assumes the principal isn't a service-linked role, and doesn't know whether
the resource is in the management account or is an AWS managed KMS key.
RCPs apply to mapped needs only, not to the plan's resources or to unmapped
needs.

**Session policies (`session_policy_files`, `session_policy_arns`).** A
session policy is passed in the call that creates a session. The session's
permissions are the intersection of the session policy with the identity
policies and with a resource policy grant to the role or user ARN, and a
resource policy grant to the session ARN isn't limited by it
([session policies](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session)).
A session policy file or managed policy ARN is therefore checked as a
permissions boundary is, with the same exception for a resource policy
grant to a session of the role. The text of a managed policy ARN comes from
the plan: an `aws_iam_policy` whose known ARN is the ARN, or a
`data "aws_iam_policy"` block whose read gives it.

**VPC endpoint policies (`vpc_endpoints`).** An endpoint policy is a
resource-based policy of a VPC endpoint, and a request that goes through the
endpoint must also pass it
([endpoint policies](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html)).
Each entry is the terraform address of an `aws_vpc_endpoint` of the plan.
Its `policy` is the document, and its `service_name` gives the service whose
needs go through the endpoint: `com.amazonaws.us-east-1.sqs` covers the `sqs`
actions, `com.amazonaws.us-east-1.ecr.dkr` covers the `ecr` actions, and
`com.amazonaws.us-east-1.monitoring` covers the `cloudwatch` actions. The
service part is the action service prefix, apart from the endpoint names
whose prefix differs from it: `monitoring` is `cloudwatch`, `kinesis-streams`
is `kinesis`, `kinesis-firehose` is `firehose`, `git-codecommit` is
`codecommit`, `api.pricing` is `pricing` and `email-smtp` is `ses`. An
endpoint for an endpoint service of another provider,
`com.amazonaws.vpce.<region>.<id>`, has no endpoint policy effect, so it
limits nothing. An AWS endpoint name whose prefix differs and isn't listed
limits nothing either, which never turns a covered need into a missing one. Each need of that service must pass the policy, read with its
`Principal` and `NotPrincipal` elements as a resource policy is. An endpoint
whose configuration sets no policy has the default policy, which allows
full access, so it limits nothing. An endpoint whose policy terraform
computes at apply time may allow any action: the need is covered by default,
and unverified with the reason `policy_unknown` under `--strict-resources`.
The check takes the config at its word that the principal's requests take
that path.

A finding names the document that caused it, in each format:

```
  s3:GetObject [required]
    → needs "ReadData" of task on arn:aws:s3:::app-data/report.csv
      not allowed by the service control policy org/no-s3-writes.json
```

The kinds and their wording are `service control policy` for `scp`,
`resource control policy` for `rcp`, `session policy` for `session_policy`,
and `policy of VPC endpoint <address>` for `vpc_endpoint_policy`. The
`github-annotations` format appends `; not allowed by ...` to the need, and
the `json` entry adds `limit_kind` and `limit_name`. A limit document whose
text the plan doesn't hold, such as an endpoint policy terraform computes or
a session policy ARN outside the plan, gets a notice that says the needs may
be limited by it; a limit that changes no verdict prints no notice.

Each limit is listed in the `policy_sources` of its principal, after the
sources of the plan and before the implicit sources: `scp_files`,
`session_policy_files` and `session_policy_arns` in the order given, then
`vpc_endpoints`, then `resource_control_policies` in key order. Its `kind` is
`scp`, `rcp`, `session_policy` or `vpc_endpoint_policy`, its `address` is the
file path, the policy resource or ARN, or the endpoint address. A kind that
every mapped principal of the run supplies leaves `not_evaluated`; a kind
that any of them lacks stays in the list.

##### Policies PermCheck reads

A mapped principal's identity policies come from these resources:

| Principal | Inline policies | Managed policies |
|-----------|-----------------|------------------|
| Role | `aws_iam_role_policy`, the `inline_policy` blocks of `aws_iam_role` | `aws_iam_role_policy_attachment`, the `roles` of `aws_iam_policy_attachment`, the `managed_policy_arns` of `aws_iam_role`, the `policy_arns` of `aws_iam_role_policy_attachments_exclusive` |
| User | `aws_iam_user_policy` | `aws_iam_user_policy_attachment`, the `users` of `aws_iam_policy_attachment`, the `policy_arns` of `aws_iam_user_policy_attachments_exclusive` |
| Group of a user | `aws_iam_group_policy` | `aws_iam_group_policy_attachment`, the `groups` of `aws_iam_policy_attachment`, the `policy_arns` of `aws_iam_group_policy_attachments_exclusive` |

A user gets the policies of each group it belongs to: "For an IAM user, these
include user policies and policies from groups to which the user belongs"
([how AWS enforcement code logic evaluates requests](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
The plan puts a user in a group with `aws_iam_user_group_membership` (`user`
and `groups`) or `aws_iam_group_membership` (`group` and `users`). A group
policy applies to the user through two links: from the policy to the group,
then from a membership to the user. PermCheck decides each link as it decides
the link of a role's policy. The policy applies when both links apply, it
doesn't apply when either link doesn't, and PermCheck can't decide it
otherwise.

PermCheck finds the text of an attached managed policy in an `aws_iam_policy`
of the plan. The attachment's references decide first, as in
`policy_arn = aws_iam_policy.deploy.arn`. Then its known ARN must equal the
known `arn` of an `aws_iam_policy`. An AWS managed policy, or a policy that
another stack creates, isn't in the plan. To give PermCheck its text, add a
data source with the same ARN:

```hcl
data "aws_iam_policy" "ecr_power_user" {
  arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPowerUser"
}
```

Terraform reads a data source during the plan when it knows every argument
and no dependency has a pending change. `terraform show -json` then records
the data source's values in `prior_state`, and PermCheck reads the `policy`
attribute from there. When terraform defers the read to the apply, the policy
text stays unknown.

A `data "aws_iam_policy_document"` whose arguments hold a value terraform
computes at apply time stays an unknown source too, even when that value is
the ARN of a resource the plan creates. Terraform's plan JSON records the
references of an expression and its constant value, not the expression's
text, so a bare `aws_s3_bucket.b.arn` and a string built from it such as
`"${aws_s3_bucket.b.arn}/*"`, `"${aws_s3_bucket.b.arn}*"`,
`join("/", [aws_s3_bucket.b.arn, "*"])` or `format("%s/*", aws_s3_bucket.b.arn)`
all show the same references. The `policy` attribute that reads the
document's `json` attribute has the same shape whether it names the attribute
directly or wraps it in `replace`, `trimspace` or a template. PermCheck
therefore can't tell what the applied policy says, so it keeps the source
unknown with its notice. The capture in
`internal/plan/testdata/computed_document_capture` holds this evidence. Plans
from Terraform 1.15.6 with the AWS provider 6.0.0 show what PermCheck can
read when a role the plan creates holds a policy of one of these forms. An
`aws_iam_policy_document` that spells the target ARN out in full is read. So
is a heredoc `jsonencode` in an `aws_iam_role_policy` that builds the ARN from
a value the plan knows, such as `"arn:aws:s3:::${aws_s3_bucket.b.bucket}"`,
because terraform knows the bucket's name during the plan. A
`data "aws_iam_policy_document"` with that same known-name ARN is deferred to
the apply, because it depends on a resource the plan creates, so its text
stays unknown. A bare `aws_s3_bucket.b.arn` or `"${aws_s3_bucket.b.arn}/*"`
is unknown in both an `aws_iam_policy_document` and a heredoc, and PermCheck
counts the need as covered by default and reports it unverified under
`--strict-resources`. When the referenced resource already exists in state
and the plan changes nothing on it, terraform knows its ARN, and PermCheck
reads the heredoc and the `aws_iam_policy_document` alike.

The `permissions_boundary` of an `aws_iam_role` or an `aws_iam_user` is a
policy ARN. PermCheck finds its text as it finds the text of an attached
managed policy.

PermCheck reads the resource policies of a service only after the service's
documentation confirms how they combine with identity policies:

| Service | Resource types | Documentation |
|---------|----------------|---------------|
| Secrets Manager | `aws_secretsmanager_secret_policy`, the `policy` of `aws_secretsmanager_secret` | [Resource-based policies](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_resource-policies.html) |
| S3 | `aws_s3_bucket_policy`, the deprecated `policy` of `aws_s3_bucket` | [Authorizing an object operation](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-auth-workflow-object-operation.html) |
| SQS | `aws_sqs_queue_policy`, the `policy` of `aws_sqs_queue` | [Using Amazon SQS and IAM policies](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-using-identity-based-policies.html#sqs-using-sqs-and-iam-policies) |
| SNS | `aws_sns_topic_policy`, the `policy` of `aws_sns_topic` | [IAM and Amazon SNS policies together](https://docs.aws.amazon.com/sns/latest/dg/sns-using-identity-based-policies.html#iam-and-sns-policies) |
| ECR | `aws_ecr_repository_policy` | [Repository policies vs IAM policies](https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-policies.html#repository-policy-vs-iam-policy) |
| KMS | the `policy` of `aws_kms_key`, `aws_kms_key_policy`, `aws_kms_grant`, and `aws_kms_alias` to find a key from an alias | [Key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html), [grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html) |
| STS | the `assume_role_policy` of `aws_iam_role`, for `sts:AssumeRole`, `sts:TagSession`, `sts:SetSourceIdentity` and `sts:SetContext` | [Enforcement code logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html), [Principal element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html) |
| DynamoDB | the `resource_policy` of `aws_dynamodb_table`, `aws_dynamodb_resource_policy` | [Authorization with identity-based and resource-based policies](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/rbac-auth-iam-id-based-policies-DDB.html) |
| EFS | the `policy` of `aws_efs_file_system`, `aws_efs_file_system_policy` | [Using IAM to control access to file systems](https://docs.aws.amazon.com/efs/latest/ug/iam-access-control-nfs-efs.html) |

The `policy` attribute of a resource such as `aws_sqs_queue` is a source only
when the configuration writes it. When the configuration leaves it out, the
attribute shows a policy that another resource sets, or AWS's default.

A `data "aws_s3_bucket_policy"` block and a `data "aws_secretsmanager_secret"`
block give the resource policy of a bucket or a secret that the plan doesn't
create: the block reads the `policy` attribute, and the `bucket`, `arn` or
`name` attribute names the resource it belongs to
([bucket policy](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/s3_bucket_policy),
[secret](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/secretsmanager_secret)).
When terraform reads the data source during the plan, the plan holds its
values in `prior_state` and PermCheck reads the policy there, with its `Deny`
statements. A read whose `policy` attribute the plan doesn't hold leaves the
policy text unknown.

##### Rules for a verdict

In one account, AWS allows a request when an identity policy or a resource
policy allows it, and an explicit deny in either overrides the allow
([policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-rdp)).
PermCheck merges the identity policies and the resource policies that apply to
the need, and checks the need against the result. Any `Allow` grants, and a
definite `Deny` overrides it. The IAM guide adds that some services may also
require an `Allow` in the resource policy. So PermCheck reads a service's
resource policies only after its documentation confirms the rule.

A resource policy applies to a need when its resource may be the need's
resource. The link attribute of the policy resource, such as `secret_arn` or
`bucket`, refers to the resource by reference or by a known value, such as an
ARN or a queue URL. PermCheck compares the need's ARN with the resource's
`arn` when the plan knows it. Otherwise it compares the need's ARN with a
pattern built from the resource's name, such as a secret's name followed by
the six random characters that AWS appends. When the plan shows neither, the
resource may be the need's resource. The policy's `Allow` statements then
count as grants PermCheck can't check, with the reason `resource_scope`, and
PermCheck ignores its `Deny` statements. A need without `resources` may act on
any resource of the service, so each of its resource policies applies. A need
on `"*"` needs a grant on every resource. The policy of one resource can't
give that, so PermCheck checks such a need against the identity policies
alone.

A statement of a resource policy applies to its own resource only, even when
its `Resource` is `"*"`. PermCheck replaces that `"*"` with the resource's ARN,
or with the name pattern when terraform computes the ARN at apply time. A
statement whose `Resource` refers to part of the resource keeps it, and a
statement on another resource grants nothing. A bucket policy covers the
bucket and its objects. A statement on `arn:aws:s3:::app-data` grants on the
bucket only, so it doesn't give `s3:GetObject` on `arn:aws:s3:::app-data/*`.
A DynamoDB table's resource policy covers the table and its indexes in the
same way: a statement on the table ARN grants on the table only, and one on
`arn:aws:dynamodb:us-east-1:123456789012:table/app/index/*` grants on the
indexes only.
A statement on `arn:aws:s3:::app-data/*` grants on the objects only, so it
doesn't give `s3:ListBucket` on the bucket. PermCheck assumes that the
bucket's account is the owner of each object in it, as the bucket owner
enforced setting of Object Ownership guarantees. An object whose owner is
another account also needs a grant in the object's ACL.

PermCheck reads the object ownership of a bucket from an
`aws_s3_bucket_ownership_controls` resource of the plan. A bucket without the
`BucketOwnerEnforced` setting, such as one with `ObjectWriter` or
`BucketOwnerPreferred`, or with a setting terraform computes at apply time,
may hold objects another account owns. A need on an object in such a bucket
may be granted or denied by the object's ACL, which the plan doesn't show: it
is covered by default and unverified with `policy_unknown` under
`--strict-resources`, with a notice, and a definite `Deny` still makes it
missing. A need on the bucket itself doesn't depend on an object's ACL.

The `Principal` element of a statement says whom it applies to
([Principal element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)).
Identity policies don't use it. An `Allow` in a resource policy grants the
role when its `Principal` is `"*"` or the role's ARN. When the plan creates
the role, its account is unknown, so an ARN with the role's name may grant
it. PermCheck then counts the need as covered by default, and reports it
unverified under `--strict-resources` with the reason `condition`. An account
principal, such as `arn:aws:iam::123456789012:root`, hands the decision to the
account's IAM policies and grants the role nothing by itself. A `Deny` counts
when its `Principal` is `"*"`, the role's ARN or the role's account, or when
its `NotPrincipal` list can't exclude the role.

AWS gives a new SNS topic a default policy. It allows `"AWS": "*"` only when
the condition key `AWS:SourceOwner` equals the topic owner's account. The SNS
guide says that some AWS services set that key when they publish to a topic
on behalf of an account
([`aws:SourceAccount` versus `aws:SourceOwner`](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html#source-account-versus-source-owner)).
A role's own call doesn't set it, so the default policy grants the role
nothing. PermCheck reads a topic without a configured policy as a topic with
an empty policy, and checks the need against the identity policies alone, as
AWS does.

###### Permissions boundaries

The identity policies and the boundary give "the intersection of the two
categories"
([evaluating identity-based policies with permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-bound)).
PermCheck checks each need against the boundary on its own. When the boundary
doesn't allow the action, or denies it, the need is missing, even when an
identity policy grants it. The finding then gives the boundary:

```
  s3:GetObject [required]
    → needs "ReadData" of task on arn:aws:s3:::app-data/report.csv
      not allowed by the permissions boundary aws_iam_policy.logs_only
```

The `github-annotations` format appends `; not allowed by the permissions
boundary <name>` to the need, and the `json` entry adds `boundary`. The name is
the address of the `aws_iam_policy` or `data "aws_iam_policy"` that has the
boundary's text.

A boundary also limits a resource policy statement that grants the role's
ARN. It doesn't limit a statement that grants a session of the role, or one
that grants an IAM user's ARN
([how AWS enforcement code logic evaluates requests](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html),
[permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)).
A statement that grants a user's ARN covers the user's need, even when the
boundary doesn't allow it. PermCheck can't tell whether the session in a
session grant makes the request. So a need that a session grant covers, and
the boundary doesn't allow, is covered by default and unverified under
`--strict-resources`, with the reason `condition`. A statement with the
principal `"*"` counts as a session grant. The KMS guide doesn't say how a
boundary combines with a key policy, so PermCheck applies the session rule to
a key policy statement too.

A `NotPrincipal` Deny in a resource policy always denies a role with a
boundary
([NotPrincipal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html)),
so PermCheck counts such a Deny as definite for a role whose plan sets
`permissions_boundary`.

A role or user outside the plan may have a boundary that the plan can't show.
Set `boundary_arn` on its entry to the ARN of the managed policy that is its
boundary. PermCheck resolves the policy text as it resolves the
`permissions_boundary` of a role in the plan: from an `aws_iam_policy` of the
plan or a `data "aws_iam_policy"` block with the same ARN. The boundary then
limits the principal's needs as any boundary does, and a finding names the
policy resource or the ARN. An ARN that the plan doesn't hold is an unknown
boundary: it may allow every action, so a need is covered by default and
unverified with `policy_unknown` under `--strict-resources`, with a notice
that gives the fix. Without `boundary_arn`, PermCheck counts the boundary as
allowing and prints a notice that says so. A boundary can only remove
permissions, so a Missing verdict stays provable either way.

The plan check takes its boundary from `--boundary-file`, or from the config
key `boundary_file`. It needs the flag because the plan does not say which
role runs terraform. The plan check applies the same rule as a mapped
principal: the identity policies and the boundary are the intersection of the
two, so an action the policies grant that the boundary does not allow, or
denies, is missing, and the finding names the boundary file:

```
  iam:CreateRole [required]
    → aws_iam_role.deploy (create)
      not allowed by the permissions boundary boundary.json
```

The `github-annotations` format appends `; not allowed by the permissions
boundary <path>` to the source, and the `json` entry adds `boundary`. The
boundary also limits the needs that no mapped principal owns, which the
`--policy-*` document checks.

The plan check shares two boundary rules with a mapped principal: the
intersection of the policies and the boundary, and an explicit `Deny` in the
boundary overriding an `Allow`. Two further rules of a mapped principal read
the resource policies of the plan, which the plan check does not read: a
resource policy grant to a session of the role or to an IAM user's ARN is not
limited by the boundary, and a `NotPrincipal` `Deny` in a resource policy is
definite for a principal with a boundary. The plan check has no resource
policies, so neither rule applies to it. A run without `--boundary-file` and
without `boundary_file` applies no boundary.

###### KMS keys

Key policies follow their own rule. The IAM guide says key policies "must
explicitly allow access for principals"
([enforcement code logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)),
and the KMS guide says "Without permission from the key policy, IAM policies
that allow permissions have no effect"
([key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)).
PermCheck covers a need on a key when the key policy allows the role itself,
or when it allows the role's account and an identity policy allows the action.
A statement for the account, such as `arn:aws:iam::123456789012:root`, lets
the account's IAM policies grant only the actions that the statement lists
([elements in a key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-overview.html#key-policy-elements)).
So a key policy that gives the account `kms:Describe*` doesn't let an identity
policy grant `kms:Decrypt`. A definite `Deny` in the key policy or in an
identity policy makes the need missing.

When the configuration of a key leaves out its policy and no
`aws_kms_key_policy` sets it, AWS attaches the default key policy
([CreateKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_CreateKey.html#KMS-CreateKey-request-Policy)).
That policy lets the account's IAM policies allow every action
([default key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html#key-policy-default-allow-root-enable-iam)),
so PermCheck checks the need against the identity policies. When both the
key's `policy` and an `aws_kms_key_policy` set the policy, each apply writes
one of them. PermCheck then counts the grants of each as grants it can't
check. A need's resource may be an alias ARN, such as
`arn:aws:kms:us-east-1:123456789012:alias/app-data`. When an `aws_kms_alias`
of the plan points to the key through `target_key_id`, PermCheck checks the
need against the key's policy.

AWS requires a key policy on each key, so PermCheck can't read a missing key
policy as an empty one. When the need's ARN matches no key of the plan, or the
need has no `resources`, the key policy is unknown. It may allow the role
itself. PermCheck then counts the need as covered by default. Under
`--strict-resources` it reports the need unverified with the reason
`policy_unknown`, even when an identity policy allows the action. The run
prints a notice for the key. A definite `Deny` in an identity policy still
makes the need missing. A need on `"*"`, such as `kms:CreateKey`, acts on no
key, so PermCheck checks it against the identity policies alone
([IAM policies for KMS](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)).

A grant gives access to a key apart from key policies and IAM policies
([grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)).
PermCheck counts an `aws_kms_grant` of the plan whose grantee may be the role
as a grant of its operations that it can't check, with the reason `condition`.
A retiring principal can retire the grant at any time.

An `aws_kms_grant` that an AWS service or another stack creates isn't in the
plan. With `kms_grants_outside_plan` on a `principals` entry, a need of the
principal on a key is an unknown source that such a grant may grant: it is
covered by default and unverified with `policy_unknown` under
`--strict-resources`, with a notice. Without the key, PermCheck assumes the
plan lists every grant, and a need that only an outside grant allows is
missing.

###### Role trust policies

A role's trust policy follows the rule of a key policy. The IAM guide says
"IAM role trust policies and KMS key policies are exceptions to this logic,
because they must explicitly allow access for principals"
([enforcement code logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
PermCheck reads the `assume_role_policy` of each `aws_iam_role` in the plan for
the actions that start a session of the role: `sts:AssumeRole`,
`sts:TagSession`, `sts:SetSourceIdentity` and `sts:SetContext`. It covers such
a need on a role when the trust policy allows the caller itself, or when it
allows the caller's account and an identity policy allows the action too. A
statement for the caller itself needs no identity grant in the role's own
account, because "When a resource-based policy grants access to a principal
in the same account, no additional identity-based policy is required"
([AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)).
For a role in another account, the identity policies must allow the action
too, as for any need there. A statement for the account, as `arn:aws:iam::123456789012:root` or
`123456789012`, "delegates authority to the account"
([Principal element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)).
A trust policy that allows only a service, such as
`lambda.amazonaws.com`, allows no role or user. A definite `Deny` in the trust
policy or in an identity policy makes the need missing.

Every role has a trust policy. When the need's ARN matches no role of the
plan, or terraform computes the trust policy at apply time, the trust policy
is unknown, as a key policy outside the plan is. PermCheck then counts the
need as covered by default, and reports it unverified with the reason
`policy_unknown` under `--strict-resources`. A role outside the plan in
another account gets the reason `cross_account` instead, as the next section
says. A need on `"*"`, such as
`sts:GetCallerIdentity`, acts on no role, so the identity policies decide it.

###### Needs on a resource in another account

AWS evaluates a request across accounts twice, and "The request is allowed
only if both evaluations return a decision of `Allow`"
([cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)).
PermCheck treats a need as cross-account when the account in the need's ARN
differs from the account in the role's ARN. The role's identity policies and
its boundary must then allow the need on their own. A resource policy grant
to the role, or to a session of the role, doesn't make up for a gap there.
The resource policy must allow the need too. A statement for the role's
account counts as an `Allow` on that side. A KMS key in another account
follows the two-sided rule, so a key policy statement for the role needs an
identity grant as well
([allowing users in other accounts to use a KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)).

When the plan doesn't contain the resource's policy, PermCheck counts the need
as covered by default and prints a notice for the resource. Under
`--strict-resources` it reports the need unverified with the reason
`cross_account`. A resource policy that PermCheck doesn't read, such as the
policy of an OpenSearch domain, or the trust policy of a role outside the plan,
gets the `cross_account` reason too:

```
notice: arn:aws:iam::444455556666:role/deploy is outside the account of "task", and its resource policy isn't in the plan; needs of "task" on it depend on that policy
```

PermCheck uses the one-account rule when it can't read both accounts. That
happens when the plan creates the role and AWS assigns its ARN at apply time,
when the need has no `resources` or its resource has a wildcard in the account
field, and for an ARN whose account field is empty, such as an S3 bucket ARN.
The config supplies the accounts the plan leaves out:

- `account` on a `principals` entry gives the account of its role or user (see
  [The `principals` map](#the-principals-map)).
- `resource_accounts` maps the ARN of a resource whose ARN has no account field
  to its 12-digit account id, such as `{"arn:aws:s3:::app-data": "444455556666"}`.
  Its key also covers the objects of a bucket.
- `resource_policies` maps the ARN of a resource to the path of its resource
  policy file, such as `{"arn:aws:s3:::app-data": "policies/app-data.json"}`.
  PermCheck reads that file as the resource's whole policy: an `Allow` in it
  allows the resource side, an explicit `Deny` in it makes the need missing,
  and a need its statements do not allow has no grant on the resource side.
  A bucket ARN covers its objects. An IAM role ARN names the role's trust
  policy, whose needs are the `sts` actions.

The config's resource policies are read with the resource policies of the
plan (see [Policies PermCheck reads](#policies-permcheck-reads)). Where the
config leaves an account unknown, the same-account rule applies: the policy
joins the identity side as a resource policy of the plan does, so an `Allow`
in it grants and a `Deny` in it overrides.

##### Assumptions and limits

A covered verdict means "covered by the policies the plan shows". PermCheck
reports a need missing only when the plan proves the gap, and these
assumptions bound that proof.

A plan check applies the boundary that `--boundary-file` names to every action
of the plan's resources and of the needs that no mapped principal owns. The
plan does not show which role runs terraform, so a run without the flag checks
the plan with no boundary. A boundary that allows more than the role's real
boundary is therefore no proof that the apply passes.

For a role or user in the plan, PermCheck assumes the plan lists every policy
of it, and every group membership of a user. A policy or a membership that
another stack or a person adds can grant a need that PermCheck reports as
missing. The provider docs say that a configuration can use
`aws_iam_user_group_membership` "multiple times with the same user for
non-overlapping groups", so it doesn't set the whole group list of the user.
An `aws_iam_group_membership` sets the whole user list of its group, and it
"will conflict with itself if used more than once with the same group".
Neither lists every group of a user.

The exclusive resources of the AWS provider make the plan list every policy of
a role, a user or a group. The provider removes any policy of their kind that
their list leaves out:

- `aws_iam_role_policies_exclusive`, `aws_iam_user_policies_exclusive` and
  `aws_iam_group_policies_exclusive` list, in `policy_names`, the names of the
  inline policies.
- `aws_iam_role_policy_attachments_exclusive`,
  `aws_iam_user_policy_attachments_exclusive` and
  `aws_iam_group_policy_attachments_exclusive` list, in `policy_arns`, the
  ARNs of the attached managed policies.

The exclusive resources don't change the assumption for a role or user in the
plan. They can remove a policy that the plan defines but that their list
leaves out. Terraform may then attach that policy again in the same apply, so
PermCheck can't tell whether it stays. It treats such a policy as one whose
link to the role is undecidable. That way the removal can't turn into a
missing need that the apply would disprove.

Set `policies_outside_plan` on a `principals` entry to say that the plan isn't
the whole set of the principal's policies. The principal then gets the same
implicit unknown source as a principal outside the plan, for each kind of
policy that no exclusive resource of the principal covers: `inline`,
`managed` and, for a user, `groups`. A need that no listed policy grants is
covered by default and unverified with `policy_unknown` under
`--strict-resources`, unless the plan has the exclusive resources of every
kind. Without the key, a policy that another stack attaches can still grant a
need that PermCheck reports as missing, and a policy that it denies with an
explicit `Deny` can hide a gap.

A role or user outside the plan gets a different rule, since other stacks
usually attach its policies. PermCheck adds an implicit unknown source for the
policies attached outside the plan. A need that the plan's policies don't
grant is then covered by default, and unverified under `--strict-resources`
with the reason `policy_unknown`. When the plan has both exclusive resources
for a role outside the plan, PermCheck drops the implicit source, and a need
that the plan's policies don't grant is missing. With one of them, the
implicit source stays for the other kind. For a user outside the plan, the
implicit source stays for `groups`, since other stacks may add the user to
groups and no resource lists every group of a user. A list that terraform
computes at apply time still covers its kind, and PermCheck reads it as one
unknown source. An inline policy that `policy_names` lists and that the plan
doesn't define stays on the principal, so it's an unknown source too. The plan
doesn't show the boundary of a role or user outside the plan, so PermCheck
counts it as allowing and prints a notice, unless the entry gives its ARN in
`boundary_arn` (see [Permissions boundaries](#permissions-boundaries)).

A membership can put a user in a group that the plan doesn't create: a known
group name with no `aws_iam_group` and no group policy in the plan. The plan
can't show that group's policies, so the group is an unknown source. A
membership may also refer to such a group when terraform computes the group's
name at apply time. When the plan has both
`aws_iam_group_policies_exclusive` and
`aws_iam_group_policy_attachments_exclusive` for the group, the plan lists
every policy of the group, and the source goes away.

A `data "aws_iam_policy_document"` that terraform reads during the apply stays
an unknown source (see [Policies PermCheck reads](#policies-permcheck-reads)):
the plan JSON doesn't show the text of its expressions, so an expression that
references a managed resource's `arn` can't be shown to be that ARN rather
than a string built from it, and the `policy` attribute that reads the
document's `json` can't be shown to be that JSON rather than a transformed
string. An AWS managed policy and a customer managed policy that another
stack creates stay unknown as well, since the plan holds neither; a
`data "aws_iam_policy"` block with the policy's ARN gives PermCheck its text.

PermCheck assumes that the plan lists every resource policy too. For a
resource that the plan doesn't contain, or whose policy the plan doesn't set,
PermCheck sees an empty resource policy, and checks the need against the
identity policies alone. A resource policy set outside the plan can grant a
need that PermCheck reports as missing, or deny a need that it reports as
covered. The config narrows that gap in three ways. A
`data "aws_s3_bucket_policy"` block or a
`data "aws_secretsmanager_secret"` block gives the policy text of a bucket or
a secret outside the plan, `Deny` statements included (see
[Policies PermCheck reads](#policies-permcheck-reads)). `resource_policies`
gives the policy of any other resource whose ARN it names, and
`resource_accounts` gives the account of a resource whose ARN has no account
field, so a need on it gets the cross-account rule (see
[Needs on a resource in another account](#needs-on-a-resource-in-another-account)).
And
`resource_policies_outside_plan` on a `principals` entry says that another
stack may set the policy of a resource the plan doesn't contain: a need of the
principal on such a resource, of a service whose resource policies PermCheck
reads, is then covered by default and unverified with `policy_unknown` under
`--strict-resources`, with a notice. A resource that the plan contains keeps
the closed-world rule, and so do a need on `"*"` and a need without
`resources`, which act on no particular resource of the plan. KMS grants that
AWS services or other stacks create aren't in the plan either, so PermCheck
may report a need as missing when such a grant allows it;
`kms_grants_outside_plan` on a `principals` entry makes a need on a key
unverified under `--strict-resources` instead.

For S3, PermCheck reads the object ownership of a bucket from an
`aws_s3_bucket_ownership_controls` resource of the plan. A bucket without the
`BucketOwnerEnforced` setting may hold objects another account owns, whose ACL
the plan doesn't show. A need on an object in such a bucket is covered by
default and unverified with `policy_unknown` under `--strict-resources`, with
a notice. A need on the bucket itself stays independent of an object's ACL,
and so do the bucket's own ACL and the ACL of an object in a bucket the plan
doesn't contain.

Some kinds of policy can only remove permissions, and PermCheck reads the
ones the config supplies (see
[Limit policies from the config](#limit-policies-from-the-config)): service
control policies from the `scp_files` of a `principals` entry, resource
control policies from `resource_control_policies`, session policies from
`session_policy_files` and `session_policy_arns`, and VPC endpoint policies
from the `vpc_endpoints` of an entry. It counts each kind it doesn't supply
as allowing, so a missing verdict is still provable:

- Without `scp_files`, service control policies apply to the principal's
  account and must allow the request, and may be denied by the account's
  other policies
  ([evaluating identity-based policies with SCPs or RCPs](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html#policy-eval-basics-id-scp)).
  The plan doesn't show which account the principal runs in, nor its
  organizational unit or its service-linked roles.
- Without `resource_control_policies`, resource control policies apply to the
  resource's account and must allow the request. The plan doesn't show
  which account holds a resource, or which RCPs that account inherits.
- Without `session_policy_files` or `session_policy_arns`, a session policy
  passed in the call that created the session may limit the need. The plan
  never shows that call.
- Without `vpc_endpoints`, an endpoint policy limits the requests that go
  through the endpoint, and the plan doesn't show which path a request takes.
  Even with `vpc_endpoints`, the check takes the config's word for that path.

A limit policy the config supplies is still unchecked where AWS conditions
depend on the request: a statement condition the tool can't evaluate counts
as allowing, an SCP or RCP of a service-linked role doesn't apply and
PermCheck assumes the principal isn't one, and the management account is not
restricted by SCPs or RCPs, which the plan doesn't show either.

The `json` report of a run that checks a mapped need lists the kinds in
`not_evaluated` that the config doesn't supply for every mapped principal it
checked.

##### Unknown sources and the report

A policy source whose text PermCheck can't read is an unknown source:

- a policy whose text terraform computes at apply time, such as one that
  reads a computed `aws_iam_policy_document` (see
  [Policies PermCheck reads](#policies-permcheck-reads)).
- a managed policy outside the plan, such as an AWS managed policy without a
  data block.
- a resource policy of a type that PermCheck doesn't read yet. It applies to
  the needs whose action is in its service.
- the implicit source of a role or user outside the plan, or of a group
  outside the plan.
- the key policy of a KMS key outside the plan.
- the resource policy of a resource that the plan doesn't contain, when the
  entry sets `resource_policies_outside_plan`.
- the grants on a KMS key that the plan doesn't show, when the entry sets
  `kms_grants_outside_plan`.
- the ACL of an S3 object in a bucket without bucket owner enforced ownership.

An unknown source may grant the need, so PermCheck counts the need as covered
by default and reports it unverified under `--strict-resources`, with the
reason `policy_unknown`. An unknown boundary can only limit a need, so it
never covers one, and it makes the need unverified under `--strict-resources`.
An unknown source never denies, apart from the object ACL of an S3 object: an
ACL that may deny makes the need unverified under `--strict-resources` even
when a policy the plan shows grants it.

The plan leaves some links undecidable. A known ARN may match an `aws_iam_policy`
whose ARN the plan doesn't know yet, such as one with `name_prefix`, so
PermCheck can't decide which policy the ARN refers to. The plan may not decide
whether a policy attaches to the role or user. In both cases the policy's
`Allow` statements count as grants PermCheck can't check, with the reason
`condition`, and PermCheck ignores its `Deny` statements.

Under `--strict-resources`, a need of a mapped principal that only such a
grant covers is unverified with one of these reasons:

| Reason | The grant PermCheck can't check |
|--------|---------------------------------|
| `condition` | a policy whose link to the principal is undecidable, a resource policy grant to an ARN with the role's name in an unknown account, a session grant that the boundary doesn't allow, a KMS grant, or a condition PermCheck can't evaluate |
| `resource_scope` | a resource policy whose resource may be the need's resource |
| `policy_unknown` | an unknown source, including an unknown boundary, the key policy of a KMS key outside the plan, the ACL of an S3 object, a resource policy outside the plan and a KMS grant outside the plan |
| `cross_account` | a resource in another account whose resource policy the plan doesn't contain, or that PermCheck doesn't read |

Every format but `json` prints one notice on stderr for each unknown source
and principal. A notice doesn't change the exit code:

```
notice: aws_iam_role_policy.task_secrets: policy text is known only after apply; needs of "task" may be granted by it
```

The notice for a managed policy outside the plan gives the fix. For a
boundary, it says the needs may be limited by it:

```
notice: aws_iam_role_policy_attachment.deploy_ecr: arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPowerUser is a managed policy that the plan doesn't contain; needs of "deploy" may be granted by it; a data "aws_iam_policy" block with this arn gives PermCheck its text
notice: aws_iam_role.task: arn:aws:iam::aws:policy/PowerUserAccess is a managed policy that the plan doesn't contain; needs of "task" may be limited by it; a data "aws_iam_policy" block with this arn gives PermCheck its text
```

The notices for a group, a role and a user outside the plan:

```
notice: aws_iam_user_group_membership.deployer: group ops isn't in the plan, so the plan doesn't show its policies; needs of "deployer" may be granted by them
notice: role ops-admin is outside the plan, and other stacks may attach inline and managed policies to it; needs of "ops" may be granted by them; an aws_iam_role_policies_exclusive and an aws_iam_role_policy_attachments_exclusive for the role make the plan list every policy of that kind
notice: user arn:aws:iam::123456789012:user/ci is outside the plan, and other stacks may attach inline and managed policies to it or add it to groups; needs of "ci" may be granted by them; an aws_iam_user_policies_exclusive and an aws_iam_user_policy_attachments_exclusive for the user make the plan list every policy of that kind
```

The notices for the boundary of a principal outside the plan, the policies
that an entry with `policies_outside_plan` or `resource_policies_outside_plan`
adds, an object ACL and the KMS grants outside the plan:

```
notice: role ops-admin is outside the plan, so the plan doesn't show whether it has a permissions boundary; needs of "ops" may be limited by it; a "boundary_arn" on its entry gives PermCheck the text of the boundary
notice: aws_iam_role.task: the config says other stacks may attach inline and managed policies to the role; needs of "task" may be granted by them; an aws_iam_role_policies_exclusive and an aws_iam_role_policy_attachments_exclusive for the role make the plan list every policy of that kind
notice: arn:aws:s3:::app-data/report.csv isn't in the plan, so the plan doesn't show its resource policy, which another stack may set; needs of "task" on it may be granted by that policy
notice: aws_s3_bucket.app_data: the bucket's object ownership isn't bucket owner enforced, so the ACL of arn:aws:s3:::app-data/report.csv, which the plan doesn't show, may grant or deny needs of "task" on it; set object_ownership to BucketOwnerEnforced in an aws_s3_bucket_ownership_controls for the bucket to check them
notice: KMS key arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab may have grants that the plan doesn't show; needs of "task" on it may be granted by them
```

A finding of a mapped need shows the label, as in
`needs "FetchSecrets" of task`. A finding that the permissions boundary makes
missing carries `boundary`: the address of the `aws_iam_policy` or
`data "aws_iam_policy"` that holds the boundary of a mapped principal, or the
`--boundary-file` path of a plan check. A finding that a limit policy makes
missing carries `limit_kind` and `limit_name` (see
[Limit policies from the config](#limit-policies-from-the-config)). The `json`
report adds these keys only when a run checks a mapped need:

- `principal` on each finding of a mapped need: the need's label.
- `policy_sources`: one entry per mapped principal, in label order, with its
  `principal`, the `address`, `name` or `arn` from its entry, and its
  `sources`. A role or user outside the plan also has `complete`, which is
  `true` when the plan has both exclusive resources for a role. It's always
  `false` for a user outside the plan. A principal in the plan whose entry sets
  `policies_outside_plan` has `complete` too. A principal outside the plan
  whose entry sets no `boundary_arn` has `boundary_unknown: true`.
- `plan_resources_skipped`: `true` when the run had no `--policy-*` source.
- `not_evaluated`: the kinds of policy that PermCheck counts as allowing
  without reading them: `scp`, `rcp`, `session_policy` and
  `vpc_endpoint_policy`. A kind leaves the list when the config supplies it
  for every mapped principal the run checked.

Each entry of `sources` has these fields:

| Field | Value |
|-------|-------|
| `address` | the terraform address of the resource that sets the policy, or the path of the policy file that `resource_policies` names. The implicit source of a principal outside the plan has none |
| `path` | the attribute path of the policy in that resource, such as `policy` or `inline_policy.0.policy` |
| `kind` | `identity`, `boundary` or `resource`, or the kind of a limit policy from the config: `scp`, `rcp`, `session_policy` or `vpc_endpoint_policy` |
| `text` | `known`, or `unknown` for an unknown source |
| `unknown_reason` | for an unknown source: `computed`, `unread`, `outside_plan` for a managed policy, an inline policy that an exclusive resource lists, a group outside the plan, the key policy of a KMS key outside the plan, a resource policy outside the plan, a KMS grant outside the plan, or an object ACL, `attached_outside_plan` for the implicit source of a principal outside the plan, or `cross_account` |
| `link` | `yes`, or `maybe` when PermCheck can't decide it from the plan. A resource policy is `yes` when its resource is the resource of a checked need, and `maybe` when it may be |
| `policy_arn` | the known ARN of the managed policy that the source attaches |
| `policy_name` | the known name of an inline policy |
| `policy` | the address of the `aws_iam_policy` or `data "aws_iam_policy"` whose text PermCheck read |
| `group` | for a group policy of a user, the address of the `aws_iam_group` it comes through, or the group's name for a group outside the plan |
| `resource` | for the implicit source of a KMS key outside the plan, of a resource policy outside the plan, of a KMS grant outside the plan or of an object ACL, the need's resource, and for the implicit source of a resource in another account, the same |
| `unlisted` | for the implicit source of a principal outside the plan, or of one whose entry sets `policies_outside_plan`, the kinds of policy the plan may not show: `inline`, `managed`, and `groups` for a user |

## Supported clouds

| Cloud | Schema source | Status |
|-------|--------------|--------|
| **AWS** | CloudFormation Resource Schema Registry | ✅ MVP |
| **GCP** | Cloud Asset Inventory / IAM API | Not planned for 1.0, contributions welcome. See [Adding a cloud provider](docs/adding-a-cloud.md). |
| **Azure** | Resource Provider operations API | Not planned for 1.0, contributions welcome. See [Adding a cloud provider](docs/adding-a-cloud.md). |

## Usage

### CLI

```
terraform-permcheck <command> [flags]
```

| Command | Purpose |
|---------|---------|
| `validate` | Check that an IAM policy grants what a plan or a Terraform root needs |
| `generate-permissions` | Regenerate the embedded permissions table (see [Embedded permissions table](#embedded-permissions-table)) |
| `version`, `--version` | Print the version |
| `help`, `-h`, `--help` | Print the commands. `help validate` or `validate -h` prints the flags of `validate` |

Flags go before any argument. `validate` and `generate-permissions` take no
arguments, so a stray word such as a file name is a usage error with exit
code 2. Use `--plan-file` for the plan.

`validate` reads the plan from one of these sources:

- `--plan-file plan.json` reads a file.
- `--plan-file -` reads stdin.
- With neither `--plan-file` nor `--terraform-root`, `validate` reads stdin
  when it isn't a terminal. An empty stdin fails with `no plan input` and
  exit code 2.
- `--terraform-root DIR` without `--plan-file` runs static HCL mode. It reads
  the `.tf` files under `DIR` and the `.tfquery.hcl` query files beside them,
  and ignores stdin. When stdin is a pipe or a
  non-empty file, it prints a warning to stderr that names `--plan-file -`.
  It doesn't read stdin, so an open pipe can't hang the run. Static mode checks
  every `resource`, `data` and `ephemeral` block of the tree, every `action`
  block a live resource's `lifecycle` `action_trigger` names, and every `list`
  block of a `.tfquery.hcl` file, so it covers ephemeral resources and
  `terraform query` list blocks, neither of which a plan JSON lists.

To pipe a plan and also get file and line numbers from `--terraform-root`,
pass `--plan-file -`:

```bash
# Pipe the plan JSON
terraform show -json plan.tfplan | terraform-permcheck validate \
  --policy-file deploy_policy.json \
  --cloud aws

# Point at files
terraform-permcheck validate \
  --plan-file plan.json \
  --policy-file deploy_policy.json \
  --cloud aws

# Pipe the plan and add file and line numbers
terraform show -json plan.tfplan | terraform-permcheck validate \
  --plan-file - --terraform-root . \
  --policy-file deploy_policy.json \
  --cloud aws --format github-annotations

# Static HCL mode: no plan and no cloud credentials
terraform-permcheck validate --terraform-root ./terraform \
  --policy-file deploy_policy.json --cloud aws
```

The policy comes from exactly one of `--policy-file`,
`--policy-from-plan-output` and `--policy-from-state-output`. Repeat
`--policy-file` once per attached identity policy, and PermCheck merges the
documents as AWS merges the policies attached to a role: an `Allow` in any of
them grants, and an explicit `Deny` in any of them overrides it. Static HCL
mode accepts `--policy-file` only, repeatable in the same way. A plan-mode run
whose needs are all mapped principals' needs may omit the policy (see
[Needs of a role or user in the plan](#needs-of-a-role-or-user-in-the-plan)).

`--boundary-file` names the permissions boundary of the role the plan runs
under (see [Permissions boundaries](#permissions-boundaries)). A boundary
needs a policy to limit, so it is a usage error without one.

`--format policy` prints the policy a run needs instead of checking one, so it
needs no policy source and refuses one (see [Printing the policy a run
needs](#printing-the-policy-a-run-needs)).

```bash
# Two attached managed policies and the permissions boundary
terraform show -json plan.tfplan | terraform-permcheck validate \
  --policy-file deploy_core.json \
  --policy-file deploy_backup.json \
  --boundary-file deploy_boundary.json \
  --cloud aws
```

### Printing the policy a run needs

The `policy` format prints the IAM policy document a run needs, so a user who
starts from nothing, or who adds a resource type, can attach it to the deploy
role and refine it. It reads no policy: the run needs no `--policy-file`, and a
`--policy-file`, `--policy-from-plan-output`, `--policy-from-state-output` or
`--boundary-file` together with `--format policy` is a usage error with exit
code 2. The `policy_files` and `boundary_file` keys of the config have no effect
on it. The document goes to stdout and nothing else does.

```bash
terraform show -json plan.tfplan | terraform-permcheck validate \
  --cloud aws --format policy > deploy_policy.json
terraform-permcheck validate --plan-file plan.json \
  --policy-file deploy_policy.json --cloud aws
```

The document holds one `Allow` statement per resource and target. Its `Sid`
names the terraform address the actions belong to, such as
`AwsIamRoleBackup`, and its `Resource` lists the ARN patterns the validator
checks the grant on, such as `arn:*:iam::*:role/app` for a role the plan names.
An action whose target the plan does not supply, an action IAM authorizes on
`*`, and a dependent action go to a statement on `*`, as does every action of
static HCL mode, which has no plan to derive an ARN from. A declared need gets a
statement named `Needs<Sid>`, such as `NeedsEcrVerify`. A source that needs
several targets gets one statement per target, and the `Sid` adds the target's
service, such as `AwsLambdaFunctionFnOnIam` for the role the function passes.
Within a statement the actions and the resources are sorted and without
duplicates, and the statements come in `Sid` order, so two runs on one plan
print the same bytes.

The document covers every change the run checks: resource changes, data source
reads, import blocks, ephemeral resources in static HCL mode, action
invocations and `terraform query` list blocks. It leaves out the declared needs
of a mapped principal, which belong to the role or user the `principals` map
names, not to the deploy role a policy document is printed for.

The document is a starting point to refine, not a least-privilege review. It
includes an action the provider calls only under a condition, because a plan
cannot prove the condition is false, unless `--only-required` drops it. It
leaves out an action the config excludes, because an exclusion says the
provider does not need the action, and a create an `out_of_band` declaration
covers. `--no-filter` adds the optional actions, and `--aws-provider-version`
picks the provider version the actions come from, as in every other format.

A run that needs no action prints a document with an empty `Statement` list,
which says the run needs nothing. A run with a resource type no schema source
knows still prints the document, names the type on stderr, and exits 1, since
the document grants nothing for it. `--allow-unresolved-types` lets that run
exit 0.

### Flags of `validate`

| Flag | Default | Description |
|------|---------|-------------|
| `--cloud` | none, required | Cloud provider. Only `aws` is supported |
| `--plan-file` | stdin | Path to the plan JSON from `terraform show -json`, or `-` for stdin |
| `--policy-file` | none | Path to an IAM policy JSON to check. Repeat it once per attached identity policy; an `Allow` in any of them grants and an explicit `Deny` in any of them overrides it. The config key `policy_files` sets the list, and any `--policy-file` flag replaces it |
| `--boundary-file` | none | Path to the JSON of the permissions boundary that limits the policies: an action is granted only when the policies and the boundary both allow it, and a finding the boundary causes names the file. The config key `boundary_file` sets the default |
| `--policy-from-plan-output` | none | Read the policy from the plan output with this name. The output may be a JSON string or an object |
| `--policy-from-state-output` | none | Read the policy from the state output with this name |
| `--state-file` | stdin | Path to the state JSON from `terraform show -json`, or `-` for stdin. Used with `--policy-from-state-output`. The plan and the state can't both come from stdin |
| `--terraform-root` | none | Terraform root directory. Adds file and line numbers to `github-annotations` and `json` findings. The file paths are relative to the repository root, so GitHub places the annotation on the file it names. Without `--plan-file`, it turns on static HCL mode, which reads the `.tf` files and the `.tfquery.hcl` query files under the root |
| `--format` | `text` | Output format: `text`, `github-annotations`, `json`, or `policy` (see [Printing the policy a run needs](#printing-the-policy-a-run-needs)) |
| `--exit-zero` | `false` | Exit 0 even when gaps are found (warn, don't fail) |
| `--only-required` | `false` | Report only unconditional `[required]` permissions, and drop `[conditional: ...]` ones |
| `--no-filter` | `false` | Report every permission the schema sources list, including `[optional]` ones |
| `--config` | `./permcheck.json` | Path to the config file (auto-discovered in the working directory when present) |
| `--show-excluded` | `false` | List config-excluded permissions in the report (suppressed silently by default) |
| `--principal` | none | Also check the config needs declared for this principal. Without it, a run checks the needs without a principal and the needs of every principal in the config's `principals` map (see [Permissions a principal needs beyond terraform](#permissions-a-principal-needs-beyond-terraform) and [Needs of a role or user in the plan](#needs-of-a-role-or-user-in-the-plan)) |
| `--aws-provider-version` | none | Check against the requirements of this AWS provider major version, such as `5` or `5.100.0`. Without it, PermCheck reads the version from the lock file of `--terraform-root` or of the working directory, or from the plan (see [Which provider version a run checks](#which-provider-version-a-run-checks)). The config key `aws_provider_version` sets the default |
| `--provider-source` | `embedded` | Where provider-source permissions come from: `embedded` reads the table built into the binary, `live` clones and parses terraform-provider-aws (see [Embedded permissions table](#embedded-permissions-table)). `PERMCHECK_PROVIDER_SOURCE` sets the default |
| `--strict-resources` | `false` | Report an action as unverified when the tool cannot check the grant: its target ARN is unknown and the policy grants it only on some resources, or a condition on the grant names a key the plan does not supply (see [Strict resource scope](#strict-resource-scope)). The config key `strict_resources` sets the default |
| `--allow-unresolved-types` | `false` | Report resource types that no schema source knows, but don't fail the run on them (see [Unresolved resource types](#unresolved-resource-types)). The config key `allow_unresolved_types` sets the default |

### Output streams

| Format | stdout | stderr |
|--------|--------|--------|
| `text` | The all-clear line | Findings, the summary line, the notices of a run with mapped principals, and the blocks no call creates |
| `github-annotations` | Annotations, the summary line and the all-clear line | The notices of a run with mapped principals |
| `json` | The JSON report | Nothing |
| `policy` | The IAM policy document the run needs | The note naming a resource type no schema source knows, which the document grants nothing for |

Error messages, usage errors and warnings, such as a file map that
`--terraform-root` can't build, go to stderr in every format. The notices of
a run with mapped principals go to stderr in the `text` and
`github-annotations` formats (see
[Unknown sources and the report](#unknown-sources-and-the-report)). `help` and `-h`
print to stdout.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | All permissions covered, `--exit-zero` was set, a `policy` run printed its document for resolved resource types, or help was printed |
| 1 | Permission gaps found, including unverified findings under `--strict-resources` and unresolved resource types, or a `policy` run printed its document while a resource type stayed unresolved. The findings go to the stream that [Output streams](#output-streams) gives for the format |
| 2 | Usage error, invalid input or configuration, or a schema lookup that still failed after retries (network error, timeout, HTTP 5xx or 429) |

### Embedded permissions table

The binary embeds the permissions of every terraform-provider-aws resource type at two pinned tags, `v5.100.0` and `v6.72.0`, one per major version. The table is `internal/permdata/permissions.json`. For each resource type it lists, per operation, each IAM action and the attribute tests that guard the provider's call. It also marks the operations whose parse missed calls, and PermCheck adds CloudFormation permissions to those. A default run reads this table, so it doesn't need git, network access to GitHub, or a provider clone.

The two parses go into one file. A requirement both versions share appears once, without a mark. A resource type, operation or requirement that only one version has carries `"providers": ["5"]` or `"providers": ["6"]`. The format is documented in `internal/permdata/format.go`.

The table holds data source types too, under keys with a `data.` prefix such as `data.aws_secretsmanager_secret_version`, so a data source never collides with a resource of the same type. A data source entry lists its `read` operation only, the actions the provider's read function makes. At `v6.72.0` the table holds 689 of the provider's 689 data source types: 667 with read actions and 22 with an empty read. At `v5.100.0` it holds 608 of 608, including `data.aws_redshift_service_account`, which only 5.x has. A data source whose read makes no AWS call, such as `data.aws_iam_policy_document`, has an empty read list, and so does `data.aws_eks_cluster_auth`, because its read presigns an STS `GetCallerIdentity` request, which AWS documents as needing no IAM permission.

The table holds ephemeral resource types too, under keys with an `ephemeral.` prefix such as `ephemeral.aws_kms_secrets`, so an ephemeral resource never collides with a resource or data source of the same type. An ephemeral entry lists the lifecycle operations the provider's type implements: `open` for its `Open` method, and `renew` or `close` where the type declares `Renew` or `Close` itself. The provider framework's embedded base types implement `Renew` and `Close` as no-ops, so every ephemeral resource type of both tags carries `open` only. At `v6.72.0` the table holds 11 of the provider's 11 ephemeral resource types, and at `v5.100.0` the 7 that version has: `aws_bedrockruntime_apply_guardrail`, `aws_ecr_authorization_token`, `aws_ecrpublic_authorization_token` and `aws_sts_web_identity_token` are marked `"providers": ["6"]`. The open of `ephemeral.aws_eks_cluster_auth` makes no AWS call, so its open list is empty: its `Open` presigns an STS `GetCallerIdentity` request, which AWS documents as needing no IAM permission.

The table holds action types too, under keys with an `action.` prefix such as `action.aws_lambda_invoke`, so an action never collides with a resource, data source or ephemeral resource of the same type: the action `aws_lambda_invoke` and the ephemeral resource `aws_lambda_invocation` are different types and keep different keys. An action entry lists its `invoke` operation only, the actions the provider's `Invoke` method makes. At `v6.72.0` the table holds all 12 action types of the provider, each marked `"providers": ["6"]` because `v5.100.0` has none: `aws_cloudfront_create_invalidation`, `aws_codebuild_start_build`, `aws_dms_start_replication_task_assessment_run`, `aws_dynamodb_create_backup`, `aws_ec2_stop_instance`, `aws_elasticache_apply_service_update`, `aws_events_put_events`, `aws_lambda_invoke`, `aws_ses_send_email`, `aws_sfn_start_execution`, `aws_sns_publish` and `aws_transcribe_start_transcription_job`. A root locked to 5.x has no action type in its side of the table, so PermCheck reports an action block there as an unresolved type rather than failing to resolve it.

The table records list operations on resource entries. The provider's list resource, marked `@SDKListResource` or `@FrameworkListResource`, shares its type with the resource it lists, so its calls sit in the `list` operation of that resource's entry rather than under a key of their own. A call the `List` method makes only under `if request.IncludeResource` carries the gate on the attribute `include_resource`. At `v6.72.0` the provider has 273 list resources, and the table holds a `list` operation on 269 of the types: the four S3 bucket property list resources (`aws_s3_bucket_ownership_controls`, `aws_s3_bucket_policy`, `aws_s3_bucket_server_side_encryption_configuration` and `aws_s3_bucket_versioning`) choose their list handler at run time, so the parser cannot bind their `List` method and they keep no `list` operation. `v5.100.0` has no list resources, so every `list` operation is marked `"providers": ["6"]` and a root locked to 5.x has none.

#### Which provider version a run checks

PermCheck checks a plan against the requirements of the AWS provider major version the plan was made with. It looks for that version in this order:

1. `--aws-provider-version`, such as `5` or `5.100.0`, or the config key `aws_provider_version`. The flag overrides the config. A major version the table lacks is a usage error.
2. The `registry.terraform.io/hashicorp/aws` entry of the `.terraform.lock.hcl` in the `--terraform-root` directory. Terraform writes the exact version it installed there.
3. The `.terraform.lock.hcl` in the working directory. `terraform show -json plan.tfplan | terraform-permcheck validate` run from a root module directory finds the version there with no flags.
4. The plan's version constraints, from `configuration.provider_config` in the plan JSON, when they admit only one of the table's major versions, such as `~> 5.0`.

The plan JSON doesn't record the installed version, or the directory of its root module. So when `--terraform-root` names a directory above several root modules, such as the repository root with lock files in `envs/<name>/`, run PermCheck from the root module's directory, or pass `--aws-provider-version`.

On its first lookup, a run prints one line on stderr that names the version and what set it, such as `terraform-permcheck: checking against AWS provider v5.100.0: .terraform.lock.hcl pins 5.100.0.` When none of the sources names a version, PermCheck checks against the newest version in the table, and the line says so and names the directories it searched. A lock file that pins a major version the table lacks, such as 4.x, gets the nearest version in the table. A run with nothing to check prints no line.

To change the provider versions, edit `TableProviderRefs` and `DefaultProviderRef` in `internal/provideraws/source.go`, then regenerate the table and commit it:

```bash
go run . generate-permissions --out internal/permdata/permissions.json
```

The command clones each tag into the provider cache and parses it. To parse a checkout you already have, pass `--provider-dir REF=DIR`, such as `--provider-dir v6.72.0=../terraform-provider-aws`, once per tag. Each checkout must be at its tag. Without `--out`, the command writes the table to stdout. The output is deterministic, so regenerating unchanged trees writes the same bytes. A test fails when the table's tags differ from `TableProviderRefs`, and the CI job `permissions-drift` regenerates the table from both tags and fails when it differs from the committed one. Regenerate the table after a parser change too.

### Live provider source

Pass `--provider-source live`, or set `PERMCHECK_PROVIDER_SOURCE=live`, to clone and parse the provider source at run time. Use it to try a parser change without regenerating the table. The live parse takes the place of the embedded table, and CloudFormation still fills the gaps. It parses the tag of the provider version the run checks (see [Which provider version a run checks](#which-provider-version-a-run-checks)).

The first live run of a tag makes a shallow clone of it from GitHub. Later runs reuse the clone and do not fetch again.

The clone goes in a directory named after the tag, under `terraform-permcheck/provider-aws` in your user cache directory. On Linux that is `$XDG_CACHE_HOME`, or `~/.cache` when it is unset. On macOS it is `~/Library/Caches`. Set `PERMCHECK_PROVIDER_CACHE_DIR` to use another base directory. The clone still goes in a subdirectory named after the tag.

Concurrent runs can share one cache. Each run locks a file next to the clone before it reads or writes the clone, so runs take turns. A run that waits more than two seconds for the lock prints the path of the lock file to stderr. On Windows a run that crashed leaves the lock file behind, and the next run waits until the file is 30 minutes old. Delete the file to go on sooner. If a clone is incomplete or at the wrong commit, the run replaces it.

To free space, delete the clones that older versions made, unless you use the live source. Older versions cloned into the cache directory above, or into `~/.cache/terraform-permcheck/provider-aws` for the oldest.

### Terraform provider (planned)

```hcl
data "tf-permcheck_iam_check" "deploy_role" {
  cloud             = "aws"
  plan_file         = "plan.tfplan.json"
  policy_documents  = [
    data.aws_iam_policy_document.deploy_core.json,
    data.aws_iam_policy_document.deploy_backup.json,
  ]
}
```

## Install

Install with Homebrew on macOS or Linux. Each release publishes its cask to
the `elecnix/tap` tap:

```bash
brew install elecnix/tap/terraform-permcheck
```

Or download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/elecnix/terraform-permcheck/releases).
Each release lists the SHA-256 of its archives in `checksums.txt`. Or build
from source with Go 1.26 or later:

```bash
go install github.com/elecnix/terraform-permcheck@latest
```

## CI integration

### GitHub Action

The repository is also a GitHub Action that runs `validate`. Pin it to a
release tag:

```yaml
- name: Plan
  run: |
    terraform plan -out=plan.tfplan
    terraform show -json plan.tfplan > plan.json

- name: Check IAM permissions
  uses: elecnix/terraform-permcheck@v0.12.0
  with:
    plan-file: plan.json
    policy-file: deploy_policy.json
    terraform-root: .   # adds file and line to each annotation
```

The `terraform-root` input can point at a subdirectory of the repository, such
as `infra/envs/prod`. The annotation file paths are relative to the
repository root, so GitHub still places them on the file they name.

For a deploy role with several attached policies, put one path per line in
the `policy-file` input, and give the role's permissions boundary in the
`boundary-file` input:

```yaml
- name: Check IAM permissions
  uses: elecnix/terraform-permcheck@v0.12.0
  with:
    plan-file: plan.json
    policy-file: |
      deploy_core.json
      deploy_backup.json
    boundary-file: deploy_boundary.json
```

A single path on one line works as before, and may contain spaces.

For a release tag, the action downloads that release's archive for the
runner and checks its SHA-256 against the release's `checksums.txt`. For any
other ref, such as a commit SHA or a branch, it builds the tool from the
action's source. It uses the `go` on `PATH` when the runner has one, and
otherwise downloads Go into `$RUNNER_TEMP`. It doesn't change `PATH`, so your
later steps keep the tools they had.

Without `plan-file`, a `terraform-root` input runs static HCL mode, so a fork
PR can run the check with no cloud credentials. The action reports gaps as
`::warning` annotations by default and fails the step when permissions are
missing. Set `exit-zero: "true"` to warn and pass, or `fail-on-gaps: "false"`
to pass while the `exit-code` output still says 1. The other inputs match the
CLI flags, as listed in [`action.yml`](action.yml). The `args` input passes
extra flags. The action splits its value on whitespace without shell quoting,
so a flag value in `args` can't contain a space.

Three flags that `args` cannot carry comfortably have an input of their own,
because their value may contain a space or the flag is a boolean the config
file also sets:

| Input | Default | What it does |
|-------|---------|--------------|
| `principal` | empty | Also check the config file's `needs` declared for this principal, as `--principal` does (see [Permissions a principal needs beyond terraform](#permissions-a-principal-needs-beyond-terraform)). Empty checks the needs without a principal and the needs of every principal in the config's `principals` map |
| `strict-resources` | empty | Report an action as unverified when its target ARN is unknown and the policy grants it only on some resources, as `--strict-resources` does. Empty leaves the config file's `strict_resources` in charge, and `"false"` overrides that config and turns the check off |
| `allow-unresolved-types` | empty | Report resource types that no schema source knows but don't fail the run on them, as `--allow-unresolved-types` does. Empty leaves the config file's `allow_unresolved_types` in charge, and `"false"` overrides that config and fails on them |

An explicit flag, `true` or `false`, overrides the config file. The two
boolean inputs are therefore tri-state: leave them empty to let the config
file decide, set them to `"true"` or `"false"` to override it. Setting them to
`"false"` explicitly is not the same as leaving them empty.

| Output | Content |
|--------|---------|
| `exit-code` | 0 when covered, 1 when permissions are missing, 2 on bad input |
| `report-file` | Path to the tool's stdout. With `format: json` this file is the JSON report, ready for `jq` |
| `log-file` | Path to the tool's stderr: the `text` findings, and any error message |

GitHub drops every output of a composite action that fails. When the action
fails the step, read the same values in a later step from the
`PERMCHECK_EXIT_CODE`, `PERMCHECK_REPORT_FILE` and `PERMCHECK_LOG_FILE`
environment variables. A step with `if: failure()` can then upload the
report.

### Shell step

### Hard fail (block the PR on missing permissions)

```yaml
# .github/workflows/pr-tests.yml
- name: Check IAM permissions
  run: |
    terraform plan -out=plan.tfplan
    terraform show -json plan.tfplan | terraform-permcheck validate \
      --policy-file <(terraform output -raw deploy_policy) \
      --cloud aws
```

### Soft warn (annotate the PR diff without failing the check)

```yaml
- name: Check IAM permissions
  run: |
    terraform plan -out=plan.tfplan
    terraform show -json plan.tfplan | terraform-permcheck validate \
      --policy-file <(terraform output -raw deploy_policy) \
      --cloud aws \
      --format github-annotations \
      --exit-zero
```

With `--format github-annotations`, each missing permission group produces a
`::warning::` workflow command that GitHub Actions surfaces as a ⚠️ annotation
in the PR diff. `--exit-zero` ensures the step itself succeeds so the check
passes green while surfacing warnings.

With `--terraform-root`, an annotation also carries the file and line of the
resource block. The file path is relative to the repository root, so GitHub
places the annotation inline in the diff, even when the terraform root is a
subdirectory such as `infra/envs/prod`. The tool takes the repository root
from the `GITHUB_WORKSPACE` environment variable the runner sets, and falls
back to the working directory outside CI. In plan mode, only resources of the
root module get one: the parser does not resolve module calls, so it cannot
tell which block a module resource comes from.

GitHub keeps at most 10 annotations of one type per step and drops the rest
without a sign, so a long list of findings looks complete when it is not.
When the report writes more `::warning::` lines than that, it ends with one
`::notice::` that says how many findings it found, for example
`::notice title=Annotation limit reached::11 findings, GitHub shows at most 10 annotations per step; see the full report`.
The notice counts the warning lines the report wrote, so an unresolved
resource type counts as one. A report of 10 or fewer findings gets no
notice.

## License

MIT — see [LICENSE](LICENSE).
