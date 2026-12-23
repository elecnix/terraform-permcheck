#!/usr/bin/env python3
"""Write limits.json: the plan of the limit policy tests (needs_limits_test.go).

The plan is testdata/principals/boundaries.json with the resources that the
limit policies read: a role with no boundary, managed policies for session
policies, and VPC endpoints. Run from the repository root:

    python3 testdata/principals/limits_capture.py
"""
import json

ACCOUNT = "123456789012"
doc = lambda stmts: json.dumps({"Version": "2012-10-17", "Statement": stmts})
allow = lambda action, resource: {"Effect": "Allow", "Action": action, "Resource": resource}


def change(address, typ, name, after, unknown=None, actions=("no-op",), expressions=None):
    rc = {
        "address": address, "mode": "managed", "type": typ, "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": list(actions), "after": after, "after_unknown": unknown or {}},
    }
    cfg = None
    if expressions is not None:
        cfg = {"address": address, "mode": "managed", "type": typ, "name": name,
               "provider_config_key": "aws", "expressions": expressions}
    return rc, cfg


entries = [
    change("aws_iam_role.worker", "aws_iam_role", "worker", {
        "assume_role_policy": doc([{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]),
        "name": "app-worker", "path": "/", "arn": f"arn:aws:iam::{ACCOUNT}:role/app-worker", "id": "app-worker",
        "inline_policy": [], "managed_policy_arns": []}),
    change("aws_iam_role_policy.worker", "aws_iam_role_policy", "worker", {
        "name": "worker", "role": "app-worker", "id": "worker", "policy": doc([
            allow("s3:GetObject", "arn:aws:s3:::app-data/*"),
            allow("sqs:SendMessage", f"arn:aws:sqs:us-east-1:{ACCOUNT}:app-jobs"),
            allow("logs:PutLogEvents", f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:app:*"),
            allow("iam:ListRoles", "*"),
            allow("sqs:ListQueues", "*"),
            allow("ecr:GetAuthorizationToken", "*"),
        ])}),
    change("aws_iam_policy.session_s3", "aws_iam_policy", "session_s3", {
        "name": "app-session-s3", "path": "/", "arn": f"arn:aws:iam::{ACCOUNT}:policy/app-session-s3", "id": "app-session-s3",
        "description": "",
        "policy": doc([allow("s3:GetObject", "arn:aws:s3:::app-data/*")])}),
    # The text of this session policy is known only after apply.
    change("aws_iam_policy.session_computed", "aws_iam_policy", "session_computed", {
        "name": "app-session-computed", "path": "/", "arn": f"arn:aws:iam::{ACCOUNT}:policy/app-session-computed",
        "id": "app-session-computed", "description": ""},
        unknown={"policy": True},
        expressions={"name": {"constant_value": "app-session-computed"},
                     "policy": {"references": ["data.aws_iam_policy_document.session.json", "data.aws_iam_policy_document.session"]}}),
    # The endpoint policy allows one action only.
    change("aws_vpc_endpoint.sqs", "aws_vpc_endpoint", "sqs", {
        "service_name": "com.amazonaws.us-east-1.sqs", "vpc_id": "vpc-0", "id": "vpce-0",
        "policy": doc([{"Effect": "Allow", "Principal": "*", "Action": "sqs:ReceiveMessage", "Resource": "*"}])}),
    # The text of this endpoint policy is known only after apply.
    change("aws_vpc_endpoint.logs_computed", "aws_vpc_endpoint", "logs_computed", {
        "service_name": "com.amazonaws.us-east-1.logs", "vpc_id": "vpc-0", "id": "vpce-1"},
        unknown={"policy": True},
        expressions={"service_name": {"constant_value": "com.amazonaws.us-east-1.logs"},
                     "policy": {"references": ["data.aws_iam_policy_document.logs.json", "data.aws_iam_policy_document.logs"]}}),
    # The buckets enforce bucket owner ownership, so their objects have no
    # ACL that decides a need.
    change("aws_s3_bucket_ownership_controls.worker_data", "aws_s3_bucket_ownership_controls", "worker_data", {
        "bucket": "app-worker-data", "id": "app-worker-data",
        "rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        expressions={"bucket": {"references": ["aws_s3_bucket.worker_data.id", "aws_s3_bucket.worker_data"]}, "rule": {}}),
    change("aws_s3_bucket_ownership_controls.worker_session", "aws_s3_bucket_ownership_controls", "worker_session", {
        "bucket": "app-worker-session", "id": "app-worker-session",
        "rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        expressions={"bucket": {"references": ["aws_s3_bucket.worker_session.id", "aws_s3_bucket.worker_session"]}, "rule": {}}),
    change("aws_s3_bucket_ownership_controls.worker_denied_session", "aws_s3_bucket_ownership_controls", "worker_denied_session", {
        "bucket": "app-worker-denied-session", "id": "app-worker-denied-session",
        "rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        expressions={"bucket": {"references": ["aws_s3_bucket.worker_denied_session.id", "aws_s3_bucket.worker_denied_session"]}, "rule": {}}),
    # A bucket policy that grants the worker role's ARN directly, which a
    # session policy limits as a permissions boundary does.
    change("aws_s3_bucket.worker_data", "aws_s3_bucket", "worker_data", {
        "bucket": "app-worker-data", "arn": "arn:aws:s3:::app-worker-data", "id": "app-worker-data", "force_destroy": False}),
    change("aws_s3_bucket_policy.worker_data", "aws_s3_bucket_policy", "worker_data", {
        "bucket": "app-worker-data", "id": "app-worker-data", "policy": doc([{
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app-worker-data/*",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/app-worker"}}])},
        expressions={"policy": {}, "bucket": {"references": ["aws_s3_bucket.worker_data.id", "aws_s3_bucket.worker_data"]}}),
    # The ECR Docker endpoint: its needs are ecr actions.
    change("aws_vpc_endpoint.ecr_dkr", "aws_vpc_endpoint", "ecr_dkr", {
        "service_name": "com.amazonaws.us-east-1.ecr.dkr", "vpc_id": "vpc-0", "id": "vpce-3",
        "policy": doc([{"Effect": "Allow", "Principal": "*", "Action": "logs:PutLogEvents", "Resource": "*"}])}),
    # An endpoint for an endpoint service of another provider: AWS gives its
    # policy no effect.
    change("aws_vpc_endpoint.gwlb", "aws_vpc_endpoint", "gwlb", {
        "service_name": "com.amazonaws.vpce.us-east-1.vpce-svc-0abc", "vpc_id": "vpc-0", "id": "vpce-4",
        "policy": doc([{"Effect": "Allow", "Principal": "*", "Action": "logs:PutLogEvents", "Resource": "*"}])}),
    # A bucket policy that grants a session of the worker role, which a
    # session policy does not limit.
    change("aws_s3_bucket.worker_session", "aws_s3_bucket", "worker_session", {
        "bucket": "app-worker-session", "arn": "arn:aws:s3:::app-worker-session", "id": "app-worker-session", "force_destroy": False}),
    change("aws_s3_bucket_policy.worker_session", "aws_s3_bucket_policy", "worker_session", {
        "bucket": "app-worker-session", "id": "app-worker-session", "policy": doc([{
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app-worker-session/*",
            "Principal": {"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/app-worker/session"}}])},
        expressions={"policy": {}, "bucket": {"references": ["aws_s3_bucket.worker_session.id", "aws_s3_bucket.worker_session"]}}),
    # A permissions boundary that explicitly denies s3:GetObject on one
    # bucket, and a bucket policy that grants a session of the role: neither a
    # session policy nor the boundary's implicit deny limits the session grant,
    # but the boundary's explicit Deny still denies it.
    change("aws_iam_policy.deny_worker_session", "aws_iam_policy", "deny_worker_session", {
        "name": "app-deny-worker-session", "path": "/", "arn": f"arn:aws:iam::{ACCOUNT}:policy/app-deny-worker-session",
        "id": "app-deny-worker-session", "description": "",
        "policy": doc([{"Effect": "Allow", "Action": "*", "Resource": "*"},
                       {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app-worker-denied-session/*"}])}),
    change("aws_iam_role.worker_denied", "aws_iam_role", "worker_denied", {
        "assume_role_policy": doc([{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]),
        "name": "app-worker-denied", "path": "/", "permissions_boundary": f"arn:aws:iam::{ACCOUNT}:policy/app-deny-worker-session",
        "arn": f"arn:aws:iam::{ACCOUNT}:role/app-worker-denied", "id": "app-worker-denied",
        "inline_policy": [], "managed_policy_arns": []}),
    change("aws_s3_bucket.worker_denied_session", "aws_s3_bucket", "worker_denied_session", {
        "bucket": "app-worker-denied-session", "arn": "arn:aws:s3:::app-worker-denied-session", "id": "app-worker-denied-session", "force_destroy": False}),
    change("aws_s3_bucket_policy.worker_denied_session", "aws_s3_bucket_policy", "worker_denied_session", {
        "bucket": "app-worker-denied-session", "id": "app-worker-denied-session", "policy": doc([{
            "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app-worker-denied-session/*",
            "Principal": {"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/app-worker-denied/session"}}])},
        expressions={"policy": {}, "bucket": {"references": ["aws_s3_bucket.worker_denied_session.id", "aws_s3_bucket.worker_denied_session"]}}),
    # No policy is configured, so AWS attaches the default policy, which allows everything.
    change("aws_vpc_endpoint.s3_default", "aws_vpc_endpoint", "s3_default", {
        "service_name": "com.amazonaws.us-east-1.s3", "vpc_id": "vpc-0", "id": "vpce-2", "policy": None}),
]

with open("testdata/principals/boundaries.json") as f:
    plan = json.load(f)
plan["resource_changes"].extend(rc for rc, _ in entries)
plan["configuration"]["root_module"]["resources"].extend(
    cfg for _, cfg in entries if cfg is not None)
with open("testdata/principals/limits.json", "w") as f:
    json.dump(plan, f, indent=2)
    f.write("\n")
