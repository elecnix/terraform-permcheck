# The configuration behind plan.json, which records how terraform's plan JSON
# shows the expressions of a computed aws_iam_policy_document and of the
# policy attribute that reads it. It needs no cloud credentials. To capture it
# again:
#
#   terraform init && terraform plan -out=plan.tfplan
#   terraform show -json plan.tfplan > plan.json
#
# plan.json is trimmed to the resources and configuration entries this capture
# is about.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.0.0"
    }
  }
}

provider "aws" {
  access_key                  = "AKIAFAKE"
  secret_key                  = "fake"
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_s3_bucket" "a" {
  bucket = "app-a"
}

resource "aws_s3_bucket" "b" {
  bucket = "app-b"
}

data "aws_iam_policy_document" "shapes" {
  statement {
    sid       = "Bare"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = [aws_s3_bucket.b.arn]
  }
  statement {
    sid       = "TemplateSlashStar"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.b.arn}/*"]
  }
  statement {
    sid       = "TemplateStar"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.b.arn}*"]
  }
  statement {
    sid       = "Join"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = [join("/", [aws_s3_bucket.b.arn, "*"])]
  }
  statement {
    sid       = "Format"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = [format("%s/*", aws_s3_bucket.b.arn)]
  }
  statement {
    sid       = "TwoRefs"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.a.arn}/${aws_s3_bucket.b.arn}"]
  }
}

resource "aws_iam_role" "task" {
  name               = "app-task"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}

resource "aws_iam_role_policy" "shapes" {
  name   = "shapes"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.shapes.json
}

resource "aws_iam_role" "reader" {
  name               = "app-reader"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }] })
}

resource "aws_iam_role_policy" "direct" {
  name   = "direct"
  role   = aws_iam_role.reader.id
  policy = data.aws_iam_policy_document.shapes.json
}
resource "aws_iam_role_policy" "replaced" {
  name   = "replaced"
  role   = aws_iam_role.reader.id
  policy = replace(data.aws_iam_policy_document.shapes.json, "s3:GetObject", "ssm:GetParameter")
}
resource "aws_iam_role_policy" "trimmed" {
  name   = "trimmed"
  role   = aws_iam_role.reader.id
  policy = trimspace(data.aws_iam_policy_document.shapes.json)
}
resource "aws_iam_role_policy" "templated" {
  name   = "templated"
  role   = aws_iam_role.reader.id
  policy = "${data.aws_iam_policy_document.shapes.json}"
}
