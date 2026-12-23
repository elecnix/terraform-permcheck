# The configuration behind plan.json, which shows where `terraform show -json`
# puts an action invocation: in action_invocations, with the lifecycle trigger
# that runs it, and in configuration.root_module.actions, gated ones too. To
# capture it again with terraform 1.17.3 and provider v6.72.0:
#
#   terraform init && terraform plan -out=plan.tfplan
#   terraform show -json plan.tfplan > plan.json
#
# plan.json drops timestamp.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.72.0"
    }
  }
}
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
action "aws_lambda_invoke" "x" {
  config {
    function_name = "my_function"
    payload       = "{}"
  }
}
action "aws_sns_publish" "gated" {
  count = 0
  config {
    topic_arn = "arn:aws:sns:us-east-1:123456789012:t"
    message   = "hi"
  }
}
resource "aws_sqs_queue" "q" {
  name = "demo-queue"
  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.aws_lambda_invoke.x]
    }
  }
}
