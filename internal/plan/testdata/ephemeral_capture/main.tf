# The configuration behind plan.json, which shows where `terraform show -json`
# puts an ephemeral resource: nowhere. It needs no cloud credentials, because
# aws_eks_cluster_auth only presigns an STS request locally. To capture it
# again with terraform 1.17.3 and provider v6.72.0:
#
#   terraform init && terraform plan -out=plan.tfplan
#   terraform show -json plan.tfplan > plan.json
#
# plan.json drops timestamp.

terraform {
  required_version = ">= 1.10"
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

ephemeral "aws_eks_cluster_auth" "cluster" {
  name = "demo"
}

resource "aws_sqs_queue" "q" {
  name = "demo-queue"
}
