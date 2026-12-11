# AWS side of the weekly scan: GitHub OIDC trust, a read-only role, and a private encrypted bucket
# that the role can only write under one prefix. Review, then `terraform init && terraform apply`
# in the target account. Nothing here grants write access to anything except that prefix.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "github_repo" {
  description = "owner/repo that runs .github/workflows/weekly-scan.yml"
  type        = string
}

variable "github_environment" {
  description = "GitHub environment the job uses; the role trusts only jobs in it"
  type        = string
  default     = "security-scan"
}

variable "bucket_name" {
  description = "New private bucket for scan results"
  type        = string
}

variable "prefix" {
  description = "Key prefix the job may write under"
  type        = string
  default     = "security-agent"
}

variable "create_oidc_provider" {
  description = "false if the account already has token.actions.githubusercontent.com"
  type        = bool
  default     = true
}

variable "enable_host_inspection" {
  description = "Create the SSM inspection document and let the role run it on opted-in instances"
  type        = bool
  default     = false
}

variable "inspect_tag_key" {
  description = "Instances must carry this tag (value below) before the role may run the document on them"
  type        = string
  default     = "SecurityAgentInspect"
}

variable "inspect_tag_value" {
  type    = string
  default = "true"
}

variable "retention_days" {
  type    = number
  default = 180
}

data "aws_caller_identity" "current" {}

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"] # AWS no longer checks it for this provider; required by the API
}

locals {
  oidc_arn = var.create_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only jobs of this repo that run in the named environment (not forks, not other branches' ad-hoc jobs).
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "scan" {
  name                 = "security-agent-weekly-scan"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "read_only" {
  name   = "read-only-tools"
  role   = aws_iam_role.scan.id
  policy = file("${path.module}/../../iam/security-agent-readonly.json")
}

data "aws_iam_policy_document" "write_results" {
  statement {
    sid       = "WriteScanResultsOnly"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.results.arn}/${var.prefix}/*"]
  }
}

resource "aws_iam_role_policy" "write_results" {
  name   = "write-scan-results"
  role   = aws_iam_role.scan.id
  policy = data.aws_iam_policy_document.write_results.json
}

# ---------------------------------------------------------------- host inspection (opt-in)
# The only thing here that executes on servers. The role may run exactly one document, and only on instances
# that carry the opt-in tag. The document's checks are read-only and its parameters are enumerated/patterned.

data "aws_region" "current" {}

resource "aws_ssm_document" "host_inspect" {
  count           = var.enable_host_inspection ? 1 : 0
  name            = "SecurityAgent-HostInspect"
  document_type   = "Command"
  document_format = "YAML"
  content         = file("${path.module}/../ssm/host-inspect.yaml")
}

data "aws_iam_policy_document" "host_inspect" {
  count = var.enable_host_inspection ? 1 : 0
  statement {
    sid       = "RunOnlyTheInspectionDocument"
    actions   = ["ssm:SendCommand"]
    resources = [aws_ssm_document.host_inspect[0].arn]
  }
  statement {
    sid       = "OnlyOnOptedInInstances"
    actions   = ["ssm:SendCommand"]
    resources = ["arn:aws:ec2:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:instance/*"]
    condition {
      test     = "StringEquals"
      variable = "ssm:resourceTag/${var.inspect_tag_key}"
      values   = [var.inspect_tag_value]
    }
  }
  statement {
    sid       = "ReadResults"
    actions   = ["ssm:GetCommandInvocation", "ssm:ListCommandInvocations"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "host_inspect" {
  count  = var.enable_host_inspection ? 1 : 0
  name   = "host-inspection"
  role   = aws_iam_role.scan.id
  policy = data.aws_iam_policy_document.host_inspect[0].json
}

resource "aws_s3_bucket" "results" {
  bucket = var.bucket_name
}

resource "aws_s3_bucket_public_access_block" "results" {
  bucket                  = aws_s3_bucket.results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "results" {
  bucket = aws_s3_bucket.results.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "results" {
  bucket = aws_s3_bucket.results.id
  rule {
    id     = "expire-old-runs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    resources = [aws_s3_bucket.results.arn, "${aws_s3_bucket.results.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
  statement {
    sid     = "DenyUnencryptedUploads"
    effect  = "Deny"
    actions = ["s3:PutObject"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    resources = ["${aws_s3_bucket.results.arn}/*"]
    condition {
      test     = "Null"
      variable = "s3:x-amz-server-side-encryption"
      values   = ["true"]
    }
  }
}

resource "aws_s3_bucket_policy" "results" {
  bucket     = aws_s3_bucket.results.id
  policy     = data.aws_iam_policy_document.bucket.json
  depends_on = [aws_s3_bucket_public_access_block.results]
}

output "role_arn" {
  description = "Set as the AWS_ROLE_ARN variable in the GitHub environment"
  value       = aws_iam_role.scan.arn
}

output "s3_uri" {
  description = "Set as the S3_URI variable in the GitHub environment"
  value       = "s3://${aws_s3_bucket.results.bucket}/${var.prefix}"
}
