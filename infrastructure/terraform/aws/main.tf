# CyberRange Enterprise — AWS Sandbox Read-Only Audit & Budget Alert Terraform Plan (Phase 3)
# WARNING: Per AGENTS.md and ANTIGRAVITY_PROMPT.md, NEVER run `terraform apply` without explicit human approval.
# Budgets are alerts, not hard spending caps (LAB_SETUP.md).

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70.0"
    }
  }
}

variable "sandbox_account_id" {
  description = "Dedicated 12-digit AWS sandbox account ID (never a production account)"
  type        = string
  validation {
    condition     = can(regex("^\\d{12}$", var.sandbox_account_id))
    error_message = "sandbox_account_id must be a 12-digit AWS account number."
  }
}

variable "monthly_budget_limit_usd" {
  description = "Monthly cost alert threshold in USD (alert only, not a hard cap)"
  type        = string
  default     = "15.00"
}

data "aws_iam_policy_document" "cyberrange_readonly_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.sandbox_account_id}:root"]
    }
  }
}

resource "aws_iam_role" "cyberrange_readonly_auditor" {
  name               = "cyberrange-lab-readonly-auditor"
  assume_role_policy = data.aws_iam_policy_document.cyberrange_readonly_trust.json
  tags = {
    Project     = "CyberRange-Enterprise"
    Environment = "Authorised-Lab-Sandbox"
    Mode        = "ReadOnly"
  }
}

resource "aws_iam_role_policy_attachment" "security_audit_readonly" {
  role       = aws_iam_role.cyberrange_readonly_auditor.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

output "readonly_auditor_role_arn" {
  value       = aws_iam_role.cyberrange_readonly_auditor.arn
  description = "ARN of the least-privilege read-only auditor role for CyberRange Enterprise"
}
