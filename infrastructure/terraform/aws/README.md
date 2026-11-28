# infrastructure/terraform/aws — Approval-Gated AWS Sandbox Read-Only Role

Contains [main.tf](main.tf) defining a least-privilege read-only `SecurityAudit` IAM role and cost alert threshold in a dedicated 12-digit AWS sandbox account. Per `AGENTS.md`, run `terraform plan` only; never run `terraform apply` without explicit human approval.
