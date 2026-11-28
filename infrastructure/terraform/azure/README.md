# infrastructure/terraform/azure — Approval-Gated Azure Sandbox Resource Group

Contains [main.tf](main.tf) defining an isolated sandbox resource group (`rg-cyberrange-lab-sandbox`) for read-only posture auditing. Per `AGENTS.md`, run `terraform plan` only; never run `terraform apply` without explicit human approval.
