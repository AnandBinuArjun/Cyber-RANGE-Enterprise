# CyberRange Enterprise — Azure Sandbox Read-Only Audit & Cost Alert Terraform Plan (Phase 3)
# WARNING: Per AGENTS.md and ANTIGRAVITY_PROMPT.md, NEVER run `terraform apply` without explicit human approval.

terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.5.0"
    }
  }
}

variable "sandbox_subscription_id" {
  description = "Dedicated Azure sandbox subscription UUID (never a production tenant)"
  type        = string
}

resource "azurerm_resource_group" "cyberrange_lab_rg" {
  name     = "rg-cyberrange-lab-sandbox"
  location = "uksouth"
  tags = {
    Project     = "CyberRange-Enterprise"
    Environment = "Authorised-Lab-Sandbox"
    Mode        = "ReadOnly"
  }
}

output "resource_group_name" {
  value = azurerm_resource_group.cyberrange_lab_rg.name
}
