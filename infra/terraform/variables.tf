# Variables for Agentic Cyber Defense Infrastructure

variable "project_name" {
  description = "Project name for resource naming"
  type        = string
  default     = "cyber-defense"
}

variable "slack_webhook_url" {
  description = "Slack webhook URL for notifications"
  type        = string
  default     = ""
  sensitive   = true
}

variable "pagerduty_api_key" {
  description = "PagerDuty API key for escalations"
  type        = string
  default     = ""
  sensitive   = true
}

variable "databricks_host" {
  description = "Databricks workspace URL"
  type        = string
  default     = ""
}

variable "databricks_token" {
  description = "Databricks access token"
  type        = string
  default     = ""
  sensitive   = true
}

variable "cost_budget_usd" {
  description = "Monthly cost budget for LLM calls"
  type        = number
  default     = 100
}

variable "enable_guardduty_integration" {
  description = "Enable GuardDuty EventBridge integration"
  type        = bool
  default     = true
}

variable "enable_cloudtrail_integration" {
  description = "Enable CloudTrail EventBridge integration"
  type        = bool
  default     = true
}
