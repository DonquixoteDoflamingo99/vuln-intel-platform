# =============================================================================
# Terraform Variables
# =============================================================================

variable "project_id" {
  description = "GCP Project ID"
  type        = string
}

variable "region" {
  description = "GCP region for resources"
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Environment (dev, staging, prod)"
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "Environment must be dev, staging, or prod."
  }
}

# -----------------------------------------------------------------------------
# Database Configuration
# -----------------------------------------------------------------------------
variable "db_tier" {
  description = "Cloud SQL instance tier"
  type        = string
  default     = "db-custom-2-4096" # 2 vCPU, 4GB RAM
}

variable "db_disk_size" {
  description = "Cloud SQL disk size in GB"
  type        = number
  default     = 20
}

variable "db_password" {
  description = "Database password for vuln_user"
  type        = string
  sensitive   = true
}

# -----------------------------------------------------------------------------
# API Keys
# -----------------------------------------------------------------------------
variable "nvd_api_key" {
  description = "NVD API key for higher rate limits"
  type        = string
  sensitive   = true
  default     = ""
}

# -----------------------------------------------------------------------------
# Vertex AI Configuration
# -----------------------------------------------------------------------------
variable "vertex_ai_model" {
  description = "Vertex AI model for LLM enrichment"
  type        = string
  default     = "gemini-1.5-flash-001"
}

# -----------------------------------------------------------------------------
# BigQuery Configuration
# -----------------------------------------------------------------------------
variable "enable_bq_postgres_connection" {
  description = "Enable BigQuery external connection to Cloud SQL"
  type        = bool
  default     = false
}
