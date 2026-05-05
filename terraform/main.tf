# =============================================================================
# Vulnerability Intelligence Platform - GCP Infrastructure
# =============================================================================
# This Terraform configuration deploys the complete infrastructure for the
# vulnerability intelligence platform with LLM-based threat classification.
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 5.0"
    }
  }

  # Uncomment to use GCS backend for state management
  # backend "gcs" {
  #   bucket = "your-terraform-state-bucket"
  #   prefix = "vuln-intel-platform"
  # }
}

# -----------------------------------------------------------------------------
# Provider Configuration
# -----------------------------------------------------------------------------
provider "google" {
  project = var.project_id
  region  = var.region
}

provider "google-beta" {
  project = var.project_id
  region  = var.region
}

# -----------------------------------------------------------------------------
# Local Variables
# -----------------------------------------------------------------------------
locals {
  service_name = "vuln-intel"
  labels = {
    project     = "vuln-intel-platform"
    environment = var.environment
    managed_by  = "terraform"
  }
}

# -----------------------------------------------------------------------------
# Enable Required APIs
# -----------------------------------------------------------------------------
resource "google_project_service" "apis" {
  for_each = toset([
    "compute.googleapis.com",
    "sqladmin.googleapis.com",
    "run.googleapis.com",
    "cloudbuild.googleapis.com",
    "secretmanager.googleapis.com",
    "aiplatform.googleapis.com",
    "bigquery.googleapis.com",
    "cloudscheduler.googleapis.com",
    "artifactregistry.googleapis.com",
    "vpcaccess.googleapis.com",
    "servicenetworking.googleapis.com",
  ])

  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

# -----------------------------------------------------------------------------
# Networking - VPC for Private Connectivity
# -----------------------------------------------------------------------------
resource "google_compute_network" "vpc" {
  name                    = "${local.service_name}-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "subnet" {
  name          = "${local.service_name}-subnet"
  ip_cidr_range = "10.0.0.0/24"
  region        = var.region
  network       = google_compute_network.vpc.id

  private_ip_google_access = true
}

resource "google_compute_global_address" "private_ip" {
  name          = "${local.service_name}-private-ip"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.vpc.id
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.vpc.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_ip.name]
}

# Serverless VPC Access Connector for Cloud Run
resource "google_vpc_access_connector" "connector" {
  name          = "${local.service_name}-connector"
  region        = var.region
  network       = google_compute_network.vpc.name
  ip_cidr_range = "10.8.0.0/28"
  depends_on    = [google_project_service.apis]
}

# -----------------------------------------------------------------------------
# Cloud SQL - PostgreSQL Database
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "postgres" {
  name             = "${local.service_name}-db-${var.environment}"
  database_version = "POSTGRES_15"
  region           = var.region

  depends_on = [google_service_networking_connection.private_vpc_connection]

  settings {
    tier              = var.db_tier
    availability_type = var.environment == "prod" ? "REGIONAL" : "ZONAL"
    disk_size         = var.db_disk_size
    disk_type         = "PD_SSD"

    ip_configuration {
      ipv4_enabled                                  = false
      private_network                               = google_compute_network.vpc.id
      enable_private_path_for_google_cloud_services = true
    }

    backup_configuration {
      enabled                        = true
      start_time                     = "03:00"
      point_in_time_recovery_enabled = var.environment == "prod"
      backup_retention_settings {
        retained_backups = 7
      }
    }

    maintenance_window {
      day          = 7 # Sunday
      hour         = 4
      update_track = "stable"
    }

    database_flags {
      name  = "max_connections"
      value = "100"
    }

    user_labels = local.labels
  }

  deletion_protection = var.environment == "prod"
}

resource "google_sql_database" "vuln_db" {
  name     = "vuln_db"
  instance = google_sql_database_instance.postgres.name
}

resource "google_sql_user" "vuln_user" {
  name     = "vuln_user"
  instance = google_sql_database_instance.postgres.name
  password = var.db_password
}

# -----------------------------------------------------------------------------
# Secret Manager - Store Sensitive Configuration
# -----------------------------------------------------------------------------
resource "google_secret_manager_secret" "db_password" {
  secret_id = "${local.service_name}-db-password"

  replication {
    auto {}
  }

  labels = local.labels
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "db_password" {
  secret      = google_secret_manager_secret.db_password.id
  secret_data = var.db_password
}

resource "google_secret_manager_secret" "nvd_api_key" {
  secret_id = "${local.service_name}-nvd-api-key"

  replication {
    auto {}
  }

  labels = local.labels
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "nvd_api_key" {
  secret      = google_secret_manager_secret.nvd_api_key.id
  secret_data = var.nvd_api_key
}

# -----------------------------------------------------------------------------
# Artifact Registry - Container Images
# -----------------------------------------------------------------------------
resource "google_artifact_registry_repository" "repo" {
  location      = var.region
  repository_id = "${local.service_name}-repo"
  format        = "DOCKER"
  labels        = local.labels
  depends_on    = [google_project_service.apis]
}

# -----------------------------------------------------------------------------
# Service Account for Cloud Run
# -----------------------------------------------------------------------------
resource "google_service_account" "pipeline_sa" {
  account_id   = "${local.service_name}-pipeline"
  display_name = "Vuln Intel Pipeline Service Account"
}

# Grant necessary permissions
resource "google_project_iam_member" "pipeline_roles" {
  for_each = toset([
    "roles/cloudsql.client",
    "roles/secretmanager.secretAccessor",
    "roles/aiplatform.user",
    "roles/bigquery.dataEditor",
    "roles/bigquery.jobUser",
    "roles/storage.objectViewer",
  ])

  project = var.project_id
  role    = each.value
  member  = "serviceAccount:${google_service_account.pipeline_sa.email}"
}

# -----------------------------------------------------------------------------
# Cloud Storage - Raw Data and Artifacts
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "data_lake" {
  name          = "${var.project_id}-${local.service_name}-data"
  location      = var.region
  force_destroy = var.environment != "prod"

  uniform_bucket_level_access = true

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type          = "SetStorageClass"
      storage_class = "NEARLINE"
    }
  }

  labels = local.labels
}

# -----------------------------------------------------------------------------
# BigQuery - Analytics Data Warehouse
# -----------------------------------------------------------------------------
resource "google_bigquery_dataset" "vuln_warehouse" {
  dataset_id  = "vuln_intel_warehouse"
  location    = var.region
  description = "Vulnerability Intelligence Data Warehouse with LLM Enrichment"

  labels = local.labels

  access {
    role          = "OWNER"
    user_by_email = google_service_account.pipeline_sa.email
  }

  depends_on = [google_project_service.apis]
}

# -----------------------------------------------------------------------------
# Cloud Run - Pipeline Services
# -----------------------------------------------------------------------------
resource "google_cloud_run_v2_job" "ingestion" {
  name     = "${local.service_name}-ingestion"
  location = var.region

  template {
    template {
      service_account = google_service_account.pipeline_sa.email
      timeout         = "3600s"

      vpc_access {
        connector = google_vpc_access_connector.connector.id
        egress    = "PRIVATE_RANGES_ONLY"
      }

      containers {
        image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.repo.repository_id}/ingestion:latest"

        env {
          name  = "DB_HOST"
          value = google_sql_database_instance.postgres.private_ip_address
        }
        env {
          name  = "DB_NAME"
          value = google_sql_database.vuln_db.name
        }
        env {
          name  = "DB_USER"
          value = google_sql_user.vuln_user.name
        }
        env {
          name = "DB_PASSWORD"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.db_password.secret_id
              version = "latest"
            }
          }
        }
        env {
          name = "NVD_API_KEY"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.nvd_api_key.secret_id
              version = "latest"
            }
          }
        }
        env {
          name  = "GCP_PROJECT"
          value = var.project_id
        }
        env {
          name  = "GCP_REGION"
          value = var.region
        }

        resources {
          limits = {
            cpu    = "2"
            memory = "4Gi"
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_sql_database_instance.postgres
  ]
}

resource "google_cloud_run_v2_job" "llm_enrichment" {
  name     = "${local.service_name}-llm-enrichment"
  location = var.region

  template {
    template {
      service_account = google_service_account.pipeline_sa.email
      timeout         = "3600s"

      vpc_access {
        connector = google_vpc_access_connector.connector.id
        egress    = "PRIVATE_RANGES_ONLY"
      }

      containers {
        image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.repo.repository_id}/llm-enrichment:latest"

        env {
          name  = "DB_HOST"
          value = google_sql_database_instance.postgres.private_ip_address
        }
        env {
          name  = "DB_NAME"
          value = google_sql_database.vuln_db.name
        }
        env {
          name  = "DB_USER"
          value = google_sql_user.vuln_user.name
        }
        env {
          name = "DB_PASSWORD"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.db_password.secret_id
              version = "latest"
            }
          }
        }
        env {
          name  = "GCP_PROJECT"
          value = var.project_id
        }
        env {
          name  = "GCP_REGION"
          value = var.region
        }
        env {
          name  = "VERTEX_AI_MODEL"
          value = var.vertex_ai_model
        }

        resources {
          limits = {
            cpu    = "2"
            memory = "4Gi"
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_sql_database_instance.postgres
  ]
}

resource "google_cloud_run_v2_job" "dbt_transform" {
  name     = "${local.service_name}-dbt-transform"
  location = var.region

  template {
    template {
      service_account = google_service_account.pipeline_sa.email
      timeout         = "1800s"

      vpc_access {
        connector = google_vpc_access_connector.connector.id
        egress    = "PRIVATE_RANGES_ONLY"
      }

      containers {
        image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.repo.repository_id}/dbt:latest"

        env {
          name  = "DB_HOST"
          value = google_sql_database_instance.postgres.private_ip_address
        }
        env {
          name  = "DB_NAME"
          value = google_sql_database.vuln_db.name
        }
        env {
          name  = "DB_USER"
          value = google_sql_user.vuln_user.name
        }
        env {
          name = "DB_PASSWORD"
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.db_password.secret_id
              version = "latest"
            }
          }
        }

        resources {
          limits = {
            cpu    = "1"
            memory = "2Gi"
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_sql_database_instance.postgres
  ]
}

# -----------------------------------------------------------------------------
# Cloud Scheduler - Pipeline Orchestration
# -----------------------------------------------------------------------------
resource "google_cloud_scheduler_job" "daily_pipeline" {
  name        = "${local.service_name}-daily-pipeline"
  description = "Trigger daily vulnerability ingestion and enrichment pipeline"
  region      = var.region
  schedule    = "0 6 * * *" # 6 AM daily
  time_zone   = "UTC"

  retry_config {
    retry_count = 3
  }

  http_target {
    http_method = "POST"
    uri         = "https://${var.region}-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/${var.project_id}/jobs/${google_cloud_run_v2_job.ingestion.name}:run"

    oauth_token {
      service_account_email = google_service_account.pipeline_sa.email
    }
  }

  depends_on = [google_project_service.apis]
}

# -----------------------------------------------------------------------------
# Outputs
# -----------------------------------------------------------------------------
output "database_connection" {
  description = "Cloud SQL connection details"
  value = {
    instance_name      = google_sql_database_instance.postgres.name
    private_ip         = google_sql_database_instance.postgres.private_ip_address
    connection_name    = google_sql_database_instance.postgres.connection_name
    database           = google_sql_database.vuln_db.name
  }
  sensitive = true
}

output "artifact_registry" {
  description = "Artifact Registry repository URL"
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.repo.repository_id}"
}

output "cloud_run_jobs" {
  description = "Cloud Run job names"
  value = {
    ingestion      = google_cloud_run_v2_job.ingestion.name
    llm_enrichment = google_cloud_run_v2_job.llm_enrichment.name
    dbt_transform  = google_cloud_run_v2_job.dbt_transform.name
  }
}

output "bigquery_dataset" {
  description = "BigQuery dataset ID"
  value       = google_bigquery_dataset.vuln_warehouse.dataset_id
}

output "storage_bucket" {
  description = "GCS bucket for data lake"
  value       = google_storage_bucket.data_lake.name
}
