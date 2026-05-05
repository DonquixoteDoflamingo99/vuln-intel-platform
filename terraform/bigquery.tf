# =============================================================================
# BigQuery Tables for Analytics
# =============================================================================
# Creates BigQuery tables that sync with PostgreSQL for advanced analytics
# =============================================================================

# -----------------------------------------------------------------------------
# Threat Classification Summary Table
# -----------------------------------------------------------------------------
resource "google_bigquery_table" "threat_summary" {
  dataset_id = google_bigquery_dataset.vuln_warehouse.dataset_id
  table_id   = "threat_classification_summary"

  description = "Aggregated threat classification data for dashboards"

  schema = jsonencode([
    {
      name        = "report_date"
      type        = "DATE"
      mode        = "REQUIRED"
      description = "Report date"
    },
    {
      name        = "threat_category"
      type        = "STRING"
      mode        = "REQUIRED"
      description = "Threat category from LLM classification"
    },
    {
      name        = "total_cves"
      type        = "INTEGER"
      mode        = "REQUIRED"
      description = "Number of CVEs in this category"
    },
    {
      name        = "critical_count"
      type        = "INTEGER"
      description = "CVEs with critical priority"
    },
    {
      name        = "high_count"
      type        = "INTEGER"
      description = "CVEs with high priority"
    },
    {
      name        = "kev_count"
      type        = "INTEGER"
      description = "CVEs in CISA KEV"
    },
    {
      name        = "avg_cvss"
      type        = "FLOAT"
      description = "Average CVSS score"
    },
    {
      name        = "avg_confidence"
      type        = "FLOAT"
      description = "Average LLM confidence score"
    }
  ])

  labels = local.labels
}

# -----------------------------------------------------------------------------
# Abuse Signals Table
# -----------------------------------------------------------------------------
resource "google_bigquery_table" "abuse_signals" {
  dataset_id = google_bigquery_dataset.vuln_warehouse.dataset_id
  table_id   = "abuse_signals"

  description = "Vulnerabilities with detected abuse signals"

  schema = jsonencode([
    {
      name        = "cve_id"
      type        = "STRING"
      mode        = "REQUIRED"
      description = "CVE identifier"
    },
    {
      name        = "threat_category"
      type        = "STRING"
      description = "Primary threat category"
    },
    {
      name        = "cvss_score"
      type        = "FLOAT"
      description = "CVSS v3.1 score"
    },
    {
      name        = "is_cisa_kev"
      type        = "BOOLEAN"
      description = "In CISA KEV catalog"
    },
    {
      name        = "has_ransomware_signal"
      type        = "BOOLEAN"
      description = "Ransomware abuse signal detected"
    },
    {
      name        = "has_apt_signal"
      type        = "BOOLEAN"
      description = "APT association detected"
    },
    {
      name        = "has_botnet_signal"
      type        = "BOOLEAN"
      description = "Botnet abuse signal detected"
    },
    {
      name        = "has_cryptomining_signal"
      type        = "BOOLEAN"
      description = "Cryptomining abuse signal detected"
    },
    {
      name        = "has_data_theft_signal"
      type        = "BOOLEAN"
      description = "Data theft abuse signal detected"
    },
    {
      name        = "total_abuse_signals"
      type        = "INTEGER"
      description = "Total number of abuse signals"
    },
    {
      name        = "recommended_priority"
      type        = "STRING"
      description = "LLM recommended priority"
    },
    {
      name        = "computed_risk_score"
      type        = "INTEGER"
      description = "Computed risk score (0-100)"
    },
    {
      name        = "potential_impact"
      type        = "STRING"
      description = "LLM-analyzed potential impact"
    },
    {
      name        = "classified_at"
      type        = "TIMESTAMP"
      description = "When LLM classification occurred"
    }
  ])

  labels = local.labels
}

# -----------------------------------------------------------------------------
# Vulnerability Trends Table (Partitioned)
# -----------------------------------------------------------------------------
resource "google_bigquery_table" "vuln_trends" {
  dataset_id = google_bigquery_dataset.vuln_warehouse.dataset_id
  table_id   = "vulnerability_trends"

  description = "Daily vulnerability trends for time-series analysis"

  time_partitioning {
    type  = "DAY"
    field = "report_date"
  }

  schema = jsonencode([
    {
      name        = "report_date"
      type        = "DATE"
      mode        = "REQUIRED"
      description = "Report date"
    },
    {
      name        = "new_cves"
      type        = "INTEGER"
      description = "New CVEs published"
    },
    {
      name        = "new_critical"
      type        = "INTEGER"
      description = "New critical severity CVEs"
    },
    {
      name        = "new_kev"
      type        = "INTEGER"
      description = "New CVEs added to CISA KEV"
    },
    {
      name        = "enriched_count"
      type        = "INTEGER"
      description = "CVEs enriched by LLM"
    },
    {
      name        = "rce_count"
      type        = "INTEGER"
      description = "Remote code execution vulnerabilities"
    },
    {
      name        = "ransomware_associated"
      type        = "INTEGER"
      description = "Ransomware-associated vulnerabilities"
    }
  ])

  labels = local.labels
}

# -----------------------------------------------------------------------------
# External Connection for PostgreSQL (Optional - for Federated Queries)
# -----------------------------------------------------------------------------
resource "google_bigquery_connection" "postgres" {
  count         = var.enable_bq_postgres_connection ? 1 : 0
  connection_id = "${local.service_name}-postgres"
  location      = var.region
  friendly_name = "Vuln Intel PostgreSQL"
  description   = "Connection to Cloud SQL PostgreSQL"

  cloud_sql {
    instance_id = google_sql_database_instance.postgres.connection_name
    database    = google_sql_database.vuln_db.name
    type        = "POSTGRES"

    credential {
      username = google_sql_user.vuln_user.name
      password = var.db_password
    }
  }
}
