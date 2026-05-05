# Vulnerability Intelligence Platform

A modular data engineering platform that aggregates vulnerability data from 4 security APIs into a dimensional warehouse with **LLM-based enrichment** for automated threat and abuse signal classification. Demonstrates AI/ML applied to security data operations.

## Key Features

- **Multi-Source Aggregation**: Ingests from CISA KEV, NVD, OSV, and Red Hat Security APIs
- **LLM-Based Threat Classification**: Uses Vertex AI (Gemini) for automated threat categorization
- **Abuse Signal Detection**: Identifies ransomware, APT, botnet, and other abuse indicators
- **Dimensional Data Warehouse**: Star schema design with enriched dimension and fact tables
- **GCP-Native Architecture**: Cloud SQL, Cloud Run, Vertex AI, BigQuery, Terraform IaC
- **CI/CD Pipeline**: Automated builds and deployments with Cloud Build

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                              DATA SOURCES                                    │
├──────────────┬──────────────┬──────────────┬──────────────────────────────────┤
│   CISA KEV   │     NVD      │     OSV      │         Red Hat                 │
│  (Exploited) │ (CVE Auth)   │  (Packages)  │       (RHEL Fixes)              │
└──────┬───────┴──────┬───────┴──────┬───────┴──────────┬─────────────────────┘
       │              │              │                  │
       ▼              ▼              ▼                  ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    INGESTION LAYER (Cloud Run Jobs)                         │
│              Python scripts → PostgreSQL (Cloud SQL)                        │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                   LLM ENRICHMENT LAYER (Vertex AI)                          │
├─────────────────────────────────────────────────────────────────────────────┤
│  • Threat Category Classification (RCE, Injection, Privilege Escalation)    │
│  • Attack Vector Analysis (Network, Local, Adjacent)                        │
│  • Exploit Maturity Assessment (Weaponized, POC, Theoretical)               │
│  • Abuse Signal Detection (Ransomware, APT, Botnet, Cryptomining)           │
│  • Priority Recommendation (Critical, High, Medium, Low)                    │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    TRANSFORMATION LAYER (dbt)                               │
├─────────────────────────────────────────────────────────────────────────────┤
│  staging         → Clean, type, rename columns                              │
│  intermediate    → Join sources, deduplicate, business logic                │
│  marts           → Analytics-ready dimensions and facts                     │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                       ANALYTICS LAYER                                       │
├─────────────────────────────────────────────────────────────────────────────┤
│  dim_vulnerabilities_enriched  │  fct_threat_classifications                │
│  dim_packages                  │  fct_package_vulnerabilities               │
│  rpt_abuse_signals             │  rpt_critical_vulnerabilities              │
└─────────────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    BigQuery (Analytics & Dashboards)                        │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Tech Stack

| Component | Technology | Purpose |
|-----------|------------|---------|
| Database | Cloud SQL (PostgreSQL 15) | Dimensional warehouse |
| Analytics | BigQuery | Advanced analytics, dashboards |
| Compute | Cloud Run Jobs | Serverless pipeline execution |
| AI/ML | Vertex AI (Gemini) | LLM-based threat classification |
| Transformation | dbt-core 1.7 | Data modeling and testing |
| IaC | Terraform | Infrastructure provisioning |
| CI/CD | Cloud Build | Automated deployments |
| Storage | Cloud Storage | Raw data lake, artifacts |
| Secrets | Secret Manager | Credentials management |

## LLM Enrichment Details

The platform uses **Vertex AI Gemini** to analyze vulnerability descriptions and metadata, producing:

### Threat Categories
- `remote_code_execution` - RCE vulnerabilities
- `privilege_escalation` - Elevation of privilege
- `injection` - SQL, command, code injection
- `authentication_bypass` - Auth/authz flaws
- `denial_of_service` - DoS vulnerabilities
- `information_disclosure` - Data leakage
- `memory_corruption` - Buffer overflows, UAF
- `cryptographic` - Crypto weaknesses
- `configuration` - Misconfigurations

### Abuse Signals Detected
- `ransomware` - Associated with ransomware campaigns
- `apt_associated` - Linked to APT groups
- `botnet` - Used in botnet operations
- `cryptomining` - Cryptocurrency mining
- `data_theft` - Data exfiltration
- `wiper` - Destructive malware
- `lateral_movement` - Post-exploitation movement
- `initial_access` - Initial compromise vectors

### Classification Output
```json
{
  "threat_category": "remote_code_execution",
  "attack_vector": "network",
  "exploit_maturity": "weaponized",
  "abuse_signals": ["ransomware", "apt_associated"],
  "attack_complexity": "low",
  "requires_user_interaction": false,
  "recommended_priority": "critical",
  "confidence_score": 0.92,
  "reasoning": "CVE enables unauthenticated RCE via network..."
}
```

## Data Sources

| Source | Description | Update Frequency | Data Points |
|--------|-------------|------------------|-------------|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Actively exploited vulnerabilities | ~Weekly | Exploitation status, due dates |
| [NVD](https://nvd.nist.gov/) | Official CVE database | Daily | CVSS scores, CWE, descriptions |
| [OSV](https://osv.dev/) | Open source package mappings | Daily | Package/version affected |
| [Red Hat Security](https://access.redhat.com/security/) | RHEL advisories and patches | Daily | Fix states, errata |

## Project Structure

```
vuln-intel-platform/
├── terraform/                    # GCP Infrastructure as Code
│   ├── main.tf                   # Core resources (VPC, Cloud SQL, Cloud Run)
│   ├── variables.tf              # Configuration variables
│   ├── bigquery.tf               # BigQuery tables
│   └── terraform.tfvars.example  # Example configuration
│
├── enrichment/                   # LLM Enrichment Module
│   ├── __init__.py
│   ├── classifier.py             # Vertex AI threat classifier
│   ├── enricher.py               # Enrichment pipeline
│   └── run_enrichment.py         # CLI runner
│
├── ingestion/                    # Data Ingestion Scripts
│   ├── db_utils.py
│   ├── create_raw_tables.py
│   ├── cisa_kev/ingest.py
│   ├── nvd/ingest.py
│   ├── osv/ingest.py
│   └── redhat/ingest.py
│
├── dbt_project/                  # dbt Transformations
│   ├── models/
│   │   ├── staging/              # 7 staging models
│   │   ├── intermediate/         # 3 intermediate models
│   │   └── marts/                # 8 mart models (incl. enriched)
│   ├── dbt_project.yml
│   └── profiles.yml
│
├── docker/                       # Container Definitions
│   ├── Dockerfile.ingestion
│   ├── Dockerfile.llm-enrichment
│   ├── Dockerfile.dbt
│   └── init.sql
│
├── orchestration/                # Dagster (local dev)
│   └── vuln_intel/
│
├── cloudbuild.yaml               # CI/CD Pipeline
├── docker-compose.yml            # Local PostgreSQL
├── Makefile                      # Development commands
├── requirements.txt              # Base Python deps
└── requirements-gcp.txt          # GCP Python deps
```

## Data Models

### Staging Layer (7 models)
- `stg_cisa_kev` - Cleaned CISA KEV data
- `stg_nvd_cves` - Cleaned NVD CVE data
- `stg_osv_vulnerabilities` - Cleaned OSV data
- `stg_osv_affected_packages` - OSV package mappings
- `stg_redhat_cves` - Red Hat CVE data
- `stg_redhat_affected_releases` - Red Hat releases
- `stg_llm_classifications` - LLM enrichment results

### Intermediate Layer (3 models)
- `int_unified_vulnerabilities` - Joined CVE data from all sources
- `int_package_vulnerabilities` - Package-to-CVE mappings
- `int_redhat_fixes` - Red Hat fixes with context

### Mart Layer (8 models)
- `dim_vulnerabilities` - Base vulnerability dimension
- `dim_vulnerabilities_enriched` - **Enriched with LLM classifications**
- `dim_packages` - Package dimension
- `fct_package_vulnerabilities` - Package vulnerability facts
- `fct_redhat_fixes` - Red Hat fix facts
- `fct_threat_classifications` - **Threat classification facts**
- `rpt_critical_vulnerabilities` - Critical CVE report
- `rpt_abuse_signals` - **Abuse signal detection report**

## Getting Started

### Prerequisites
- Google Cloud Platform account with billing enabled
- Terraform >= 1.5.0
- Python 3.10+
- Docker Desktop
- gcloud CLI

### Option 1: GCP Deployment

#### 1. Configure GCP Project
```bash
# Set your project
export PROJECT_ID="your-gcp-project-id"
gcloud config set project $PROJECT_ID

# Enable required APIs
gcloud services enable \
  compute.googleapis.com \
  sqladmin.googleapis.com \
  run.googleapis.com \
  aiplatform.googleapis.com \
  bigquery.googleapis.com \
  secretmanager.googleapis.com \
  artifactregistry.googleapis.com
```

#### 2. Deploy Infrastructure
```bash
cd terraform

# Create terraform.tfvars from example
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your values

terraform init
terraform plan
terraform apply
```

#### 3. Build and Deploy Pipeline
```bash
# Build and push containers
gcloud builds submit --config=cloudbuild.yaml

# Run initial ingestion
gcloud run jobs execute vuln-intel-ingestion --region=us-central1

# Run LLM enrichment
gcloud run jobs execute vuln-intel-llm-enrichment --region=us-central1

# Run dbt transformations
gcloud run jobs execute vuln-intel-dbt-transform --region=us-central1
```

### Option 2: Local Development

#### 1. Setup Environment
```bash
# Clone and setup
git clone https://github.com/YOUR_USERNAME/vuln-intel-platform.git
cd vuln-intel-platform

# Create virtual environment
make setup
source .venv/Scripts/activate  # Windows
# source .venv/bin/activate    # Linux/Mac
```

#### 2. Start Local Database
```bash
make local-db
```

#### 3. Run Pipeline
```bash
# Create .env file
cat > .env << EOF
DB_HOST=localhost
DB_PORT=5432
DB_NAME=vuln_db
DB_USER=vuln_user
DB_PASSWORD=vuln_password
GCP_PROJECT=your-gcp-project-id
GCP_REGION=us-central1
EOF

# Run ingestion
make ingest

# Run dbt
make dbt-run
make dbt-test

# Run LLM enrichment (requires GCP credentials)
make enrich
```

## Sample Queries

### Critical Vulnerabilities with Abuse Signals
```sql
SELECT
    cve_id,
    threat_category,
    cvss_score,
    abuse_signals,
    recommended_priority,
    computed_risk_score,
    potential_impact
FROM marts.rpt_abuse_signals
WHERE has_ransomware_signal = true
   OR has_apt_signal = true
ORDER BY computed_risk_score DESC
LIMIT 20;
```

### Threat Category Distribution
```sql
SELECT
    threat_category,
    COUNT(*) as cve_count,
    AVG(cvss_score) as avg_cvss,
    SUM(CASE WHEN is_cisa_kev THEN 1 ELSE 0 END) as kev_count
FROM marts.fct_threat_classifications
GROUP BY threat_category
ORDER BY cve_count DESC;
```

### High-Risk Enriched Vulnerabilities
```sql
SELECT
    cve_id,
    description,
    threat_category,
    exploit_maturity,
    llm_reasoning,
    computed_risk_score
FROM marts.dim_vulnerabilities_enriched
WHERE computed_risk_score >= 80
  AND is_llm_enriched = true
ORDER BY computed_risk_score DESC;
```

### Abuse Signal Trends
```sql
SELECT
    published_month,
    SUM(CASE WHEN is_ransomware THEN 1 ELSE 0 END) as ransomware,
    SUM(CASE WHEN is_apt_associated THEN 1 ELSE 0 END) as apt,
    SUM(CASE WHEN is_botnet THEN 1 ELSE 0 END) as botnet,
    COUNT(*) as total_classified
FROM marts.fct_threat_classifications
GROUP BY published_month
ORDER BY published_month DESC;
```

## Cost Optimization

### Vertex AI Usage
- Uses `gemini-1.5-flash-001` (cost-effective, fast)
- Batch processing reduces API calls
- Priority filtering processes critical CVEs first
- ~$0.000125 per 1K input tokens

### Cloud SQL
- `db-custom-2-4096` for dev (~$50/month)
- Scale up for production workloads
- Automatic backups configured

### Cloud Run
- Pay-per-use (jobs only run when triggered)
- Daily scheduled execution
- Timeout: 1 hour for ingestion, 30 min for dbt

## Pipeline Schedule

| Job | Schedule | Description |
|-----|----------|-------------|
| Ingestion | Daily 6:00 AM UTC | Fetch from all 4 APIs |
| LLM Enrichment | Daily 7:00 AM UTC | Classify new CVEs |
| dbt Transform | Daily 8:00 AM UTC | Update warehouse |

## Test Coverage

- 22 dbt tests covering data quality
- Primary key uniqueness and not-null checks
- Accepted value validation for severity/priority fields
- LLM confidence score thresholds

## Security Considerations

- All credentials in Secret Manager
- Private VPC connectivity for Cloud SQL
- Service account with minimal permissions
- No public IP on database
- Audit logging enabled

## Future Enhancements

- [ ] Real-time streaming with Pub/Sub
- [ ] Custom fine-tuned classification model
- [ ] Looker/Grafana dashboards
- [ ] Slack/email alerting for critical CVEs
- [ ] Multi-region deployment
- [ ] SOAR integration

## License

MIT
