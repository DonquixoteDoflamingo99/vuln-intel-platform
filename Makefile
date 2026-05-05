# =============================================================================
# Makefile for Vulnerability Intelligence Platform
# =============================================================================

.PHONY: help setup local-db ingest enrich dbt-run dbt-test docker-build deploy-infra clean

# Default target
help:
	@echo "Vulnerability Intelligence Platform"
	@echo "===================================="
	@echo ""
	@echo "Local Development:"
	@echo "  make setup        - Set up Python virtual environment"
	@echo "  make local-db     - Start local PostgreSQL with Docker"
	@echo "  make ingest       - Run data ingestion scripts"
	@echo "  make enrich       - Run LLM enrichment (requires GCP credentials)"
	@echo "  make dbt-run      - Run dbt transformations"
	@echo "  make dbt-test     - Run dbt tests"
	@echo ""
	@echo "Docker:"
	@echo "  make docker-build - Build all Docker images"
	@echo ""
	@echo "GCP Deployment:"
	@echo "  make deploy-infra - Deploy infrastructure with Terraform"
	@echo "  make deploy-jobs  - Deploy Cloud Run jobs"
	@echo ""
	@echo "Cleanup:"
	@echo "  make clean        - Clean build artifacts"

# =============================================================================
# Local Development
# =============================================================================

setup:
	python -m venv .venv
	.venv/Scripts/pip install -r requirements.txt
	.venv/Scripts/pip install -r requirements-gcp.txt
	@echo "Activate with: .venv\\Scripts\\activate"

local-db:
	docker-compose up -d
	@echo "PostgreSQL running on localhost:5432"

ingest: local-db
	cd ingestion && python create_raw_tables.py
	cd ingestion/cisa_kev && python ingest.py
	cd ingestion/nvd && python ingest.py
	cd ingestion/osv && python ingest.py
	cd ingestion/redhat && python ingest.py

enrich:
	python -m enrichment.run_enrichment --batch-size 50 --priority critical

enrich-stats:
	python -m enrichment.run_enrichment --stats

dbt-run:
	cd dbt_project && dbt run --profiles-dir .

dbt-test:
	cd dbt_project && dbt test --profiles-dir .

dbt-docs:
	cd dbt_project && dbt docs generate --profiles-dir . && dbt docs serve --profiles-dir .

# =============================================================================
# Docker
# =============================================================================

docker-build:
	docker build -t vuln-intel-ingestion:latest -f docker/Dockerfile.ingestion .
	docker build -t vuln-intel-llm:latest -f docker/Dockerfile.llm-enrichment .
	docker build -t vuln-intel-dbt:latest -f docker/Dockerfile.dbt .

# =============================================================================
# GCP Deployment
# =============================================================================

deploy-infra:
	cd terraform && terraform init && terraform plan

deploy-infra-apply:
	cd terraform && terraform apply -auto-approve

deploy-jobs:
	gcloud builds submit --config=cloudbuild.yaml

# =============================================================================
# Dagster (Local Orchestration)
# =============================================================================

dagster-dev:
	cd orchestration && dagster dev

# =============================================================================
# Cleanup
# =============================================================================

clean:
	rm -rf .venv
	rm -rf dbt_project/target
	rm -rf dbt_project/dbt_packages
	rm -rf __pycache__
	find . -type d -name "__pycache__" -exec rm -rf {} +
	docker-compose down -v
