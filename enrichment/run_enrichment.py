#!/usr/bin/env python3
"""
CLI script to run the LLM enrichment pipeline.

Usage:
    python run_enrichment.py --batch-size 50 --priority critical
    python run_enrichment.py --stats
"""

import argparse
import os
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from dotenv import load_dotenv
from enrichment.enricher import VulnerabilityEnricher

# Load environment variables
load_dotenv()


def main():
    parser = argparse.ArgumentParser(
        description="Run LLM-based vulnerability enrichment pipeline"
    )

    parser.add_argument(
        "--batch-size",
        type=int,
        default=50,
        help="Number of vulnerabilities to process (default: 50)"
    )

    parser.add_argument(
        "--priority",
        choices=["all", "critical", "kev_only", "recent"],
        default="all",
        help="Priority filter for vulnerabilities (default: all)"
    )

    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run without storing results"
    )

    parser.add_argument(
        "--stats",
        action="store_true",
        help="Show enrichment statistics and exit"
    )

    args = parser.parse_args()

    # Get configuration from environment
    db_host = os.getenv("DB_HOST", "localhost")
    db_name = os.getenv("DB_NAME", "vuln_db")
    db_user = os.getenv("DB_USER", "vuln_user")
    db_password = os.getenv("DB_PASSWORD", "vuln_password")
    db_port = int(os.getenv("DB_PORT", "5432"))

    gcp_project = os.getenv("GCP_PROJECT")
    gcp_region = os.getenv("GCP_REGION", "us-central1")
    vertex_model = os.getenv("VERTEX_AI_MODEL", "gemini-1.5-flash-001")

    if not gcp_project:
        print("Error: GCP_PROJECT environment variable is required")
        sys.exit(1)

    # Initialize enricher
    enricher = VulnerabilityEnricher(
        db_host=db_host,
        db_name=db_name,
        db_user=db_user,
        db_password=db_password,
        db_port=db_port,
        project_id=gcp_project,
        region=gcp_region,
        model_name=vertex_model
    )

    if args.stats:
        # Show statistics
        stats = enricher.get_enrichment_stats()
        print("\n=== Enrichment Statistics ===")
        print(f"Total Enriched: {stats['total_enriched']}")
        print(f"With Abuse Signals: {stats['with_abuse_signals']}")
        print(f"Avg Confidence: {stats['average_confidence']:.2f}")
        print("\nBy Threat Category:")
        for cat, count in stats['by_threat_category'].items():
            print(f"  {cat}: {count}")
        print("\nBy Priority:")
        for pri, count in stats['by_priority'].items():
            print(f"  {pri}: {count}")
        return

    # Run enrichment
    priority_filter = None if args.priority == "all" else args.priority

    print(f"\n=== Running LLM Enrichment ===")
    print(f"Batch Size: {args.batch_size}")
    print(f"Priority Filter: {args.priority}")
    print(f"Dry Run: {args.dry_run}")
    print(f"Model: {vertex_model}")
    print("")

    result = enricher.run_enrichment(
        batch_size=args.batch_size,
        priority_filter=priority_filter,
        dry_run=args.dry_run
    )

    print(f"\n=== Results ===")
    print(f"Processed: {result['processed']}")
    print(f"Success: {result['success']}")
    print(f"Failed: {result['failed']}")
    print(f"Duration: {result['duration_seconds']:.2f}s")
    if result['processed'] > 0:
        print(f"Rate: {result['vulnerabilities_per_second']:.2f} vulns/sec")


if __name__ == "__main__":
    main()
