"""
Vulnerability Enrichment Pipeline.

Orchestrates the LLM-based enrichment process, fetching vulnerabilities
from the database, classifying them, and storing enrichment results.
"""

import logging
import json
from datetime import datetime
from typing import Optional
import psycopg2
from psycopg2.extras import RealDictCursor

from .classifier import ThreatClassifier, ClassificationResult

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class VulnerabilityEnricher:
    """
    Pipeline for enriching vulnerability data with LLM classifications.

    Fetches unenriched vulnerabilities from the database, runs them through
    the LLM classifier, and stores the enrichment results.
    """

    def __init__(
        self,
        db_host: str,
        db_name: str,
        db_user: str,
        db_password: str,
        db_port: int = 5432,
        project_id: str = None,
        region: str = "us-central1",
        model_name: str = "gemini-1.5-flash-001"
    ):
        """
        Initialize the enricher.

        Args:
            db_host: Database host
            db_name: Database name
            db_user: Database user
            db_password: Database password
            db_port: Database port
            project_id: GCP project ID for Vertex AI
            region: GCP region
            model_name: Vertex AI model name
        """
        self.db_config = {
            "host": db_host,
            "database": db_name,
            "user": db_user,
            "password": db_password,
            "port": db_port
        }

        self.classifier = ThreatClassifier(
            project_id=project_id,
            region=region,
            model_name=model_name
        )

        logger.info("Initialized VulnerabilityEnricher")

    def get_connection(self):
        """Get database connection."""
        return psycopg2.connect(**self.db_config)

    def ensure_enrichment_table(self):
        """Create enrichment table if it doesn't exist."""
        conn = self.get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            CREATE SCHEMA IF NOT EXISTS enrichment;
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS enrichment.llm_classifications (
                id SERIAL PRIMARY KEY,
                cve_id VARCHAR(20) NOT NULL,
                threat_category VARCHAR(50),
                attack_vector VARCHAR(30),
                exploit_maturity VARCHAR(30),
                abuse_signals JSONB,
                affected_components JSONB,
                attack_complexity VARCHAR(20),
                requires_user_interaction BOOLEAN,
                potential_impact TEXT,
                recommended_priority VARCHAR(20),
                confidence_score DECIMAL(3, 2),
                reasoning TEXT,
                model_name VARCHAR(50),
                classified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(cve_id)
            );
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_llm_class_cve_id
            ON enrichment.llm_classifications(cve_id);
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_llm_class_threat_cat
            ON enrichment.llm_classifications(threat_category);
        """)

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_llm_class_priority
            ON enrichment.llm_classifications(recommended_priority);
        """)

        conn.commit()
        cursor.close()
        conn.close()

        logger.info("Enrichment table ready")

    def get_unenriched_vulnerabilities(
        self,
        limit: int = 100,
        priority_filter: Optional[str] = None
    ) -> list[dict]:
        """
        Fetch vulnerabilities that haven't been enriched yet.

        Args:
            limit: Maximum number of vulnerabilities to fetch
            priority_filter: Optional filter ('critical', 'kev_only', 'recent')

        Returns:
            List of vulnerability dictionaries
        """
        conn = self.get_connection()
        cursor = conn.cursor(cursor_factory=RealDictCursor)

        # Base query - get from unified vulnerabilities not yet enriched
        base_query = """
            SELECT
                uv.cve_id,
                uv.description,
                uv.cvss_score,
                uv.cvss_severity,
                uv.cwe_id,
                uv.is_cisa_kev,
                uv.known_ransomware_use,
                uv.published_date
            FROM marts.dim_vulnerabilities uv
            LEFT JOIN enrichment.llm_classifications ec ON uv.cve_id = ec.cve_id
            WHERE ec.cve_id IS NULL
        """

        # Apply priority filters
        if priority_filter == "critical":
            base_query += " AND (uv.cvss_severity = 'CRITICAL' OR uv.is_cisa_kev = true)"
        elif priority_filter == "kev_only":
            base_query += " AND uv.is_cisa_kev = true"
        elif priority_filter == "recent":
            base_query += " AND uv.published_date >= CURRENT_DATE - INTERVAL '7 days'"

        # Order by priority: KEV first, then by CVSS score
        base_query += """
            ORDER BY
                uv.is_cisa_kev DESC,
                uv.cvss_score DESC NULLS LAST
            LIMIT %s
        """

        cursor.execute(base_query, (limit,))
        results = cursor.fetchall()

        cursor.close()
        conn.close()

        logger.info(f"Found {len(results)} unenriched vulnerabilities")
        return [dict(r) for r in results]

    def store_classification(self, result: ClassificationResult):
        """Store classification result in database."""
        conn = self.get_connection()
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO enrichment.llm_classifications (
                cve_id,
                threat_category,
                attack_vector,
                exploit_maturity,
                abuse_signals,
                affected_components,
                attack_complexity,
                requires_user_interaction,
                potential_impact,
                recommended_priority,
                confidence_score,
                reasoning,
                model_name
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
            )
            ON CONFLICT (cve_id) DO UPDATE SET
                threat_category = EXCLUDED.threat_category,
                attack_vector = EXCLUDED.attack_vector,
                exploit_maturity = EXCLUDED.exploit_maturity,
                abuse_signals = EXCLUDED.abuse_signals,
                affected_components = EXCLUDED.affected_components,
                attack_complexity = EXCLUDED.attack_complexity,
                requires_user_interaction = EXCLUDED.requires_user_interaction,
                potential_impact = EXCLUDED.potential_impact,
                recommended_priority = EXCLUDED.recommended_priority,
                confidence_score = EXCLUDED.confidence_score,
                reasoning = EXCLUDED.reasoning,
                model_name = EXCLUDED.model_name,
                classified_at = CURRENT_TIMESTAMP
        """, (
            result.cve_id,
            result.threat_category.value,
            result.attack_vector.value,
            result.exploit_maturity.value,
            json.dumps([s.value for s in result.abuse_signals]),
            json.dumps(result.affected_components),
            result.attack_complexity,
            result.requires_user_interaction,
            result.potential_impact,
            result.recommended_priority,
            result.confidence_score,
            result.reasoning,
            self.classifier.model_name
        ))

        conn.commit()
        cursor.close()
        conn.close()

    def run_enrichment(
        self,
        batch_size: int = 50,
        priority_filter: Optional[str] = None,
        dry_run: bool = False
    ) -> dict:
        """
        Run the enrichment pipeline.

        Args:
            batch_size: Number of vulnerabilities to process
            priority_filter: Optional priority filter
            dry_run: If True, don't store results

        Returns:
            Summary statistics
        """
        start_time = datetime.now()
        logger.info(f"Starting enrichment run at {start_time}")

        # Ensure table exists
        if not dry_run:
            self.ensure_enrichment_table()

        # Fetch vulnerabilities
        vulnerabilities = self.get_unenriched_vulnerabilities(
            limit=batch_size,
            priority_filter=priority_filter
        )

        if not vulnerabilities:
            logger.info("No unenriched vulnerabilities found")
            return {
                "processed": 0,
                "success": 0,
                "failed": 0,
                "duration_seconds": 0
            }

        # Process each vulnerability
        success_count = 0
        failed_count = 0

        for vuln in vulnerabilities:
            try:
                logger.info(f"Classifying {vuln['cve_id']}...")

                result = self.classifier.classify(
                    cve_id=vuln["cve_id"],
                    description=vuln.get("description"),
                    cvss_score=vuln.get("cvss_score"),
                    cvss_severity=vuln.get("cvss_severity"),
                    cwe_id=vuln.get("cwe_id"),
                    is_kev=vuln.get("is_cisa_kev", False),
                    ransomware_use=vuln.get("known_ransomware_use")
                )

                if not dry_run:
                    self.store_classification(result)

                logger.info(
                    f"  -> {result.threat_category.value} | "
                    f"Priority: {result.recommended_priority} | "
                    f"Confidence: {result.confidence_score:.2f}"
                )

                success_count += 1

            except Exception as e:
                logger.error(f"Failed to process {vuln['cve_id']}: {e}")
                failed_count += 1

        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()

        summary = {
            "processed": len(vulnerabilities),
            "success": success_count,
            "failed": failed_count,
            "duration_seconds": duration,
            "vulnerabilities_per_second": len(vulnerabilities) / duration if duration > 0 else 0
        }

        logger.info(f"Enrichment complete: {summary}")
        return summary

    def get_enrichment_stats(self) -> dict:
        """Get statistics about enriched vulnerabilities."""
        conn = self.get_connection()
        cursor = conn.cursor(cursor_factory=RealDictCursor)

        # Total enriched
        cursor.execute("SELECT COUNT(*) as total FROM enrichment.llm_classifications")
        total = cursor.fetchone()["total"]

        # By threat category
        cursor.execute("""
            SELECT threat_category, COUNT(*) as count
            FROM enrichment.llm_classifications
            GROUP BY threat_category
            ORDER BY count DESC
        """)
        by_category = {r["threat_category"]: r["count"] for r in cursor.fetchall()}

        # By priority
        cursor.execute("""
            SELECT recommended_priority, COUNT(*) as count
            FROM enrichment.llm_classifications
            GROUP BY recommended_priority
            ORDER BY count DESC
        """)
        by_priority = {r["recommended_priority"]: r["count"] for r in cursor.fetchall()}

        # With abuse signals (excluding none_detected)
        cursor.execute("""
            SELECT COUNT(*) as count
            FROM enrichment.llm_classifications
            WHERE abuse_signals != '["none_detected"]'::jsonb
        """)
        with_abuse_signals = cursor.fetchone()["count"]

        # Average confidence
        cursor.execute("""
            SELECT AVG(confidence_score) as avg_confidence
            FROM enrichment.llm_classifications
        """)
        avg_confidence = cursor.fetchone()["avg_confidence"]

        cursor.close()
        conn.close()

        return {
            "total_enriched": total,
            "by_threat_category": by_category,
            "by_priority": by_priority,
            "with_abuse_signals": with_abuse_signals,
            "average_confidence": float(avg_confidence) if avg_confidence else 0.0
        }
