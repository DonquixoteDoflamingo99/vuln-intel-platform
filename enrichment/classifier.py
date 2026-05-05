"""
LLM-based Threat Classifier using Vertex AI.

This module provides automated threat classification and abuse signal
detection using Google's Gemini models via Vertex AI.
"""

import json
import logging
from dataclasses import dataclass
from typing import Optional
from enum import Enum

import vertexai
from vertexai.generative_models import GenerativeModel, GenerationConfig

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ThreatCategory(str, Enum):
    """Primary threat categories for vulnerability classification."""
    REMOTE_CODE_EXECUTION = "remote_code_execution"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DENIAL_OF_SERVICE = "denial_of_service"
    INFORMATION_DISCLOSURE = "information_disclosure"
    AUTHENTICATION_BYPASS = "authentication_bypass"
    INJECTION = "injection"
    MEMORY_CORRUPTION = "memory_corruption"
    CRYPTOGRAPHIC = "cryptographic"
    CONFIGURATION = "configuration"
    OTHER = "other"


class AttackVector(str, Enum):
    """Attack vector classifications."""
    NETWORK = "network"
    ADJACENT_NETWORK = "adjacent_network"
    LOCAL = "local"
    PHYSICAL = "physical"


class ExploitMaturity(str, Enum):
    """Exploit maturity levels."""
    WEAPONIZED = "weaponized"
    POC_PUBLIC = "poc_public"
    POC_PRIVATE = "poc_private"
    THEORETICAL = "theoretical"
    UNKNOWN = "unknown"


class AbuseSignal(str, Enum):
    """Abuse signal indicators."""
    RANSOMWARE = "ransomware"
    APT_ASSOCIATED = "apt_associated"
    BOTNET = "botnet"
    CRYPTOMINING = "cryptomining"
    DATA_THEFT = "data_theft"
    WIPER = "wiper"
    LATERAL_MOVEMENT = "lateral_movement"
    INITIAL_ACCESS = "initial_access"
    NONE_DETECTED = "none_detected"


@dataclass
class ClassificationResult:
    """Result of LLM-based vulnerability classification."""
    cve_id: str
    threat_category: ThreatCategory
    attack_vector: AttackVector
    exploit_maturity: ExploitMaturity
    abuse_signals: list[AbuseSignal]
    affected_components: list[str]
    attack_complexity: str  # low, medium, high
    requires_user_interaction: bool
    potential_impact: str
    recommended_priority: str  # critical, high, medium, low
    confidence_score: float
    reasoning: str
    raw_response: dict

    def to_dict(self) -> dict:
        """Convert to dictionary for database storage."""
        return {
            "cve_id": self.cve_id,
            "threat_category": self.threat_category.value,
            "attack_vector": self.attack_vector.value,
            "exploit_maturity": self.exploit_maturity.value,
            "abuse_signals": [s.value for s in self.abuse_signals],
            "affected_components": self.affected_components,
            "attack_complexity": self.attack_complexity,
            "requires_user_interaction": self.requires_user_interaction,
            "potential_impact": self.potential_impact,
            "recommended_priority": self.recommended_priority,
            "confidence_score": self.confidence_score,
            "reasoning": self.reasoning,
        }


class ThreatClassifier:
    """
    LLM-based threat classifier using Vertex AI Gemini.

    Analyzes vulnerability descriptions and metadata to provide:
    - Threat categorization
    - Attack vector analysis
    - Abuse signal detection
    - Priority recommendations
    """

    CLASSIFICATION_PROMPT = """You are a cybersecurity expert analyzing vulnerability data.
Analyze the following CVE and provide a structured classification.

CVE ID: {cve_id}
Description: {description}
CVSS Score: {cvss_score}
CVSS Severity: {cvss_severity}
CWE ID: {cwe_id}
Known Exploited (CISA KEV): {is_kev}
Ransomware Associated: {ransomware_use}

Provide your analysis in the following JSON format:
{{
    "threat_category": "<one of: remote_code_execution, privilege_escalation, denial_of_service, information_disclosure, authentication_bypass, injection, memory_corruption, cryptographic, configuration, other>",
    "attack_vector": "<one of: network, adjacent_network, local, physical>",
    "exploit_maturity": "<one of: weaponized, poc_public, poc_private, theoretical, unknown>",
    "abuse_signals": ["<list of: ransomware, apt_associated, botnet, cryptomining, data_theft, wiper, lateral_movement, initial_access, none_detected>"],
    "affected_components": ["<list of affected software components, services, or protocols>"],
    "attack_complexity": "<one of: low, medium, high>",
    "requires_user_interaction": <true or false>,
    "potential_impact": "<brief description of potential business/security impact>",
    "recommended_priority": "<one of: critical, high, medium, low>",
    "confidence_score": <0.0 to 1.0>,
    "reasoning": "<brief explanation of your classification reasoning>"
}}

Important guidelines:
- If CISA KEV is true, exploit_maturity should be at least "poc_public" or higher
- If ransomware_use is "Known", include "ransomware" in abuse_signals
- Base threat_category primarily on the CWE and description
- Consider attack_vector from CVSS vector string if available
- Be conservative with confidence_score - use lower values when information is limited

Respond ONLY with the JSON object, no additional text."""

    def __init__(
        self,
        project_id: str,
        region: str = "us-central1",
        model_name: str = "gemini-1.5-flash-001"
    ):
        """
        Initialize the threat classifier.

        Args:
            project_id: GCP project ID
            region: GCP region for Vertex AI
            model_name: Gemini model to use
        """
        self.project_id = project_id
        self.region = region
        self.model_name = model_name

        # Initialize Vertex AI
        vertexai.init(project=project_id, location=region)

        self.model = GenerativeModel(model_name)
        self.generation_config = GenerationConfig(
            temperature=0.1,  # Low temperature for consistent classification
            top_p=0.8,
            top_k=40,
            max_output_tokens=1024,
        )

        logger.info(f"Initialized ThreatClassifier with model {model_name}")

    def classify(
        self,
        cve_id: str,
        description: str,
        cvss_score: Optional[float] = None,
        cvss_severity: Optional[str] = None,
        cwe_id: Optional[str] = None,
        is_kev: bool = False,
        ransomware_use: Optional[str] = None
    ) -> ClassificationResult:
        """
        Classify a vulnerability using LLM analysis.

        Args:
            cve_id: CVE identifier
            description: Vulnerability description
            cvss_score: CVSS v3.1 score
            cvss_severity: CVSS severity level
            cwe_id: CWE identifier
            is_kev: Whether in CISA KEV catalog
            ransomware_use: Ransomware association status

        Returns:
            ClassificationResult with threat analysis
        """
        prompt = self.CLASSIFICATION_PROMPT.format(
            cve_id=cve_id,
            description=description or "No description available",
            cvss_score=cvss_score or "Unknown",
            cvss_severity=cvss_severity or "Unknown",
            cwe_id=cwe_id or "Unknown",
            is_kev=is_kev,
            ransomware_use=ransomware_use or "Unknown"
        )

        try:
            response = self.model.generate_content(
                prompt,
                generation_config=self.generation_config
            )

            response_text = response.text.strip()

            # Parse JSON response
            # Handle potential markdown code blocks
            if response_text.startswith("```"):
                response_text = response_text.split("```")[1]
                if response_text.startswith("json"):
                    response_text = response_text[4:]

            result_dict = json.loads(response_text)

            return self._parse_result(cve_id, result_dict)

        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse LLM response for {cve_id}: {e}")
            return self._default_result(cve_id, str(e))
        except Exception as e:
            logger.error(f"Classification failed for {cve_id}: {e}")
            return self._default_result(cve_id, str(e))

    def _parse_result(self, cve_id: str, result_dict: dict) -> ClassificationResult:
        """Parse LLM response into ClassificationResult."""

        # Parse threat category
        threat_cat_str = result_dict.get("threat_category", "other")
        try:
            threat_category = ThreatCategory(threat_cat_str)
        except ValueError:
            threat_category = ThreatCategory.OTHER

        # Parse attack vector
        attack_vec_str = result_dict.get("attack_vector", "network")
        try:
            attack_vector = AttackVector(attack_vec_str)
        except ValueError:
            attack_vector = AttackVector.NETWORK

        # Parse exploit maturity
        exploit_mat_str = result_dict.get("exploit_maturity", "unknown")
        try:
            exploit_maturity = ExploitMaturity(exploit_mat_str)
        except ValueError:
            exploit_maturity = ExploitMaturity.UNKNOWN

        # Parse abuse signals
        abuse_signals_raw = result_dict.get("abuse_signals", [])
        abuse_signals = []
        for signal in abuse_signals_raw:
            try:
                abuse_signals.append(AbuseSignal(signal))
            except ValueError:
                continue
        if not abuse_signals:
            abuse_signals = [AbuseSignal.NONE_DETECTED]

        return ClassificationResult(
            cve_id=cve_id,
            threat_category=threat_category,
            attack_vector=attack_vector,
            exploit_maturity=exploit_maturity,
            abuse_signals=abuse_signals,
            affected_components=result_dict.get("affected_components", []),
            attack_complexity=result_dict.get("attack_complexity", "medium"),
            requires_user_interaction=result_dict.get("requires_user_interaction", False),
            potential_impact=result_dict.get("potential_impact", "Unknown"),
            recommended_priority=result_dict.get("recommended_priority", "medium"),
            confidence_score=float(result_dict.get("confidence_score", 0.5)),
            reasoning=result_dict.get("reasoning", ""),
            raw_response=result_dict
        )

    def _default_result(self, cve_id: str, error: str) -> ClassificationResult:
        """Return default result when classification fails."""
        return ClassificationResult(
            cve_id=cve_id,
            threat_category=ThreatCategory.OTHER,
            attack_vector=AttackVector.NETWORK,
            exploit_maturity=ExploitMaturity.UNKNOWN,
            abuse_signals=[AbuseSignal.NONE_DETECTED],
            affected_components=[],
            attack_complexity="unknown",
            requires_user_interaction=False,
            potential_impact="Classification failed",
            recommended_priority="medium",
            confidence_score=0.0,
            reasoning=f"Classification failed: {error}",
            raw_response={}
        )

    def classify_batch(
        self,
        vulnerabilities: list[dict],
        batch_size: int = 10
    ) -> list[ClassificationResult]:
        """
        Classify multiple vulnerabilities.

        Args:
            vulnerabilities: List of vulnerability dictionaries
            batch_size: Number of concurrent classifications

        Returns:
            List of ClassificationResult objects
        """
        results = []

        for vuln in vulnerabilities:
            result = self.classify(
                cve_id=vuln.get("cve_id"),
                description=vuln.get("description"),
                cvss_score=vuln.get("cvss_score"),
                cvss_severity=vuln.get("cvss_severity"),
                cwe_id=vuln.get("cwe_id"),
                is_kev=vuln.get("is_cisa_kev", False),
                ransomware_use=vuln.get("known_ransomware_use")
            )
            results.append(result)

        return results
