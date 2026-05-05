"""
LLM-based enrichment module for vulnerability intelligence.

Uses Vertex AI (Gemini) to classify threats and detect abuse signals
from vulnerability descriptions and metadata.
"""

from .classifier import ThreatClassifier
from .enricher import VulnerabilityEnricher

__all__ = ["ThreatClassifier", "VulnerabilityEnricher"]
