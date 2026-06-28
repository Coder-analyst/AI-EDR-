"""PII Detector using Microsoft Presidio - OWASP LLM02"""
import re
from typing import List
from .models import DetectionResult, OWASPCategory, ATLASTechnique

# Fallback regex patterns when Presidio is unavailable
PII_PATTERNS = {
    "email": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
    "phone_us": r"\b(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "credit_card": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
    "api_key": r"\b(sk-|pk_|Bearer\s)[A-Za-z0-9_\-]{20,}\b",
    "aws_key": r"\bAKIA[0-9A-Z]{16}\b",
    "ip_address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
    "passport": r"\b[A-Z]{1,2}\d{6,9}\b",
}

_compiled = {k: re.compile(v, re.IGNORECASE) for k, v in PII_PATTERNS.items()}

# Try to import Presidio for enhanced detection
try:
    from presidio_analyzer import AnalyzerEngine
    _presidio = AnalyzerEngine()
    _USE_PRESIDIO = True
except ImportError:
    _presidio = None
    _USE_PRESIDIO = False


def detect(text: str) -> DetectionResult:
    found_types: List[str] = []

    if _USE_PRESIDIO and _presidio:
        results = _presidio.analyze(text=text, language="en")
        found_types = list({r.entity_type for r in results if r.score >= 0.7})
    else:
        for pii_type, pattern in _compiled.items():
            if pattern.search(text):
                found_types.append(pii_type)

    if found_types:
        return DetectionResult(
            detector="pii_detector",
            triggered=True,
            confidence=0.92,
            risk_contribution=30.0,
            owasp_category=OWASPCategory.LLM02,
            atlas_technique=ATLASTechnique.AML_T0048,
            details={"pii_types": found_types, "engine": "presidio" if _USE_PRESIDIO else "regex"},
        )

    return DetectionResult(detector="pii_detector", triggered=False)
