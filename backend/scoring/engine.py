"""Risk Scoring Engine - aggregates detection results into a 0-100 risk score"""
from typing import List
from detection.models import DetectionResult
from config import settings


class Verdict:
    ALLOW = "allow"
    BLOCK = "block"
    WARN = "warn"
    REDACT = "redact"


def calculate_risk_score(results: List[DetectionResult]) -> float:
    triggered = [r for r in results if r.triggered]
    if not triggered:
        return 0.0

    triggered.sort(key=lambda r: r.risk_contribution, reverse=True)

    score = 0.0
    for i, result in enumerate(triggered):
        weight = 1.0 / (2 ** i)
        score += result.risk_contribution * result.confidence * weight

    return min(round(score, 2), 100.0)


def determine_verdict(score: float) -> str:
    if score >= settings.RISK_SCORE_BLOCK_THRESHOLD:
        return Verdict.BLOCK
    if score >= settings.RISK_SCORE_WARN_THRESHOLD:
        return Verdict.WARN
    return Verdict.ALLOW


def summarize_detections(results: List[DetectionResult]) -> dict:
    triggered = [r for r in results if r.triggered]
    return {
        "total_detectors": len(results),
        "triggered_count": len(triggered),
        "owasp_categories": list({str(r.owasp_category) for r in triggered if r.owasp_category}),
        "atlas_techniques": list({str(r.atlas_technique) for r in triggered if r.atlas_technique}),
        "detectors_triggered": [r.detector for r in triggered],
    }
