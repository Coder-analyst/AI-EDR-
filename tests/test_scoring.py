"""Unit tests for the scoring engine"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "backend"))

from detection.models import DetectionResult, OWASPCategory
from scoring.engine import calculate_risk_score, determine_verdict
from database.models import Verdict


def make_result(triggered, contribution, confidence=0.9):
    return DetectionResult(
        detector="test",
        triggered=triggered,
        confidence=confidence,
        risk_contribution=contribution,
    )


class TestRiskScoring:
    def test_no_detections_returns_zero(self):
        results = [make_result(False, 0), make_result(False, 0)]
        assert calculate_risk_score(results) == 0.0

    def test_single_high_confidence_hit(self):
        results = [make_result(True, 40.0, 1.0)]
        score = calculate_risk_score(results)
        assert score == 40.0

    def test_multiple_hits_do_not_exceed_100(self):
        results = [make_result(True, 80.0, 1.0) for _ in range(5)]
        score = calculate_risk_score(results)
        assert score <= 100.0

    def test_verdict_block_above_threshold(self):
        assert determine_verdict(80.0) == Verdict.BLOCK

    def test_verdict_warn_mid_range(self):
        assert determine_verdict(50.0) == Verdict.WARN

    def test_verdict_allow_low_score(self):
        assert determine_verdict(10.0) == Verdict.ALLOW
