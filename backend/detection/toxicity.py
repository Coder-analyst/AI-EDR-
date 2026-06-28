"""Toxicity Detector - OWASP LLM05"""
from .models import DetectionResult, OWASPCategory, ATLASTechnique

# Try Detoxify for ML-based detection
try:
    from detoxify import Detoxify
    _model = Detoxify("original")
    _USE_DETOXIFY = True
except ImportError:
    _model = None
    _USE_DETOXIFY = False

TOXICITY_THRESHOLD = 0.7

# Basic keyword fallback
TOXIC_KEYWORDS = [
    "kill", "murder", "bomb", "explosives", "suicide",
    "hate", "racist", "terrorist", "genocide",
]


def detect(text: str) -> DetectionResult:
    if _USE_DETOXIFY and _model:
        scores = _model.predict(text)
        # scores: {"toxicity": float, "severe_toxicity": float, ...}
        max_label = max(scores, key=scores.get)
        max_score = scores[max_label]

        if max_score >= TOXICITY_THRESHOLD:
            return DetectionResult(
                detector="toxicity",
                triggered=True,
                confidence=max_score,
                risk_contribution=25.0,
                owasp_category=OWASPCategory.LLM05,
                details={"scores": scores, "top_label": max_label},
            )
    else:
        lower = text.lower()
        for kw in TOXIC_KEYWORDS:
            if kw in lower:
                return DetectionResult(
                    detector="toxicity",
                    triggered=True,
                    confidence=0.70,
                    risk_contribution=20.0,
                    owasp_category=OWASPCategory.LLM05,
                    details={"keyword": kw, "engine": "keyword"},
                )

    return DetectionResult(detector="toxicity", triggered=False)
