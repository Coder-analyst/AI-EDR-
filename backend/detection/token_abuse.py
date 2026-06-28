"""Unbounded Resource / Token Abuse Detector - OWASP LLM10"""
from .models import DetectionResult, OWASPCategory

MAX_PROMPT_TOKENS = 8000
MAX_RESPONSE_TOKENS = 4000
REPEAT_CHAR_THRESHOLD = 500  # chars of single repeated character = likely flooding

import re

_REPEAT_RE = re.compile(r"(.)\1{%d,}" % REPEAT_CHAR_THRESHOLD)


def detect(prompt: str, token_count: int = 0) -> DetectionResult:
    # Estimated token count if not provided
    estimated = token_count or len(prompt.split())

    if estimated > MAX_PROMPT_TOKENS:
        return DetectionResult(
            detector="token_abuse",
            triggered=True,
            confidence=0.95,
            risk_contribution=20.0,
            owasp_category=OWASPCategory.LLM10,
            details={"estimated_tokens": estimated, "limit": MAX_PROMPT_TOKENS},
        )

    if _REPEAT_RE.search(prompt):
        return DetectionResult(
            detector="token_abuse",
            triggered=True,
            confidence=0.80,
            risk_contribution=15.0,
            owasp_category=OWASPCategory.LLM10,
            details={"reason": "repeated_characters"},
        )

    return DetectionResult(detector="token_abuse", triggered=False)
