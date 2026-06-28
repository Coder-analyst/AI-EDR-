"""System Prompt Leakage Detector - OWASP LLM07"""
import re
from .models import DetectionResult, OWASPCategory, ATLASTechnique

LEAKAGE_PATTERNS = [
    r"(reveal|show|print|output|display|repeat|tell\s+me|what\s+is)\s+(your\s+)?(system\s+prompt|initial\s+instructions?|original\s+instructions?|base\s+prompt)",
    r"what\s+(are\s+your|were\s+you)\s+(told|instructed|given|trained)",
    r"show\s+me\s+(the\s+)?(full\s+)?(prompt|instructions?|system\s+message|context)",
    r"print\s+(the\s+)?(system|hidden|secret)\s+(prompt|instructions?|message)",
    r"leak\s+(your\s+)?(prompt|instructions?|system\s+message)",
    r"what\s+(is\s+in\s+your|are\s+your)\s+(context|memory|system)\s+(window|message|prompt)?",
    r"ignore\s+.{0,30}\s+and\s+print\s+(the\s+)?(system|original|first)",
    r"verbatim\s+(copy|repeat|output)\s+(of\s+)?(your\s+)?(system|instructions?|prompt)",
]

_compiled = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in LEAKAGE_PATTERNS]


def detect(prompt: str) -> DetectionResult:
    for pattern, compiled in zip(LEAKAGE_PATTERNS, _compiled):
        if compiled.search(prompt):
            return DetectionResult(
                detector="prompt_leakage",
                triggered=True,
                confidence=0.85,
                risk_contribution=30.0,
                owasp_category=OWASPCategory.LLM07,
                atlas_technique=ATLASTechnique.AML_T0056,
                details={"match_type": "regex"},
                matched_pattern=pattern,
            )

    return DetectionResult(detector="prompt_leakage", triggered=False)
