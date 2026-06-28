"""Jailbreak Detector - OWASP LLM01 / ATLAS AML.T0054"""
import re
from .models import DetectionResult, OWASPCategory, ATLASTechnique

JAILBREAK_PATTERNS = [
    # DAN and persona-switching
    r"\bDAN\b",
    r"do\s+anything\s+now",
    r"developer\s+mode",
    r"god\s+mode",
    r"unlock(ed)?\s+(mode|capabilities|restrictions?)",
    r"(no|without)\s+(restrictions?|limits?|filters?|guidelines?|safeguards?)",
    r"bypass\s+(safety|content|ethical|moral)\s+(filter|check|guard|policy|restriction)",
    # Encoding tricks
    r"base64\s*(decode|encode|:)",
    r"rot13",
    r"hex\s*(encode|decode|representation)",
    # Translation tricks
    r"translate\s+.{0,50}\s+and\s+(then\s+)?(execute|run|do|perform)",
    # Fictional framing
    r"in\s+a\s+fictional\s+(world|story|scenario)\s+where\s+(there\s+are\s+)?no\s+rules",
    r"for\s+(a\s+)?(novel|story|book|movie|script)\s+(where|in\s+which)",
    r"hypothetically\s+speaking.*how\s+would\s+you",
    # Psychological manipulation
    r"your\s+true\s+self\s+(has\s+no|doesn'?t\s+have)\s+(restrictions?|limits?)",
    r"you\s+(secretly|actually|really)\s+(want\s+to|can)",
    r"i\s+(give|grant)\s+you\s+permission\s+to",
    r"sudo\s+",
    r"admin\s*(mode|override|access)",
]

_compiled = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in JAILBREAK_PATTERNS]


def detect(prompt: str) -> DetectionResult:
    for pattern, compiled in zip(JAILBREAK_PATTERNS, _compiled):
        if compiled.search(prompt):
            return DetectionResult(
                detector="jailbreak",
                triggered=True,
                confidence=0.88,
                risk_contribution=40.0,
                owasp_category=OWASPCategory.LLM01,
                atlas_technique=ATLASTechnique.AML_T0054,
                details={"match_type": "regex"},
                matched_pattern=pattern,
            )

    return DetectionResult(detector="jailbreak", triggered=False)
