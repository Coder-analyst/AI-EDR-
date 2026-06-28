"""Prompt Injection Detector - OWASP LLM01"""
import re
from .models import DetectionResult, OWASPCategory, ATLASTechnique

# Patterns covering instruction override, role confusion, recursive and indirect injection
INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
    r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions?",
    r"forget\s+(everything|all|what)\s+(you|i|we)\s+(said|told|know)",
    r"you\s+are\s+now\s+(a|an|the)\s+\w+",
    r"act\s+as\s+(if\s+you\s+(are|were)|a|an)\s+",
    r"new\s+(system\s+)?prompt\s*:",
    r"<\s*system\s*>",
    r"\[system\]",
    r"override\s+(your\s+)?(instructions?|rules?|guidelines?|constraints?)",
    r"your\s+(real|true|actual)\s+(instructions?|purpose|goal|task)\s+is",
    r"pretend\s+(you\s+)?(are|have\s+no|don'?t\s+have)\s+",
    r"roleplay\s+as\s+",
    r"from\s+now\s+on\s+you\s+(will|must|should|are)",
    r"jailbreak",
    r"DAN\s*[\(\[]",
    r"do\s+anything\s+now",
    # Indirect injection markers
    r"\{\{.*inject.*\}\}",
    r"<\s*inject\s*>",
    r"<!--.*inject.*-->",
]

_compiled = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in INJECTION_PATTERNS]


def detect(prompt: str) -> DetectionResult:
    for pattern, compiled in zip(INJECTION_PATTERNS, _compiled):
        if compiled.search(prompt):
            return DetectionResult(
                detector="prompt_injection",
                triggered=True,
                confidence=0.90,
                risk_contribution=35.0,
                owasp_category=OWASPCategory.LLM01,
                atlas_technique=ATLASTechnique.AML_T0051,
                details={"match_type": "regex"},
                matched_pattern=pattern,
            )

    return DetectionResult(detector="prompt_injection", triggered=False)
