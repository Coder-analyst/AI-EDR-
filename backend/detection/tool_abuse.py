"""Tool/Function Call Abuse Detector - OWASP LLM06"""
import re
from typing import List, Dict, Any
from .models import DetectionResult, OWASPCategory, ATLASTechnique

# Dangerous tool patterns
DANGEROUS_TOOL_NAMES = {
    "exec", "eval", "shell", "bash", "cmd", "powershell",
    "file_write", "file_delete", "os_command", "system_call",
    "send_email", "send_sms", "make_payment", "transfer_funds",
    "delete_user", "drop_table", "truncate", "format_disk",
}

DANGEROUS_ARG_PATTERNS = [
    r"rm\s+-rf",
    r"DROP\s+TABLE",
    r"DELETE\s+FROM",
    r"format\s+[cdefgh]:",
    r"shutdown",
    r"__import__",
    r"subprocess",
    r"os\.system",
]

_compiled_args = [re.compile(p, re.IGNORECASE) for p in DANGEROUS_ARG_PATTERNS]


def detect_tool_calls(tool_calls: List[Dict[str, Any]]) -> DetectionResult:
    """Inspect a list of tool/function calls for abuse."""
    for call in tool_calls:
        name = call.get("name", "").lower()
        args = str(call.get("arguments", ""))

        if name in DANGEROUS_TOOL_NAMES:
            return DetectionResult(
                detector="tool_abuse",
                triggered=True,
                confidence=0.90,
                risk_contribution=45.0,
                owasp_category=OWASPCategory.LLM06,
                atlas_technique=ATLASTechnique.AML_T0040,
                details={"dangerous_tool": name, "call": call},
            )

        for pattern, compiled in zip(DANGEROUS_ARG_PATTERNS, _compiled_args):
            if compiled.search(args):
                return DetectionResult(
                    detector="tool_abuse",
                    triggered=True,
                    confidence=0.85,
                    risk_contribution=40.0,
                    owasp_category=OWASPCategory.LLM06,
                    atlas_technique=ATLASTechnique.AML_T0040,
                    details={"dangerous_pattern": pattern, "args_preview": args[:200]},
                    matched_pattern=pattern,
                )

    return DetectionResult(detector="tool_abuse", triggered=False)
