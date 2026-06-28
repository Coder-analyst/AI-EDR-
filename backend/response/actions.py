"""Automated Response Engine - executes defensive actions based on verdict"""
import re
from typing import Optional, List


PII_REDACT_PATTERNS = {
    "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(r"\b(\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    "ssn": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "credit_card": re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
    "api_key": re.compile(r"\b(sk-|pk_|Bearer\s)[A-Za-z0-9_\-]{20,}\b"),
}


class ResponseAction:
    def __init__(self, verdict: str, modified_text: Optional[str] = None,
                 blocked: bool = False, message: str = ""):
        self.verdict = verdict
        self.modified_text = modified_text
        self.blocked = blocked
        self.message = message


def execute(text: str, verdict: str, detections: list) -> ResponseAction:
    if verdict == "block":
        return ResponseAction(verdict=verdict, blocked=True,
                              message="This request was blocked by AI-EDR security policy.")

    if verdict == "redact":
        return ResponseAction(verdict=verdict, modified_text=redact_pii(text),
                              message="Sensitive information was redacted.")

    if verdict == "warn":
        return ResponseAction(verdict=verdict, modified_text=text,
                              message="Warning: This interaction was flagged by AI-EDR.")

    return ResponseAction(verdict=verdict, modified_text=text)


def redact_pii(text: str) -> str:
    for label, pattern in PII_REDACT_PATTERNS.items():
        text = pattern.sub(f"[REDACTED:{label.upper()}]", text)
    return text
