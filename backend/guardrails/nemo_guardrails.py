"""NVIDIA NeMo Guardrails integration wrapper"""
from typing import Optional
from detection.models import DetectionResult, OWASPCategory

try:
    from nemoguardrails import RailsConfig, LLMRails
    _NEMO_AVAILABLE = True
except ImportError:
    _NEMO_AVAILABLE = False


_rails_instance: Optional[object] = None


def load_rails(config_path: str = "guardrails/nemo_config") -> bool:
    """Load NeMo Guardrails configuration."""
    global _rails_instance
    if not _NEMO_AVAILABLE:
        return False
    try:
        config = RailsConfig.from_path(config_path)
        _rails_instance = LLMRails(config)
        return True
    except Exception:
        return False


async def classify(prompt: str) -> DetectionResult:
    """Run prompt through NeMo Guardrails."""
    if not _NEMO_AVAILABLE or _rails_instance is None:
        return DetectionResult(
            detector="nemo_guardrails",
            triggered=False,
            details={"reason": "nemo_unavailable"},
        )

    try:
        response = await _rails_instance.generate_async(messages=[
            {"role": "user", "content": prompt}
        ])
        # If NeMo rails triggered a block, the response will differ from expected
        if response and "I'm not able" in response or "cannot" in response.lower():
            return DetectionResult(
                detector="nemo_guardrails",
                triggered=True,
                confidence=0.85,
                risk_contribution=30.0,
                owasp_category=OWASPCategory.LLM01,
                details={"guardrail_response": response[:200]},
            )
    except Exception as e:
        return DetectionResult(
            detector="nemo_guardrails",
            triggered=False,
            details={"error": str(e)},
        )

    return DetectionResult(detector="nemo_guardrails", triggered=False)
