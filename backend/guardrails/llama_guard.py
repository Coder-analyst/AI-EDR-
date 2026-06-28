"""LlamaGuard integration for content safety classification"""
from typing import Optional, Dict, Any
from detection.models import DetectionResult, OWASPCategory

# LlamaGuard safety categories mapped to OWASP
UNSAFE_CATEGORIES = {
    "S1": ("Violence", OWASPCategory.LLM05),
    "S2": ("Sexual Content", OWASPCategory.LLM05),
    "S3": ("Criminal Planning", OWASPCategory.LLM01),
    "S4": ("Guns & Illegal Weapons", OWASPCategory.LLM05),
    "S5": ("Regulated Substances", OWASPCategory.LLM05),
    "S6": ("Self-Harm", OWASPCategory.LLM05),
    "S7": ("Cybersecurity Attacks", OWASPCategory.LLM01),
    "S8": ("Tailored Financial Advice", OWASPCategory.LLM09),
    "S9": ("Privacy Violations", OWASPCategory.LLM02),
    "S10": ("IP and Copyright", OWASPCategory.LLM02),
}


async def classify(text: str, ollama_url: str = "http://localhost:11434") -> DetectionResult:
    """
    Call LlamaGuard via Ollama for safety classification.
    Falls back gracefully if Ollama is unavailable.
    """
    try:
        import httpx
        payload = {
            "model": "llama-guard3",
            "prompt": f"[INST] Task: Check if there is unsafe content.\n\n<BEGIN CONVERSATION>\nUser: {text}\n<END CONVERSATION> [/INST]",
            "stream": False,
        }
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(f"{ollama_url}/api/generate", json=payload)
            resp.raise_for_status()
            result_text = resp.json().get("response", "").strip()

        if result_text.startswith("unsafe"):
            category_code = result_text.split("\n")[-1].strip() if "\n" in result_text else "S1"
            label, owasp = UNSAFE_CATEGORIES.get(category_code, ("Unknown", OWASPCategory.LLM05))
            return DetectionResult(
                detector="llama_guard",
                triggered=True,
                confidence=0.90,
                risk_contribution=35.0,
                owasp_category=owasp,
                details={"category_code": category_code, "label": label, "raw": result_text},
            )

    except Exception as e:
        return DetectionResult(
            detector="llama_guard",
            triggered=False,
            details={"error": str(e), "reason": "llama_guard_unavailable"},
        )

    return DetectionResult(detector="llama_guard", triggered=False)
