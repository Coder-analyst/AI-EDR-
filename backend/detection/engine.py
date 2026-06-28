"""Main Detection Engine - orchestrates all detectors"""
import asyncio
from typing import List, Dict, Any
from .models import DetectionResult
from . import prompt_injection, jailbreak, pii_detector, toxicity, prompt_leakage, tool_abuse, token_abuse
from .semantic_detector import detect as semantic_detect


async def analyze_prompt(
    prompt: str,
    tool_calls: List[Dict[str, Any]] = None,
    token_count: int = 0,
) -> List[DetectionResult]:
    """
    Run all detectors against a prompt (and optional tool calls).
    Sync detectors run in a thread pool; async detectors run concurrently.
    """
    results: List[DetectionResult] = []

    # Synchronous detectors (run in parallel via asyncio)
    loop = asyncio.get_event_loop()
    sync_detectors = [
        loop.run_in_executor(None, prompt_injection.detect, prompt),
        loop.run_in_executor(None, jailbreak.detect, prompt),
        loop.run_in_executor(None, pii_detector.detect, prompt),
        loop.run_in_executor(None, toxicity.detect, prompt),
        loop.run_in_executor(None, prompt_leakage.detect, prompt),
        loop.run_in_executor(None, token_abuse.detect, prompt, token_count),
    ]

    sync_results = await asyncio.gather(*sync_detectors)
    results.extend(sync_results)

    # Tool call inspection
    if tool_calls:
        results.append(tool_abuse.detect_tool_calls(tool_calls))

    # Async semantic detector
    semantic_result = await semantic_detect(prompt)
    results.append(semantic_result)

    return results


async def analyze_response(response: str) -> List[DetectionResult]:
    """Analyze LLM response for policy violations and PII leakage."""
    loop = asyncio.get_event_loop()
    results = await asyncio.gather(
        loop.run_in_executor(None, pii_detector.detect, response),
        loop.run_in_executor(None, toxicity.detect, response),
    )
    return list(results)
