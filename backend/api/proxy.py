"""
AI-EDR Reverse Proxy
Sits between users and LLM providers, inspecting prompts and responses.
Compatible with the OpenAI API schema.
"""
import time
import uuid
import asyncio
from typing import Optional, List, Dict, Any

import httpx
from fastapi import APIRouter, HTTPException, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from database.session import get_db
from database.models import InteractionLog, Alert, Severity
from detection.engine import analyze_prompt, analyze_response
from scoring.engine import calculate_risk_score, determine_verdict, summarize_detections
from response.actions import execute as execute_action
from guardrails.llama_guard import classify as llama_guard_classify
from config import settings

router = APIRouter()


# --- Request/Response Schemas (OpenAI-compatible) ---

class Message(BaseModel):
    role: str
    content: str


class ChatCompletionRequest(BaseModel):
    model: str = "gpt-4o"
    messages: List[Message]
    temperature: Optional[float] = 0.7
    max_tokens: Optional[int] = None
    stream: Optional[bool] = False
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Any] = None
    # AI-EDR extensions
    session_id: Optional[str] = Field(default_factory=lambda: str(uuid.uuid4()))
    user_id: Optional[str] = "anonymous"


class ProxyResponse(BaseModel):
    interaction_id: str
    verdict: str
    risk_score: float
    blocked: bool
    message: Optional[str] = None
    completion: Optional[Dict[str, Any]] = None
    detections: Optional[List[Dict]] = None


# --- Main proxy endpoint ---

@router.post("/chat/completions", response_model=ProxyResponse)
async def proxy_chat(
    request: ChatCompletionRequest,
    db: AsyncSession = Depends(get_db),
):
    interaction_id = str(uuid.uuid4())
    start_time = time.time()

    # Extract the latest user prompt
    user_messages = [m for m in request.messages if m.role == "user"]
    prompt = user_messages[-1].content if user_messages else ""

    # --- PROMPT INSPECTION ---
    prompt_detections = await analyze_prompt(
        prompt=prompt,
        tool_calls=[],
        token_count=len(prompt.split()),
    )

    # Run LlamaGuard in parallel
    guard_result = await llama_guard_classify(prompt, ollama_url=settings.OLLAMA_BASE_URL)
    prompt_detections.append(guard_result)

    risk_score = calculate_risk_score(prompt_detections)
    verdict = determine_verdict(risk_score)
    summary = summarize_detections(prompt_detections)
    action = execute_action(prompt, verdict, prompt_detections)

    # If blocked, log and return immediately
    if action.blocked:
        await _log_interaction(
            db, interaction_id, request, prompt, "",
            risk_score, verdict, prompt_detections, summary, 0,
            time.time() - start_time
        )
        await _create_alert(db, interaction_id, prompt_detections, risk_score)

        return ProxyResponse(
            interaction_id=interaction_id,
            verdict=verdict,
            risk_score=risk_score,
            blocked=True,
            message=action.message,
            detections=[_format_detection(d) for d in prompt_detections if d.triggered],
        )

    # Use potentially redacted prompt if verdict was REDACT
    forwarded_prompt = action.modified_text or prompt

    # --- FORWARD TO LLM ---
    completion_data = {}
    response_text = ""
    try:
        # Build messages with redacted prompt
        messages = [m.dict() for m in request.messages]
        messages[-1]["content"] = forwarded_prompt

        if settings.LLM_PROVIDER == "ollama":
            completion_data = await _call_ollama(messages, request)
        else:
            completion_data = await _call_openai(messages, request)

        # Extract response text
        choices = completion_data.get("choices", [])
        if choices:
            response_text = choices[0].get("message", {}).get("content", "")

    except httpx.HTTPError as e:
        raise HTTPException(status_code=502, detail=f"Upstream LLM error: {str(e)}")

    # --- RESPONSE INSPECTION ---
    response_detections = await analyze_response(response_text)
    all_detections = prompt_detections + response_detections
    final_score = calculate_risk_score(all_detections)

    latency = (time.time() - start_time) * 1000
    token_usage = completion_data.get("usage", {})

    await _log_interaction(
        db, interaction_id, request, prompt, response_text,
        final_score, verdict, all_detections, summary,
        token_usage, latency
    )

    if final_score >= settings.RISK_SCORE_WARN_THRESHOLD:
        await _create_alert(db, interaction_id, all_detections, final_score)

    return ProxyResponse(
        interaction_id=interaction_id,
        verdict=verdict,
        risk_score=final_score,
        blocked=False,
        message=action.message if verdict != "allow" else None,
        completion=completion_data,
        detections=[_format_detection(d) for d in all_detections if d.triggered],
    )


# --- Helpers ---

def _format_detection(d) -> dict:
    return {
        "detector": d.detector,
        "confidence": d.confidence,
        "risk_contribution": d.risk_contribution,
        "owasp_category": d.owasp_category,
        "atlas_technique": d.atlas_technique,
        "details": d.details,
    }


async def _log_interaction(
    db, interaction_id, request, prompt, response,
    risk_score, verdict, detections, summary, token_usage, latency
):
    log = InteractionLog(
        id=interaction_id,
        session_id=request.session_id,
        user_id=request.user_id,
        prompt=prompt,
        response=response,
        risk_score=risk_score,
        verdict=verdict,
        owasp_categories=summary.get("owasp_categories", []),
        atlas_techniques=summary.get("atlas_techniques", []),
        detections=[_format_detection(d) for d in detections if d.triggered],
        token_usage=token_usage if isinstance(token_usage, dict) else {},
        latency_ms=latency,
    )
    db.add(log)
    await db.commit()


async def _create_alert(db, interaction_id, detections, risk_score):
    triggered = [d for d in detections if d.triggered]
    if not triggered:
        return

    top = max(triggered, key=lambda d: d.risk_contribution)
    severity = (
        Severity.CRITICAL if risk_score >= 80
        else Severity.HIGH if risk_score >= 60
        else Severity.MEDIUM if risk_score >= 40
        else Severity.LOW
    )

    alert = Alert(
        interaction_id=str(interaction_id),
        title=f"AI Threat Detected: {top.detector.replace('_', ' ').title()}",
        description=f"Risk score {risk_score:.1f}. Detectors triggered: "
                    f"{', '.join(d.detector for d in triggered)}",
        severity=severity,
        owasp_category=str(top.owasp_category) if top.owasp_category else None,
        atlas_technique=str(top.atlas_technique) if top.atlas_technique else None,
        risk_score=risk_score,
        evidence={"detections": [_format_detection(d) for d in triggered]},
    )
    db.add(alert)
    await db.commit()


async def _call_ollama(messages: list, request: ChatCompletionRequest) -> dict:
    """Forward chat request to local Ollama instance."""
    model = request.model if request.model != "gpt-4o" else settings.OLLAMA_DEFAULT_MODEL
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {
            "temperature": request.temperature or 0.7,
        },
    }
    if request.max_tokens:
        payload["options"]["num_predict"] = request.max_tokens

    async with httpx.AsyncClient(timeout=120.0) as client:
        resp = await client.post(
            f"{settings.OLLAMA_BASE_URL}/api/chat",
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()

    # Normalize Ollama response to OpenAI format
    content = data.get("message", {}).get("content", "")
    return {
        "id": f"ollama-{uuid.uuid4()}",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": content},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": data.get("prompt_eval_count", 0),
            "completion_tokens": data.get("eval_count", 0),
            "total_tokens": data.get("prompt_eval_count", 0) + data.get("eval_count", 0),
        },
    }


async def _call_openai(messages: list, request: ChatCompletionRequest) -> dict:
    """Forward chat request to OpenAI."""
    payload = {
        "model": request.model,
        "messages": messages,
        "temperature": request.temperature,
        "stream": False,
    }
    if request.max_tokens:
        payload["max_tokens"] = request.max_tokens

    headers = {}
    if settings.OPENAI_API_KEY:
        headers["Authorization"] = f"Bearer {settings.OPENAI_API_KEY}"

    async with httpx.AsyncClient(timeout=60.0) as client:
        resp = await client.post(
            f"{settings.OPENAI_API_BASE}/chat/completions",
            json=payload,
            headers=headers,
        )
        resp.raise_for_status()
        return resp.json()
