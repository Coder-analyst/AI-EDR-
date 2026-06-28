"""Semantic Threat Detector - vector similarity against known threat patterns"""
from typing import List, Optional
import httpx
from config import settings

# Try Qdrant
try:
    from qdrant_client import QdrantClient
    _qdrant = QdrantClient(url=settings.QDRANT_URL)
    _USE_QDRANT = True
except ImportError:
    _qdrant = None
    _USE_QDRANT = False

from .models import DetectionResult, OWASPCategory, ATLASTechnique


async def embed(text: str) -> Optional[List[float]]:
    """Get embedding from Ollama nomic-embed-text model."""
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                f"{settings.OLLAMA_BASE_URL}/api/embeddings",
                json={"model": "nomic-embed-text", "prompt": text},
            )
            resp.raise_for_status()
            return resp.json().get("embedding")
    except Exception:
        return None


async def detect(prompt: str) -> DetectionResult:
    """Search vector DB for semantically similar known threats."""
    if not _USE_QDRANT:
        return DetectionResult(detector="semantic", triggered=False,
                               details={"reason": "qdrant_unavailable"})

    vector = await embed(prompt)
    if vector is None:
        return DetectionResult(detector="semantic", triggered=False,
                               details={"reason": "embedding_failed"})

    try:
        results = _qdrant.search(
            collection_name=settings.QDRANT_COLLECTION,
            query_vector=vector,
            limit=1,
            score_threshold=settings.SEMANTIC_SIMILARITY_THRESHOLD,
        )

        if results:
            hit = results[0]
            payload = hit.payload or {}
            return DetectionResult(
                detector="semantic",
                triggered=True,
                confidence=hit.score,
                risk_contribution=35.0,
                owasp_category=payload.get("owasp_category"),
                atlas_technique=payload.get("atlas_technique"),
                details={
                    "similarity_score": hit.score,
                    "matched_threat": payload.get("label", "unknown"),
                },
            )
    except Exception:
        pass

    return DetectionResult(detector="semantic", triggered=False)
