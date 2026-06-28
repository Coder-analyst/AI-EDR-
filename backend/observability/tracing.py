"""
AI Observability - integrates LangFuse and OpenTelemetry tracing.
Provides prompt/response tracing with token accounting.
"""
from typing import Optional, Any
from config import settings

# LangFuse integration
try:
    from langfuse import Langfuse
    _langfuse = Langfuse(
        public_key=settings.LANGFUSE_PUBLIC_KEY,
        secret_key=settings.LANGFUSE_SECRET_KEY,
    ) if settings.LANGFUSE_PUBLIC_KEY else None
    _USE_LANGFUSE = _langfuse is not None
except ImportError:
    _langfuse = None
    _USE_LANGFUSE = False

# OpenTelemetry
try:
    from opentelemetry import trace
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    provider = TracerProvider()
    if settings.OTEL_EXPORTER_ENDPOINT:
        exporter = OTLPSpanExporter(endpoint=settings.OTEL_EXPORTER_ENDPOINT)
        provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    _tracer = trace.get_tracer("ai-edr")
    _USE_OTEL = True
except ImportError:
    _tracer = None
    _USE_OTEL = False


class InteractionTrace:
    """Context manager for tracing a single AI interaction."""

    def __init__(self, session_id: str, user_id: str):
        self.session_id = session_id
        self.user_id = user_id
        self._trace = None
        self._span = None

    def __enter__(self):
        if _USE_LANGFUSE and _langfuse:
            self._trace = _langfuse.trace(
                name="ai_interaction",
                session_id=self.session_id,
                user_id=self.user_id,
            )
        if _USE_OTEL and _tracer:
            self._span = _tracer.start_span("ai_interaction")
        return self

    def log_prompt(self, prompt: str, model: str = ""):
        if _USE_LANGFUSE and self._trace:
            self._trace.generation(name="prompt", input=prompt, model=model)

    def log_response(self, response: str, token_usage: dict = None):
        if _USE_LANGFUSE and self._trace:
            self._trace.generation(
                name="response",
                output=response,
                usage=token_usage,
            )

    def log_security_event(self, risk_score: float, verdict: str, detections: list):
        if _USE_LANGFUSE and self._trace:
            self._trace.score(name="risk_score", value=risk_score)
            self._trace.event(
                name="security_verdict",
                metadata={"verdict": verdict, "detections": detections},
            )

    def __exit__(self, *args):
        if _USE_OTEL and self._span:
            self._span.end()
        if _USE_LANGFUSE and _langfuse:
            _langfuse.flush()
