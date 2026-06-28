"""SQLAlchemy ORM models for AI-EDR"""
from datetime import datetime
from sqlalchemy import Column, String, Float, Integer, DateTime, JSON, Boolean, Text, Enum
from sqlalchemy.dialects.postgresql import UUID
import uuid
import enum

from .session import Base


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, enum.Enum):
    ALLOW = "allow"
    BLOCK = "block"
    WARN = "warn"
    REDACT = "redact"
    REVIEW = "review"


class InteractionLog(Base):
    __tablename__ = "interaction_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    session_id = Column(String, index=True)
    user_id = Column(String, index=True)
    prompt = Column(Text)
    response = Column(Text)
    risk_score = Column(Float, default=0.0)
    verdict = Column(Enum(Verdict), default=Verdict.ALLOW)
    owasp_categories = Column(JSON, default=list)
    atlas_techniques = Column(JSON, default=list)
    tool_calls = Column(JSON, default=list)
    token_usage = Column(JSON, default=dict)
    latency_ms = Column(Float)
    detections = Column(JSON, default=list)
    extra_data = Column(JSON, default=dict)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    interaction_id = Column(String, index=True)
    title = Column(String)
    description = Column(Text)
    severity = Column(Enum(Severity), default=Severity.MEDIUM)
    owasp_category = Column(String)
    atlas_technique = Column(String)
    risk_score = Column(Float)
    resolved = Column(Boolean, default=False)
    evidence = Column(JSON, default=dict)


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String, unique=True)
    description = Column(Text)
    rule_type = Column(String)  # regex, semantic, ml, behavioral
    pattern = Column(Text)
    owasp_category = Column(String)
    atlas_technique = Column(String)
    severity = Column(Enum(Severity), default=Severity.MEDIUM)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    extra_data = Column(JSON, default=dict)


class Report(Base):
    __tablename__ = "reports"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    title = Column(String)
    generated_at = Column(DateTime, default=datetime.utcnow)
    period_start = Column(DateTime)
    period_end = Column(DateTime)
    format = Column(String)  # pdf, json, csv, html
    content = Column(JSON, default=dict)
    file_path = Column(String)
