"""Detection Rules API - CRUD for custom detection rules"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from database.session import get_db
from database.models import DetectionRule, Severity

router = APIRouter()


class RuleCreate(BaseModel):
    name: str
    description: str
    rule_type: str  # regex, semantic, behavioral
    pattern: str
    owasp_category: Optional[str] = None
    atlas_technique: Optional[str] = None
    severity: Severity = Severity.MEDIUM
    metadata: dict = {}


@router.get("/")
async def list_rules(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionRule).where(DetectionRule.enabled == True))
    rules = result.scalars().all()
    return [_serialize(r) for r in rules]


@router.post("/", status_code=201)
async def create_rule(rule: RuleCreate, db: AsyncSession = Depends(get_db)):
    db_rule = DetectionRule(**rule.dict())
    db.add(db_rule)
    await db.commit()
    await db.refresh(db_rule)
    return _serialize(db_rule)


@router.delete("/{rule_id}")
async def delete_rule(rule_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(DetectionRule).where(DetectionRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    await db.delete(rule)
    await db.commit()
    return {"status": "deleted"}


def _serialize(r: DetectionRule) -> dict:
    return {
        "id": str(r.id),
        "name": r.name,
        "description": r.description,
        "rule_type": r.rule_type,
        "pattern": r.pattern,
        "owasp_category": r.owasp_category,
        "atlas_technique": r.atlas_technique,
        "severity": r.severity,
        "enabled": r.enabled,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }
