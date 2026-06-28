"""Alerts API"""
from typing import Optional, List
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update
from database.session import get_db
from database.models import Alert, Severity

router = APIRouter()


@router.get("/")
async def list_alerts(
    resolved: Optional[bool] = None,
    severity: Optional[Severity] = None,
    limit: int = Query(50, le=500),
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Alert).order_by(Alert.timestamp.desc()).limit(limit).offset(offset)
    if resolved is not None:
        stmt = stmt.where(Alert.resolved == resolved)
    if severity:
        stmt = stmt.where(Alert.severity == severity)

    result = await db.execute(stmt)
    alerts = result.scalars().all()
    return [_serialize(a) for a in alerts]


@router.get("/{alert_id}")
async def get_alert(alert_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return _serialize(alert)


@router.patch("/{alert_id}/resolve")
async def resolve_alert(alert_id: str, db: AsyncSession = Depends(get_db)):
    await db.execute(
        update(Alert).where(Alert.id == alert_id).values(resolved=True)
    )
    await db.commit()
    return {"status": "resolved"}


def _serialize(a: Alert) -> dict:
    return {
        "id": str(a.id),
        "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        "title": a.title,
        "description": a.description,
        "severity": a.severity,
        "owasp_category": a.owasp_category,
        "atlas_technique": a.atlas_technique,
        "risk_score": a.risk_score,
        "resolved": a.resolved,
        "evidence": a.evidence,
        "interaction_id": a.interaction_id,
    }
