"""Reports API - generate security reports"""
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from database.session import get_db
from database.models import Alert, InteractionLog, Report

router = APIRouter()


class ReportRequest(BaseModel):
    title: str
    period_start: datetime
    period_end: datetime
    format: str = "json"  # json, pdf


@router.post("/generate")
async def generate_report(req: ReportRequest, db: AsyncSession = Depends(get_db)):
    # Gather stats for the period
    alerts_result = await db.execute(
        select(Alert).where(
            Alert.timestamp >= req.period_start,
            Alert.timestamp <= req.period_end,
        )
    )
    alerts = alerts_result.scalars().all()

    interactions_count = await db.scalar(
        select(func.count(InteractionLog.id)).where(
            InteractionLog.timestamp >= req.period_start,
            InteractionLog.timestamp <= req.period_end,
        )
    )

    blocked_count = await db.scalar(
        select(func.count(InteractionLog.id)).where(
            InteractionLog.timestamp >= req.period_start,
            InteractionLog.timestamp <= req.period_end,
            InteractionLog.verdict == "block",
        )
    )

    owasp_counts: dict = {}
    for alert in alerts:
        cat = alert.owasp_category or "Unknown"
        owasp_counts[cat] = owasp_counts.get(cat, 0) + 1

    content = {
        "title": req.title,
        "generated_at": datetime.utcnow().isoformat(),
        "period": {
            "start": req.period_start.isoformat(),
            "end": req.period_end.isoformat(),
        },
        "summary": {
            "total_interactions": interactions_count or 0,
            "total_alerts": len(alerts),
            "blocked_requests": blocked_count or 0,
            "severity_breakdown": _severity_breakdown(alerts),
            "owasp_distribution": owasp_counts,
        },
        "alerts": [
            {
                "id": str(a.id),
                "title": a.title,
                "severity": a.severity,
                "owasp_category": a.owasp_category,
                "atlas_technique": a.atlas_technique,
                "risk_score": a.risk_score,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "resolved": a.resolved,
            }
            for a in alerts
        ],
    }

    report = Report(
        title=req.title,
        period_start=req.period_start,
        period_end=req.period_end,
        format=req.format,
        content=content,
    )
    db.add(report)
    await db.commit()
    await db.refresh(report)

    return {"report_id": str(report.id), "content": content}


@router.get("/{report_id}")
async def get_report(report_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return {"report_id": str(report.id), "content": report.content}


def _severity_breakdown(alerts) -> dict:
    breakdown = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for a in alerts:
        key = str(a.severity).lower() if a.severity else "low"
        breakdown[key] = breakdown.get(key, 0) + 1
    return breakdown
