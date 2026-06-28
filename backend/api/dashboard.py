"""Dashboard statistics API"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, text
from database.session import get_db
from database.models import Alert, InteractionLog, Severity

router = APIRouter()


@router.get("/stats")
async def get_stats(db: AsyncSession = Depends(get_db)):
    total_interactions = await db.scalar(select(func.count(InteractionLog.id)))
    total_alerts = await db.scalar(select(func.count(Alert.id)))
    open_alerts = await db.scalar(
        select(func.count(Alert.id)).where(Alert.resolved == False)
    )
    critical_alerts = await db.scalar(
        select(func.count(Alert.id)).where(Alert.severity == Severity.CRITICAL)
    )
    avg_risk = await db.scalar(select(func.avg(InteractionLog.risk_score)))
    blocked = await db.scalar(
        select(func.count(InteractionLog.id)).where(
            InteractionLog.verdict == "block"
        )
    )

    return {
        "total_interactions": total_interactions or 0,
        "total_alerts": total_alerts or 0,
        "open_alerts": open_alerts or 0,
        "critical_alerts": critical_alerts or 0,
        "avg_risk_score": round(avg_risk or 0, 2),
        "blocked_requests": blocked or 0,
    }


@router.get("/recent-alerts")
async def recent_alerts(limit: int = 10, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Alert)
        .where(Alert.resolved == False)
        .order_by(Alert.timestamp.desc())
        .limit(limit)
    )
    alerts = result.scalars().all()
    return [
        {
            "id": str(a.id),
            "title": a.title,
            "severity": a.severity,
            "risk_score": a.risk_score,
            "owasp_category": a.owasp_category,
            "timestamp": a.timestamp.isoformat() if a.timestamp else None,
        }
        for a in alerts
    ]


@router.get("/owasp-distribution")
async def owasp_distribution(db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Alert.owasp_category, func.count(Alert.id))
        .group_by(Alert.owasp_category)
    )
    rows = result.all()
    return [{"category": row[0], "count": row[1]} for row in rows if row[0]]
