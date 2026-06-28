"""AI-EDR: Enterprise Endpoint Detection & Response for AI Applications"""
import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from api.proxy import router as proxy_router
from api.alerts import router as alerts_router
from api.rules import router as rules_router
from api.reports import router as reports_router
from api.dashboard import router as dashboard_router
from database.session import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="AI-EDR",
    description="Enterprise Endpoint Detection & Response for AI Applications",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(proxy_router, prefix="/proxy", tags=["proxy"])
app.include_router(alerts_router, prefix="/alerts", tags=["alerts"])
app.include_router(rules_router, prefix="/rules", tags=["rules"])
app.include_router(reports_router, prefix="/reports", tags=["reports"])
app.include_router(dashboard_router, prefix="/dashboard", tags=["dashboard"])


@app.get("/health")
async def health():
    return {"status": "ok", "service": "AI-EDR"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
