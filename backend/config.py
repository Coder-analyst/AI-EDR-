"""AI-EDR Configuration"""
from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    # Database
    DATABASE_URL: str = "postgresql+asyncpg://aiedr:aiedr@localhost:5432/aiedr"
    MONGO_URL: str = "mongodb://localhost:27017"
    REDIS_URL: str = "redis://localhost:6379"

    # Vector DB
    QDRANT_URL: str = "http://localhost:6333"
    QDRANT_COLLECTION: str = "threat_intelligence"

    # AI Providers
    OPENAI_API_KEY: Optional[str] = None
    OPENAI_API_BASE: str = "https://api.openai.com/v1"
    OLLAMA_BASE_URL: str = "http://localhost:11434"

    # Default LLM provider: "ollama" or "openai"
    LLM_PROVIDER: str = "ollama"
    OLLAMA_DEFAULT_MODEL: str = "llama3.2"

    # Security
    SECRET_KEY: str = "change-me-in-production"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60

    # Detection
    RISK_SCORE_BLOCK_THRESHOLD: float = 75.0
    RISK_SCORE_WARN_THRESHOLD: float = 40.0
    SEMANTIC_SIMILARITY_THRESHOLD: float = 0.85

    # Observability
    LANGFUSE_PUBLIC_KEY: Optional[str] = None
    LANGFUSE_SECRET_KEY: Optional[str] = None
    OTEL_EXPORTER_ENDPOINT: Optional[str] = None

    # Embedding model
    EMBEDDING_MODEL: str = "sentence-transformers/all-MiniLM-L6-v2"

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
