"""
SuaAssistência — Entrypoint FastAPI
Configura app, middlewares e rotas.
"""

from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.middleware import setup_middlewares
from app.modules.auth.router import router as auth_router

logger = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup e shutdown da aplicação."""
    logger.info(
        "app_starting",
        environment=settings.ENVIRONMENT,
        module=settings.ACTIVE_MODULE,
    )
    yield
    logger.info("app_shutting_down")


app = FastAPI(
    title="SuaAssistência API",
    description="Plataforma SaaS modular para assistências técnicas",
    version="0.1.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Middlewares
setup_middlewares(app)

# Rotas
app.include_router(auth_router, prefix="/api")


@app.get("/api/health", tags=["Sistema"])
async def health_check():
    """Health check para monitoramento e Docker."""
    return JSONResponse(
        content={
            "status": "ok",
            "environment": settings.ENVIRONMENT,
            "module": settings.ACTIVE_MODULE,
        }
    )
