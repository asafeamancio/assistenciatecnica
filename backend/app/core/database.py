"""
SuaAssistência — Conexão com Banco de Dados
SQLAlchemy 2.0 async com PostgreSQL via asyncpg.
"""

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings

# Engine async com pool otimizado para VPS 4GB
engine = create_async_engine(
    settings.DATABASE_URL,
    echo=not settings.IS_PRODUCTION,
    pool_size=10,
    max_overflow=5,
    pool_pre_ping=True,
    pool_recycle=3600,
)

# Session factory
async_session = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


# Base declarativa para todos os modelos
class Base(DeclarativeBase):
    pass


async def get_db():
    """Dependency que fornece uma sessão async do banco."""
    async with async_session() as session:
        try:
            yield session
        finally:
            await session.close()
