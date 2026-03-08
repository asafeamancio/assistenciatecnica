"""
SuaAssistência — Configuração Central
Todas as variáveis de ambiente centralizadas via pydantic-settings.
"""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Configurações carregadas de variáveis de ambiente."""

    # ── Banco de Dados ───────────────────────────────────────────────────────
    DATABASE_URL: str = "postgresql+asyncpg://suaassistencia:devpassword@db/suaassistencia"

    # ── Redis ────────────────────────────────────────────────────────────────
    REDIS_URL: str = "redis://redis:6379/0"
    CELERY_BROKER_URL: str = "redis://redis:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://redis:6379/2"

    # ── Segurança ────────────────────────────────────────────────────────────
    SECRET_KEY: str = "dev-secret-key-mude-em-producao-32chars"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # ── Admin Inicial ────────────────────────────────────────────────────────
    FIRST_ADMIN_EMAIL: str = "admin@suaassistencia.com"
    FIRST_ADMIN_PASSWORD: str = "Admin123!"
    FIRST_ADMIN_NAME: str = "Administrador"

    # ── Sistema ──────────────────────────────────────────────────────────────
    ENVIRONMENT: str = "development"
    ACTIVE_MODULE: str = "assistance"
    MAIN_DOMAIN: str = "localhost"
    CLIENT_DOMAIN: str = "localhost:5173"
    ALLOWED_ORIGINS: str = "http://localhost:3000,http://localhost:5173"

    # ── Upload ───────────────────────────────────────────────────────────────
    UPLOAD_DIR: str = "/app/uploads"
    MAX_FILE_SIZE_MB: int = 10

    # ── Rate Limiting ────────────────────────────────────────────────────────
    RATE_LIMIT_LOGIN: str = "5/minute"
    RATE_LIMIT_API: str = "100/minute"
    RATE_LIMIT_PUBLIC: str = "30/minute"

    @property
    def IS_PRODUCTION(self) -> bool:
        return self.ENVIRONMENT == "production"

    @property
    def CORS_ORIGINS(self) -> list[str]:
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
