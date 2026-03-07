"""
SuaAssistência — Middlewares de Segurança
Responsável por: headers de segurança, CORS, rate limiting,
logging estruturado e auditoria de requests.
"""

import time
import uuid
from typing import Callable

import structlog
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings

logger = structlog.get_logger()


# ─── Rate Limiter (SlowAPI + Redis) ─────────────────────────────────────────
limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=settings.REDIS_URL,
    default_limits=[settings.RATE_LIMIT_API],
)


# ─── Middleware: Security Headers ────────────────────────────────────────────
class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Adiciona headers de segurança obrigatórios a todas as respostas.
    Protege contra: XSS, clickjacking, MIME sniffing, HSTS bypass.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        response = await call_next(request)

        # Previne MIME type sniffing
        response.headers["X-Content-Type-Options"] = "nosniff"

        # Bloqueia iframe embedding (anti-clickjacking)
        response.headers["X-Frame-Options"] = "DENY"

        # Filtro XSS legado para browsers antigos
        response.headers["X-XSS-Protection"] = "1; mode=block"

        # Force HTTPS por 1 ano (apenas produção)
        if settings.IS_PRODUCTION:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains; preload"
            )

        # Controla informações no header Referer
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Restringe APIs do navegador acessíveis
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )

        # Content Security Policy
        csp_directives = [
            "default-src 'self'",
            "script-src 'self' 'unsafe-inline'",   # unsafe-inline para React (dev)
            "style-src 'self' 'unsafe-inline'",
            "img-src 'self' data: blob:",
            "font-src 'self'",
            "connect-src 'self' ws: wss:",          # WebSocket
            "media-src 'self' blob:",
            "object-src 'none'",
            "frame-ancestors 'none'",
        ]
        response.headers["Content-Security-Policy"] = "; ".join(csp_directives)

        return response


# ─── Middleware: Request Logging ─────────────────────────────────────────────
class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Loga todas as requisições com: método, path, status, duração, request_id.
    NUNCA loga: Authorization header, senhas, CPF completo.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        request_id = str(uuid.uuid4())[:8]
        start_time = time.perf_counter()

        # Adiciona request_id ao request state para uso nas rotas
        request.state.request_id = request_id

        # Log de entrada
        log = logger.bind(
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            client_ip=get_remote_address(request),
        )

        try:
            response = await call_next(request)
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)

            log.info(
                "request_completed",
                status_code=response.status_code,
                duration_ms=duration_ms,
            )

            # Adiciona request_id na resposta para rastreamento
            response.headers["X-Request-ID"] = request_id
            return response

        except Exception as exc:
            duration_ms = round((time.perf_counter() - start_time) * 1000, 2)
            log.error(
                "request_failed",
                duration_ms=duration_ms,
                error=str(exc)[:200],  # Limita para não expor stack trace
            )
            raise


# ─── Middleware: Tenant Detection ─────────────────────────────────────────────
class TenantMiddleware(BaseHTTPMiddleware):
    """
    Detecta o tenant a partir do subdomínio ou header customizado.
    Adiciona tenant_slug ao request.state para uso nas rotas.
    """

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        host = request.headers.get("host", "")
        main_domain = settings.MAIN_DOMAIN

        # Detecta subdomínio: loja1.assistenciatecnica.online → "loja1"
        if host.endswith(f".{main_domain}"):
            subdomain = host.replace(f".{main_domain}", "").split(".")[0]
            request.state.tenant_slug = subdomain
        else:
            # Domínio personalizado ou sem subdomínio
            request.state.tenant_slug = None

        return await call_next(request)


# ─── Setup de todos os middlewares na app ────────────────────────────────────
def setup_middlewares(app: FastAPI) -> None:
    """
    Registra todos os middlewares na aplicação FastAPI.
    A ordem importa: middlewares são executados de baixo para cima.
    """

    # CORS — deve ser o primeiro (mais externo)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,            # Necessário para cookies httpOnly
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )

    # Detecção de tenant
    app.add_middleware(TenantMiddleware)

    # Logging de requests
    app.add_middleware(RequestLoggingMiddleware)

    # Headers de segurança
    app.add_middleware(SecurityHeadersMiddleware)

    # Rate limiter
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
