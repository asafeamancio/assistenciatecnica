"""
SuaAssistência — Módulo de Autenticação
Endpoints: login, refresh, logout, perfil, troca de senha.

Segurança:
- Rate limiting no login (5/min por IP)
- Refresh token em cookie httpOnly
- Access token com 15 min de expiração
- Lock temporário após 5 falhas
- Logs de auditoria em toda ação crítica
"""

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

import structlog
from fastapi import APIRouter, Cookie, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.middleware import limiter
from app.core.security import (
    TokenData,
    create_access_token,
    create_refresh_token,
    get_current_user,
    hash_password,
    verify_password,
    verify_refresh_token,
)
from app.shared.models import AuditLog, User
from app.shared.schemas.auth import (
    LoginRequest,
    LoginResponse,
    PasswordChange,
    RefreshResponse,
    UserPublic,
)

router = APIRouter(prefix="/auth", tags=["Autenticação"])
logger = structlog.get_logger()

INVALID_CREDENTIALS_MSG = "Email ou senha incorretos"
MAX_FAILED_ATTEMPTS = 5


async def create_audit_log(
    db: AsyncSession,
    action: str,
    user_id: Optional[UUID] = None,
    entity_type: Optional[str] = None,
    entity_id: Optional[UUID] = None,
    ip_address: Optional[str] = None,
    extra_data: Optional[dict] = None,
) -> None:
    """Registra ação na tabela audit_logs."""
    log = AuditLog(
        user_id=user_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        ip_address=ip_address,
        extra_data=extra_data or {},
    )
    db.add(log)


def set_refresh_cookie(response: Response, refresh_token: str) -> None:
    """Define cookie httpOnly com refresh token."""
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=settings.IS_PRODUCTION,
        samesite="lax",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 24 * 3600,
        path="/api/auth",
    )


@router.post(
    "/login",
    response_model=LoginResponse,
    summary="Login de usuário",
)
@limiter.limit(settings.RATE_LIMIT_LOGIN)
async def login(
    request: Request,
    response: Response,
    credentials: LoginRequest,
    db: AsyncSession = Depends(get_db),
) -> LoginResponse:
    """Autentica usuário. Rate limited, com lock após 5 falhas."""
    client_ip = request.client.host if request.client else "unknown"

    result = await db.execute(
        select(User).where(User.email == credentials.email.lower())
    )
    user = result.scalar_one_or_none()

    if not user:
        logger.warning("login_failed_user_not_found", email=credentials.email, ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS_MSG,
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Conta desativada. Entre em contato com o suporte.",
        )

    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Conta bloqueada temporariamente. Tente novamente mais tarde.",
        )

    if not verify_password(credentials.password, user.password_hash):
        user.failed_login_attempts = (user.failed_login_attempts or 0) + 1

        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=15)
            logger.warning(
                "account_locked",
                user_id=str(user.id),
                ip=client_ip,
                attempts=user.failed_login_attempts,
            )

        await create_audit_log(
            db,
            action="login_failed",
            user_id=user.id,
            ip_address=client_ip,
            extra_data={"reason": "wrong_password"},
        )
        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=INVALID_CREDENTIALS_MSG,
        )

    # Login bem-sucedido
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = datetime.now(timezone.utc)
    user.last_login_ip = client_ip

    token_data = TokenData(
        user_id=user.id,
        email=user.email,
        role=user.role,
        tenant_id=user.tenant_id,
        name=user.name,
    )
    access_token = create_access_token(token_data)
    refresh_token = create_refresh_token(user.id)

    user.refresh_token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()

    await create_audit_log(
        db,
        action="login_success",
        user_id=user.id,
        entity_type="user",
        entity_id=user.id,
        ip_address=client_ip,
    )
    await db.commit()

    set_refresh_cookie(response, refresh_token)
    logger.info("login_success", user_id=str(user.id), role=user.role)

    return LoginResponse(
        access_token=access_token,
        user=UserPublic.model_validate(user),
    )


@router.post(
    "/refresh",
    response_model=RefreshResponse,
    summary="Renovar access token",
)
async def refresh_token_endpoint(
    request: Request,
    response: Response,
    refresh_token: Optional[str] = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
) -> RefreshResponse:
    """Renova access token via refresh token do cookie httpOnly."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Sessão expirada. Faça login novamente.",
    )

    if not refresh_token:
        raise credentials_exception

    try:
        user_id = verify_refresh_token(refresh_token)
    except HTTPException:
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()

    if not user or not user.is_active:
        raise credentials_exception

    # Valida hash do refresh token armazenado
    token_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
    if user.refresh_token_hash != token_hash:
        # Possível roubo de token
        user.refresh_token_hash = None
        await db.commit()
        logger.warning("refresh_token_reuse_detected", user_id=str(user.id))
        raise credentials_exception

    # Rotação de tokens
    token_data = TokenData(
        user_id=user.id,
        email=user.email,
        role=user.role,
        tenant_id=user.tenant_id,
        name=user.name,
    )
    new_access_token = create_access_token(token_data)
    new_refresh_token = create_refresh_token(user.id)

    user.refresh_token_hash = hashlib.sha256(new_refresh_token.encode()).hexdigest()
    await db.commit()

    set_refresh_cookie(response, new_refresh_token)

    return RefreshResponse(access_token=new_access_token)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Logout",
)
async def logout(
    request: Request,
    response: Response,
    current_user: TokenData = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Invalida refresh token e remove cookie."""
    result = await db.execute(select(User).where(User.id == current_user.user_id))
    user = result.scalar_one_or_none()

    if user:
        user.refresh_token_hash = None

    client_ip = request.client.host if request.client else "unknown"
    await create_audit_log(
        db,
        action="logout",
        user_id=current_user.user_id,
        ip_address=client_ip,
    )
    await db.commit()

    response.delete_cookie(key="refresh_token", path="/api/auth")
    logger.info("logout", user_id=str(current_user.user_id))


@router.get(
    "/me",
    response_model=UserPublic,
    summary="Dados do usuário atual",
)
async def get_me(
    current_user: TokenData = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> UserPublic:
    """Retorna dados do usuário autenticado (do banco, não do token)."""
    result = await db.execute(select(User).where(User.id == current_user.user_id))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Usuário não encontrado",
        )

    return UserPublic.model_validate(user)


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Alterar senha",
)
async def change_password(
    request: Request,
    data: PasswordChange,
    current_user: TokenData = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Altera senha do usuário. Invalida todas as sessões."""
    result = await db.execute(select(User).where(User.id == current_user.user_id))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(status_code=404, detail="Usuário não encontrado")

    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Senha atual incorreta",
        )

    user.password_hash = hash_password(data.new_password)
    user.refresh_token_hash = None

    client_ip = request.client.host if request.client else "unknown"
    await create_audit_log(
        db,
        action="password_changed",
        user_id=user.id,
        entity_type="user",
        entity_id=user.id,
        ip_address=client_ip,
    )
    await db.commit()

    logger.info("password_changed", user_id=str(user.id))
