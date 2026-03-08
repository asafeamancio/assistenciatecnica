"""
SuaAssistência — Módulo Central de Segurança
Responsável por: hashing de senhas, geração/verificação de JWT,
sistema de roles e permissões via Dependency Injection.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

import bcrypt
import bleach
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from pydantic import BaseModel

from app.core.config import settings


# ─── Roles disponíveis no sistema ───────────────────────────────────────────
class Role:
    ADMIN = "admin"
    TECHNICIAN = "technician"
    SHOPKEEPER = "shopkeeper"

    ALL = [ADMIN, TECHNICIAN, SHOPKEEPER]


# ─── Payload do JWT ─────────────────────────────────────────────────────────
class TokenData(BaseModel):
    """Dados extraídos do JWT após verificação."""
    user_id: UUID
    email: str
    role: str
    tenant_id: Optional[UUID] = None
    name: str


class TokenPair(BaseModel):
    """Par de tokens retornado no login."""
    access_token: str
    token_type: str = "bearer"


# ─── Hashing de Senhas ──────────────────────────────────────────────────────
def hash_password(plain_password: str) -> str:
    """
    Gera hash bcrypt da senha.
    Custo 12 (bom equilíbrio segurança/performance).
    """
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verifica senha contra hash bcrypt (seguro contra timing attacks)."""
    return bcrypt.checkpw(
        plain_password.encode("utf-8"),
        hashed_password.encode("utf-8"),
    )


# ─── JWT — Access Token ─────────────────────────────────────────────────────
def create_access_token(data: TokenData) -> str:
    """Cria JWT de curta duração (15 min padrão)."""
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload = {
        "sub": str(data.user_id),
        "email": data.email,
        "role": data.role,
        "tenant_id": str(data.tenant_id) if data.tenant_id else None,
        "name": data.name,
        "iat": now,
        "exp": expire,
        "type": "access",
    }

    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(user_id: UUID) -> str:
    """
    Cria JWT de longa duração (7 dias padrão).
    Armazenado em cookie httpOnly — nunca no localStorage.
    """
    now = datetime.now(timezone.utc)
    expire = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": expire,
        "type": "refresh",
    }

    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def verify_token(token: str, token_type: str = "access") -> TokenData:
    """Verifica e decodifica um JWT. Lança 401 se inválido."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token inválido ou expirado",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
        )
    except JWTError:
        raise credentials_exception

    if payload.get("type") != token_type:
        raise credentials_exception

    user_id = payload.get("sub")
    if not user_id:
        raise credentials_exception

    if token_type == "access":
        return TokenData(
            user_id=UUID(user_id),
            email=payload.get("email", ""),
            role=payload.get("role", ""),
            tenant_id=UUID(payload["tenant_id"]) if payload.get("tenant_id") else None,
            name=payload.get("name", ""),
        )

    # Refresh token: retorna apenas user_id
    return TokenData(
        user_id=UUID(user_id),
        email="",
        role="",
        name="",
    )


def verify_refresh_token(token: str) -> UUID:
    """Verifica refresh token e retorna user_id."""
    token_data = verify_token(token, token_type="refresh")
    return token_data.user_id


# ─── Dependencies de Autenticação ───────────────────────────────────────────
bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> TokenData:
    """Dependency: extrai e valida o usuário do Bearer token. Lança 401 se ausente."""
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token de autenticação não fornecido",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return verify_token(credentials.credentials, token_type="access")


async def get_current_user_optional(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> Optional[TokenData]:
    """Dependency: retorna usuário se autenticado, None caso contrário."""
    if not credentials:
        return None
    try:
        return verify_token(credentials.credentials, token_type="access")
    except HTTPException:
        return None


# ─── RoleChecker — Sistema de Permissões ────────────────────────────────────
class RoleChecker:
    """
    Dependency reutilizável para verificar roles.
    Lança 403 se o usuário não tiver a role necessária.
    """

    def __init__(self, allowed_roles: list[str]):
        self.allowed_roles = allowed_roles

    def __call__(
        self,
        token_data: TokenData = Depends(get_current_user),
    ) -> TokenData:
        if token_data.role not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Acesso negado para este perfil",
            )
        return token_data


# Instâncias pré-configuradas
allow_admin = RoleChecker([Role.ADMIN])
allow_technician = RoleChecker([Role.ADMIN, Role.TECHNICIAN])
allow_shopkeeper = RoleChecker([Role.ADMIN, Role.SHOPKEEPER])
allow_all_roles = RoleChecker(Role.ALL)


# ─── Sanitização de Input ───────────────────────────────────────────────────
ALLOWED_TAGS: list[str] = []
ALLOWED_ATTRIBUTES: dict = {}


def sanitize_input(text: Optional[str]) -> Optional[str]:
    """Sanitiza texto removendo HTML/scripts. Usar antes de salvar no banco."""
    if text is None:
        return None
    return bleach.clean(text, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRIBUTES, strip=True)
