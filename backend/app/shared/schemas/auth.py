"""
SuaAssistência — Schemas de Autenticação
Validação Pydantic para login, refresh, perfil e troca de senha.
"""

from datetime import datetime
from typing import Optional
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


class LoginRequest(BaseModel):
    """Dados de login."""
    email: EmailStr
    password: str = Field(..., min_length=6, max_length=128)


class UserPublic(BaseModel):
    """Dados públicos do usuário (sem senha, sem refresh token)."""
    id: UUID
    name: str
    email: str
    role: str
    phone: Optional[str] = None
    is_active: bool
    tenant_id: Optional[UUID] = None
    permissions: dict = {}
    last_login_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class LoginResponse(BaseModel):
    """Resposta do login: access token + dados do usuário."""
    access_token: str
    token_type: str = "bearer"
    user: UserPublic


class RefreshResponse(BaseModel):
    """Resposta do refresh: novo access token."""
    access_token: str
    token_type: str = "bearer"


class PasswordChange(BaseModel):
    """Dados para troca de senha."""
    current_password: str = Field(..., min_length=6, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)
