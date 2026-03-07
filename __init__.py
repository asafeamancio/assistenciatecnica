"""
SuaAssistência — Models SQLAlchemy
Todas as tabelas do sistema definidas com SQLAlchemy 2.0.
Baseado na especificação do SISTEMA_SUAASSISTENCIA_PROMPT.md
"""

import uuid
from datetime import datetime, timezone
from decimal import Decimal
from typing import Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.sql import func

from app.core.database import Base


# ─── Helpers ────────────────────────────────────────────────────────────────
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ─── PLANOS ──────────────────────────────────────────────────────────────────
class Plan(Base):
    """
    Define os planos disponíveis no sistema.
    Criados via seed — não pelo usuário.
    """
    __tablename__ = "plans"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(
        String(30), unique=True, nullable=False
    )  # trial | paid | custom | single

    max_logins: Mapped[int] = mapped_column(Integer, default=1)
    can_customize_logo: Mapped[bool] = mapped_column(Boolean, default=False)
    can_customize_colors: Mapped[bool] = mapped_column(Boolean, default=False)
    can_use_payment_api: Mapped[bool] = mapped_column(Boolean, default=False)
    can_add_technicians: Mapped[bool] = mapped_column(Boolean, default=False)
    custom_domain_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    features: Mapped[dict] = mapped_column(JSONB, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    # Relacionamentos
    tenants: Mapped[list["Tenant"]] = relationship("Tenant", back_populates="plan")
    users: Mapped[list["User"]] = relationship("User", back_populates="plan")


# ─── TENANTS (Lojas) ─────────────────────────────────────────────────────────
class Tenant(Base):
    """
    Representa uma loja/empresa no sistema.
    Cada tenant tem schema PostgreSQL isolado (multi-tenant).
    """
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    slug: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    custom_domain: Mapped[Optional[str]] = mapped_column(String(150))
    domain_verified: Mapped[bool] = mapped_column(Boolean, default=False)

    plan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("plans.id"), nullable=True
    )
    plan_type: Mapped[str] = mapped_column(String(20), default="trial")

    # Modelo de comissão
    commission_model: Mapped[Optional[str]] = mapped_column(
        String(20)
    )  # percent | monthly | hybrid
    commission_value: Mapped[Optional[Decimal]] = mapped_column(Numeric(5, 2))

    # Identidade visual
    logo_url: Mapped[Optional[str]] = mapped_column(String(255))
    primary_color: Mapped[Optional[str]] = mapped_column(String(7))    # hex
    secondary_color: Mapped[Optional[str]] = mapped_column(String(7))  # hex

    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    settings: Mapped[dict] = mapped_column(JSONB, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    # Relacionamentos
    plan: Mapped[Optional["Plan"]] = relationship("Plan", back_populates="tenants")
    users: Mapped[list["User"]] = relationship("User", back_populates="tenant")
    service_orders: Mapped[list["ServiceOrder"]] = relationship(
        "ServiceOrder", back_populates="tenant"
    )
    clients: Mapped[list["Client"]] = relationship("Client", back_populates="tenant")

    __table_args__ = (
        Index("ix_tenants_slug", "slug"),
        Index("ix_tenants_custom_domain", "custom_domain"),
    )


# ─── USUÁRIOS ────────────────────────────────────────────────────────────────
class User(Base):
    """
    Usuários do sistema: Admin, Técnico e Lojista.
    CLIENTES não fazem login — acessam por hash público.
    """
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    role: Mapped[str] = mapped_column(String(20), nullable=False)
    # admin | technician | shopkeeper

    phone: Mapped[Optional[str]] = mapped_column(String(20))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)

    plan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("plans.id"), nullable=True
    )
    tenant_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=True
    )

    # Permissões extras por login (plano pago)
    permissions: Mapped[dict] = mapped_column(JSONB, default=dict)

    # Refresh token hash (para invalidação)
    refresh_token_hash: Mapped[Optional[str]] = mapped_column(String(255))

    # Rastreamento de login
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_login_ip: Mapped[Optional[str]] = mapped_column(String(45))
    failed_login_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    # Relacionamentos
    plan: Mapped[Optional["Plan"]] = relationship("Plan", back_populates="users")
    tenant: Mapped[Optional["Tenant"]] = relationship("Tenant", back_populates="users")
    audit_logs: Mapped[list["AuditLog"]] = relationship(
        "AuditLog", back_populates="user", foreign_keys="AuditLog.user_id"
    )

    __table_args__ = (
        CheckConstraint(
            "role IN ('admin', 'technician', 'shopkeeper')",
            name="ck_users_role",
        ),
        Index("ix_users_email", "email"),
        Index("ix_users_tenant_id", "tenant_id"),
        Index("ix_users_role", "role"),
    )


# ─── CLIENTES ─────────────────────────────────────────────────────────────────
class Client(Base):
    """
    Clientes das lojas. Não fazem login no sistema.
    Acessam OS via link público com hash.
    """
    __tablename__ = "clients"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    cpf: Mapped[Optional[str]] = mapped_column(String(14))  # Formato: XXX.XXX.XXX-XX
    name: Mapped[Optional[str]] = mapped_column(String(100))
    phone: Mapped[Optional[str]] = mapped_column(String(20))
    email: Mapped[Optional[str]] = mapped_column(String(150))
    address: Mapped[dict] = mapped_column(JSONB, default=dict)

    # CRM — Notas internas (não visíveis ao cliente)
    internal_notes: Mapped[list] = mapped_column(JSONB, default=list)

    credit_balance: Mapped[Decimal] = mapped_column(Numeric(10, 2), default=0)
    is_defaulter: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    # Relacionamentos
    tenant: Mapped["Tenant"] = relationship("Tenant", back_populates="clients")
    service_orders: Mapped[list["ServiceOrder"]] = relationship(
        "ServiceOrder", back_populates="client"
    )

    __table_args__ = (
        # CPF único por tenant (mesmo cliente pode existir em tenants diferentes)
        UniqueConstraint("tenant_id", "cpf", name="uq_clients_tenant_cpf"),
        Index("ix_clients_tenant_id", "tenant_id"),
        Index("ix_clients_cpf", "cpf"),
        Index("ix_clients_phone", "phone"),
    )


# ─── ORDENS DE SERVIÇO ────────────────────────────────────────────────────────
class ServiceOrder(Base):
    """
    Ordem de Serviço — entidade central do sistema.
    Campos financeiros separados por perfil (shopkeeper_price ≠ technician_cost).
    """
    __tablename__ = "service_orders"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    os_number: Mapped[str] = mapped_column(String(20), unique=True, nullable=False)
    public_hash: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tenants.id"), nullable=False
    )
    technician_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    client_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("clients.id"), nullable=True
    )
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )

    # ── Equipamento ───────────────────────────────────────
    equipment_type: Mapped[Optional[str]] = mapped_column(String(50))
    brand_model: Mapped[Optional[str]] = mapped_column(String(100))
    color: Mapped[Optional[str]] = mapped_column(String(50))
    identifier: Mapped[Optional[str]] = mapped_column(String(100))  # IMEI, serial
    entry_condition: Mapped[Optional[str]] = mapped_column(Text)
    dynamic_attributes: Mapped[dict] = mapped_column(JSONB, default=dict)

    # ── Diagnóstico ───────────────────────────────────────
    client_reported_defect: Mapped[Optional[str]] = mapped_column(Text)
    found_defect: Mapped[Optional[str]] = mapped_column(Text)
    public_comment: Mapped[Optional[str]] = mapped_column(Text)  # Visível ao cliente

    # ── Financeiro (separado por perfil) ──────────────────
    shopkeeper_price: Mapped[Optional[Decimal]] = mapped_column(Numeric(10, 2))
    technician_cost: Mapped[Optional[Decimal]] = mapped_column(Numeric(10, 2))
    parts_cost: Mapped[Optional[Decimal]] = mapped_column(Numeric(10, 2))
    delivery_cost: Mapped[Optional[Decimal]] = mapped_column(Numeric(10, 2))
    discount_value: Mapped[Optional[Decimal]] = mapped_column(Numeric(10, 2))
    discount_type: Mapped[Optional[str]] = mapped_column(String(10))  # fixed | percent

    # ── Aprovação Digital ─────────────────────────────────
    approval_client_name: Mapped[Optional[str]] = mapped_column(String(100))
    approval_client_cpf: Mapped[Optional[str]] = mapped_column(String(14))
    approval_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    approval_ip: Mapped[Optional[str]] = mapped_column(String(45))

    # ── Status ────────────────────────────────────────────
    status: Mapped[str] = mapped_column(String(30), default="received", nullable=False)
    # received | diagnosing | waiting_approval | approved |
    # in_repair | waiting_payment | done | delivered | cancelled

    cancellation_reason: Mapped[Optional[str]] = mapped_column(Text)

    # ── Controle ──────────────────────────────────────────
    priority: Mapped[int] = mapped_column(Integer, default=0)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    # Relacionamentos
    tenant: Mapped["Tenant"] = relationship("Tenant", back_populates="service_orders")
    client: Mapped[Optional["Client"]] = relationship(
        "Client", back_populates="service_orders"
    )
    technician: Mapped[Optional["User"]] = relationship(
        "User", foreign_keys=[technician_id]
    )
    creator: Mapped[Optional["User"]] = relationship(
        "User", foreign_keys=[created_by]
    )
    photos: Mapped[list["OSPhoto"]] = relationship(
        "OSPhoto", back_populates="service_order"
    )
    messages: Mapped[list["OSMessage"]] = relationship(
        "OSMessage", back_populates="service_order"
    )
    evaluations: Mapped[list["Evaluation"]] = relationship(
        "Evaluation", back_populates="service_order"
    )

    __table_args__ = (
        CheckConstraint(
            "status IN ('received','diagnosing','waiting_approval','approved',"
            "'in_repair','waiting_payment','done','delivered','cancelled',"
            "'pending_confirmation')",
            name="ck_service_orders_status",
        ),
        Index("ix_service_orders_tenant_id", "tenant_id"),
        Index("ix_service_orders_technician_id", "technician_id"),
        Index("ix_service_orders_public_hash", "public_hash"),
        Index("ix_service_orders_os_number", "os_number"),
        Index("ix_service_orders_status", "status"),
        Index("ix_service_orders_created_at", "created_at"),
    )


# ─── FOTOS DA OS ──────────────────────────────────────────────────────────────
class OSPhoto(Base):
    __tablename__ = "os_photos"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    os_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("service_orders.id"), nullable=False
    )
    url: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[Optional[str]] = mapped_column(String(200))
    is_public: Mapped[bool] = mapped_column(Boolean, default=False)
    uploaded_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    service_order: Mapped["ServiceOrder"] = relationship(
        "ServiceOrder", back_populates="photos"
    )

    __table_args__ = (Index("ix_os_photos_os_id", "os_id"),)


# ─── CHAT POR OS ──────────────────────────────────────────────────────────────
class OSMessage(Base):
    """
    Mensagens do chat por OS.
    Mensagens deletadas ficam marcadas — admin sempre pode ver.
    """
    __tablename__ = "os_messages"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    os_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("service_orders.id"), nullable=False
    )
    sender_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    message: Mapped[Optional[str]] = mapped_column(Text)
    audio_url: Mapped[Optional[str]] = mapped_column(String(255))

    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    deleted_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    original_content: Mapped[Optional[str]] = mapped_column(Text)  # Backup deletado

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    service_order: Mapped["ServiceOrder"] = relationship(
        "ServiceOrder", back_populates="messages"
    )
    sender: Mapped["User"] = relationship("User", foreign_keys=[sender_id])

    __table_args__ = (Index("ix_os_messages_os_id", "os_id"),)


# ─── ESTOQUE ──────────────────────────────────────────────────────────────────
class InventoryItem(Base):
    __tablename__ = "inventory"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=False
    )
    owner_type: Mapped[str] = mapped_column(String(20))  # technician | shopkeeper

    product_name: Mapped[str] = mapped_column(String(100), nullable=False)
    category: Mapped[Optional[str]] = mapped_column(String(50))
    quantity: Mapped[int] = mapped_column(Integer, default=0)
    min_quantity: Mapped[int] = mapped_column(Integer, default=1)
    unit_cost: Mapped[Optional[Decimal]] = mapped_column(Numeric(10, 2))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    owner: Mapped["User"] = relationship("User", foreign_keys=[owner_id])

    __table_args__ = (Index("ix_inventory_owner_id", "owner_id"),)


# ─── AVALIAÇÕES ───────────────────────────────────────────────────────────────
class Evaluation(Base):
    __tablename__ = "evaluations"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    os_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("service_orders.id"), nullable=False
    )
    evaluator_type: Mapped[str] = mapped_column(String(20))  # client | shopkeeper
    rating: Mapped[Optional[int]] = mapped_column(Integer)
    comment: Mapped[Optional[str]] = mapped_column(Text)
    is_visible: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    service_order: Mapped["ServiceOrder"] = relationship(
        "ServiceOrder", back_populates="evaluations"
    )

    __table_args__ = (
        CheckConstraint("rating BETWEEN 1 AND 5", name="ck_evaluations_rating"),
        Index("ix_evaluations_os_id", "os_id"),
    )


# ─── LOGS DE AUDITORIA ────────────────────────────────────────────────────────
class AuditLog(Base):
    """
    Registro imutável de todas as ações críticas.
    Apenas Admin pode visualizar.
    NUNCA armazena senhas, tokens ou CPF completo.
    """
    __tablename__ = "audit_logs"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(50), nullable=False)
    entity_type: Mapped[Optional[str]] = mapped_column(String(50))
    entity_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True))
    old_value: Mapped[Optional[dict]] = mapped_column(JSONB)
    new_value: Mapped[Optional[dict]] = mapped_column(JSONB)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45))
    extra_data: Mapped[dict] = mapped_column(JSONB, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    user: Mapped[Optional["User"]] = relationship(
        "User", back_populates="audit_logs", foreign_keys=[user_id]
    )

    __table_args__ = (
        Index("ix_audit_logs_user_id", "user_id"),
        Index("ix_audit_logs_entity_type", "entity_type"),
        Index("ix_audit_logs_created_at", "created_at"),
    )
