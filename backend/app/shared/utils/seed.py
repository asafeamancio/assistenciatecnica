"""
SuaAssistência — Seed do Banco de Dados
Cria planos padrão e admin inicial. Idempotente.
"""

import asyncio
import sys

import structlog
from sqlalchemy import select

from app.core.config import settings
from app.core.database import async_session
from app.core.security import hash_password
from app.shared.models import Plan, User

logger = structlog.get_logger()

# Planos padrão do sistema
DEFAULT_PLANS = [
    {
        "name": "trial",
        "max_logins": 1,
        "can_customize_logo": False,
        "can_customize_colors": False,
        "can_use_payment_api": False,
        "can_add_technicians": False,
        "custom_domain_allowed": False,
        "features": {"description": "Tudo manual, layout padrão, 1 login"},
    },
    {
        "name": "paid",
        "max_logins": 3,
        "can_customize_logo": True,
        "can_customize_colors": True,
        "can_use_payment_api": True,
        "can_add_technicians": False,
        "custom_domain_allowed": False,
        "features": {"description": "Logo, cores, Mercado Pago, 3 logins"},
    },
    {
        "name": "custom",
        "max_logins": 99,
        "can_customize_logo": True,
        "can_customize_colors": True,
        "can_use_payment_api": True,
        "can_add_technicians": True,
        "custom_domain_allowed": True,
        "features": {"description": "Plano sob medida configurado pelo Admin"},
    },
    {
        "name": "single",
        "max_logins": 2,
        "can_customize_logo": False,
        "can_customize_colors": False,
        "can_use_payment_api": False,
        "can_add_technicians": False,
        "custom_domain_allowed": False,
        "features": {"description": "Loja autossuficiente com técnico próprio"},
    },
]


async def seed_plans(session) -> None:
    """Cria planos padrão se não existirem."""
    for plan_data in DEFAULT_PLANS:
        result = await session.execute(
            select(Plan).where(Plan.name == plan_data["name"])
        )
        existing = result.scalar_one_or_none()

        if not existing:
            plan = Plan(**plan_data)
            session.add(plan)
            logger.info("plan_created", name=plan_data["name"])
        else:
            logger.info("plan_exists", name=plan_data["name"])


async def seed_admin(session) -> None:
    """Cria admin inicial se não existir."""
    result = await session.execute(
        select(User).where(User.email == settings.FIRST_ADMIN_EMAIL)
    )
    existing = result.scalar_one_or_none()

    if not existing:
        admin = User(
            name=settings.FIRST_ADMIN_NAME,
            email=settings.FIRST_ADMIN_EMAIL,
            password_hash=hash_password(settings.FIRST_ADMIN_PASSWORD),
            role="admin",
            is_active=True,
        )
        session.add(admin)
        logger.info("admin_created", email=settings.FIRST_ADMIN_EMAIL)
    else:
        logger.info("admin_exists", email=settings.FIRST_ADMIN_EMAIL)


async def run_seed() -> None:
    """Executa seed completo."""
    async with async_session() as session:
        await seed_plans(session)
        await seed_admin(session)
        await session.commit()
        logger.info("seed_completed")


if __name__ == "__main__":
    asyncio.run(run_seed())
