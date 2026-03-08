# SuaAssistência Platform

Plataforma SaaS modular para assistências técnicas de eletrônicos — arquitetada como micro-SaaS intercambiável (LEGO de módulos).

---

## Stack

| Camada | Tecnologia |
|--------|-----------|
| Backend | Python 3.12 + FastAPI (async) |
| ORM | SQLAlchemy 2.0 + Alembic |
| Banco | PostgreSQL 15 |
| Cache/Filas | Redis 7 + Celery |
| Auth | JWT (python-jose) + bcrypt |
| Frontend | React 18 + Vite + TailwindCSS |
| Infra | Docker + Nginx + Certbot |

---

## Subir em Desenvolvimento

### 1. Pré-requisitos
- Docker e Docker Compose instalados
- Git

### 2. Clonar e configurar
```bash
git clone <repo>
cd suaassistencia
cp .env.example .env
# Edite o .env e defina pelo menos:
# - SECRET_KEY (gere com: openssl rand -hex 32)
# - FIRST_ADMIN_PASSWORD
```

### 3. Subir containers
```bash
docker-compose up -d
```

O sistema irá automaticamente:
- Criar as tabelas via Alembic migrations
- Rodar o seed (planos + admin inicial)
- Iniciar a API com hot reload

### 4. Acessar
- **API:** http://localhost:8000/api
- **Health check:** http://localhost:8000/api/health
- **Docs (Swagger):** http://localhost:8000/docs
- **ReDoc:** http://localhost:8000/redoc

### 5. Fazer login
```bash
curl -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@suaassistencia.com", "password": "Admin123!"}'
```

---

## Subir em Produção

```bash
# 1. Configure TODAS as variáveis do .env (sem valores default!)
cp .env.example .env
nano .env

# 2. Certifique-se que os domínios apontam para o servidor
# assistenciatecnica.online → IP do servidor
# *.assistenciatecnica.online → IP do servidor
# acompanhe.online → IP do servidor

# 3. Obtenha certificados SSL (primeira vez)
docker-compose -f docker-compose.prod.yml run --rm certbot \
  certonly --webroot -w /var/www/certbot \
  -d assistenciatecnica.online \
  -d www.assistenciatecnica.online \
  -d acompanhe.online \
  --email seu@email.com --agree-tos

# 4. Subir em produção
docker-compose -f docker-compose.prod.yml up -d

# 5. Criar admin inicial
docker-compose -f docker-compose.prod.yml exec backend \
  python -m app.shared.utils.seed
```

---

## Migrations

```bash
# Criar nova migration
docker-compose exec backend alembic revision --autogenerate -m "descricao"

# Aplicar migrations pendentes
docker-compose exec backend alembic upgrade head

# Reverter última migration
docker-compose exec backend alembic downgrade -1

# Ver histórico
docker-compose exec backend alembic history
```

---

## Testes

```bash
# Rodar todos os testes
docker-compose exec backend pytest

# Com cobertura
docker-compose exec backend pytest --cov=app --cov-report=html

# Teste específico
docker-compose exec backend pytest tests/test_auth.py -v
```

---

## Estrutura do Projeto

```
suaassistencia/
├── backend/
│   ├── app/
│   │   ├── main.py              # Entrypoint FastAPI
│   │   ├── core/
│   │   │   ├── config.py        # Settings (pydantic-settings)
│   │   │   ├── security.py      # JWT, bcrypt, RoleChecker
│   │   │   ├── database.py      # SQLAlchemy async engine
│   │   │   ├── middleware.py    # Segurança, CORS, rate limit
│   │   │   └── celery_app.py    # Filas assíncronas
│   │   ├── modules/
│   │   │   ├── auth/            # ✅ Login, refresh, logout (Fase 1)
│   │   │   ├── admin/           # 🔲 Fase 2
│   │   │   ├── technician/      # 🔲 Fase 2
│   │   │   ├── shopkeeper/      # 🔲 Fase 2
│   │   │   ├── client/          # 🔲 Fase 2 (link público)
│   │   │   ├── os/              # 🔲 Fase 2
│   │   │   ├── chat/            # 🔲 Fase 3
│   │   │   └── notifications/   # 🔲 Fase 3
│   │   └── shared/
│   │       ├── models/          # ✅ Todos os models SQLAlchemy
│   │       ├── schemas/         # ✅ Schemas Pydantic por perfil
│   │       └── utils/seed.py    # ✅ Seed inicial
│   ├── migrations/              # ✅ Alembic migrations
│   ├── tests/                   # ✅ Testes unitários
│   ├── Dockerfile
│   ├── alembic.ini
│   └── requirements.txt
├── nginx/
│   └── conf.d/
│       ├── main.conf            # ✅ Domínio principal + subdomínios
│       └── acompanhe.conf       # ✅ Domínio do cliente
├── docker-compose.yml           # ✅ Desenvolvimento
├── docker-compose.prod.yml      # ✅ Produção
└── .env.example                 # ✅ Todas as variáveis documentadas
```

---

## Perfis e Permissões

| Ação | Admin | Técnico | Lojista | Cliente |
|------|-------|---------|---------|---------|
| Ver todas as lojas | ✅ | ❌ | ❌ | ❌ |
| Criar/editar OS | ✅ | ✅ (próprias) | ✅ (própria loja) | ❌ |
| Ver preço lojista | ✅ | ❌ | ✅ | ❌ |
| Ver custo técnico | ✅ | ✅ | ❌* | ❌ |
| Chat por OS | ❌ (readonly) | ✅ | ✅ | ❌ |
| Ver mensagens deletadas | ✅ | ❌ | ❌ | ❌ |
| Acessar financeiro | ✅ (todos) | ❌ | ✅ (próprio) | ❌ |

*No modelo terceirizado. No plano Single, lojista vê custo técnico.

---

## Segurança

- **JWT:** Access token 15min + Refresh token 7 dias em cookie `httpOnly`
- **Senha:** bcrypt com custo 12
- **Rate limit:** Login 5/min, API 100/min, público 30/min
- **XSS:** bleach.clean() em todos os inputs de texto
- **SQL Injection:** SQLAlchemy ORM exclusivo — zero concatenação
- **CSRF:** SameSite=Lax no cookie de refresh
- **Headers:** CSP, HSTS, X-Frame-Options, X-XSS-Protection
- **Auditoria:** Toda ação crítica logada em `audit_logs`

---

## Fases de Desenvolvimento

- ✅ **Fase 1** — Fundação (Docker, banco, auth, segurança)
- 🔲 **Fase 2** — Core do negócio (CRUD OS, usuários, tenants)
- 🔲 **Fase 3** — Comunicação (WebSocket, WhatsApp)
- 🔲 **Fase 4** — Gestão (Estoque, financeiro, avaliações)
- 🔲 **Fase 5** — Frontend (React + dashboards)
- 🔲 **Fase 6** — Avançado (planos, domínios, integrações)

---

*SuaAssistência Platform v1.0 — Fase 1 completa*
