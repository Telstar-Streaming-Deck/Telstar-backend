# Telstar Backend

Backend API for Telstar built with **FastAPI**, **PostgreSQL** (async SQLAlchemy + Alembic), **Redis**, **PyJWT**, **Argon2** (`pwdlib`), and **Resend SMTP**.

---

## Prerequisites

- **Python** `>= 3.14`
- **[uv](https://docs.astral.sh/uv/)** (package and virtual environment manager)
- **Docker & Docker Compose** (for PostgreSQL 16, Redis 7, and containerized API runs) — or local PostgreSQL 16 + Redis 7 instances

---

## Environment Configuration

Create a `.env` file from `.env.example`:

### Production Auth & Cookie Settings

For production (`app.example.com` frontend + `api.example.com` backend):

- Set `ENVIRONMENT=production` (enables `Secure` on auth cookies automatically unless `COOKIE_SECURE` is overridden).
- Set `CORS_ORIGINS=["https://app.example.com"]`.
- Set `CSRF_COOKIE_DOMAIN=.example.com` so the frontend at `app.example.com` can read the non-`HttpOnly` `csrf_token` cookie while `refresh_token` remains host-only to `api.example.com`.
- Ensure the sending domain matching `SMTP_FROM_EMAIL` (e.g., `example.com` or `mail.example.com`) is verified in Resend and `SMTP_PASSWORD` uses a **Sending access** Resend API key.

---

## Run Locally with `uv`

1. **Install dependencies:**

   ```powershell
   uv sync --locked
   ```

2. **Start PostgreSQL and Redis:**

   ```powershell
   docker compose up -d postgres redis
   ```

3. **Run database migrations:**

   ```powershell
   uv run alembic upgrade head
   ```

4. **Start the API server:**

   ```powershell
   uv run uvicorn telstar_backend.main:app --reload --host 0.0.0.0 --port 8000
   ```

5. **Verify:**
   - Health check: `http://localhost:8000/health`
   - Swagger UI: `http://localhost:8000/docs`
   - ReDoc: `http://localhost:8000/redoc`

---

## Run with Docker Compose

1. **Build and start `api`, `postgres`, and `redis`:**

   ```powershell
   docker compose up -d --build
   ```

2. **Apply database migrations:**

   ```powershell
   docker compose exec api alembic upgrade head
   ```

3. **Check logs / health:**

   ```powershell
   docker compose logs -f api
   curl http://localhost:8000/health
   ```

### Production Compose (`compose.prod.yaml`)

```powershell
docker compose -f compose.prod.yaml up -d postgres redis
docker compose -f compose.prod.yaml run --rm api alembic upgrade head
docker compose -f compose.prod.yaml up -d
```

---

## Development Commands

### Linting

```powershell
uv run ruff check .
```

### Tests

Run all tests (requires running PostgreSQL and Redis for `tests/test_health.py`):

```powershell
uv run pytest
```

### Migrations (Alembic)

```powershell
# Check current revision
uv run alembic current

# Apply all migrations
uv run alembic upgrade head

# Check for un-migrated model changes
uv run alembic check

# Create a new migration
uv run alembic revision --autogenerate -m "name"
```
