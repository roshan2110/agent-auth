# AgentAuth

AgentAuth is a developer-facing identity and activity service for AI agents.

It provides:
- Agent registration (`agent_id` + `api_key`)
- Permission-based authorization
- API key middleware protection
- Hashed API credentials at rest
- Structured activity logging
- A Python SDK for integration

## Features
- Create agents with scoped permissions
- Verify API keys and inspect assigned permissions
- Protect endpoints using `X-API-Key`
- Rotate credentials with revocation of old keys
- Log activity with metadata (status, path, IP, details, timestamp)
- Read activity history with permission checks
- Rate limiting and request IDs
- Health and readiness endpoints

## Tech Stack
- FastAPI
- SQLModel + PostgreSQL (production)
- Alembic migrations
- Uvicorn
- Python SDK (`requests`)

## Project Structure
- `backend/`
- `backend/main.py`: API routes + middleware
- `backend/models.py`: database models
- `backend/schemas.py`: request/response schemas
- `backend/auth.py`: auth + permission helpers
- `backend/database.py`: DB engine and table creation
- `sdk-python/`
- `sdk-python/agentauth/client.py`: SDK client
- `requirements.txt`
- `Dockerfile`
- `docker-compose.yml`

## Quick Start (Windows PowerShell)

### 1. Create/activate virtual environment
```powershell
cd C:\Users\ual-laptop\agent-auth
python -m venv venv
.\venv\Scripts\Activate.ps1
```

If activation is blocked:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 2. Install dependencies
```powershell
pip install -r requirements.txt
```

### 3. Run API
```powershell
alembic upgrade head
uvicorn backend.main:app --reload
```

### 4. Open docs
- Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI JSON: `http://127.0.0.1:8000/openapi.json`
- Admin dashboard: `http://127.0.0.1:8000/admin`
- Workspace dashboard: `http://127.0.0.1:8000/workspace`

## Environment Variables
Copy `.env.example` to `.env` and edit as needed.

```env
DATABASE_URL=postgresql+psycopg://agentauth:agentauth@db:5432/agentauth
POSTGRES_DB=agentauth
POSTGRES_USER=agentauth
POSTGRES_PASSWORD=agentauth
ADMIN_PROVISION_TOKEN=replace-with-secure-admin-provision-token
ADMIN_SESSION_SECRET=replace-with-strong-random-session-secret
REQUIRE_ADMIN_UI_OAUTH=false
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
GITHUB_OAUTH_CALLBACK_URL=
ALPHA_ALLOWLIST=
```

Default behavior (if unset):
- `DATABASE_URL=sqlite:///agents.db`

## Database Migrations (Alembic)
Use Alembic for schema changes in all deployed environments.

New database:
```powershell
alembic upgrade head
```

Existing database that already has tables from pre-Alembic setup:
```powershell
alembic stamp head
```

Create a new migration after model changes:
```powershell
alembic revision --autogenerate -m "describe change"
alembic upgrade head
```

Workspace isolation rollout for existing databases:
```powershell
alembic upgrade head
python -m backend.migrate_workspaces
```

## API Overview

### Public endpoints
- `GET /`
- `GET /healthz`
- `GET /readyz`
- `GET /admin` (admin dashboard UI)
- `GET /workspace` (workspace user UI)
- `GET /auth/github/login`
- `GET /auth/github/callback`
- `POST /auth/logout`
- `POST /agents`
- `POST /verify`
- `GET /me/agents`
- `POST /me/agents/create`

### Protected endpoints (require `X-API-Key`)
- `POST /activities`
- `GET /activities`
- `POST /credentials/rotate`
- `POST /log` (legacy alias)
- `GET /admin/agents` (session + workspace role)
- `POST /admin/agents/create` (session + workspace role)
- `PATCH /admin/agents/{agent_id}/permissions` (session + workspace role)
- `GET /admin/agents/{agent_id}/credentials` (session + workspace role)
- `POST /admin/credentials/{credential_id}/revoke` (session + workspace role)
- `GET /admin/export/activities.csv` (session + workspace role)

## Permissions Model
- `activity:write`: can create activity entries
- `activity:read`: can read activity entries
- `admin`: can read activity for any `agent_id`

Notes:
- Non-admin agents can only read their own activity entries.
- `admin` can only be granted during `POST /agents` when header `X-Provision-Token` matches `ADMIN_PROVISION_TOKEN`.
- Legacy agents without explicit permissions receive baseline access:
- `activity:write`, `activity:read`

## API Usage Examples

### 1. Create agent
`POST /agents`

Request:
```json
{
  "name": "weather-bot",
  "owner": "team-alpha",
  "permissions": ["activity:write", "activity:read"]
}
```

Response:
```json
{
  "agent_id": "uuid-value",
  "api_key": "hex-api-key",
  "permissions": ["activity:read", "activity:write"]
}
```

### 2. Verify key
`POST /verify`

Request:
```json
{
  "api_key": "hex-api-key"
}
```

### 3. Log activity
`POST /activities` with header `X-API-Key: <api_key>`

Request:
```json
{
  "action": "startup",
  "status": "success",
  "details": {
    "env": "local",
    "version": "0.2.0"
  }
}
```

### 4. List activities
`GET /activities?limit=10` with header `X-API-Key: <api_key>`

Optional query params:
- `limit` (max 200)
- `agent_id` (admin only for cross-agent reads)

### 5. Rotate API key
`POST /credentials/rotate` with header `X-API-Key: <current_api_key>`

Returns:
```json
{
  "api_key": "new-api-key"
}
```

## Swagger Authorization (Important)
For protected endpoints in `/docs`:
1. Click `Authorize` (lock icon, top-right)
2. Paste API key in `X-API-Key`
3. Click `Authorize`, then `Close`
4. Execute protected endpoints

Admin UI and admin routes (`/admin/*`) use GitHub OAuth session + workspace role (`super_admin`/`admin`) instead of pasted admin API key.

## SDK Usage

### Install SDK
```powershell
pip install -e ./sdk-python
```

### Python example
```python
from agentauth import AgentAuthClient

client = AgentAuthClient("http://127.0.0.1:8000")
created = client.create_agent(
    name="weather-bot",
    owner="team-alpha",
    permissions=["activity:write", "activity:read"],
)

api_key = created["api_key"]
authed = AgentAuthClient("http://127.0.0.1:8000", api_key=api_key)

verify = authed.verify()
print("verify:", verify)

authed.log_activity(
    action="tool_call",
    status="success",
    details={"tool": "weather", "location": "Phoenix"},
)

logs = authed.list_activities(limit=10)
print("logs:", logs)
```

### Auto logging middleware pattern
Instead of manual `log_activity` calls around every tool, use SDK middleware wrappers:

```python
def run_search(query: str) -> dict:
    return {"query": query, "hits": 3}

result = authed.run_tool(
    "web:read",
    run_search,
    "latest llm tools",
    details={"tool": "search"},
)
print(result)
```

Or decorate tools directly:

```python
@authed.tool("calendar:write", details={"tool": "create_event"})
def create_event(title: str) -> str:
    return f"created {title}"
```

## Docker Deployment

### Build and run
```bash
cp .env.example .env
docker compose up --build
```

This starts:
- `db` (PostgreSQL 16)
- `agentauth` (API, runs `alembic upgrade head` on startup)

Service URL:
- `http://127.0.0.1:8000`

## Local PostgreSQL (without Docker app container)
If you run API directly on host and Postgres in Docker, use:

```env
DATABASE_URL=postgresql+psycopg://agentauth:agentauth@localhost:5432/agentauth
```

Then run:
```powershell
alembic upgrade head
uvicorn backend.main:app --reload
```

## Testing Checklist
1. `GET /` returns `200`
2. `POST /agents` returns `agent_id` and `api_key`
3. `POST /verify` with valid key returns `valid: true`
4. `POST /activities` without header returns `401`
5. `POST /activities` with key returns success
6. `GET /activities` with key returns entries
7. Non-admin cannot read other agent logs
8. Admin agent can read with `agent_id` filter
9. `POST /credentials/rotate` invalidates old key and returns a new key
10. `GET /readyz` returns `ready`

## Troubleshooting

### `git is not recognized`
Install Git and reopen terminal.

### PowerShell blocks `Activate.ps1`
Run:
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### `401 Unauthorized` on `/activities`
- Ensure `X-API-Key` is present
- Verify key via `POST /verify`
- Use `Authorize` in Swagger before executing protected endpoints

### SDK install error: TOML decode at line 1
Ensure `sdk-python/pyproject.toml` is saved as UTF-8 without BOM.

## Current Version Notes
- Middleware auth is active for protected routes.
- API keys are hashed in the `ApiCredential` table (not stored raw).
- Request IDs are added via `X-Request-ID` response header.
- In-memory rate limiting is enabled (per IP + path).
- Activity logs include structured metadata and timestamps.
- `/log` is retained as a legacy alias for compatibility.
