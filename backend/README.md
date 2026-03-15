# AgentAuth Backend

FastAPI backend for agent identity, permission checks, and activity logging.

## What This Service Does
- Registers agents and issues API keys
- Stores hashed API credentials (not plaintext)
- Stores permission grants per agent
- Protects routes with API-key middleware (`X-API-Key`)
- Records structured activity events
- Exposes activity history for agents and admins

## Features
- `POST /agents` to create agent credentials
- `POST /verify` to validate API keys
- `POST /activities` to write activity logs
- `GET /activities` to read activity logs
- `POST /credentials/rotate` to rotate API keys
- `GET /admin` for admin dashboard UI
- `GET /workspace` for workspace-user dashboard UI
- `GET /me/agents` for current user's agents
- `POST /me/agents/create` for workspace self-service agent creation
- `GET /admin/agents` for agent management
- `POST /admin/agents/create` for admin-managed agent creation
- Legacy `POST /log` alias for compatibility

## Permission Model
- `activity:write`: create activity events
- `activity:read`: read activity events
- `admin`: read activity for any agent

Notes:
- Non-admin users can only read their own logs.
- `admin` permission can only be granted with `X-Provision-Token` that matches `ADMIN_PROVISION_TOKEN`.
- Legacy agents without grants get baseline permissions:
- `activity:write`, `activity:read`

## Local Setup (PowerShell)
```powershell
cd C:\Users\ual-laptop\agent-auth
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
alembic upgrade head
uvicorn backend.main:app --reload
```

API docs:
- `http://127.0.0.1:8000/docs`

## Environment
Set in `.env` at project root:

```env
DATABASE_URL=postgresql+psycopg://agentauth:agentauth@db:5432/agentauth
```

If not set, backend uses:
- `sqlite:///agents.db`

Admin UI OAuth variables:
- `ADMIN_SESSION_SECRET`
- `REQUIRE_ADMIN_UI_OAUTH`
- `GITHUB_CLIENT_ID`
- `GITHUB_CLIENT_SECRET`
- `GITHUB_OAUTH_CALLBACK_URL`
- `ALPHA_ALLOWLIST` (comma-separated emails)

## Alembic Migrations
Migration config lives in project root:
- `alembic.ini`
- `alembic/`

Commands:
```powershell
alembic upgrade head
```

For existing DBs, then backfill workspace IDs:
```powershell
python -m backend.migrate_workspaces
```

If your DB was created before Alembic was added and tables already exist:
```powershell
alembic stamp head
```

## Swagger Auth Flow
Protected endpoints require `X-API-Key`.

In `/docs`:
1. Click `Authorize` (lock icon).
2. Paste API key in `X-API-Key`.
3. Click `Authorize`, then `Close`.
4. Call `POST /activities` or `GET /activities`.

## Request/Response Examples

### Create agent
`POST /agents`

```json
{
  "name": "weather-bot",
  "owner": "team-alpha",
  "permissions": ["activity:write", "activity:read"]
}
```

Example response:
```json
{
  "agent_id": "9c1a2f21-...",
  "api_key": "hex-key",
  "permissions": ["activity:read", "activity:write"]
}
```

### Verify key
`POST /verify`

```json
{
  "api_key": "hex-key"
}
```

### Log activity
`POST /activities` + header `X-API-Key`

```json
{
  "action": "tool_call",
  "status": "success",
  "details": {
    "tool": "weather",
    "location": "Phoenix"
  }
}
```

### List activity
`GET /activities?limit=10` + header `X-API-Key`

Optional query params:
- `limit` (max 200)
- `agent_id` (admin only)

### Rotate key
`POST /credentials/rotate` + header `X-API-Key`

Example response:
```json
{
  "api_key": "new-api-key"
}
```

## Quick Test Checklist
1. `GET /` returns `200`
2. `POST /agents` returns `agent_id` and `api_key`
3. `POST /verify` succeeds with created key
4. `POST /activities` without key returns `401`
5. `POST /activities` with key succeeds
6. `GET /activities` returns created log entries
7. `POST /credentials/rotate` returns a new key and old key is invalid

## Docker Run
From project root:

```bash
cp .env.example .env
docker compose up --build
```

## Troubleshooting
- `401 Unauthorized` on protected routes:
  - Missing or invalid `X-API-Key`
  - Verify with `POST /verify`
  - Re-authorize in Swagger and retry
- `/docs` does not show auth:
  - Restart server and hard-refresh browser (`Ctrl+F5`)
