# AgentAuth Product Guide

## 1. What AgentAuth Is
AgentAuth is an identity, permission, and audit layer for AI agents.

It helps teams answer:
- Which agent performed an action?
- Was the action allowed by policy?
- What happened during execution?

Core value: safer and more debuggable AI agent operations.

---

## 2. Who This Is For
- AI product teams running multiple agents
- Platform/infra teams managing agent access
- Security/compliance teams needing auditability
- Teams moving agents from prototype to production

---

## 3. Key Capabilities
- Agent identity via API keys
- Permission-based authorization (`activity:*`, `web:read`, `email:write`, etc.)
- Workspace isolation and role-based access (`super_admin`, `admin`, `member`)
- Activity logs with structured metadata
- Metrics dashboards for admin/workspace views
- Credential lifecycle: rotate, revoke, expiry
- Python SDK with middleware-style auto-logging

---

## 4. User Guide

### 4.1 Start the Service
```powershell
cd C:\Users\ual-laptop\agent-auth
.\venv\Scripts\activate
uvicorn backend.main:app --reload
```

Open:
- API docs: `http://127.0.0.1:8000/docs`
- Admin UI: `http://127.0.0.1:8000/admin`
- Workspace UI: `http://127.0.0.1:8000/workspace`

### 4.2 Configure Environment
In `.env`, set at minimum:
- `DATABASE_URL`
- `API_KEY_PEPPER`
- `ADMIN_PROVISION_TOKEN`
- `ADMIN_SESSION_SECRET`
- `REQUIRE_ADMIN_UI_OAUTH`
- `GITHUB_CLIENT_ID`
- `GITHUB_CLIENT_SECRET`
- `GITHUB_OAUTH_CALLBACK_URL`
- `ALPHA_ALLOWLIST`
- `ALLOWED_PERMISSIONS`
- `API_KEY_TTL_DAYS`
- `API_KEY_ROTATION_REMINDER_DAYS`

### 4.3 Create an Agent
- API option: `POST /agents`
- Admin UI option: create in `/admin`
- Workspace UI option: create in `/workspace`

Response includes:
- `agent_id`
- one-time `api_key`
- assigned `permissions`

### 4.4 Use the Agent Key
Pass header:
- `X-API-Key: <agent_api_key>`

Useful endpoints:
- `POST /verify`
- `POST /activities`
- `GET /activities`

### 4.5 Rotate/Revoke Credentials
- Rotate key: `POST /credentials/rotate`
- Revoke from Admin UI/API

### 4.6 View Audit Data
- Workspace: own-scoped views (`/me/*`)
- Admin: workspace-wide views (`/admin/*`)
- Metrics + activity filters + CSV export

---

## 5. SDK and Middleware (Recommended Integration)

Install SDK:
```powershell
pip install -e ./sdk-python
```

Use middleware wrappers:
- `run_tool(...)`
- `run_tool_async(...)`
- `@tool(...)`
- `client.middleware(...)` for complex runtime orchestration

For complex agents:
- Wrap the central tool execution path once
- Use a run context:
```python
with middleware.run(session_id="sess_001", user_id="user_42"):
    middleware.run_tool("web:read", search_web, query="latest market trends")
```

What gets logged automatically:
- Action attempted
- Allowed/denied decision
- Success/error status
- Duration
- `run_id`, `trace_id`, `step_id`, tool metadata

---

## 6. Technical Specs
- Backend: FastAPI
- ORM: SQLModel / SQLAlchemy
- Migrations: Alembic
- Databases: SQLite (local), PostgreSQL (production)
- Auth:
- API key auth for agent APIs
- GitHub OAuth session auth for Admin/Workspace UI
- Security:
- Hashed API credentials + pepper
- Request IDs (`X-Request-ID`)
- Rate limiting (IP + key)
- Suspicious auth event counters
- Observability:
- Structured activity logs
- 24h metrics (requests, failures, active agents, top actions/agents, expiring credentials)

---

## 7. Real-World Use Cases

### 7.1 Market Research Agent
Allowed:
- `web:read`
- `report:create`
- `email:send`

Flow:
1. Agent researches web sources
2. Agent generates report
3. Agent sends scheduled summary email

Audit trail shows each step, decision, and outcome.

### 7.2 Sensitive Action Blocking
If agent tries disallowed `email:send`:
- Action is denied
- Denial reason is logged
- Team can debug policy mismatch quickly

### 7.3 Multi-Agent Workspace Operations
Admin can see workspace-wide behavior.
Workspace members can see only scoped data.

---

## 8. Debugging Value (Why Teams Adopt)
Without AgentAuth:
- Hard to tell whether failure was policy, tool, or prompt issue

With AgentAuth:
- Each run has step-level visibility
- Deny reasons are explicit (`permission_denied`, etc.)
- Teams isolate root cause faster

Example:
- `web:read` success at `step-001`
- `email:write` denied at `step-002`
- Root cause: missing permission, not model failure

---

## 9. Business Outcomes
- Faster incident resolution for agent failures
- Better security posture via least-privilege enforcement
- Stronger compliance readiness through auditable logs
- Lower operational overhead with centralized controls
- Increased confidence to scale from pilot to production

---

## 10. Current Product Stage
Current state: strong MVP / early V1 for developer teams.

Already strong:
- Identity + auth
- Permissions
- Workspace roles
- Audit logs
- Middleware SDK integration

Next maturity steps:
- Permission profiles/templates (instead of per-agent manual lists)
- Framework adapters (LangChain/CrewAI/OpenAI tool runners)
- Alerting integrations (Slack/email/webhook)
- Environment-aware policy management (`dev/staging/prod`)

---

## 11. Recommended Rollout Plan
1. Start with one internal agent category.
2. Enforce minimal permissions and log all actions.
3. Validate denied/success patterns for 1-2 weeks.
4. Expand to more agents with reusable permission profiles.
5. Add alerting and deployment hardening.

---

## 12. Quick Positioning Statement
AgentAuth helps AI teams securely run agents in production by combining:
- agent identity
- permission enforcement
- execution audit logs

in one developer-first workflow.
