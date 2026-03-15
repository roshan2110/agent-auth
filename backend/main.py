import json
import logging
import csv
import io
from pathlib import Path
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, HTTPException, Header, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.security import APIKeyHeader
import httpx
from sqlalchemy import func
from sqlmodel import Session, select
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.auth import (
    PUBLIC_PATHS,
    get_agent_by_api_key,
    get_permissions_for_agent,
    is_expired_api_key,
    load_auth_context,
    require_permission,
)
from backend.config import settings
from backend.database import engine
from backend.models import ActivityLog, Agent, ApiCredential, PermissionGrant, Workspace, WorkspaceMember
from backend.rate_limit import InMemoryEventCounter, InMemoryRateLimiter
from backend.schemas import (
    ActivityLogResponse,
    AgentSummaryResponse,
    CreateMyAgentRequest,
    CreateAgentRequest,
    CredentialResponse,
    CreateAgentResponse,
    HealthResponse,
    LogActivityRequest,
    UpdatePermissionsRequest,
    VerifyRequest,
    VerifyResponse,
)
from backend.security import generate_api_key_hash, secure_equals
from backend.utils import api_key_prefix, generate_api_key

logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
logger = logging.getLogger("agentauth")

app = FastAPI(title="AgentAuth", version="1.0.0")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
limiter = InMemoryRateLimiter(
    max_requests=settings.rate_limit_max_requests,
    window_seconds=settings.rate_limit_window_seconds,
)
ip_limiters: dict[str, InMemoryRateLimiter] = {
    "auth": InMemoryRateLimiter(max_requests=max(20, settings.rate_limit_max_requests // 4), window_seconds=settings.rate_limit_window_seconds),
    "read": InMemoryRateLimiter(max_requests=settings.rate_limit_max_requests * 2, window_seconds=settings.rate_limit_window_seconds),
    "write": InMemoryRateLimiter(max_requests=settings.rate_limit_max_requests, window_seconds=settings.rate_limit_window_seconds),
}
key_limiters: dict[str, InMemoryRateLimiter] = {
    "read": InMemoryRateLimiter(max_requests=max(80, settings.rate_limit_max_requests), window_seconds=settings.rate_limit_window_seconds),
    "write": InMemoryRateLimiter(max_requests=max(60, settings.rate_limit_max_requests // 2), window_seconds=settings.rate_limit_window_seconds),
}
suspicious_401_counter = InMemoryEventCounter(window_seconds=300)
revoked_key_counter = InMemoryEventCounter(window_seconds=3600)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.admin_session_secret,
    https_only=settings.environment == "production",
    same_site="lax",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
if settings.allowed_hosts != ["*"]:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)


def _error_payload(request: Request, detail: object, *, errors: list[object] | None = None) -> dict[str, object]:
    payload: dict[str, object] = {
        "detail": detail,
        "request_id": getattr(request.state, "request_id", "unknown"),
    }
    if errors is not None:
        payload["errors"] = errors
    return payload


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code >= 400:
        logger.warning(
            "request_error request_id=%s status=%s path=%s method=%s detail=%s",
            getattr(request.state, "request_id", "unknown"),
            exc.status_code,
            request.url.path,
            request.method,
            exc.detail,
        )
    return JSONResponse(
        status_code=exc.status_code,
        content=_error_payload(request, exc.detail),
        headers=exc.headers,
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    logger.warning(
        "request_validation_failed request_id=%s path=%s method=%s errors=%s",
        getattr(request.state, "request_id", "unknown"),
        request.url.path,
        request.method,
        len(exc.errors()),
    )
    return JSONResponse(
        status_code=422,
        content=_error_payload(request, "Validation error", errors=exc.errors()),
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception(
        "unhandled_exception request_id=%s path=%s method=%s",
        getattr(request.state, "request_id", "unknown"),
        request.url.path,
        request.method,
    )
    return JSONResponse(
        status_code=500,
        content=_error_payload(request, "Internal Server Error"),
    )


def doc_api_key(_api_key: str | None = Depends(api_key_header)) -> str | None:
    # Exposes X-API-Key in Swagger UI for protected routes.
    return _api_key


def _rate_bucket(path: str, method: str) -> str:
    if path in {"/agents", "/verify"} or path.startswith("/auth/"):
        return "auth"
    if method.upper() in {"POST", "PATCH", "PUT", "DELETE"}:
        return "write"
    return "read"


def _load_permissions(session: Session, agent_id: str, workspace_id: str | None = None) -> list[str]:
    stmt = select(PermissionGrant).where(PermissionGrant.agent_id == agent_id)
    if workspace_id:
        stmt = stmt.where(PermissionGrant.workspace_id == workspace_id)
    return sorted({grant.permission for grant in session.exec(stmt)})


def _get_or_create_workspace_for_email(session: Session, email: str) -> Workspace:
    normalized = email.strip().lower()
    workspace = session.exec(select(Workspace).where(Workspace.owner_email == normalized)).first()
    if workspace:
        return workspace

    workspace_name = normalized.split("@")[0] + "-workspace" if "@" in normalized else normalized + "-workspace"
    workspace = Workspace(name=workspace_name, owner_email=normalized)
    session.add(workspace)
    session.commit()
    session.refresh(workspace)
    session.add(WorkspaceMember(workspace_id=workspace.workspace_id, user_email=normalized, role="super_admin"))
    session.commit()
    return workspace


def _oauth_enabled() -> bool:
    return bool(settings.github_client_id and settings.github_client_secret and settings.github_oauth_callback_url)


def _admin_session_authenticated(request: Request) -> bool:
    return bool(request.session.get("admin_auth"))


def _current_user_email(request: Request) -> str:
    auth = request.session.get("admin_auth") or {}
    return str(auth.get("email", "")).strip().lower()


def _current_workspace_id(request: Request) -> str:
    workspace_id = str(request.session.get("workspace_id", "")).strip()
    if not workspace_id:
        raise HTTPException(status_code=401, detail="Workspace session missing")
    return workspace_id


def _activity_response(row: ActivityLog) -> ActivityLogResponse:
    return ActivityLogResponse(
        id=row.id,
        agent_id=row.agent_id,
        action=row.action,
        status=row.status,
        path=row.path,
        ip_address=row.ip_address,
        details=json.loads(row.details_json) if row.details_json else None,
        created_at=row.created_at.isoformat(),
    )


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid datetime format: {value}") from exc


def _apply_activity_filters(
    statement,
    *,
    agent_id: str | None = None,
    action: str | None = None,
    status: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
):
    if agent_id:
        statement = statement.where(ActivityLog.agent_id == agent_id)
    if action:
        statement = statement.where(ActivityLog.action == action)
    if status:
        statement = statement.where(ActivityLog.status == status)

    dt_after = _parse_iso_datetime(created_after)
    dt_before = _parse_iso_datetime(created_before)
    if dt_after:
        statement = statement.where(ActivityLog.created_at >= dt_after)
    if dt_before:
        statement = statement.where(ActivityLog.created_at <= dt_before)
    return statement


def _workspace_metrics(session: Session, workspace_id: str) -> dict[str, object]:
    now_utc = datetime.now(timezone.utc)
    since_24h = now_utc - timedelta(hours=24)

    total_24h = session.exec(
        select(func.count(ActivityLog.id)).where(
            ActivityLog.workspace_id == workspace_id,
            ActivityLog.created_at >= since_24h,
        )
    ).one()

    failed_24h = session.exec(
        select(func.count(ActivityLog.id)).where(
            ActivityLog.workspace_id == workspace_id,
            ActivityLog.created_at >= since_24h,
            ActivityLog.status != "success",
        )
    ).one()

    active_agents_24h = session.exec(
        select(func.count(func.distinct(ActivityLog.agent_id))).where(
            ActivityLog.workspace_id == workspace_id,
            ActivityLog.created_at >= since_24h,
        )
    ).one()

    action_rows = session.exec(
        select(ActivityLog.action, func.count(ActivityLog.id).label("count"))
        .where(ActivityLog.workspace_id == workspace_id, ActivityLog.created_at >= since_24h)
        .group_by(ActivityLog.action)
        .order_by(func.count(ActivityLog.id).desc())
        .limit(5)
    ).all()

    top_agent_rows = session.exec(
        select(ActivityLog.agent_id, func.count(ActivityLog.id).label("count"))
        .where(ActivityLog.workspace_id == workspace_id, ActivityLog.created_at >= since_24h)
        .group_by(ActivityLog.agent_id)
        .order_by(func.count(ActivityLog.id).desc())
        .limit(5)
    ).all()
    agent_ids = [row[0] for row in top_agent_rows]
    name_by_agent: dict[str, str] = {}
    if agent_ids:
        for agent in session.exec(select(Agent).where(Agent.agent_id.in_(agent_ids))).all():
            name_by_agent[agent.agent_id] = agent.name

    revoked_credentials = session.exec(
        select(func.count(ApiCredential.id)).where(
            ApiCredential.workspace_id == workspace_id,
            ApiCredential.revoked == True,  # noqa: E712
        )
    ).one()
    reminder_cutoff = now_utc + timedelta(days=max(settings.api_key_rotation_reminder_days, 1))
    expiring_soon_7d = session.exec(
        select(func.count(ApiCredential.id)).where(
            ApiCredential.workspace_id == workspace_id,
            ApiCredential.revoked == False,  # noqa: E712
            ApiCredential.expires_at.is_not(None),
            ApiCredential.expires_at > now_utc,
            ApiCredential.expires_at <= reminder_cutoff,
        )
    ).one()

    return {
        "window_hours": 24,
        "total_requests_24h": int(total_24h or 0),
        "failed_requests_24h": int(failed_24h or 0),
        "active_agents_24h": int(active_agents_24h or 0),
        "revoked_credentials_total": int(revoked_credentials or 0),
        "expiring_credentials_soon": int(expiring_soon_7d or 0),
        "top_actions_24h": [{"action": action, "count": int(count)} for action, count in action_rows],
        "top_agents_24h": [
            {"agent_id": agent_id, "name": name_by_agent.get(agent_id, "unknown"), "count": int(count)}
            for agent_id, count in top_agent_rows
        ],
    }


def _workspace_role(session: Session, workspace_id: str, user_email: str) -> str | None:
    row = session.exec(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace_id,
            WorkspaceMember.user_email == user_email,
        )
    ).first()
    if not row:
        return None
    # Backward compatibility until all deployments run role migration.
    if row.role == "owner":
        return "super_admin"
    return row.role


def _default_credential_expiry() -> datetime | None:
    ttl_days = settings.api_key_ttl_days
    if ttl_days <= 0:
        return None
    return datetime.now(timezone.utc) + timedelta(days=ttl_days)


def _credential_expiry_meta(expires_at: datetime | None) -> tuple[bool, int | None]:
    if not expires_at:
        return False, None
    normalized = expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)
    now_utc = datetime.now(timezone.utc)
    delta_days = int((normalized - now_utc).total_seconds() // 86400)
    return normalized <= now_utc, delta_days


def _require_workspace_role(request: Request, allowed_roles: set[str]) -> tuple[str, str, str]:
    email = _current_user_email(request)
    workspace_id = _current_workspace_id(request)
    if not email or not workspace_id:
        raise HTTPException(status_code=401, detail="Not authenticated")

    with Session(engine) as session:
        role = _workspace_role(session, workspace_id, email)
        if not role:
            raise HTTPException(status_code=403, detail="Not a workspace member")
        if role not in allowed_roles:
            raise HTTPException(status_code=403, detail=f"Insufficient workspace role: {role}")
    return email, workspace_id, role


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    request.state.request_id = request_id
    client_ip = request.client.host if request.client else "unknown"

    if request.url.path not in {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}:
        bucket = _rate_bucket(request.url.path, request.method)
        ip_limiter = ip_limiters.get(bucket, limiter)
        rate_key = f"ip:{bucket}:{client_ip}:{request.url.path}:{request.method}"
        if not ip_limiter.is_allowed(rate_key):
            logger.warning(
                "rate_limited scope=ip bucket=%s ip=%s path=%s method=%s request_id=%s",
                bucket,
                client_ip,
                request.url.path,
                request.method,
                request_id,
            )
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded", "request_id": request_id},
                headers={"X-Request-ID": request_id},
            )

    session_paths = (
        request.url.path == "/workspace"
        or request.url.path.startswith("/admin")
        or request.url.path.startswith("/me/")
        or request.url.path.startswith("/auth/")
    )
    if request.url.path not in PUBLIC_PATHS and not session_paths:
        try:
            agent, permissions, workspace_id = load_auth_context(request)
        except HTTPException as exc:
            if exc.status_code == 401:
                count_401 = suspicious_401_counter.add_and_count(client_ip)
                if count_401 >= 5:
                    logger.warning(
                        "suspicious_auth_burst ip=%s count_5m=%s path=%s request_id=%s",
                        client_ip,
                        count_401,
                        request.url.path,
                        request_id,
                    )
                if str(exc.detail) == "Revoked API key":
                    revoked_count = revoked_key_counter.add_and_count(client_ip)
                    logger.warning(
                        "revoked_key_attempt ip=%s count_1h=%s path=%s request_id=%s",
                        client_ip,
                        revoked_count,
                        request.url.path,
                        request_id,
                    )
            return JSONResponse(
                status_code=exc.status_code,
                content={"detail": exc.detail, "request_id": request_id},
                headers={"X-Request-ID": request_id},
            )
        request.state.agent = agent
        request.state.permissions = permissions
        request.state.workspace_id = workspace_id
        key_bucket = "write" if request.method.upper() in {"POST", "PATCH", "PUT", "DELETE"} else "read"
        key_limiter = key_limiters[key_bucket]
        key_rate_key = f"agent:{key_bucket}:{agent.agent_id}:{request.url.path}:{request.method}"
        if not key_limiter.is_allowed(key_rate_key):
            logger.warning(
                "rate_limited scope=api_key bucket=%s agent_id=%s path=%s method=%s request_id=%s",
                key_bucket,
                agent.agent_id,
                request.url.path,
                request.method,
                request_id,
            )
            return JSONResponse(
                status_code=429,
                content={"detail": "API key rate limit exceeded", "request_id": request_id},
                headers={"X-Request-ID": request_id},
            )

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    logger.info("%s %s -> %s request_id=%s", request.method, request.url.path, response.status_code, request_id)
    return response


@app.post("/agents", response_model=CreateAgentResponse)
def create_agent(payload: CreateAgentRequest, x_provision_token: str | None = Header(default=None)):
    permissions = sorted(set(payload.permissions))
    invalid_permissions = [perm for perm in permissions if perm not in settings.allowed_permissions]
    if invalid_permissions:
        raise HTTPException(status_code=400, detail=f"Invalid permission(s): {', '.join(invalid_permissions)}")

    if "admin" in permissions:
        expected = settings.admin_provision_token
        if not expected:
            raise HTTPException(status_code=403, detail="Admin permission is disabled")
        if not x_provision_token or not secure_equals(x_provision_token, expected):
            raise HTTPException(status_code=403, detail="Admin permission requires valid X-Provision-Token")

    api_key = generate_api_key()
    agent = Agent(name=payload.name, owner=payload.owner, api_key="__hashed__")
    created_agent_id: str

    with Session(engine) as session:
        workspace = _get_or_create_workspace_for_email(session, payload.owner)
        agent.workspace_id = workspace.workspace_id
        session.add(agent)
        session.commit()
        session.refresh(agent)
        created_agent_id = agent.agent_id

        session.add(
            ApiCredential(
                workspace_id=workspace.workspace_id,
                agent_id=agent.agent_id,
                key_prefix=api_key_prefix(api_key),
                key_hash=generate_api_key_hash(api_key),
                revoked=False,
                expires_at=_default_credential_expiry(),
            )
        )
        for permission in permissions:
            session.add(PermissionGrant(workspace_id=workspace.workspace_id, agent_id=agent.agent_id, permission=permission))
        session.commit()

    return CreateAgentResponse(agent_id=created_agent_id, api_key=api_key, permissions=permissions)


@app.post("/verify", response_model=VerifyResponse)
def verify_agent(payload: VerifyRequest):
    with Session(engine) as session:
        agent = get_agent_by_api_key(session, payload.api_key)
        if not agent:
            if is_expired_api_key(session, payload.api_key):
                raise HTTPException(status_code=401, detail="Expired API key")
            raise HTTPException(status_code=401, detail="Invalid agent")
        permissions = sorted(get_permissions_for_agent(session, agent.agent_id, workspace_id=agent.workspace_id))

    return VerifyResponse(valid=True, agent_id=agent.agent_id, name=agent.name, permissions=permissions)


@app.post("/activities", dependencies=[Depends(doc_api_key)])
def log_activity(payload: LogActivityRequest, request: Request):
    require_permission(request, "activity:write")
    agent = request.state.agent
    workspace_id = getattr(request.state, "workspace_id", None)

    event = ActivityLog(
        workspace_id=workspace_id,
        agent_id=agent.agent_id,
        action=payload.action,
        status=payload.status,
        path=request.url.path,
        ip_address=request.client.host if request.client else None,
        details_json=json.dumps(payload.details) if payload.details is not None else None,
    )

    with Session(engine) as session:
        session.add(event)
        session.commit()

    return {"status": "logged"}


@app.get("/activities", response_model=list[ActivityLogResponse], dependencies=[Depends(doc_api_key)])
def list_activities(
    request: Request,
    response: Response,
    agent_id: str | None = None,
    action: str | None = None,
    status: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
    limit: int = 50,
    offset: int = 0,
):
    require_permission(request, "activity:read")
    viewer = request.state.agent
    permissions = request.state.permissions
    workspace_id = getattr(request.state, "workspace_id", None)
    safe_limit = min(max(limit, 1), 200)
    safe_offset = max(offset, 0)

    with Session(engine) as session:
        statement = select(ActivityLog)
        if workspace_id:
            statement = statement.where(ActivityLog.workspace_id == workspace_id)
        if "admin" not in permissions:
            statement = statement.where(ActivityLog.agent_id == viewer.agent_id)
            agent_id = None
        statement = _apply_activity_filters(
            statement,
            agent_id=agent_id,
            action=action,
            status=status,
            created_after=created_after,
            created_before=created_before,
        )
        rows = session.exec(
            statement.order_by(ActivityLog.created_at.desc()).offset(safe_offset).limit(safe_limit + 1)
        ).all()

    has_more = len(rows) > safe_limit
    page_rows = rows[:safe_limit]
    response.headers["X-Offset"] = str(safe_offset)
    response.headers["X-Limit"] = str(safe_limit)
    response.headers["X-Has-More"] = "true" if has_more else "false"
    if has_more:
        response.headers["X-Next-Offset"] = str(safe_offset + safe_limit)

    return [_activity_response(row) for row in page_rows]


@app.post("/credentials/rotate", dependencies=[Depends(doc_api_key)])
def rotate_api_key(request: Request):
    agent = request.state.agent
    workspace_id = getattr(request.state, "workspace_id", None)
    new_api_key = generate_api_key()
    new_hash = generate_api_key_hash(new_api_key)
    new_prefix = api_key_prefix(new_api_key)

    with Session(engine) as session:
        statement = select(ApiCredential).where(ApiCredential.agent_id == agent.agent_id, ApiCredential.revoked == False)  # noqa: E712
        if workspace_id:
            statement = statement.where(ApiCredential.workspace_id == workspace_id)
        for credential in session.exec(statement).all():
            credential.revoked = True
            session.add(credential)

        session.add(
            ApiCredential(
                workspace_id=workspace_id,
                agent_id=agent.agent_id,
                key_prefix=new_prefix,
                key_hash=new_hash,
                revoked=False,
                expires_at=_default_credential_expiry(),
            )
        )
        session.commit()

    return {"api_key": new_api_key}


@app.get("/admin", response_class=HTMLResponse)
def admin_ui(request: Request):
    if _oauth_enabled() or settings.require_admin_ui_oauth:
        if not _admin_session_authenticated(request):
            return HTMLResponse(
                "<h2>AgentAuth Admin Login</h2><p>Please sign in with GitHub.</p>"
                "<a href='/auth/github/login'>Continue with GitHub</a>",
                status_code=401,
            )
    admin_path = Path(__file__).with_name("static") / "admin.html"
    if not admin_path.exists():
        raise HTTPException(status_code=404, detail="Admin UI file not found")
    return admin_path.read_text(encoding="utf-8")


@app.get("/workspace", response_class=HTMLResponse)
def workspace_ui(request: Request):
    if _oauth_enabled() or settings.require_admin_ui_oauth:
        if not _admin_session_authenticated(request):
            return HTMLResponse(
                "<h2>Workspace Login</h2><p>Please sign in with GitHub.</p>"
                "<a href='/auth/github/login'>Continue with GitHub</a>",
                status_code=401,
            )
    page_path = Path(__file__).with_name("static") / "workspace.html"
    if not page_path.exists():
        raise HTTPException(status_code=404, detail="Workspace UI file not found")
    return page_path.read_text(encoding="utf-8")


@app.get("/auth/github/login")
def github_login():
    if not _oauth_enabled():
        raise HTTPException(status_code=400, detail="GitHub OAuth is not configured")

    params = urlencode(
        {
            "client_id": settings.github_client_id,
            "redirect_uri": settings.github_oauth_callback_url,
            "scope": "read:user user:email",
        }
    )
    return Response(status_code=302, headers={"Location": f"https://github.com/login/oauth/authorize?{params}"})


@app.get("/auth/github/callback")
def github_callback(request: Request, code: str):
    if not _oauth_enabled():
        raise HTTPException(status_code=400, detail="GitHub OAuth is not configured")

    token_response = httpx.post(
        "https://github.com/login/oauth/access_token",
        headers={"Accept": "application/json"},
        data={
            "client_id": settings.github_client_id,
            "client_secret": settings.github_client_secret,
            "code": code,
            "redirect_uri": settings.github_oauth_callback_url,
        },
        timeout=10.0,
    )
    token_response.raise_for_status()
    access_token = token_response.json().get("access_token")
    if not access_token:
        raise HTTPException(status_code=401, detail="Failed to obtain GitHub access token")

    profile = httpx.get(
        "https://api.github.com/user",
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        timeout=10.0,
    )
    profile.raise_for_status()
    profile_data = profile.json()

    emails = httpx.get(
        "https://api.github.com/user/emails",
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        timeout=10.0,
    )
    emails.raise_for_status()
    email_items = emails.json()
    primary = next((e["email"] for e in email_items if e.get("primary") and e.get("verified")), None)
    email = primary or (email_items[0]["email"] if email_items else "")

    if settings.alpha_allowlist and email.lower() not in {x.lower() for x in settings.alpha_allowlist}:
        raise HTTPException(status_code=403, detail="Email not in alpha allowlist")

    request.session["admin_auth"] = {
        "github_login": profile_data.get("login", ""),
        "email": email,
    }
    with Session(engine) as session:
        workspace = _get_or_create_workspace_for_email(session, email)
        request.session["workspace_id"] = workspace.workspace_id
    return Response(status_code=302, headers={"Location": "/admin"})


@app.post("/auth/logout")
def auth_logout(request: Request):
    request.session.clear()
    return {"status": "signed_out"}


@app.get("/admin/agents", response_model=list[AgentSummaryResponse], dependencies=[Depends(doc_api_key)])
def list_agents_admin(request: Request, limit: int = 100):
    _, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin"})
    with Session(engine) as session:
        statement = select(Agent)
        if workspace_id:
            statement = statement.where(Agent.workspace_id == workspace_id)
        rows = session.exec(statement.order_by(Agent.id.desc()).limit(min(limit, 500))).all()
        return [
            AgentSummaryResponse(
                agent_id=row.agent_id,
                name=row.name,
                owner=row.owner,
                permissions=_load_permissions(session, row.agent_id, workspace_id=row.workspace_id),
            )
            for row in rows
        ]


@app.get("/admin/activities", response_model=list[ActivityLogResponse])
def list_admin_activities(
    request: Request,
    response: Response,
    limit: int = 200,
    offset: int = 0,
    agent_id: str | None = None,
    action: str | None = None,
    status: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
):
    _, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin"})
    safe_limit = min(max(limit, 1), 1000)
    safe_offset = max(offset, 0)
    with Session(engine) as session:
        statement = select(ActivityLog).where(ActivityLog.workspace_id == workspace_id)
        statement = _apply_activity_filters(
            statement,
            agent_id=agent_id,
            action=action,
            status=status,
            created_after=created_after,
            created_before=created_before,
        )
        rows = session.exec(
            statement.order_by(ActivityLog.created_at.desc()).offset(safe_offset).limit(safe_limit + 1)
        ).all()
    has_more = len(rows) > safe_limit
    page_rows = rows[:safe_limit]
    response.headers["X-Offset"] = str(safe_offset)
    response.headers["X-Limit"] = str(safe_limit)
    response.headers["X-Has-More"] = "true" if has_more else "false"
    if has_more:
        response.headers["X-Next-Offset"] = str(safe_offset + safe_limit)
    return [_activity_response(row) for row in page_rows]


@app.get("/admin/metrics")
def admin_metrics(request: Request):
    _, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin"})
    with Session(engine) as session:
        metrics = _workspace_metrics(session, workspace_id)
    metrics["suspicious_401_events_5m_global"] = suspicious_401_counter.total_recent()
    return metrics


@app.post("/admin/agents/create", response_model=CreateAgentResponse)
def create_agent_admin(request: Request, payload: CreateAgentRequest):
    _, workspace_id, role = _require_workspace_role(request, {"super_admin", "admin"})
    permissions = sorted(set(payload.permissions))
    invalid_permissions = [perm for perm in permissions if perm not in settings.allowed_permissions]
    if invalid_permissions:
        raise HTTPException(status_code=400, detail=f"Invalid permission(s): {', '.join(invalid_permissions)}")
    if "admin" in permissions and role != "super_admin":
        raise HTTPException(status_code=403, detail="Only workspace super_admin can assign admin permission")

    api_key = generate_api_key()
    agent = Agent(name=payload.name, owner=payload.owner, api_key="__hashed__", workspace_id=workspace_id)
    created_agent_id: str

    with Session(engine) as session:
        session.add(agent)
        session.commit()
        session.refresh(agent)
        created_agent_id = agent.agent_id

        session.add(
            ApiCredential(
                workspace_id=workspace_id,
                agent_id=agent.agent_id,
                key_prefix=api_key_prefix(api_key),
                key_hash=generate_api_key_hash(api_key),
                revoked=False,
                expires_at=_default_credential_expiry(),
            )
        )
        for permission in permissions:
            session.add(PermissionGrant(workspace_id=workspace_id, agent_id=agent.agent_id, permission=permission))
        session.commit()

    return CreateAgentResponse(agent_id=created_agent_id, api_key=api_key, permissions=permissions)


@app.get("/me/agents", response_model=list[AgentSummaryResponse])
def list_my_agents(request: Request, limit: int = 100):
    if not (_oauth_enabled() or settings.require_admin_ui_oauth):
        raise HTTPException(status_code=400, detail="OAuth is not configured for workspace UI")
    email, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin", "member"})

    with Session(engine) as session:
        rows = session.exec(
            select(Agent)
            .where(Agent.owner == email, Agent.workspace_id == workspace_id)
            .order_by(Agent.id.desc())
            .limit(min(limit, 500))
        ).all()
        return [
            AgentSummaryResponse(
                agent_id=row.agent_id,
                name=row.name,
                owner=row.owner,
                permissions=_load_permissions(session, row.agent_id, workspace_id=workspace_id),
            )
            for row in rows
        ]


@app.get("/me/activities", response_model=list[ActivityLogResponse])
def list_my_activities(
    request: Request,
    response: Response,
    limit: int = 200,
    offset: int = 0,
    agent_id: str | None = None,
    action: str | None = None,
    status: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
):
    if not (_oauth_enabled() or settings.require_admin_ui_oauth):
        raise HTTPException(status_code=400, detail="OAuth is not configured for workspace UI")
    email, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin", "member"})
    safe_limit = min(max(limit, 1), 1000)
    safe_offset = max(offset, 0)

    with Session(engine) as session:
        agent_stmt = select(Agent.agent_id).where(Agent.workspace_id == workspace_id, Agent.owner == email)
        if agent_id:
            agent_stmt = agent_stmt.where(Agent.agent_id == agent_id)
        agent_ids = list(session.exec(agent_stmt))
        if not agent_ids:
            return []

        statement = select(ActivityLog).where(ActivityLog.workspace_id == workspace_id, ActivityLog.agent_id.in_(agent_ids))
        statement = _apply_activity_filters(
            statement,
            action=action,
            status=status,
            created_after=created_after,
            created_before=created_before,
        )
        rows = session.exec(
            statement.order_by(ActivityLog.created_at.desc()).offset(safe_offset).limit(safe_limit + 1)
        ).all()
    has_more = len(rows) > safe_limit
    page_rows = rows[:safe_limit]
    response.headers["X-Offset"] = str(safe_offset)
    response.headers["X-Limit"] = str(safe_limit)
    response.headers["X-Has-More"] = "true" if has_more else "false"
    if has_more:
        response.headers["X-Next-Offset"] = str(safe_offset + safe_limit)
    return [_activity_response(row) for row in page_rows]


@app.get("/me/metrics")
def my_metrics(request: Request):
    if not (_oauth_enabled() or settings.require_admin_ui_oauth):
        raise HTTPException(status_code=400, detail="OAuth is not configured for workspace UI")
    email, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin", "member"})

    with Session(engine) as session:
        agent_ids = list(
            session.exec(select(Agent.agent_id).where(Agent.workspace_id == workspace_id, Agent.owner == email))
        )
        if not agent_ids:
            return {
                "window_hours": 24,
                "total_requests_24h": 0,
                "failed_requests_24h": 0,
                "active_agents_24h": 0,
                "revoked_credentials_total": 0,
                "expiring_credentials_soon": 0,
                "top_actions_24h": [],
                "top_agents_24h": [],
            }

        now_utc = datetime.now(timezone.utc)
        since_24h = now_utc - timedelta(hours=24)

        total_24h = session.exec(
            select(func.count(ActivityLog.id)).where(
                ActivityLog.workspace_id == workspace_id,
                ActivityLog.agent_id.in_(agent_ids),
                ActivityLog.created_at >= since_24h,
            )
        ).one()
        failed_24h = session.exec(
            select(func.count(ActivityLog.id)).where(
                ActivityLog.workspace_id == workspace_id,
                ActivityLog.agent_id.in_(agent_ids),
                ActivityLog.created_at >= since_24h,
                ActivityLog.status != "success",
            )
        ).one()
        active_agents_24h = session.exec(
            select(func.count(func.distinct(ActivityLog.agent_id))).where(
                ActivityLog.workspace_id == workspace_id,
                ActivityLog.agent_id.in_(agent_ids),
                ActivityLog.created_at >= since_24h,
            )
        ).one()
        action_rows = session.exec(
            select(ActivityLog.action, func.count(ActivityLog.id).label("count"))
            .where(
                ActivityLog.workspace_id == workspace_id,
                ActivityLog.agent_id.in_(agent_ids),
                ActivityLog.created_at >= since_24h,
            )
            .group_by(ActivityLog.action)
            .order_by(func.count(ActivityLog.id).desc())
            .limit(5)
        ).all()
        top_agent_rows = session.exec(
            select(ActivityLog.agent_id, func.count(ActivityLog.id).label("count"))
            .where(
                ActivityLog.workspace_id == workspace_id,
                ActivityLog.agent_id.in_(agent_ids),
                ActivityLog.created_at >= since_24h,
            )
            .group_by(ActivityLog.agent_id)
            .order_by(func.count(ActivityLog.id).desc())
            .limit(5)
        ).all()
        name_by_agent: dict[str, str] = {}
        for agent in session.exec(select(Agent).where(Agent.agent_id.in_(agent_ids))).all():
            name_by_agent[agent.agent_id] = agent.name

        revoked_credentials = session.exec(
            select(func.count(ApiCredential.id)).where(
                ApiCredential.workspace_id == workspace_id,
                ApiCredential.agent_id.in_(agent_ids),
                ApiCredential.revoked == True,  # noqa: E712
            )
        ).one()
        reminder_cutoff = now_utc + timedelta(days=max(settings.api_key_rotation_reminder_days, 1))
        expiring_soon = session.exec(
            select(func.count(ApiCredential.id)).where(
                ApiCredential.workspace_id == workspace_id,
                ApiCredential.agent_id.in_(agent_ids),
                ApiCredential.revoked == False,  # noqa: E712
                ApiCredential.expires_at.is_not(None),
                ApiCredential.expires_at > now_utc,
                ApiCredential.expires_at <= reminder_cutoff,
            )
        ).one()

    return {
        "window_hours": 24,
        "total_requests_24h": int(total_24h or 0),
        "failed_requests_24h": int(failed_24h or 0),
        "active_agents_24h": int(active_agents_24h or 0),
        "revoked_credentials_total": int(revoked_credentials or 0),
        "expiring_credentials_soon": int(expiring_soon or 0),
        "top_actions_24h": [{"action": action, "count": int(count)} for action, count in action_rows],
        "top_agents_24h": [
            {"agent_id": agent_id, "name": name_by_agent.get(agent_id, "unknown"), "count": int(count)}
            for agent_id, count in top_agent_rows
        ],
    }


@app.post("/me/agents/create", response_model=CreateAgentResponse)
def create_my_agent(request: Request, payload: CreateMyAgentRequest):
    if not (_oauth_enabled() or settings.require_admin_ui_oauth):
        raise HTTPException(status_code=400, detail="OAuth is not configured for workspace UI")
    owner_email, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin", "member"})

    permissions = sorted(set(payload.permissions))
    invalid_permissions = [perm for perm in permissions if perm not in settings.allowed_permissions]
    if invalid_permissions:
        raise HTTPException(status_code=400, detail=f"Invalid permission(s): {', '.join(invalid_permissions)}")
    if "admin" in permissions:
        raise HTTPException(status_code=403, detail="Workspace self-service cannot assign admin permission")

    api_key = generate_api_key()
    agent = Agent(name=payload.name, owner=owner_email, api_key="__hashed__", workspace_id=workspace_id)
    created_agent_id: str

    with Session(engine) as session:
        session.add(agent)
        session.commit()
        session.refresh(agent)
        created_agent_id = agent.agent_id

        session.add(
            ApiCredential(
                workspace_id=workspace_id,
                agent_id=agent.agent_id,
                key_prefix=api_key_prefix(api_key),
                key_hash=generate_api_key_hash(api_key),
                revoked=False,
                expires_at=_default_credential_expiry(),
            )
        )
        for permission in permissions:
            session.add(PermissionGrant(workspace_id=workspace_id, agent_id=agent.agent_id, permission=permission))
        session.commit()

    return CreateAgentResponse(agent_id=created_agent_id, api_key=api_key, permissions=permissions)


@app.patch("/admin/agents/{agent_id}/permissions")
def update_agent_permissions(agent_id: str, payload: UpdatePermissionsRequest, request: Request):
    _, workspace_id, role = _require_workspace_role(request, {"super_admin", "admin"})
    permissions = sorted(set(payload.permissions))
    invalid_permissions = [perm for perm in permissions if perm not in settings.allowed_permissions]
    if invalid_permissions:
        raise HTTPException(status_code=400, detail=f"Invalid permission(s): {', '.join(invalid_permissions)}")
    if "admin" in permissions and role != "super_admin":
        raise HTTPException(status_code=403, detail="Only workspace super_admin can assign admin permission")

    with Session(engine) as session:
        statement = select(Agent).where(Agent.agent_id == agent_id)
        if workspace_id:
            statement = statement.where(Agent.workspace_id == workspace_id)
        agent = session.exec(statement).first()
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found")

        grants_stmt = select(PermissionGrant).where(PermissionGrant.agent_id == agent_id)
        if workspace_id:
            grants_stmt = grants_stmt.where(PermissionGrant.workspace_id == workspace_id)
        old_grants = session.exec(grants_stmt).all()
        for grant in old_grants:
            session.delete(grant)

        for permission in permissions:
            session.add(PermissionGrant(workspace_id=workspace_id, agent_id=agent_id, permission=permission))
        session.commit()

    return {"status": "updated", "agent_id": agent_id, "permissions": permissions}


@app.get(
    "/admin/agents/{agent_id}/credentials",
    response_model=list[CredentialResponse],
)
def list_agent_credentials(agent_id: str, request: Request):
    _, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin"})
    with Session(engine) as session:
        statement = select(Agent).where(Agent.agent_id == agent_id)
        if workspace_id:
            statement = statement.where(Agent.workspace_id == workspace_id)
        agent = session.exec(statement).first()
        if not agent:
            raise HTTPException(status_code=404, detail="Agent not found")

        creds_stmt = select(ApiCredential).where(ApiCredential.agent_id == agent_id)
        if workspace_id:
            creds_stmt = creds_stmt.where(ApiCredential.workspace_id == workspace_id)
        credentials = session.exec(creds_stmt.order_by(ApiCredential.created_at.desc())).all()

        items: list[CredentialResponse] = []
        for row in credentials:
            is_expired, expires_in_days = _credential_expiry_meta(row.expires_at)
            items.append(
                CredentialResponse(
                    id=row.id,
                    key_prefix=row.key_prefix,
                    revoked=row.revoked,
                    created_at=row.created_at.isoformat(),
                    last_used_at=row.last_used_at.isoformat() if row.last_used_at else None,
                    expires_at=row.expires_at.isoformat() if row.expires_at else None,
                    is_expired=is_expired,
                    expires_in_days=expires_in_days,
                )
            )
        return items


@app.post("/admin/credentials/{credential_id}/revoke")
def revoke_credential(credential_id: int, request: Request):
    _, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin"})
    with Session(engine) as session:
        statement = select(ApiCredential).where(ApiCredential.id == credential_id)
        if workspace_id:
            statement = statement.where(ApiCredential.workspace_id == workspace_id)
        credential = session.exec(statement).first()
        if not credential:
            raise HTTPException(status_code=404, detail="Credential not found")
        credential.revoked = True
        session.add(credential)
        session.commit()
    return {"status": "revoked", "credential_id": credential_id}


@app.get("/admin/export/activities.csv")
def export_activities_csv(request: Request, limit: int = 5000):
    _, workspace_id, _ = _require_workspace_role(request, {"super_admin", "admin"})
    with Session(engine) as session:
        statement = select(ActivityLog)
        if workspace_id:
            statement = statement.where(ActivityLog.workspace_id == workspace_id)
        rows = session.exec(statement.order_by(ActivityLog.created_at.desc()).limit(min(limit, 10000))).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "agent_id", "action", "status", "path", "ip_address", "details_json", "created_at"])
    for row in rows:
        writer.writerow(
            [
                row.id,
                row.agent_id,
                row.action,
                row.status,
                row.path or "",
                row.ip_address or "",
                row.details_json or "",
                row.created_at.isoformat(),
            ]
        )

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=activities.csv"},
    )


@app.post("/log", dependencies=[Depends(doc_api_key)])
def log_activity_legacy(action: str, request: Request):
    # Backward-compatible alias for older clients using /log.
    return log_activity(LogActivityRequest(action=action), request)


@app.get("/", response_model=HealthResponse)
def root():
    return {"status": "ok", "environment": settings.environment}


@app.get("/healthz", response_model=HealthResponse)
def healthz():
    return {"status": "ok", "environment": settings.environment}


@app.get("/readyz", response_model=HealthResponse)
def readyz():
    try:
        with Session(engine) as session:
            session.exec(select(1)).first()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"database not ready: {exc}") from exc
    return {"status": "ready", "environment": settings.environment}
