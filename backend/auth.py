import logging
from datetime import datetime, timezone

from fastapi import HTTPException, Request
from sqlmodel import Session, select

from backend.database import engine
from backend.models import Agent, ApiCredential, PermissionGrant
from backend.security import generate_api_key_hash, secure_equals
from backend.utils import api_key_prefix

logger = logging.getLogger("agentauth.security")

PUBLIC_PATHS = {
    "/",
    "/admin",
    "/workspace",
    "/auth/github/login",
    "/auth/github/callback",
    "/auth/logout",
    "/me/agents",
    "/me/agents/create",
    "/agents",
    "/verify",
    "/healthz",
    "/readyz",
    "/openapi.json",
    "/docs",
    "/docs/oauth2-redirect",
    "/redoc",
}


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_agent_by_api_key(session: Session, api_key: str) -> Agent | None:
    prefix = api_key_prefix(api_key)
    hashed = generate_api_key_hash(api_key)

    credential_stmt = select(ApiCredential).where(ApiCredential.key_prefix == prefix, ApiCredential.revoked == False)  # noqa: E712
    now_utc = datetime.now(timezone.utc)
    for credential in session.exec(credential_stmt).all():
        if secure_equals(credential.key_hash, hashed):
            expires_at = _as_utc(credential.expires_at)
            if expires_at and expires_at <= now_utc:
                return None
            agent_stmt = select(Agent).where(Agent.agent_id == credential.agent_id)
            agent = session.exec(agent_stmt).first()
            if agent:
                credential.last_used_at = datetime.now(timezone.utc)
                session.add(credential)
                session.commit()
            return agent

    # Backward compatibility for old rows where api_key was stored in plaintext.
    legacy_stmt = select(Agent).where(Agent.api_key == api_key)
    return session.exec(legacy_stmt).first()


def is_revoked_api_key(session: Session, api_key: str) -> bool:
    prefix = api_key_prefix(api_key)
    hashed = generate_api_key_hash(api_key)
    revoked_stmt = select(ApiCredential).where(ApiCredential.key_prefix == prefix, ApiCredential.revoked == True)  # noqa: E712
    for credential in session.exec(revoked_stmt).all():
        if secure_equals(credential.key_hash, hashed):
            return True
    return False


def is_expired_api_key(session: Session, api_key: str) -> bool:
    prefix = api_key_prefix(api_key)
    hashed = generate_api_key_hash(api_key)
    now_utc = datetime.now(timezone.utc)
    active_stmt = select(ApiCredential).where(ApiCredential.key_prefix == prefix, ApiCredential.revoked == False)  # noqa: E712
    for credential in session.exec(active_stmt).all():
        if secure_equals(credential.key_hash, hashed):
            expires_at = _as_utc(credential.expires_at)
            return bool(expires_at and expires_at <= now_utc)
    return False


def get_permissions_for_agent(session: Session, agent_id: str, workspace_id: str | None = None) -> set[str]:
    statement = select(PermissionGrant).where(PermissionGrant.agent_id == agent_id)
    if workspace_id:
        statement = statement.where(PermissionGrant.workspace_id == workspace_id)
    grants = session.exec(statement).all()
    permissions = {grant.permission for grant in grants}
    if permissions:
        return permissions
    # Legacy agents (created before permissions) get baseline access.
    return {"activity:write", "activity:read"}


def require_permission(request: Request, permission: str) -> None:
    permissions = getattr(request.state, "permissions", set())
    if permission in permissions or "admin" in permissions:
        return
    logger.warning(
        "permission_denied request_id=%s agent_id=%s required=%s permissions=%s path=%s",
        getattr(request.state, "request_id", "unknown"),
        getattr(getattr(request.state, "agent", None), "agent_id", "unknown"),
        permission,
        sorted(permissions) if permissions else [],
        request.url.path,
    )
    raise HTTPException(status_code=403, detail=f"Missing permission: {permission}")


def load_auth_context(request: Request) -> tuple[Agent, set[str], str | None]:
    api_key = request.headers.get("X-API-Key")
    if not api_key:
        logger.warning(
            "auth_failed request_id=%s reason=missing_api_key path=%s ip=%s",
            getattr(request.state, "request_id", "unknown"),
            request.url.path,
            request.client.host if request.client else "unknown",
        )
        raise HTTPException(status_code=401, detail="Missing X-API-Key header")

    with Session(engine) as session:
        agent = get_agent_by_api_key(session, api_key)
        if not agent:
            if is_revoked_api_key(session, api_key):
                logger.warning(
                    "auth_failed request_id=%s reason=revoked_api_key prefix=%s path=%s ip=%s",
                    getattr(request.state, "request_id", "unknown"),
                    api_key_prefix(api_key),
                    request.url.path,
                    request.client.host if request.client else "unknown",
                )
                raise HTTPException(status_code=401, detail="Revoked API key")
            if is_expired_api_key(session, api_key):
                logger.warning(
                    "auth_failed request_id=%s reason=expired_api_key prefix=%s path=%s ip=%s",
                    getattr(request.state, "request_id", "unknown"),
                    api_key_prefix(api_key),
                    request.url.path,
                    request.client.host if request.client else "unknown",
                )
                raise HTTPException(status_code=401, detail="Expired API key")
            logger.warning(
                "auth_failed request_id=%s reason=invalid_api_key prefix=%s path=%s ip=%s",
                getattr(request.state, "request_id", "unknown"),
                api_key_prefix(api_key),
                request.url.path,
                request.client.host if request.client else "unknown",
            )
            raise HTTPException(status_code=401, detail="Invalid API key")
        workspace_id = agent.workspace_id
        permissions = get_permissions_for_agent(session, agent.agent_id, workspace_id=workspace_id)

    return agent, permissions, workspace_id
