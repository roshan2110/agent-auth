from datetime import datetime, timezone
from typing import Optional
import uuid

from sqlmodel import Field, SQLModel


class Agent(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    workspace_id: Optional[str] = Field(default=None, index=True)
    agent_id: str = Field(default_factory=lambda: str(uuid.uuid4()), index=True)
    name: str
    owner: str
    api_key: str = Field(index=True)


class Workspace(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    workspace_id: str = Field(default_factory=lambda: str(uuid.uuid4()), index=True)
    name: str
    owner_email: str = Field(index=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)


class WorkspaceMember(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    workspace_id: str = Field(index=True)
    user_email: str = Field(index=True)
    role: str = Field(default="super_admin")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)


class PermissionGrant(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    workspace_id: Optional[str] = Field(default=None, index=True)
    agent_id: str = Field(index=True)
    permission: str = Field(index=True)


class ApiCredential(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    workspace_id: Optional[str] = Field(default=None, index=True)
    agent_id: str = Field(index=True)
    key_prefix: str = Field(index=True)
    key_hash: str = Field(index=True)
    revoked: bool = Field(default=False)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)
    last_used_at: Optional[datetime] = None
    expires_at: Optional[datetime] = Field(default=None, index=True)


class ActivityLog(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    workspace_id: Optional[str] = Field(default=None, index=True)
    agent_id: str = Field(index=True)
    action: str
    status: str = Field(default="success")
    path: Optional[str] = None
    ip_address: Optional[str] = None
    details_json: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), index=True)
