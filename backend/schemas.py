from typing import Any, Optional

from pydantic import BaseModel, Field


class CreateAgentRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    owner: str = Field(min_length=2, max_length=100)
    permissions: list[str] = Field(default_factory=lambda: ["activity:write", "activity:read"])


class CreateAgentResponse(BaseModel):
    agent_id: str
    api_key: str
    permissions: list[str]


class VerifyRequest(BaseModel):
    api_key: str = Field(min_length=16)


class VerifyResponse(BaseModel):
    valid: bool
    agent_id: str
    name: str
    permissions: list[str]


class LogActivityRequest(BaseModel):
    action: str = Field(min_length=1, max_length=120)
    status: str = Field(default="success", max_length=40)
    details: Optional[dict[str, Any]] = None


class ActivityLogResponse(BaseModel):
    id: int
    agent_id: str
    action: str
    status: str
    path: Optional[str]
    ip_address: Optional[str]
    details: Optional[dict[str, Any]]
    created_at: str


class HealthResponse(BaseModel):
    status: str
    environment: str


class AgentSummaryResponse(BaseModel):
    agent_id: str
    name: str
    owner: str
    permissions: list[str]


class CredentialResponse(BaseModel):
    id: int
    key_prefix: str
    revoked: bool
    created_at: str
    last_used_at: Optional[str]
    expires_at: Optional[str]
    is_expired: bool
    expires_in_days: Optional[int]


class UpdatePermissionsRequest(BaseModel):
    permissions: list[str]


class CreateMyAgentRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    permissions: list[str] = Field(default_factory=lambda: ["activity:write", "activity:read"])
