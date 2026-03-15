from __future__ import annotations

import time
import inspect
from functools import wraps
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Optional, TypeVar

import requests

if TYPE_CHECKING:
    from .middleware import AgentMiddleware

T = TypeVar("T")


class AgentAuthClient:
    def __init__(self, base_url: str, api_key: Optional[str] = None, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def set_api_key(self, api_key: str) -> None:
        self.api_key = api_key

    def create_agent(self, name: str, owner: str, permissions: Optional[list[str]] = None) -> dict[str, Any]:
        payload = {"name": name, "owner": owner}
        if permissions is not None:
            payload["permissions"] = permissions
        return self._request("POST", "/agents", json=payload)

    def verify(self, api_key: Optional[str] = None) -> dict[str, Any]:
        key_to_verify = api_key or self.api_key
        if not key_to_verify:
            raise ValueError("api_key is required")
        return self._request("POST", "/verify", json={"api_key": key_to_verify})

    def log_activity(
        self, action: str, status: str = "success", details: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        return self._request("POST", "/activities", json={"action": action, "status": status, "details": details})

    def list_activities(self, limit: int = 50, agent_id: Optional[str] = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": limit}
        if agent_id is not None:
            params["agent_id"] = agent_id
        return self._request("GET", "/activities", params=params)

    def rotate_api_key(self) -> str:
        response = self._request("POST", "/credentials/rotate")
        new_key = response["api_key"]
        self.api_key = new_key
        return new_key

    def middleware(
        self, *, agent_name: Optional[str] = None, permission_cache_ttl_seconds: int = 30
    ) -> AgentMiddleware:
        from .middleware import AgentMiddleware

        return AgentMiddleware(
            self,
            agent_name=agent_name,
            permission_cache_ttl_seconds=permission_cache_ttl_seconds,
        )

    def run_tool(
        self,
        action: str,
        func: Callable[..., T],
        *func_args: Any,
        details: Optional[dict[str, Any]] = None,
        enforce_permissions: bool = True,
        include_timing: bool = True,
        success_status: str = "success",
        failure_status: str = "error",
        denied_status: str = "denied",
        **func_kwargs: Any,
    ) -> T:
        if enforce_permissions and not self._is_action_allowed(action):
            denied_details = self._build_details(
                details,
                {"allowed": False, "reason": "permission_denied", "action": action},
            )
            self.log_activity(action=action, status=denied_status, details=denied_details)
            raise PermissionError(f"Action '{action}' is not allowed for this API key")

        started = time.perf_counter()
        try:
            result = func(*func_args, **func_kwargs)
        except Exception as exc:
            error_details = self._build_details(
                details,
                {
                    "allowed": True,
                    "reason": "execution_failed",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
            if include_timing:
                error_details["duration_ms"] = self._duration_ms(started)
            self.log_activity(action=action, status=failure_status, details=error_details)
            raise

        success_details = self._build_details(details, {"allowed": True})
        if include_timing:
            success_details["duration_ms"] = self._duration_ms(started)
        self.log_activity(action=action, status=success_status, details=success_details)
        return result

    async def run_tool_async(
        self,
        action: str,
        func: Callable[..., Awaitable[T]],
        *func_args: Any,
        details: Optional[dict[str, Any]] = None,
        enforce_permissions: bool = True,
        include_timing: bool = True,
        success_status: str = "success",
        failure_status: str = "error",
        denied_status: str = "denied",
        **func_kwargs: Any,
    ) -> T:
        if enforce_permissions and not self._is_action_allowed(action):
            denied_details = self._build_details(
                details,
                {"allowed": False, "reason": "permission_denied", "action": action},
            )
            self.log_activity(action=action, status=denied_status, details=denied_details)
            raise PermissionError(f"Action '{action}' is not allowed for this API key")

        started = time.perf_counter()
        try:
            result = await func(*func_args, **func_kwargs)
        except Exception as exc:
            error_details = self._build_details(
                details,
                {
                    "allowed": True,
                    "reason": "execution_failed",
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
            if include_timing:
                error_details["duration_ms"] = self._duration_ms(started)
            self.log_activity(action=action, status=failure_status, details=error_details)
            raise

        success_details = self._build_details(details, {"allowed": True})
        if include_timing:
            success_details["duration_ms"] = self._duration_ms(started)
        self.log_activity(action=action, status=success_status, details=success_details)
        return result

    def tool(
        self,
        action: str,
        *,
        details: Optional[dict[str, Any]] = None,
        enforce_permissions: bool = True,
        include_timing: bool = True,
        success_status: str = "success",
        failure_status: str = "error",
        denied_status: str = "denied",
    ):
        def decorator(func):
            if inspect.iscoroutinefunction(func):

                @wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any):
                    return await self.run_tool_async(
                        action,
                        func,
                        *args,
                        details=details,
                        enforce_permissions=enforce_permissions,
                        include_timing=include_timing,
                        success_status=success_status,
                        failure_status=failure_status,
                        denied_status=denied_status,
                        **kwargs,
                    )

                return async_wrapper

            @wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any):
                return self.run_tool(
                    action,
                    func,
                    *args,
                    details=details,
                    enforce_permissions=enforce_permissions,
                    include_timing=include_timing,
                    success_status=success_status,
                    failure_status=failure_status,
                    denied_status=denied_status,
                    **kwargs,
                )

            return sync_wrapper

        return decorator

    def _is_action_allowed(self, action: str) -> bool:
        verified = self.verify()
        permissions = verified.get("permissions") or []
        return "admin" in permissions or action in permissions

    @staticmethod
    def _duration_ms(started: float) -> int:
        return int((time.perf_counter() - started) * 1000)

    @staticmethod
    def _build_details(
        base_details: Optional[dict[str, Any]], extra_details: dict[str, Any]
    ) -> dict[str, Any]:
        merged = dict(base_details or {})
        merged.update(extra_details)
        return merged

    def _request(self, method: str, path: str, **kwargs):
        headers = kwargs.pop("headers", {})
        if self.api_key:
            headers["X-API-Key"] = self.api_key

        response = requests.request(
            method=method,
            url=f"{self.base_url}{path}",
            timeout=self.timeout,
            headers=headers,
            **kwargs,
        )

        if response.status_code >= 400:
            raise RuntimeError(f"AgentAuth error ({response.status_code}): {response.text}")

        if response.content:
            return response.json()
        return {}
