from __future__ import annotations

import inspect
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from functools import wraps
from typing import Any, Awaitable, Callable, Optional, TypeVar

from .client import AgentAuthClient

T = TypeVar("T")

_active_run: ContextVar["RunContext | None"] = ContextVar("agentauth_active_run", default=None)


@dataclass
class RunContext:
    run_id: str
    trace_id: str
    session_id: Optional[str] = None
    user_id: Optional[str] = None
    step_index: int = 1

    def next_step_id(self) -> str:
        step_id = f"step-{self.step_index:03d}"
        self.step_index += 1
        return step_id


class AgentMiddleware:
    def __init__(
        self,
        client: AgentAuthClient,
        *,
        agent_name: Optional[str] = None,
        permission_cache_ttl_seconds: int = 30,
    ) -> None:
        self.client = client
        self.agent_name = agent_name
        self.permission_cache_ttl_seconds = max(0, permission_cache_ttl_seconds)
        self._cached_permissions: Optional[list[str]] = None
        self._cache_expires_at: float = 0.0

    @contextmanager
    def run(
        self,
        *,
        run_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ):
        ctx = RunContext(
            run_id=run_id or f"run_{uuid.uuid4().hex[:12]}",
            trace_id=trace_id or f"trace_{uuid.uuid4().hex[:12]}",
            session_id=session_id,
            user_id=user_id,
        )
        token = _active_run.set(ctx)
        try:
            yield ctx
        finally:
            _active_run.reset(token)

    def current_run(self) -> Optional[RunContext]:
        return _active_run.get()

    def run_tool(
        self,
        action: str,
        func: Callable[..., T],
        *func_args: Any,
        tool_name: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        step_id: Optional[str] = None,
        enforce_permissions: bool = True,
        include_timing: bool = True,
        success_status: str = "success",
        failure_status: str = "error",
        denied_status: str = "denied",
        **func_kwargs: Any,
    ) -> T:
        run = self.current_run()
        merged_details = self._compose_details(
            details=details,
            action=action,
            tool_name=tool_name or getattr(func, "__name__", "tool"),
            step_id=step_id or (run.next_step_id() if run else None),
            run=run,
        )

        if enforce_permissions and not self._is_action_allowed_cached(action):
            denied_details = dict(merged_details)
            denied_details.update({"allowed": False, "reason": "permission_denied"})
            self.client.log_activity(action=action, status=denied_status, details=denied_details)
            raise PermissionError(f"Action '{action}' is not allowed for this API key")

        return self.client.run_tool(
            action,
            func,
            *func_args,
            details=merged_details,
            enforce_permissions=False,
            include_timing=include_timing,
            success_status=success_status,
            failure_status=failure_status,
            denied_status=denied_status,
            **func_kwargs,
        )

    async def run_tool_async(
        self,
        action: str,
        func: Callable[..., Awaitable[T]],
        *func_args: Any,
        tool_name: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        step_id: Optional[str] = None,
        enforce_permissions: bool = True,
        include_timing: bool = True,
        success_status: str = "success",
        failure_status: str = "error",
        denied_status: str = "denied",
        **func_kwargs: Any,
    ) -> T:
        run = self.current_run()
        merged_details = self._compose_details(
            details=details,
            action=action,
            tool_name=tool_name or getattr(func, "__name__", "tool"),
            step_id=step_id or (run.next_step_id() if run else None),
            run=run,
        )

        if enforce_permissions and not self._is_action_allowed_cached(action):
            denied_details = dict(merged_details)
            denied_details.update({"allowed": False, "reason": "permission_denied"})
            self.client.log_activity(action=action, status=denied_status, details=denied_details)
            raise PermissionError(f"Action '{action}' is not allowed for this API key")

        return await self.client.run_tool_async(
            action,
            func,
            *func_args,
            details=merged_details,
            enforce_permissions=False,
            include_timing=include_timing,
            success_status=success_status,
            failure_status=failure_status,
            denied_status=denied_status,
            **func_kwargs,
        )

    def tool(
        self,
        action: str,
        *,
        tool_name: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        details_builder: Optional[Callable[..., dict[str, Any]]] = None,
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
                    built_details = details_builder(*args, **kwargs) if details_builder else None
                    merged_details = dict(details or {})
                    if built_details:
                        merged_details.update(built_details)
                    return await self.run_tool_async(
                        action,
                        func,
                        *args,
                        tool_name=tool_name,
                        details=merged_details,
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
                built_details = details_builder(*args, **kwargs) if details_builder else None
                merged_details = dict(details or {})
                if built_details:
                    merged_details.update(built_details)
                return self.run_tool(
                    action,
                    func,
                    *args,
                    tool_name=tool_name,
                    details=merged_details,
                    enforce_permissions=enforce_permissions,
                    include_timing=include_timing,
                    success_status=success_status,
                    failure_status=failure_status,
                    denied_status=denied_status,
                    **kwargs,
                )

            return sync_wrapper

        return decorator

    def _is_action_allowed_cached(self, action: str) -> bool:
        permissions = self._get_permissions()
        return "admin" in permissions or action in permissions

    def _get_permissions(self) -> list[str]:
        import time

        now = time.monotonic()
        if self._cached_permissions is not None and now < self._cache_expires_at:
            return self._cached_permissions
        verified = self.client.verify()
        permissions = list(verified.get("permissions") or [])
        self._cached_permissions = permissions
        self._cache_expires_at = now + self.permission_cache_ttl_seconds
        return permissions

    def _compose_details(
        self,
        *,
        details: Optional[dict[str, Any]],
        action: str,
        tool_name: str,
        step_id: Optional[str],
        run: Optional[RunContext],
    ) -> dict[str, Any]:
        merged: dict[str, Any] = dict(details or {})
        merged["action"] = action
        merged["tool"] = tool_name
        if self.agent_name:
            merged["agent_name"] = self.agent_name
        if run:
            merged["run_id"] = run.run_id
            merged["trace_id"] = run.trace_id
            if run.session_id:
                merged["session_id"] = run.session_id
            if run.user_id:
                merged["user_id"] = run.user_id
        if step_id:
            merged["step_id"] = step_id
        return merged
