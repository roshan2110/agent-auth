from __future__ import annotations

import os
from typing import Any, Callable

from agentauth import AgentAuthClient


def web_search(query: str) -> dict[str, Any]:
    return {"source": "web", "query": query, "results": 5}


def draft_email(recipient: str, subject: str) -> dict[str, Any]:
    return {"recipient": recipient, "subject": subject, "draft_id": "d_12345"}


TOOL_REGISTRY: dict[str, tuple[str, Callable[..., Any]]] = {
    "search_web": ("web:read", web_search),
    "draft_email": ("email:write", draft_email),
}


def main() -> None:
    base_url = os.getenv("AGENTAUTH_BASE_URL", "http://127.0.0.1:8000")
    api_key = os.getenv("AGENTAUTH_API_KEY")
    if not api_key:
        raise RuntimeError("Set AGENTAUTH_API_KEY in env first")

    client = AgentAuthClient(base_url, api_key=api_key)
    middleware = client.middleware(agent_name="ops-assistant", permission_cache_ttl_seconds=30)

    # One run context for the full agent execution trace.
    with middleware.run(session_id="sess_001", user_id="user_42") as run:
        print("Run:", run.run_id, "| Trace:", run.trace_id)
        plan = [
            ("search_web", {"query": "latest SOC2 checklist"}),
            ("draft_email", {"recipient": "security@example.com", "subject": "SOC2 prep"}),
        ]
        for tool_key, kwargs in plan:
            action, tool_fn = TOOL_REGISTRY[tool_key]
            try:
                output = middleware.run_tool(
                    action,
                    tool_fn,
                    tool_name=tool_key,
                    details={"intent": "compliance_assistant"},
                    **kwargs,
                )
                print(f"{tool_key} ok:", output)
            except PermissionError as exc:
                print(f"{tool_key} denied:", exc)

    recent = client.list_activities(limit=20)
    print("Recent activity count:", len(recent))


if __name__ == "__main__":
    main()
