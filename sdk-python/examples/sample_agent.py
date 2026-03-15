from __future__ import annotations

import os
from typing import Any

from agentauth import AgentAuthClient


def weather_lookup(city: str) -> dict[str, Any]:
    # Simulated tool function.
    return {"city": city, "temp_c": 25, "condition": "sunny"}


def main() -> None:
    base_url = os.getenv("AGENTAUTH_BASE_URL", "http://127.0.0.1:8000")
    api_key = os.getenv("AGENTAUTH_API_KEY")

    if not api_key:
        raise RuntimeError(
            "Set AGENTAUTH_API_KEY first. Example in PowerShell: "
            "$env:AGENTAUTH_API_KEY='<your-agent-api-key>'"
        )

    client = AgentAuthClient(base_url=base_url, api_key=api_key)

    print("Running tool with middleware logging...")
    result = client.run_tool(
        "weather:read",
        weather_lookup,
        "Phoenix",
        details={"tool": "weather_lookup", "provider": "mock"},
    )
    print("Weather result:", result)

    # Decorator style: same middleware behavior, less boilerplate.
    @client.tool("email:send", details={"tool": "send_email"})
    def send_email(to: str, body: str) -> str:
        return f"sent to {to} with {len(body)} chars"

    try:
        receipt = send_email("user@example.com", "hello from middleware agent")
        print("Email result:", receipt)
    except PermissionError as exc:
        # Expected if this key does not have "email:send" permission.
        print("Email denied by policy:", exc)

    logs = client.list_activities(limit=10)
    print(f"Recent activities ({len(logs)}):")
    for row in logs:
        print(f"- {row.get('action')} | {row.get('status')} | {row.get('timestamp')}")


if __name__ == "__main__":
    main()
