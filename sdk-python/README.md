# AgentAuth Python SDK

```bash
pip install -e ./sdk-python
```

```python
from agentauth import AgentAuthClient

client = AgentAuthClient("http://127.0.0.1:8000")
agent = client.create_agent("weather-bot", "team-alpha")

auth_client = AgentAuthClient("http://127.0.0.1:8000", api_key=agent["api_key"])
auth_client.log_activity("tool_call", details={"tool": "weather"})
new_key = auth_client.rotate_api_key()
print("rotated key:", new_key[:8], "...")
```

## Middleware-Style Auto Logging (Recommended)

Use `run_tool` to enforce permissions and log outcomes automatically:

```python
from agentauth import AgentAuthClient

auth = AgentAuthClient("http://127.0.0.1:8000", api_key="<agent_api_key>")

def weather_lookup(city: str) -> dict:
    return {"city": city, "temp_c": 25}

result = auth.run_tool(
    "weather:read",
    weather_lookup,
    "Phoenix",
    details={"tool": "weather_lookup"},
)
print(result)
```

Use `@tool(...)` as a decorator so logging is transparent:

```python
from agentauth import AgentAuthClient

auth = AgentAuthClient("http://127.0.0.1:8000", api_key="<agent_api_key>")

@auth.tool("email:send", details={"tool": "send_email"})
def send_email(to: str, body: str) -> str:
    # your real tool implementation here
    return f"sent to {to}"

send_email("user@example.com", "hello")
```

What is automatic with middleware mode:
- Checks permissions before running the tool.
- Logs `denied` when permission is missing.
- Logs `success` on completion.
- Logs `error` if tool execution fails.
- Captures execution duration in `details.duration_ms`.

## Sample Agent (Copy/Paste Test)

Use the runnable example at `sdk-python/examples/sample_agent.py`.

```powershell
$env:AGENTAUTH_BASE_URL="http://127.0.0.1:8000"
$env:AGENTAUTH_API_KEY="<your-agent-api-key>"
python .\sdk-python\examples\sample_agent.py
```

## Complex Agent Pattern (Single Middleware Entry Point)

For real agents, route every tool call through one middleware instance so logs include run/trace/step context.

```powershell
$env:AGENTAUTH_BASE_URL="http://127.0.0.1:8000"
$env:AGENTAUTH_API_KEY="<your-agent-api-key>"
python .\sdk-python\examples\complex_agent_router.py
```

What this demonstrates:
- One `run` context for the full agent execution.
- Automatic `run_id`, `trace_id`, and `step_id` metadata on activity logs.
- Centralized permission checks before each tool call.
- Automatic `success`, `error`, and `denied` logging at runtime boundary.
