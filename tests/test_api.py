import importlib
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient


def _load_fresh_app(test_db_path: Path):
    os.environ["DATABASE_URL"] = f"sqlite:///{test_db_path.as_posix()}"
    os.environ["API_KEY_PEPPER"] = "test-pepper"
    os.environ["ENVIRONMENT"] = "test"
    os.environ["RATE_LIMIT_MAX_REQUESTS"] = "1000"
    os.environ["RATE_LIMIT_WINDOW_SECONDS"] = "60"

    for module_name in list(sys.modules.keys()):
        if module_name.startswith("backend."):
            del sys.modules[module_name]

    main = importlib.import_module("backend.main")
    database = importlib.import_module("backend.database")
    database.create_db()
    return main.app


def _new_test_db_path() -> Path:
    root = Path("tests_tmp")
    root.mkdir(exist_ok=True)
    return root / f"agents_{uuid.uuid4().hex}.db"


APP = _load_fresh_app(_new_test_db_path())


def _login_via_mocked_github(client: TestClient, email: str, login: str = "user"):
    class _Resp:
        def __init__(self, payload):
            self._payload = payload
        def raise_for_status(self):
            return None
        def json(self):
            return self._payload

    def fake_httpx_get(url, *args, **kwargs):
        if url.endswith("/user"):
            return _Resp({"login": login})
        if url.endswith("/user/emails"):
            return _Resp([{"email": email, "primary": True, "verified": True}])
        raise AssertionError(f"unexpected GET url: {url}")

    with patch("backend.main.httpx.post", return_value=_Resp({"access_token": "token"})), patch(
        "backend.main.httpx.get", side_effect=fake_httpx_get
    ):
        cb = client.get("/auth/github/callback?code=fake", follow_redirects=False)
        assert cb.status_code == 302


def test_create_verify_and_activity_flow():
    client = TestClient(APP)

    create = client.post(
        "/agents",
        json={"name": "weather-bot", "owner": "team-alpha", "permissions": ["activity:write", "activity:read"]},
    )
    assert create.status_code == 200
    payload = create.json()
    api_key = payload["api_key"]

    verify = client.post("/verify", json={"api_key": api_key})
    assert verify.status_code == 200
    assert verify.json()["valid"] is True

    unauthorized = client.post("/activities", json={"action": "startup"})
    assert unauthorized.status_code == 401

    authorized = client.post(
        "/activities",
        headers={"X-API-Key": api_key},
        json={"action": "startup", "status": "success", "details": {"env": "test"}},
    )
    assert authorized.status_code == 200

    listing = client.get("/activities", headers={"X-API-Key": api_key})
    assert listing.status_code == 200
    assert len(listing.json()) >= 1


def test_rotate_key_revokes_previous_key():
    client = TestClient(APP)

    create = client.post("/agents", json={"name": "ops-bot", "owner": "team-ops"})
    api_key = create.json()["api_key"]

    rotate = client.post("/credentials/rotate", headers={"X-API-Key": api_key})
    assert rotate.status_code == 200
    new_key = rotate.json()["api_key"]
    assert new_key != api_key

    old_key_attempt = client.post("/activities", headers={"X-API-Key": api_key}, json={"action": "legacy"})
    assert old_key_attempt.status_code == 401

    new_key_attempt = client.post("/activities", headers={"X-API-Key": new_key}, json={"action": "active"})
    assert new_key_attempt.status_code == 200


def test_admin_permission_requires_provision_token():
    client = TestClient(APP)

    denied = client.post(
        "/agents",
        json={"name": "admin-bot", "owner": "ops", "permissions": ["admin", "activity:read"]},
    )
    assert denied.status_code == 403

    import backend.main as main_module

    old_token = main_module.settings.admin_provision_token
    try:
        main_module.settings.admin_provision_token = "provision-secret"
        allowed = client.post(
            "/agents",
            headers={"X-Provision-Token": "provision-secret"},
            json={"name": "admin-bot", "owner": "ops", "permissions": ["admin", "activity:read"]},
        )
        assert allowed.status_code == 200
        assert "admin" in allowed.json()["permissions"]
    finally:
        main_module.settings.admin_provision_token = old_token


def test_invalid_permission_is_rejected():
    client = TestClient(APP)
    response = client.post(
        "/agents",
        json={"name": "bad-perm-bot", "owner": "ops", "permissions": ["activity:write", "superuser"]},
    )
    assert response.status_code == 400
    assert "Invalid permission" in response.json()["detail"]


def test_admin_permission_wrong_token_is_rejected():
    client = TestClient(APP)
    import backend.main as main_module

    old_token = main_module.settings.admin_provision_token
    try:
        main_module.settings.admin_provision_token = "correct-token"
        response = client.post(
            "/agents",
            headers={"X-Provision-Token": "wrong-token"},
            json={"name": "admin-bot-2", "owner": "ops", "permissions": ["admin"]},
        )
        assert response.status_code == 403
    finally:
        main_module.settings.admin_provision_token = old_token


def test_invalid_api_key_rejected_on_protected_endpoint():
    client = TestClient(APP)
    response = client.post(
        "/activities",
        headers={"X-API-Key": "not-a-real-key"},
        json={"action": "startup"},
    )
    assert response.status_code == 401


def test_non_admin_cannot_read_other_agent_logs():
    client = TestClient(APP)
    create_a = client.post("/agents", json={"name": "bot-a", "owner": "team-a"})
    create_b = client.post("/agents", json={"name": "bot-b", "owner": "team-b"})
    key_a = create_a.json()["api_key"]
    key_b = create_b.json()["api_key"]

    client.post("/activities", headers={"X-API-Key": key_a}, json={"action": "a-action"})
    client.post("/activities", headers={"X-API-Key": key_b}, json={"action": "b-action"})

    list_as_a = client.get(
        f"/activities?agent_id={create_b.json()['agent_id']}",
        headers={"X-API-Key": key_a},
    )
    assert list_as_a.status_code == 200
    rows = list_as_a.json()
    assert all(row["agent_id"] == create_a.json()["agent_id"] for row in rows)


def test_admin_endpoints_require_admin_permission():
    client = TestClient(APP)
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"member@example.com"}
        _login_via_mocked_github(client, "member@example.com", login="member")

        # Downgrade role from owner to member so admin endpoints should fail.
        from sqlmodel import Session, select
        from backend.database import engine
        from backend.models import WorkspaceMember

        with Session(engine) as session:
            row = session.exec(select(WorkspaceMember).where(WorkspaceMember.user_email == "member@example.com")).first()
            row.role = "member"
            session.add(row)
            session.commit()

        response = client.get("/admin/agents")
        assert response.status_code == 403
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_admin_endpoints_with_admin_agent():
    client = TestClient(APP)
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"owner@example.com"}
        _login_via_mocked_github(client, "owner@example.com", login="owner")

        admin_create = client.post(
            "/admin/agents/create",
            json={"name": "admin-ui-bot", "owner": "owner@example.com", "permissions": ["admin", "activity:read"]},
        )
        assert admin_create.status_code == 200
        admin_agent_id = admin_create.json()["agent_id"]

        list_agents = client.get("/admin/agents")
        assert list_agents.status_code == 200
        assert any(a["agent_id"] == admin_agent_id for a in list_agents.json())

        creds = client.get(f"/admin/agents/{admin_agent_id}/credentials")
        assert creds.status_code == 200

        export = client.get("/admin/export/activities.csv")
        assert export.status_code == 200
        assert "text/csv" in export.headers.get("content-type", "")
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_admin_ui_requires_oauth_when_enabled():
    client = TestClient(APP)
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = ""
        main_module.settings.github_client_secret = ""
        main_module.settings.github_oauth_callback_url = ""
        response = client.get("/admin")
        assert response.status_code == 401
        assert "Continue with GitHub" in response.text
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback


def test_workspace_ui_requires_oauth_when_enabled():
    client = TestClient(APP)
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = ""
        main_module.settings.github_client_secret = ""
        main_module.settings.github_oauth_callback_url = ""
        response = client.get("/workspace")
        assert response.status_code == 401
        assert "Continue with GitHub" in response.text
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback


def test_workspace_create_agent_requires_session():
    client = TestClient(APP)
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"alice@example.com"}

        no_session = client.post("/me/agents/create", json={"name": "my-bot"})
        assert no_session.status_code == 401

        _login_via_mocked_github(client, "alice@example.com", login="alice")

        created = client.post("/me/agents/create", json={"name": "my-bot"})
        assert created.status_code == 200
        assert created.json()["permissions"] == ["activity:read", "activity:write"]

        listing = client.get("/me/agents")
        assert listing.status_code == 200
        assert all(row["owner"] == "alice@example.com" for row in listing.json())
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback


def test_workspace_create_agent_cannot_assign_admin():
    client = TestClient(APP)
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"alice@example.com"}

        _login_via_mocked_github(client, "alice@example.com", login="alice")

        blocked = client.post("/me/agents/create", json={"name": "bad-bot", "permissions": ["admin"]})
        assert blocked.status_code == 403
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_admin_is_scoped_to_workspace():
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"a@example.com", "b@example.com"}

        client_a = TestClient(APP)
        client_b = TestClient(APP)
        _login_via_mocked_github(client_a, "a@example.com", login="auser")
        _login_via_mocked_github(client_b, "b@example.com", login="buser")

        create_a = client_a.post(
            "/admin/agents/create",
            json={"name": "admin-a", "owner": "a@example.com", "permissions": ["admin", "activity:read", "activity:write"]},
        )
        assert create_a.status_code == 200
        key_a = create_a.json()["api_key"]

        create_b = client_b.post(
            "/admin/agents/create",
            json={"name": "admin-b", "owner": "b@example.com", "permissions": ["admin", "activity:read", "activity:write"]},
        )
        assert create_b.status_code == 200
        key_b = create_b.json()["api_key"]

        # Create one visible activity in each workspace
        client_a.post("/activities", headers={"X-API-Key": key_a}, json={"action": "a-action"})
        client_b.post("/activities", headers={"X-API-Key": key_b}, json={"action": "b-action"})

        # Each admin should only see own workspace agents
        agents_a = client_a.get("/admin/agents")
        agents_b = client_b.get("/admin/agents")
        assert agents_a.status_code == 200
        assert agents_b.status_code == 200
        owners_a = {row["owner"] for row in agents_a.json()}
        owners_b = {row["owner"] for row in agents_b.json()}
        assert "a@example.com" in owners_a
        assert "b@example.com" not in owners_a
        assert "b@example.com" in owners_b
        assert "a@example.com" not in owners_b

        # Each admin should only see own workspace activity
        logs_a = client_a.get("/activities", headers={"X-API-Key": key_a})
        logs_b = client_b.get("/activities", headers={"X-API-Key": key_b})
        assert logs_a.status_code == 200
        assert logs_b.status_code == 200
        assert all(row["agent_id"] == create_a.json()["agent_id"] for row in logs_a.json())
        assert all(row["agent_id"] == create_b.json()["agent_id"] for row in logs_b.json())
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_admin_activity_view_shows_all_workspace_agents():
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"owner@example.com"}

        owner_client = TestClient(APP)
        _login_via_mocked_github(owner_client, "owner@example.com", login="owner")

        owner_create = owner_client.post(
            "/admin/agents/create",
            json={"name": "owner-bot", "owner": "owner@example.com", "permissions": ["activity:read", "activity:write"]},
        )
        teammate_create = owner_client.post(
            "/admin/agents/create",
            json={"name": "teammate-bot", "owner": "teammate@example.com", "permissions": ["activity:read", "activity:write"]},
        )
        assert owner_create.status_code == 200
        assert teammate_create.status_code == 200

        owner_key = owner_create.json()["api_key"]
        teammate_key = teammate_create.json()["api_key"]
        owner_client.post("/activities", headers={"X-API-Key": owner_key}, json={"action": "owner-action"})
        owner_client.post("/activities", headers={"X-API-Key": teammate_key}, json={"action": "teammate-action"})

        logs = owner_client.get("/admin/activities")
        assert logs.status_code == 200
        agent_ids = {row["agent_id"] for row in logs.json()}
        assert owner_create.json()["agent_id"] in agent_ids
        assert teammate_create.json()["agent_id"] in agent_ids
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_workspace_activity_view_shows_only_owned_agents():
    import backend.main as main_module

    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {"owner@example.com"}

        owner_client = TestClient(APP)
        _login_via_mocked_github(owner_client, "owner@example.com", login="owner")

        owner_create = owner_client.post(
            "/admin/agents/create",
            json={"name": "owner-private-bot", "owner": "owner@example.com", "permissions": ["activity:read", "activity:write"]},
        )
        teammate_create = owner_client.post(
            "/admin/agents/create",
            json={"name": "teammate-private-bot", "owner": "teammate@example.com", "permissions": ["activity:read", "activity:write"]},
        )
        assert owner_create.status_code == 200
        assert teammate_create.status_code == 200

        owner_key = owner_create.json()["api_key"]
        teammate_key = teammate_create.json()["api_key"]
        owner_client.post("/activities", headers={"X-API-Key": owner_key}, json={"action": "owner-private-action"})
        owner_client.post("/activities", headers={"X-API-Key": teammate_key}, json={"action": "teammate-private-action"})

        owner_logs = owner_client.get(f"/me/activities?agent_id={owner_create.json()['agent_id']}")
        assert owner_logs.status_code == 200
        owner_rows = owner_logs.json()
        assert owner_rows
        assert all(row["agent_id"] == owner_create.json()["agent_id"] for row in owner_rows)

        teammate_logs = owner_client.get(f"/me/activities?agent_id={teammate_create.json()['agent_id']}")
        assert teammate_logs.status_code == 200
        assert teammate_logs.json() == []
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_error_response_contains_request_id():
    client = TestClient(APP)
    response = client.post("/activities", json={"action": "missing-key"})
    assert response.status_code == 401
    payload = response.json()
    assert payload["detail"] == "Missing X-API-Key header"
    assert payload.get("request_id")


def test_validation_error_response_is_structured():
    client = TestClient(APP)
    response = client.post("/agents", json={"owner": "ops"})
    assert response.status_code == 422
    payload = response.json()
    assert payload["detail"] == "Validation error"
    assert isinstance(payload.get("errors"), list)
    assert payload.get("request_id")


def test_revoked_api_key_returns_specific_error():
    client = TestClient(APP)
    create = client.post("/agents", json={"name": "revoked-check-bot", "owner": "ops"})
    api_key = create.json()["api_key"]
    rotate = client.post("/credentials/rotate", headers={"X-API-Key": api_key})
    assert rotate.status_code == 200

    old_key_attempt = client.post("/activities", headers={"X-API-Key": api_key}, json={"action": "should-fail"})
    assert old_key_attempt.status_code == 401
    assert old_key_attempt.json()["detail"] == "Revoked API key"


def test_per_api_key_rate_limit_enforced():
    client = TestClient(APP)
    import backend.main as main_module

    create = client.post("/agents", json={"name": "rate-limit-bot", "owner": "ops"})
    api_key = create.json()["api_key"]

    limiter = main_module.key_limiters["read"]
    old_max = limiter.max_requests
    old_window = limiter.window_seconds
    try:
        limiter.max_requests = 2
        limiter.window_seconds = 60
        limiter._events.clear()

        first = client.get("/activities", headers={"X-API-Key": api_key})
        second = client.get("/activities", headers={"X-API-Key": api_key})
        third = client.get("/activities", headers={"X-API-Key": api_key})

        assert first.status_code == 200
        assert second.status_code == 200
        assert third.status_code == 429
        assert third.json()["detail"] == "API key rate limit exceeded"
        assert third.json().get("request_id")
    finally:
        limiter.max_requests = old_max
        limiter.window_seconds = old_window
        limiter._events.clear()


def test_activity_filters_and_pagination_headers():
    client = TestClient(APP)
    create = client.post(
        "/agents",
        json={"name": "filter-bot", "owner": "ops", "permissions": ["activity:write", "activity:read"]},
    )
    api_key = create.json()["api_key"]

    client.post("/activities", headers={"X-API-Key": api_key}, json={"action": "sync", "status": "success"})
    client.post("/activities", headers={"X-API-Key": api_key}, json={"action": "sync", "status": "failed"})
    client.post("/activities", headers={"X-API-Key": api_key}, json={"action": "ingest", "status": "success"})

    filtered = client.get("/activities?action=sync&status=failed", headers={"X-API-Key": api_key})
    assert filtered.status_code == 200
    rows = filtered.json()
    assert rows
    assert all(row["action"] == "sync" and row["status"] == "failed" for row in rows)

    paged = client.get("/activities?limit=1&offset=0", headers={"X-API-Key": api_key})
    assert paged.status_code == 200
    assert len(paged.json()) == 1
    assert paged.headers.get("x-has-more") == "true"
    assert paged.headers.get("x-next-offset") == "1"


def test_activity_invalid_datetime_filter_rejected():
    client = TestClient(APP)
    create = client.post("/agents", json={"name": "time-bot", "owner": "ops"})
    api_key = create.json()["api_key"]
    res = client.get("/activities?created_after=not-a-date", headers={"X-API-Key": api_key})
    assert res.status_code == 400
    assert "Invalid datetime format" in res.json()["detail"]


def test_admin_metrics_endpoint_returns_summary():
    client = TestClient(APP)
    import backend.main as main_module

    email = f"metrics-admin-{uuid.uuid4().hex[:8]}@example.com"
    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {email}
        _login_via_mocked_github(client, email, login="metricsadmin")

        create = client.post(
            "/admin/agents/create",
            json={"name": "metrics-bot", "owner": email, "permissions": ["activity:read", "activity:write"]},
        )
        assert create.status_code == 200
        key = create.json()["api_key"]
        client.post("/activities", headers={"X-API-Key": key}, json={"action": "sync", "status": "success"})

        metrics = client.get("/admin/metrics")
        assert metrics.status_code == 200
        payload = metrics.json()
        assert payload["window_hours"] == 24
        assert payload["total_requests_24h"] >= 1
        assert "expiring_credentials_soon" in payload
        assert "top_actions_24h" in payload
        assert "top_agents_24h" in payload
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_my_metrics_only_counts_owned_agents():
    client = TestClient(APP)
    import backend.main as main_module

    email = f"metrics-user-{uuid.uuid4().hex[:8]}@example.com"
    old_flag = main_module.settings.require_admin_ui_oauth
    old_client_id = main_module.settings.github_client_id
    old_client_secret = main_module.settings.github_client_secret
    old_callback = main_module.settings.github_oauth_callback_url
    old_allowlist = main_module.settings.alpha_allowlist
    try:
        main_module.settings.require_admin_ui_oauth = True
        main_module.settings.github_client_id = "x"
        main_module.settings.github_client_secret = "y"
        main_module.settings.github_oauth_callback_url = "http://localhost/callback"
        main_module.settings.alpha_allowlist = {email}
        _login_via_mocked_github(client, email, login="metricsuser")

        own_create = client.post(
            "/admin/agents/create",
            json={"name": "my-owned-bot", "owner": email, "permissions": ["activity:read", "activity:write"]},
        )
        other_create = client.post(
            "/admin/agents/create",
            json={"name": "other-owned-bot", "owner": "other@example.com", "permissions": ["activity:read", "activity:write"]},
        )
        assert own_create.status_code == 200
        assert other_create.status_code == 200
        own_key = own_create.json()["api_key"]
        other_key = other_create.json()["api_key"]

        client.post("/activities", headers={"X-API-Key": own_key}, json={"action": "owned", "status": "success"})
        client.post("/activities", headers={"X-API-Key": other_key}, json={"action": "not-owned", "status": "success"})

        metrics = client.get("/me/metrics")
        assert metrics.status_code == 200
        payload = metrics.json()
        assert payload["total_requests_24h"] >= 1
        assert "expiring_credentials_soon" in payload
        top_actions = {row["action"] for row in payload.get("top_actions_24h", [])}
        assert "owned" in top_actions
        assert "not-owned" not in top_actions
    finally:
        main_module.settings.require_admin_ui_oauth = old_flag
        main_module.settings.github_client_id = old_client_id
        main_module.settings.github_client_secret = old_client_secret
        main_module.settings.github_oauth_callback_url = old_callback
        main_module.settings.alpha_allowlist = old_allowlist


def test_expired_api_key_rejected_on_verify_and_activity():
    client = TestClient(APP)
    create = client.post(
        "/agents",
        json={"name": "expiring-bot", "owner": "ops", "permissions": ["activity:read", "activity:write"]},
    )
    assert create.status_code == 200
    api_key = create.json()["api_key"]

    from sqlmodel import Session, select
    from backend.database import engine
    from backend.models import ApiCredential
    from backend.utils import api_key_prefix

    with Session(engine) as session:
        cred = session.exec(select(ApiCredential).where(ApiCredential.key_prefix == api_key_prefix(api_key))).first()
        assert cred is not None
        cred.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
        session.add(cred)
        session.commit()

    verify = client.post("/verify", json={"api_key": api_key})
    assert verify.status_code == 401
    assert verify.json()["detail"] == "Expired API key"

    activity = client.post("/activities", headers={"X-API-Key": api_key}, json={"action": "should-fail"})
    assert activity.status_code == 401
    assert activity.json()["detail"] == "Expired API key"
