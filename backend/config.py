import os
from pathlib import Path

from dotenv import load_dotenv

# Load project-level .env when present so local runs pick up OAuth/session config.
PROJECT_ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
if PROJECT_ENV_FILE.exists():
    load_dotenv(PROJECT_ENV_FILE)


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Settings:
    def __init__(self) -> None:
        self.environment = os.getenv("ENVIRONMENT", "development")
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///agents.db")
        self.api_key_pepper = os.getenv("API_KEY_PEPPER", "change-this-in-production")
        self.admin_provision_token = os.getenv("ADMIN_PROVISION_TOKEN", "")
        self.admin_session_secret = os.getenv("ADMIN_SESSION_SECRET", "change-this-admin-session-secret")
        self.github_client_id = os.getenv("GITHUB_CLIENT_ID", "")
        self.github_client_secret = os.getenv("GITHUB_CLIENT_SECRET", "")
        self.github_oauth_callback_url = os.getenv("GITHUB_OAUTH_CALLBACK_URL", "")
        self.alpha_allowlist = set(_split_csv(os.getenv("ALPHA_ALLOWLIST", "")))
        self.require_admin_ui_oauth = os.getenv("REQUIRE_ADMIN_UI_OAUTH", "false").lower() in {"1", "true", "yes"}
        self.allowed_permissions = set(
            _split_csv(
                os.getenv(
                    "ALLOWED_PERMISSIONS",
                    "activity:write,activity:read,admin",
                )
            )
        )
        self.cors_origins = _split_csv(os.getenv("CORS_ORIGINS", "*"))
        self.allowed_hosts = _split_csv(os.getenv("ALLOWED_HOSTS", "*"))
        self.rate_limit_window_seconds = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
        self.rate_limit_max_requests = int(os.getenv("RATE_LIMIT_MAX_REQUESTS", "120"))
        self.api_key_ttl_days = int(os.getenv("API_KEY_TTL_DAYS", "90"))
        self.api_key_rotation_reminder_days = int(os.getenv("API_KEY_ROTATION_REMINDER_DAYS", "14"))
        self.log_level = os.getenv("LOG_LEVEL", "INFO")


settings = Settings()
