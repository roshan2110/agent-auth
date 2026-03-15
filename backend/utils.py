import secrets


def generate_api_key() -> str:
    return secrets.token_hex(32)


def api_key_prefix(api_key: str) -> str:
    return api_key[:12]
