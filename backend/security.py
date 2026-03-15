import hashlib
import hmac

from backend.config import settings


def generate_api_key_hash(api_key: str) -> str:
    # Pepper protects stored key hashes if database rows leak.
    material = f"{settings.api_key_pepper}:{api_key}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def secure_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left, right)
