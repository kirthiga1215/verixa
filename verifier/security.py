import base64
import hashlib
import os

from cryptography.fernet import Fernet
from django.conf import settings


def _get_fernet_key() -> bytes:
    key_from_env = os.getenv("VERIXA_ENCRYPTION_KEY")
    if key_from_env:
        return key_from_env.encode("utf-8")

    # Fallback key derived from Django SECRET_KEY for local development.
    digest = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_value(value: str) -> str:
    fernet = Fernet(_get_fernet_key())
    return fernet.encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_value(value: str) -> str:
    fernet = Fernet(_get_fernet_key())
    return fernet.decrypt(value.encode("utf-8")).decode("utf-8")
