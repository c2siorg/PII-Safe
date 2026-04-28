from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet


def stable_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _derive_key(seed: str) -> bytes:
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


class CryptoBox:
    def __init__(self, key: str | None):
        if key:
            try:
                self._fernet = Fernet(key.encode("utf-8"))
            except Exception:
                self._fernet = Fernet(_derive_key(key))
        else:
            # Dev fallback. Use env key in production.
            self._fernet = Fernet(_derive_key("pii-safe-dev-key"))

    def encrypt(self, value: str) -> str:
        return self._fernet.encrypt(value.encode("utf-8")).decode("utf-8")

    def decrypt(self, value: str) -> str:
        return self._fernet.decrypt(value.encode("utf-8")).decode("utf-8")
