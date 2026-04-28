from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_name: str = "PII-Safe"
    db_path: str = os.getenv("PII_SAFE_DB_PATH", "./pii_safe.db")
    redis_url: str | None = os.getenv("PII_SAFE_REDIS_URL")
    reid_api_key: str = os.getenv("PII_SAFE_REID_API_KEY", "change-me")
    encryption_key: str | None = os.getenv("PII_SAFE_ENCRYPTION_KEY")
    use_presidio: bool = os.getenv("PII_SAFE_USE_PRESIDIO", "0") == "1"
    policy_file: str = os.getenv("PII_SAFE_POLICY_FILE", "")

    @property
    def resolved_policy_path(self) -> Path:
        if self.policy_file:
            return Path(self.policy_file)
        return Path(__file__).parent / "policies" / "default_policy.yaml"


settings = Settings()
