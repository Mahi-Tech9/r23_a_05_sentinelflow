"""Settings loaded from environment variables / .env (no external services needed)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    secret_key: str
    admin_username: str
    admin_password: str
    host: str
    port: int
    max_upload_bytes: int
    db_path: Path
    quarantine_dir: Path
    model_dir: Path
    intel_dir: Path
    cookie_secure: bool


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    data = Path(os.getenv("DATA_DIR", ROOT / "data"))
    return Settings(
        secret_key=os.getenv("SECRET_KEY", "") or "dev-only-insecure-key-change-me",
        admin_username=os.getenv("ADMIN_USERNAME", "admin"),
        admin_password=os.getenv("ADMIN_PASSWORD", ""),
        host=os.getenv("HOST", "127.0.0.1"),
        port=int(os.getenv("PORT", "8000")),
        max_upload_bytes=int(float(os.getenv("MAX_UPLOAD_MB", "10")) * 1024 * 1024),
        db_path=Path(os.getenv("DB_PATH", data / "app.db")),
        quarantine_dir=Path(os.getenv("QUARANTINE_OVERRIDE", data / "quarantine")),
        model_dir=Path(os.getenv("MODEL_DIR", ROOT / "models")),
        intel_dir=data / "intel",
        cookie_secure=os.getenv("COOKIE_SECURE", "0") == "1",
    )


def reset_settings_cache() -> None:
    get_settings.cache_clear()
