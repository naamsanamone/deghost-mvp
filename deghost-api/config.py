import os
import secrets
import logging
from pydantic_settings import BaseSettings

_DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deghost.db").replace("\\", "/")

class Settings(BaseSettings):
    DATABASE_URL: str = f"sqlite+aiosqlite:///{_DEFAULT_DB}"
    SECRET_KEY: str = secrets.token_hex(32)  # Random per-startup if not in .env
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    ALGORITHM: str = "HS256"
    CORS_ORIGINS: list[str] = ["*"]
    # Google Calendar OAuth2 (set in .env)
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""
    # Email (SMTP) — for password reset emails
    SMTP_HOST: str = ""        # e.g. smtp.gmail.com
    SMTP_PORT: int = 587
    SMTP_USER: str = ""        # e.g. your@gmail.com
    SMTP_PASSWORD: str = ""    # App password (NOT your Gmail password)
    SMTP_FROM: str = ""        # From address, defaults to SMTP_USER
    BASE_URL: str = "https://deghost-mvp.onrender.com"  # For reset links
    
    class Config:
        env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        extra = "ignore"

settings = Settings()

# Warn if SECRET_KEY is not explicitly set — JWTs won't survive restarts
_cfg_logger = logging.getLogger("deghost.config")
if not os.environ.get("SECRET_KEY"):
    _env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    _has_key_in_env = False
    if os.path.exists(_env_file):
        with open(_env_file) as f:
            _has_key_in_env = any(line.strip().startswith("SECRET_KEY=") for line in f)
    if not _has_key_in_env:
        _cfg_logger.warning(
            "⚠ SECRET_KEY not set in .env — using random key. "
            "Sessions will NOT persist across server restarts. "
            "Set SECRET_KEY in .env for production."
        )
