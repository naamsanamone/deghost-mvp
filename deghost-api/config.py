import os
import secrets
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
    
    class Config:
        env_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
        extra = "ignore"

settings = Settings()
