from pydantic_settings import BaseSettings
import secrets

class Settings(BaseSettings):
    DATABASE_URL: str = "sqlite+aiosqlite:///./deghost.db"
    SECRET_KEY: str = secrets.token_hex(32)  # Random per-startup if not in .env
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440  # 24 hours
    ALGORITHM: str = "HS256"
    CORS_ORIGINS: list[str] = ["*"]
    # Google Calendar OAuth2 (set in .env)
    GOOGLE_CLIENT_ID: str = ""
    GOOGLE_CLIENT_SECRET: str = ""
    
    class Config:
        env_file = ".env"

settings = Settings()
