import ssl
import logging
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from config import settings

logger = logging.getLogger("deghost.database")


def _normalize_db_url(url: str) -> str:
    """Normalize DATABASE_URL for asyncpg.
    Render/Heroku provide postgres:// or postgresql://.
    Supabase provides postgresql:// with ?sslmode=require.
    """
    # Strip sslmode param — asyncpg handles SSL via connect_args, not query params
    clean_url = url
    for param in ("?sslmode=require", "&sslmode=require", "?sslmode=verify-full", "&sslmode=verify-full"):
        clean_url = clean_url.replace(param, "")

    if clean_url.startswith("postgres://"):
        return clean_url.replace("postgres://", "postgresql+asyncpg://", 1)
    elif clean_url.startswith("postgresql://") and not clean_url.startswith("postgresql+"):
        return clean_url.replace("postgresql://", "postgresql+asyncpg://", 1)
    return clean_url


db_url = _normalize_db_url(settings.DATABASE_URL)

# Configure engine
connect_args = {}
engine_kwargs = {}

if "postgresql" in db_url:
    # Supabase / Render pooler: disable prepared statement cache
    connect_args["prepared_statement_cache_size"] = 0
    engine_kwargs["pool_pre_ping"] = True
    connect_args["server_settings"] = {}

    # Detect if SSL is needed (Supabase, Render external, any sslmode in original URL)
    original_url = settings.DATABASE_URL
    needs_ssl = any(kw in original_url for kw in ("sslmode=", "supabase", ".render.com"))
    if needs_ssl:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE  # Supabase uses self-signed certs
        connect_args["ssl"] = ssl_ctx
        logger.info("PostgreSQL SSL enabled for remote connection")

    logger.info(f"PostgreSQL engine configured (pool_pre_ping=True)")
else:
    logger.info("SQLite engine configured (local development)")


engine = create_async_engine(
    db_url,
    echo=False,
    connect_args=connect_args,
    **engine_kwargs,
)
async_session_maker = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

Base = declarative_base()


async def get_db():
    async with async_session_maker() as session:
        yield session


async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
