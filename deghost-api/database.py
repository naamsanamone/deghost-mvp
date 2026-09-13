from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from config import settings

def _normalize_db_url(url: str) -> str:
    """Normalize DATABASE_URL for asyncpg. Render/Heroku provide postgres:// or postgresql://."""
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql+asyncpg://", 1)
    elif url.startswith("postgresql://") and not url.startswith("postgresql+"):
        return url.replace("postgresql://", "postgresql+asyncpg://", 1)
    return url

db_url = _normalize_db_url(settings.DATABASE_URL)

# Configure engine — let asyncpg handle SSL natively
connect_args = {}
engine_kwargs = {}

if "postgresql" in db_url:
    # Supabase / Render pooler: disable prepared statement cache
    connect_args["prepared_statement_cache_size"] = 0
    engine_kwargs["pool_pre_ping"] = True
    # Let asyncpg handle SSL automatically via server_settings
    connect_args["server_settings"] = {}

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
