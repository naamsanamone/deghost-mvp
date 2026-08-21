from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from config import settings

# Configure engine — let asyncpg handle SSL natively
connect_args = {}
engine_kwargs = {}

if settings.DATABASE_URL.startswith("postgresql"):
    # Supabase pooler: disable prepared statement cache
    connect_args["prepared_statement_cache_size"] = 0
    engine_kwargs["pool_pre_ping"] = True
    # Let asyncpg handle SSL automatically via server_settings
    connect_args["server_settings"] = {}

engine = create_async_engine(
    settings.DATABASE_URL,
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
