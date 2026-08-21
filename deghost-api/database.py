import ssl
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from config import settings

# Configure engine based on database type
connect_args = {}
engine_kwargs = {}

if settings.DATABASE_URL.startswith("postgresql"):
    # Supabase requires SSL
    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.CERT_NONE
    connect_args = {"ssl": ssl_context}

    # Supabase transaction pooler (port 6543) doesn't support prepared statements
    if "pooler.supabase.co" in settings.DATABASE_URL or ":6543" in settings.DATABASE_URL:
        connect_args["prepared_statement_cache_size"] = 0
        engine_kwargs["pool_pre_ping"] = True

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
