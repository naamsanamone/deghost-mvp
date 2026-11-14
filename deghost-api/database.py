import ssl
import logging
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import declarative_base
from config import settings

logger = logging.getLogger("deghost.database")


def _normalize_db_url(url: str) -> str:
    """Normalize DATABASE_URL for asyncpg.
    Render/Heroku provide postgres:// or postgresql://.
    Supabase provides postgresql:// with ?sslmode=require.
    """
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
    from sqlalchemy.pool import NullPool
    # Supabase PgBouncer (port 6543) / Render pooler: disable statement cache and client-side pool
    connect_args["statement_cache_size"] = 0
    engine_kwargs["poolclass"] = NullPool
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

    logger.info("PostgreSQL engine configured (NullPool, statement_cache_size=0)")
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


async def _auto_migrate(conn):
    """Ensure all required tables, columns, and indexes exist across environments."""
    is_postgres = "postgresql" in str(conn.engine.url)

    if is_postgres:
        logger.info("Running PostgreSQL auto-migration checks...")
        statements = [
            # Ensure tables exist
            """CREATE TABLE IF NOT EXISTS audit_logs (
                id VARCHAR(36) PRIMARY KEY,
                org_id VARCHAR(36),
                user_id VARCHAR(36),
                action VARCHAR NOT NULL,
                resource_type VARCHAR,
                resource_id VARCHAR,
                ip_address VARCHAR,
                user_agent VARCHAR,
                details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );""",
            """CREATE TABLE IF NOT EXISTS calendar_integrations (
                id VARCHAR(36) PRIMARY KEY,
                org_id VARCHAR(36) UNIQUE,
                provider VARCHAR DEFAULT 'google',
                access_token TEXT,
                refresh_token TEXT,
                token_expiry TIMESTAMP,
                calendar_id VARCHAR DEFAULT 'primary',
                sync_enabled INTEGER DEFAULT 1,
                last_synced_at TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );""",
            """CREATE TABLE IF NOT EXISTS webhooks (
                id VARCHAR(36) PRIMARY KEY,
                org_id VARCHAR(36),
                url VARCHAR NOT NULL,
                events TEXT,
                secret VARCHAR,
                active INTEGER DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );""",
            """CREATE TABLE IF NOT EXISTS whitelists (
                id VARCHAR(36) PRIMARY KEY,
                session_id VARCHAR(36),
                tool_name VARCHAR NOT NULL,
                approved_by VARCHAR(36),
                approved_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );""",
            # Add missing columns to orgs
            "ALTER TABLE orgs ADD COLUMN IF NOT EXISTS plan VARCHAR DEFAULT 'starter';",
            "ALTER TABLE orgs ADD COLUMN IF NOT EXISTS api_key_hash VARCHAR;",
            "ALTER TABLE orgs ADD COLUMN IF NOT EXISTS api_key_prefix VARCHAR(16);",
            "ALTER TABLE orgs ADD COLUMN IF NOT EXISTS webhook_url VARCHAR;",
            "ALTER TABLE orgs ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
            # Add missing columns to users
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR DEFAULT 'admin';",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;",
            # Add missing columns to sessions
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS precheck_passed VARCHAR;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS precheck_results TEXT;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS precheck_at TIMESTAMP;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS detected_platform VARCHAR;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS calendar_event_id VARCHAR;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS scheduled_start TIMESTAMP;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS scheduled_end TIMESTAMP;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS meeting_url VARCHAR;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_heartbeat_at TIMESTAMP;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS flagged INTEGER DEFAULT 0;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS flag_reason VARCHAR;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS flagged_at TIMESTAMP;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS observer_notes TEXT;",
            "ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ended_by VARCHAR;",
            # Defaults backfill
            "UPDATE users SET role = 'admin' WHERE role IS NULL;",
            "UPDATE orgs SET plan = 'starter' WHERE plan IS NULL;",
            # Ensure indexes exist
            "CREATE INDEX IF NOT EXISTS ix_orgs_api_key_prefix ON orgs (api_key_prefix);",
            "CREATE INDEX IF NOT EXISTS ix_users_email ON users (email);",
            "CREATE INDEX IF NOT EXISTS ix_sessions_code ON sessions (code);",
            "CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs (created_at);",
        ]
        for stmt in statements:
            try:
                await conn.execute(text(stmt))
            except Exception as e:
                logger.warning(f"Auto-migration PG statement skipped: {stmt[:45].strip()}... - {e}")
        logger.info("[OK] PostgreSQL schema auto-migrated successfully")
    else:
        logger.info("Running SQLite auto-migration checks...")
        sqlite_cols = [
            ("orgs", "plan", "VARCHAR DEFAULT 'starter'"),
            ("orgs", "api_key_hash", "VARCHAR"),
            ("orgs", "api_key_prefix", "VARCHAR(16)"),
            ("orgs", "webhook_url", "VARCHAR"),
            ("users", "role", "VARCHAR DEFAULT 'admin'"),
            ("sessions", "precheck_passed", "VARCHAR"),
            ("sessions", "precheck_results", "TEXT"),
            ("sessions", "precheck_at", "TIMESTAMP"),
            ("sessions", "detected_platform", "VARCHAR"),
            ("sessions", "calendar_event_id", "VARCHAR"),
            ("sessions", "scheduled_start", "TIMESTAMP"),
            ("sessions", "scheduled_end", "TIMESTAMP"),
            ("sessions", "meeting_url", "VARCHAR"),
            ("sessions", "last_heartbeat_at", "TIMESTAMP"),
            ("sessions", "flagged", "INTEGER DEFAULT 0"),
            ("sessions", "flag_reason", "VARCHAR"),
            ("sessions", "flagged_at", "TIMESTAMP"),
            ("sessions", "observer_notes", "TEXT"),
            ("sessions", "ended_by", "VARCHAR"),
        ]
        for tbl, col, col_def in sqlite_cols:
            try:
                res = await conn.execute(text(f"PRAGMA table_info({tbl})"))
                existing_cols = [row[1] for row in res.fetchall()]
                if col not in existing_cols:
                    await conn.execute(text(f"ALTER TABLE {tbl} ADD COLUMN {col} {col_def}"))
                    logger.info(f"Auto-migrated SQLite column {tbl}.{col}")
            except Exception as e:
                logger.warning(f"SQLite migration check skipped for {tbl}.{col}: {e}")
        logger.info("[OK] SQLite schema auto-migrated successfully")


async def init_db():
    # Import models so all tables are registered on Base.metadata
    import models  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await _auto_migrate(conn)
