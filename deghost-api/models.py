import uuid
from datetime import datetime
from sqlalchemy import Column, String, Integer, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from database import Base

def get_utc_now():
    return datetime.utcnow()

class Org(Base):
    __tablename__ = "orgs"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, nullable=False)
    plan = Column(String, default="starter")
    api_key_hash = Column(String, nullable=True)
    api_key_prefix = Column(String(16), nullable=True, index=True)  # First 16 chars for O(1) lookup
    webhook_url = Column(String, nullable=True)
    created_at = Column(DateTime, default=get_utc_now)

class User(Base):
    __tablename__ = "users"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String, unique=True, index=True, nullable=False)
    name = Column(String, nullable=False)
    password_hash = Column(String, nullable=False)
    org_id = Column(String(36), ForeignKey("orgs.id"))
    role = Column(String, default="admin")
    created_at = Column(DateTime, default=get_utc_now)

class Session(Base):
    __tablename__ = "sessions"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    code = Column(String(6), unique=True, index=True, nullable=False)
    org_id = Column(String(36), ForeignKey("orgs.id"))
    recruiter_id = Column(String(36), ForeignKey("users.id"))
    candidate_name = Column(String, nullable=True)
    candidate_email = Column(String, nullable=True)
    position = Column(String, nullable=True)
    platform = Column(String, nullable=True)
    status = Column(String, default="waiting")
    integrity_score = Column(Integer, default=100)
    consent_given_at = Column(DateTime, nullable=True)
    started_at = Column(DateTime, default=get_utc_now)
    ended_at = Column(DateTime, nullable=True)
    ended_by = Column(String, nullable=True)  # "interviewer" or "candidate"
    precheck_passed = Column(String, nullable=True)  # 'passed', 'failed', None
    precheck_results = Column(Text, nullable=True)   # JSON string of check results
    precheck_at = Column(DateTime, nullable=True)
    detected_platform = Column(String, nullable=True)  # Zoom, Teams, Google Meet, etc.
    calendar_event_id = Column(String, nullable=True)   # Google Calendar event ID
    scheduled_start = Column(DateTime, nullable=True)   # Calendar scheduled start
    scheduled_end = Column(DateTime, nullable=True)     # Calendar scheduled end
    meeting_url = Column(String, nullable=True)         # Zoom/Meet/Teams link from calendar
    last_heartbeat_at = Column(DateTime, nullable=True)  # Updated by scanner heartbeats
    flagged = Column(Integer, default=0)                   # 1 = flagged, 0 = not flagged
    flag_reason = Column(String, nullable=True)            # Auto or manual flag reason
    flagged_at = Column(DateTime, nullable=True)           # When flagged
    observer_notes = Column(Text, nullable=True)           # Recruiter notes during session

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_id = Column(String(36), ForeignKey("sessions.id"))
    alert_type = Column(String, nullable=False)
    severity = Column(String, nullable=True)
    process_name = Column(String, nullable=True)
    tool_name = Column(String, nullable=True)
    tool_category = Column(String, nullable=True)
    details_json = Column(Text, nullable=True)
    risk_score = Column(Integer, default=0)
    integrity_score = Column(Integer, default=100)
    status = Column(String, default="active")
    detected_at = Column(DateTime, default=get_utc_now)

class Evidence(Base):
    __tablename__ = "evidence"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id = Column(String(36), ForeignKey("alerts.id"))
    file_type = Column(String, nullable=True)
    file_url = Column(String, nullable=True)
    sha256 = Column(String, nullable=True)
    created_at = Column(DateTime, default=get_utc_now)

class Whitelist(Base):
    __tablename__ = "whitelists"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_id = Column(String(36), ForeignKey("sessions.id"))
    tool_name = Column(String, nullable=False)
    approved_by = Column(String(36), ForeignKey("users.id"))
    approved_at = Column(DateTime, default=get_utc_now)

class Webhook(Base):
    __tablename__ = "webhooks"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), ForeignKey("orgs.id"))
    url = Column(String, nullable=False)
    events = Column(Text, nullable=True)  # JSON array of event names
    secret = Column(String, nullable=True)
    active = Column(Integer, default=1)  # 1=active, 0=inactive
    created_at = Column(DateTime, default=get_utc_now)

class CalendarIntegration(Base):
    __tablename__ = "calendar_integrations"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), ForeignKey("orgs.id"), unique=True)
    provider = Column(String, default="google")  # google, outlook
    access_token = Column(Text, nullable=True)
    refresh_token = Column(Text, nullable=True)
    token_expiry = Column(DateTime, nullable=True)
    calendar_id = Column(String, default="primary")
    sync_enabled = Column(Integer, default=1)  # 1=enabled
    last_synced_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=get_utc_now)

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(String(36), ForeignKey("orgs.id"), nullable=True)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=True)
    action = Column(String, nullable=False)  # login, logout, api_key_generated, session_deleted, etc.
    resource_type = Column(String, nullable=True)  # session, api_key, webhook, calendar, user
    resource_id = Column(String, nullable=True)  # ID of the affected resource
    ip_address = Column(String, nullable=True)
    user_agent = Column(String, nullable=True)
    details = Column(Text, nullable=True)  # JSON string with additional context
    created_at = Column(DateTime, default=get_utc_now, index=True)
