from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime

# Auth
class SignupRequest(BaseModel):
    email: str = Field(..., max_length=255)
    password: str = Field(..., min_length=6, max_length=128)
    name: str = Field(..., max_length=100)
    org_name: str = Field(..., max_length=100)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v):
        if "@" not in v or "." not in v:
            raise ValueError("Invalid email format")
        return v.lower().strip()

class LoginRequest(BaseModel):
    email: str = Field(..., max_length=255)
    password: str = Field(..., max_length=128)

class TokenResponse(BaseModel):
    access_token: str
    token_type: str

class APIKeyResponse(BaseModel):
    api_key: str

# Sessions
class SessionCreate(BaseModel):
    candidate_name: Optional[str] = None
    candidate_email: Optional[str] = None
    position: Optional[str] = None
    platform: Optional[str] = None

class SessionJoin(BaseModel):
    code: str

class SessionJoinResponse(BaseModel):
    session_token: str
    session_id: str

class SessionResponse(BaseModel):
    id: str
    code: str
    status: str
    integrity_score: int
    candidate_name: Optional[str] = None
    position: Optional[str] = None
    platform: Optional[str] = None
    started_at: Optional[datetime] = None
    ended_at: Optional[datetime] = None
    alert_count: Optional[int] = None

class SessionListResponse(BaseModel):
    sessions: List[SessionResponse]
    total: int

# Alerts
class AlertIngest(BaseModel):
    timestamp: Optional[str] = None
    session_id: Optional[str] = None
    alert_type: Optional[str] = None
    process_name: Optional[str] = None
    tool_name: Optional[str] = None
    risk_score: Optional[int] = None
    integrity_score: Optional[int] = None
    integrity_label: Optional[str] = None
    detection_method: Optional[str] = None
    exe_path: Optional[str] = None
    pid: Optional[int] = None
    sha256: Optional[str] = None
    display_affinity: Optional[int] = None
    window_style_flags: Optional[int] = None
    signature: Optional[str] = None
    
    class Config:
        extra = "allow"

class AlertResponse(BaseModel):
    id: str
    alert_type: Optional[str] = None
    tool_name: Optional[str] = None
    risk_score: Optional[int] = None
    integrity_score: Optional[int] = None
    process_name: Optional[str] = None
    detected_at: Optional[datetime] = None
    status: Optional[str] = None

# Heartbeat
class HeartbeatIngest(BaseModel):
    timestamp: Optional[str] = None
    session_id: Optional[str] = None
    alerts_sent: Optional[int] = None
    active_pids: Optional[List[int]] = None
    integrity: Optional[Dict[str, Any]] = None

class HeartbeatResponse(BaseModel):
    status: str = "ok"

# Reports
class ReportResponse(BaseModel):
    session_id: str
    integrity_score: int
    status: str
    tools_detected: List[str]
    alerts_count: int
    session_duration: Optional[int] = None
    alerts: List[AlertResponse]

# WebSocket
class WSMessage(BaseModel):
    event: str
    data: Dict[str, Any]
