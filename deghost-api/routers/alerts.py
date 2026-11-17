import json
import logging
import time
import ipaddress
import asyncio
from datetime import datetime
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from database import get_db, async_session_maker
from models import Alert, Session, Webhook
from typing import Dict, Any, Optional
from jose import jwt, JWTError
from config import settings
from routers.websocket_router import manager

logger = logging.getLogger(__name__)


# ── Pydantic Schemas ──

class AlertPayload(BaseModel):
    session_id: str
    alert_type: str = "UNKNOWN"
    severity: str | None = None
    process_name: str | None = None
    tool_name: str | None = None
    tool_category: str | None = None
    risk_score: int = Field(default=0, ge=0)
    integrity_score: int = Field(default=100, ge=0, le=100)
    details: dict | None = None


class HeartbeatPayload(BaseModel):
    session_id: str
    integrity: dict = Field(default_factory=dict)
    alerts_sent: int = 0
    timestamp: str | None = None
    detected_platform: str | None = None


# ── SSRF Protection ──

_BLOCKED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / cloud metadata
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 private
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
]


def is_safe_webhook_url(url: str) -> bool:
    """Validate that a webhook URL is safe (not internal/private)."""
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
        if not hostname:
            return False
        # Resolve hostname to IP and check against blocked ranges
        import socket
        try:
            addr_infos = socket.getaddrinfo(hostname, None)
            for info in addr_infos:
                ip = ipaddress.ip_address(info[4][0])
                for network in _BLOCKED_NETWORKS:
                    if ip in network:
                        logger.warning(f"Webhook URL {url} blocked: resolves to private IP {ip}")
                        return False
        except socket.gaierror:
            return False  # Cannot resolve hostname
        return True
    except Exception:
        return False


# ── Webhook Dispatch ──

async def dispatch_webhooks(org_id: str, event_type: str, payload: dict):
    """Fire webhook POSTs to all configured webhooks for the org (best-effort, with retry)."""
    try:
        async with async_session_maker() as db:
            result = await db.execute(
                select(Webhook).where(Webhook.org_id == org_id, Webhook.active == 1)
            )
            webhooks = result.scalars().all()

        async with httpx.AsyncClient(timeout=10) as client:
            for wh in webhooks:
                # Check if this webhook subscribes to this event type
                if wh.events:
                    subscribed = [e.strip() for e in wh.events.split(",")]
                    if event_type not in subscribed and "all" not in subscribed:
                        continue

                # SSRF protection: skip unsafe URLs
                if not is_safe_webhook_url(wh.url):
                    logger.warning(f"Skipping webhook {wh.id}: URL {wh.url} fails SSRF check")
                    continue

                # Retry with exponential backoff (max 3 attempts)
                for attempt in range(3):
                    try:
                        headers = {"Content-Type": "application/json"}
                        if wh.secret:
                            import hashlib, hmac
                            body = json.dumps(payload)
                            sig = hmac.new(wh.secret.encode(), body.encode(), hashlib.sha256).hexdigest()
                            headers["X-DeGhost-Signature"] = sig
                        resp = await client.post(wh.url, json={
                            "event": event_type,
                            "data": payload,
                        }, headers=headers)
                        if resp.status_code < 500:
                            break  # Success or client error, don't retry
                    except Exception as e:
                        logger.warning(f"Webhook dispatch attempt {attempt+1}/3 failed for {wh.url}: {e}")
                        if attempt < 2:
                            await asyncio.sleep(2 ** attempt)  # 1s, 2s backoff
    except Exception as e:
        logger.warning(f"Webhook dispatch error: {e}")

router = APIRouter()


# ── Token Validation ──

async def get_session_from_token(authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Extract session_id from Bearer token (session token or user token)."""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except JWTError:
        return None


# ── Alert Ingestion ──

@router.post("/alerts")
async def ingest_alert(alert_data: AlertPayload, authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Ingest alert from scanner agent. Requires valid session token."""
    logger.info(f"[ALERT INGEST] Received alert POST: type={alert_data.alert_type}, tool={alert_data.tool_name}, risk={alert_data.risk_score}, session={alert_data.session_id[:8] if alert_data.session_id else 'none'}...")
    token_payload = await get_session_from_token(authorization, db)

    # Enforce authentication
    if not token_payload:
        raise HTTPException(status_code=401, detail="Valid session token required")

    # For session-scoped tokens, verify the token's session matches the alert's session
    token_session_id = token_payload.get("session_id")
    if token_session_id and token_session_id != alert_data.session_id:
        raise HTTPException(status_code=403, detail="Token does not match session")

    session_id = alert_data.session_id

    # Verify session exists
    result = await db.execute(select(Session).where(Session.id == session_id))
    session_obj = result.scalar_one_or_none()
    if not session_obj:
        raise HTTPException(status_code=404, detail="Session not found")

    # Server-side dedup: skip if same tool_name already alerted for this session
    if alert_data.tool_name:
        existing = await db.execute(
            select(Alert).where(
                Alert.session_id == session_id,
                Alert.tool_name == alert_data.tool_name,
            ).limit(1)
        )
        if existing.scalar_one_or_none():
            logger.info(f"[ALERT INGEST] DEDUP SKIPPED: tool={alert_data.tool_name} already exists for session {session_id[:8]}...")
            return {"status": "duplicate_skipped", "tool": alert_data.tool_name}

    # Auto-calculate severity from risk_score if not provided
    risk = min(100, alert_data.risk_score)  # Clamp to 100 max
    severity = alert_data.severity
    if not severity:
        if risk >= 80:
            severity = "CRITICAL"
        elif risk >= 60:
            severity = "HIGH"
        elif risk >= 40:
            severity = "MEDIUM"
        else:
            severity = "LOW"

    new_alert = Alert(
        session_id=session_id,
        alert_type=alert_data.alert_type,
        severity=severity,
        process_name=alert_data.process_name,
        tool_name=alert_data.tool_name,
        tool_category=alert_data.tool_category,
        details_json=alert_data.model_dump_json(),
        risk_score=risk,
        integrity_score=alert_data.integrity_score,
        status="active",
    )
    db.add(new_alert)

    # Update session integrity score immediately (don't wait for heartbeat)
    alert_integrity = alert_data.integrity_score
    if alert_integrity is not None:
        session_obj.integrity_score = alert_integrity

    # Auto-flag candidate if integrity drops below 60 or CRITICAL severity
    if not session_obj.flagged:
        should_flag = False
        reason_parts = []
        if alert_integrity is not None and alert_integrity < 60:
            should_flag = True
            reason_parts.append(f"Integrity dropped to {alert_integrity}")
        if severity == "CRITICAL":
            should_flag = True
            reason_parts.append(f"Critical alert: {alert_data.tool_name or alert_data.alert_type}")
        if should_flag:
            session_obj.flagged = 1
            session_obj.flag_reason = " | ".join(reason_parts)
            session_obj.flagged_at = datetime.utcnow()

    try:
        await db.commit()
        await db.refresh(new_alert)
    except Exception as commit_err:
        logger.error(f"[ALERT INGEST] DB COMMIT FAILED: {type(commit_err).__name__}: {commit_err}")
        await db.rollback()
        raise HTTPException(status_code=500, detail=f"DB commit failed: {commit_err}")

    # Broadcast to WebSocket subscribers
    try:
        await manager.broadcast(str(session_id), {
        "event": "alert",
        "data": {
            "id": str(new_alert.id),
            "alert_type": new_alert.alert_type,
            "tool_name": new_alert.tool_name,
            "risk_score": new_alert.risk_score,
            "integrity_score": alert_integrity or session_obj.integrity_score,
            "process_name": new_alert.process_name,
            "detected_at": str(new_alert.detected_at),
        }
    })
    except Exception as ws_err:
        logger.warning(f"[ALERT INGEST] WebSocket broadcast failed (non-fatal): {ws_err}")

    # Dispatch webhooks (best-effort, non-blocking)
    asyncio.ensure_future(dispatch_webhooks(session_obj.org_id, "alert.created", {
        "alert_id": str(new_alert.id),
        "session_id": session_id,
        "alert_type": new_alert.alert_type,
        "tool_name": new_alert.tool_name,
        "risk_score": new_alert.risk_score,
        "integrity_score": alert_integrity or session_obj.integrity_score,
    }))

    logger.info(f"[ALERT INGEST] SAVED: id={new_alert.id}, tool={new_alert.tool_name}, session={session_id[:8]}...")
    return {"status": "received", "alert_id": str(new_alert.id)}


# ── Heartbeat Tracking ──

_last_heartbeat: Dict[str, float] = {}

def get_last_heartbeat(session_id: str) -> float:
    """Return the unix timestamp of the last received heartbeat for session_id."""
    return _last_heartbeat.get(str(session_id), 0.0)

def clear_heartbeat(session_id: str):
    """Remove heartbeat tracking when session ends."""
    _last_heartbeat.pop(str(session_id), None)


@router.post("/heartbeat")
async def ingest_heartbeat(heartbeat_data: HeartbeatPayload, authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Receive heartbeat from scanner, update session integrity score. Requires valid token."""
    # Enforce authentication
    token_payload = await get_session_from_token(authorization, db)
    if not token_payload:
        raise HTTPException(status_code=401, detail="Valid session token required")

    session_id = heartbeat_data.session_id
    integrity = heartbeat_data.integrity
    score = integrity.get("score", 100)

    if session_id:
        # For session-scoped tokens, verify match
        token_session_id = token_payload.get("session_id")
        if token_session_id and token_session_id != session_id:
            raise HTTPException(status_code=403, detail="Token does not match session")

        _last_heartbeat[str(session_id)] = time.time()
        result = await db.execute(select(Session).where(Session.id == session_id))
        session = result.scalar_one_or_none()
        if session:
            session.integrity_score = score
            session.last_heartbeat_at = datetime.utcnow()
            # Activate session on first heartbeat if still pending/waiting
            if session.status in ("pending", "waiting", "scheduled"):
                session.status = "active"
                if not session.started_at:
                    session.started_at = datetime.utcnow()
            # Save detected platform if provided
            if heartbeat_data.detected_platform:
                session.detected_platform = heartbeat_data.detected_platform
            await db.commit()

        # Broadcast heartbeat to dashboard
        await manager.broadcast(str(session_id), {
            "event": "heartbeat",
            "data": {
                "integrity_score": score,
                "alerts_sent": heartbeat_data.alerts_sent,
                "timestamp": heartbeat_data.timestamp,
                "detected_platform": heartbeat_data.detected_platform,
            }
        })

    # ── Heartbeat-based alert fallback ──
    # If heartbeat carries detected_tools, create Alert records as backup
    # (in case direct alert POST failed due to validation/network issues)
    detected_tools = heartbeat_data.integrity.get("deductions", [])
    if detected_tools and session_id:
        try:
            for tool_info in detected_tools:
                tool_name = tool_info.get("tool", "Unknown")
                if not tool_name or tool_name == "Unknown":
                    continue
                # Check if alert already exists for this tool
                existing = await db.execute(
                    select(Alert).where(
                        Alert.session_id == session_id,
                        Alert.tool_name == tool_name,
                    ).limit(1)
                )
                if not existing.scalar_one_or_none():
                    # Create alert from heartbeat data
                    from models import Alert as AlertModel
                    risk = min(100, 70)  # Default high risk for detected tools
                    deduction = tool_info.get("deduction", 20)
                    if deduction >= 30:
                        severity = "CRITICAL"
                        risk = 90
                    elif deduction >= 20:
                        severity = "HIGH"
                        risk = 70
                    elif deduction >= 15:
                        severity = "MEDIUM"
                        risk = 50
                    else:
                        severity = "LOW"
                        risk = 30
                    new_alert = AlertModel(
                        session_id=session_id,
                        alert_type=tool_info.get("alert_type", "INVISIBLE_OVERLAY"),
                        severity=severity,
                        process_name=tool_name,
                        tool_name=tool_name,
                        tool_category="AI Overlay",
                        risk_score=risk,
                        integrity_score=score,
                        status="active",
                    )
                    db.add(new_alert)
                    await db.commit()
                    logger.info(f"[HEARTBEAT FALLBACK] Created alert for tool={tool_name} session={session_id[:8]}...")
        except Exception as e:
            logger.warning(f"[HEARTBEAT FALLBACK] Error creating alert from heartbeat: {e}")

    # Return session status so scanner can detect session end
    session_status = "unknown"
    if session_id:
        result2 = await db.execute(select(Session).where(Session.id == session_id))
        s = result2.scalar_one_or_none()
        if s:
            session_status = s.status or "unknown"
    return {"status": "ok", "session_status": session_status}

# ── Candidate-initiated Session End ──

@router.post("/sessions/{session_id}/candidate-end")
async def candidate_end_session(session_id: str, authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Allow candidate's scanner to end the session. Requires valid session token."""
    token_payload = await get_session_from_token(authorization, db)
    if not token_payload:
        raise HTTPException(status_code=401, detail="Valid session token required")

    # Verify token matches session
    token_session_id = token_payload.get("session_id")
    if token_session_id and token_session_id != session_id:
        raise HTTPException(status_code=403, detail="Token does not match session")

    result = await db.execute(select(Session).where(Session.id == session_id))
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    if session.status == "active":
        session.status = "completed"
        session.ended_at = datetime.utcnow()
        session.ended_by = "candidate"
        await db.commit()

        # Clear heartbeat tracking
        clear_heartbeat(session_id)

        # Broadcast to dashboard
        await manager.broadcast(str(session_id), {
            "event": "session_ended",
            "data": {"ended_by": "candidate", "session_id": session_id}
        })

    return {"status": "ok", "session_status": session.status}

