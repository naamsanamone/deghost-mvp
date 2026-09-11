import json
import logging
import httpx
from fastapi import APIRouter, Depends, HTTPException, Header
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from database import get_db, async_session_maker
from models import Alert, Session, Webhook
from typing import Dict, Any, Optional
from jose import jwt, JWTError
from config import settings
from routers.websocket_router import manager

logger = logging.getLogger(__name__)


async def dispatch_webhooks(org_id: str, event_type: str, payload: dict):
    """Fire webhook POSTs to all configured webhooks for the org (best-effort, non-blocking)."""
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
                try:
                    headers = {"Content-Type": "application/json"}
                    if wh.secret:
                        import hashlib, hmac
                        body = json.dumps(payload)
                        sig = hmac.new(wh.secret.encode(), body.encode(), hashlib.sha256).hexdigest()
                        headers["X-DeGhost-Signature"] = sig
                    await client.post(wh.url, json={
                        "event": event_type,
                        "data": payload,
                    }, headers=headers)
                except Exception as e:
                    logger.warning(f"Webhook dispatch failed for {wh.url}: {e}")
    except Exception as e:
        logger.warning(f"Webhook dispatch error: {e}")

router = APIRouter()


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


@router.post("/alerts")
async def ingest_alert(alert_data: Dict[str, Any], authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Ingest alert from scanner agent. Requires valid session token."""
    token_payload = await get_session_from_token(authorization, db)

    session_id = alert_data.get("session_id")
    if not session_id:
        raise HTTPException(status_code=400, detail="session_id required")

    # Verify session exists
    result = await db.execute(select(Session).where(Session.id == session_id))
    session_obj = result.scalar_one_or_none()
    if not session_obj:
        raise HTTPException(status_code=404, detail="Session not found")

    # Auto-calculate severity from risk_score if not provided
    risk = alert_data.get("risk_score", 0)
    severity = alert_data.get("severity")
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
        alert_type=alert_data.get("alert_type", "UNKNOWN"),
        severity=severity,
        process_name=alert_data.get("process_name"),
        tool_name=alert_data.get("tool_name"),
        tool_category=alert_data.get("tool_category"),
        details_json=json.dumps(alert_data),
        risk_score=risk,
        integrity_score=alert_data.get("integrity_score", 100),
        status="active",
    )
    db.add(new_alert)

    # Update session integrity score immediately (don't wait for heartbeat)
    alert_integrity = alert_data.get("integrity_score")
    if alert_integrity is not None:
        session_obj.integrity_score = alert_integrity

    await db.commit()
    await db.refresh(new_alert)

    # Broadcast to WebSocket subscribers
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

    # Dispatch webhooks (best-effort, non-blocking)
    import asyncio
    asyncio.ensure_future(dispatch_webhooks(session_obj.org_id, "alert.created", {
        "alert_id": str(new_alert.id),
        "session_id": session_id,
        "alert_type": new_alert.alert_type,
        "tool_name": new_alert.tool_name,
        "risk_score": new_alert.risk_score,
        "integrity_score": alert_integrity or session_obj.integrity_score,
    }))

    return {"status": "received", "alert_id": str(new_alert.id)}


import time

_last_heartbeat: Dict[str, float] = {}

def get_last_heartbeat(session_id: str) -> float:
    """Return the unix timestamp of the last received heartbeat for session_id."""
    return _last_heartbeat.get(str(session_id), 0.0)

def clear_heartbeat(session_id: str):
    """Remove heartbeat tracking when session ends."""
    _last_heartbeat.pop(str(session_id), None)


@router.post("/heartbeat")
async def ingest_heartbeat(heartbeat_data: Dict[str, Any], authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Receive heartbeat from scanner, update session integrity score. Requires valid token."""
    session_id = heartbeat_data.get("session_id")
    integrity = heartbeat_data.get("integrity", {})
    score = integrity.get("score", 100)

    if session_id:
        _last_heartbeat[str(session_id)] = time.time()
        result = await db.execute(select(Session).where(Session.id == session_id))
        session = result.scalar_one_or_none()
        if session:
            session.integrity_score = score
            # Save detected platform if provided
            detected_platform = heartbeat_data.get("detected_platform")
            if detected_platform:
                session.detected_platform = detected_platform
            await db.commit()

        # Broadcast heartbeat to dashboard
        await manager.broadcast(str(session_id), {
            "event": "heartbeat",
            "data": {
                "integrity_score": score,
                "alerts_sent": heartbeat_data.get("alerts_sent", 0),
                "timestamp": heartbeat_data.get("timestamp"),
                "detected_platform": heartbeat_data.get("detected_platform"),
            }
        })

    return {"status": "ok"}
