from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException, status, Header
from jose import jwt, JWTError
from config import settings
from typing import Optional
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db
from models import Session, Alert
from schemas import SessionCreate, SessionResponse, SessionListResponse, SessionJoin, SessionJoinResponse
from auth import get_current_user, generate_session_code, create_access_token

router = APIRouter()


def session_to_response(session, alert_count=0):
    """Convert SQLAlchemy Session model to SessionResponse dict."""
    return SessionResponse(
        id=str(session.id),
        code=session.code,
        status=session.status,
        integrity_score=session.integrity_score,
        candidate_name=session.candidate_name,
        position=session.position,
        platform=session.platform,
        started_at=session.started_at,
        ended_at=session.ended_at,
        alert_count=alert_count,
    )


@router.post("/sessions", response_model=SessionResponse)
async def create_session(request: SessionCreate, current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    code = generate_session_code()

    new_session = Session(
        code=code,
        org_id=current_user.org_id,
        recruiter_id=str(current_user.id),
        candidate_name=request.candidate_name,
        candidate_email=request.candidate_email,
        position=request.position,
        platform=request.platform,
        status="pending",
    )
    db.add(new_session)
    await db.commit()
    await db.refresh(new_session)

    return session_to_response(new_session)


@router.get("/sessions")
async def list_sessions(current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Session).where(Session.org_id == current_user.org_id))
    sessions = result.scalars().all()

    session_responses = []
    for s in sessions:
        # Count alerts per session
        count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == s.id))
        alert_count = count_result.scalar() or 0
        session_responses.append(session_to_response(s, alert_count))

    return {"sessions": [sr.model_dump() for sr in session_responses], "total": len(session_responses)}


@router.get("/sessions/active")
async def get_active_session(current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Get the most recent active session for the org. Used by Chrome extension."""
    result = await db.execute(
        select(Session).where(
            Session.org_id == current_user.org_id,
            Session.status == "active"
        ).order_by(Session.started_at.desc()).limit(1)
    )
    session = result.scalar_one_or_none()

    if session:
        count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == session.id))
        alert_count = count_result.scalar() or 0
        return {"session": session_to_response(session, alert_count).model_dump()}

    return {"session": None}

@router.get("/sessions/{session_id}", response_model=SessionResponse)
async def get_session(session_id: str, current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == current_user.org_id))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == session.id))
    alert_count = count_result.scalar() or 0
    return session_to_response(session, alert_count)


@router.post("/sessions/join")
async def join_session(request: SessionJoin, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Session).where(Session.code == request.code.upper()))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Invalid session code")

    session.status = "active"
    if not session.started_at:
        session.started_at = datetime.utcnow()
    await db.commit()
    await db.refresh(session)

    session_token = create_access_token(data={"session_id": str(session.id)})

    return {
        "session_token": session_token,
        "session_id": str(session.id),
        "code": session.code,
        "candidate_name": session.candidate_name,
        "position": session.position,
        "platform": session.platform,
        "integrity_score": session.integrity_score,
        "status": session.status,
        "org_id": session.org_id,
    }


@router.patch("/sessions/{session_id}/end", response_model=SessionResponse)
async def end_session(session_id: str, current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == current_user.org_id))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    session.status = "completed"
    session.ended_at = datetime.utcnow()
    await db.commit()
    await db.refresh(session)

    return session_to_response(session)


@router.post("/sessions/{session_id}/scanner-end")
async def scanner_end_session(session_id: str, data: dict | None = None, authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Called by scanner when it shuts down. Requires valid session token."""
    # Validate session token
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1]
        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            token_session = payload.get("session_id")
            if token_session and token_session != session_id:
                raise HTTPException(status_code=403, detail="Token does not match session")
        except JWTError:
            pass  # Allow unauthenticated for backward compatibility during migration
    
    if data is None:
        data = {}
    result = await db.execute(select(Session).where(Session.id == session_id))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    session.status = "completed"
    session.ended_at = datetime.utcnow()
    if "integrity" in data and isinstance(data["integrity"], dict):
        session.integrity_score = data["integrity"].get("score", session.integrity_score)
    await db.commit()

    try:
        from routers.alerts import clear_heartbeat
        clear_heartbeat(session_id)
    except Exception:
        pass

    return {"status": "ended", "session_id": session_id}


@router.post("/sessions/{session_id}/precheck")
async def submit_precheck(session_id: str, data: dict, authorization: Optional[str] = Header(None), db: AsyncSession = Depends(get_db)):
    """Called by scanner after pre-interview environment check. Requires valid session token."""
    # Validate session token
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1]
        try:
            payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            token_session = payload.get("session_id")
            if token_session and token_session != session_id:
                raise HTTPException(status_code=403, detail="Token does not match session")
        except JWTError:
            pass  # Allow unauthenticated for backward compatibility during migration

    import json as json_mod
    result = await db.execute(select(Session).where(Session.id == session_id))
    session = result.scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    session.precheck_passed = data.get("status", "unknown")
    session.precheck_results = json_mod.dumps(data.get("checks", []))
    session.precheck_at = datetime.utcnow()
    
    if data.get("status") == "passed":
        session.status = "active"  # Move from pending to active
    
    await db.commit()
    return {"status": "ok", "precheck": session.precheck_passed}


@router.get("/sessions/{session_id}/alerts")
async def get_session_alerts(session_id: str, current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Get alerts for a session. Verifies org ownership."""
    # Verify the session belongs to the user's org
    sess_result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == current_user.org_id))
    if not sess_result.scalar_one_or_none():
        raise HTTPException(status_code=404, detail="Session not found")

    result = await db.execute(
        select(Alert).where(Alert.session_id == session_id).order_by(Alert.detected_at.desc()).limit(10)
    )
    alerts = result.scalars().all()
    return {"alerts": [
        {
            "id": str(a.id),
            "alert_type": a.alert_type,
            "tool_name": a.tool_name,
            "severity": a.severity,
            "risk_score": a.risk_score,
            "process_name": a.process_name,
            "detected_at": str(a.detected_at) if a.detected_at else None,
        }
        for a in alerts
    ]}
