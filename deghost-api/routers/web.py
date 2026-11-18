"""Web routes for the recruiter dashboard — serves HTML pages with Jinja2 + HTMX."""
import json as json_mod
import logging
import traceback
from datetime import datetime, timedelta
from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, FileResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select, func, distinct, delete
from models import User, Org, Session, Alert, Webhook, Whitelist
from auth import hash_password, verify_password, create_access_token, generate_session_code, generate_api_key
from database import async_session_maker
from jose import jwt, JWTError
from config import settings
from slowapi import Limiter
from slowapi.util import get_remote_address
import os
import io
import zipfile

limiter = Limiter(key_func=get_remote_address)
import time
from routers.alerts import get_last_heartbeat
from routers.pdf_report import generate_session_pdf

logger = logging.getLogger("deghost.web")

router = APIRouter()
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates"))


async def check_session_liveness(session, db):
    """Check scanner connection status for display purposes only.
    Does NOT auto-end sessions — only interviewer or candidate can end."""
    pass  # Liveness is tracked via last_heartbeat_at for UI display only


def render(request, name, context=None, status_code=200):
    """Helper to render template with correct arg order for Starlette 1.3+."""
    ctx = context or {}
    try:
        logger.debug(f"Rendering template: {name} | keys: {list(ctx.keys())}")
        return templates.TemplateResponse(request, name, ctx, status_code=status_code)
    except Exception as e:
        tb = traceback.format_exc()
        logger.error(f"💥 TEMPLATE ERROR in '{name}'")
        logger.error(f"   Context keys: {list(ctx.keys())}")
        logger.error(f"   Exception: {type(e).__name__}: {e}")
        logger.error(f"   Traceback:\n{tb}")
        import os
        is_debug = os.environ.get("DEBUG", "false").lower() in ("true", "1", "yes")
        detail = tb if is_debug else f"Template error in {name}. Check server logs."
        return HTMLResponse(
            content=f"<html><body style='font-family:Inter,sans-serif;background:#0B1224;padding:40px'>"
                    f"<div style='max-width:800px;margin:0 auto;background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.2);border-radius:12px;padding:32px'>"
                    f"<h2 style='color:#EF4444'>⚠ Error</h2>"
                    f"<pre style='background:#111D38;color:#F0F4FF;padding:16px;border-radius:8px;overflow-x:auto;font-size:12px;white-space:pre-wrap'>{detail}</pre>"
                    f"<a href='/web/overview' style='color:#6366F1'>← Back to Overview</a>"
                    f"</div></body></html>",
            status_code=500
        )


async def get_web_user(request: Request):
    """Get current user from cookie token. Returns None if not authenticated."""
    token = request.cookies.get("token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        email = payload.get("sub")
        if not email:
            return None
    except JWTError:
        return None
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()
        if user:
            org_result = await db.execute(select(Org).where(Org.id == user.org_id))
            org = org_result.scalar_one_or_none()
            user._org_name = org.name if org else "Unknown"
        return user


# ── Auth Pages ──

@router.get("/web/login", response_class=HTMLResponse)
async def login_page(request: Request):
    user = await get_web_user(request)
    if user:
        return RedirectResponse("/web/overview", status_code=302)
    return render(request, "login.html")


@router.post("/web/login", response_class=HTMLResponse)
@limiter.limit("5/minute")
async def login_submit(request: Request, email: str = Form(...), password: str = Form(...)):
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()

        # Audit log for login attempts
        from models import AuditLog
        if not user or not verify_password(password, user.password_hash):
            db.add(AuditLog(
                action="login_failed",
                resource_type="user",
                ip_address=request.client.host if request.client else None,
                user_agent=request.headers.get("user-agent"),
                details=f'{{"email": "{email}"}}',
            ))
            await db.commit()
            return render(request, "login.html", {"error": "Invalid email or password"})

        db.add(AuditLog(
            org_id=user.org_id,
            user_id=user.id,
            action="login_success",
            resource_type="user",
            ip_address=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        ))
        await db.commit()

    token = create_access_token(data={"sub": user.email})
    response = RedirectResponse("/web/overview", status_code=302)
    response.set_cookie("token", token, httponly=True, samesite="lax", max_age=86400)
    return response


@router.get("/web/signup", response_class=HTMLResponse)
async def signup_page(request: Request):
    return render(request, "signup.html", {})


@router.post("/web/signup", response_class=HTMLResponse)
async def signup_submit(request: Request, email: str = Form(...), password: str = Form(...),
                        name: str = Form(...), org_name: str = Form(...)):
    async with async_session_maker() as db:
        existing = await db.execute(select(User).where(User.email == email))
        if existing.scalar_one_or_none():
            return render(request, "login.html", {"error": "Email already registered"})
        new_org = Org(name=org_name)
        db.add(new_org)
        await db.commit()
        await db.refresh(new_org)
        new_user = User(email=email, password_hash=hash_password(password), name=name, org_id=new_org.id)
        db.add(new_user)
        await db.commit()
        await db.refresh(new_user)
    token = create_access_token(data={"sub": new_user.email})
    response = RedirectResponse("/web/overview", status_code=302)
    response.set_cookie("token", token, httponly=True, samesite="lax", max_age=86400)
    return response


# ── Password Reset Flow ──

@router.get("/web/forgot-password", response_class=HTMLResponse)
async def forgot_password_page(request: Request):
    return render(request, "forgot_password.html", {"error": None, "success": None})


@router.post("/web/forgot-password", response_class=HTMLResponse)
@limiter.limit("3/minute")
async def forgot_password_submit(request: Request, email: str = Form(...)):
    """Generate a password reset token. In production, send via email."""
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()

        if user:
            from datetime import timedelta
            reset_token = create_access_token(
                data={"sub": user.email, "purpose": "password_reset"},
                expires_delta=timedelta(minutes=15)
            )
            # Send the reset email
            from email_utils import send_password_reset_email
            email_sent = send_password_reset_email(user.email, reset_token)
            if email_sent:
                logger.info(f"Password reset email sent to {email}")
            else:
                logger.warning(f"Password reset email FAILED for {email} — token: {reset_token}")

            from models import AuditLog
            db.add(AuditLog(
                org_id=user.org_id,
                user_id=user.id,
                action="password_reset_requested",
                resource_type="user",
                ip_address=request.client.host if request.client else None,
            ))
            await db.commit()

    # Always show success (don't reveal if email exists)
    return render(request, "forgot_password.html", {
        "error": None,
        "success": "If an account with that email exists, a password reset link has been sent to your inbox. Check your email (and spam folder)."
    })


@router.get("/web/reset-password", response_class=HTMLResponse)
async def reset_password_page(request: Request, token: str = ""):
    if not token:
        return RedirectResponse("/web/forgot-password", status_code=302)
    return render(request, "reset_password.html", {"token": token, "error": None})


@router.post("/web/reset-password", response_class=HTMLResponse)
@limiter.limit("5/minute")
async def reset_password_submit(request: Request, token: str = Form(...), password: str = Form(...), confirm_password: str = Form(...)):
    if password != confirm_password:
        return render(request, "reset_password.html", {"token": token, "error": "Passwords do not match"})
    if len(password) < 6:
        return render(request, "reset_password.html", {"token": token, "error": "Password must be at least 6 characters"})

    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        email = payload.get("sub")
        purpose = payload.get("purpose")
        if not email or purpose != "password_reset":
            return render(request, "reset_password.html", {"token": token, "error": "Invalid or expired reset link"})
    except JWTError:
        return render(request, "reset_password.html", {"token": token, "error": "Invalid or expired reset link"})

    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()
        if not user:
            return render(request, "reset_password.html", {"token": token, "error": "User not found"})

        user.password_hash = hash_password(password)

        from models import AuditLog
        db.add(AuditLog(
            org_id=user.org_id,
            user_id=user.id,
            action="password_reset_completed",
            resource_type="user",
            ip_address=request.client.host if request.client else None,
        ))
        await db.commit()

    return render(request, "login.html", {"error": None, "success": "Password reset successfully. Please log in with your new password."})


@router.get("/web/logout")
async def logout():
    response = RedirectResponse("/web/login", status_code=302)
    response.delete_cookie("token")
    return response


# ── Overview ──

@router.get("/web/overview", response_class=HTMLResponse)
async def overview(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        # Sessions
        result = await db.execute(select(Session).where(Session.org_id == user.org_id))
        sessions = result.scalars().all()
        total_sessions = len(sessions)
        active_sessions = sum(1 for s in sessions if s.status == "active")
        scores = [s.integrity_score for s in sessions if s.integrity_score is not None]
        avg_score = int(sum(scores) / len(scores)) if scores else 100

        # Alerts
        session_ids = [s.id for s in sessions]
        total_alerts = 0
        recent_alerts = []
        if session_ids:
            count_result = await db.execute(
                select(func.count(Alert.id)).where(Alert.session_id.in_(session_ids))
            )
            total_alerts = count_result.scalar() or 0

            recent_result = await db.execute(
                select(Alert).where(Alert.session_id.in_(session_ids)).order_by(Alert.detected_at.desc()).limit(10)
            )
            recent_alerts = recent_result.scalars().all()
            # Add session code and candidate name to each alert
            session_map = {s.id: s for s in sessions}
            for a in recent_alerts:
                s = session_map.get(a.session_id)
                a._session_code = s.code if s else "???"
                a._candidate_name = s.candidate_name if s and s.candidate_name else None

        # Unique tools and candidates
        tools_detected = len(set(a.tool_name for a in recent_alerts if a.tool_name)) if recent_alerts else 0
        if session_ids:
            tools_result = await db.execute(
                select(distinct(Alert.tool_name)).where(Alert.session_id.in_(session_ids), Alert.tool_name.isnot(None))
            )
            tools_detected = len(tools_result.scalars().all())

        candidates = set(s.candidate_name for s in sessions if s.candidate_name)
        total_candidates = len(candidates)

        # Compute overlay-specific stats
        sessions_with_overlays = 0
        top_overlay_tools = {}
        if session_ids:
            # Get session IDs that have at least one alert
            flagged_result = await db.execute(
                select(distinct(Alert.session_id)).where(Alert.session_id.in_(session_ids))
            )
            flagged_session_ids = set(flagged_result.scalars().all())
            sessions_with_overlays = len(flagged_session_ids)

            # Get top overlay tools with counts
            tool_counts_result = await db.execute(
                select(Alert.tool_name, func.count(Alert.id).label('cnt'))
                .where(Alert.session_id.in_(session_ids), Alert.tool_name.isnot(None))
                .group_by(Alert.tool_name).order_by(func.count(Alert.id).desc()).limit(5)
            )
            top_overlay_tools = {row.tool_name: row.cnt for row in tool_counts_result.all()}

        completed_sessions = sum(1 for s in sessions if s.status in ('completed', 'active'))
        clean_sessions = completed_sessions - sessions_with_overlays
        detection_rate = round((sessions_with_overlays / completed_sessions * 100), 1) if completed_sessions > 0 else 0

    return render(request, "overview.html", {
        "user": user, "active_page": "overview",
        "sessions": sessions, "now": datetime.now(),
        "total_sessions": total_sessions, "active_count": active_sessions,
        "avg_score": avg_score, "alert_count": total_alerts,
        "tools_detected": tools_detected, "total_candidates": total_candidates,
        "recent_alerts": recent_alerts,
        "alert_badge_count": total_alerts,
        "sessions_with_overlays": sessions_with_overlays,
        "clean_sessions": clean_sessions,
        "detection_rate": detection_rate,
        "top_overlay_tools": top_overlay_tools,
        "completed_sessions": completed_sessions,
    })


# ── Sessions (Dashboard) ──

@router.get("/web/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.org_id == user.org_id).order_by(Session.started_at.desc()))
        sessions = result.scalars().all()

        total_sessions = len(sessions)
        active_sessions = sum(1 for s in sessions if s.status == "active")
        scores = [s.integrity_score for s in sessions if s.integrity_score is not None]
        avg_score = int(sum(scores) / len(scores)) if scores else 100

        total_alerts = 0
        for s in sessions:
            count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == s.id))
            s._alert_count = count_result.scalar() or 0
            total_alerts += s._alert_count
            # Get overlay tool names detected in this session
            tools_result = await db.execute(
                select(distinct(Alert.tool_name)).where(Alert.session_id == s.id, Alert.tool_name.isnot(None))
            )
            s._overlay_tools = [t for t in tools_result.scalars().all() if t]

    return render(request, "dashboard.html", {
        "user": user, "sessions": sessions, "active_page": "sessions",
        "total_sessions": total_sessions, "active_sessions": active_sessions,
        "avg_score": avg_score, "total_alerts": total_alerts,
        "alert_badge_count": total_alerts,
    })




@router.get("/web/dashboard/sessions-table", response_class=HTMLResponse)
async def dashboard_sessions_table(request: Request):
    """HTMX partial: returns just the session table rows for live refresh."""
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("")

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.org_id == user.org_id).order_by(Session.started_at.desc()))
        sessions = result.scalars().all()

        for s in sessions:
            count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == s.id))
            s._alert_count = count_result.scalar() or 0
            tools_result = await db.execute(
                select(distinct(Alert.tool_name)).where(Alert.session_id == s.id, Alert.tool_name.isnot(None))
            )
            s._overlay_tools = [t for t in tools_result.scalars().all() if t]

    return render(request, "partials/dashboard_rows.html", {"sessions": sessions})


# ── Create Session ──

@router.get("/web/sessions/new", response_class=HTMLResponse)
async def new_session_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    return render(request, "session_new.html", {"user": user, "active_page": "sessions"})


@router.post("/web/sessions/new", response_class=HTMLResponse)
async def create_session(request: Request, candidate_name: str = Form(""), candidate_email: str = Form(""),
                         position: str = Form(""), platform: str = Form("zoom")):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        code = generate_session_code()
        new_session = Session(
            code=code, org_id=user.org_id, recruiter_id=str(user.id),
            candidate_name=candidate_name or None, candidate_email=candidate_email or None,
            position=position or None, platform=platform, status="pending",
        )
        db.add(new_session)
        await db.commit()
        await db.refresh(new_session)


    # Auto-email candidate if email provided
    if new_session and new_session.candidate_email:
        try:
            from email_utils import send_session_invite_email
            base_url = str(request.base_url).rstrip("/")
            send_session_invite_email(
                to=new_session.candidate_email,
                candidate_name=new_session.candidate_name or "",
                session_code=new_session.code,
                position=new_session.position or "",
                base_url=base_url,
            )
        except Exception:
            pass  # Email is best-effort

    return render(request, "session_new.html", {"user": user, "session": new_session, "active_page": "sessions"})


# ── Live Session ──

@router.get("/web/sessions/{session_id}", response_class=HTMLResponse)
async def session_live(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == user.org_id))
        session = result.scalar_one_or_none()
        if not session:
            return RedirectResponse("/web/dashboard", status_code=302)

        await check_session_liveness(session, db)

        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session_id).order_by(Alert.detected_at.desc())
        )
        alerts = alerts_result.scalars().all()

        # Get whitelist items for this session
        wl_result = await db.execute(
            select(Whitelist).where(Whitelist.session_id == session_id).order_by(Whitelist.approved_at.desc())
        )
        whitelist_items = wl_result.scalars().all()

        # Count total alerts for badge
        total_alert_count = len(alerts)

    # Parse precheck results JSON for template
    precheck_items = []
    if session.precheck_results:
        try:
            precheck_items = json_mod.loads(session.precheck_results)
        except:
            pass

    # Compute scanner connection status from heartbeat
    _last_hb = get_last_heartbeat(session.id)
    _scanner_connected = _last_hb > 0 and (time.time() - _last_hb) < 15
    _scanner_last_seen = int(time.time() - _last_hb) if _last_hb > 0 else None

    return render(request, "session_live.html", {
        "user": user, "session": session, "alerts": alerts,
        "precheck_items": precheck_items, "active_page": "sessions",
        "whitelist_items": whitelist_items,
        "alert_badge_count": total_alert_count,
        "scanner_connected": _scanner_connected,
        "scanner_last_seen": _scanner_last_seen,
    })


@router.post("/web/sessions/{session_id}/end")
async def end_session(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == user.org_id))
        session = result.scalar_one_or_none()
        if session:
            session.status = "completed"
            session.ended_at = datetime.utcnow()
            session.ended_by = "interviewer"
            await db.commit()

    return RedirectResponse(f"/web/sessions/{session_id}", status_code=302)


# ── Flag / Unflag Candidate ──

@router.post("/web/sessions/{session_id}/flag")
async def toggle_flag_candidate(request: Request, session_id: str):
    """Toggle flag status on a session. Flagged candidates are marked for review."""
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(
            Session.id == session_id, Session.org_id == user.org_id
        ))
        session = result.scalar_one_or_none()
        if session:
            if session.flagged:
                # Unflag
                session.flagged = 0
                session.flag_reason = None
                session.flagged_at = None
            else:
                # Flag manually
                session.flagged = 1
                session.flag_reason = f"Manually flagged by {user.name}"
                session.flagged_at = datetime.utcnow()
            await db.commit()

    return RedirectResponse(f"/web/sessions/{session_id}", status_code=302)


# ── Observer Notes ──

@router.post("/web/sessions/{session_id}/notes")
async def save_observer_notes(request: Request, session_id: str):
    "Auto-save observer notes for a session (HTMX endpoint)."
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("Unauthorized", status_code=401)

    form = await request.form()
    notes_text = form.get("notes", "")

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(
            Session.id == session_id, Session.org_id == user.org_id
        ))
        session = result.scalar_one_or_none()
        if session:
            session.observer_notes = notes_text
            await db.commit()

    return HTMLResponse('<span style="color:var(--accent-green)">✓ Saved</span>')


# ── Whitelist Add / Remove ──

@router.post("/web/sessions/{session_id}/whitelist/add")
async def whitelist_add(request: Request, session_id: str):
    "Add a tool to session whitelist."
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    form = await request.form()
    tool_name = form.get("tool_name", "").strip()
    if not tool_name:
        return RedirectResponse(f"/web/sessions/{session_id}", status_code=302)

    async with async_session_maker() as db:
        wl = Whitelist(session_id=session_id, tool_name=tool_name, approved_by=user.id)
        db.add(wl)
        await db.commit()

    return RedirectResponse(f"/web/sessions/{session_id}", status_code=302)


@router.post("/web/sessions/{session_id}/whitelist/remove")
async def whitelist_remove(request: Request, session_id: str):
    "Remove a tool from session whitelist."
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    form = await request.form()
    whitelist_id = form.get("whitelist_id", "")

    async with async_session_maker() as db:
        await db.execute(delete(Whitelist).where(Whitelist.id == whitelist_id, Whitelist.session_id == session_id))
        await db.commit()

    return RedirectResponse(f"/web/sessions/{session_id}", status_code=302)



# ── Inline Report Preview ──

@router.get("/web/sessions/{session_id}/preview")
async def session_preview(request: Request, session_id: str):
    "Return an HTML fragment for inline report preview in the reports table."
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("Unauthorized", status_code=401)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(
            Session.id == session_id, Session.org_id == user.org_id
        ))
        session = result.scalar_one_or_none()
        if not session:
            return HTMLResponse('<div style="padding:16px;color:var(--text-muted)">Session not found.</div>')

        # Get alerts for this session
        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session.id).order_by(Alert.detected_at.desc())
        )
        alerts = alerts_result.scalars().all()

    # Build HTML fragment
    overlay_alerts = [a for a in alerts if a.tool_name and a.tool_name.lower() not in ('unknown',)]
    total_alerts = len(alerts)

    score = session.integrity_score if session.integrity_score is not None else 100
    score_color = '#10B981' if score >= 80 else '#F59E0B' if score >= 50 else '#EF4444'

    duration = ''
    if session.started_at and session.ended_at:
        delta = session.ended_at - session.started_at
        mins = int(delta.total_seconds() / 60)
        duration = f'{mins} min'
    elif session.started_at:
        duration = 'In progress'

    em = chr(8212)
    alert_color = '#EF4444' if total_alerts > 0 else 'var(--text-primary)'
    html = (
        f'<div style="padding:20px 24px;background:var(--bg-secondary);border-top:1px solid var(--border-light)">'
        f'<div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:20px;margin-bottom:16px">'
        f'<div><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px">Score</div>'
        f'<div style="font-size:20px;font-weight:700;color:{score_color}">{score}</div></div>'
        f'<div><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px">Duration</div>'
        f'<div style="font-size:14px;font-weight:500;color:var(--text-primary)">{duration or em}</div></div>'
        f'<div><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px">Alerts</div>'
        f'<div style="font-size:20px;font-weight:700;color:{alert_color}">{total_alerts}</div></div>'
        f'<div><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px">Position</div>'
        f'<div style="font-size:14px;font-weight:500;color:var(--text-primary)">{session.position or em}</div></div>'
        f'</div>'
    )

    if overlay_alerts:
        html += '<div style="margin-bottom:8px"><div style="font-size:11px;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.05em;margin-bottom:8px">Overlay Detections</div>'
        for a in overlay_alerts[:5]:
            time_str = a.detected_at.strftime('%H:%M:%S') if a.detected_at else ''
            html += (
                f'<div style="display:flex;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--border-light)">'
                f'<span style="width:6px;height:6px;border-radius:50%;background:#EF4444;flex-shrink:0"></span>'
                f'<span style="font-size:13px;font-weight:500;color:var(--text-primary)">{a.tool_name}</span>'
                f'<span style="font-size:11px;color:var(--text-muted);margin-left:auto">{time_str}</span>'
                f'</div>'
            )
        if len(overlay_alerts) > 5:
            html += f'<div style="font-size:11px;color:var(--text-muted);padding:4px 0">+{len(overlay_alerts)-5} more</div>'
        html += '</div>'
    else:
        html += '<div style="display:flex;align-items:center;gap:6px;color:#10B981;font-size:13px;font-weight:500;margin-bottom:8px"><span style="width:6px;height:6px;border-radius:50%;background:#10B981"></span>No overlays detected</div>'

    html += (
        f'<div style="display:flex;gap:8px;margin-top:12px">'
        f'<a href="/web/sessions/{session.id}" class="btn btn-secondary" style="font-size:12px;padding:6px 12px">View Session</a>'
        f'<a href="/web/sessions/{session.id}/report/pdf" class="btn btn-ghost" style="font-size:12px;padding:6px 12px">Download PDF</a>'
        f'</div></div>'
    )

    return HTMLResponse(html)

# ── PDF Report Download ──

@router.get("/web/sessions/{session_id}/report/pdf")
async def download_session_pdf(request: Request, session_id: str):
    """Generate and download a PDF integrity report for the session (requires login)."""
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(
            select(Session).where(
                ((Session.id == session_id) | (Session.code == session_id)),
                Session.org_id == user.org_id
            )
        )
        session = result.scalar_one_or_none()
        if not session:
            return RedirectResponse("/web/reports", status_code=302)

        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session.id).order_by(Alert.detected_at.asc())
        )
        alerts = alerts_result.scalars().all()

    # Parse precheck results
    precheck_items = []
    if session.precheck_results:
        try:
            precheck_items = json_mod.loads(session.precheck_results)
        except Exception:
            pass

    pdf_bytes = generate_session_pdf(session, alerts, precheck_items)
    filename = f"DeGhost-Report-{session.code}-{session.candidate_name or 'candidate'}.pdf"
    filename = filename.replace(" ", "_")

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/report/{session_id}")
async def public_report_pdf(session_id: str):
    """
    Public shareable PDF report — no login required.
    Hiring managers can use this link to download/view the report directly.
    """
    async with async_session_maker() as db:
        result = await db.execute(
            select(Session).where((Session.id == session_id) | (Session.code == session_id))
        )
        session = result.scalar_one_or_none()
        if not session:
            return HTMLResponse("<h3>Report not found.</h3>", status_code=404)

        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session.id).order_by(Alert.detected_at.asc())
        )
        alerts = alerts_result.scalars().all()

    precheck_items = []
    if session.precheck_results:
        try:
            precheck_items = json_mod.loads(session.precheck_results)
        except Exception:
            pass

    pdf_bytes = generate_session_pdf(session, alerts, precheck_items)
    filename = f"DeGhost-Report-{session.code}-{session.candidate_name or 'candidate'}.pdf"
    filename = filename.replace(" ", "_")

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'inline; filename="{filename}"'},
    )


# ── Candidates ──

@router.get("/web/candidates", response_class=HTMLResponse)
async def candidates_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.org_id == user.org_id))
        sessions = result.scalars().all()

        # Group by candidate name
        candidate_map = {}
        for s in sessions:
            name = s.candidate_name or "Unknown"
            if name not in candidate_map:
                candidate_map[name] = {
                    "name": name,
                    "email": s.candidate_email or "",
                    "session_count": 0,
                    "scores": [],
                    "last_session_date": None,
                    "any_flagged": False,
                    "any_active": False,
                }
            candidate_map[name]["session_count"] += 1
            if s.integrity_score is not None:
                candidate_map[name]["scores"].append(s.integrity_score)
            if s.started_at:
                if not candidate_map[name]["last_session_date"] or s.started_at > candidate_map[name]["last_session_date"]:
                    candidate_map[name]["last_session_date"] = s.started_at
            if getattr(s, 'flagged', 0):
                candidate_map[name]["any_flagged"] = True
            if s.status == 'active':
                candidate_map[name]["any_active"] = True

        candidates = []
        for c in candidate_map.values():
            avg = int(sum(c["scores"]) / len(c["scores"])) if c["scores"] else 100
            if c["any_flagged"]:
                status = "Flagged"
            elif c["any_active"]:
                status = "Active"
            elif avg >= 80:
                status = "Clean"
            elif avg >= 60:
                status = "Review"
            else:
                status = "Flagged"
            candidates.append({
                "name": c["name"], "email": c["email"],
                "session_count": c["session_count"], "avg_score": avg,
                "last_session_date": c["last_session_date"],
                "status": status,
            })
        candidates.sort(key=lambda x: x["avg_score"])

    return render(request, "candidates.html", {
        "user": user, "active_page": "candidates", "candidates": candidates,
    })


# ── Global Alerts ──

@router.get("/web/alerts", response_class=HTMLResponse)
async def alerts_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        # Get all sessions for this org
        sess_result = await db.execute(select(Session).where(Session.org_id == user.org_id))
        sessions = sess_result.scalars().all()
        session_ids = [s.id for s in sessions]
        session_map = {s.id: s for s in sessions}

        alerts = []
        if session_ids:
            alerts_result = await db.execute(
                select(Alert).where(Alert.session_id.in_(session_ids)).order_by(Alert.detected_at.desc())
            )
            alerts = alerts_result.scalars().all()
            for a in alerts:
                s = session_map.get(a.session_id)
                a._session_code = s.code if s else "???"
                a._candidate_name = s.candidate_name if s else "Unknown"
                a._session_id = s.id if s else None

    critical_count = sum(1 for a in alerts if a.severity in ('CRITICAL', 'HIGH'))
    warning_count = sum(1 for a in alerts if a.severity == 'MEDIUM')

    # Compute unique tools detected for the breakdown
    tool_breakdown = {}
    for a in alerts:
        name = a.tool_name or 'Unknown'
        tool_breakdown[name] = tool_breakdown.get(name, 0) + 1
    unique_tools = len(tool_breakdown)

    return render(request, "alerts_page.html", {
        "user": user, "active_page": "alerts", "alerts": alerts,
        "critical_count": critical_count, "warning_count": warning_count,
        "unique_tools": unique_tools, "tool_breakdown": tool_breakdown,
        "alert_badge_count": len(alerts),
    })


# ── Detected Tools ──

@router.get("/web/tools", response_class=HTMLResponse)
async def tools_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    # Tool database — DeGhost specializes in AI Overlay Detection
    categories = [
        {"name": "AI Overlay Detection", "icon": "🛡️", "tools": [
            "Parakeet AI", "Cluely", "Interview Coder", "Final Round AI",
            "Interview Fox", "Interviews by AI", "InterviewPal", "Sensei AI",
            "AI Apply", "CoderPad AI", "Interview Genie",
            "Chegg", "Course Hero", "Glass", "Recall AI",
            "Smart Overlay", "Screen Assist", "iClicker",
        ]},
    ]

    total_tools = sum(len(c["tools"]) for c in categories)
    for c in categories:
        c["count"] = len(c["tools"])

    # Get actual detections from this org's sessions
    async with async_session_maker() as db:
        sess_result = await db.execute(select(Session).where(Session.org_id == user.org_id))
        sessions = sess_result.scalars().all()
        session_ids = [s.id for s in sessions]

        detections = []
        if session_ids:
            det_result = await db.execute(
                select(
                    Alert.tool_name,
                    Alert.tool_category,
                    func.count(Alert.id).label("times"),
                    func.max(Alert.detected_at).label("last_seen"),
                    func.max(Alert.risk_score).label("max_risk"),
                ).where(
                    Alert.session_id.in_(session_ids),
                    Alert.tool_name.isnot(None),
                ).group_by(Alert.tool_name, Alert.tool_category)
            )
            for row in det_result:
                max_r = row.max_risk or 0
                risk_level = "critical" if max_r >= 80 else ("high" if max_r >= 60 else ("medium" if max_r >= 40 else "low"))
                detections.append({
                    "tool_name": row.tool_name,
                    "category": row.tool_category or "Unknown",
                    "times_detected": row.times,
                    "last_detected": row.last_seen,
                    "risk_level": risk_level,
                })
            detections.sort(key=lambda x: x["times_detected"], reverse=True)

    return render(request, "tools.html", {
        "user": user, "active_page": "tools",
        "categories": categories, "total_tools": total_tools,
        "total_categories": len(categories), "detections": detections,
    })


# ── Reports ──

@router.get("/web/reports", response_class=HTMLResponse)
async def reports_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    # Parse optional date filters
    from_date = request.query_params.get("from")
    to_date = request.query_params.get("to")

    async with async_session_maker() as db:
        query = select(Session).where(
            Session.org_id == user.org_id,
            Session.status.in_(["completed", "active"]),
        )

        if from_date:
            try:
                from_dt = datetime.strptime(from_date, "%Y-%m-%d")
                query = query.where(Session.started_at >= from_dt)
            except ValueError:
                pass
        if to_date:
            try:
                to_dt = datetime.strptime(to_date, "%Y-%m-%d").replace(hour=23, minute=59, second=59)
                query = query.where(Session.started_at <= to_dt)
            except ValueError:
                pass

        result = await db.execute(query.order_by(Session.started_at.desc()))
        sessions = result.scalars().all()

        for s in sessions:
            count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == s.id))
            s._alert_count = count_result.scalar() or 0
            tools_result = await db.execute(
                select(distinct(Alert.tool_name)).where(Alert.session_id == s.id, Alert.tool_name.isnot(None))
            )
            s._overlay_tools = [t for t in tools_result.scalars().all() if t]

        total_alerts = sum(s._alert_count for s in sessions)

    return render(request, "reports.html", {
        "user": user, "active_page": "reports", "sessions": sessions,
        "alert_badge_count": total_alerts,
    })


# ── Export ──

@router.get("/web/reports/export", response_class=HTMLResponse)
async def export_reports(request: Request, date_range: str = "today"):
    from fastapi.responses import StreamingResponse
    import io, csv

    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        query = select(Session).where(Session.org_id == user.org_id).order_by(Session.started_at.desc())

        if date_range == "today":
            # Use last 24 hours to avoid UTC/local timezone mismatch
            cutoff = datetime.utcnow() - timedelta(hours=24)
            query = query.where(Session.started_at >= cutoff)
        elif date_range == "yesterday":
            cutoff = datetime.utcnow() - timedelta(hours=48)
            cutoff_end = datetime.utcnow() - timedelta(hours=24)
            query = query.where(Session.started_at >= cutoff, Session.started_at < cutoff_end)
        elif date_range == "week":
            cutoff = datetime.utcnow() - timedelta(days=7)
            query = query.where(Session.started_at >= cutoff)
        # "all" — no filter applied

        result = await db.execute(query)
        sessions = result.scalars().all()

        # Get alert counts per session
        alert_counts = {}
        if sessions:
            session_ids = [s.id for s in sessions]
            for sid in session_ids:
                count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id == sid))
                alert_counts[sid] = count_result.scalar() or 0

        # Build CSV
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Session Code", "Candidate", "Email", "Position", "Platform", "Status",
                         "Integrity Score", "Alerts", "Flagged", "Flag Reason", "Started At", "Ended At", "Duration (min)"])
        for s in sessions:
            duration = ""
            if s.started_at and s.ended_at:
                mins = round((s.ended_at - s.started_at).total_seconds() / 60, 1)
                duration = str(mins)
            writer.writerow([
                s.code,
                s.candidate_name or "N/A",
                s.candidate_email or "N/A",
                s.position or "N/A",
                s.platform or "N/A",
                s.status or "unknown",
                s.integrity_score if s.integrity_score is not None else "N/A",
                alert_counts.get(s.id, 0),
                "Yes" if s.flagged else "No",
                s.flag_reason or "",
                s.started_at.strftime("%Y-%m-%d %H:%M:%S") if s.started_at else "N/A",
                s.ended_at.strftime("%Y-%m-%d %H:%M:%S") if s.ended_at else "",
                duration,
            ])

    csv_content = output.getvalue()
    return StreamingResponse(
        io.BytesIO(csv_content.encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=deghost_sessions_{date_range}_{datetime.now().strftime('%Y%m%d')}.csv"}
    )



@router.get("/web/analytics", response_class=HTMLResponse)
async def analytics_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.org_id == user.org_id).order_by(Session.started_at))
        sessions = result.scalars().all()
        session_ids = [s.id for s in sessions]

        # Sessions over time (by date)
        sessions_by_date = {}
        for s in sessions:
            if s.started_at:
                date_key = s.started_at.strftime("%Y-%m-%d")
                sessions_by_date[date_key] = sessions_by_date.get(date_key, 0) + 1

        # Score distribution
        score_buckets = {"90-100": 0, "80-89": 0, "70-79": 0, "60-69": 0, "50-59": 0, "0-49": 0}
        for s in sessions:
            sc = s.integrity_score or 100
            if sc >= 90: score_buckets["90-100"] += 1
            elif sc >= 80: score_buckets["80-89"] += 1
            elif sc >= 70: score_buckets["70-79"] += 1
            elif sc >= 60: score_buckets["60-69"] += 1
            elif sc >= 50: score_buckets["50-59"] += 1
            else: score_buckets["0-49"] += 1

        # Top tools
        tools_count = {}
        severity_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        if session_ids:
            alerts_result = await db.execute(
                select(Alert).where(Alert.session_id.in_(session_ids))
            )
            alerts = alerts_result.scalars().all()
            for a in alerts:
                if a.tool_name:
                    tools_count[a.tool_name] = tools_count.get(a.tool_name, 0) + 1
                sev = (a.severity or "LOW").upper()
                if sev in severity_count:
                    severity_count[sev] += 1

        # Sort top tools
        top_tools = sorted(tools_count.items(), key=lambda x: x[1], reverse=True)[:10]

    chart_data = {
        "sessions_labels": list(sessions_by_date.keys()),
        "sessions_data": list(sessions_by_date.values()),
        "score_labels": list(score_buckets.keys()),
        "score_data": list(score_buckets.values()),
        "tools_labels": [t[0] for t in top_tools],
        "tools_data": [t[1] for t in top_tools],
        "severity_labels": list(severity_count.keys()),
        "severity_data": list(severity_count.values()),
    }

    return render(request, "analytics.html", {
        "user": user, "active_page": "analytics",
        "chart_data": json_mod.dumps(chart_data),
        "has_data": len(sessions) > 0,
    })


# ── Integrations ──

@router.get("/web/integrations", response_class=HTMLResponse)
async def integrations_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        # Get org
        org_result = await db.execute(select(Org).where(Org.id == user.org_id))
        org = org_result.scalar_one_or_none()

        # API key display
        api_key_display = None
        api_key_count = 0
        if org and org.api_key_hash:
            api_key_display = "sk_live_****...****"
            api_key_count = 1

        # Webhooks
        wh_result = await db.execute(select(Webhook).where(Webhook.org_id == user.org_id))
        webhooks = wh_result.scalars().all()

        # Calendar integration
        from models import CalendarIntegration
        cal_result = await db.execute(select(CalendarIntegration).where(CalendarIntegration.org_id == user.org_id))
        cal = cal_result.scalar_one_or_none()
        calendar_connected = cal is not None
        calendar_last_synced = cal.last_synced_at.strftime("%b %d, %Y %H:%M") if cal and cal.last_synced_at else None

    # Read flash API key from secure cookie (if just generated)
    new_api_key = request.cookies.get("flash_api_key")

    resp = render(request, "integrations.html", {
        "user": user, "active_page": "integrations",
        "api_key_display": api_key_display, "api_key_count": api_key_count,
        "webhooks": webhooks, "webhook_count": len(webhooks),
        "org_id": user.org_id,
        "calendar_connected": calendar_connected,
        "calendar_last_synced": calendar_last_synced,
        "new_api_key": new_api_key,
    })
    # Clear flash cookie after reading
    if new_api_key:
        resp.delete_cookie("flash_api_key")
    return resp


@router.post("/web/integrations/api-key")
async def generate_api_key_web(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/integrations?error=admin_required", status_code=302)

    async with async_session_maker() as db:
        org_result = await db.execute(select(Org).where(Org.id == user.org_id))
        org = org_result.scalar_one_or_none()
        if org:
            raw_key = generate_api_key()
            from auth import extract_api_key_prefix
            org.api_key_hash = hash_password(raw_key)
            org.api_key_prefix = extract_api_key_prefix(raw_key)
            
            # Audit log
            from models import AuditLog
            db.add(AuditLog(
                org_id=user.org_id,
                user_id=user.id,
                action="api_key_generated",
                resource_type="api_key",
                ip_address=request.client.host if request.client else None,
                user_agent=request.headers.get("user-agent"),
            ))
            await db.commit()

    # Show the key once via secure cookie (URL params are logged by servers/proxies)
    response = RedirectResponse("/web/integrations", status_code=302)
    response.set_cookie("flash_api_key", raw_key, httponly=True, samesite="lax", max_age=30)
    return response


@router.post("/web/integrations/webhook")
async def add_webhook(request: Request, url: str = Form(...)):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/integrations?tab=webhooks&error=admin_required", status_code=302)

    # SSRF protection: validate webhook URL
    clean_url = url.strip()
    from routers.alerts import is_safe_webhook_url
    if not is_safe_webhook_url(clean_url):
        return RedirectResponse("/web/integrations?tab=webhooks&error=invalid_url", status_code=302)

    form = await request.form()
    event_list = form.getlist("events")
    events_str = ",".join(event_list) if event_list else "all"

    async with async_session_maker() as db:
        import secrets
        new_wh = Webhook(
            org_id=user.org_id,
            url=clean_url,
            events=events_str,
            secret=secrets.token_hex(16),
        )
        db.add(new_wh)
        await db.commit()

    return RedirectResponse("/web/integrations?tab=webhooks", status_code=302)


@router.post("/web/integrations/webhook/{webhook_id}/delete")
async def delete_webhook(request: Request, webhook_id: str):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/integrations?tab=webhooks&error=admin_required", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(select(Webhook).where(Webhook.id == webhook_id, Webhook.org_id == user.org_id))
        wh = result.scalar_one_or_none()
        if wh:
            await db.delete(wh)
            await db.commit()

    return RedirectResponse("/web/integrations?tab=webhooks", status_code=302)


# ── HTMX Partials ──

@router.get("/web/sessions/{session_id}/score", response_class=HTMLResponse)
async def session_score_partial(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("")

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == user.org_id))
        session = result.scalar_one_or_none()
        if session:
            await check_session_liveness(session, db)

    if not session:
        return HTMLResponse("")
    # Compute scanner connection status from heartbeat (same as session_live)
    _last_hb = get_last_heartbeat(session.id)
    _scanner_connected = _last_hb > 0 and (time.time() - _last_hb) < 15
    _scanner_last_seen = int(time.time() - _last_hb) if _last_hb > 0 else None
    return render(request, "partials/score.html", {
        "session": session,
        "scanner_connected": _scanner_connected,
        "scanner_last_seen": _scanner_last_seen,
    })



@router.get("/web/sessions/{session_id}/header-bar", response_class=HTMLResponse)
async def session_header_bar_partial(request: Request, session_id: str):
    """HTMX partial: refreshes the breadcrumb actions bar (End Session button) and session header."""
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("")

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == user.org_id))
        session = result.scalar_one_or_none()

    if not session:
        return HTMLResponse("")
    return render(request, "partials/session_header_bar.html", {"session": session})


@router.get("/web/sessions/{session_id}/alerts", response_class=HTMLResponse)
async def session_alerts_partial(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("")

    async with async_session_maker() as db:
        # Verify org ownership
        sess_result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == user.org_id))
        if not sess_result.scalar_one_or_none():
            return HTMLResponse("")

        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session_id).order_by(Alert.detected_at.desc())
        )
        alerts = alerts_result.scalars().all()

    return render(request, "partials/alerts.html", {"alerts": alerts})



@router.get("/web/debug/alerts-check", response_class=HTMLResponse)
async def debug_alerts_check(request: Request):
    """Debug: check if alerts exist in the database."""
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("Not logged in")

    async with async_session_maker() as db:
        # Count all alerts for this org
        sess_result = await db.execute(select(Session).where(Session.org_id == user.org_id))
        sessions = sess_result.scalars().all()
        session_ids = [s.id for s in sessions]

        total_alerts = 0
        recent_alerts = []
        if session_ids:
            count_result = await db.execute(select(func.count(Alert.id)).where(Alert.session_id.in_(session_ids)))
            total_alerts = count_result.scalar() or 0

            recent_result = await db.execute(
                select(Alert).where(Alert.session_id.in_(session_ids)).order_by(Alert.detected_at.desc()).limit(10)
            )
            recent_alerts = recent_result.scalars().all()

    lines = [f"<h2>Debug: Alerts Check</h2>"]
    lines.append(f"<p>Total sessions: {len(sessions)}</p>")
    lines.append(f"<p>Total alerts: {total_alerts}</p>")
    lines.append(f"<h3>Recent 10 alerts:</h3>")
    if recent_alerts:
        for a in recent_alerts:
            sess = next((s for s in sessions if s.id == a.session_id), None)
            code = sess.code if sess else "???"
            lines.append(f"<p>[{code}] {a.alert_type} | {a.tool_name} | risk={a.risk_score} | {a.detected_at}</p>")
    else:
        lines.append("<p><em>No alerts found in database.</em></p>")

    lines.append(f"<h3>Sessions (last 5):</h3>")
    for s in sessions[-5:]:
        lines.append(f"<p>{s.code} | status={s.status} | score={s.integrity_score} | started={s.started_at}</p>")

    return HTMLResponse("\n".join(lines))

@router.get("/web/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        org_result = await db.execute(select(Org).where(Org.id == user.org_id))
        org = org_result.scalar_one_or_none()

    return render(request, "settings.html", {
        "user": user,
        "org": org,
        "active_page": "settings",
    })


@router.post("/web/settings", response_class=HTMLResponse)
async def settings_update(request: Request, company_name: str = Form(None)):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/settings?error=admin_required", status_code=302)

    if company_name:
        async with async_session_maker() as db:
            org_result = await db.execute(select(Org).where(Org.id == user.org_id))
            org = org_result.scalar_one_or_none()
            if org:
                org.name = company_name
                await db.commit()

    return RedirectResponse("/web/settings", status_code=302)


@router.post("/web/settings/retention", response_class=HTMLResponse)
async def update_retention_and_purge(request: Request, days: int = Form(90)):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/settings?error=admin_required", status_code=302)

    from datetime import timedelta
    cutoff = datetime.utcnow() - timedelta(days=days)

    async with async_session_maker() as db:
        old_sessions_res = await db.execute(
            select(Session.id).where(
                Session.org_id == user.org_id,
                Session.status == "completed",
                Session.ended_at < cutoff
            )
        )
        old_session_ids = old_sessions_res.scalars().all()
        purged_alerts = 0
        if old_session_ids:
            del_alerts = await db.execute(
                delete(Alert).where(Alert.session_id.in_(old_session_ids))
            )
            purged_alerts = del_alerts.rowcount or 0

        # Purge old audit logs
        from models import AuditLog
        del_audit = await db.execute(
            delete(AuditLog).where(AuditLog.org_id == user.org_id, AuditLog.created_at < cutoff)
        )
        purged_audit = del_audit.rowcount or 0

        # Audit log of the purge action
        db.add(AuditLog(
            org_id=user.org_id,
            user_id=user.id,
            action="data_retention_purge",
            resource_type="retention",
            details=f'{{"days": {days}, "purged_alerts": {purged_alerts}, "purged_audit": {purged_audit}}}',
            ip_address=request.client.host if request.client else None,
        ))
        await db.commit()

    return RedirectResponse(f"/web/settings?success=purged_{purged_alerts}_alerts", status_code=302)


# ── Session Report ──

@router.get("/web/sessions/{session_id}/report", response_class=HTMLResponse)
async def session_report(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(
            select(Session).where(
                ((Session.id == session_id) | (Session.code == session_id)),
                Session.org_id == user.org_id
            )
        )
        session = result.scalar_one_or_none()

        if not session:
            return RedirectResponse("/web/reports", status_code=302)

        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session.id).order_by(Alert.detected_at.asc())
        )
        alerts = alerts_result.scalars().all()

    precheck_items = []
    if session.precheck_results:
        try:
            precheck_items = json_mod.loads(session.precheck_results)
        except Exception:
            pass

    return render(request, "session_live.html", {
        "user": user,
        "session": session,
        "alerts": alerts,
        "active_page": "reports",
        "precheck_items": precheck_items,
    })


# ── Badge Endpoint (no auth, for embedding) ──

@router.get("/badge/{org_id}", response_class=HTMLResponse)
async def badge_endpoint(org_id: str):
    """Return an SVG badge showing org's average integrity score. No auth required."""
    async with async_session_maker() as db:
        result = await db.execute(
            select(Session).where(Session.org_id == org_id, Session.status.in_(["completed", "active"]))
        )
        sessions = result.scalars().all()

    scores = [s.integrity_score for s in sessions if s.integrity_score is not None]
    avg = int(sum(scores) / len(scores)) if scores else 100
    count = len(sessions)

    if avg >= 80:
        color = "#6366F1"
        label = "Verified"
    elif avg >= 50:
        color = "#F59E0B"
        label = "Review"
    else:
        color = "#EF4444"
        label = "Flagged"

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="190" height="36" viewBox="0 0 190 36">
  <rect width="190" height="36" rx="6" fill="#0B1224" stroke="rgba(99,102,241,0.25)" stroke-width="1"/>
  <text x="10" y="23" font-family="Inter,sans-serif" font-size="12" font-weight="600" fill="#F0F4FF">🛡️ DeGhost</text>
  <rect x="90" y="6" width="90" height="24" rx="4" fill="{color}"/>
  <text x="135" y="22" font-family="Inter,sans-serif" font-size="11" font-weight="600" fill="white" text-anchor="middle">{label} · {avg}%</text>
</svg>"""
    return HTMLResponse(content=svg, media_type="image/svg+xml")


# ── Candidate Join Routes (No Auth Required) ──

@router.get("/join")
async def candidate_join_index(request: Request, code: str = None):
    """Candidate entry page. If code supplied via query parameter, redirect to /join/{code}."""
    if code:
        return RedirectResponse(f"/join/{code.strip().upper()}")
    return render(request, "candidate_join.html", {"session": None, "error": None})


@router.get("/join/{code}")
@limiter.limit("10/minute")
async def candidate_join_page(request: Request, code: str):
    """Candidate landing page with pre-interview check instructions & download."""
    clean_code = code.strip().upper()
    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.code == clean_code))
        session = result.scalar_one_or_none()

    if not session:
        return render(request, "candidate_join.html", {
            "session": None,
            "error": f"Session code '{clean_code}' was not found. Please verify the code from your invitation."
        }, status_code=404)

    if session.status == "completed":
        return render(request, "candidate_join.html", {
            "session": None,
            "error": f"Session '{clean_code}' has already ended."
        }, status_code=410)

    # Base URL for cloud API
    base_url = str(request.base_url).rstrip("/")
    return render(request, "candidate_join.html", {
        "session": session,
        "cloud_url": base_url,
        "error": None
    })


@router.get("/download/scanner")
async def download_scanner_exe(code: str = None):
    """Download the standalone DeGhost Scanner as a ZIP to avoid browser false-positive virus warnings."""
    dl_filename = "DeGhost-Scanner.zip"

    remote_url = os.environ.get("SCANNER_DOWNLOAD_URL", "").strip()
    if remote_url:
        return RedirectResponse(remote_url, status_code=302)

    possible_paths = [
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "static", "DeGhost-Scanner.exe")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "dist", "DeGhost-Scanner.exe")),
        os.path.abspath(os.path.join(os.path.dirname(__file__), "DeGhost-Scanner.exe")),
    ]
    exe_path = None
    for p in possible_paths:
        if os.path.exists(p):
            exe_path = p
            break

    if not exe_path:
        return HTMLResponse(content="<h3>Scanner binary is not available on this server.</h3>", status_code=404)

    # Wrap EXE in a ZIP to bypass Chrome Safe Browsing false positives
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe_path, "DeGhost-Scanner.exe")
    buf.seek(0)

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{dl_filename}"'}
    )


@router.get("/join/{code}/download")
@router.get("/join/{code}/launcher")
async def download_candidate_launcher(request: Request, code: str):
    """Generate a lightweight, one-click Windows batch launcher (.bat) pre-configured with session code."""
    clean_code = code.strip().upper()
    base_url = str(request.base_url).rstrip("/")

    bat_content = f"""@echo off
chcp 65001 >nul 2>&1
title DeGhost Interview Integrity Scanner
cd /d "%~dp0"

echo.
echo  ========================================================
echo   DeGhost Scanner - Session {clean_code}
echo  ========================================================
echo.
echo  Preparing environment check...
echo.

if exist "DeGhost-Scanner.exe" (
    echo  [OK] Scanner binary found locally.
    goto :launch
)

echo  [1/2] Downloading scanner binary...
echo.

REM Try curl first (built into Win10+), then PowerShell fallback
where curl >nul 2>&1
if %ERRORLEVEL% equ 0 (
    curl -L -o "DeGhost-Scanner.exe" "{base_url}/download/scanner" --progress-bar
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; ^
         Invoke-WebRequest -Uri '{base_url}/download/scanner' -OutFile 'DeGhost-Scanner.exe' -UseBasicParsing"
)

if not exist "DeGhost-Scanner.exe" (
    echo.
    echo  [ERROR] Download failed.
    echo  Please download manually from: {base_url}/join/{clean_code}
    echo.
    pause
    exit /b 1
)

:launch
echo.
echo  [2/2] Launching scanner for session {clean_code}...
echo  (Keep this window open during your interview)
echo.
"DeGhost-Scanner.exe" --code {clean_code} --cloud "{base_url}"

echo.
echo  ========================================================
echo   Scanner has stopped. You may close this window.
echo  ========================================================
echo.
pause
"""
    return Response(
        content=bat_content,
        media_type="application/x-bat",
        headers={"Content-Disposition": f'attachment; filename="DeGhost-Launch-{clean_code}.bat"'}
    )


@router.get("/run/{code}")
async def candidate_ps1_launcher(request: Request, code: str):
    """Generate a clean PowerShell runner script that can be executed directly via irm | iex without Smart App Control blocks."""
    clean_code = code.strip().upper()
    base_url = str(request.base_url).rstrip("/")

    ps_script = f"""# DeGhost Candidate Launcher - Session {clean_code}
$Host.UI.RawUI.WindowTitle = "DeGhost Interview Integrity Scanner"
Write-Host ""
Write-Host " ========================================================" -ForegroundColor DarkGreen
Write-Host "   DeGhost Scanner - Session {clean_code}" -ForegroundColor Green
Write-Host " ========================================================" -ForegroundColor DarkGreen
Write-Host ""

$dir = "$env:LOCALAPPDATA\\DeGhost"
if (-not (Test-Path $dir)) {{
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
}}

$exePath = "$dir\\DeGhost-Scanner.exe"
if (-not (Test-Path $exePath)) {{
    Write-Host " [1/2] Downloading scanner binary..." -ForegroundColor Cyan
    try {{
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri "{base_url}/download/scanner" -OutFile $exePath -UseBasicParsing
    }} catch {{
        Write-Host " [ERROR] Download failed: $_" -ForegroundColor Red
        return
    }}
}} else {{
    Write-Host " [1/2] Scanner binary ready." -ForegroundColor Cyan
}}

# Automatically unblock the downloaded binary so SmartScreen/SAC never triggers
try {{
    Unblock-File -Path $exePath -ErrorAction SilentlyContinue
}} catch {{}}

Write-Host " [2/2] Launching scanner for session {clean_code}..." -ForegroundColor Green
Write-Host " (Keep this window open during your interview)" -ForegroundColor Gray
Write-Host ""

& $exePath --code {clean_code} --cloud "{base_url}"
"""
    return Response(content=ps_script, media_type="text/plain; charset=utf-8")



# ── Audit Log Viewer ──

@router.get("/web/audit-log")
async def audit_log_page(request: Request):
    "View audit log entries for the organization."
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    from models import AuditLog
    from datetime import datetime, timedelta

    async with async_session_maker() as db:
        result = await db.execute(
            select(AuditLog)
            .where(AuditLog.org_id == user.org_id)
            .order_by(AuditLog.created_at.desc())
            .limit(200)
        )
        logs = result.scalars().all()

        # Get user names for display
        user_ids = set(l.user_id for l in logs if l.user_id)
        user_map = {}
        if user_ids:
            from models import User
            users_result = await db.execute(select(User).where(User.id.in_(user_ids)))
            for u in users_result.scalars().all():
                user_map[u.id] = u.name

        # Attach user names to log objects
        for log in logs:
            log._user_name = user_map.get(log.user_id, None)

        # Stats
        today = datetime.utcnow().date()
        today_count = sum(1 for l in logs if l.created_at and l.created_at.date() == today)
        unique_users = len(set(l.user_id for l in logs if l.user_id))

    return render(request, "audit_log.html", {
        "user": user,
        "logs": logs,
        "today_count": today_count,
        "unique_users": unique_users,
        "active_page": "settings",
    })


@router.get("/join/{code}/zip")
async def download_candidate_zip(request: Request, code: str):
    """Generate a .zip archive containing the launcher .bat and instructions. Avoids browser script warnings."""
    import io
    import zipfile

    clean_code = code.strip().upper()
    base_url = str(request.base_url).rstrip("/")

    bat_content = f"""@echo off
chcp 65001 >nul 2>&1
title DeGhost Interview Integrity Scanner
cd /d "%~dp0"

echo.
echo  ========================================================
echo   DeGhost Scanner - Session {clean_code}
echo  ========================================================
echo.
echo  Preparing environment check...
echo.

if exist "DeGhost-Scanner.exe" (
    echo  [OK] Scanner binary found locally.
    goto :launch
)

echo  [1/2] Downloading scanner binary...
echo.

where curl >nul 2>&1
if %ERRORLEVEL% equ 0 (
    curl -L -o "DeGhost-Scanner.exe" "{base_url}/download/scanner" --progress-bar
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; ^
         Invoke-WebRequest -Uri '{base_url}/download/scanner' -OutFile 'DeGhost-Scanner.exe' -UseBasicParsing"
)

if not exist "DeGhost-Scanner.exe" (
    echo.
    echo  [ERROR] Download failed.
    echo  Please download manually from: {base_url}/join/{clean_code}
    echo.
    pause
    exit /b 1
)

:launch
echo.
echo  [2/2] Launching scanner for session {clean_code}...
echo  (Keep this window open during your interview)
echo.
"DeGhost-Scanner.exe" --code {clean_code} --cloud "{base_url}"

echo.
echo  ========================================================
echo   Scanner has stopped. You may close this window.
echo  ========================================================
echo.
pause
"""

    readme_content = f"""DeGhost Interview Integrity Scanner
Session Code: {clean_code}

HOW TO RUN:
1. Double-click "DeGhost-Launch-{clean_code}.bat" to run.
2. If Windows Smart App Control or SmartScreen asks for permission:
   Right-click the .bat file -> Properties -> Check "Unblock" -> Click OK.
3. Keep the scanner console window open during your interview call.

Support: {base_url}
"""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"DeGhost-Launch-{clean_code}.bat", bat_content)
        z.writestr("README.txt", readme_content)

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="DeGhost-Session-{clean_code}.zip"'}
    )

