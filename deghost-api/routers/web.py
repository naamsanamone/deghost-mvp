"""Web routes for the recruiter dashboard — serves HTML pages with Jinja2 + HTMX."""
from datetime import datetime
from fastapi import APIRouter, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select, func
from models import User, Org, Session, Alert
from auth import hash_password, verify_password, create_access_token, generate_session_code
from database import async_session_maker
from jose import jwt, JWTError
from config import settings
import os

router = APIRouter()
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates"))


def render(request, name, context=None, status_code=200):
    """Helper to render template with correct arg order for Starlette 1.3+."""
    ctx = context or {}
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)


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
        return RedirectResponse("/web/dashboard", status_code=302)
    return render(request, "login.html")


@router.post("/web/login", response_class=HTMLResponse)
async def login_submit(request: Request, email: str = Form(...), password: str = Form(...)):
    async with async_session_maker() as db:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()
    if not user or not verify_password(password, user.password_hash):
        return render(request, "login.html", {"error": "Invalid email or password"})
    token = create_access_token(data={"sub": user.email})
    response = RedirectResponse("/web/dashboard", status_code=302)
    response.set_cookie("token", token, httponly=True, max_age=86400)
    return response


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
    response = RedirectResponse("/web/dashboard", status_code=302)
    response.set_cookie("token", token, httponly=True, max_age=86400)
    return response


@router.get("/web/logout")
async def logout():
    response = RedirectResponse("/web/login", status_code=302)
    response.delete_cookie("token")
    return response


# ── Dashboard ──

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

    return render(request, "dashboard.html", {
        "user": user, "sessions": sessions,
        "total_sessions": total_sessions, "active_sessions": active_sessions,
        "avg_score": avg_score, "total_alerts": total_alerts,
    })


# ── Create Session ──

@router.get("/web/sessions/new", response_class=HTMLResponse)
async def new_session_page(request: Request):
    user = await get_web_user(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    return render(request, "session_new.html", {"user": user})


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

    return render(request, "session_new.html", {"user": user, "session": new_session})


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

        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session_id).order_by(Alert.detected_at.desc())
        )
        alerts = alerts_result.scalars().all()

    # Parse precheck results JSON for template
    precheck_items = []
    if session.precheck_results:
        try:
            import json as json_mod
            precheck_items = json_mod.loads(session.precheck_results)
        except:
            pass

    return render(request, "session_live.html", {
        "user": user, "session": session, "alerts": alerts, "precheck_items": precheck_items,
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
            await db.commit()

    return RedirectResponse(f"/web/sessions/{session_id}", status_code=302)


# ── HTMX Partials ──

@router.get("/web/sessions/{session_id}/score", response_class=HTMLResponse)
async def session_score_partial(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("")

    async with async_session_maker() as db:
        result = await db.execute(select(Session).where(Session.id == session_id))
        session = result.scalar_one_or_none()

    if not session:
        return HTMLResponse("")
    return render(request, "partials/score.html", {"session": session})


@router.get("/web/sessions/{session_id}/alerts", response_class=HTMLResponse)
async def session_alerts_partial(request: Request, session_id: str):
    user = await get_web_user(request)
    if not user:
        return HTMLResponse("")

    async with async_session_maker() as db:
        alerts_result = await db.execute(
            select(Alert).where(Alert.session_id == session_id).order_by(Alert.detected_at.desc())
        )
        alerts = alerts_result.scalars().all()

    return render(request, "partials/alerts.html", {"alerts": alerts})
