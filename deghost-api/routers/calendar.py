"""Google Calendar integration — OAuth2 connect + auto-create sessions from interview events."""
import logging
import json
from datetime import datetime, timedelta
from fastapi import APIRouter, Request, Depends
from fastapi.responses import RedirectResponse, HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db, async_session_maker
from models import CalendarIntegration, Session, User, Org
from auth import generate_session_code
from config import settings
from jose import jwt, JWTError
import urllib.request
import urllib.parse

logger = logging.getLogger("deghost.calendar")
router = APIRouter()

# Google OAuth2 endpoints
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_CALENDAR_API = "https://www.googleapis.com/calendar/v3"
SCOPES = "https://www.googleapis.com/auth/calendar.readonly"

# Interview keywords to match calendar events
INTERVIEW_KEYWORDS = [
    "interview", "screening", "technical round", "coding round",
    "phone screen", "onsite", "final round", "hr round",
    "assessment", "debrief", "panel", "hiring",
]


async def get_web_user_from_request(request: Request):
    """Extract user from session cookie."""
    token = request.cookies.get("token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        user_id = payload.get("sub")
        if not user_id:
            return None
        async with async_session_maker() as db:
            result = await db.execute(select(User).where((User.email == user_id) | (User.id == user_id)))
            return result.scalar_one_or_none()
    except JWTError:
        return None


def _get_redirect_uri(request: Request) -> str:
    """Compute OAuth redirect URI, honoring HTTPS when deployed behind reverse proxy/Render."""
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host", request.headers.get("host", request.url.netloc))
    if "onrender.com" in str(host) or proto == "https":
        return f"https://{host}/web/calendar/callback"
    return f"{proto}://{host}/web/calendar/callback"


# ── OAuth2 Connect ──

@router.get("/web/calendar/connect")
async def calendar_connect(request: Request):
    """Redirect to Google OAuth2 consent screen."""
    user = await get_web_user_from_request(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/integrations?error=admin_required", status_code=302)

    client_id = getattr(settings, "GOOGLE_CLIENT_ID", None)
    if not client_id:
        logger.error("GOOGLE_CLIENT_ID not set in .env")
        return RedirectResponse("/web/integrations?error=missing_google_credentials", status_code=302)

    # Build redirect URI
    redirect_uri = _get_redirect_uri(request)

    params = urllib.parse.urlencode({
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": SCOPES,
        "access_type": "offline",
        "prompt": "consent",
        "state": str(user.org_id),  # Pass org_id as state
    })

    return RedirectResponse(f"{GOOGLE_AUTH_URL}?{params}")


@router.get("/web/calendar/callback")
async def calendar_callback(request: Request, code: str = None, error: str = None, state: str = None):
    """Handle Google OAuth2 callback."""
    if error:
        logger.warning(f"OAuth2 error: {error}")
        return RedirectResponse(f"/web/integrations?error={error}", status_code=302)

    if not code:
        return RedirectResponse("/web/integrations?error=no_code", status_code=302)

    user = await get_web_user_from_request(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    # CSRF: Validate state matches the user's org
    if state != str(user.org_id):
        logger.warning(f"OAuth CSRF: state mismatch for user {user.email}")
        return RedirectResponse("/web/integrations?error=csrf_mismatch", status_code=302)

    client_id = getattr(settings, "GOOGLE_CLIENT_ID", "")
    client_secret = getattr(settings, "GOOGLE_CLIENT_SECRET", "")
    redirect_uri = _get_redirect_uri(request)

    # Exchange code for tokens
    try:
        token_data = urllib.parse.urlencode({
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        }).encode()

        req = urllib.request.Request(GOOGLE_TOKEN_URL, data=token_data,
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        response = urllib.request.urlopen(req, timeout=10)
        tokens = json.loads(response.read().decode())

        access_token = tokens.get("access_token")
        refresh_token = tokens.get("refresh_token")
        expires_in = tokens.get("expires_in", 3600)
        token_expiry = datetime.utcnow() + timedelta(seconds=expires_in)

        logger.info(f"Got Google tokens for org {user.org_id}")

        # Save to database
        async with async_session_maker() as db:
            result = await db.execute(
                select(CalendarIntegration).where(CalendarIntegration.org_id == user.org_id)
            )
            cal = result.scalar_one_or_none()

            if cal:
                cal.access_token = access_token
                cal.refresh_token = refresh_token or cal.refresh_token
                cal.token_expiry = token_expiry
                cal.sync_enabled = 1
            else:
                cal = CalendarIntegration(
                    org_id=user.org_id,
                    access_token=access_token,
                    refresh_token=refresh_token,
                    token_expiry=token_expiry,
                )
                db.add(cal)

            await db.commit()

        return RedirectResponse("/web/integrations?success=calendar_connected", status_code=302)

    except Exception as e:
        logger.error(f"Token exchange failed: {e}")
        return RedirectResponse(f"/web/integrations?error=token_exchange_failed", status_code=302)


# ── Disconnect ──

@router.post("/web/calendar/disconnect")
async def calendar_disconnect(request: Request):
    """Disconnect Google Calendar integration."""
    user = await get_web_user_from_request(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)
    if user.role != "admin":
        return RedirectResponse("/web/integrations?error=admin_required", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(
            select(CalendarIntegration).where(CalendarIntegration.org_id == user.org_id)
        )
        cal = result.scalar_one_or_none()
        if cal:
            await db.delete(cal)
            await db.commit()
            logger.info(f"Calendar disconnected for org {user.org_id}")

    return RedirectResponse("/web/integrations?success=calendar_disconnected", status_code=302)


# ── Sync Events ──

def _refresh_access_token(cal: CalendarIntegration) -> str:
    """Refresh Google access token using refresh token."""
    client_id = getattr(settings, "GOOGLE_CLIENT_ID", "")
    client_secret = getattr(settings, "GOOGLE_CLIENT_SECRET", "")

    data = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": cal.refresh_token,
        "grant_type": "refresh_token",
    }).encode()

    req = urllib.request.Request(GOOGLE_TOKEN_URL, data=data,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    response = urllib.request.urlopen(req, timeout=10)
    tokens = json.loads(response.read().decode())
    return tokens.get("access_token", cal.access_token)


def _is_interview_event(event: dict) -> bool:
    """Check if a calendar event looks like an interview."""
    summary = (event.get("summary") or "").lower()
    description = (event.get("description") or "").lower()
    text = summary + " " + description

    return any(keyword in text for keyword in INTERVIEW_KEYWORDS)


def _extract_meeting_url(event: dict) -> str | None:
    """Extract video call URL from calendar event."""
    # Google Meet link
    conf = event.get("conferenceData", {})
    entry_points = conf.get("entryPoints", [])
    for ep in entry_points:
        if ep.get("entryPointType") == "video":
            return ep.get("uri")

    # Check description for Zoom/Teams links
    description = event.get("description") or ""
    for pattern in ["zoom.us/j/", "teams.microsoft.com/l/meetup-join", "meet.google.com/"]:
        if pattern in description:
            # Extract URL
            for word in description.split():
                if pattern in word and word.startswith("http"):
                    return word.strip()

    return event.get("hangoutLink")


@router.post("/web/calendar/sync")
async def calendar_sync(request: Request):
    """Sync upcoming interview events from Google Calendar → create DeGhost sessions."""
    user = await get_web_user_from_request(request)
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    async with async_session_maker() as db:
        result = await db.execute(
            select(CalendarIntegration).where(CalendarIntegration.org_id == user.org_id)
        )
        cal = result.scalar_one_or_none()

        if not cal or not cal.access_token:
            return RedirectResponse("/web/integrations?error=not_connected", status_code=302)

        # Refresh token if expired
        if cal.token_expiry and cal.token_expiry < datetime.utcnow():
            try:
                cal.access_token = _refresh_access_token(cal)
                cal.token_expiry = datetime.utcnow() + timedelta(hours=1)
            except Exception as e:
                logger.error(f"Token refresh failed: {e}")
                return RedirectResponse("/web/integrations?error=token_refresh_failed", status_code=302)

        # Fetch upcoming events (next 7 days)
        now = datetime.utcnow().isoformat() + "Z"
        end = (datetime.utcnow() + timedelta(days=7)).isoformat() + "Z"

        try:
            params = urllib.parse.urlencode({
                "timeMin": now,
                "timeMax": end,
                "singleEvents": "true",
                "orderBy": "startTime",
                "maxResults": 50,
            })
            url = f"{GOOGLE_CALENDAR_API}/calendars/{cal.calendar_id}/events?{params}"
            req = urllib.request.Request(url, headers={
                "Authorization": f"Bearer {cal.access_token}",
            })
            response = urllib.request.urlopen(req, timeout=10)
            data = json.loads(response.read().decode())
            events = data.get("items", [])
        except Exception as e:
            logger.error(f"Calendar fetch failed: {e}")
            return RedirectResponse("/web/integrations?error=fetch_failed", status_code=302)

        # Filter for interview events and create sessions
        created = 0
        skipped = 0
        for event in events:
            if not _is_interview_event(event):
                continue

            event_id = event.get("id")

            # Check if session already exists for this event
            existing = await db.execute(
                select(Session).where(Session.calendar_event_id == event_id, Session.org_id == user.org_id)
            )
            if existing.scalar_one_or_none():
                skipped += 1
                continue

            # Parse event times
            start_raw = event.get("start", {})
            end_raw = event.get("end", {})
            start_dt = None
            end_dt = None
            try:
                start_str = start_raw.get("dateTime") or start_raw.get("date")
                end_str = end_raw.get("dateTime") or end_raw.get("date")
                if start_str:
                    start_dt = datetime.fromisoformat(start_str.replace("Z", "+00:00"))
                    start_dt = start_dt.replace(tzinfo=None)  # Strip tz for naive column
                if end_str:
                    end_dt = datetime.fromisoformat(end_str.replace("Z", "+00:00"))
                    end_dt = end_dt.replace(tzinfo=None)  # Strip tz for naive column
            except Exception:
                pass

            # Extract candidate name from attendees or summary
            summary = event.get("summary", "Interview")
            attendees = event.get("attendees", [])
            candidate_name = summary  # Default to event title
            candidate_email = None

            # Try to find external attendee (not organizer, not from same domain)
            organizer_email = event.get("organizer", {}).get("email", "")
            org_domain = organizer_email.split("@")[-1] if "@" in organizer_email else ""
            for att in attendees:
                att_email = att.get("email", "")
                if att_email and "@" in att_email:
                    att_domain = att_email.split("@")[-1]
                    if att_domain != org_domain and not att.get("organizer"):
                        candidate_name = att.get("displayName") or att_email.split("@")[0]
                        candidate_email = att_email
                        break

            meeting_url = _extract_meeting_url(event)

            # Detect platform from meeting URL
            platform = None
            if meeting_url:
                if "zoom.us" in meeting_url:
                    platform = "Zoom"
                elif "meet.google.com" in meeting_url:
                    platform = "Google Meet"
                elif "teams.microsoft.com" in meeting_url:
                    platform = "Microsoft Teams"

            # Create session
            session = Session(
                code=generate_session_code(),
                org_id=user.org_id,
                recruiter_id=user.id,
                candidate_name=candidate_name,
                candidate_email=candidate_email,
                position=summary,
                platform=platform,
                status="scheduled",
                calendar_event_id=event_id,
                scheduled_start=start_dt,
                scheduled_end=end_dt,
                meeting_url=meeting_url,
                started_at=start_dt,
            )
            db.add(session)
            created += 1

        cal.last_synced_at = datetime.utcnow()
        await db.commit()

        logger.info(f"Calendar sync: {created} created, {skipped} skipped for org {user.org_id}")

    return RedirectResponse(
        f"/web/integrations?success=synced_{created}_sessions&skipped={skipped}",
        status_code=302
    )
