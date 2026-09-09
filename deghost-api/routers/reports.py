from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from database import get_db
from models import Session, Alert
from auth import get_current_user
import html as html_mod

router = APIRouter()

@router.get("/reports/{session_id}")
async def get_report(session_id: str, current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == current_user.org_id))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    alerts_result = await db.execute(select(Alert).where(Alert.session_id == session_id))
    alerts = alerts_result.scalars().all()

    tools_detected = list(set(a.tool_name for a in alerts if a.tool_name))

    duration = None
    if session.started_at and session.ended_at:
        duration = int((session.ended_at - session.started_at).total_seconds())

    return {
        "session_id": str(session.id),
        "integrity_score": session.integrity_score,
        "status": session.status,
        "tools_detected": tools_detected,
        "alerts_count": len(alerts),
        "session_duration": duration,
        "alerts": [
            {
                "id": str(a.id),
                "alert_type": a.alert_type,
                "tool_name": a.tool_name,
                "risk_score": a.risk_score,
                "integrity_score": a.integrity_score,
                "process_name": a.process_name,
                "detected_at": str(a.detected_at) if a.detected_at else None,
                "status": a.status,
            }
            for a in alerts
        ],
    }

@router.get("/reports/{session_id}/pdf", response_class=HTMLResponse)
async def get_report_pdf(session_id: str, current_user=Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Session).where(Session.id == session_id, Session.org_id == current_user.org_id))
    session = result.scalar_one_or_none()

    if not session:
        raise HTTPException(status_code=404, detail="Session not found")

    alerts_result = await db.execute(select(Alert).where(Alert.session_id == session_id))
    alerts = alerts_result.scalars().all()
    tools = list(set(a.tool_name for a in alerts if a.tool_name))

    # SECURITY: HTML-escape all user-controlled data to prevent XSS
    esc = html_mod.escape
    candidate = esc(session.candidate_name or 'N/A')
    position = esc(session.position or 'N/A')
    status = esc(session.status or 'unknown')
    score = session.integrity_score or 0
    tools_str = esc(', '.join(tools)) if tools else 'None'

    alert_rows = ""
    for a in alerts:
        alert_rows += f"<tr><td>{esc(a.alert_type or '')}</td><td>{esc(a.tool_name or '-')}</td><td>{a.risk_score}</td><td>{esc(str(a.detected_at or ''))}</td></tr>"

    score_color = '#3fb950' if score >= 80 else '#d29922' if score >= 50 else '#f85149'

    html_content = f"""
    <html>
        <head>
            <title>DeGhost Report — {candidate}</title>
            <style>
                body {{ font-family: 'Segoe UI', sans-serif; padding: 40px; background: #0d1117; color: #c9d1d9; }}
                h1 {{ color: #58a6ff; }}
                .score {{ font-size: 48px; font-weight: bold; color: {score_color}; }}
                table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
                th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #30363d; }}
                th {{ color: #8b949e; }}
            </style>
        </head>
        <body>
            <h1>🛡️ DeGhost Integrity Report</h1>
            <p><strong>Candidate:</strong> {candidate}</p>
            <p><strong>Position:</strong> {position}</p>
            <p><strong>Status:</strong> {status}</p>
            <p><strong>Integrity Score:</strong></p>
            <div class="score">{score}/100</div>
            <p><strong>Tools Detected:</strong> {tools_str}</p>
            <h2>Alert Log ({len(alerts)} events)</h2>
            <table>
                <tr><th>Type</th><th>Tool</th><th>Risk</th><th>Time</th></tr>
                {alert_rows if alert_rows else '<tr><td colspan="4">No alerts</td></tr>'}
            </table>
        </body>
    </html>
    """
    return html_content
