"""Email utility for DeGhost — sends transactional emails via SMTP."""

import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from config import settings

logger = logging.getLogger("deghost.email")


def send_email(to: str, subject: str, html_body: str) -> bool:
    """Send an email via SMTP. Returns True on success, False on failure."""
    if not settings.SMTP_HOST or not settings.SMTP_USER or not settings.SMTP_PASSWORD:
        logger.warning(f"SMTP not configured — would have sent '{subject}' to {to}")
        logger.info(f"Email body (HTML): {html_body[:500]}")
        return False

    from_addr = settings.SMTP_FROM or settings.SMTP_USER

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"DeGhost <{from_addr}>"
    msg["To"] = to

    # Plain text fallback
    plain_text = f"DeGhost — {subject}\n\nPlease view this email in an HTML-capable email client."
    msg.attach(MIMEText(plain_text, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD)
            server.sendmail(from_addr, to, msg.as_string())
        logger.info(f"Email sent to {to}: {subject}")
        return True
    except Exception as e:
        logger.error(f"Failed to send email to {to}: {e}")
        return False


def send_password_reset_email(to: str, reset_token: str) -> bool:
    """Send a password reset email with a branded HTML template."""
    reset_url = f"{settings.BASE_URL}/web/reset-password?token={reset_token}"

    html = f"""
    <!DOCTYPE html>
    <html>
    <head><meta charset="utf-8"></head>
    <body style="margin:0;padding:0;background:#0f0f14;font-family:'Inter',system-ui,-apple-system,sans-serif">
        <div style="max-width:480px;margin:40px auto;background:#1a1a24;border-radius:16px;border:1px solid rgba(255,255,255,0.08);overflow:hidden">
            <!-- Header -->
            <div style="padding:32px 32px 24px;text-align:center;border-bottom:1px solid rgba(255,255,255,0.06)">
                <div style="display:inline-block;width:40px;height:40px;background:rgba(99,102,241,0.15);border-radius:10px;line-height:40px;font-size:20px;margin-bottom:12px">🛡️</div>
                <div style="font-size:20px;font-weight:700;color:#f0f0f5;letter-spacing:-0.02em">DeGhost</div>
                <div style="font-size:11px;color:#6366F1;text-transform:uppercase;letter-spacing:0.1em;margin-top:2px">AI Overlay Detector</div>
            </div>

            <!-- Body -->
            <div style="padding:32px">
                <h2 style="color:#f0f0f5;font-size:18px;font-weight:600;margin:0 0 12px">Reset your password</h2>
                <p style="color:#9ca3af;font-size:14px;line-height:1.6;margin:0 0 24px">
                    We received a request to reset the password for your DeGhost account. Click the button below to choose a new password.
                </p>

                <!-- CTA Button -->
                <a href="{reset_url}" style="display:block;text-align:center;background:#6366F1;color:#ffffff;font-size:14px;font-weight:600;padding:12px 24px;border-radius:8px;text-decoration:none;margin-bottom:24px">
                    Reset Password
                </a>

                <p style="color:#6b7280;font-size:12px;line-height:1.5;margin:0 0 16px">
                    This link expires in <strong style="color:#9ca3af">15 minutes</strong>. If you didn't request this, you can safely ignore this email.
                </p>

                <!-- Fallback Link -->
                <div style="background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.06);border-radius:8px;padding:12px;word-break:break-all">
                    <div style="font-size:10px;color:#6b7280;text-transform:uppercase;letter-spacing:0.05em;margin-bottom:4px">Or copy this link:</div>
                    <a href="{reset_url}" style="font-size:12px;color:#818cf8;text-decoration:none">{reset_url}</a>
                </div>
            </div>

            <!-- Footer -->
            <div style="padding:20px 32px;border-top:1px solid rgba(255,255,255,0.06);text-align:center">
                <p style="color:#4b5563;font-size:11px;margin:0">DeGhost — AI Overlay Detector for Fair Interviews</p>
            </div>
        </div>
    </body>
    </html>
    """

    return send_email(to, "Reset your DeGhost password", html)
