"""
PDF report generation for DeGhost session integrity reports.

Uses fpdf2 (pure Python, no external binaries required).
Generates a professional, branded PDF with:
 - Header with DeGhost branding
 - Session summary (candidate, position, platform, duration)
 - Integrity score with visual indicator
 - Pre-check results table
 - Timestamped alert/evidence log
 - Footer with report metadata
"""
import io
import json
from datetime import datetime
from fpdf import FPDF

# ── Colour Palette (matches DeGhost Midnight Command theme) ──────────
GREEN       = (99, 102, 241)   # #6366F1 — brand indigo / clean
YELLOW      = (245, 158, 11)   # #F59E0B — warning
RED         = (239, 68, 68)    # #EF4444 — critical
DARK        = (11, 18, 36)     # #0B1224 — deep navy
MUTED       = (100, 115, 150)  # #647396 — secondary text (darkened for print)
BG_LIGHT    = (240, 244, 255)  # #F0F4FF — light bg for PDF readability
CARD_BG     = (255, 255, 255)  # white — PDF body stays white for print
BORDER      = (200, 210, 230)  # #C8D2E6 — soft indigo-tinted borders
TABLE_HEAD  = (17, 29, 56)     # #111D38 — dark card bg for table headers
PASS_BG     = (236, 242, 255)  # #ECF2FF — indigo-tinted pass background
FAIL_BG     = (254, 242, 242)  # #FEF2F2 — fail background
WARN_BG     = (255, 251, 235)  # #FFFBEB — warning background


class DeGhostReport(FPDF):
    """Custom FPDF subclass with DeGhost branding."""

    def __init__(self, session, alerts, precheck_items=None):
        super().__init__(orientation="P", unit="mm", format="A4")
        self.session = session
        self.alerts = alerts
        self.precheck_items = precheck_items or []
        self.set_auto_page_break(auto=True, margin=25)
        # Use built-in fonts (no .ttf needed)
        self.add_page()

    @staticmethod
    def _safe(text):
        """Sanitize text for latin-1 built-in fonts: replace common Unicode chars with ASCII."""
        if not text:
            return str(text) if text is not None else ""
        text = str(text)
        replacements = {
            '\u2014': '--', '\u2013': '-', '\u2018': "'", '\u2019': "'",
            '\u201c': '"', '\u201d': '"', '\u2026': '...', '\u2022': '*',
            '\u00b7': '.', '\u2800': ' ', '\u25cf': '*', '\u2713': 'Y',
            '\u2717': 'X', '\u2714': 'Y', '\u2716': 'X',
        }
        for char, repl in replacements.items():
            text = text.replace(char, repl)
        return text.encode('latin-1', errors='replace').decode('latin-1')

    def cell(self, w=0, h=0, text="", *args, **kwargs):
        return super().cell(w, h, self._safe(text), *args, **kwargs)

    def multi_cell(self, w, h=0, text="", *args, **kwargs):
        return super().multi_cell(w, h, self._safe(text), *args, **kwargs)

    # ── Page Header ──────────────────────────────────────────────────
    def header(self):
        # Green header bar
        self.set_fill_color(*GREEN)
        self.rect(0, 0, 210, 28, "F")

        # Shield icon — matches the web UI SVG shield with checkmark
        cx, cy = 17, 14
        sw, sh = 5.5, 7  # shield half-width and half-height

        # Shield outline (white on green) — pointed bottom like web SVG
        self.set_draw_color(255, 255, 255)
        self.set_fill_color(255, 255, 255)
        shield_pts = [
            (cx, cy - sh),           # top center
            (cx + sw, cy - sh + 3),  # top right
            (cx + sw, cy),           # mid right
            (cx + 3, cy + sh - 2),   # lower right curve
            (cx, cy + sh),           # bottom point
            (cx - 3, cy + sh - 2),   # lower left curve
            (cx - sw, cy),           # mid left
            (cx - sw, cy - sh + 3),  # top left
        ]
        # Light fill inside shield (semi-white on indigo = lighter indigo)
        self.set_fill_color(120, 122, 245)  # slightly lighter than header indigo
        self.polygon(shield_pts, "DF")

        # Checkmark inside shield (white, thick)
        self.set_draw_color(255, 255, 255)
        self.set_line_width(1.0)
        self.line(cx - 2.2, cy + 0.5, cx - 0.3, cy + 2.5)   # short leg
        self.line(cx - 0.3, cy + 2.5, cx + 2.8, cy - 1.5)    # long leg

        # Title text
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 16)
        self.set_xy(28, 5)
        self.cell(0, 8, "DeGhost Overlay Scan Report", ln=False)

        # Subtitle
        self.set_font("Helvetica", "", 9)
        self.set_xy(28, 14)
        self.cell(0, 6, "AI Overlay Detection Report", ln=False)

        # Report date (right-aligned)
        self.set_font("Helvetica", "", 8)
        self.set_xy(140, 5)
        now_str = datetime.utcnow().strftime("%B %d, %Y at %H:%M UTC")
        self.cell(60, 8, f"Generated: {now_str}", ln=False, align="R")

        # Session code
        self.set_xy(140, 14)
        code = self.session.code if self.session else "N/A"
        self.cell(60, 6, f"Session: {code}", ln=False, align="R")

        self.ln(30)

    # ── Page Footer ──────────────────────────────────────────────────
    def footer(self):
        self.set_y(-20)
        self.set_draw_color(*BORDER)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(3)
        self.set_font("Helvetica", "", 7)
        self.set_text_color(*MUTED)
        self.cell(0, 5, f"DeGhost Overlay Scan Report  |  Session {self.session.code if self.session else 'N/A'}  |  Page {self.page_no()}/{{nb}}", align="C")
        self.ln(4)
        self.cell(0, 4, "This report is auto-generated and confidential. Share only with authorized hiring personnel.", align="C")

    # ── Utility: Section title ───────────────────────────────────────
    def section_title(self, title, icon_char=""):
        self.set_font("Helvetica", "B", 12)
        self.set_text_color(255, 255, 255)  # White text on dark header
        self.set_fill_color(*TABLE_HEAD)
        y = self.get_y()
        self.rect(15, y, 180, 9, "F")
        self.set_xy(18, y + 1)
        label = f"{icon_char}  {title}" if icon_char else title
        self.cell(0, 7, label, ln=True)
        self.ln(3)

    # ── Utility: Key-value row ───────────────────────────────────────
    def kv_row(self, key, value, bold_value=False):
        self.set_font("Helvetica", "", 9)
        self.set_text_color(*MUTED)
        self.set_x(18)
        self.cell(42, 6, key, ln=False)
        self.set_text_color(*DARK)
        self.set_font("Helvetica", "B" if bold_value else "", 9)
        self.cell(0, 6, str(value or "N/A"), ln=True)

    # ── Build the full report ────────────────────────────────────────
    def build(self):
        self.alias_nb_pages()
        s = self.session

        # ═══════════════════════════════════════════════════════════════
        # 1. INTEGRITY SCORE — Big visual score
        # ═══════════════════════════════════════════════════════════════
        score = s.integrity_score if s.integrity_score is not None else 100
        if score >= 80:
            score_color = GREEN
            score_label = "CLEAN"
            verdict = "No AI overlay tools were detected during this session."
        elif score >= 50:
            score_color = YELLOW
            score_label = "SUSPICIOUS"
            verdict = "Potential overlay activity was detected. Review the scan log for details."
        else:
            score_color = RED
            score_label = "OVERLAY DETECTED"
            verdict = "AI overlay tools were detected during this session. Immediate review required."

        # Score box
        y_start = self.get_y()
        self.set_fill_color(*CARD_BG)
        self.set_draw_color(*BORDER)
        self.rect(15, y_start, 180, 42, "DF")

        # Big score number
        self.set_font("Helvetica", "B", 48)
        self.set_text_color(*score_color)
        self.set_xy(25, y_start + 3)
        self.cell(45, 25, str(score), ln=False, align="C")

        # /100
        self.set_font("Helvetica", "", 14)
        self.set_text_color(*MUTED)
        self.set_xy(72, y_start + 14)
        self.cell(15, 8, "/ 100", ln=False)

        # Label badge
        self.set_font("Helvetica", "B", 10)
        self.set_text_color(255, 255, 255)
        self.set_fill_color(*score_color)
        self.set_xy(25, y_start + 28)
        self.cell(45, 7, score_label, ln=False, align="C", fill=True)

        # Verdict text
        self.set_font("Helvetica", "", 10)
        self.set_text_color(*DARK)
        self.set_xy(95, y_start + 6)
        self.multi_cell(95, 5, verdict)

        # Stats row
        self.set_font("Helvetica", "", 8)
        self.set_text_color(*MUTED)
        alerts_count = len(self.alerts)
        tools = list(set(a.tool_name for a in self.alerts if a.tool_name))

        duration_str = "N/A"
        if s.started_at and s.ended_at:
            dur = int((s.ended_at - s.started_at).total_seconds())
            mins, secs = divmod(dur, 60)
            hrs, mins = divmod(mins, 60)
            if hrs:
                duration_str = f"{hrs}h {mins}m {secs}s"
            else:
                duration_str = f"{mins}m {secs}s"

        self.set_xy(95, y_start + 26)
        self.cell(95, 6, f"{alerts_count} detection(s)  |  {len(tools)} overlay(s) found  |  Duration: {duration_str}", ln=False)

        self.set_y(y_start + 48)

        # ═══════════════════════════════════════════════════════════════
        # 2. SESSION DETAILS
        # ═══════════════════════════════════════════════════════════════
        self.section_title("Session Details")
        self.kv_row("Candidate:", s.candidate_name, bold_value=True)
        self.kv_row("Email:", s.candidate_email)
        self.kv_row("Position:", s.position, bold_value=True)
        self.kv_row("Platform:", s.platform or s.detected_platform or "Not specified")
        self.kv_row("Session Code:", s.code, bold_value=True)
        self.kv_row("Status:", s.status.title() if s.status else "Unknown")
        self.kv_row("Started:", s.started_at.strftime("%Y-%m-%d %H:%M:%S UTC") if s.started_at else "N/A")
        self.kv_row("Ended:", s.ended_at.strftime("%Y-%m-%d %H:%M:%S UTC") if s.ended_at else "In progress")
        self.kv_row("Duration:", duration_str)

        # Flag status
        if getattr(s, 'flagged', 0):
            self.ln(3)
            # Red flag banner
            y_flag = self.get_y()
            self.set_fill_color(*FAIL_BG)
            self.set_draw_color(*RED)
            self.rect(15, y_flag, 180, 14, "DF")
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(*RED)
            self.set_xy(18, y_flag + 1)
            self.cell(0, 6, "CANDIDATE FLAGGED", ln=True)
            self.set_font("Helvetica", "", 8)
            self.set_text_color(*DARK)
            self.set_x(18)
            flag_reason = getattr(s, 'flag_reason', '') or 'No reason specified'
            self.cell(0, 5, f"Reason: {flag_reason}", ln=True)
            self.ln(2)
        else:
            self.kv_row("Flagged:", "No")

        self.ln(4)

        # ═══════════════════════════════════════════════════════════════
        # 3. PRE-CHECK RESULTS (if available)
        # ═══════════════════════════════════════════════════════════════
        if self.precheck_items:
            self.section_title("Pre-Interview Environment Check")

            # Precheck status
            if s.precheck_passed == "passed":
                self.set_font("Helvetica", "B", 9)
                self.set_text_color(*GREEN)
                self.set_x(18)
                self.cell(0, 6, "Result: ALL CLEAR -- No AI overlay tools found in pre-check", ln=True)
            elif s.precheck_passed == "failed":
                self.set_font("Helvetica", "B", 9)
                self.set_text_color(*RED)
                self.set_x(18)
                self.cell(0, 6, "Result: ISSUES FOUND -- Overlay tools detected in pre-check", ln=True)

            if s.precheck_at:
                self.set_font("Helvetica", "", 8)
                self.set_text_color(*MUTED)
                self.set_x(18)
                self.cell(0, 5, f"Checked at: {s.precheck_at.strftime('%Y-%m-%d %H:%M:%S UTC')}", ln=True)

            self.ln(2)

            # Table header
            self.set_fill_color(*TABLE_HEAD)
            self.set_font("Helvetica", "B", 8)
            self.set_text_color(*DARK)
            self.set_x(18)
            self.cell(12, 6, "Status", border=1, fill=True)
            self.cell(55, 6, "Check Name", border=1, fill=True)
            self.cell(105, 6, "Details", border=1, fill=True)
            self.ln()

            # Table rows
            for check in self.precheck_items:
                status = check.get("status", "unknown")
                name = check.get("name", "")
                detail = check.get("detail", "")

                if status == "pass":
                    self.set_fill_color(*PASS_BG)
                    status_icon = "PASS"
                    self.set_text_color(*GREEN)
                elif status == "fail":
                    self.set_fill_color(*FAIL_BG)
                    status_icon = "FAIL"
                    self.set_text_color(*RED)
                else:
                    self.set_fill_color(*WARN_BG)
                    status_icon = "WARN"
                    self.set_text_color(*YELLOW)

                self.set_font("Helvetica", "B", 7)
                self.set_x(18)
                self.cell(12, 6, status_icon, border=1, fill=True)

                self.set_text_color(*DARK)
                self.set_font("Helvetica", "", 8)
                self.cell(55, 6, name[:35], border=1, fill=True)
                self.cell(105, 6, detail[:70], border=1, fill=True)
                self.ln()

            self.ln(4)

        # ═══════════════════════════════════════════════════════════════
        # 4. TOOLS DETECTED (summary)
        # ═══════════════════════════════════════════════════════════════
        if tools:
            self.section_title("Detected Overlay Tools")
            for i, tool in enumerate(tools, 1):
                # Count alerts for this tool
                tool_alerts = [a for a in self.alerts if a.tool_name == tool]
                max_risk = max((a.risk_score or 0) for a in tool_alerts) if tool_alerts else 0
                category = tool_alerts[0].tool_category if tool_alerts and tool_alerts[0].tool_category else "Unknown"

                if max_risk >= 80:
                    self.set_text_color(*RED)
                    sev = "CRITICAL"
                elif max_risk >= 40:
                    self.set_text_color(*YELLOW)
                    sev = "WARNING"
                else:
                    self.set_text_color(*MUTED)
                    sev = "LOW"

                self.set_font("Helvetica", "B", 9)
                self.set_x(18)
                self.cell(6, 6, f"{i}.", ln=False)
                self.cell(50, 6, tool, ln=False)

                self.set_font("Helvetica", "", 8)
                self.set_text_color(*MUTED)
                self.cell(35, 6, f"Category: {category}", ln=False)
                self.cell(25, 6, f"Risk: {max_risk}", ln=False)

                if max_risk >= 80:
                    self.set_text_color(*RED)
                elif max_risk >= 40:
                    self.set_text_color(*YELLOW)
                else:
                    self.set_text_color(*GREEN)
                self.set_font("Helvetica", "B", 8)
                self.cell(20, 6, sev, ln=True)

            self.ln(4)

        # ═══════════════════════════════════════════════════════════════
        # 5. ALERT TIMELINE (full evidence log)
        # ═══════════════════════════════════════════════════════════════
        self.section_title(f"Overlay Scan Timeline ({alerts_count} events)")

        if not self.alerts:
            self.set_font("Helvetica", "I", 9)
            self.set_text_color(*MUTED)
            self.set_x(18)
            self.cell(0, 8, "No overlay activity was detected during this session. The environment was clean.", ln=True)
        else:
            # Table header
            self.set_fill_color(*TABLE_HEAD)
            self.set_font("Helvetica", "B", 7)
            self.set_text_color(*DARK)
            col_widths = [8, 28, 35, 30, 25, 14, 14, 18]
            headers = ["#", "Timestamp", "Alert Type", "Tool Name", "Process", "Risk", "Score", "Severity"]
            self.set_x(18)
            for w, h in zip(col_widths, headers):
                self.cell(w, 6, h, border=1, fill=True)
            self.ln()

            # Rows
            for idx, alert in enumerate(self.alerts, 1):
                # Check page break
                if self.get_y() > 260:
                    self.add_page()
                    # Re-draw table header on new page
                    self.set_fill_color(*TABLE_HEAD)
                    self.set_font("Helvetica", "B", 7)
                    self.set_text_color(*DARK)
                    self.set_x(18)
                    for w, h in zip(col_widths, headers):
                        self.cell(w, 6, h, border=1, fill=True)
                    self.ln()

                risk = alert.risk_score or 0
                severity = alert.severity or ("CRITICAL" if risk >= 80 else "HIGH" if risk >= 60 else "MEDIUM" if risk >= 40 else "LOW")

                # Row background for high risk
                if risk >= 80:
                    self.set_fill_color(*FAIL_BG)
                elif risk >= 40:
                    self.set_fill_color(*WARN_BG)
                else:
                    self.set_fill_color(*CARD_BG)

                self.set_font("Helvetica", "", 7)
                self.set_text_color(*DARK)
                self.set_x(18)

                timestamp = ""
                if alert.detected_at:
                    try:
                        timestamp = alert.detected_at.strftime("%Y-%m-%d %H:%M:%S")
                    except Exception:
                        timestamp = str(alert.detected_at)

                alert_type = (alert.alert_type or "").replace("_", " ").title()
                tool = alert.tool_name or "-"
                process = alert.process_name or "-"
                integrity = str(alert.integrity_score) if alert.integrity_score is not None else "-"

                self.cell(col_widths[0], 5, str(idx), border=1, fill=True)
                self.cell(col_widths[1], 5, timestamp[:19], border=1, fill=True)
                self.cell(col_widths[2], 5, alert_type[:22], border=1, fill=True)
                self.cell(col_widths[3], 5, tool[:20], border=1, fill=True)
                self.cell(col_widths[4], 5, process[:16], border=1, fill=True)
                self.cell(col_widths[5], 5, str(risk), border=1, fill=True)
                self.cell(col_widths[6], 5, integrity, border=1, fill=True)

                # Color-code severity
                if severity in ("CRITICAL", "HIGH"):
                    self.set_text_color(*RED)
                elif severity == "MEDIUM":
                    self.set_text_color(*YELLOW)
                else:
                    self.set_text_color(*GREEN)
                self.set_font("Helvetica", "B", 7)
                self.cell(col_widths[7], 5, severity, border=1, fill=True)
                self.ln()

        self.ln(6)

        # ═══════════════════════════════════════════════════════════════
        # 6. REPORT VERIFICATION
        # ═══════════════════════════════════════════════════════════════
        self.set_fill_color(*TABLE_HEAD)
        y = self.get_y()
        if y > 260:
            self.add_page()
            y = self.get_y()
        self.rect(15, y, 180, 20, "DF")
        self.set_font("Helvetica", "", 7)
        self.set_text_color(*MUTED)
        self.set_xy(18, y + 2)
        self.cell(0, 4, f"Report ID: RPT-{s.id[:8].upper() if s.id else 'N/A'}", ln=True)
        self.set_x(18)
        self.cell(0, 4, f"Session ID: {s.id if s.id else 'N/A'}", ln=True)
        self.set_x(18)
        self.cell(0, 4, f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}  |  DeGhost AI Overlay Detector v1.0", ln=True)

        return self

    def get_pdf_bytes(self) -> bytes:
        """Return the PDF as bytes for HTTP response."""
        return bytes(self.output())


def generate_session_pdf(session, alerts, precheck_items=None) -> bytes:
    """
    Generate a PDF report for a completed session.

    Args:
        session: Session ORM object
        alerts: list of Alert ORM objects
        precheck_items: list of dicts with {name, status, detail} (parsed from precheck_results JSON)

    Returns:
        bytes: PDF file content
    """
    report = DeGhostReport(session, alerts, precheck_items)
    report.build()
    return report.get_pdf_bytes()
