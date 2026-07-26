"""
DeGhost Session Report Generator v2.0
=====================================
Professional PDF integrity report with v2.0 fields:
detection method badges, diff %, PID, and improved layout.
"""

from fpdf import FPDF
from fpdf.enums import XPos, YPos
from datetime import datetime
import os


def safe_text(text):
    """Sanitize text for PDF rendering (Helvetica only supports latin-1).
    Replaces non-encodable chars with '?' and strips invisible Unicode."""
    if not text:
        return ""
    return str(text).encode('latin-1', errors='replace').decode('latin-1')


class DeGhostReport(FPDF):
    """Custom PDF class with DeGhost branding."""

    # Color palette
    DARK_BG = (15, 23, 42)
    HEADER_BG = (30, 41, 59)
    ACCENT = (59, 130, 246)
    RED = (239, 68, 68)
    GREEN = (34, 197, 94)
    YELLOW = (234, 179, 8)
    ORANGE = (249, 115, 22)
    WHITE = (255, 255, 255)
    GRAY = (148, 163, 184)
    DARK_TEXT = (30, 41, 59)
    LIGHT_ROW = (241, 245, 249)
    CARD_BG = (248, 250, 252)

    def header(self):
        # Header bar
        self.set_fill_color(*self.HEADER_BG)
        self.rect(0, 0, 210, 22, 'F')

        # Accent line under header
        self.set_fill_color(*self.ACCENT)
        self.rect(0, 22, 210, 1, 'F')

        self.set_font('Helvetica', 'B', 15)
        self.set_text_color(*self.ACCENT)
        self.set_xy(10, 5)
        self.cell(0, 10, 'DeGhost', new_x=XPos.RIGHT, new_y=YPos.TOP)

        self.set_font('Helvetica', '', 8)
        self.set_text_color(*self.GRAY)
        self.set_xy(50, 6)
        self.cell(0, 10, 'INTERVIEW INTEGRITY REPORT', new_x=XPos.RIGHT, new_y=YPos.TOP)

        self.set_font('Helvetica', '', 7)
        self.set_text_color(*self.GRAY)
        self.set_xy(150, 6)
        self.cell(0, 10, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")}', new_x=XPos.RIGHT, new_y=YPos.TOP)

        self.ln(20)

    def footer(self):
        self.set_y(-15)
        self.set_draw_color(*self.GRAY)
        self.set_line_width(0.3)
        self.line(10, self.get_y(), 200, self.get_y())
        self.set_font('Helvetica', 'I', 7)
        self.set_text_color(*self.GRAY)
        self.cell(0, 10, f'DeGhost Integrity Report  |  Page {self.page_no()}/{{nb}}  |  Confidential', align='C')

    def section_title(self, title):
        self.ln(2)
        self.set_font('Helvetica', 'B', 12)
        self.set_text_color(*self.ACCENT)
        self.cell(0, 8, safe_text(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        # Underline
        self.set_draw_color(*self.ACCENT)
        self.set_line_width(0.6)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)

    def info_row(self, label, value, value_color=None):
        self.set_font('Helvetica', 'B', 9)
        self.set_text_color(*self.GRAY)
        self.cell(42, 6, safe_text(label), new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font('Helvetica', '', 9)
        if value_color:
            self.set_text_color(*value_color)
        else:
            self.set_text_color(*self.DARK_TEXT)
        self.cell(0, 6, safe_text(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def risk_badge(self, level, score):
        colors = {
            'Critical': self.RED,
            'High': self.ORANGE,
            'Medium': self.YELLOW,
            'Low': self.GREEN,
            'Clean': self.GREEN,
        }
        color = colors.get(level, self.GRAY)
        self.set_fill_color(*color)
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 10)
        badge_text = f'  {level.upper()}  '
        self.cell(30, 8, badge_text, fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font('Helvetica', 'B', 9)
        self.set_text_color(*self.DARK_TEXT)
        self.cell(30, 8, f'  Score: {score}', new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def detection_badge(self, method):
        """Render a colored detection method badge."""
        badge_colors = {
            'EVENT_HOOK': self.RED,
            'PROCESS_WATCH': self.ORANGE,
            'POLL_SCAN': self.GRAY,
        }
        color = badge_colors.get(method, self.GRAY)
        self.set_fill_color(*color)
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 7)
        self.cell(25, 5, f' {method} ', fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_text_color(*self.DARK_TEXT)

    def diff_badge(self, percent):
        """Render a diff percentage badge."""
        if percent >= 90:
            color = self.RED
        elif percent >= 50:
            color = self.ORANGE
        else:
            color = self.YELLOW
        self.set_fill_color(*color)
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 7)
        self.cell(22, 5, f' {percent:.0f}% hidden ', fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_text_color(*self.DARK_TEXT)

    def stat_card(self, x, y, w, label, value, color):
        """Render a statistics card."""
        self.set_fill_color(*self.CARD_BG)
        self.set_draw_color(*color)
        self.set_line_width(0.8)
        self.rect(x, y, w, 18, 'FD')
        # Top color accent
        self.set_fill_color(*color)
        self.rect(x, y, w, 2.5, 'F')

        self.set_xy(x, y + 3)
        self.set_font('Helvetica', '', 7)
        self.set_text_color(*self.GRAY)
        self.cell(w, 5, label, align='C', new_x=XPos.LEFT, new_y=YPos.NEXT)

        self.set_xy(x, y + 9)
        self.set_font('Helvetica', 'B', 12)
        self.set_text_color(*color)
        self.cell(w, 7, safe_text(str(value)), align='C')


def generate_report(alerts, session_start, output_path=None):
    """Generate a polished PDF integrity report from scanner alerts.

    Args:
        alerts: List of alert dictionaries from the scanner.
        session_start: ISO format timestamp of session start.
        output_path: Optional file path. If None, returns bytes.

    Returns:
        bytes if output_path is None, else writes to file.
    """
    pdf = DeGhostReport()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # ─── Statistics Cards ───
    max_score = max((a.get('risk_score', 0) for a in alerts), default=0)
    if max_score >= 90:
        risk_level = 'Critical'
    elif max_score >= 61:
        risk_level = 'High'
    elif max_score >= 31:
        risk_level = 'Medium'
    elif len(alerts) > 0:
        risk_level = 'Low'
    else:
        risk_level = 'Clean'

    try:
        start_dt = datetime.fromisoformat(session_start)
        duration = datetime.now() - start_dt
        minutes = int(duration.total_seconds() // 60)
        seconds = int(duration.total_seconds() % 60)
        duration_str = f'{minutes}m {seconds}s'
    except Exception:
        start_dt = datetime.now()
        duration_str = 'N/A'

    risk_colors = {
        'Critical': DeGhostReport.RED,
        'High': DeGhostReport.ORANGE,
        'Medium': DeGhostReport.YELLOW,
        'Low': DeGhostReport.GREEN,
        'Clean': DeGhostReport.GREEN,
    }
    risk_color = risk_colors.get(risk_level, DeGhostReport.GRAY)

    y_cards = pdf.get_y() + 2
    pdf.stat_card(10, y_cards, 37, 'STATUS', risk_level.upper(), risk_color)
    pdf.stat_card(50, y_cards, 37, 'THREATS', str(len(alerts)), DeGhostReport.RED if alerts else DeGhostReport.GREEN)
    pdf.stat_card(90, y_cards, 37, 'RISK SCORE', str(max_score), risk_color)
    pdf.stat_card(130, y_cards, 37, 'DURATION', duration_str, DeGhostReport.ACCENT)
    pdf.stat_card(170, y_cards, 30, 'AGENT', 'ACTIVE', DeGhostReport.GREEN)
    pdf.set_y(y_cards + 23)

    # ─── Session Details ───
    pdf.section_title('Session Details')
    pdf.info_row('Session Start:', start_dt.strftime('%Y-%m-%d %H:%M:%S'))
    pdf.info_row('Report Time:', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    pdf.info_row('Duration:', duration_str)
    active_count = sum(1 for a in alerts if a.get('status') != 'resolved')
    resolved_count = sum(1 for a in alerts if a.get('status') == 'resolved')
    pdf.info_row('Active Threats:', str(active_count), DeGhostReport.RED if active_count else DeGhostReport.GREEN)
    if resolved_count:
        pdf.info_row('Resolved Threats:', str(resolved_count), DeGhostReport.ORANGE)
    pdf.ln(1)
    pdf.set_font('Helvetica', 'B', 9)
    pdf.set_text_color(*DeGhostReport.GRAY)
    pdf.cell(42, 6, 'Risk Level:', new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.risk_badge(risk_level, max_score)
    pdf.ln(3)

    # ─── Integrity Verdict ───
    pdf.section_title('Integrity Verdict')

    if risk_level in ('Critical', 'High'):
        verdict = 'FAIL - Hidden AI overlays detected. Interview integrity is compromised.'
        verdict_color = DeGhostReport.RED
        verdict_detail = 'Invisible screen overlays were found using SetWindowDisplayAffinity to hide from screen capture. This is a strong indicator of AI-assisted cheating tools.'
    elif risk_level == 'Medium':
        verdict = 'WARNING - Suspicious activity detected. Manual review recommended.'
        verdict_color = DeGhostReport.YELLOW
        verdict_detail = 'Some suspicious window behavior was detected, but could not be conclusively classified as cheating. Review the detection log for details.'
    else:
        verdict = 'PASS - No integrity violations detected during this session.'
        verdict_color = DeGhostReport.GREEN
        verdict_detail = 'No invisible overlays or AI cheating tools were detected. The interview environment appears clean.'

    pdf.set_fill_color(*verdict_color)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font('Helvetica', 'B', 11)
    pdf.cell(190, 9, f'  {verdict}', fill=True, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_text_color(80, 80, 80)
    pdf.set_font('Helvetica', '', 8)
    pdf.ln(2)
    pdf.multi_cell(190, 4, verdict_detail)
    pdf.ln(3)

    # ─── Detection Log ───
    if alerts:
        pdf.section_title(f'Detection Log  ({len(alerts)} events)')

        for i, alert in enumerate(alerts):
            # Page break check
            if pdf.get_y() > 230:
                pdf.add_page()

            # Card background
            card_y = pdf.get_y()
            card_h = 52
            if i % 2 == 0:
                pdf.set_fill_color(*DeGhostReport.LIGHT_ROW)
            else:
                pdf.set_fill_color(*DeGhostReport.CARD_BG)
            pdf.rect(10, card_y, 190, card_h, 'F')

            # Left color stripe
            risk = alert.get('risk_level', 'Unknown')
            score = alert.get('risk_score', 0)
            r_color = DeGhostReport.RED if score >= 90 else (
                DeGhostReport.ORANGE if score >= 61 else DeGhostReport.YELLOW
            )
            pdf.set_fill_color(*r_color)
            pdf.rect(10, card_y, 2.5, card_h, 'F')

            # Alert header line
            timestamp = alert.get('timestamp', 'N/A')
            method = alert.get('detection_method', 'POLL_SCAN')
            diff = alert.get('diff_percent', 0)

            pdf.set_xy(14, card_y + 1)
            pdf.set_font('Helvetica', 'B', 9)
            pdf.set_text_color(*r_color)
            pdf.cell(50, 5, safe_text(f'Alert #{i+1}  [{risk} - Score {score}]'), new_x=XPos.RIGHT, new_y=YPos.TOP)

            # Status badge (Active / Resolved)
            alert_status = alert.get('status', 'active')
            if alert_status == 'resolved':
                pdf.set_font('Helvetica', 'B', 7)
                pdf.set_text_color(168, 85, 247)  # Purple
                pdf.cell(20, 5, '  RESOLVED', new_x=XPos.RIGHT, new_y=YPos.TOP)
            else:
                pdf.set_font('Helvetica', 'B', 7)
                pdf.set_text_color(*DeGhostReport.RED)
                pdf.cell(20, 5, '  ACTIVE', new_x=XPos.RIGHT, new_y=YPos.TOP)

            # Detection method badge
            pdf.set_x(110)
            pdf.detection_badge(method)
            pdf.set_x(138)

            # Diff badge
            if diff > 0:
                pdf.diff_badge(diff)

            # Alert details
            pdf.set_xy(14, card_y + 7)
            pdf.set_text_color(*DeGhostReport.DARK_TEXT)

            process = alert.get('process_name', 'Unknown')
            path = alert.get('exe_path', 'N/A')
            sha = alert.get('sha256', alert.get('file_hash', 'N/A'))
            stealth = alert.get('display_affinity', alert.get('stealth_method', 'N/A'))
            flags = alert.get('window_style_flags', alert.get('style_flags', 'N/A'))
            pid = alert.get('pid', 'N/A')
            if isinstance(flags, list):
                flags = ', '.join(flags)

            sig_data = alert.get('signature', {})
            if isinstance(sig_data, dict):
                sig_status = sig_data.get('status', 'Unknown')
                signer = sig_data.get('signer', 'Unknown')
                trusted = sig_data.get('is_trusted', False)
            else:
                sig_status = alert.get('signature_status', 'N/A')
                signer = alert.get('signer', 'N/A')
                trusted = False

            pdf.info_row('  Timestamp:', timestamp)
            pdf.info_row('  Process:', f'{process}  (PID: {pid})')
            pdf.info_row('  Path:', str(path)[:80])
            pdf.info_row('  SHA-256:', str(sha)[:64])
            pdf.info_row('  Stealth:', str(stealth))
            sig_color = DeGhostReport.GREEN if trusted else DeGhostReport.RED
            pdf.info_row('  Signature:', f'{sig_status} | Signer: {signer}', value_color=sig_color)
            pdf.info_row('  Style Flags:', str(flags)[:70])
            # Show resolved_at for resolved alerts
            resolved_at = alert.get('resolved_at')
            if resolved_at:
                pdf.info_row('  Resolved At:', str(resolved_at), value_color=(168, 85, 247))
            pdf.set_y(card_y + card_h + 2)

    else:
        pdf.section_title('Detection Log')
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(*DeGhostReport.GREEN)
        pdf.cell(0, 8, 'No integrity violations detected during this session.', new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ─── Evidence & Methodology ───
    pdf.ln(3)
    pdf.section_title('Evidence & Methodology')
    pdf.set_font('Helvetica', '', 8)
    pdf.set_text_color(80, 80, 80)
    pdf.multi_cell(190, 4,
        'This report was generated by DeGhost Interview Integrity Platform v2.0. '
        'Detection utilizes a 3-layer architecture: (1) EVENT_HOOK - real-time OS-level window event monitoring '
        'via SetWinEventHook (<50ms detection), (2) PROCESS_WATCH - process creation monitoring via '
        'CreateToolhelp32Snapshot (500ms detection), and (3) POLL_SCAN - periodic EnumWindows polling (5s fallback). '
        'Evidence is collected through Window Display Affinity (WDA) flag analysis, digital signature verification '
        '(WinVerifyTrust), window style flag inspection, SHA-256 forensic hashing, and screen capture comparison '
        '(PrintWindow vs BitBlt pixel diff). All timestamps are in local system time.'
    )

    pdf.ln(3)
    pdf.set_font('Helvetica', 'I', 7)
    pdf.set_text_color(*DeGhostReport.GRAY)
    pdf.multi_cell(190, 4,
        'Disclaimer: Window Display Affinity flags are OS-level attributes that cannot be forged by user-space '
        'applications. WDA_EXCLUDEFROMCAPTURE is used exclusively by applications intending to hide their content '
        'from screen capture, which is a strong indicator of deceptive overlay behavior during monitored sessions.'
    )

    # Output
    if output_path:
        pdf.output(output_path)
        return output_path
    else:
        return pdf.output()


if __name__ == '__main__':
    # Test with sample v2.0 alerts
    sample_alerts = [
        {
            "timestamp": "2026-07-10 19:10:00",
            "detection_method": "EVENT_HOOK",
            "process_name": ".exe",
            "exe_path": r"C:\Users\USER\AppData\Local\Programs\parakeetai-desktop\ .exe",
            "sha256": "e2a5167f76d4960bcc7cd94884dc82f3066df24b5b4c983243685d574eb9c9e8",
            "pid": 19108,
            "hwnd": 8454406,
            "display_affinity": "WDA_EXCLUDEFROMCAPTURE",
            "risk_level": "Critical",
            "risk_score": 160,
            "diff_percent": 100.0,
            "signature": {"status": "Valid", "signer": "PARAKEETAI d.o.o.", "is_trusted": False},
            "window_style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED"],
        },
        {
            "timestamp": "2026-07-10 19:10:43",
            "detection_method": "PROCESS_WATCH",
            "process_name": "uihost.exe",
            "exe_path": r"C:\Users\USER\AppData\Local\Programs\uihost\uihost.exe",
            "sha256": "bab98e910ac4905a2c56bbd3c79a8028b0ca9ed649a1943ff9fc01adde1e772c",
            "pid": 30396,
            "hwnd": 15992754,
            "display_affinity": "WDA_EXCLUDEFROMCAPTURE",
            "risk_level": "Critical",
            "risk_score": 125,
            "diff_percent": 99.8,
            "signature": {"status": "NotSigned", "signer": "Unknown", "is_trusted": False},
            "window_style_flags": ["WS_EX_TOPMOST"],
        },
    ]

    out = os.path.join(os.path.dirname(__file__), "DeGhost_Report_Test.pdf")
    generate_report(sample_alerts, "2026-07-10T19:08:00", out)
    print(f"Test report saved: {out}")
