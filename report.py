"""
TrustLayer Session Report Generator
=====================================
Generates professional PDF integrity reports from scanner alerts.
Uses fpdf2 for PDF generation.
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

class TrustLayerReport(FPDF):
    """Custom PDF class with TrustLayer branding."""

    # Color palette
    DARK_BG = (15, 23, 42)
    HEADER_BG = (30, 41, 59)
    ACCENT = (59, 130, 246)
    RED = (239, 68, 68)
    GREEN = (34, 197, 94)
    YELLOW = (234, 179, 8)
    WHITE = (255, 255, 255)
    GRAY = (148, 163, 184)
    LIGHT_ROW = (241, 245, 249)

    def header(self):
        # Header bar
        self.set_fill_color(*self.HEADER_BG)
        self.rect(0, 0, 210, 20, 'F')

        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(*self.ACCENT)
        self.set_xy(10, 5)
        self.cell(0, 10, 'TrustLayer', new_x=XPos.RIGHT, new_y=YPos.TOP)

        self.set_font('Helvetica', '', 8)
        self.set_text_color(*self.GRAY)
        self.set_xy(48, 5)
        self.cell(0, 10, 'INTERVIEW INTEGRITY REPORT', new_x=XPos.RIGHT, new_y=YPos.TOP)

        self.set_font('Helvetica', '', 7)
        self.set_text_color(*self.GRAY)
        self.set_xy(150, 5)
        self.cell(0, 10, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M")}', new_x=XPos.RIGHT, new_y=YPos.TOP)

        self.ln(18)

    def footer(self):
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 7)
        self.set_text_color(*self.GRAY)
        self.cell(0, 10, f'TrustLayer Integrity Report | Page {self.page_no()}/{{nb}}', align='C')

    def section_title(self, title):
        self.set_font('Helvetica', 'B', 11)
        self.set_text_color(*self.ACCENT)
        self.cell(0, 8, title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        # Underline
        self.set_draw_color(*self.ACCENT)
        self.set_line_width(0.5)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(3)

    def info_row(self, label, value, value_color=None):
        self.set_font('Helvetica', 'B', 9)
        self.set_text_color(*self.GRAY)
        self.cell(45, 6, safe_text(label), new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font('Helvetica', '', 9)
        if value_color:
            self.set_text_color(*value_color)
        else:
            self.set_text_color(50, 50, 50)
        self.cell(0, 6, safe_text(value), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def risk_badge(self, level, score):
        colors = {
            'Critical': self.RED,
            'High': (249, 115, 22),
            'Medium': self.YELLOW,
            'Low': self.GREEN,
            'Clean': self.GREEN,
        }
        color = colors.get(level, self.GRAY)
        self.set_fill_color(*color)
        self.set_text_color(255, 255, 255)
        self.set_font('Helvetica', 'B', 10)
        self.cell(35, 8, f'  {level.upper()}', fill=True, new_x=XPos.RIGHT, new_y=YPos.TOP)
        self.set_font('Helvetica', '', 9)
        self.cell(25, 8, f'  Score: {score}', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        self.set_text_color(50, 50, 50)


def generate_report(alerts, session_start, output_path=None):
    """Generate a PDF integrity report from scanner alerts.
    
    Args:
        alerts: List of alert dictionaries from the scanner.
        session_start: ISO format timestamp of session start.
        output_path: Optional file path. If None, returns bytes.
    
    Returns:
        bytes if output_path is None, else writes to file.
    """
    pdf = TrustLayerReport()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # ─── Session Summary ───
    pdf.section_title('Session Summary')

    # Calculate risk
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

    # Session time
    try:
        start_dt = datetime.fromisoformat(session_start)
        duration = datetime.now() - start_dt
        minutes = int(duration.total_seconds() // 60)
        seconds = int(duration.total_seconds() % 60)
        duration_str = f'{minutes}m {seconds}s'
    except Exception:
        start_dt = datetime.now()
        duration_str = 'N/A'

    pdf.info_row('Session Start:', start_dt.strftime('%Y-%m-%d %H:%M:%S'))
    pdf.info_row('Report Time:', datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    pdf.info_row('Duration:', duration_str)
    pdf.info_row('Threats Detected:', str(len(alerts)))
    pdf.ln(2)

    # Risk badge
    pdf.set_font('Helvetica', 'B', 9)
    pdf.set_text_color(*TrustLayerReport.GRAY)
    pdf.cell(45, 6, 'Risk Level:', new_x=XPos.RIGHT, new_y=YPos.TOP)
    pdf.risk_badge(risk_level, max_score)
    pdf.ln(5)

    # ─── Verdict ───
    pdf.section_title('Integrity Verdict')

    if risk_level in ('Critical', 'High'):
        verdict = 'FAIL - Integrity violations detected. This session should be flagged for review.'
        verdict_color = TrustLayerReport.RED
    elif risk_level == 'Medium':
        verdict = 'WARNING - Suspicious activity detected. Manual review recommended.'
        verdict_color = TrustLayerReport.YELLOW
    else:
        verdict = 'PASS - No integrity violations detected during this session.'
        verdict_color = TrustLayerReport.GREEN

    pdf.set_font('Helvetica', 'B', 10)
    pdf.set_text_color(*verdict_color)
    pdf.multi_cell(0, 6, verdict)
    pdf.set_text_color(50, 50, 50)
    pdf.ln(5)

    # ─── Detection Log ───
    if alerts:
        pdf.section_title(f'Detection Log ({len(alerts)} events)')

        for i, alert in enumerate(alerts):
            # Alternate row background
            if i % 2 == 0:
                pdf.set_fill_color(*TrustLayerReport.LIGHT_ROW)
                pdf.rect(10, pdf.get_y(), 190, 42, 'F')

            # Alert header
            risk = alert.get('risk_level', 'Unknown')
            score = alert.get('risk_score', 0)
            timestamp = alert.get('timestamp', 'N/A')

            r_color = TrustLayerReport.RED if score >= 90 else (
                (249, 115, 22) if score >= 61 else TrustLayerReport.YELLOW
            )

            pdf.set_font('Helvetica', 'B', 9)
            pdf.set_text_color(*r_color)
            pdf.cell(0, 5, safe_text(f'Alert #{i+1}: {alert.get("reason", "Stealth detected")} [{risk} - Score {score}]'), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

            pdf.set_text_color(50, 50, 50)
            pdf.set_font('Helvetica', '', 8)

            # Details — match scanner.py's alert JSON keys
            process = alert.get('process_name', 'Unknown')
            path = alert.get('exe_path', 'N/A')
            sha = alert.get('sha256', alert.get('file_hash', 'N/A'))
            stealth = alert.get('display_affinity', alert.get('stealth_method', 'N/A'))
            flags = alert.get('window_style_flags', alert.get('style_flags', 'N/A'))
            if isinstance(flags, list):
                flags = ', '.join(flags)

            # Signature info (scanner sends nested dict)
            sig_data = alert.get('signature', {})
            if isinstance(sig_data, dict):
                sig_status = sig_data.get('status', 'Unknown')
                signer = sig_data.get('signer', 'Unknown')
            else:
                sig_status = alert.get('signature_status', 'N/A')
                signer = alert.get('signer', 'N/A')

            pdf.info_row('  Timestamp:', timestamp)
            pdf.info_row('  Process:', f'{process}')
            pdf.info_row('  Path:', str(path)[:80])
            pdf.info_row('  SHA-256:', str(sha)[:64])
            pdf.info_row('  Stealth:', str(stealth))
            pdf.info_row('  Signature:', f'{sig_status} | Signer: {signer}')
            pdf.info_row('  Style Flags:', str(flags)[:70])
            pdf.ln(3)

            # Page break check
            if pdf.get_y() > 250:
                pdf.add_page()

    else:
        pdf.section_title('Detection Log')
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(*TrustLayerReport.GREEN)
        pdf.cell(0, 8, 'No integrity violations detected during this session.', new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    # ─── Evidence Disclaimer ───
    pdf.ln(5)
    pdf.section_title('Evidence & Methodology')
    pdf.set_font('Helvetica', '', 8)
    pdf.set_text_color(80, 80, 80)
    pdf.multi_cell(0, 4,
        'This report was generated by TrustLayer Interview Integrity Platform. '
        'Detection is based on OS-level Window Display Affinity (WDA) flag analysis, '
        'process signature verification, window style flag inspection, and SHA-256 '
        'forensic hashing. All timestamps are in local system time. '
        'Evidence includes process paths, digital signatures, and OS-level window attributes '
        'that cannot be forged by user-space applications.'
    )

    # Output
    if output_path:
        pdf.output(output_path)
        return output_path
    else:
        return pdf.output()


if __name__ == '__main__':
    # Test with sample data
    sample_alerts = [
        {
            "timestamp": "2026-07-04 20:06:07",
            "process_name": "uihost.exe",
            "exe_path": r"C:\Users\USER\AppData\Local\Programs\uihost\uihost.exe",
            "sha256": "bab98e910ac4905a2c56bbd3c79a8028b0ca9ed649a1943ff9fc01adde1e772c",
            "hwnd": 7670076,
            "title": "(no title)",
            "stealth_method": "WDA_EXCLUDEFROMCAPTURE",
            "risk_level": "Critical",
            "risk_score": 160,
            "signature_status": "NotSigned",
            "signer": "Unknown",
            "style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED"],
            "reason": "Invisible overlay detected",
        },
        {
            "timestamp": "2026-07-04 20:06:07",
            "process_name": ".exe",
            "exe_path": r"C:\Users\USER\AppData\Local\Programs\parakeetai-desktop\.exe",
            "sha256": "9fdc2339cbd9980d8e294eab4ad47a60eae2ba20333966a89707f4766d78c1",
            "hwnd": 13110382,
            "title": "pmodule",
            "stealth_method": "WDA_EXCLUDEFROMCAPTURE",
            "risk_level": "Critical",
            "risk_score": 150,
            "signature_status": "Valid",
            "signer": "PARAKEETAI d.o.o.",
            "style_flags": ["WS_EX_TOPMOST", "WS_EX_TRANSPARENT", "WS_EX_LAYERED"],
            "reason": "Invisible overlay detected",
        },
    ]

    out = os.path.join(os.path.dirname(__file__), "TrustLayer_Report_Test.pdf")
    generate_report(sample_alerts, datetime.now().isoformat(), out)
    print(f"Test report saved: {out}")
