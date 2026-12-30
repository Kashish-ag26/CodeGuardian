"""PDF security report generation using ReportLab.

All untrusted source snippets and descriptions are secret-redacted and XML-escaped before being
passed into ReportLab Flowables so crafted code strings can never corrupt or inject report markup.
"""
from __future__ import annotations

import io
from collections import Counter
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.models import Finding, Scan
from app.scanners.base import SEVERITY_RANK
from app.services.scoring import score_status
from app.utils.redaction import redact_text

# Brand & severity palette
DARK_BG = colors.HexColor("#0D1117")
EMERALD = colors.HexColor("#059669")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748B")
BORDER = colors.HexColor("#CBD5E1")
SURFACE = colors.HexColor("#F1F5F9")
CODE_BG = colors.HexColor("#0F172A")
CODE_FG = colors.HexColor("#E2E8F0")

SEV_COLORS = {
    "CRITICAL": colors.HexColor("#DC2626"),
    "HIGH": colors.HexColor("#EA580C"),
    "MEDIUM": colors.HexColor("#CA8A04"),
    "LOW": colors.HexColor("#2563EB"),
    "INFO": colors.HexColor("#64748B"),
}

CATEGORY_RECOMMENDATIONS: dict[str, str] = {
    "Injection": "Use parameterized SQL queries, avoid shell=True/dynamic exec(), and validate all external inputs against strict allow-lists.",
    "Cross-Site Scripting": "Escape untrusted output in HTML responses, rely on auto-escaping templates, and deploy a restrictive Content Security Policy (CSP).",
    "Secrets": "Remove hardcoded credentials from source control, load them from environment variables or a secret manager, and immediately rotate any exposed keys.",
    "Vulnerable Dependencies": "Upgrade flagged packages to the patched versions identified by pip-audit, pin dependencies with hashes, and enable automated dependency alerts.",
    "Path Traversal": "Canonicalize user-supplied paths with Path.resolve(), confine them strictly within an allowed root directory, and reject symlinks.",
    "Insecure Deserialization": "Replace pickle/marshal/unsafe yaml.load with safe data formats such as JSON or yaml.safe_load with schema validation.",
    "Cryptographic Failures": "Replace MD5/SHA-1 with SHA-256+ for integrity, use scrypt/Argon2/bcrypt for passwords, and use the secrets module for tokens.",
    "Insecure Transport": "Always keep TLS certificate verification enabled (verify=True) and enforce HTTPS with modern TLS versions.",
    "Security Misconfiguration": "Disable debug modes in production, bind services to explicit interfaces, and enforce hardened default security settings.",
    "Insecure File Handling": "Replace tempfile.mktemp() with mkstemp() or NamedTemporaryFile() and set restrictive file permissions (0600/0700).",
}


def _safe(text: str | None, max_len: int = 4000) -> str:
    cleaned = redact_text(str(text or "")) or ""
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "\n... [truncated]"
    return escape(cleaned).replace("\n", "<br/>")


def _safe_code(text: str | None, max_lines: int = 40) -> str:
    cleaned = redact_text(str(text or "")) or ""
    lines = cleaned.splitlines()
    if len(lines) > max_lines:
        lines = lines[:max_lines] + ["... [truncated]"]
    wrapped: list[str] = []
    for ln in lines:
        while len(ln) > 95:
            wrapped.append(ln[:95])
            ln = "  " + ln[95:]
        wrapped.append(ln)
    return "\n".join(wrapped) if wrapped else "(no snippet)"


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "brand": ParagraphStyle("brand", parent=base["Title"], fontName="Helvetica-Bold", fontSize=24, textColor=DARK_BG, spaceAfter=4, alignment=0),
        "subtitle": ParagraphStyle("subtitle", parent=base["Normal"], fontSize=11, textColor=MUTED, spaceAfter=14),
        "h1": ParagraphStyle("h1", parent=base["Heading1"], fontName="Helvetica-Bold", fontSize=14, textColor=DARK_BG, spaceBefore=14, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontName="Helvetica-Bold", fontSize=11, textColor=SLATE, spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("body", parent=base["Normal"], fontSize=9.5, leading=13, textColor=SLATE, spaceAfter=4),
        "small": ParagraphStyle("small", parent=base["Normal"], fontSize=8, leading=11, textColor=MUTED, spaceAfter=3),
        "score": ParagraphStyle("score", parent=base["Title"], fontName="Helvetica-Bold", fontSize=32, textColor=EMERALD, spaceAfter=2, alignment=1),
        "code": ParagraphStyle("code", fontName="Courier", fontSize=7.2, leading=9.5, textColor=CODE_FG, backColor=CODE_BG),
    }


def _meta_table(rows: list[tuple[str, str]], styles: dict[str, ParagraphStyle]) -> Table:
    data = [[Paragraph(f"<b>{escape(k)}</b>", styles["small"]), Paragraph(v, styles["body"])] for k, v in rows]
    tbl = Table(data, colWidths=[1.9 * inch, 5.1 * inch])
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), SURFACE),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return tbl


def generate_scan_pdf(scan: Scan, findings: list[Finding]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.7 * inch,
        bottomMargin=0.7 * inch,
        title=f"CodeGuardian Security Report - {scan.project_name}",
        author="CodeGuardian",
    )
    st = _styles()
    story = []

    ordered = sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file_path, f.line_start or 0),
    )

    # Header / Cover Banner
    story.append(Paragraph("CodeGuardian", st["brand"]))
    story.append(Paragraph("Application Security Analysis Report — Secure Your Code. Detect Before You Deploy.", st["subtitle"]))
    story.append(HRFlowable(width="100%", thickness=2, color=EMERALD, spaceAfter=12))

    # 1. Project Information
    story.append(Paragraph("1. Project Information", st["h1"]))
    proj_rows = [
        ("Project Name", _safe(scan.project_name, 200)),
        ("Source Type", _safe(scan.scan_type.upper(), 40)),
        ("Repository URL", _safe(scan.repository_url, 300) if scan.repository_url else "N/A (uploaded or pasted source)"),
        ("Branch", _safe(scan.branch, 120) if scan.branch else "N/A"),
        ("Files Indexed", str(scan.file_count or 0)),
        ("Languages Detected", _safe(", ".join(scan.languages or []) or "None detected", 200)),
    ]
    story.append(_meta_table(proj_rows, st))

    # 2. Scan Information
    story.append(Paragraph("2. Scan Information", st["h1"]))
    scan_rows = [
        ("Scan ID", _safe(scan.id, 64)),
        ("Status", _safe(scan.status, 32)),
        ("Started At (UTC)", scan.started_at.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.started_at else "N/A"),
        ("Completed At (UTC)", scan.completed_at.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.completed_at else "N/A"),
        ("Duration", f"{scan.duration_seconds:.2f} s" if scan.duration_seconds is not None else "N/A"),
    ]
    story.append(_meta_table(scan_rows, st))

    if scan.scanner_summary:
        story.append(Spacer(1, 6))
        sdata = [[Paragraph("<b>Scanner</b>", st["small"]), Paragraph("<b>Status</b>", st["small"]),
                  Paragraph("<b>Findings</b>", st["small"]), Paragraph("<b>Notes</b>", st["small"])]]
        for name, info in scan.scanner_summary.items():
            sdata.append([
                Paragraph(escape(str(name)), st["small"]),
                Paragraph(escape(str(info.get("status", ""))), st["small"]),
                Paragraph(str(info.get("findings", 0)), st["small"]),
                Paragraph(_safe(info.get("message", ""), 300), st["small"]),
            ])
        stbl = Table(sdata, colWidths=[1.1 * inch, 1.0 * inch, 0.7 * inch, 4.2 * inch])
        stbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SURFACE),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(stbl)

    # 3. Security Score
    story.append(Paragraph("3. Security Score", st["h1"]))
    score_val = scan.security_score if scan.security_score is not None else 0
    rating = score_status(scan.security_score)
    score_color = EMERALD if score_val >= 80 else colors.HexColor("#CA8A04") if score_val >= 50 else colors.HexColor("#DC2626")
    score_style = ParagraphStyle("score_dyn", parent=st["score"], textColor=score_color)
    score_box = Table(
        [[
            Paragraph(f"{score_val}/100", score_style),
            Paragraph(
                f"<b>Status: {escape(rating)}</b><br/>"
                "Heuristic project-level score calculated as max(0, 100 - deductions), where "
                "Critical = -25, High = -15, Medium = -7, Low = -3, Info = -0.<br/>"
                "<i>Disclaimer: This is a simplified heuristic, not an industry security certification. "
                "A score of 100 does not guarantee that the software is free of vulnerabilities.</i>",
                st["body"],
            ),
        ]],
        colWidths=[1.9 * inch, 5.1 * inch],
    )
    score_box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
        ("BOX", (0, 0), (-1, -1), 1, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
    ]))
    story.append(score_box)

    # 4. Executive Summary
    story.append(Paragraph("4. Executive Summary", st["h1"]))
    ai_count = sum(1 for f in ordered if f.ai_status == "COMPLETED" and f.ai_analysis)
    file_counts = Counter(f.file_path for f in ordered)
    cat_counts = Counter(f.category for f in ordered)
    exec_text = (
        f"CodeGuardian identified <b>{len(ordered)}</b> unique security finding(s) across "
        f"<b>{len(file_counts)}</b> affected file(s): "
        f"<b>{scan.critical_count}</b> Critical, <b>{scan.high_count}</b> High, "
        f"<b>{scan.medium_count}</b> Medium, <b>{scan.low_count}</b> Low, and "
        f"<b>{scan.info_count}</b> Informational. "
        f"Gemini AI explanations are attached to <b>{ai_count}</b> finding(s). "
        "All detected credential values are redacted throughout this report."
    )
    story.append(Paragraph(exec_text, st["body"]))

    if file_counts:
        top_files = ", ".join(f"{escape(fp)} ({cnt})" for fp, cnt in file_counts.most_common(5))
        story.append(Paragraph(f"<b>Most Affected Files:</b> {top_files}", st["body"]))
    if cat_counts:
        top_cats = ", ".join(f"{escape(c)} ({cnt})" for c, cnt in cat_counts.most_common(5))
        story.append(Paragraph(f"<b>Top Categories:</b> {top_cats}", st["body"]))

    # 5. Vulnerability Severity Distribution
    story.append(Paragraph("5. Vulnerability Severity Distribution", st["h1"]))
    total = max(1, len(ordered))
    dist_rows = [[
        Paragraph("<b>Severity</b>", st["small"]),
        Paragraph("<b>Count</b>", st["small"]),
        Paragraph("<b>Share</b>", st["small"]),
        Paragraph("<b>Deduction Impact</b>", st["small"]),
    ]]
    weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 7, "LOW": 3, "INFO": 0}
    sev_counts = [
        ("CRITICAL", scan.critical_count),
        ("HIGH", scan.high_count),
        ("MEDIUM", scan.medium_count),
        ("LOW", scan.low_count),
        ("INFO", scan.info_count),
    ]
    for sev, cnt in sev_counts:
        pct = (cnt / total * 100) if ordered else 0.0
        dist_rows.append([
            Paragraph(f"<font color='{SEV_COLORS[sev].hexval()}'><b>{sev}</b></font>", st["small"]),
            Paragraph(str(cnt), st["small"]),
            Paragraph(f"{pct:.1f}%", st["small"]),
            Paragraph(f"-{cnt * weights[sev]} pts", st["small"]),
        ])
    dtbl = Table(dist_rows, colWidths=[1.6 * inch, 1.0 * inch, 1.2 * inch, 3.2 * inch])
    dtbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SURFACE),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(dtbl)

    # Sections 6–9: Detailed Findings (with snippets, AI explanations, fixes)
    story.append(PageBreak())
    story.append(Paragraph("6. Detailed Vulnerability Findings, Snippets, AI Analysis &amp; Fixes", st["h1"]))
    story.append(Paragraph(
        "Each entry separates deterministic scanner evidence (Sections 6 &amp; 7) from optional "
        "Gemini AI-generated explanations and suggested remediations (Sections 8 &amp; 9).",
        st["small"],
    ))

    if not ordered:
        story.append(Paragraph("No security vulnerabilities were detected by the executed scanners.", st["body"]))
    else:
        for idx, f in enumerate(ordered, start=1):
            sev_hex = SEV_COLORS.get(f.severity, MUTED).hexval()
            story.append(Spacer(1, 8))
            story.append(HRFlowable(width="100%", thickness=0.75, color=BORDER, spaceAfter=4))
            story.append(Paragraph(
                f"#{idx} &nbsp; <font color='{sev_hex}'>[{escape(f.severity)}]</font> &nbsp; {escape(f.title)}",
                st["h2"],
            ))
            loc = f"{f.file_path}" + (f":{f.line_start}" if f.line_start else "") + (
                f"-{f.line_end}" if f.line_end and f.line_end != f.line_start else ""
            )
            story.append(_meta_table([
                ("Location", _safe(loc, 300)),
                ("Scanner / Rule", f"{_safe(f.scanner, 40)} &nbsp;|&nbsp; {_safe(f.rule_id, 180)}"),
                ("Category / CWE / OWASP", f"{_safe(f.category, 80)} &nbsp;|&nbsp; {_safe(f.cwe or 'N/A', 40)} &nbsp;|&nbsp; {_safe(f.owasp or 'N/A', 80)}"),
                ("Confidence / Status", f"{_safe(f.confidence or 'N/A', 20)} &nbsp;|&nbsp; {_safe(f.status, 30)}"),
                ("Scanner Description", _safe(f.description, 1500)),
            ], st))

            if f.code_snippet:
                story.append(Paragraph("<b>7. Vulnerable Code Snippet (redacted)</b>", st["small"]))
                code_box = Table([[Preformatted(_safe_code(f.code_snippet), st["code"])]], colWidths=[7.0 * inch])
                code_box.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]))
                story.append(code_box)

            if f.ai_status == "COMPLETED" and isinstance(f.ai_analysis, dict):
                ai = f.ai_analysis
                story.append(Paragraph(
                    f"<b>8. AI Security Explanation</b> <i>(model: {escape(f.ai_model or 'Gemini')} — AI-generated, not verified execution)</i>",
                    st["small"],
                ))
                story.append(Paragraph(f"<b>Summary:</b> {_safe(ai.get('summary'), 1200)}", st["body"]))
                story.append(Paragraph(f"<b>Root Cause:</b> {_safe(ai.get('root_cause'), 1200)}", st["body"]))
                story.append(Paragraph(f"<b>Potential Impact:</b> {_safe(ai.get('potential_impact'), 1000)}", st["body"]))
                if ai.get("severity_reasoning"):
                    story.append(Paragraph(f"<b>Severity Reasoning:</b> {_safe(ai.get('severity_reasoning'), 800)}", st["body"]))
            else:
                story.append(Paragraph(
                    "<i>8. AI Security Explanation: Not generated for this finding. Run AI analysis in the CodeGuardian UI if GEMINI_API_KEY is configured.</i>",
                    st["small"],
                ))

            fix = f.suggested_fix if isinstance(f.suggested_fix, dict) else (f.ai_analysis if isinstance(f.ai_analysis, dict) else None)
            if fix and (fix.get("remediation") or fix.get("fixed_code")):
                story.append(Paragraph("<b>9. Recommended Fix (suggested replacement — review before applying)</b>", st["small"]))
                if fix.get("remediation"):
                    story.append(Paragraph(_safe(fix.get("remediation"), 1200), st["body"]))
                if fix.get("fixed_code"):
                    fbox = Table([[Preformatted(_safe_code(fix.get("fixed_code")), st["code"])]], colWidths=[7.0 * inch])
                    fbox.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
                        ("LINEBEFORE", (0, 0), (0, -1), 3, EMERALD),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                        ("TOPPADDING", (0, 0), (-1, -1), 6),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                    ]))
                    story.append(fbox)

    # 10. Security Recommendations
    story.append(Spacer(1, 12))
    story.append(Paragraph("10. Security Recommendations", st["h1"]))
    recs = []
    for cat, _ in cat_counts.most_common():
        rec = CATEGORY_RECOMMENDATIONS.get(cat)
        if rec:
            recs.append((cat, rec))
    if not recs:
        story.append(Paragraph(
            "Continue integrating SAST, secret detection, and dependency auditing into CI/CD pipelines, "
            "and perform periodic manual security reviews.",
            st["body"],
        ))
    else:
        for cat, rec in recs:
            story.append(Paragraph(f"• <b>{escape(cat)}:</b> {escape(rec)}", st["body"]))

    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "<i>Generated by CodeGuardian MVP. Scanner results reflect point-in-time static analysis; "
        "AI explanations are advisory and should be validated by an engineer before deployment.</i>",
        st["small"],
    ))

    def _footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(0.75 * inch, 0.42 * inch, f"CodeGuardian Security Report — {scan.project_name[:60]}")
        canvas.drawRightString(letter[0] - 0.75 * inch, 0.42 * inch, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()
