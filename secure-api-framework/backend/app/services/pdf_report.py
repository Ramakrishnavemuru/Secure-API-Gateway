"""Generate a self-contained assessment PDF from persisted local test records."""
from collections import Counter
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from app.services.analytics import api_inventory

NAVY = colors.HexColor("#15243A")
BLUE = colors.HexColor("#2558B0")
MUTED = colors.HexColor("#526176")
LINE = colors.HexColor("#DCE4ED")
PALE = colors.HexColor("#F2F6FA")


def _safe(value):
    return escape(str(value if value is not None else "-"))


def generate_assessment(app, run, findings):
    results = sorted(run.results, key=lambda row: row.id)
    inventory = api_inventory(app)
    passed = sum(bool(row.passed) for row in results)
    failed = len(results) - passed
    severity = Counter(f.severity for f in findings)
    out = BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, leftMargin=20*mm, rightMargin=20*mm, topMargin=20*mm, bottomMargin=19*mm, title="Local API Security Assessment", author="Secure API Framework")
    width = A4[0] - 40*mm
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitleCustom", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=27, leading=32, textColor=NAVY, alignment=TA_LEFT, spaceAfter=16))
    styles.add(ParagraphStyle(name="SectionCustom", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=NAVY, spaceBefore=17, spaceAfter=8, keepWithNext=True))
    styles.add(ParagraphStyle(name="BodyCustom", parent=styles["BodyText"], fontSize=9, leading=13, textColor=NAVY, spaceAfter=7))
    styles.add(ParagraphStyle(name="SmallCustom", parent=styles["BodyText"], fontSize=7.4, leading=10, textColor=NAVY))
    styles.add(ParagraphStyle(name="HeaderCustom", parent=styles["BodyText"], fontName="Helvetica-Bold", fontSize=7.4, leading=10, textColor=colors.white))
    styles.add(ParagraphStyle(name="MutedCustom", parent=styles["BodyText"], fontSize=9, leading=13, textColor=MUTED))
    story = []

    def p(text, style="BodyCustom"):
        return Paragraph(_safe(text), styles[style])

    def section(title, text=None):
        story.append(Paragraph(_safe(title), styles["SectionCustom"]))
        if text is not None:
            story.append(p(text))

    def table(headers, rows, widths=None):
        if not rows:
            story.append(p("No stored data for this section.", "MutedCustom"))
            return
        cell = lambda value: Paragraph(_safe(value), styles["SmallCustom"])
        data = [[Paragraph(_safe(h), styles["HeaderCustom"]) for h in headers]] + [[cell(v) for v in row] for row in rows]
        t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
        t.setStyle(TableStyle([("BACKGROUND", (0,0),(-1,0), NAVY), ("TEXTCOLOR",(0,0),(-1,0),colors.white), ("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white, PALE]), ("GRID",(0,0),(-1,-1),0.35,LINE), ("VALIGN",(0,0),(-1,-1),"TOP"), ("LEFTPADDING",(0,0),(-1,-1),7), ("RIGHTPADDING",(0,0),(-1,-1),7), ("TOPPADDING",(0,0),(-1,-1),6), ("BOTTOMPADDING",(0,0),(-1,-1),6)]))
        story.append(t)
        story.append(Spacer(1, 6))

    def result_rows(prefix):
        return [(r.method or "", r.endpoint or "", r.expected_status, r.actual_status, "PASS" if r.passed else "FAIL") for r in results if (r.classification or "").startswith(prefix)]

    # Cover page
    story.append(Spacer(1, 45*mm))
    story.append(Paragraph("SECURE API FRAMEWORK", styles["MutedCustom"]))
    story.append(Spacer(1, 8*mm))
    story.append(Paragraph("Local API Security<br/>Assessment", styles["CoverTitleCustom"]))
    story.append(Paragraph("Synthetic training environment - authorized localhost assessment", styles["MutedCustom"]))
    story.append(Spacer(1, 27*mm))
    table(["Assessment metadata", "Value"], [("Run ID", run.id), ("Started", run.started_at.isoformat()), ("Status", run.status), ("Selected scenarios", run.selected_json), ("Tests", len(results)), ("Local observations", len(findings))], [width*0.34, width*0.66])
    story.append(Spacer(1, 11*mm))
    story.append(p("This document reports observed behavior in the project's intentionally vulnerable local lab and its secure comparison routes. It is not a claim about any external system.", "MutedCustom"))
    story.append(PageBreak())

    section("Executive summary")
    story.append(p(f"The stored run completed {len(results)} checks: {passed} matched the declared expectations and {failed} did not. {len(findings)} local lab observations were recorded. Findings are potential training observations unless a reviewer explicitly marks them manually verified."))
    table(["Measure", "Observed value"], [("Checks passed", passed), ("Checks failed", failed), ("Local observations", len(findings)), ("Manually verified", sum(f.manually_verified for f in findings)), ("Secure controls verified", sum(f.remediation_status == "secure_control_verified" for f in findings))], [width*0.65, width*0.35])

    section("Assessment scope")
    story.append(p("Scope was limited to the project's own localhost Flask lab on port 5001, fixed synthetic users, seeded resource identifiers, and the selected scenario keys. No external target was contacted."))
    section("API inventory")
    table(["Method", "Endpoint", "Access"], [(r["method"], r["path"], r["authentication"] + (" / " + ", ".join(r["roles"]) if r["roles"] else "")) for r in inventory], [width*0.13, width*0.59, width*0.28])

    section("Testing methodology")
    story.append(p("The engine authenticated synthetic fixtures, sent bounded HTTP requests to approved local paths, compared actual status codes and response fields with declared policies, and stored sanitized evidence. Secure and deliberately vulnerable variants used the same conceptual resources. The harmless rate test sent at most six requests per variant."))
    for heading, prefix in (("Authentication testing results", "API2"), ("Authorization testing results", "API5"), ("BOLA / IDOR findings", "API1"), ("Data exposure findings", "API3"), ("Rate-limit test findings", "API4")):
        section(heading)
        table(["Method", "Endpoint", "Expected", "Actual", "Result"], result_rows(prefix), [width*0.11, width*0.49, width*0.14, width*0.13, width*0.13])

    section("Evidence summary")
    table(["Category", "Endpoint", "Sanitized observation"], [(f.vulnerability_type or "Manual", f.endpoint or "", (f.summary or "")[:180]) for f in findings], [width*0.29, width*0.34, width*0.37])
    section("Severity distribution")
    table(["Severity", "Count"], [(name.title(), severity[name]) for name in ("high", "medium", "low", "information", "info") if severity[name]], [width*0.65, width*0.35])
    section("Recommended fixes")
    fixes = sorted({f.remediation for f in findings if f.remediation})
    for fix in fixes:
        story.append(p("- " + fix))
    if not fixes:
        story.append(p("No recommendations were recorded for this run.", "MutedCustom"))
    section("Remediation implementation")
    story.append(p("Secure comparison routes enforce object ownership, approved profile fields, admin role checks, JWT and session validation, token revocation, and a five-per-minute demonstration quota. The intentionally vulnerable lab routes remain available only in the explicitly enabled loopback process for learning."))
    section("Regression test outcomes")
    secure = [r for r in results if r.variant == "secure"]
    table(["Secure checks", "Passed", "Failed"], [(len(secure), sum(r.passed for r in secure), sum(not r.passed for r in secure))], [width*0.34, width*0.33, width*0.33])
    section("Final assessment summary")
    story.append(p(f"The local comparison produced {len(findings)} potential observations in the intentionally vulnerable lab. {sum(r.passed for r in secure)} of {len(secure)} secure-variant checks matched their expected protection. Any failed or missing secure checks require investigation before claiming remediation."))
    section("Testing limitations")
    story.append(p("This assessment uses synthetic fixtures, fixed local paths, one SQLite-backed lab, and bounded requests. It does not test production deployments, external services, distributed rate limits, unknown resources, or every possible authorization policy. Automated observations are not manually confirmed unless marked as such in the application."))

    def frame(canvas, document):
        canvas.saveState()
        page = canvas.getPageNumber()
        canvas.setStrokeColor(LINE)
        canvas.line(20*mm, 15*mm, A4[0]-20*mm, 15*mm)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MUTED)
        canvas.drawString(20*mm, 10.5*mm, "Secure API Framework | Synthetic local assessment")
        canvas.drawRightString(A4[0]-20*mm, 10.5*mm, f"Page {page}")
        if page > 1:
            canvas.setFillColor(BLUE)
            canvas.rect(20*mm, A4[1]-14*mm, 16*mm, 1.5*mm, fill=1, stroke=0)
        canvas.restoreState()

    doc.build(story, onFirstPage=frame, onLaterPages=frame)
    return out.getvalue()
