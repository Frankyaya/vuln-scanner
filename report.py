"""
report.py
Generates a PDF vulnerability report from scan findings using ReportLab.
"""
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT


SEVERITY_COLORS = {
    "Critical": colors.HexColor("#C0392B"),
    "High":     colors.HexColor("#E67E22"),
    "Medium":   colors.HexColor("#F1C40F"),
    "Low":      colors.HexColor("#27AE60"),
    "Info":     colors.HexColor("#2980B9"),
}


def build_styles():
    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        fontSize=24,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1A1A2E"),
        alignment=TA_CENTER,
        spaceAfter=6
    ))
    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        fontSize=11,
        fontName="Helvetica",
        textColor=colors.HexColor("#555555"),
        alignment=TA_CENTER,
        spaceAfter=4
    ))
    styles.add(ParagraphStyle(
        name="SectionHeading",
        fontSize=14,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1A1A2E"),
        spaceBefore=16,
        spaceAfter=6
    ))
    styles.add(ParagraphStyle(
        name="FindingTitle",
        fontSize=11,
        fontName="Helvetica-Bold",
        textColor=colors.HexColor("#1A1A2E"),
        spaceBefore=10,
        spaceAfter=2
    ))
    styles.add(ParagraphStyle(
        name="FindingBody",
        fontSize=10,
        fontName="Helvetica",
        textColor=colors.HexColor("#333333"),
        spaceAfter=2,
        leading=14
    ))

    return styles


def build_cover_page(story, styles, data):
    story.append(Spacer(1, 1.2 * inch))

    story.append(Paragraph("Vulnerability Scan Report", styles["ReportTitle"]))
    story.append(Spacer(1, 0.1 * inch))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#1A1A2E")))
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph(f"Target Host: {data['host']}", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Target URL: {data['url']}", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Scan Date: {data['timestamp']}", styles["ReportSubtitle"]))
    story.append(Spacer(1, 0.4 * inch))

    # Summary table
    summary = data["summary"]
    summary_data = [
        ["Severity", "Count"],
        ["Critical", str(summary.get("Critical", 0))],
        ["High",     str(summary.get("High", 0))],
        ["Medium",   str(summary.get("Medium", 0))],
        ["Low",      str(summary.get("Low", 0))],
        ["Total",    str(len(data["findings"]))],
    ]

    table = Table(summary_data, colWidths=[2.5 * inch, 1.5 * inch])
    table.setStyle(TableStyle([
        ("BACKGROUND",   (0, 0), (-1, 0), colors.HexColor("#1A1A2E")),
        ("TEXTCOLOR",    (0, 0), (-1, 0), colors.white),
        ("FONTNAME",     (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",     (0, 0), (-1, -1), 11),
        ("ALIGN",        (0, 0), (-1, -1), "CENTER"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -2), [colors.HexColor("#F5F5F5"), colors.white]),
        ("BACKGROUND",   (0, -1), (-1, -1), colors.HexColor("#1A1A2E")),
        ("TEXTCOLOR",    (0, -1), (-1, -1), colors.white),
        ("FONTNAME",     (0, -1), (-1, -1), "Helvetica-Bold"),
        ("GRID",         (0, 0), (-1, -1), 0.5, colors.HexColor("#CCCCCC")),
        ("TOPPADDING",   (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 8),
    ]))

    story.append(table)
    story.append(Spacer(1, 0.3 * inch))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CCCCCC")))


def build_findings_table(story, styles, findings):
    story.append(Paragraph("Findings Summary", styles["SectionHeading"]))

    table_data = [["#", "Type", "Severity", "Detail"]]

    for i, f in enumerate(findings, 1):
        table_data.append([
            str(i),
            f.get("type", ""),
            f.get("severity", ""),
            Paragraph(f.get("detail", "")[:80], styles["FindingBody"])
        ])

    col_widths = [0.4 * inch, 1.8 * inch, 0.9 * inch, 3.6 * inch]
    table = Table(table_data, colWidths=col_widths, repeatRows=1)

    style = [
        ("BACKGROUND",    (0, 0), (-1, 0), colors.HexColor("#1A1A2E")),
        ("TEXTCOLOR",     (0, 0), (-1, 0), colors.white),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, -1), 9),
        ("ALIGN",         (0, 0), (-1, -1), "LEFT"),
        ("ALIGN",         (0, 0), (1, -1), "CENTER"),
        ("GRID",          (0, 0), (-1, -1), 0.4, colors.HexColor("#DDDDDD")),
        ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.HexColor("#F9F9F9"), colors.white]),
        ("TOPPADDING",    (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
    ]

    # Color the severity cells
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "Info")
        col = SEVERITY_COLORS.get(sev, colors.gray)
        style.append(("BACKGROUND", (2, i), (2, i), col))
        style.append(("TEXTCOLOR",  (2, i), (2, i), colors.white))
        style.append(("FONTNAME",   (2, i), (2, i), "Helvetica-Bold"))

    table.setStyle(TableStyle(style))
    story.append(table)


def build_finding_details(story, styles, findings):
    story.append(Spacer(1, 0.2 * inch))
    story.append(Paragraph("Detailed Findings", styles["SectionHeading"]))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#CCCCCC")))

    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "Info")
        sev_color = SEVERITY_COLORS.get(sev, colors.gray)

        story.append(Spacer(1, 0.15 * inch))

        # Finding header row
        header_data = [[f"Finding #{i}: {f.get('type', '')}", sev]]
        header_table = Table(header_data, colWidths=[5.2 * inch, 1.5 * inch])
        header_table.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (0, 0), colors.HexColor("#EEEEEE")),
            ("BACKGROUND",    (1, 0), (1, 0), sev_color),
            ("TEXTCOLOR",     (1, 0), (1, 0), colors.white),
            ("FONTNAME",      (0, 0), (-1, -1), "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, -1), 10),
            ("ALIGN",         (1, 0), (1, 0), "CENTER"),
            ("TOPPADDING",    (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ("LEFTPADDING",   (0, 0), (0, 0), 8),
        ]))
        story.append(header_table)

        # Detail and recommendation
        detail_data = [
            ["Detail",         Paragraph(f.get("detail", ""), styles["FindingBody"])],
            ["Recommendation", Paragraph(f.get("recommendation", "N/A"), styles["FindingBody"])],
        ]
        detail_table = Table(detail_data, colWidths=[1.5 * inch, 5.2 * inch])
        detail_table.setStyle(TableStyle([
            ("FONTNAME",      (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, -1), 9),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",    (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
            ("GRID",          (0, 0), (-1, -1), 0.4, colors.HexColor("#DDDDDD")),
            ("ROWBACKGROUNDS",(0, 0), (-1, -1), [colors.HexColor("#FAFAFA"), colors.white]),
        ]))
        story.append(detail_table)


def generate_report(data, output_path="vuln_report.pdf"):
    print(f"\n[*] Generating PDF report...")

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=0.75 * inch,
        leftMargin=0.75 * inch,
        topMargin=0.75 * inch,
        bottomMargin=0.75 * inch
    )

    styles = build_styles()
    story = []

    build_cover_page(story, styles, data)
    story.append(Spacer(1, 0.3 * inch))
    build_findings_table(story, styles, data["findings"])
    build_finding_details(story, styles, data["findings"])

    doc.build(story)
    print(f"  [+] Report saved to: {output_path}")
    return output_path


