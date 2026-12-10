import os
import re
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable


class ApexPDFGenerator:
    def __init__(self, data, output_dir="reports_output"):
        self.data = data or {}
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

        self.subject = self.data.get('subject', 'No Subject')
        self.sender = self.data.get('sender') or self.data.get('from') or 'N/A'
        self.recipient = self.data.get('recipient') or self.data.get('to') or 'N/A'
        self.risk_score = self.data.get('risk_score', 10)
        self.severity = self.data.get('severity', 'LOW')
        self.simulation_context = self.data.get('simulation_context', 'STANDARD_TRIAGE')
        self.risk_reasons = self.data.get('risk_reasons', []) or []
        self.urls = self.data.get('urls', []) or []
        self.link_anomalies = self.data.get('link_anomalies', []) or []
        self.attachments = self.data.get('attachments', []) or []
        self.authentication = self.data.get('authentication', {}) or {}
        self.header_forensics = self.data.get('header_forensics', {}) or {}
        self.exchange_meta = self.data.get('exchange_meta') or self.header_forensics.get('exchange_meta') or {}

        if isinstance(self.sender, (list, tuple)):
            self.sender = ", ".join(str(s) for s in self.sender)
        if isinstance(self.recipient, (list, tuple)):
            self.recipient = ", ".join(str(r) for r in self.recipient)

        safe_subject = "".join([c if c.isalnum() else "_" for c in str(self.subject)])[:30]
        self.filename = os.path.join(self.output_dir, f"Apex_Forensic_Report_{safe_subject}.pdf")

    def _wrap_long_token(self, text):
        """Escapes text for ReportLab and adds soft line-break opportunities after '/' and '&'."""
        escaped = escape(str(text or ""))
        # Insert <br/> after every 48 chars in very long unbroken segments so ReportLab never squeezes cells
        chunks = []
        for part in re.split(r'([/&?=-])', escaped):
            if len(part) > 48:
                part = "<br/>".join(part[i:i + 48] for i in range(0, len(part), 48))
            chunks.append(part)
        joined = "".join(chunks)
        return joined.replace("/<br/>", "/<br/>").replace("&amp;", "&amp;<br/>")

    def build_pdf(self):
        doc = SimpleDocTemplate(
            self.filename,
            pagesize=letter,
            rightMargin=36, leftMargin=36,
            topMargin=36, bottomMargin=36
        )

        styles = getSampleStyleSheet()

        primary_color = colors.HexColor("#1A365D")
        accent_color = colors.HexColor("#3182CE")
        text_color = colors.HexColor("#2D3748")

        title_style = ParagraphStyle('DocTitle', parent=styles['Heading1'], fontSize=20, leading=24, textColor=primary_color, fontName='Helvetica-Bold')
        subtitle_style = ParagraphStyle('DocSubTitle', parent=styles['Normal'], fontSize=10, leading=13, textColor=colors.HexColor("#718096"), fontName='Helvetica')
        heading_style = ParagraphStyle('SectionHeading', parent=styles['Heading2'], fontSize=12, leading=16, textColor=primary_color, fontName='Helvetica-Bold', spaceBefore=8, spaceAfter=4)
        body_style = ParagraphStyle('BodyDark', parent=styles['Normal'], fontSize=9, leading=12.5, textColor=text_color, fontName='Helvetica')
        code_style = ParagraphStyle('CodeWrap', parent=styles['Normal'], fontSize=7, leading=9.5, textColor=text_color, fontName='Courier')

        elements = []

        # Header Title
        elements.append(Paragraph("APEX FORENSIC INVESTIGATION REPORT", title_style))
        elements.append(Paragraph("Automated Phishing Executive Examiner - Deep Forensic Engine v2.5", subtitle_style))
        elements.append(Spacer(1, 5))
        elements.append(HRFlowable(width="100%", thickness=2, color=accent_color, spaceBefore=3, spaceAfter=8))

        # Metadata Summary Table
        risk_color = colors.HexColor("#38A169") if self.risk_score < 40 else colors.HexColor("#DD6B20") if self.risk_score < 75 else colors.HexColor("#E53E3E")

        meta_data = [
            [Paragraph("<b>Subject:</b>", body_style), Paragraph(escape(str(self.subject)), body_style), Paragraph("<b>Risk Assessment:</b>", body_style)],
            [Paragraph("<b>Sender:</b>", body_style), Paragraph(escape(str(self.sender)), body_style), Paragraph(f"<b>{escape(str(self.severity))} ({self.risk_score}/100)</b>", ParagraphStyle('RiskText', parent=body_style, textColor=colors.white, fontName='Helvetica-Bold'))],
            [Paragraph("<b>Recipient:</b>", body_style), Paragraph(escape(str(self.recipient)), body_style), Paragraph(f"<b>Context:</b> {escape(str(self.simulation_context))}", ParagraphStyle('CtxText', parent=body_style, fontSize=7.5, leading=10))]
        ]

        meta_table = Table(meta_data, colWidths=[70, 310, 160])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor("#F7FAFC")),
            ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#EDF2F7")),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('BACKGROUND', (2, 1), (2, 1), risk_color),
            ('ALIGN', (2, 1), (2, 1), 'CENTER'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))

        elements.append(meta_table)
        elements.append(Spacer(1, 8))

        # Email Authentication & Header Forensics Section
        elements.append(Paragraph("Transport Authentication & Header Forensics", heading_style))
        spf = self.authentication.get('spf', 'HEADER_ABSENT')
        dkim = self.authentication.get('dkim', 'HEADER_ABSENT')
        dmarc = self.authentication.get('dmarc', 'HEADER_ABSENT')
        align_summary = (self.authentication.get('alignment') or {}).get('summary', 'N/A')

        auth_text = f"<b>SPF:</b> {escape(str(spf))} | <b>DKIM:</b> {escape(str(dkim))} | <b>DMARC:</b> {escape(str(dmarc))}"
        elements.append(Paragraph(auth_text, body_style))
        elements.append(Paragraph(f"<b>Alignment & Signing:</b> {escape(str(align_summary))}", body_style))

        reply_to = self.header_forensics.get('reply_to', 'N/A')
        return_path = self.header_forensics.get('return_path', 'N/A')
        hop_count = self.header_forensics.get('hop_count', 0)
        scl = self.exchange_meta.get('scl') or 'N/A'
        ct_id = self.exchange_meta.get('crosstenant_id') or 'N/A'

        elements.append(Paragraph(
            f"<b>Reply-To:</b> {escape(str(reply_to))} | <b>Return-Path:</b> {escape(str(return_path))} | <b>Received Hops:</b> {hop_count}",
            body_style
        ))
        elements.append(Paragraph(
            f"<b>Exchange Telemetry:</b> SCL={escape(str(scl))} | CrossTenant-ID={escape(str(ct_id))}",
            body_style
        ))

        for anomaly in (self.header_forensics.get('anomalies') or []):
            elements.append(Paragraph(f"• <b>Header Note:</b> {escape(str(anomaly))}", body_style))

        if self.risk_reasons:
            elements.append(Spacer(1, 4))
            elements.append(Paragraph("<b>Scoring Drivers:</b>", body_style))
            for reason in self.risk_reasons:
                elements.append(Paragraph(f"• {escape(str(reason))}", body_style))

        elements.append(Spacer(1, 8))

        # Extracted Defanged URLs Section (clean wrapping)
        elements.append(Paragraph("Extracted & Defanged Indicators of Compromise (URLs)", heading_style))
        if self.urls:
            url_rows = [["Domain & Link Target", "Defanged IOC"]]
            for item in self.urls[:10]:
                dom = item.get('domain') or 'unknown'
                orig_wrapped = self._wrap_long_token(item.get('original', ''))
                defanged_wrapped = self._wrap_long_token(item.get('defanged', ''))
                left_cell = Paragraph(f"<b>Domain:</b> {escape(dom)}<br/>{orig_wrapped}", code_style)
                right_cell = Paragraph(defanged_wrapped, code_style)
                url_rows.append([left_cell, right_cell])

            url_table = Table(url_rows, colWidths=[250, 290])
            url_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#EDF2F7")),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
                ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            elements.append(url_table)
        else:
            elements.append(Paragraph("No URLs detected in the analyzed message body.", body_style))

        for la in self.link_anomalies[:5]:
            elements.append(Paragraph(f"• <b>HTML Link Check:</b> {escape(str(la))}", body_style))

        elements.append(Spacer(1, 8))

        # Attachments Section
        elements.append(Paragraph("Attachment Forensic Analysis", heading_style))
        if self.attachments:
            att_rows = [["Filename", "SHA-256 Hash", "Executable?"]]
            for att in self.attachments:
                fname = att.get('filename', 'unknown')
                fhash = att.get('sha256', 'N/A')
                fexec = str(att.get('is_executable', False))
                att_rows.append([Paragraph(escape(fname), body_style), Paragraph(escape(fhash[:24] + "..."), code_style), Paragraph(escape(fexec), body_style)])

            att_table = Table(att_rows, colWidths=[160, 280, 100])
            att_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#EDF2F7")),
                ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
                ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                ('TOPPADDING', (0, 0), (-1, -1), 4),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ]))
            elements.append(att_table)
        else:
            elements.append(Paragraph("No attachments detected in the analyzed sample.", body_style))

        elements.append(Spacer(1, 8))

        # Context-Aware Strategic Recommendations
        elements.append(Paragraph("Strategic Recommendations & Remediation Playbook", heading_style))
        if self.simulation_context == "SIMULATION_OR_INTERNAL_TEST_INDICATOR":
            recs = [
                "<b>1. Validate Campaign Authorization:</b> Confirm with Security Awareness or People & Culture whether this message/link belongs to an approved internal phishing simulation before taking disruptive action.",
                "<b>2. Avoid Premature Blocks/Purges:</b> If confirmed as an authorized simulation or internal test, exclude approved simulation domains/headers from reactive SEG blocks or Exchange purges so awareness metrics stay intact.",
                "<b>3. Unapproved / External Escalation:</b> If not linked to an authorized awareness test, block external domains/URLs at the gateway, audit any credential/form submissions, and search/purge matching messages across Exchange Online."
            ]
        else:
            recs = [
                "<b>1. Gateway Block:</b> Add extracted external/suspicious URLs, domains, and file hashes to your Secure Email Gateway (SEG) and proxy blocklists.",
                "<b>2. Authentication & Spoofing Controls:</b> Verify SPF/DKIM/DMARC alignment (targeting DMARC reject policies) and alert on From/Reply-To/Return-Path domain mismatches.",
                "<b>3. Tenant Search & Purge:</b> Search Exchange Online / M365 Defender for matching sender/subject/URL indicators, purge confirmed malicious messages, and reset credentials for any impacted recipients."
            ]

        for rec in recs:
            elements.append(Paragraph(rec, body_style))
            elements.append(Spacer(1, 3))

        doc.build(elements)
        return self.filename
