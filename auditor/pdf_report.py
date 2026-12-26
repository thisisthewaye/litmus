from collections import Counter
from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

def _integrity_band(score: int, incomplete: bool = False) -> str:
    if score <= 30:
        return "Critical"
    if score <= 60:
        return "Elevated Risk"
    if score <= 85:
        return "Watch"
    return "Unverified" if incomplete else "Sound"

def _band_color(band: str) -> colors.Color:
    if band == "Critical":
        return colors.HexColor("#991b1b")
    if band == "Elevated Risk":
        return colors.HexColor("#b45309")
    if band == "Watch":
        return colors.HexColor("#a16207")
    if band == "Unverified":
        return colors.HexColor("#4b5563")
    return colors.HexColor("#065f46")

def _esc(value: object) -> str:
    return (
        str(value if value is not None else "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

def _extract_wallets(verdict: dict) -> list[dict]:
    wallets = list(verdict.get("wallets") or [])
    if not wallets:
        if verdict.get("sender"):
            wallets.append(verdict["sender"])
        wallets.extend(verdict.get("recipients") or [])
    return wallets

def _draw_footer(canvas, doc) -> None:
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#e5e7eb"))
    canvas.line(16 * mm, 13 * mm, A4[0] - 16 * mm, 13 * mm)
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#6b7280"))
    canvas.drawString(
        16 * mm,
        9 * mm,
        "litmus Wallet Integrity Report — Decision-support evidence only (no automated freeze executed)",
    )
    canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()

def render_pdf_report(bundle: dict) -> bytes:
    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title="litmus Wallet Integrity Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "LitmusTitle",
        parent=styles["Heading1"],
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#111827"),
        spaceAfter=4,
    )
    h2_style = ParagraphStyle(
        "LitmusH2",
        parent=styles["Heading2"],
        fontSize=11.5,
        leading=15,
        textColor=colors.HexColor("#111827"),
        spaceBefore=12,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "LitmusBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#1f2937"),
    )
    mono_style = ParagraphStyle(
        "LitmusMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.4,
        leading=9.5,
        wordWrap="CJK",
        textColor=colors.HexColor("#111827"),
    )
    muted_style = ParagraphStyle(
        "LitmusMuted",
        parent=styles["Normal"],
        fontSize=7.8,
        leading=10.5,
        textColor=colors.HexColor("#4b5563"),
    )

    verdict = bundle.get("verdict") or {}
    wallets = _extract_wallets(verdict)
    warnings = list(verdict.get("warnings") or [])
    algo = str(bundle.get("hash_algorithm", "sha256")).upper()
    digest = str(bundle.get("integrity_digest", "n/a"))
    generated = str(bundle.get("generated_at_utc", "n/a"))
    rules_version = str(bundle.get("rules_version", "n/a"))
    scan_status = str(verdict.get("scan_status", "n/a"))

    enriched = []
    band_counts: Counter[str] = Counter()
    chain_counts: Counter[str] = Counter()
    rule_counts: Counter[str] = Counter()
    takeover_hits = 0
    illicit_hits = 0
    total_txs = 0

    for w in wallets:
        score = int(w.get("score", 100))
        incomplete = bool(w.get("incomplete"))
        band = _integrity_band(score, incomplete)
        band_counts[band] += 1
        chain_counts[str(w.get("chain", "unknown")).upper()] += 1
        total_txs += int(w.get("tx_scanned", 0))
        if w.get("takeover_indicators"):
            takeover_hits += 1
        if w.get("illicit_flow_indicators"):
            illicit_hits += 1
        for f in w.get("findings") or []:
            rule_counts[str(f.get("code", "RULE"))] += 1
        enriched.append((w, score, incomplete, band))

    avg_score = round(sum(item[1] for item in enriched) / len(enriched), 1) if enriched else 0.0

    story = [
        Paragraph("litmus — Wallet Integrity &amp; Due-Diligence Report", title_style),
        Paragraph(
            "Structured evidentiary snapshot generated from local threat-intelligence databases "
            "and live blockchain checks. Intended for human compliance review.",
            muted_style,
        ),
        Spacer(1, 6),
        HRFlowable(width="100%", thickness=1, color=colors.HexColor("#111827")),
        Spacer(1, 8),
    ]

    meta_table = Table(
        [
            [Paragraph("<b>Generated (UTC)</b>", body_style), Paragraph(_esc(generated), body_style)],
            [Paragraph("<b>Rules Version</b>", body_style), Paragraph(_esc(rules_version), body_style)],
            [Paragraph("<b>Scan Completeness</b>", body_style), Paragraph(_esc(scan_status), body_style)],
            [Paragraph(f"<b>Integrity ({_esc(algo)})</b>", body_style), Paragraph(_esc(digest), mono_style)],
        ],
        colWidths=[42 * mm, 136 * mm],
    )
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f4f6")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d1d5db")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(meta_table)

    story.append(Paragraph("1. Executive Summary", h2_style))
    kpi_table = Table(
        [
            [
                Paragraph("<b>Wallets Screened</b>", body_style),
                Paragraph("<b>Mean Integrity Score</b>", body_style),
                Paragraph("<b>Takeover Indicators</b>", body_style),
                Paragraph("<b>Illicit-Flow Indicators</b>", body_style),
                Paragraph("<b>Live Txs Inspected</b>", body_style),
            ],
            [
                Paragraph(str(len(wallets)), body_style),
                Paragraph(f"{avg_score} / 100", body_style),
                Paragraph(f"{takeover_hits} wallet(s)", body_style),
                Paragraph(f"{illicit_hits} wallet(s)", body_style),
                Paragraph(str(total_txs), body_style),
            ],
        ],
        colWidths=[34 * mm, 38 * mm, 35 * mm, 38 * mm, 33 * mm],
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f9fafb")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d1d5db")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(kpi_table)
    story.append(Spacer(1, 6))

    band_rows = [[Paragraph("<b>Integrity Band</b>", body_style), Paragraph("<b>Score Range</b>", body_style), Paragraph("<b>Wallets</b>", body_style)]]
    for label, rng in [
        ("Critical", "0–30"),
        ("Elevated Risk", "31–60"),
        ("Watch", "61–85"),
        ("Sound", "86–100 (complete)"),
        ("Unverified", "86–100 (partial source error)"),
    ]:
        band_rows.append([Paragraph(label, body_style), Paragraph(rng, body_style), Paragraph(str(band_counts[label]), body_style)])
    band_table = Table(band_rows, colWidths=[55 * mm, 75 * mm, 48 * mm])
    band_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e5e7eb")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d1d5db")),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    story.append(band_table)
    story.append(Spacer(1, 5))

    chain_summary = ", ".join(f"{k}: {v}" for k, v in sorted(chain_counts.items())) or "None"
    top_rules = ", ".join(f"{k} ({v})" for k, v in rule_counts.most_common(6)) or "None triggered"
    story.append(Paragraph(f"<b>Networks covered:</b> {_esc(chain_summary)}", body_style))
    story.append(Paragraph(f"<b>Most frequent triggered indicators:</b> {_esc(top_rules)}", body_style))

    story.append(Paragraph("2. Wallet Overview Matrix", h2_style))
    overview_rows = [
        [
            Paragraph("<b>#</b>", body_style),
            Paragraph("<b>Chain</b>", body_style),
            Paragraph("<b>Address</b>", body_style),
            Paragraph("<b>Score / Band</b>", body_style),
            Paragraph("<b>Takeover</b>", body_style),
            Paragraph("<b>Illicit-Flow</b>", body_style),
        ]
    ]
    for idx, (w, score, incomplete, band) in enumerate(enriched, start=1):
        takeover_txt = "Detected" if w.get("takeover_indicators") else ("Unverified" if incomplete else "None")
        illicit_txt = "Detected" if w.get("illicit_flow_indicators") else ("Unverified" if incomplete else "None")
        overview_rows.append(
            [
                Paragraph(str(idx), body_style),
                Paragraph(_esc(str(w.get("chain", "")).upper()), body_style),
                Paragraph(_esc(w.get("address", "")), mono_style),
                Paragraph(f"<b>{score}/100</b><br/>{_esc(band)}", body_style),
                Paragraph(takeover_txt, body_style),
                Paragraph(illicit_txt, body_style),
            ]
        )
    overview_table = Table(
        overview_rows,
        colWidths=[8 * mm, 16 * mm, 76 * mm, 30 * mm, 24 * mm, 24 * mm],
        repeatRows=1,
    )
    overview_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#111827")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d1d5db")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ]
        )
    )
    story.append(overview_table)

    story.append(PageBreak())
    story.append(Paragraph("3. Detailed Evidence by Wallet", h2_style))
    for idx, (w, score, incomplete, band) in enumerate(enriched, start=1):
        chain = str(w.get("chain", "")).upper()
        header = Paragraph(
            f"<b>Wallet #{idx} · {_esc(chain)} · Integrity Score: {score}/100 ({_esc(band)})</b>",
            ParagraphStyle(
                f"WHead{idx}",
                parent=body_style,
                textColor=_band_color(band),
                fontSize=9.2,
                spaceBefore=6,
                spaceAfter=2,
            ),
        )
        story.append(header)
        story.append(Paragraph(f"Address: {_esc(w.get('address', ''))}", mono_style))
        story.append(
            Paragraph(
                f"Live transactions inspected: {int(w.get('tx_scanned', 0))}  |  "
                f"Sources queried: {_esc(', '.join(w.get('sources_checked') or ['local_db']))}",
                muted_style,
            )
        )
        findings = w.get("findings") or []
        if findings:
            for f in findings:
                code = _esc(f.get("code", "INDICATOR"))
                pts = f.get("points", 0)
                ev = _esc(f.get("evidence", ""))
                story.append(Paragraph(f"&bull; <b>{code}</b> (-{pts} pts): {ev}", body_style))
        else:
            note = (
                "No indicators observed in completed checks; one or more live endpoints were unavailable."
                if incomplete
                else "No risk indicators observed across configured threat feeds and live checks."
            )
            story.append(Paragraph(f"&bull; {_esc(note)}", body_style))
        story.append(Spacer(1, 4))
        story.append(HRFlowable(width="100%", thickness=0.4, color=colors.HexColor("#e5e7eb")))

    story.append(Paragraph("4. Methodology, Limitations &amp; Source Notes", h2_style))
    story.append(
        Paragraph(
            "Scores start at 100 and subtract deterministic rule weights for verified threat-intel "
            "matches and observed on-chain typologies (such as rapid outbound fan-out, peel chains, "
            "dust/poisoning transfers, token sweeps, or unexpected delegation bytecode). Indicator "
            "matches reflect observable data patterns and do not constitute a legal determination.",
            body_style,
        )
    )
    if warnings:
        story.append(Spacer(1, 4))
        for note in warnings:
            story.append(Paragraph(f"&bull; {_esc(note)}", muted_style))
    else:
        story.append(Spacer(1, 3))
        story.append(Paragraph("All configured data sources completed without error.", muted_style))

    story.append(Paragraph("5. Reviewer Disposition &amp; Record Retention Sign-Off", h2_style))
    signoff = Table(
        [
            [Paragraph("<b>Disposition</b>", body_style), Paragraph("[  ] Clear     [  ] Request Supporting Documents (RFI)     [  ] Escalate for STR / SAR Review", body_style)],
            [Paragraph("<b>Reviewer Name / ID</b>", body_style), Paragraph("", body_style)],
            [Paragraph("<b>Date (UTC) &amp; Signature</b>", body_style), Paragraph("", body_style)],
            [Paragraph("<b>Reviewer Rationale</b>", body_style), Paragraph("<br/><br/>", body_style)],
        ],
        colWidths=[44 * mm, 134 * mm],
    )
    signoff.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f4f6")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9ca3af")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(signoff)

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return buf.getvalue()
