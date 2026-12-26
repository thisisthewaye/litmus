from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas

def _wrap_line(text: str, width: int = 92) -> list[str]:
    words = text.split()
    if not words:
        return [""]
    lines: list[str] = []
    cur = words[0]
    for w in words[1:]:
        if len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    lines.append(cur)
    return lines

def _integrity_band(score: int, incomplete: bool = False) -> str:
    if score <= 30:
        return "Critical"
    if score <= 60:
        return "Elevated Risk"
    if score <= 85:
        return "Watch"
    return "Unverified" if incomplete else "Sound"

def render_pdf_report(bundle: dict) -> bytes:
    buf = BytesIO()
    pdf = canvas.Canvas(buf, pagesize=A4)
    _, page_h = A4
    margin = 18 * mm
    y = page_h - margin

    def write(line: str, font: str = "Helvetica", size: int = 10, gap: float = 14) -> None:
        nonlocal y
        if y < margin + 20:
            pdf.showPage()
            y = page_h - margin
        pdf.setFont(font, size)
        pdf.drawString(margin, y, line)
        y -= gap

    verdict = bundle.get("verdict") or {}
    write("litmus — Wallet Audit Report", "Helvetica-Bold", 16, 22)
    write(f"Generated (UTC): {bundle.get('generated_at_utc', 'n/a')}", "Helvetica", 9, 13)
    write(f"Rules version: {bundle.get('rules_version', 'n/a')}", "Helvetica", 9, 13)
    write(
        f"Integrity ({str(bundle.get('hash_algorithm', 'sha256')).upper()}): "
        f"{bundle.get('integrity_digest', 'n/a')}",
        "Helvetica",
        8,
        18,
    )

    write(
        f"Scan status: {verdict.get('scan_status', 'n/a')}",
        "Helvetica-Bold",
        11,
        16,
    )

    wallets = list(verdict.get("wallets") or [])
    if not wallets:
        if verdict.get("sender"):
            wallets.append(verdict["sender"])
        wallets.extend(verdict.get("recipients") or [])

    for w in wallets:
        write("-" * 92, "Courier", 8, 11)
        chain = str(w.get("chain", "")).upper()
        write(
            f"{chain}  |  Integrity Score: {w.get('score', 100)}/100 ({_integrity_band(int(w.get('score', 100)), bool(w.get('incomplete')))} )",
            "Helvetica-Bold",
            10,
            14,
        )
        write(f"Address: {w.get('address', '')}", "Courier", 8.5, 13)
        if "takeover_indicators" in w or "illicit_flow_indicators" in w:
            takeover = "Detected" if w.get("takeover_indicators") else "None Observed"
            illicit = "Detected" if w.get("illicit_flow_indicators") else "None Observed"
            write(f"Takeover Indicators: {takeover}   |   Illicit-Flow Indicators: {illicit}", "Helvetica", 9.5, 13)

        findings = w.get("findings") or []
        if findings:
            for f in findings:
                for chunk in _wrap_line(f"- {f.get('evidence', '')}", 88):
                    write(chunk, "Helvetica", 9.5, 12.5)
        else:
            write("- No compromise or laundering flags triggered in checked sources.", "Helvetica", 9.5, 12.5)

        sources = w.get("sources_checked") or []
        if sources:
            for chunk in _wrap_line("Checked: " + ", ".join(sources), 90):
                write(chunk, "Helvetica-Oblique", 8.5, 12)
        y -= 4

    warnings = verdict.get("warnings") or []
    if warnings:
        write("-" * 92, "Courier", 8, 11)
        write("Source Notes", "Helvetica-Bold", 10, 14)
        for note in warnings:
            for chunk in _wrap_line(f"- {note}", 88):
                write(chunk, "Helvetica", 9, 12)

    pdf.save()
    return buf.getvalue()
