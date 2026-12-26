HOME_HTML = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>litmus — Wallet Check</title>
  <style>
    :root {
      --bg: #f6f7f9;
      --card: #ffffff;
      --text: #111827;
      --muted: #6b7280;
      --border: #e5e7eb;
      --ok-bg: #ecfdf5;
      --ok-fg: #065f46;
      --warn-bg: #fffbeb;
      --warn-fg: #92400e;
      --bad-bg: #fef2f2;
      --bad-fg: #991b1b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
    }
    .wrap { max-width: 760px; margin: 2.25rem auto; padding: 0 1rem 3rem; }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 1.25rem;
    }
    h1 { margin: 0; font-size: 1.5rem; }
    .sub { margin: 0.15rem 0 0; color: var(--muted); font-size: 0.9rem; }
    nav a {
      color: var(--text);
      text-decoration: none;
      font-size: 0.85rem;
      padding: 0.35rem 0.65rem;
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--card);
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 1.25rem;
      margin-bottom: 1rem;
    }
    textarea {
      width: 100%;
      padding: 0.75rem;
      border: 1px solid #d1d5db;
      border-radius: 10px;
      font-size: 0.92rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      margin: 0.45rem 0 0.75rem;
    }
    .file-row {
      display: flex;
      align-items: center;
      gap: 0.6rem;
      flex-wrap: wrap;
      font-size: 0.85rem;
      color: var(--muted);
      margin-bottom: 0.95rem;
    }
    .row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
    }
    button {
      border: 0;
      border-radius: 10px;
      padding: 0.65rem 1.2rem;
      font-size: 0.92rem;
      font-weight: 600;
      cursor: pointer;
    }
    .primary { background: #111827; color: #ffffff; }
    .secondary { background: #f3f4f6; color: var(--text); border: 1px solid var(--border); }
    button:disabled { opacity: 0.55; cursor: wait; }
    .banner {
      border-radius: 12px;
      padding: 0.95rem 1.1rem;
      margin-bottom: 0.9rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.75rem;
      flex-wrap: wrap;
    }
    .ok { background: var(--ok-bg); color: var(--ok-fg); }
    .warn { background: var(--warn-bg); color: var(--warn-fg); }
    .bad { background: var(--bad-bg); color: var(--bad-fg); }
    .pill {
      font-size: 0.78rem;
      font-weight: 600;
      padding: 0.22rem 0.6rem;
      border-radius: 999px;
      background: rgba(255, 255, 255, 0.8);
    }
    .wallet {
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 0.95rem 1rem;
      margin-bottom: 0.75rem;
    }
    .addr {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.84rem;
      color: var(--muted);
      word-break: break-all;
      margin: 0.25rem 0 0.45rem;
    }
    .tags { display: flex; gap: 0.45rem; flex-wrap: wrap; margin-bottom: 0.4rem; }
    .tag {
      font-size: 0.76rem;
      font-weight: 600;
      padding: 0.18rem 0.55rem;
      border-radius: 6px;
    }
    ul { margin: 0.35rem 0 0; padding-left: 1.2rem; font-size: 0.87rem; }
    .hidden { display: none; }
    .hint { font-size: 0.82rem; color: var(--muted); }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>litmus</h1>
        <p class="sub">Checks live transaction history, compromise flags, and laundering exposure</p>
      </div>
      <nav><a href="/settings/llm">AI Settings</a></nav>
    </header>

    <div class="card">
      <label for="wallets"><strong>Paste 1 or more wallet addresses</strong> (one per line — public addresses only)</label>
      <textarea id="wallets" rows="4" placeholder="0x0000000000000000000000000000000000000001&#10;TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"></textarea>
      <div class="file-row">
        <label for="walletFile">Or attach a list (<code>.txt</code>, <code>.docx</code>, <code>.xlsx</code>, <code>.xls</code>, <code>.csv</code>):</label>
        <input id="walletFile" type="file" accept=".txt,.csv,.docx,.xlsx,.xls">
      </div>
      <div class="row">
        <span class="hint">Supports Ethereum/EVM, Bitcoin, XRP Ledger, Tron, and Solana automatically.</span>
        <button id="goBtn" class="primary" onclick="runCheck()">Check Wallets</button>
      </div>
    </div>

    <div id="errBox" class="banner bad hidden"></div>

    <div id="outCard" class="card hidden">
      <div class="row" style="margin-bottom:0.85rem;">
        <strong style="font-size:0.95rem;">Results</strong>
        <span id="scanBadge" class="pill" style="background:#f3f4f6;"></span>
      </div>
      <div id="walletList"></div>
      <div id="warnBox" class="hidden" style="margin-top:0.75rem;">
        <strong style="font-size:0.85rem;">Source notes</strong>
        <ul id="warnList"></ul>
      </div>
      <div class="row" style="margin-top:1rem;">
        <span id="digest" class="hint"></span>
        <button class="secondary" onclick="downloadJson()">Download Report</button>
      </div>
    </div>
  </div>

  <script>
    let latestReport = null;

    function integrityLabel(score, incomplete) {
      if (score <= 30) return "Critical";
      if (score <= 60) return "Elevated Risk";
      if (score <= 85) return "Watch";
      return incomplete ? "Unverified" : "Sound";
    }

    function cls(action) {
      if (action === "Block") return "bad";
      if (action === "Verify Out-of-Band") return "warn";
      return "ok";
    }

    function esc(v) {
      return String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    async function runCheck() {
      const addresses = document.getElementById("wallets").value
        .split(/[\r\n,;]+/)
        .map(s => s.trim())
        .filter(Boolean);
      const fileInput = document.getElementById("walletFile");
      const pickedFile = fileInput && fileInput.files ? fileInput.files[0] : null;
      const errBox = document.getElementById("errBox");
      const outCard = document.getElementById("outCard");
      const btn = document.getElementById("goBtn");

      errBox.classList.add("hidden");
      outCard.classList.add("hidden");
      if (!addresses.length && !pickedFile) {
        errBox.textContent = "Paste at least one wallet address or attach a file.";
        errBox.classList.remove("hidden");
        return;
      }

      btn.disabled = true;
      btn.textContent = "Checking live sources...";
      try {
        let res;
        if (pickedFile && !addresses.length) {
          const form = new FormData();
          form.append("file", pickedFile);
          res = await fetch("/check-file", { method: "POST", body: form });
        } else {
          res = await fetch("/check", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ addresses })
          });
        }
        const data = await res.json();
        if (!res.ok) {
          errBox.textContent = data.detail || "Check failed.";
          errBox.classList.remove("hidden");
          return;
        }
        latestReport = data;
        const v = data.verdict;
        document.getElementById("scanBadge").textContent =
          v.scan_status === "complete" ? "All live URLs checked" : "Partial live check";

        document.getElementById("walletList").innerHTML = v.wallets.map(w => {
          const items = w.findings.length
            ? "<ul>" + w.findings.map(f => "<li>" + esc(f.evidence) + "</li>").join("") + "</ul>"
            : "<div class='hint'>No compromise or laundering flags triggered in checked sources.</div>";
          const sources = (w.sources_checked || []).join(", ");
          return `
            <div class="wallet">
              <div class="row">
                <strong>${esc(w.chain.toUpperCase())}</strong>
                <span class="pill ${cls(w.action)}">Integrity Score: ${w.score}/100 (${integrityLabel(w.score, w.incomplete)})</span>
              </div>
              <div class="addr">${esc(w.address)}</div>
              <div class="tags">
                <span class="tag ${w.takeover_indicators ? "bad" : (w.incomplete ? "warn" : "ok")}">Takeover Indicators: ${w.takeover_indicators ? "Detected" : (w.incomplete ? "Unverified" : "None Observed")}</span>
                <span class="tag ${w.illicit_flow_indicators ? "bad" : (w.incomplete ? "warn" : "ok")}">Illicit-Flow Indicators: ${w.illicit_flow_indicators ? "Detected" : (w.incomplete ? "Unverified" : "None Observed")}</span>
              </div>
              ${items}
              <div class="hint" style="margin-top:0.45rem;">Checked: ${esc(sources)}</div>
            </div>
          `;
        }).join("");

        const warnBox = document.getElementById("warnBox");
        const warnList = document.getElementById("warnList");
        if (v.warnings.length) {
          warnList.innerHTML = v.warnings.map(x => "<li>" + esc(x) + "</li>").join("");
          warnBox.classList.remove("hidden");
        } else {
          warnBox.classList.add("hidden");
        }

        document.getElementById("digest").textContent =
          `${data.hash_algorithm.toUpperCase()}: ${data.integrity_digest.slice(0, 20)}...`;
        outCard.classList.remove("hidden");
      } catch (e) {
        errBox.textContent = "Could not reach the local litmus server.";
        errBox.classList.remove("hidden");
      } finally {
        btn.disabled = false;
        btn.textContent = "Check Wallets";
      }
    }

    async function downloadJson() {
      if (!latestReport) return;
      const res = await fetch("/report-pdf", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(latestReport)
      });
      if (!res.ok) return;
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "litmus-check-report.pdf";
      a.click();
      URL.revokeObjectURL(url);
    }
  </script>
</body>
</html>
"""


