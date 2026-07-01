/* =======================================================
   app.js
   -------
   Wires up the UI: tab switching, form handling, rendering
   the verdict stamp + evidence ledger, the case log table,
   and the benchmark view.

   KEY DIFFERENCE FROM THE STANDALONE VERSION:
   This file no longer contains any detection logic. Every
   analysis is delegated to the Flask backend (app.py) via
   fetch() calls to /api/analyze, /api/samples, /api/benchmark.
   Your Python engine (analyzer.py + red_flags.py) is now the
   ONLY place detection rules live — this file just displays
   whatever it returns.
   ======================================================= */

let CASES_CACHE = null; // populated once from /api/samples, reused by both the Case Log and the "load random sample" button

const ACTION_TEXT = {
  SAFE: "Close — no action needed.",
  SUSPICIOUS: "Warn user — flag this message and advise caution before acting on it.",
  MALICIOUS: "Block & escalate — quarantine immediately and report to the security team."
};

/* ---------------- Tab switching ---------------- */
document.querySelectorAll(".tab").forEach(tab => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    tab.classList.add("active");
    document.getElementById(`view-${tab.dataset.view}`).classList.add("active");

    if (tab.dataset.view === "cases") renderCaseTable();
    if (tab.dataset.view === "bench") renderBenchmark();
  });
});

/* ---------------- Intake form ---------------- */
const form = document.getElementById("intake-form");

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const email = readFormAsEmail();
  setVerdictLoading();
  try {
    const result = await analyzeViaApi(email);
    renderVerdict(result, email.subject || email.body.slice(0, 48) || "Untitled message");
  } catch (err) {
    renderApiError(err);
  }
});

document.getElementById("clear-btn").addEventListener("click", () => {
  form.reset();
  resetVerdictPanel();
});

document.getElementById("load-sample-btn").addEventListener("click", async () => {
  setVerdictLoading();
  try {
    const cases = await getCases();
    const sample = cases[Math.floor(Math.random() * cases.length)];
    fillForm(sample.email);
    renderVerdict(sample.result, sample.label, sample.truth);
  } catch (err) {
    renderApiError(err);
  }
});

function readFormAsEmail() {
  const linksRaw = document.getElementById("links").value.trim();
  const linkTextRaw = document.getElementById("link-text").value.trim();
  return {
    senderDisplayName: document.getElementById("sender-name").value.trim(),
    senderEmail: document.getElementById("sender-email").value.trim(),
    subject: document.getElementById("subject").value.trim(),
    body: document.getElementById("body").value.trim(),
    links: linksRaw ? linksRaw.split(",").map(s => s.trim()).filter(Boolean) : [],
    linkTexts: linkTextRaw ? linkTextRaw.split(",").map(s => s.trim()).filter(Boolean) : [],
    attachmentName: document.getElementById("attachment").value.trim()
  };
}

function fillForm(email) {
  document.getElementById("sender-name").value = email.senderDisplayName || "";
  document.getElementById("sender-email").value = email.senderEmail || "";
  document.getElementById("subject").value = email.subject || "";
  document.getElementById("body").value = email.body || "";
  document.getElementById("links").value = (email.links || []).join(", ");
  document.getElementById("link-text").value = (email.linkTexts || []).join(", ");
  document.getElementById("attachment").value = email.attachmentName || "";
}

/* ---------------- API calls ---------------- */

/**
 * Sends one email to the Flask backend for analysis.
 * This is the ONE function you'd touch if you ever swap the rule
 * engine for an NLP model server-side — the contract (POST JSON,
 * get back {verdict, totalScore, hits}) stays identical.
 */
async function analyzeViaApi(email) {
  const response = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(email)
  });
  if (!response.ok) throw new Error(`Server responded with ${response.status}`);
  return response.json();
}

/** Fetches (and caches) the labeled sample dataset from the backend. */
async function getCases() {
  if (CASES_CACHE) return CASES_CACHE;
  const response = await fetch("/api/samples");
  if (!response.ok) throw new Error(`Server responded with ${response.status}`);
  CASES_CACHE = await response.json();
  return CASES_CACHE;
}

/** Fetches the confusion matrix + metrics from the backend. */
async function getBenchmark() {
  const response = await fetch("/api/benchmark");
  if (!response.ok) throw new Error(`Server responded with ${response.status}`);
  return response.json();
}

/* ---------------- Verdict rendering ---------------- */
function resetVerdictPanel() {
  document.getElementById("verdict-panel").innerHTML = `
    <div class="empty-state">
      <div class="empty-glyph">✉</div>
      <p>No case open yet.</p>
      <p class="empty-sub">Submit a message on the left, or load a sample case to see the triage engine in action.</p>
    </div>`;
}

function setVerdictLoading() {
  document.getElementById("verdict-panel").innerHTML = `
    <div class="empty-state">
      <div class="empty-glyph">⏳</div>
      <p>Running triage…</p>
      <p class="empty-sub">Asking the Python engine for a verdict.</p>
    </div>`;
}

function renderApiError(err) {
  document.getElementById("verdict-panel").innerHTML = `
    <div class="empty-state">
      <div class="empty-glyph">⚠</div>
      <p>Could not reach the triage engine.</p>
      <p class="empty-sub">${escapeHtml(err.message)}. Make sure app.py is running (python3 app.py) and reload this page.</p>
    </div>`;
}

function renderVerdict(result, label, groundTruth) {
  const panel = document.getElementById("verdict-panel");
  const verdictClass = result.verdict.toLowerCase();

  const sortedHits = [...result.hits].sort((a, b) => b.weight - a.weight);

  const flagsHtml = sortedHits.length
    ? sortedHits.map(h => `
        <div class="flag-entry sev-${h.weight}">
          <div class="flag-head">
            <span class="flag-name">${escapeHtml(h.name)}</span>
            <span class="flag-sev">severity ${h.weight}/5</span>
          </div>
          <div class="flag-explain">${escapeHtml(h.explanation)}</div>
        </div>
      `).join("")
    : `<p class="no-flags-note">No red flags detected in this message.</p>`;

  const truthLine = groundTruth
    ? `<p class="case-score">Ground truth for this sample: <strong>${groundTruth}</strong></p>`
    : "";

  panel.innerHTML = `
    <div class="stamp-wrap">
      <div class="stamp ${verdictClass}">${result.verdict}</div>
    </div>
    <div class="case-meta">
      <p class="case-score">Case: "${escapeHtml(label)}" — risk score ${result.totalScore}</p>
      <p class="case-action ${verdictClass}">${ACTION_TEXT[result.verdict]}</p>
      ${truthLine}
    </div>
    <div class="ledger-title">Evidence ledger (${sortedHits.length} ${sortedHits.length === 1 ? "flag" : "flags"})</div>
    ${flagsHtml}
  `;
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

/* ---------------- Case log table ---------------- */
async function renderCaseTable() {
  const tbody = document.getElementById("case-table-body");
  tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--ink-soft); padding: 24px;">Loading cases…</td></tr>`;

  let cases;
  try {
    cases = await getCases();
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--danger); padding: 24px;">${escapeHtml(err.message)}</td></tr>`;
    return;
  }

  tbody.innerHTML = cases.map((c, idx) => `
      <tr data-idx="${idx}">
        <td>${escapeHtml(c.label)}</td>
        <td><span class="pill ${c.truth === "PHISHING" ? "malicious" : "safe"}">${c.truth}</span></td>
        <td><span class="pill ${c.result.verdict.toLowerCase()}">${c.result.verdict}</span></td>
        <td style="font-family: var(--font-mono);">${c.result.totalScore}</td>
        <td><span class="load-link">Load into Intake →</span></td>
      </tr>
  `).join("");

  tbody.querySelectorAll("tr").forEach(row => {
    row.addEventListener("click", () => {
      const idx = parseInt(row.dataset.idx, 10);
      if (Number.isNaN(idx)) return;
      const c = cases[idx];
      fillForm(c.email);
      document.querySelector('.tab[data-view="intake"]').click();
      renderVerdict(c.result, c.label, c.truth);
    });
  });
}

/* ---------------- Benchmark view ---------------- */
async function renderBenchmark() {
  const footnote = document.getElementById("metric-footnote");
  footnote.textContent = "Loading benchmark from the Python engine…";

  let bench;
  try {
    bench = await getBenchmark();
  } catch (err) {
    footnote.textContent = `Could not load benchmark: ${err.message}`;
    return;
  }

  document.getElementById("cm-tp").textContent = bench.truePositive;
  document.getElementById("cm-tn").textContent = bench.trueNegative;
  document.getElementById("cm-fp").textContent = bench.falsePositive;
  document.getElementById("cm-fn").textContent = bench.falseNegative;

  setMetric("accuracy", bench.accuracy);
  setMetric("precision", bench.precision);
  setMetric("recall", bench.recall);
  setMetric("f1", bench.f1Score);

  footnote.textContent =
    "Computed live by benchmark.py against the labeled dataset in sample_emails.py — a perfect score here is expected on curated examples, not a guarantee of real-world performance. The next milestone is testing against novel phishing samples never seen while writing the rules.";
}

function setMetric(key, value) {
  const pct = Math.round(value * 100);
  document.getElementById(`bar-${key}`).style.width = `${pct}%`;
  document.getElementById(`val-${key}`).textContent = `${pct}%`;
}

/* ---------------- init ---------------- */
renderCaseTable();