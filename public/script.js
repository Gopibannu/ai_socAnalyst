function setToast(msg) {
  document.getElementById("toast").textContent = msg;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function refreshStatus() {
  try {
    const res = await fetch("/status");
    const data = await res.json();
    document.getElementById("kpiLogs").textContent = data.logs_count ?? 0;
    document.getElementById("kpiIncidents").textContent = data.incidents_count ?? 0;
    const blocked = data.blocked_ips || [];
    document.getElementById("kpiBlocked").textContent = blocked.length;
    renderBlockedList(blocked);
  } catch (err) {
    setToast("Could not load status: " + err.message);
  }
}

function renderBlockedList(blocked) {
  const ul = document.getElementById("blockedList");
  if (!blocked || blocked.length === 0) {
    ul.innerHTML = '<li class="empty">No blocked IPs yet</li>';
    return;
  }
  ul.innerHTML = blocked.map(ip => `<li>BLOCKED: ${escapeHtml(ip)}</li>`).join("");
}

async function injectSample(source_ip, payload) {
  const res = await fetch("/inject-log", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source_ip, payload })
  });
  if (res.ok) {
    setToast(`Injected log from ${source_ip}. Click "Run 6-Agent Analysis" to process.`);
    await refreshStatus();
  }
}

async function submitCustomLog(e) {
  e.preventDefault();
  const ip = document.getElementById("customIp").value.trim();
  const payload = document.getElementById("customPayload").value.trim();
  if (!ip || !payload) return;
  await injectSample(ip, payload);
  document.getElementById("customPayload").value = "";
}

async function runAnalysis() {
  setToast("Running 6-agent pipeline...");
  const res = await fetch("/analyze", { method: "POST" });
  const data = await res.json();

  const sevEl = document.getElementById("kpiSeverity");
  const sev = data.decision?.severity || "Low";
  sevEl.textContent = sev;
  sevEl.className = `kpi-value sev-${sev.toLowerCase()}`;

  document.getElementById("engineBadge").textContent = data.decision?.engine || "deterministic_rules";
  document.getElementById("triageSummary").textContent = data.decision?.triage_summary || "Analysis completed.";

  const blockedSet = new Set(data.response?.blocked || []);
  renderBlockedList(Array.from(blockedSet));

  const table = document.getElementById("threatTable");
  if (!data.attacks || data.attacks.length === 0) {
    table.innerHTML = '<tr><td colspan="4" class="empty">No threats detected</td></tr>';
  } else {
    table.innerHTML = data.attacks.map(a => {
      const isBlocked = blockedSet.has(a.ip);
      const counts = `${a.brute || 0} / ${a.sqli || 0} / ${a.xss || 0}`;
      return `
        <tr>
          <td>${escapeHtml(a.ip)}</td>
          <td>${escapeHtml((a.types || []).join(", ") || "None")}</td>
          <td>${counts}</td>
          <td class="${isBlocked ? "blocked" : "monitor"}">${isBlocked ? "BLOCKED" : "MONITOR"}</td>
        </tr>
      `;
    }).join("");
  }

  await refreshStatus();
  setToast(`Analysis complete — Severity: ${sev}.`);
}

async function generateReport() {
  const res = await fetch("/generate-report", { method: "POST" });
  const data = await res.json();
  setToast(res.ok ? data.message : (data.error || "Report generation failed"));
}

async function emailReport() {
  const res = await fetch("/email-report", { method: "POST" });
  const data = await res.json();
  setToast(res.ok ? data.message : (data.error || "Email failed (configure EMAIL_USER/EMAIL_PASS)"));
}

window.addEventListener("DOMContentLoaded", refreshStatus);
