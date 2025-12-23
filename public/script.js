async function injectBrute() {
  await fetch("/inject-log", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      source_ip: "9.9.9.9",
      payload: "login failed"
    })
  });
  alert("Brute force simulated");
}
async function injectXSS() {
  await fetch("/inject-log", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      source_ip: "7.7.7.7",
      payload: "<script>alert('xss')</script>"
    })
  });
  alert("XSS attack simulated");
}

async function injectSQL() {
  await fetch("/inject-log", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      source_ip: "8.8.8.8",
      payload: "' OR 1=1"
    })
  });
  alert("SQL injection simulated");
}
async function runAnalysis() {
  const res = await fetch("/analyze", { method: "POST" });
  const data = await res.json();

  const table = document.getElementById("threatTable");
  table.innerHTML = "";

  if (!data.attacks || data.attacks.length === 0) {
    table.innerHTML =
      `<tr><td colspan="4" class="empty">No threats detected</td></tr>`;
    return;
  }

  data.attacks.forEach(a => {
    const attempts = a.brute + a.sqli + a.xss || "-";

    const status = a.brute > 4 ? "BLOCKED" : "MONITOR";

    table.innerHTML += `
      <tr>
        <td>${a.ip}</td>
        <td>${a.types.join(", ")}</td>
        <td>${attempts}</td>
        <td class="${status === "BLOCKED" ? "blocked" : "monitor"}">
          ${status}
        </td>
      </tr>
    `;
  });
}
async function generateReport() {
  try {
    const res = await fetch("/generate-report", { method: "POST" });
    const data = await res.json();

    if (!res.ok) {
      alert(data.error || "Failed to generate report");
      return;
    }

    alert(data.message);
  } catch (err) {
    console.error(err);
    alert("Client error while generating report");
  }
}


async function emailReport() {
  try {
    const res = await fetch("/email-report", { method: "POST" });
    const data = await res.json();

    if (!res.ok) {
      alert(data.error || "Failed to email report");
      return;
    }

    alert(data.message);
  } catch (err) {
    alert("Client error while emailing report");
  }
}
