const express = require("express");
const cors = require("cors");
const fs = require("fs");
const path = require("path");
require("dotenv").config();

const { ingestLogs, addLog } = require("./agents/ingestionAgent");
const { analyzeLogs } = require("./agents/analysisAgent");
const { decideSeverityWithAI } = require("./agents/decisionAgent");
const { respond } = require("./agents/responseAgent");
const { generateReport } = require("./agents/reportAgent");
const { sendReportEmail } = require("./agents/emailAgent");


const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", service: "ai-soc-analyst" });
});

app.get("/status", (req, res) => {
  const dataDir = path.join(__dirname, "data");
  const readCount = file => {
    try {
      const p = path.join(dataDir, file);
      return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf-8")) : [];
    } catch {
      return [];
    }
  };
  const logs = readCount("logs.json");
  const incidents = readCount("incidents.json");
  const blocked = readCount("blocked_ips.json");
  res.json({
    logs_count: logs.length,
    incidents_count: incidents.length,
    blocked_ips: blocked
  });
});

app.post("/inject-log", (req, res) => {
  addLog(req.body);
  res.json({ ok: true });
});
app.post("/analyze", async (req, res) => {
  try {
    const logs = ingestLogs();
    const attacks = analyzeLogs(logs);
    const decision = await decideSeverityWithAI(attacks);
    const response = respond(attacks);

    res.json({
      attacks,
      decision,
      response
    });

  } catch (err) {
    console.error("ANALYZE CRASH:", err);
    res.status(500).json({
      error: "Analysis failed safely"
    });
  }
});



app.post("/generate-report", async (req, res) => {
  try {
    const dataDir = path.join(__dirname, "data");
    const incidentsPath = path.join(dataDir, "incidents.json");
    const blockedPath = path.join(dataDir, "blocked_ips.json");

    // Ensure data directory
    if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);

    // Ensure files
    if (!fs.existsSync(incidentsPath)) {
      fs.writeFileSync(incidentsPath, "[]");
    }
    if (!fs.existsSync(blockedPath)) {
      fs.writeFileSync(blockedPath, "[]");
    }

    const incidents = JSON.parse(fs.readFileSync(incidentsPath, "utf-8"));
    const blocked = JSON.parse(fs.readFileSync(blockedPath, "utf-8"));

    if (incidents.length === 0) {
      return res.status(400).json({
        error: "No incidents available. Run analysis first."
      });
    }

    const latest = incidents[incidents.length - 1];

    if (!latest.attacks || !Array.isArray(latest.attacks)) {
      return res.status(400).json({
        error: "Incident data corrupted. Re-run analysis."
      });
    }

    await generateReport(
      latest.attacks,
      blocked,
      incidents
    );

    res.json({ message: "Report generated successfully" });

  } catch (err) {
    console.error("❌ REPORT GENERATION FAILED:", err);
    res.status(500).json({
      error: "Internal server error during report generation"
    });
  }
});

app.get("/download-report", (req, res) => {
  res.download(path.join(__dirname, "data/soc_report.pdf"));
});
app.post("/email-report", async (req, res) => {
  try {
    await sendReportEmail();
    res.json({ message: "Report emailed successfully" });
  } catch (err) {
    console.error("EMAIL ERROR:", err);
    res.status(500).json({
      error: "Failed to send email"
    });
  }
});

app.listen(3000, () => {
  console.log("✅ SOC running at http://localhost:3000");
});
