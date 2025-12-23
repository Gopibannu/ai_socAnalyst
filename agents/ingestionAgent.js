const fs = require("fs");
const path = require("path");

const FILE = path.join(__dirname, "../data/logs.json");

function ingestLogs() {
  if (!fs.existsSync(FILE)) fs.writeFileSync(FILE, "[]");
  return JSON.parse(fs.readFileSync(FILE));
}

function addLog(log) {
  const logs = ingestLogs();
  logs.push({ ...log, time: new Date().toISOString() });
  fs.writeFileSync(FILE, JSON.stringify(logs, null, 2));
}

module.exports = { ingestLogs, addLog };
