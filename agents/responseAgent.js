const fs = require("fs");
const path = require("path");

const DATA_DIR = path.join(__dirname, "../data");
const BLOCK_FILE = path.join(DATA_DIR, "blocked_ips.json");
const INCIDENT_FILE = path.join(DATA_DIR, "incidents.json");

function safeReadJSON(file, fallback) {
  try {
    if (!fs.existsSync(file)) return fallback;
    return JSON.parse(fs.readFileSync(file, "utf-8"));
  } catch {
    return fallback;
  }
}

function respond(attacks) {
  try {
    // Ensure data directory
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR);
    }

    const blocked = safeReadJSON(BLOCK_FILE, []);
    const incidents = safeReadJSON(INCIDENT_FILE, []);

    attacks.forEach(a => {
      if (a.brute > 4 && !blocked.includes(a.ip)) {
        blocked.push(a.ip);
      }
    });

    incidents.push({
      time: new Date().toISOString(),
      attacks
    });

    fs.writeFileSync(BLOCK_FILE, JSON.stringify(blocked, null, 2));
    fs.writeFileSync(INCIDENT_FILE, JSON.stringify(incidents, null, 2));

    return { blocked };

  } catch (err) {
    console.error("❌ RESPONSE AGENT ERROR:", err);
    return { blocked: [] };
  }
}

module.exports = { respond };

git config --global user.name "Gopi Chandu"
git config --global user.email "gopichandupaladugu1@gmail.com"