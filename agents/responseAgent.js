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

function shouldBlockAttack(attack) {
  return (attack.brute || 0) > 4 || (attack.sqli || 0) >= 1 || (attack.xss || 0) >= 1;
}

function respond(attacks, options = {}) {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }

    const blocked = safeReadJSON(BLOCK_FILE, []);
    const incidents = safeReadJSON(INCIDENT_FILE, []);
    const newlyBlocked = [];

    attacks.forEach(a => {
      if (shouldBlockAttack(a) && !blocked.includes(a.ip)) {
        blocked.push(a.ip);
        newlyBlocked.push(a.ip);
      }
    });

    if (!options.dryRun) {
      incidents.push({
        time: new Date().toISOString(),
        attacks
      });
      fs.writeFileSync(BLOCK_FILE, JSON.stringify(blocked, null, 2));
      fs.writeFileSync(INCIDENT_FILE, JSON.stringify(incidents, null, 2));
    }

    return { blocked, newlyBlocked };
  } catch (err) {
    console.error("RESPONSE AGENT ERROR:", err);
    return { blocked: [], newlyBlocked: [] };
  }
}

module.exports = { respond, shouldBlockAttack };
