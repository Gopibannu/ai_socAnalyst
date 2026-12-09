const SQLI_PATTERNS = [
  /('|%27)\s*(or|and)\s*(\d+=\d+|true|'[^']*'\s*=\s*'[^']*)/i,
  /\bunion\s+(all\s+)?select\b/i,
  /;\s*(drop|delete|insert|update|alter)\s+/i,
  /(--|#|\/\*)\s*$/i
];

const XSS_PATTERNS = [
  /<\s*script\b[^>]*>/i,
  /\bon(error|load|click|mouseover|focus)\s*=/i,
  /javascript\s*:/i,
  /<\s*(img|svg|iframe)\b[^>]*\bon\w+\s*=/i
];

function analyzeLogs(logs) {
  const map = {};

  logs.forEach(log => {
    const ip = log.source_ip || "unknown";
    const payload = (log.payload || "").toLowerCase().trim();

    if (!map[ip]) {
      map[ip] = {
        ip,
        types: [],
        brute: 0,
        sqli: 0,
        xss: 0
      };
    }

    if (payload.includes("login failed") || payload.includes("invalid password") || payload.includes("auth failed")) {
      map[ip].brute++;
      if (!map[ip].types.includes("Brute Force")) {
        map[ip].types.push("Brute Force");
      }
    }

    if (SQLI_PATTERNS.some(rx => rx.test(payload))) {
      map[ip].sqli++;
      if (!map[ip].types.includes("SQL Injection")) {
        map[ip].types.push("SQL Injection");
      }
    }

    if (XSS_PATTERNS.some(rx => rx.test(payload))) {
      map[ip].xss++;
      if (!map[ip].types.includes("XSS")) {
        map[ip].types.push("XSS");
      }
    }
  });

  return Object.values(map);
}

module.exports = { analyzeLogs };
