function analyzeLogs(logs) {
  const map = {};

  const SQLI_REGEX = /('|%27)\s*(or|and)\s*\d+=\d+/i;
  const XSS_REGEX = /<\s*script.*?>/i;

  logs.forEach(log => {
    const ip = log.source_ip;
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

    // 🔐 Brute Force
    if (payload.includes("login failed")) {
      map[ip].brute++;
      if (!map[ip].types.includes("Brute Force")) {
        map[ip].types.push("Brute Force");
      }
    }

    // 💉 SQL Injection
    if (SQLI_REGEX.test(payload)) {
      map[ip].sqli++;
      if (!map[ip].types.includes("SQL Injection")) {
        map[ip].types.push("SQL Injection");
      }
    }

    // ⚠️ XSS
    if (XSS_REGEX.test(payload)) {
      map[ip].xss++;
      if (!map[ip].types.includes("XSS")) {
        map[ip].types.push("XSS");
      }
    }
  });

  return Object.values(map);
}

module.exports = { analyzeLogs };
