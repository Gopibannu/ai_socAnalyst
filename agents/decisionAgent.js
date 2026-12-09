const SEVERITY_RANK = { Low: 1, Medium: 2, High: 3, Critical: 4 };

function computeDeterministicSeverity(attacks) {
  let severity = "Low";

  attacks.forEach(a => {
    let local = "Low";
    if ((a.sqli || 0) >= 1 || (a.xss || 0) >= 2 || (a.brute || 0) >= 10) {
      local = "Critical";
    } else if ((a.xss || 0) >= 1 || (a.brute || 0) >= 6) {
      local = "High";
    } else if ((a.brute || 0) >= 3) {
      local = "Medium";
    }
    if (SEVERITY_RANK[local] > SEVERITY_RANK[severity]) {
      severity = local;
    }
  });

  return severity;
}

async function generateGroqTriageSummary(attacks, severity) {
  const apiKey = (process.env.GROQ_API_KEY || "").trim();
  if (!apiKey || !attacks || attacks.length === 0) {
    return {
      engine: "deterministic_rules",
      summary: `Detected ${attacks.length} source IP(s); overall severity assessed as ${severity}.`
    };
  }

  try {
    const Groq = require("groq-sdk");
    const client = new Groq({ apiKey });
    const completion = await client.chat.completions.create({
      model: "llama-3.1-8b-instant",
      temperature: 0.1,
      max_tokens: 180,
      messages: [
        {
          role: "system",
          content: "You are a SOC Tier-2 analyst. Summarize the detected threats and immediate containment action in 2 concise sentences."
        },
        {
          role: "user",
          content: `Severity: ${severity}\nAttacks: ${JSON.stringify(attacks.slice(0, 10))}`
        }
      ]
    });
    const text = completion?.choices?.[0]?.message?.content?.trim();
    if (text) {
      return { engine: "groq_llama-3.1-8b-instant", summary: text };
    }
  } catch (err) {
    console.warn("Groq triage fallback to deterministic rules:", err.message);
  }

  return {
    engine: "deterministic_rules_fallback",
    summary: `Detected ${attacks.length} source IP(s); overall severity assessed as ${severity}.`
  };
}

function decideSeverity(attacks) {
  return { severity: computeDeterministicSeverity(attacks) };
}

async function decideSeverityWithAI(attacks) {
  const severity = computeDeterministicSeverity(attacks);
  const triage = await generateGroqTriageSummary(attacks, severity);
  return {
    severity,
    engine: triage.engine,
    triage_summary: triage.summary
  };
}

module.exports = { decideSeverity, decideSeverityWithAI, computeDeterministicSeverity };
