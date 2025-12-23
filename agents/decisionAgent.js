function decideSeverity(attacks) {
  let severity = "Low";

  attacks.forEach(a => {
    if (a.brute >= 10) severity = "Critical";
    else if (a.brute >= 6) severity = "High";
    else if (a.brute >= 3) severity = "Medium";
  });

  return { severity };
}

module.exports = { decideSeverity };
