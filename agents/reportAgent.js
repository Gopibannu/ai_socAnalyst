const PDFDocument = require("pdfkit");
const fs = require("fs");
const path = require("path");

const REPORT_FILE = path.join(__dirname, "../data/soc_report.pdf");

function safeArray(val) {
  return Array.isArray(val) ? val : [];
}

function generateReport(attacks, blocked, incidents) {
  return new Promise(resolve => {
    const doc = new PDFDocument();
    const stream = fs.createWriteStream(REPORT_FILE);

    doc.pipe(stream);

    doc.fontSize(20).text("SOC INCIDENT REPORT", { align: "center" });
    doc.moveDown();
    doc.text(`Generated: ${new Date().toLocaleString()}`);
    doc.moveDown();

    doc.fontSize(14).text("Detected Attacks:");
    doc.moveDown();

    safeArray(attacks).forEach(a => {
      doc.fontSize(12).text(`IP Address: ${a.ip || "Unknown"}`);
      doc.text(`Attack Types: ${safeArray(a.types).join(", ") || "N/A"}`);
      doc.text(`Brute Attempts: ${a.brute || 0}`);
      doc.moveDown();
    });

    doc.addPage();
    doc.fontSize(14).text("Blocked IP Addresses:");
    safeArray(blocked).forEach(ip => doc.text(`- ${ip}`));

    doc.moveDown();
    doc.text(`Total Incidents Recorded: ${safeArray(incidents).length}`);

    doc.end();
    stream.on("finish", resolve);
  });
}

module.exports = { generateReport };
