const nodemailer = require("nodemailer");
const path = require("path");

const REPORT_PATH = path.join(__dirname, "../data/soc_report.pdf");

async function sendReportEmail() {
  if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
    throw new Error("Email credentials not configured");
  }

  const transporter = nodemailer.createTransport({
    host: "smtp.gmail.com",
    port: 587,
    secure: false,
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS
    }
  });

  await transporter.verify(); // 🔥 important

  const mailOptions = {
    from: `"SOC Analyst" <${process.env.EMAIL_USER}>`,
    to: process.env.EMAIL_TO,
    subject: "SOC Incident Report",
    text: "Attached is the latest SOC incident report.",
    attachments: [
      {
        filename: "SOC_Report.pdf",
        path: REPORT_PATH
      }
    ]
  };

  await transporter.sendMail(mailOptions);
}

module.exports = { sendReportEmail };
