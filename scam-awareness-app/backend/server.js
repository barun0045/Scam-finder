/**
 * Scam Awareness Portal — Backend
 * Simple Express server, JSON-file storage (no database credentials needed).
 * Run: npm install && npm start   -> http://localhost:5000
 */

const express = require("express");
const cors = require("cors");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 5000;

const DATA_DIR = path.join(__dirname, "data");
const REPORTS_FILE = path.join(DATA_DIR, "reports.json");

app.use(cors());
app.use(express.json());

// Serve the frontend as static files
app.use(express.static(path.join(__dirname, "..", "frontend")));

// ---------- Helpers ----------
function readJSON(file, fallback) {
  try {
    if (!fs.existsSync(file)) return fallback;
    const raw = fs.readFileSync(file, "utf-8");
    return raw.trim() ? JSON.parse(raw) : fallback;
  } catch (err) {
    console.error(`Failed reading ${file}:`, err.message);
    return fallback;
  }
}

function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2), "utf-8");
}

if (!fs.existsSync(REPORTS_FILE)) writeJSON(REPORTS_FILE, []);

// ---------- Scam Checker heuristic engine ----------
const SUSPICIOUS_KEYWORDS = [
  "otp", "urgent", "verify your account", "account suspended", "click here",
  "act now", "winner", "lottery", "prize", "free gift", "kyc", "kyc update",
  "bank details", "limited time", "congratulations", "claim now", "guaranteed return",
  "double your money", "digital arrest", "customs", "parcel seized", "share your pin",
  "share otp", "remote access", "install this app", "gift card", "wire transfer",
  "processing fee", "security deposit", "refund pending", "blocked", "expire today"
];

const URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"];

function extractUrls(text) {
  const urlRegex = /(https?:\/\/[^\s]+|www\.[^\s]+)/gi;
  return text.match(urlRegex) || [];
}

function analyzeUrl(url) {
  const flags = [];
  let score = 0;
  const lower = url.toLowerCase();

  const ipPattern = /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/;
  if (ipPattern.test(lower)) {
    flags.push("URL uses a raw IP address instead of a domain name.");
    score += 3;
  }

  if (URL_SHORTENERS.some((s) => lower.includes(s))) {
    flags.push("URL uses a link shortener, which can hide the real destination.");
    score += 2;
  }

  const hyphenCount = (lower.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    flags.push("URL contains many hyphens, a common phishing-domain pattern.");
    score += 1;
  }

  const brandNames = ["paypal", "amazon", "google", "microsoft", "facebook", "bank", "sbi", "hdfc", "icici", "flipkart", "instagram", "whatsapp"];
  const suspiciousBrandDomain = brandNames.some((b) => lower.includes(b)) &&
    !lower.match(new RegExp(`https?:\\/\\/(www\\.)?(${brandNames.join("|")})\\.(com|in|co\\.in|org)`, "i"));
  if (suspiciousBrandDomain) {
    flags.push("URL mentions a well-known brand but the domain doesn't match the brand's official domain.");
    score += 3;
  }

  const suspiciousTlds = [".xyz", ".top", ".club", ".online", ".click", ".zip", ".rest"];
  if (suspiciousTlds.some((tld) => lower.includes(tld))) {
    flags.push("URL uses a top-level domain frequently associated with scam sites.");
    score += 1;
  }

  if (!lower.startsWith("https://")) {
    flags.push("URL does not use secure HTTPS.");
    score += 1;
  }

  return { score, flags };
}

function analyzeInput(rawText, inputType) {
  const text = (rawText || "").trim();
  if (!text) {
    return { verdict: "Unknown", score: 0, reasons: ["No input provided."], recommendations: [] };
  }

  let score = 0;
  const reasons = [];

  const lowerText = text.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((k) => lowerText.includes(k));
  if (matchedKeywords.length) {
    score += matchedKeywords.length * 2;
    reasons.push(
      `Contains ${matchedKeywords.length} common scam phrase(s): ${matchedKeywords.slice(0, 5).join(", ")}${matchedKeywords.length > 5 ? ", ..." : ""}.`
    );
  }

  const urls = extractUrls(text);
  urls.forEach((url) => {
    const { score: uScore, flags } = analyzeUrl(url);
    score += uScore;
    flags.forEach((f) => reasons.push(f));
  });

  // Phone number heuristic (Indian 10-digit / +country code patterns embedded in message)
  const phoneMatches = text.match(/(\+?\d{1,3}[-\s]?)?\d{10}/g) || [];
  if (phoneMatches.length && (inputType === "message" || inputType === "email")) {
    reasons.push("Contains a phone number embedded in the message — verify independently before calling.");
    score += 1;
  }

  // Urgency / pressure tactics
  const urgencyWords = ["immediately", "within 24 hours", "final notice", "last warning", "failure to", "will be blocked", "will be deactivated"];
  const urgencyMatches = urgencyWords.filter((w) => lowerText.includes(w));
  if (urgencyMatches.length) {
    reasons.push("Uses urgency/pressure language designed to rush your decision.");
    score += urgencyMatches.length;
  }

  // Requests for sensitive info
  const sensitiveAsk = ["otp", "pin", "cvv", "password", "aadhaar", "card number", "bank account number"];
  const sensitiveMatches = sensitiveAsk.filter((w) => lowerText.includes(w));
  if (sensitiveMatches.length) {
    reasons.push(`Directly or indirectly asks for sensitive information: ${sensitiveMatches.join(", ")}.`);
    score += sensitiveMatches.length * 2;
  }

  let verdict = "Likely Safe";
  if (score >= 8) verdict = "Highly Suspicious";
  else if (score >= 3) verdict = "Suspicious";

  if (!reasons.length) {
    reasons.push("No common scam indicators were detected in this input.");
  }

  const recommendations = [];
  if (verdict !== "Likely Safe") {
    recommendations.push("Do not click any links or share personal/financial information.");
    recommendations.push("Verify the sender through an official, independently-found contact channel.");
    recommendations.push("Report this to the platform (SMS/email provider) and consider filing a report using the Report Scam section.");
  } else {
    recommendations.push("Still avoid sharing OTPs, passwords, or banking details even if a message looks safe.");
    recommendations.push("When in doubt, verify directly with the official organization.");
  }

  return { verdict, score, reasons, recommendations };
}

// ---------- Routes ----------

app.get("/api/scam-types", (req, res) => {
  const data = readJSON(path.join(DATA_DIR, "scamTypes.json"), []);
  res.json(data);
});

app.get("/api/safety-tips", (req, res) => {
  const data = readJSON(path.join(DATA_DIR, "safetyTips.json"), []);
  res.json(data);
});

app.get("/api/alerts", (req, res) => {
  const data = readJSON(path.join(DATA_DIR, "alerts.json"), []);
  // newest first
  const sorted = [...data].sort((a, b) => new Date(b.date) - new Date(a.date));
  res.json(sorted);
});

app.post("/api/scam-checker", (req, res) => {
  const { input, inputType } = req.body || {};
  if (typeof input !== "string" || !input.trim()) {
    return res.status(400).json({ error: "Please provide text, a URL, email, phone number, or message to analyze." });
  }
  const result = analyzeInput(input, inputType || "message");
  res.json(result);
});

app.post("/api/report", (req, res) => {
  const { scamType, description, contactInfo, dateOccurred, reporterName } = req.body || {};

  if (!description || !description.trim()) {
    return res.status(400).json({ error: "A description of the incident is required." });
  }

  const reports = readJSON(REPORTS_FILE, []);
  const newReport = {
    id: Date.now(),
    scamType: scamType || "Other",
    description: description.trim(),
    contactInfo: contactInfo ? contactInfo.trim() : null,
    dateOccurred: dateOccurred || null,
    reporterName: reporterName ? reporterName.trim() : "Anonymous",
    submittedAt: new Date().toISOString()
  };

  reports.push(newReport);
  writeJSON(REPORTS_FILE, reports);

  res.status(201).json({ message: "Report submitted successfully. Thank you for helping keep others safe.", report: newReport });
});

app.get("/api/reports", (req, res) => {
  // Useful for an admin view; no auth since this is a local-only demo app.
  const reports = readJSON(REPORTS_FILE, []);
  res.json([...reports].sort((a, b) => b.id - a.id));
});

app.get("/api/emergency-contacts", (req, res) => {
  res.json([
    { name: "National Cyber Crime Helpline (India)", contact: "1930", type: "Phone" },
    { name: "Cyber Crime Reporting Portal", contact: "https://cybercrime.gov.in", type: "Website" },
    { name: "RBI Banking Ombudsman", contact: "https://cms.rbi.org.in", type: "Website" },
    { name: "Local Police (Emergency)", contact: "112", type: "Phone" }
  ]);
});

// Fallback to index.html for any non-API route (simple SPA-style routing)
app.get(/^(?!\/api).*/, (req, res) => {
  res.sendFile(path.join(__dirname, "..", "frontend", "index.html"));
});

app.listen(PORT, () => {
  console.log(`Scam Awareness Portal running at http://localhost:${PORT}`);
});
