const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
app.use(express.json({ limit: "32kb" }));

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "change-this-password";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const PORT = process.env.PORT || 3000;

// In-memory storage: submissions are cleared when the server restarts.
const devices = [];
const sessions = new Set();

function safeEqual(a, b) {
  const aa = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function makeToken() {
  return crypto.createHmac("sha256", SESSION_SECRET)
    .update(crypto.randomBytes(32).toString("hex")).digest("hex");
}
function requireAdmin(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  if (!token || !sessions.has(token)) return res.status(401).json({ error: "ورود مدیر لازم است." });
  next();
}

app.use(express.static(path.join(__dirname)));

app.post("/api/submit", (req, res) => {
  const d = req.body || {};
  // Accept only the explicitly listed, low-sensitivity browser diagnostic fields.
  const record = {
    id: crypto.randomUUID(),
    receivedAt: new Date().toISOString(),
    browser: String(d.browser || "").slice(0, 160),
    platform: String(d.platform || "").slice(0, 100),
    language: String(d.language || "").slice(0, 40),
    timezone: String(d.timezone || "").slice(0, 100),
    screen: String(d.screen || "").slice(0, 40),
    deviceMemoryGB: Number.isFinite(d.deviceMemoryGB) ? d.deviceMemoryGB : null,
    cpuCores: Number.isFinite(d.cpuCores) ? d.cpuCores : null,
    battery: d.battery && typeof d.battery === "object" ? {
      levelPercent: Number.isFinite(d.battery.levelPercent) ? d.battery.levelPercent : null,
      charging: typeof d.battery.charging === "boolean" ? d.battery.charging : null
    } : null,
    browserStorage: d.browserStorage && typeof d.browserStorage === "object" ? {
      usageMB: Number.isFinite(d.browserStorage.usageMB) ? d.browserStorage.usageMB : null,
      quotaMB: Number.isFinite(d.browserStorage.quotaMB) ? d.browserStorage.quotaMB : null
    } : null,
    connection: String(d.connection || "").slice(0, 40)
  };
  devices.unshift(record);
  if (devices.length > 500) devices.pop();
  res.json({ ok: true });
});

app.post("/api/login", (req, res) => {
  if (!safeEqual(req.body?.password || "", ADMIN_PASSWORD)) {
    return res.status(401).json({ error: "رمز مدیر نادرست است." });
  }
  const token = makeToken();
  sessions.add(token);
  res.json({ token });
});
app.get("/api/devices", requireAdmin, (req, res) => res.json(devices));
app.delete("/api/devices/:id", requireAdmin, (req, res) => {
  const i = devices.findIndex(x => x.id === req.params.id);
  if (i >= 0) devices.splice(i, 1);
  res.json({ ok: true });
});
app.post("/api/logout", requireAdmin, (req, res) => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  sessions.delete(token);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`Panel running on port ${PORT}`));