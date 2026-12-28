const express = require("express"), crypto = require("crypto"), fs = require("fs"), path = require("path");
const E = process.env;
const CID = E.DISCORD_CLIENT_ID || E.CLIENT_ID, SEC = E.DISCORD_CLIENT_SECRET || E.CLIENT_SECRET;
const BASE = (E.BASE_URL || "https://snowtiers.onrender.com").replace(/\/$/, "");
const REDIR = E.REDIRECT_URI || BASE + "/auth/discord/callback";
const OWNER = E.OWNER_DISCORD_ID || E.OWNER_ID;
const KEY = E.SESSION_SECRET || (SEC ? crypto.createHash("sha256").update(String(SEC)).digest("hex") : crypto.randomBytes(32).toString("hex"));
const OWNER_PW = E.OWNER_PASSWORD || "";
const TIERS = ["HT1","LT1","HT2","LT2","HT3","LT3","HT4","LT4","HT5","LT5"];
const PTS = { HT1:60, LT1:45, HT2:30, LT2:20, HT3:10, LT3:6, HT4:4, LT4:3, HT5:2, LT5:1 };
const REG = ["EU","NA","AS","SA","OC","AF"];
const DEF = { title: "SnowTiers", players: [], modes: [["vanilla","Vanilla"],["sword","Sword"],["axe","Axe"],["pot","Pot"],["nethop","NethPot"],["smp","SMP"],["uhc","UHC"],["mace","Mace"],["spearmace","Spear Mace"],["cart","Cart"]] };

// ---- storage: MongoDB if MONGODB_URI is set, otherwise a local file (resets on Render free) ----
const FILE = E.DATA_FILE || path.join(__dirname, "data.json");
let col = null;
async function initStore() {
  if (!E.MONGODB_URI) { console.warn("MONGODB_URI not set: data is kept in a local file and may be lost on redeploy."); return; }
  const { MongoClient } = require("mongodb");
  const c = new MongoClient(E.MONGODB_URI); await c.connect();
  col = c.db("snowtiers").collection("kv");
}
async function kvGet(k, d) {
  if (col) { const x = await col.findOne({ _id: k }); return x ? x.v : d; }
  try { const v = JSON.parse(fs.readFileSync(FILE, "utf8"))[k]; return v === undefined ? d : v; } catch { return d; }
}
async function kvSet(k, v) {
  if (col) { await col.updateOne({ _id: k }, { $set: { v } }, { upsert: true }); return; }
  let o = {}; try { o = JSON.parse(fs.readFileSync(FILE, "utf8")); } catch {}
  o[k] = v; fs.writeFileSync(FILE, JSON.stringify(o));
}
// only strings and numbers: an object like {"toString":1} would throw
const str = v => typeof v === "string" || typeof v === "number" ? String(v) : "";
function clean(b) {
  const s = (v, n) => str(v).trim().slice(0, n);
  const modes = (Array.isArray(b.modes) ? b.modes : []).slice(0, 20).filter(Array.isArray)
    .map(m => [s(m[0], 16).toLowerCase().replace(/[^a-z0-9]/g, ""), s(m[1], 24)]).filter(m => m[0] && m[1]);
  if (!modes.length) return null;
  const keys = modes.map(m => m[0]);
  const players = (Array.isArray(b.players) ? b.players : []).slice(0, 3000).filter(p => p && typeof p === "object").map(p => {
    const t = {}; for (const k of keys) { const v = p.t && p.t[k]; if (TIERS.includes(v)) t[k] = v; }
    const h = (Array.isArray(p.h) ? p.h : []).slice(-200).map(x => ({ m: s(x && x.m, 16).toLowerCase().replace(/[^a-z0-9]/g, ""), f: TIERS.includes(x && x.f) ? x.f : "", t: TIERS.includes(x && x.t) ? x.t : "", ts: Number(x && x.ts) || 0 })).filter(x => x.m && (x.f || x.t));
    const av = str(p.a), a = /^j:[A-Za-z0-9_]{1,16}$/.test(av) || (av.length <= 24000 && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+\/=]+$/.test(av)) || (av.length <= 12000 && /^s:iVBORw0KGgo[A-Za-z0-9+\/=]+$/.test(av)) ? av : "";
    return { n: s(p.n, 32), r: REG.includes(p.r) ? p.r : "EU", c: /^[A-Z]{2}$/.test(p.c) ? p.c : "", a, t, h };
  }).filter(p => p.n);
  return { title: s(b.title, 30) || "SnowTiers", modes, players };
}

// ---- sessions (signed cookie) ----
const sign = v => crypto.createHmac("sha256", KEY).update(v).digest("base64url");
const mk = o => { const v = Buffer.from(JSON.stringify(o)).toString("base64url"); return v + "." + sign(v); };
function rd(t) {
  if (!t) return null; const [v, g] = t.split("."); if (!g) return null;
  const a = Buffer.from(sign(v)), b = Buffer.from(g);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const o = JSON.parse(Buffer.from(v, "base64url")); return o.exp > Date.now() ? o : null; } catch { return null; }
}
const ck = req => Object.fromEntries((req.headers.cookie || "").split(";").map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(a => a[0]));
const setCk = (res, n, v, age) => res.append("Set-Cookie", `${n}=${v}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}` + (BASE.startsWith("https") ? "; Secure" : ""));
const me = req => { const s = rd(ck(req).st); return s ? { id: s.id, name: s.name, owner: !!OWNER && s.id === OWNER } : null; };
// owner via password: signed cookie "ow", tied to the current password (changing the password logs everyone out)
const pwTag = sign("pw:" + OWNER_PW).slice(0, 24);
const pwOwner = req => { if (!OWNER_PW) return false; const o = rd(ck(req).ow); return !!o && o.t === pwTag; };
const isOwner = req => pwOwner(req) || !!(me(req) || {}).owner;

const app = express();
app.disable("x-powered-by");
app.set("trust proxy", 1);
// once BASE_URL is your own domain, send visitors of the old *.railway.app / *.onrender.com address there
app.use((req, res, next) => {
  if (!/(railway\.app|onrender\.com)/.test(BASE) && /\.(up\.railway\.app|onrender\.com)$/.test(req.hostname)) return res.redirect(301, BASE + req.originalUrl);
  next();
});
// security headers. Scripts: only the ones that are in index.html (checked by hash)
const TPL = fs.readFileSync(path.join(__dirname, "index.html"), "utf8").replace(/\r\n/g, "\n");
const HASHES = [...TPL.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => "'sha256-" + crypto.createHash("sha256").update(m[1]).digest("base64") + "'");
const CSP = ["default-src 'self'", "script-src " + HASHES.join(" "), "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob: https://mc-heads.net https://minotar.net https://flagcdn.com",
  "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"].join("; ");
app.use((req, res, next) => {
  res.set({ "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin" });
  if (BASE.startsWith("https")) {
    res.set("Strict-Transport-Security", "max-age=31536000");
    if (req.headers["x-forwarded-proto"] === "http") return res.redirect(301, "https://" + req.headers.host + req.originalUrl);
  }
  if (req.path.startsWith("/api/") || req.path.startsWith("/auth/")) res.set("Cache-Control", "no-store");
  next();
});

// reject changes sent from other websites
app.use((req, res, next) => {
  const o = req.headers.origin;
  if (o && !["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    let host = ""; try { host = new URL(o).host; } catch {}
    if (host !== req.headers.host) return res.status(403).json({ error: "origin" });
  }
  next();
});

// request limit per IP (all /api and /auth)
const hits = new Map();
setInterval(() => hits.clear(), 60e3).unref();
app.use(["/api", "/auth"], (req, res, next) => {
  const n = (hits.get(req.ip) || 0) + 1; hits.set(req.ip, n);
  if (n > 120) return res.status(429).json({ error: "slow down" });
  next();
});

// big bodies (player images) are accepted only from the owner
const big = express.json({ limit: "8mb" }), small = express.json({ limit: "10kb" });
app.use((req, res, next) => (req.method === "PUT" && req.path === "/api/data" && isOwner(req) ? big : small)(req, res, next));

// async errors must not crash the server
const wrap = f => (req, res, next) => f(req, res, next).catch(next);

app.get("/auth/discord", (req, res) => {
  if (!CID) return res.status(500).send("Missing CLIENT_ID on the server");
  const st = crypto.randomBytes(16).toString("hex"); setCk(res, "st_state", st, 600);
  res.redirect("https://discord.com/oauth2/authorize?" + new URLSearchParams({ client_id: CID, response_type: "code", redirect_uri: REDIR, scope: "identify", state: st }));
});
app.get("/auth/discord/callback", async (req, res) => {
  try {
    const c = ck(req);
    if (!req.query.code || !c.st_state || c.st_state !== req.query.state) throw new Error("bad state");
    const t = await fetch("https://discord.com/api/oauth2/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "DiscordBot (https://mcsnowtiers-1.onrender.com, 1.0)" },
      body: new URLSearchParams({ client_id: CID, client_secret: SEC, grant_type: "authorization_code", code: req.query.code, redirect_uri: REDIR }) }).then(async r => {
      const txt = await r.text();
      try { return JSON.parse(txt); }
      catch { throw new Error("Discord status " + r.status + ": " + txt.slice(0, 300)); }
    });
    if (!t.access_token) throw new Error("token error: " + (t.error_description || t.error));
    const u = await fetch("https://discord.com/api/users/@me", { headers: { Authorization: "Bearer " + t.access_token, "User-Agent": "DiscordBot (https://mcsnowtiers-1.onrender.com, 1.0)" } }).then(async r => {
      const txt = await r.text();
      try { return JSON.parse(txt); }
      catch { throw new Error("Discord status " + r.status + ": " + txt.slice(0, 300)); }
    });
    if (!u.id) throw new Error("no user id");
    setCk(res, "st", mk({ id: u.id, name: u.global_name || u.username, exp: Date.now() + 6048e5 }), 604800);
    res.redirect("/");
  } catch (e) { console.error("Login error:", e.message); res.status(400).send("Login error. Check the Render logs."); }
});
app.get("/auth/logout", (req, res) => { setCk(res, "st", "", 0); res.redirect("/"); });

const own = (req, res, next) => { if (!isOwner(req)) return res.status(403).json({ error: "forbidden" }); next(); };
app.get("/api/me", (req, res) => { const m = me(req); res.json({ user: m && { id: m.id, name: m.name }, owner: isOwner(req), via: pwOwner(req) ? "pw" : "" }); });

// ---- owner login by password (max 5 wrong tries per IP per 15 min) ----
const fails = new Map();
setInterval(() => { const n = Date.now(); for (const [k, v] of fails) if (v.until < n) fails.delete(k); }, 6e4).unref();
const hpw = s => crypto.createHash("sha256").update(String(s == null ? "" : s)).digest();
app.post("/api/owner/login", (req, res) => {
  if (!OWNER_PW) return res.status(503).json({ error: "disabled" });
  const now = Date.now(); let f = fails.get(req.ip);
  if (!f || f.until < now) f = { n: 0, until: now + 15 * 60e3 };
  if (f.n >= 5) return res.status(429).json({ error: "locked", wait: Math.ceil((f.until - now) / 1000) });
  if (!crypto.timingSafeEqual(hpw(req.body && req.body.password), hpw(OWNER_PW))) { f.n++; fails.set(req.ip, f); console.warn("OWNER LOGIN FAILED", req.ip, f.n); return res.status(401).json({ error: "wrong" }); }
  fails.delete(req.ip);
  console.log("owner login ok", req.ip);
  setCk(res, "ow", mk({ t: pwTag, exp: now + 12 * 36e5 }), 12 * 3600);
  res.json({ ok: true });
});
app.post("/api/owner/logout", (req, res) => { setCk(res, "ow", "", 0); res.json({ ok: true }); });
app.get("/api/data", wrap(async (req, res) => res.json(await kvGet("data", DEF))));
app.put("/api/data", own, wrap(async (req, res) => {
  const d = clean(req.body || {}); if (!d) return res.status(400).json({ error: "bad data" });
  const prev = await kvGet("data", DEF);
  await kvSet("data", d); res.json({ ok: true });
  if (prev && prev.players && prev.players.length) notifyTiers(tierDiff(prev, d)).catch(e => console.warn("tier webhook failed:", e.message));
}));

// ---- Discord notifications about tier changes (DISCORD_TIERS_WEBHOOK, or DISCORD_WEBHOOK as fallback) ----
function tierDiff(oldD, newD) {
  const old = new Map((oldD.players || []).map(p => [String(p.n).toLowerCase(), p.t || {}]));
  const x = s => String(s || "").replace(/[@`*_~|>\\]/g, "");
  const out = [];
  for (const p of newD.players) {
    const o = old.get(p.n.toLowerCase()) || {};
    for (const [k, mn] of newD.modes) {
      const a = o[k], b = (p.t || {})[k]; if (a === b) continue;
      if (!a) out.push(`🆕 **${x(p.n)}** · ${x(mn)}: **${b}**`);
      else if (!b) out.push(`❌ **${x(p.n)}** · ${x(mn)}: ~~${a}~~ removed`);
      else out.push(`${TIERS.indexOf(b) < TIERS.indexOf(a) ? "⬆️" : "⬇️"} **${x(p.n)}** · ${x(mn)}: ${a} → **${b}**`);
    }
  }
  return out;
}
async function notifyTiers(lines) {
  const url = E.DISCORD_TIERS_WEBHOOK || E.DISCORD_WEBHOOK; if (!url || !lines.length) return;
  const MAX = 60, extra = lines.length - MAX; if (extra > 0) { lines = lines.slice(0, MAX); lines.push(`…and ${extra} more`); }
  for (let i = 0; i < lines.length; i += 20) {
    await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "SnowTiers", allowed_mentions: { parse: [] },
      embeds: [{ title: i === 0 ? "Tier updates" : undefined, description: lines.slice(i, i + 20).join("\n"), color: 0x5cc8ff, timestamp: new Date().toISOString() }] }) });
    if (i + 20 < lines.length) await new Promise(r => setTimeout(r, 1500));
  }
}
function notifyDiscord(r) {
  if (!E.DISCORD_WEBHOOK) return;
  const esc = x => String(x || "-").replace(/[@`*_~|>]/g, "");
  fetch(E.DISCORD_WEBHOOK, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username: "SnowTiers", allowed_mentions: { parse: [] }, embeds: [{ title: "New test request", color: 0x5865F2, fields: [{ name: "Nickname", value: esc(r.n), inline: true }, { name: "Mode", value: esc(r.mo), inline: true }, { name: "Comment", value: esc(r.c) }, { name: "Discord", value: esc(r.dn), inline: true }], timestamp: new Date().toISOString() }] }) }).catch(e => console.warn("webhook failed:", e.message));
}
const lastReq = new Map();
app.post("/api/requests", wrap(async (req, res) => {
  const m = me(req); if (!m) return res.status(401).json({ error: "login" });
  const b = req.body || {}, n = str(b.n).trim();
  if (!/^[A-Za-z0-9_]{3,16}$/.test(n)) return res.status(400).json({ error: "nick" });
  if (Date.now() - (lastReq.get(m.id) || 0) < 60e3) return res.status(429).json({ error: "wait" });
  lastReq.set(m.id, Date.now());
  const rq = await kvGet("requests", {});
  rq[m.id] = { n, mo: str(b.mo).slice(0, 16), c: str(b.c).slice(0, 60), dn: m.name, ts: Date.now() };
  await kvSet("requests", rq); res.json({ ok: true });
  notifyDiscord(rq[m.id]);
}));
app.get("/api/requests", own, wrap(async (req, res) => {
  const rq = await kvGet("requests", {});
  res.json(Object.entries(rq).map(([id, v]) => ({ id, ...v })).sort((a, b) => b.ts - a.ts));
}));
app.delete("/api/requests/:id", own, wrap(async (req, res) => {
  const rq = await kvGet("requests", {}); delete rq[req.params.id]; await kvSet("requests", rq); res.json({ ok: true });
}));

// ---- page + SEO ----
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pts = p => Object.values(p.t || {}).reduce((a, t) => a + (PTS[t] || 0), 0);
app.get("/", wrap(async (req, res) => {
  const d = await kvGet("data", DEF);
  const top = d.players.filter(p => pts(p) > 0).sort((a, b) => pts(b) - pts(a)).slice(0, 100);
  const desc = `${d.title} is a Minecraft PvP tier list with rankings for ${d.modes.map(m => m[1]).join(", ")} and player search.`;
  const ssr = `<div class="wrap"><h1>${esc(d.title)} — Minecraft PvP Tier List</h1><p>${esc(desc)}</p><ol>${top.map(p => `<li>${esc(p.n)} — ${pts(p)} points</li>`).join("")}</ol></div>`;
  const vars = {
    __TITLE__: esc(d.title) + " — Minecraft PvP Tier List", __DESC__: esc(desc), __CANON__: esc(BASE + "/"),
    __GSV__: E.GOOGLE_VERIFICATION ? `<meta name="google-site-verification" content="${esc(E.GOOGLE_VERIFICATION)}">` : "",
    "<!--SSR-->": ssr, __DATA__: JSON.stringify(d).replace(/</g, "\\u003c")
  };
  // one pass, so text inside player data is never treated as a placeholder
  res.type("html").send(TPL.replace(/__TITLE__|__DESC__|__CANON__|__GSV__|<!--SSR-->|__DATA__/g, k => vars[k]));
}));
app.get("/robots.txt", (q, r) => r.type("text").send(`User-agent: *\nAllow: /\nSitemap: ${BASE}/sitemap.xml\n`));
app.get("/sitemap.xml", (q, r) => r.type("xml").send(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${BASE}/</loc></url></urlset>`));

app.use((err, req, res, next) => {
  console.error("Request error:", err.message);
  res.status(err.status || 500).json({ error: "error" });
});

if (OWNER_PW && OWNER_PW.length < 12) console.warn("OWNER_PASSWORD is too short: use at least 12 characters.");
if (!OWNER && !OWNER_PW) console.warn("Neither OWNER_DISCORD_ID nor OWNER_PASSWORD is set: nobody will be able to edit the site.");
initStore().then(() => app.listen(E.PORT || 3000, () => console.log("SnowTiers is up"))).catch(e => { console.error(e); process.exit(1); });
