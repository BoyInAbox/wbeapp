// Single Vercel serverless function: email sign-in + friends, calendar, events and chat.
// Needs env vars: KV_REST_API_URL, KV_REST_API_TOKEN (Upstash Redis via Vercel),
// SESSION_SECRET, plus EITHER GMAIL_USER + GMAIL_APP_PASSWORD (send from a Gmail address)
// OR RESEND_API_KEY + EMAIL_FROM (send from your own verified domain). For event reminder emails
// also set CRON_SECRET and have a scheduler call /api/app?action=cron every few minutes. Optional: SITE_URL.
const crypto = require("crypto");

const SITE = (process.env.SITE_URL || "https://www.berightback.website").replace(/\/+$/, "");
const R_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const R_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const SECRET = process.env.SESSION_SECRET || "";
const SESSION_MS = 30 * 24 * 3600 * 1000;
const GMAIL_USER = (process.env.GMAIL_USER || "").trim();
const GMAIL_PASS = (process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, "");
const USE_GMAIL = !!(GMAIL_USER && GMAIL_PASS);
const USE_RESEND = !!(process.env.RESEND_API_KEY && process.env.EMAIL_FROM);

// ---------- Redis (Upstash REST) ----------
async function rcall(path, body) {
  const r = await fetch(R_URL + path, {
    method: "POST",
    headers: { Authorization: "Bearer " + R_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}
async function redis(cmd) {
  const j = await rcall("", cmd);
  if (j.error) throw new Error("redis: " + j.error);
  return j.result;
}
async function pipe(cmds) {
  const j = await rcall("/pipeline", cmds);
  return j.map((x) => {
    if (x.error) throw new Error("redis: " + x.error);
    return x.result;
  });
}
const CAS = "local c=redis.call('GET',KEYS[1]) if c==false then c='' end if c==ARGV[1] then redis.call('SET',KEYS[1],ARGV[2]) return 1 end return 0";
// Read-modify-write a JSON value atomically (retries if someone else wrote in between).
async function casJSON(key, mutate) {
  for (let i = 0; i < 6; i++) {
    const old = await redis(["GET", key]);
    const cur = old ? JSON.parse(old) : null;
    const next = mutate(cur);
    if (next === undefined) return cur;
    const ok = await redis(["EVAL", CAS, "1", key, old || "", JSON.stringify(next)]);
    if (Number(ok) === 1) return next;
  }
  throw new HttpError(409, "Busy, try again.");
}

class HttpError extends Error {
  constructor(status, msg) { super(msg); this.status = status; }
}

// ---------- helpers ----------
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
function sign(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const mac = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  return body + "." + mac;
}
function unsign(tok) {
  if (!tok || tok.indexOf(".") < 0) return null;
  const [body, mac] = tok.split(".");
  const want = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
  const a = Buffer.from(mac), b = Buffer.from(want);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const p = JSON.parse(Buffer.from(body, "base64url").toString());
    return p && p.exp > Date.now() ? p : null;
  } catch (e) { return null; }
}
function cookies(req) {
  const out = {};
  String(req.headers.cookie || "").split(";").forEach((c) => {
    const i = c.indexOf("=");
    if (i > 0) out[c.slice(0, i).trim()] = c.slice(i + 1).trim();
  });
  return out;
}
function sessionInfo(req) {
  const p = unsign(cookies(req).sid);
  return p && /^[0-9a-f]{32}$/.test(p.uid) ? p : null;
}
function sessionUid(req) {
  const p = sessionInfo(req);
  return p ? p.uid : null;
}
function sessionCookie(uid, via) {
  return "sid=" + sign({ uid, via, iat: Date.now(), exp: Date.now() + SESSION_MS }) + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=" + SESSION_MS / 1000;
}
const clean = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);
const HEX = /^[0-9a-f]{32}$/;
const DAYRE = /^\d{4}-\d{2}-\d{2}$/;
const COLOR = /^#[0-9a-fA-F]{6}$/;
const ID = /^[A-Za-z0-9]{3,30}$/;
const pairId = (a, b) => a + "_" + b;
const genId = () => Date.now().toString(36) + crypto.randomBytes(3).toString("hex");
const CODECH = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
function genCode() {
  let c = "";
  const b = crypto.randomBytes(8);
  for (let i = 0; i < 8; i++) c += CODECH[b[i] % CODECH.length];
  return c;
}
function send(res, status, obj, headers) {
  res.statusCode = status;
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  Object.keys(headers || {}).forEach((k) => res.setHeader(k, headers[k]));
  res.end(JSON.stringify(obj));
}
function page(res, status, title, bodyHtml, headers) {
  res.statusCode = status;
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  Object.keys(headers || {}).forEach((k) => res.setHeader(k, headers[k]));
  res.end('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + title +
    '</title><body style="font-family:Arial,Helvetica,sans-serif;max-width:30rem;margin:3rem auto;padding:0 1rem;line-height:1.5"><h1 style="font-size:1.4rem">' +
    title + "</h1>" + bodyHtml + "</body>");
}
async function readBody(req) {
  let b = req.body;
  if (b === undefined) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString("utf8");
    if (String(req.headers["content-type"] || "").includes("json")) {
      try { b = JSON.parse(raw || "{}"); } catch (e) { b = {}; }
    } else b = Object.fromEntries(new URLSearchParams(raw));
  }
  if (typeof b === "string") {
    try { b = JSON.parse(b); } catch (e) { b = Object.fromEntries(new URLSearchParams(b)); }
  }
  return b && typeof b === "object" ? b : {};
}
async function limit(key, max, ttl) {
  const n = await redis(["INCR", key]);
  if (Number(n) === 1) await redis(["EXPIRE", key, String(ttl)]);
  if (Number(n) > max) throw new HttpError(429, "Too many tries. Please wait a bit.");
}
const getP = async (uid) => {
  const s = await redis(["GET", "p:" + uid]);
  return s ? JSON.parse(s) : null;
};
function hashToList(raw) {
  if (!raw) return [];
  if (Array.isArray(raw)) { const o = []; for (let i = 1; i < raw.length; i += 2) o.push(raw[i]); return o; }
  return Object.values(raw);
}
const parse = (s) => { try { return JSON.parse(s); } catch (e) { return null; } };

// ---------- passwords and usernames ----------
const scrypt = (pw, salt) => new Promise((ok, no) => crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? no(e) : ok(k))));
async function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  return salt.toString("hex") + ":" + (await scrypt(pw, salt)).toString("hex");
}
async function checkPw(pw, stored) {
  if (!stored) { await scrypt(pw, Buffer.alloc(16)); return false; } // same work whether or not the account exists
  const [sh, kh] = stored.split(":");
  const k = await scrypt(pw, Buffer.from(sh, "hex"));
  const want = Buffer.from(kh, "hex");
  return k.length === want.length && crypto.timingSafeEqual(k, want);
}
const UNAME = /^[A-Za-z0-9_]{3,20}$/;
function checkUsername(u) {
  if (!UNAME.test(u)) throw new HttpError(400, "Usernames are 3 to 20 letters, numbers or underscores.");
}
function checkPassword(p) {
  if (typeof p !== "string" || p.length < 8 || p.length > 128) throw new HttpError(400, "Passwords need at least 8 characters.");
}
const clientIp = (req) => String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "x";

// ---------- accounts ----------
async function userFor(email) {
  const existing = await redis(["GET", "email:" + email]);
  if (existing) return existing;
  const uid = crypto.randomBytes(16).toString("hex");
  const ok = await redis(["SET", "email:" + email, uid, "NX"]);
  if (ok !== "OK") return redis(["GET", "email:" + email]);
  let code = null;
  for (let i = 0; i < 12 && !code; i++) {
    const c = genCode();
    if ((await redis(["SET", "code:" + c, uid, "NX"])) === "OK") code = c;
  }
  if (!code) throw new Error("could not allocate a friend code");
  await redis(["SET", "p:" + uid, JSON.stringify({ uid, email, code, name: "", bio: "", color: "", days: [], daysAt: 0, avatarV: 0, createdAt: Date.now() })]);
  return uid;
}
async function sendMail(to, subject, text, html) {
  if (USE_GMAIL) {
    const nodemailer = require("nodemailer");
    const tx = nodemailer.createTransport({
      host: process.env.SMTP_HOST || "smtp.gmail.com",
      port: Number(process.env.SMTP_PORT || 465),
      secure: (process.env.SMTP_SECURE || "true") !== "false",
      auth: { user: GMAIL_USER, pass: GMAIL_PASS },
      connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 15000,
    });
    try {
      await tx.sendMail({ from: { name: "Availability calendar", address: GMAIL_USER }, to, subject, text, html });
    } catch (e) {
      console.error("Gmail error", e.code, e.responseCode, e.message);
      const bad = e.code === "EAUTH" || e.responseCode === 535 || e.responseCode === 534;
      throw new HttpError(502, "Couldn\u2019t send the email." + (bad ? " Gmail refused the sign-in. Check GMAIL_USER and GMAIL_APP_PASSWORD." : ""));
    }
    return;
  }
  const r = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { Authorization: "Bearer " + process.env.RESEND_API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify({ from: process.env.EMAIL_FROM, to: [to], subject, text, html }),
  });
  if (!r.ok) {
    const txt = await r.text().catch(() => "");
    console.error("Resend error", r.status, txt);
    let m = "";
    try { m = JSON.parse(txt).message || ""; } catch (e) {}
    const hint = [401, 403, 422].indexOf(r.status) >= 0 && m ? " Resend said: " + clean(m, 160) : "";
    throw new HttpError(502, "Couldn\u2019t send the email." + hint);
  }
}
async function sendLoginEmail(email, link) {
  const text = "Open this link to sign in (it works once and expires in 15 minutes):\n\n" + link + "\n\nIf you didn't ask for this, you can ignore this email.";
  const html = '<p>Open this link to sign in. It works once and expires in 15 minutes.</p><p><a href="' + link + '">Sign in</a></p><p style="color:#666">If you didn\'t ask for this, you can ignore this email.</p>';
  await sendMail(email, "Your sign-in link", text, html);
}

// ---------- time zones and reminders ----------
function validTz(tz) {
  if (typeof tz !== "string" || !tz || tz.length > 64) return false;
  try { new Intl.DateTimeFormat("en-US", { timeZone: tz }); return true; } catch (e) { return false; }
}
const tzFmt = {};
function tzOffset(t, tz) {
  const f = tzFmt[tz] || (tzFmt[tz] = new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric" }));
  const o = {};
  f.formatToParts(new Date(t)).forEach((x) => { o[x.type] = x.value; });
  return Date.UTC(+o.year, +o.month - 1, +o.day, +o.hour, +o.minute, +o.second) - Math.floor(t / 1000) * 1000;
}
// "2030-06-15" + minutes after midnight, as seen on a clock in `tz`  ->  UTC milliseconds
function zonedToUtc(date, mins, tz) {
  const [y, m, d] = date.split("-").map(Number);
  const guess = Date.UTC(y, m - 1, d, 0, 0) + mins * 60000;
  const t0 = guess - tzOffset(guess, tz);
  return guess - tzOffset(t0, tz);
}
const esc = (x) => String(x).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function reminderMail(p, ev, authorName, now) {
  const tz = validTz(p.tz) ? p.tz : (ev.tz || "UTC");
  const when = new Intl.DateTimeFormat("en-US", { timeZone: tz, weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }).format(new Date(ev.startUtc));
  const mins = Math.max(1, Math.round((ev.startUtc - now) / 60000));
  const left = mins >= 120 ? Math.round(mins / 60) + " hours" : mins >= 60 ? "about an hour" : mins + (mins === 1 ? " minute" : " minutes");
  const owner = ev.authorId === p.uid ? "your" : clean(authorName || "A friend", 40) + "\u2019s";
  const tags = (ev.tags || []).join(", ");
  const len = ev.dur >= 60 ? Math.floor(ev.dur / 60) + " hr" + (ev.dur % 60 ? " " + (ev.dur % 60) + " min" : "") : ev.dur + " min";
  const line = owner + " " + ev.game + " session starts in " + left + ", at " + when + " (" + tz + "), and runs " + len + ".";
  const text = "Reminder: " + line + (tags ? "\nTags: " + tags : "") + "\n\nSee the details: " + SITE + "/#events\nTurn these emails off in Settings: " + SITE + "/#settings";
  const html = "<p><b>Reminder:</b> " + esc(line) + "</p>" + (tags ? "<p>Tags: " + esc(tags) + "</p>" : "") +
    '<p><a href="' + SITE + '/#events">See the details</a></p><p style="color:#666">Turn these emails off in <a href="' + SITE + '/#settings">Settings</a>.</p>';
  return { subject: "Starting soon: " + ev.game + " at " + when, text, html };
}
// Called every few minutes by an outside scheduler. Emails people whose chosen lead time has arrived.
async function runReminders(now) {
  const ids = await redis(["ZRANGEBYSCORE", "evt", String(now), String(now + 7 * 24 * 3600 * 1000)]);
  await redis(["ZREMRANGEBYSCORE", "evt", "-inf", String(now - 24 * 3600 * 1000)]);
  if (!ids.length) return { events: 0, sent: 0 };
  const owners = await redis(["MGET"].concat(ids.map((i) => "evo:" + i)));
  const authors = Array.from(new Set(owners.filter(Boolean)));
  if (!authors.length) return { events: 0, sent: 0 };
  const xs = await redis(["MGET"].concat(authors.map((a) => "evx:" + a)));
  const byAuthor = {};
  authors.forEach((a, i) => { byAuthor[a] = parse(xs[i]); });
  const events = [];
  ids.forEach((id, i) => {
    const a = owners[i], ev = a && byAuthor[a] && byAuthor[a].ev && byAuthor[a].ev[id];
    if (ev && ev.startUtc) events.push(Object.assign({}, ev, { authorId: a }));
  });
  if (!events.length) return { events: 0, sent: 0 };
  const nus = await redis(["SMEMBERS", "nu"]);
  if (!nus.length) return { events: events.length, sent: 0 };
  const [profs, aprofs] = await Promise.all([
    redis(["MGET"].concat(nus.map((u) => "p:" + u))),
    redis(["MGET"].concat(authors.map((a) => "p:" + a))),
  ]);
  const names = {};
  authors.forEach((a, i) => { const q = parse(aprofs[i]); names[a] = q && q.name; });
  const rqs = await pipe(nus.map((u) => ["HGETALL", "rq:" + u]));
  let sent = 0;
  for (let k = 0; k < nus.length; k++) {
    const u = nus[k], p = parse(profs[k]);
    if (!p || !p.setup || !p.email || !p.notify || !p.notify.on) continue;
    const friends = new Set();
    hashToList(rqs[k]).map(parse).forEach((r) => { if (r && r.status === "accepted") friends.add(r.from === u ? r.to : r.from); });
    for (const ev of events) {
      if (ev.authorId !== u && !friends.has(ev.authorId)) continue;
      if (!(now >= ev.startUtc - p.notify.lead * 60000 && now < ev.startUtc)) continue;
      if (sent >= 40) return { events: events.length, sent, more: true };
      if (Number(await redis(["SADD", "sent:" + ev.id, u])) !== 1) continue; // already emailed
      await redis(["EXPIRE", "sent:" + ev.id, String(9 * 24 * 3600)]);
      try {
        const m = reminderMail(p, ev, names[ev.authorId], now);
        await sendMail(p.email, m.subject, m.text, m.html);
        sent++;
      } catch (e) {
        console.error("reminder failed", e.message);
        await redis(["SREM", "sent:" + ev.id, u]); // try again on the next run
      }
    }
  }
  return { events: events.length, sent };
}

// ---------- reading ----------
async function sync(me, body) {
  const mlen = Math.max(0, parseInt(body.mlen, 10) || 0);
  const known = body.av && typeof body.av === "object" ? body.av : {};
  const reqs = hashToList(await redis(["HGETALL", "rq:" + me])).map(parse).filter(Boolean);
  const friends = [], pend = [];
  reqs.forEach((r) => {
    const o = r.from === me ? r.to : r.from;
    if (r.status === "accepted" && friends.indexOf(o) < 0) friends.push(o);
    else if (r.status === "pending" && pend.indexOf(o) < 0) pend.push(o);
  });
  const pUids = [me].concat(friends, pend.filter((u) => friends.indexOf(u) < 0));
  const evUids = [me].concat(friends);
  const cmds = [["MGET"].concat(pUids.map((u) => "p:" + u), evUids.map((u) => "evx:" + u))];
  if (mlen === 0) { cmds.push(["LLEN", "inbox:" + me]); cmds.push(["LRANGE", "inbox:" + me, "-300", "-1"]); }
  else cmds.push(["LRANGE", "inbox:" + me, String(mlen), "-1"]);
  const out = await pipe(cmds);
  const vals = out[0];
  const ps = {};
  pUids.forEach((u, i) => { const p = parse(vals[i]); if (p) ps[u] = p; });
  const members = [], avail = [];
  pUids.forEach((u) => {
    const p = ps[u];
    if (!p) return;
    members.push({ uid: u, code: p.code, name: p.name || "", color: p.color || "", avatarV: p.avatarV || 0 });
    if (evUids.indexOf(u) >= 0) avail.push({ uid: u, name: p.name || "", color: p.color || "", days: p.days || [], updatedAt: p.daysAt || 0 });
  });
  const need = members.filter((m) => m.avatarV > 0 && Number(known[m.uid]) !== m.avatarV);
  if (need.length) {
    const avs = await redis(["MGET"].concat(need.map((m) => "av:" + m.uid)));
    need.forEach((m, i) => { if (avs[i]) m.avatar = avs[i]; });
  }
  const events = [], comments = [], reactions = [];
  evUids.forEach((u, i) => {
    const x = parse(vals[pUids.length + i]);
    if (!x) return;
    const name = (ps[u] && ps[u].name) || "Someone";
    Object.values(x.ev || {}).forEach((e) => events.push(Object.assign({}, e, { authorId: u, authorName: name })));
    Object.values(x.cm || {}).forEach((c) => comments.push(c));
    Object.values(x.rx || {}).forEach((r) => reactions.push(r));
  });
  const lines = (mlen === 0 ? out[2] : out[1]) || [];
  const msgs = lines.map(parse).filter(Boolean);
  const newLen = mlen === 0 ? Number(out[1]) : mlen + lines.length;
  return { members, avail, events, comments, reactions, friendreqs: reqs, msgs, mlen: newLen };
}

// ---------- writing ----------
async function areFriends(a, b) {
  const [x, y] = await redis(["HMGET", "rq:" + a, pairId(a, b), pairId(b, a)]);
  return [x, y].some((s) => { const r = parse(s); return r && r.status === "accepted"; });
}
async function canSee(me, owner) { return me === owner || areFriends(me, owner); }

async function write(me, op, path, data) {
  const seg = String(path || "").split("/");
  const kind = seg[0], id = seg[1];
  data = data && typeof data === "object" ? data : {};
  if (op !== "set" && op !== "update" && op !== "delete") throw new HttpError(400, "Bad op");

  if (kind === "data") { // private per-user documents
    if (seg[1] !== "users" || seg[2] !== me || (seg[3] !== "profile" && seg[3] !== "plans") || seg.length !== 4) throw new HttpError(403, "Not allowed");
    await casJSON("priv:" + me, (cur) => {
      cur = cur || {};
      if (op === "delete") delete cur[seg[3]];
      else {
        const v = op === "update" ? Object.assign({}, cur[seg[3]] || {}, data) : data;
        if (JSON.stringify(v).length > 200000) throw new HttpError(413, "Too big");
        cur[seg[3]] = v;
      }
      return cur;
    });
    return;
  }

  if (kind === "avail" || kind === "members") {
    if (id !== me || op === "delete") throw new HttpError(403, "Not allowed");
    let av;
    if (kind === "members" && typeof data.avatar === "string") {
      if (data.avatar && !/^data:image\/(jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(data.avatar)) throw new HttpError(400, "Bad picture");
      if (data.avatar.length > 30000) throw new HttpError(413, "Picture too big");
      av = data.avatar;
    }
    const oldAv = av !== undefined ? await redis(["GET", "av:" + me]) : null;
    await casJSON("p:" + me, (p) => {
      if (!p) throw new HttpError(404, "No account");
      if (typeof data.color === "string" && (COLOR.test(data.color) || data.color === "")) p.color = data.color;
      if (kind === "avail" && Array.isArray(data.days)) {
        p.days = Array.from(new Set(data.days.filter((d) => typeof d === "string" && DAYRE.test(d)))).sort().slice(0, 1500);
        p.daysAt = Date.now();
      }
      if (av !== undefined && av !== (oldAv || "")) p.avatarV = av ? Date.now() : 0;
      return p;
    });
    if (av !== undefined && av !== (oldAv || "")) {
      if (av) await redis(["SET", "av:" + me, av]); else await redis(["DEL", "av:" + me]);
    }
    return;
  }

  if (kind === "events") {
    if (!ID.test(id || "")) throw new HttpError(400, "Bad id");
    if (op === "delete") {
      await casJSON("evx:" + me, (x) => {
        if (!x || !x.ev || !x.ev[id]) return undefined;
        delete x.ev[id];
        Object.keys(x.cm || {}).forEach((k) => { if (x.cm[k].eventId === id) delete x.cm[k]; });
        Object.keys(x.rx || {}).forEach((k) => { if (x.rx[k].eventId === id) delete x.rx[k]; });
        return x;
      });
      await redis(["DEL", "evo:" + id]);
      await redis(["ZREM", "evt", id]);
      await redis(["DEL", "sent:" + id]);
      return;
    }
    const start = Number(data.start), dur = Number(data.dur);
    if (!DAYRE.test(String(data.date || "")) || !(Number.isInteger(start) && start >= 0 && start <= 1439) || !(Number.isInteger(dur) && dur >= 1 && dur <= 720)) throw new HttpError(400, "Bad event");
    const game = clean(data.game, 60);
    if (!game) throw new HttpError(400, "Choose a game");
    const tags = (Array.isArray(data.tags) ? data.tags : []).slice(0, 10).map((t) => clean(t, 24)).filter(Boolean);
    const owner = await redis(["GET", "evo:" + id]);
    if (owner && owner !== me) throw new HttpError(403, "Not allowed");
    let tz = validTz(data.tz) ? data.tz : null;
    if (!tz) { const mine = await getP(me); if (mine && validTz(mine.tz)) tz = mine.tz; }
    const startUtc = tz ? zonedToUtc(data.date, start, tz) : null;
    await casJSON("evx:" + me, (x) => {
      x = x || { ev: {}, cm: {}, rx: {} };
      if (!x.ev[id] && Object.keys(x.ev).length >= 200) throw new HttpError(400, "Too many events");
      x.ev[id] = { id, date: data.date, start, dur, game, tags, tz, startUtc, createdAt: (x.ev[id] && x.ev[id].createdAt) || Date.now() };
      return x;
    });
    await redis(["SET", "evo:" + id, me]);
    if (startUtc !== null) await redis(["ZADD", "evt", String(startUtc), id]); else await redis(["ZREM", "evt", id]);
    await redis(["DEL", "sent:" + id]); // an edited time can be reminded again
    return;
  }

  if (kind === "comments" || kind === "reactions") {
    const sid = String(id || "");
    let eid, rid;
    if (kind === "comments") { eid = sid.split("-")[0]; rid = sid; if (!/^[A-Za-z0-9]{3,30}-[A-Za-z0-9]{3,30}$/.test(sid)) throw new HttpError(400, "Bad id"); }
    else { const m = /^([A-Za-z0-9]{3,30})_([0-4])_([0-9a-f]{32})$/.exec(sid); if (!m) throw new HttpError(400, "Bad id"); eid = m[1]; rid = sid; if (op !== "delete" && m[3] !== me) throw new HttpError(403, "Not allowed"); }
    const owner = await redis(["GET", "evo:" + eid]);
    if (!owner) { if (op === "delete") return; throw new HttpError(404, "No such event"); }
    if (op === "delete") {
      await casJSON("evx:" + owner, (x) => {
        if (!x) return undefined;
        const bucket = kind === "comments" ? x.cm : x.rx;
        const item = bucket && bucket[rid];
        if (!item) return undefined;
        const mine = kind === "comments" ? item.authorId === me : item.uid === me;
        if (!mine && owner !== me) throw new HttpError(403, "Not allowed");
        delete bucket[rid];
        return x;
      });
      return;
    }
    if (!(await canSee(me, owner))) throw new HttpError(403, "Not allowed");
    if (kind === "comments") {
      const text = clean(data.text, 280);
      if (!text) throw new HttpError(400, "Empty comment");
      const p = await getP(me);
      await casJSON("evx:" + owner, (x) => {
        if (!x || !x.ev || !x.ev[eid]) throw new HttpError(404, "No such event");
        x.cm = x.cm || {};
        if (Object.values(x.cm).filter((c) => c.eventId === eid).length >= 300) throw new HttpError(400, "Too many comments");
        x.cm[rid] = { id: rid, eventId: eid, text, authorId: me, authorName: (p && p.name) || "Someone", createdAt: Date.now() };
        return x;
      });
    } else {
      const emoji = Number(rid.split("_")[1]);
      await casJSON("evx:" + owner, (x) => {
        if (!x || !x.ev || !x.ev[eid]) throw new HttpError(404, "No such event");
        x.rx = x.rx || {};
        x.rx[rid] = { eventId: eid, emoji, uid: me };
        return x;
      });
    }
    return;
  }

  if (kind === "friendreqs") {
    const parts = String(id || "").split("_");
    if (parts.length !== 2 || !HEX.test(parts[0]) || !HEX.test(parts[1])) throw new HttpError(400, "Bad id");
    const [from, to] = parts;
    if (op === "set") {
      if (from !== me || to === me) throw new HttpError(403, "Not allowed");
      await limit("rl:fr:" + me, 40, 3600);
      if (!(await redis(["EXISTS", "p:" + to]))) throw new HttpError(404, "No such person");
      const [a, b] = await redis(["HMGET", "rq:" + me, pairId(me, to), pairId(to, me)]);
      const ex = parse(a) || parse(b);
      if (ex && ex.status !== "declined") return; // already pending or friends
      const doc = JSON.stringify({ id, from, to, ps: [from, to], status: "pending", createdAt: Date.now() });
      await pipe([["HSET", "rq:" + me, id, doc], ["HSET", "rq:" + to, id, doc]]);
      return;
    }
    if (op === "update") {
      if (to !== me) throw new HttpError(403, "Not allowed");
      const cur = parse(await redis(["HGET", "rq:" + me, id]));
      if (!cur || cur.to !== me) throw new HttpError(404, "No such request");
      if (data.status !== "accepted" && data.status !== "declined") throw new HttpError(400, "Bad status");
      cur.status = data.status;
      const doc = JSON.stringify(cur);
      await pipe([["HSET", "rq:" + me, id, doc], ["HSET", "rq:" + from, id, doc]]);
      return;
    }
    if (from !== me && to !== me) throw new HttpError(403, "Not allowed");
    await pipe([["HDEL", "rq:" + from, id], ["HDEL", "rq:" + to, id]]);
    return;
  }

  if (kind === "msgs") {
    if (op !== "set" || !ID.test(id || "")) throw new HttpError(op === "set" ? 400 : 403, "Not allowed");
    const to = String(data.to || "");
    const text = clean(data.text, 500);
    if (!HEX.test(to) || !text) throw new HttpError(400, "Bad message");
    if (!(await areFriends(me, to))) throw new HttpError(403, "You can only message friends");
    await limit("rl:msg:" + me, 40, 60);
    const doc = JSON.stringify({ id, from: me, to, ps: [me, to], text, createdAt: Date.now() });
    await pipe([["RPUSH", "inbox:" + me, doc], ["RPUSH", "inbox:" + to, doc]]);
    return;
  }

  throw new HttpError(404, "Unknown path");
}

// ---------- request handler ----------
module.exports = async function handler(req, res) {
  try {
    if (!R_URL || !R_TOKEN || !SECRET || SECRET.length < 16 || !(USE_GMAIL || USE_RESEND)) {
      console.error("Missing configuration: check KV_REST_API_URL, KV_REST_API_TOKEN, SESSION_SECRET (16+ chars), and GMAIL_USER + GMAIL_APP_PASSWORD (or RESEND_API_KEY + EMAIL_FROM)");
      return send(res, 500, { error: "The server isn\u2019t set up yet." });
    }
    const url = new URL(req.url, "http://x");
    const qaction = url.searchParams.get("action") || "";

    if (qaction === "cron") {
      const secret = process.env.CRON_SECRET || "";
      if (secret.length < 16) return send(res, 500, { error: "CRON_SECRET isn\u2019t set up (16+ characters)." });
      const auth = String(req.headers.authorization || "");
      const given = auth.startsWith("Bearer ") ? auth.slice(7) : url.searchParams.get("key") || "";
      const a = crypto.createHash("sha256").update(given).digest(), b = crypto.createHash("sha256").update(secret).digest();
      if (!crypto.timingSafeEqual(a, b)) return send(res, 401, { error: "Unauthorized" });
      return send(res, 200, await runReminders(Date.now()));
    }
    if (req.method === "GET" && qaction === "verify") {
      const t = url.searchParams.get("token") || "";
      if (!/^[0-9a-f]{48}$/.test(t)) return page(res, 400, "Link problem", "<p>That sign-in link isn\u2019t valid.</p>");
      return page(res, 200, "Finish signing in",
        '<p>Press the button to finish signing in.</p><form method="POST" action="/api/app?action=verify"><input type="hidden" name="token" value="' + t +
        '"><button style="font-size:1rem;padding:.6rem 1.2rem">Sign in</button></form>');
    }
    if (req.method !== "POST") return send(res, 405, { error: "Use POST" });

    const origin = req.headers.origin;
    if (origin) {
      const host = req.headers["x-forwarded-host"] || req.headers.host;
      if (origin !== new URL(SITE).origin && origin !== "https://" + host) return send(res, 403, { error: "Bad origin" });
    }
    const body = await readBody(req);
    const action = String(body.action || qaction);

    if (action === "login") {
      const email = clean(body.email, 254).toLowerCase();
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new HttpError(400, "Enter a valid email address.");
      const ip = clientIp(req);
      await limit("rl:login:" + email, 5, 900);
      await limit("rl:loginip:" + ip, 20, 900);
      const token = crypto.randomBytes(24).toString("hex");
      await redis(["SET", "lt:" + sha(token), email, "EX", "900"]);
      await sendLoginEmail(email, SITE + "/api/app?action=verify&token=" + token);
      return send(res, 200, { ok: true });
    }
    if (action === "verify") {
      const t = String(body.token || "");
      const email = /^[0-9a-f]{48}$/.test(t) ? await redis(["GETDEL", "lt:" + sha(t)]) : null;
      if (!email) return page(res, 400, "Link expired", '<p>This sign-in link has expired or was already used. Go back to the site and ask for a new one.</p><p><a href="/">Back to the site</a></p>');
      const uid = await userFor(email);
      res.setHeader("Set-Cookie", sessionCookie(uid, "email"));
      res.setHeader("Location", "/#friends");
      res.setHeader("Cache-Control", "no-store");
      res.statusCode = 303;
      return res.end();
    }
    if (action === "login_pw") {
      const id = clean(body.id, 254).toLowerCase();
      const pw = typeof body.password === "string" ? body.password : "";
      if (!id || !pw) throw new HttpError(400, "Enter your username and password.");
      await limit("rl:pwid:" + id, 8, 900);
      await limit("rl:pwip:" + clientIp(req), 40, 900);
      const uid = id.indexOf("@") > 0 ? await redis(["GET", "email:" + id]) : await redis(["GET", "un:" + id]);
      const stored = uid ? await redis(["GET", "pw:" + uid]) : null;
      const ok = await checkPw(pw, stored);
      if (!uid || !ok) throw new HttpError(401, "Wrong username or password. If you haven\u2019t set a password yet, use the email link.");
      return send(res, 200, { ok: true }, { "Set-Cookie": sessionCookie(uid, "pw") });
    }
    if (action === "logout") {
      return send(res, 200, { ok: true }, { "Set-Cookie": "sid=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0" });
    }

    const me = sessionUid(req);
    if (!me) return send(res, 401, { error: "signin" });
    const p = await getP(me);
    if (!p) return send(res, 401, { error: "signin" });

    if (action === "whoami") {
      if (validTz(body.tz) && body.tz !== p.tz) await casJSON("p:" + me, (q) => { q.tz = body.tz; return q; });
      return send(res, 200, { uid: me, email: p.email, username: p.name || "", setup: !!p.setup, notify: p.notify || { on: false, lead: 30 } });
    }
    if (action === "setup") {
      if (p.setup) throw new HttpError(400, "Your account is already set up.");
      const u = clean(body.username, 20);
      checkUsername(u);
      checkPassword(body.password);
      const lo = u.toLowerCase();
      if ((await redis(["SET", "un:" + lo, me, "NX"])) !== "OK" && (await redis(["GET", "un:" + lo])) !== me) throw new HttpError(409, "That username is taken.");
      await redis(["SET", "pw:" + me, await hashPw(body.password)]);
      await casJSON("p:" + me, (q) => { q.name = u; q.setup = true; return q; });
      return send(res, 200, { ok: true });
    }
    if (!p.setup) return send(res, 403, { error: "setup" });
    if (action === "notify") {
      const on = body.on === true, lead = Math.round(Number(body.lead));
      if (!(lead >= 5 && lead <= 10080)) throw new HttpError(400, "Choose between 5 minutes and 7 days.");
      await casJSON("p:" + me, (q) => { q.notify = { on, lead }; if (validTz(body.tz)) q.tz = body.tz; return q; });
      await redis([on ? "SADD" : "SREM", "nu", me]);
      return send(res, 200, { ok: true });
    }
    if (action === "username") {
      await limit("rl:un:" + me, 10, 3600);
      const u = clean(body.username, 20);
      checkUsername(u);
      const lo = u.toLowerCase(), oldLo = String(p.name || "").toLowerCase();
      if (lo !== oldLo && (await redis(["SET", "un:" + lo, me, "NX"])) !== "OK" && (await redis(["GET", "un:" + lo])) !== me) throw new HttpError(409, "That username is taken.");
      await casJSON("p:" + me, (q) => { q.name = u; return q; });
      if (oldLo && lo !== oldLo && (await redis(["GET", "un:" + oldLo])) === me) await redis(["DEL", "un:" + oldLo]);
      return send(res, 200, { ok: true });
    }
    if (action === "password") {
      await limit("rl:pwchg:" + me, 10, 900);
      checkPassword(body.password);
      const sess = sessionInfo(req);
      const fresh = sess && sess.via === "email" && Date.now() - sess.iat < 30 * 60 * 1000;
      if (body.current) {
        if (!(await checkPw(String(body.current), await redis(["GET", "pw:" + me])))) throw new HttpError(403, "Your current password is wrong.");
      } else if (!fresh) throw new HttpError(403, "Enter your current password.");
      await redis(["SET", "pw:" + me, await hashPw(body.password)]);
      return send(res, 200, { ok: true });
    }
    if (action === "sync") return send(res, 200, await sync(me, body));
    if (action === "write") { await write(me, String(body.op), String(body.path), body.data); return send(res, 200, { ok: true }); }
    if (action === "read") {
      const seg = String(body.path || "").split("/");
      if (seg[0] !== "data" || seg[1] !== "users" || seg[2] !== me || seg.length !== 4) throw new HttpError(403, "Not allowed");
      const priv = parse(await redis(["GET", "priv:" + me])) || {};
      return send(res, 200, { exists: priv[seg[3]] !== undefined, data: priv[seg[3]] || null });
    }
    if (action === "lookup") {
      await limit("rl:lk:" + me, 40, 3600);
      const code = String(body.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (code.length !== 8) return send(res, 200, { member: null });
      const uid = await redis(["GET", "code:" + code]);
      const q = uid ? await getP(uid) : null;
      if (!q) return send(res, 200, { member: null });
      const av = q.avatarV ? await redis(["GET", "av:" + uid]) : "";
      return send(res, 200, { member: { uid, code: q.code, name: q.name || "", color: q.color || "", avatarV: q.avatarV || 0, avatar: av || "" } });
    }
    return send(res, 400, { error: "Unknown action" });
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message });
    console.error(e);
    return send(res, 500, { error: "Something went wrong." });
  }
};
