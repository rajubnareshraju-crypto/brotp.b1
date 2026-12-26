'use strict';
/**
 * BR OTP Dashboard — Complete Backend Server
 * Node.js + Express + MySQL + express-session
 */

require('dotenv').config();

const express       = require('express');
const session       = require('express-session');
const MySQLStore    = require('express-mysql-session')(session);
const bcrypt        = require('bcryptjs');
const path          = require('path');
const fs            = require('fs');
const crypto        = require('crypto');
const multer        = require('multer');
const db            = require('./db/pool');
const nodemailer    = require('nodemailer');
const sandOrd       = require('./lib/sand-ord');

// ── Outbound mail (ORD receipt on upload) ───────────────────────────────────
// Every uploaded ORD PDF always goes to ORD_OFFICE_MAIL plus any user-added
// addresses. Needs SMTP_PASSWORD (Gmail app password) in .env to actually send.
const MAIL_FROM_NAME = process.env.SMTP_FROM_NAME || 'BR OTP';
const ORD_OFFICE_MAIL = String(process.env.ORD_OFFICE_MAIL || 'brotp.in1@gmail.com').trim().toLowerCase();
const MAIL_FROM_ADDR = String(process.env.SMTP_USER || process.env.SMTP_FROM || ORD_OFFICE_MAIL).trim();
const SMTP_HOST = process.env.SMTP_HOST || 'smtp.gmail.com';
const SMTP_PORT = parseInt(process.env.SMTP_PORT || '587', 10);
const SMTP_PASSWORD = process.env.SMTP_PASSWORD || process.env.SMTP_PASS || '';
const ORD_MAIL_MAX = 200;
const mailConfigured = !!SMTP_PASSWORD;
const mailer = mailConfigured
  ? nodemailer.createTransport({
      host: SMTP_HOST,
      port: SMTP_PORT,
      secure: SMTP_PORT === 465,
      auth: { user: MAIL_FROM_ADDR, pass: SMTP_PASSWORD },
    })
  : null;

const http           = require('http');
const { WebSocketServer } = require('ws');

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Telangana districts reference data (for /api/telangana-addresses) ───────
// District IDs/names are the REAL values captured live from the government
// booking portal's own rdselstckpoint response (Order/NEWBOOKING.aspx) — not
// guessed. Mandal/village lists are NOT filled in here: those endpoints
// (PopulateDelMandals / PopulateDelVillages) require an authenticated portal
// session (ASP.NET_SessionId + STicket header + Referer token), so this
// backend cannot call them directly. They need to come from a userscript
// that's already on the booking page with a live session (e.g.
// District_Bubble_Yard_Sync) forwarding the mandal/village lists it sees
// back to this server to cache — same pattern as today-quantities.
function loadTelanganaSeed() {
  try {
    const raw = fs.readFileSync(path.join(__dirname, 'data', 'telangana-addresses.json'), 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && Object.keys(parsed).length) return parsed;
  } catch (_) {}
  return {};
}
const TELANGANA_ADDRESSES = loadTelanganaSeed();

// Live portal mandal/village cache (filled by userscript forward) overlays seed data
const ADDRESS_LIVE_CACHE = Object.create(null);
function mergeTelanganaAddresses() {
  const out = JSON.parse(JSON.stringify(TELANGANA_ADDRESSES));
  Object.keys(ADDRESS_LIVE_CACHE).forEach((dId) => {
    const live = ADDRESS_LIVE_CACHE[dId];
    if (!out[dId]) out[dId] = { label: live.label || dId, mandals: {} };
    if (live.label) out[dId].label = live.label;
    out[dId].mandals = out[dId].mandals || {};
    Object.keys(live.mandals || {}).forEach((mId) => {
      const lm = live.mandals[mId];
      const cur = out[dId].mandals[mId] || { label: lm.label || mId, villages: {} };
      cur.label = lm.label || cur.label || mId;
      cur.villages = Object.assign({}, cur.villages || {}, lm.villages || {});
      out[dId].mandals[mId] = cur;
    });
  });
  return out;
}

// ── AES helpers for SSMMS passwords ──────────────────────────────────────────
const AES_KEY = Buffer.from(
  (process.env.AES_KEY || '').padEnd(32, '0').slice(0, 32)
);
function aesEncrypt(text) {
  const iv  = crypto.randomBytes(16);
  const c   = crypto.createCipheriv('aes-256-cbc', AES_KEY, iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return iv.toString('hex') + ':' + enc.toString('hex');
}
function aesDecrypt(enc) {
  try {
    const [ivHex, dataHex] = enc.split(':');
    const iv   = Buffer.from(ivHex, 'hex');
    const data = Buffer.from(dataHex, 'hex');
    const d    = crypto.createDecipheriv('aes-256-cbc', AES_KEY, iv);
    return Buffer.concat([d.update(data), d.final()]).toString('utf8');
  } catch { return ''; }
}
global.aesEncrypt = aesEncrypt;
global.aesDecrypt = aesDecrypt;

// Tolerant JSON.parse — legacy/migrated rows may hold plain (non-JSON) strings.
function safeJsonParse(raw, fallback) {
  if (raw === null || raw === undefined || raw === '') return fallback;
  try { return JSON.parse(raw); } catch { return fallback; }
}
global.safeJsonParse = safeJsonParse;

// ── Session store ─────────────────────────────────────────────────────────────
const sessionStore = new MySQLStore({
  createDatabaseTable: false,
  schema: {
    tableName:   'sessions',
    columnNames: { session_id: 'sid', expires: 'expires', data: 'data' },
  },
}, db.pool);

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public'), {
  etag: true,
  lastModified: true,
  setHeaders(res, filePath) {
    if (/\.(?:js|css|png|jpe?g|gif|svg|webp|woff2?|ico)$/i.test(filePath)) {
      res.setHeader('Cache-Control', 'public, max-age=3600');
    } else {
      res.setHeader('Cache-Control', 'no-store');
    }
  },
}));

// Trust the Nginx reverse proxy so req.secure reflects the real client
// protocol (needed once HTTPS/SSL termination is added at Nginx).
app.set('trust proxy', 1);

app.use(session({
  key:               'br_sid',
  secret:            process.env.SESSION_SECRET || 'BR-OTP-SUPER-SECRET-CHANGE-ME',
  store:             sessionStore,
  resave:            false,
  saveUninitialized: false,
  cookie: {
    // IMPORTANT: this was `process.env.NODE_ENV === 'production'`, which
    // forces the "Secure" cookie flag whenever NODE_ENV=production — but a
    // Secure cookie is silently refused by the browser on a plain-HTTP site.
    // That's exactly why login worked (200 OK) but every request right
    // after it came back 401/403 "Forbidden" — the session cookie never
    // actually got stored. Controlled by COOKIE_SECURE instead now: leave
    // it unset/false while running on HTTP, set COOKIE_SECURE=true in your
    // .env once brotp.in is served over HTTPS.
    secure:   process.env.COOKIE_SECURE === 'true',
    httpOnly: true,
    maxAge:   8 * 60 * 60 * 1000,   // 8 hours
    sameSite: 'lax',
  },
}));

// ── Auth middleware ───────────────────────────────────────────────────────────
function requireUser(req, res, next) {
  if (!req.session?.userId) return res.status(401).json({ error: 'Unauthorized' });
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session?.userId || req.session.role !== 'admin')
    return res.status(403).json({ error: 'Forbidden' });
  next();
}
// Admin can also act as a user (admin-view mode)
async function requireUserOrAdmin(req, res, next) {
  if (!req.session?.userId) return res.status(401).json({ error: 'Unauthorized' });
  // Real-time cutoff: a session created before the subscription expired must
  // NOT keep working after it expires — re-check on every request, not just
  // at login. Admin accounts are exempt (matches the login-route exception).
  if (req.session.role !== 'admin') {
    const ok = await tokenIsValid(req.session.token);
    if (!ok) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: 'Subscription expired', expired: true });
    }
  }
  next();
}

// Same as requireUserOrAdmin, but also accepts a bare `token` in the request
// body/query — needed for routes that Tampermonkey scripts (GK_Counter etc.)
// call directly from a *different* domain (the SSMMS/NEWBOOKING portal), where
// there is no BR OTP session cookie to send. The dashboard UI keeps working
// exactly as before via req.session; the script path is additive.
// Single source of truth for "is this token allowed to do anything right now" —
// used by every Tampermonkey-facing route below (OTP capture, race lock, daily
// counter, booking history, etc.) so that an expired/deactivated subscription
// stops ALL of them at once, not just the dashboard login screen.
// Short TTL cache — District_Bubble polls every ms; avoid DB on every hit.
// `reason` is cached alongside `ok` so /api/check-token and
// /api/check-race-token can answer from here too. Those two run on every
// userscript page load and used to issue their own `users` SELECT every time,
// which put a DB round-trip in front of every script start.
const TOKEN_OK_CACHE = new Map(); // token -> { ok, reason, exp }
const TOKEN_OK_TTL_MS = 15000;

async function tokenStatus(token) {
  if (!token) return { ok: false, reason: 'no_credentials' };
  const cached = TOKEN_OK_CACHE.get(token);
  if (cached && cached.exp > Date.now()) return cached;
  const [rows] = await db.query(
    'SELECT is_active, subscription_end FROM users WHERE token=? LIMIT 1', [token]
  );
  let ok = false, reason = 'invalid_token';
  if (rows.length) {
    const u = rows[0];
    ok = !!u.is_active;
    if (!ok) reason = 'inactive';
    if (ok && u.subscription_end) {
      const today = new Date(); today.setHours(0, 0, 0, 0);
      if (new Date(u.subscription_end) < today) { ok = false; reason = 'expired'; }
    }
  }
  const entry = { ok, reason: ok ? '' : reason, exp: Date.now() + TOKEN_OK_TTL_MS };
  TOKEN_OK_CACHE.set(token, entry);
  return entry;
}

async function tokenIsValid(token) {
  return (await tokenStatus(token)).ok;
}

// Instant yard lookup for Bubble — written on every dashboard yard change
const LIVE_YARD_MEM = new Map(); // key -> { yard, source, ts }
function liveYardKey(token, kind, id) {
  return String(token) + '|' + kind + ':' + String(id || '');
}
function setLiveYardMem(token, yard, meta) {
  const y = String(yard || '').trim();
  const source = (meta && meta.source) || 'write';
  const ts = Date.now();
  const entry = {
    yard: y, source, ts,
    pcScope: meta && meta.pcScope ? normalizePcScope(meta.pcScope) : '',
  };
  LIVE_YARD_MEM.set(liveYardKey(token, 'latest', ''), entry);
  if (meta && meta.pcScope) {
    LIVE_YARD_MEM.set(liveYardKey(token, 'pc', normalizePcScope(meta.pcScope)), entry);
  }
  if (meta && meta.browserId) {
    LIVE_YARD_MEM.set(liveYardKey(token, 'bid', meta.browserId), entry);
  }
}
function getLiveYardMem(token, bid, pcScope) {
  if (bid) {
    const e = LIVE_YARD_MEM.get(liveYardKey(token, 'bid', bid));
    if (e && e.yard) return e;
  }
  const scope = normalizePcScope(pcScope);
  if (scope) {
    const e = LIVE_YARD_MEM.get(liveYardKey(token, 'pc', scope));
    if (e && e.yard) return e;
  }
  const latest = LIVE_YARD_MEM.get(liveYardKey(token, 'latest', ''));
  if (latest && latest.yard) return latest;
  return null;
}

const DIST_TIMER_DEFAULTS = { retryInterval: 30, clickDelay: 730 };
const DIST_TIMER_MEM = new Map();
function distTimerKey(token, pcScope) {
  return String(token) + '|' + normalizePcScope(pcScope);
}
function clampDistMs(n, def, min, max) {
  const v = parseInt(n, 10);
  if (!Number.isFinite(v)) return def;
  return Math.max(min, Math.min(max, v));
}
function setDistTimerMem(token, pcScope, retryInterval, clickDelay) {
  DIST_TIMER_MEM.set(distTimerKey(token, pcScope), {
    retryInterval: clampDistMs(retryInterval, DIST_TIMER_DEFAULTS.retryInterval, 1, 5000),
    clickDelay: clampDistMs(clickDelay, DIST_TIMER_DEFAULTS.clickDelay, 0, 30000),
  });
}
function getDistTimerMem(token, pcScope) {
  const exact = DIST_TIMER_MEM.get(distTimerKey(token, pcScope));
  if (exact) return exact;
  const want = String(normalizePcScope(pcScope) || '').replace(/-/g, '').toLowerCase();
  let fallback = null;
  for (const [k, v] of DIST_TIMER_MEM) {
    if (!String(k).startsWith(String(token) + '|')) continue;
    const pc = k.slice(String(token).length + 1);
    if (want && pc.replace(/-/g, '').toLowerCase() === want) return v;
    fallback = v;
  }
  return fallback || { ...DIST_TIMER_DEFAULTS };
}
async function hydrateDistTimerMem() {
  const [rows] = await db.query(
    'SELECT token, pc_scope, retry_interval, click_delay FROM pc_district_bubble_timers'
  ).catch(() => [[]]);
  DIST_TIMER_MEM.clear();
  (rows || []).forEach((r) => {
    setDistTimerMem(r.token, r.pc_scope, r.retry_interval, r.click_delay);
  });
}
async function districtTimersMapForToken(token) {
  const out = {};
  for (const [k, v] of DIST_TIMER_MEM) {
    if (!String(k).startsWith(String(token) + '|')) continue;
    out[k.slice(String(token).length + 1)] = v;
  }
  return out;
}

async function requireUserOrToken(req, res, next) {
  if (req.session?.userId) return next();
  const token = req.body?.token || req.query?.token;
  if (token && await tokenIsValid(token)) { req.tokenAuth = token; return next(); }
  return res.status(401).json({ error: 'Unauthorized' });
}

// ── Helper: get effective token for current session ───────────────────────────
async function ensureYardTables() {
  await db.query(`CREATE TABLE IF NOT EXISTS pc_bubble_yards (
    token VARCHAR(64) NOT NULL,
    pc_scope VARCHAR(64) NOT NULL DEFAULT '',
    yard VARCHAR(256) NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, pc_scope)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS district_contacts (
    token VARCHAR(64) NOT NULL,
    username VARCHAR(128) NOT NULL,
    district_label VARCHAR(256) NOT NULL DEFAULT '',
    district_short VARCHAR(128) NOT NULL DEFAULT '',
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, username)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS resume_shortly_schedule (
    token VARCHAR(64) NOT NULL,
    times TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(
    'ALTER TABLE user_settings ADD COLUMN lid_district_show TINYINT(1) NOT NULL DEFAULT 1'
  ).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS counter_browser_slots (
    token VARCHAR(64) NOT NULL,
    next_slot INT NOT NULL DEFAULT 1,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  // Permanent Saved Vehicles (shortcut → full number + address) for Counter box fill
  await db.query(`CREATE TABLE IF NOT EXISTS master_vehicles (
    id INT NOT NULL AUTO_INCREMENT,
    token VARCHAR(64) NOT NULL,
    shortcut VARCHAR(64) NOT NULL,
    vehicle_number VARCHAR(64) NOT NULL,
    address TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_token_shortcut (token, shortcut),
    KEY idx_token (token)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(
    'ALTER TABLE master_vehicles ADD UNIQUE KEY uq_token_shortcut (token, shortcut)'
  ).catch(() => null);
  // Arrival-order round-robin so N browsers can share M login IDs
  // (e.g. 8 IDs × 4 browsers = 32). Not IP-sticky.
  await db.query(`CREATE TABLE IF NOT EXISTS login_share_cursor (
    token VARCHAR(64) NOT NULL,
    pc_scope VARCHAR(64) NOT NULL DEFAULT '',
    next_index INT NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, pc_scope)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS login_share_wave (
    token VARCHAR(64) NOT NULL,
    pc_scope VARCHAR(64) NOT NULL DEFAULT '',
    wave VARCHAR(48) NOT NULL DEFAULT '',
    next_index INT NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, pc_scope, wave)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(
    "ALTER TABLE browser_login_bindings ADD COLUMN share_wave VARCHAR(48) NOT NULL DEFAULT ''"
  ).catch(() => null);
  await db.query(
    'ALTER TABLE user_settings ADD COLUMN login_share_waves TEXT NULL'
  ).catch(() => null);
  await db.query(
    'ALTER TABLE user_settings ADD COLUMN login_share_per_id INT NOT NULL DEFAULT 4'
  ).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS address_live_cache (
    district_id VARCHAR(16) NOT NULL,
    payload LONGTEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (district_id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  // addressConfig JSON exceeds old varchar(128); delivery labels can exceed 64
  await db.query('ALTER TABLE daily_vehicles MODIFY COLUMN address TEXT NOT NULL').catch(() => null);
  await db.query('ALTER TABLE daily_vehicles MODIFY COLUMN delivery VARCHAR(255) NOT NULL DEFAULT \'\'').catch(() => null);
  await db.query('ALTER TABLE daily_vehicles ADD COLUMN login_username VARCHAR(16) NULL').catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS pc_district_bubble_timers (
    token VARCHAR(64) NOT NULL,
    pc_scope VARCHAR(64) NOT NULL DEFAULT '',
    retry_interval INT NOT NULL DEFAULT 30,
    click_delay INT NOT NULL DEFAULT 730,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, pc_scope)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS pc_timer_switch (
    token VARCHAR(64) NOT NULL,
    pc_scope VARCHAR(64) NOT NULL DEFAULT '',
    tab_id INT NOT NULL DEFAULT 1,
    label VARCHAR(32) NOT NULL DEFAULT '',
    from_time VARCHAR(32) NOT NULL DEFAULT '',
    to_time VARCHAR(32) NOT NULL DEFAULT '',
    null_timers TEXT NULL,
    login_click_slots TEXT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, pc_scope, tab_id)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  // Migrate older single-tab schema (PK token,pc_scope; column `mode`) → multi-tab.
  // Each ALTER is a no-op (harmless error) once the new columns/PK already exist.
  await db.query("ALTER TABLE pc_timer_switch ADD COLUMN tab_id INT NOT NULL DEFAULT 1").catch(() => null);
  await db.query("ALTER TABLE pc_timer_switch ADD COLUMN label VARCHAR(32) NOT NULL DEFAULT ''").catch(() => null);
  await db.query("ALTER TABLE pc_timer_switch ADD COLUMN is_live TINYINT(1) NOT NULL DEFAULT 0").catch(() => null);
  await db.query("ALTER TABLE pc_timer_switch DROP PRIMARY KEY, ADD PRIMARY KEY (token, pc_scope, tab_id)").catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS pc_timer_presets (
    token VARCHAR(64) NOT NULL,
    kind VARCHAR(32) NOT NULL,
    presets TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (token, kind)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS ord_records (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    token VARCHAR(64) NOT NULL,
    ord_number VARCHAR(32) NOT NULL,
    ord_category ENUM('regular','random','numbers') NOT NULL DEFAULT 'regular',
    delivery_status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    delivery_check_pending TINYINT(1) NOT NULL DEFAULT 0,
    last_fetched_ts BIGINT NULL,
    last_fetch_error TEXT NULL,
    pdf_data JSON NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_token_ord (token, ord_number),
    KEY idx_token_cat (token, ord_category)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query('ALTER TABLE ord_records ADD COLUMN delivery_check_pending TINYINT(1) NOT NULL DEFAULT 0').catch(() => null);
  await db.query('ALTER TABLE ord_records ADD COLUMN last_fetched_ts BIGINT NULL').catch(() => null);
  await db.query('ALTER TABLE ord_records ADD COLUMN last_fetch_error TEXT NULL').catch(() => null);
  await db.query('ALTER TABLE ord_records ADD COLUMN pdf_data JSON NULL').catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS tracked_numbers (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    token VARCHAR(64) NOT NULL,
    mobile VARCHAR(20) NOT NULL,
    added_ts BIGINT NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_token_mobile (token, mobile)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await db.query(`CREATE TABLE IF NOT EXISTS ord_email_settings (
    token VARCHAR(64) NOT NULL,
    enabled TINYINT(1) NOT NULL DEFAULT 1,
    recipients TEXT NOT NULL,
    PRIMARY KEY (token)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`).catch(() => null);
  await hydrateDistTimerMem();
}

async function loadAddressLiveCache() {
  const [rows] = await db.query('SELECT district_id, payload FROM address_live_cache').catch(() => [[]]);
  (rows || []).forEach((r) => {
    try {
      const p = JSON.parse(r.payload || '{}');
      if (p && typeof p === 'object') ADDRESS_LIVE_CACHE[String(r.district_id)] = p;
    } catch (_) {}
  });
  const tree = mergeTelanganaAddresses();
  let mandals = 0, villages = 0;
  Object.keys(tree).forEach((dId) => {
    const ms = (tree[dId] && tree[dId].mandals) || {};
    Object.keys(ms).forEach((mid) => {
      mandals += 1;
      villages += Object.keys((ms[mid] && ms[mid].villages) || {}).length;
    });
  });
  console.log('[ADDR] seed+cache districts=' + Object.keys(tree).length
    + ' live=' + Object.keys(ADDRESS_LIVE_CACHE).length
    + ' mandals=' + mandals + ' villages=' + villages);
}

async function nextBrowserSlot(token) {
  const t = String(token || '').trim();
  if (!t) return 1;
  await db.query(
    `INSERT INTO counter_browser_slots (token, next_slot) VALUES (?, 2)
     ON DUPLICATE KEY UPDATE next_slot = next_slot + 1`,
    [t]
  ).catch(() => null);
  const [rows] = await db.query(
    'SELECT next_slot FROM counter_browser_slots WHERE token=? LIMIT 1', [t]
  ).catch(() => [[]]);
  // After increment, next_slot is the NEXT value; assigned slot is next_slot - 1
  const next = parseInt(rows[0]?.next_slot, 10);
  if (!Number.isFinite(next) || next < 2) return 1;
  return next - 1;
}

async function resetBrowserSlots(token) {
  const t = String(token || '').trim();
  if (!t) return;
  await db.query(
    `INSERT INTO counter_browser_slots (token, next_slot) VALUES (?, 1)
     ON DUPLICATE KEY UPDATE next_slot = 1`,
    [t]
  ).catch(() => null);
}

// Default until AutoFill sends SHARE_WAVES. Per-token times in user_settings.login_share_waves.
const DEFAULT_BROWSERS_PER_ID = 4;
const DEFAULT_LOGIN_SHARE_WAVES = [
  { start: '09:00', clear: '09:50' },
  { start: '10:00', clear: '16:50' },
  { start: '17:00', clear: '08:59' },
];

function parseHmIst(s) {
  const m = String(s || '').trim().match(/^(\d{1,2}):(\d{2})/);
  if (!m) return NaN;
  return parseInt(m[1], 10) * 60 + parseInt(m[2], 10);
}

function istNowParts() {
  const p = {};
  new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: false
  }).formatToParts(new Date()).forEach((x) => { p[x.type] = x.value; });
  let hour = parseInt(p.hour, 10);
  if (!Number.isFinite(hour) || hour === 24) hour = 0;
  return {
    date: p.year + '-' + p.month + '-' + p.day,
    hm: hour * 60 + (parseInt(p.minute, 10) || 0),
  };
}

function istAddDays(dateStr, delta) {
  const p = String(dateStr || '').split('-').map(Number);
  if (p.length < 3 || !Number.isFinite(p[0])) return dateStr;
  const d = new Date(Date.UTC(p[0], p[1] - 1, p[2] + delta));
  return d.getUTCFullYear()
    + '-' + String(d.getUTCMonth() + 1).padStart(2, '0')
    + '-' + String(d.getUTCDate()).padStart(2, '0');
}

function normalizeShareWaves(raw) {
  let list = raw;
  if (typeof list === 'string') {
    try { list = JSON.parse(list); } catch { return null; }
  }
  if (!Array.isArray(list)) return null;
  const out = [];
  for (const w of list) {
    if (!w || typeof w !== 'object') continue;
    const start = String(w.start || w.from || '').trim();
    const clear = String(w.clear || w.end || w.to || '').trim();
    if (!Number.isFinite(parseHmIst(start)) || !Number.isFinite(parseHmIst(clear))) continue;
    out.push({ start, clear });
    if (out.length >= 12) break;
  }
  return out.length ? out : null;
}

function currentLoginShareWave(waves) {
  const list = normalizeShareWaves(waves) || DEFAULT_LOGIN_SHARE_WAVES;
  const now = istNowParts();
  for (const w of list) {
    const start = parseHmIst(w.start);
    const clear = parseHmIst(w.clear);
    if (!Number.isFinite(start) || !Number.isFinite(clear)) continue;
    const overnight = clear <= start;
    let active = false;
    let waveDate = now.date;
    if (overnight) {
      active = now.hm >= start || now.hm < clear;
      if (now.hm < clear) waveDate = istAddDays(now.date, -1);
    } else {
      active = now.hm >= start && now.hm < clear;
    }
    if (active) return { wave: waveDate + '|' + w.start, start: w.start, clear: w.clear };
  }
  return null;
}

// First bind does not wait for the next start clock. In a clear-gap
// (e.g. 4:50–5:00) keep the upcoming wave so browsers can fill now;
// expire still wipes the previous wave.
function nextLoginShareWave(waves) {
  const list = normalizeShareWaves(waves) || DEFAULT_LOGIN_SHARE_WAVES;
  const now = istNowParts();
  let best = null;
  let bestDelta = Infinity;
  for (const w of list) {
    const start = parseHmIst(w.start);
    if (!Number.isFinite(start)) continue;
    let date = now.date;
    let delta = start - now.hm;
    if (delta < 0) {
      date = istAddDays(now.date, 1);
      delta += 24 * 60;
    }
    if (delta < bestDelta) {
      bestDelta = delta;
      best = { wave: date + '|' + String(w.start).trim(), start: w.start, clear: w.clear };
    }
  }
  return best;
}

function effectiveLoginShareWave(waves) {
  return currentLoginShareWave(waves) || nextLoginShareWave(waves);
}

async function saveShareConfig(token, msg) {
  const t = String(token || '').trim();
  if (!t || !msg || typeof msg !== 'object') return;
  const n = parseInt(msg.browsersPerId ?? msg.BROWSERS_PER_ID, 10);
  const perId = Number.isFinite(n) && n > 0 ? Math.min(32, n) : null;
  const waves = normalizeShareWaves(msg.shareWaves || msg.SHARE_WAVES);
  if (msg.shareTimers === false || msg.shareTimers === 0 || msg.SHARE_TIMERS_ON === 0) {
    await db.query(
      `INSERT INTO user_settings (token, login_share_waves, login_share_per_id)
       VALUES (?, '', ?)
       ON DUPLICATE KEY UPDATE
         login_share_waves = '',
         login_share_per_id = COALESCE(?, login_share_per_id)`,
      [t, perId, perId]
    ).catch(() => null);
    return;
  }
  if (!waves && perId == null) return;
  const wavesJson = waves ? JSON.stringify(waves) : null;
  await db.query(
    `INSERT INTO user_settings (token, login_share_waves, login_share_per_id)
     VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE
       login_share_waves = COALESCE(?, login_share_waves),
       login_share_per_id = COALESCE(?, login_share_per_id)`,
    [t, wavesJson, perId != null ? perId : DEFAULT_BROWSERS_PER_ID, wavesJson, perId]
  ).catch(() => null);
}

async function loadShareConfig(token) {
  const [rows] = await db.query(
    'SELECT login_share_waves, login_share_per_id FROM user_settings WHERE token=? LIMIT 1',
    [token]
  ).catch(() => [[]]);
  const row = rows[0] || {};
  const waves = normalizeShareWaves(row.login_share_waves) || [];
  const perId = parseInt(row.login_share_per_id, 10);
  return {
    waves,
    perId: Number.isFinite(perId) && perId > 0 ? perId : 1,
  };
}

async function expireShareWavesForToken(token) {
  const t = String(token || '').trim();
  if (!t) return;
  const cfg = await loadShareConfig(t);
  if (!cfg.waves.length) return;
  const cur = effectiveLoginShareWave(cfg.waves);
  try {
    if (cur) {
      const [b] = await db.query(
        `DELETE FROM browser_login_bindings
         WHERE token=? AND share_wave <> '' AND share_wave IS NOT NULL AND share_wave <> ?`,
        [t, cur.wave]
      );
      const [w] = await db.query(
        'DELETE FROM login_share_wave WHERE token=? AND wave <> ?',
        [t, cur.wave]
      );
      const n = (b.affectedRows || 0) + (w.affectedRows || 0);
      if (n) console.log('[LOGIN-SHARE] expire token=' + t + ' keep=' + cur.wave + ' deleted=' + n);
    }
  } catch (e) {
    console.error('[LOGIN-SHARE] expire error:', e.message);
  }
}

async function expireShareWaves() {
  const [tokens] = await db.query(
    `SELECT token FROM (
       SELECT DISTINCT token FROM browser_login_bindings WHERE share_wave <> '' AND share_wave IS NOT NULL
       UNION
       SELECT DISTINCT token FROM login_share_wave
     ) x`
  ).catch(() => [[]]);
  for (const row of tokens || []) {
    await expireShareWavesForToken(row.token);
  }
}

function parseShareOpts(msg) {
  const src = msg && typeof msg === 'object' ? msg : {};
  const n = parseInt(src.browsersPerId ?? src.shareCount ?? src.BROWSERS_PER_ID, 10);
  const browsersPerId = Number.isFinite(n) && n > 0 ? n : 1;
  let shareWave = String(src.shareWave || src.wave || '').trim().slice(0, 48);
  const roundRobin = !!(src.roundRobin || src.share) && browsersPerId > 1;
  if (roundRobin && !shareWave) {
    const ist = new Date().toLocaleString('en-CA', { timeZone: 'Asia/Kolkata', hour12: false }).slice(0, 10);
    shareWave = ist;
  }
  return { roundRobin, browsersPerId, shareWave };
}

async function tryResolveShare(token, browserId, ip, pcScope, opts) {
  await saveShareConfig(token, opts);
  await expireShareWavesForToken(token);
  const share = parseShareOpts(opts);
  // Original AutoFill never sends roundRobin. Do not hijack its 1:1 fill path.
  if (!(share.roundRobin && share.browsersPerId > 1)) return null;
  const cfg = await loadShareConfig(token);
  let wave = share.shareWave || 'open';
  if (cfg.waves.length) {
    const eff = effectiveLoginShareWave(cfg.waves);
    if (eff) wave = eff.wave;
  }
  return resolveLoginRoundRobin(
    token, browserId, ip, pcScope, share.browsersPerId, wave
  );
}

/** Sticky BID→ID: once bound, keep until SHARE_WAVES wipe or manual release. */
async function findStickyLoginBinding(token, browserId, pcScope, preferWave) {
  const scope = normalizePcScope(pcScope);
  const wave = String(preferWave || '').trim();
  const [rows] = await db.query(
    `SELECT b.id AS bindingId, b.ssmms_id, b.share_wave, s.username, s.password, s.pc_scope,
            s.bubble_yard, s.login_timer, s.vehicle_timer
     FROM browser_login_bindings b
     JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
     WHERE b.token=? AND b.browser_id=?
       AND (? = '' OR s.pc_scope = ?)
     ORDER BY
       (b.share_wave = ?) DESC,
       ((b.share_wave = '' OR b.share_wave IS NULL)) DESC,
       b.last_seen DESC
     LIMIT 1`,
    [token, browserId, scope, scope, wave]
  );
  return rows[0] || null;
}

/**
 * Cyberfox / fresh login often regenerates BID while proxy IP stays the same.
 * Stick by IP within the current share wave so reload does not need Release.
 */
async function findStickyLoginBindingByIp(token, ipNorm, pcScope, preferWave) {
  const ip = String(ipNorm || '').trim();
  if (!ip) return null;
  const scope = normalizePcScope(pcScope);
  const wave = String(preferWave || '').trim();
  const [rows] = await db.query(
    `SELECT b.id AS bindingId, b.ssmms_id, b.share_wave, s.username, s.password, s.pc_scope,
            s.bubble_yard, s.login_timer, s.vehicle_timer
     FROM browser_login_bindings b
     JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
     WHERE b.token=? AND b.ip=?
       AND (? = '' OR s.pc_scope = ?)
       AND (
         (? <> '' AND b.share_wave = ?)
         OR (? = '' AND (b.share_wave = '' OR b.share_wave IS NULL))
       )
     ORDER BY b.last_seen DESC
     LIMIT 1`,
    [token, ip, scope, scope, wave, wave, wave]
  );
  return rows[0] || null;
}

async function touchLoginBinding(bindingId, browserId, ipNorm) {
  await db.query(
    'UPDATE browser_login_bindings SET browser_id=?, ip=?, last_seen=NOW() WHERE id=?',
    [browserId, ipNorm || null, bindingId]
  ).catch(() => null);
}

async function reclaimLoginBinding(token, bindingId, browserId, ipNorm) {
  const bid = String(browserId || '').trim();
  if (!bid || !bindingId) return;
  // Drop any orphan row for the new BID so UNIQUE(token,browser_id) allows reclaim.
  await db.query(
    'DELETE FROM browser_login_bindings WHERE token=? AND browser_id=? AND id<>?',
    [token, bid, bindingId]
  ).catch(() => null);
  await touchLoginBinding(bindingId, bid, ipNorm);
}

/** Keep share cursor aligned with live bindings (BID churn / single Release). */
async function syncShareCursorFromBindings(token, pcScope, wave) {
  const t = String(token || '').trim();
  const scope = normalizePcScope(pcScope);
  const w = String(wave || '').trim().slice(0, 48);
  if (!t || !w) return;
  const [[{ n }]] = await db.query(
    scope
      ? `SELECT COUNT(*) AS n FROM browser_login_bindings b
         JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
         WHERE b.token=? AND b.share_wave=? AND s.pc_scope=?`
      : `SELECT COUNT(*) AS n FROM browser_login_bindings
         WHERE token=? AND share_wave=?`,
    scope ? [t, w, scope] : [t, w]
  ).catch(() => [[{ n: 0 }]]);
  const count = parseInt(n, 10) || 0;
  await db.query(
    `INSERT INTO login_share_wave (token, pc_scope, wave, next_index)
     VALUES (?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE next_index = LEAST(next_index, VALUES(next_index))`,
    [t, scope, w, count]
  ).catch(() => null);
  // If cursor drifted above live binds, snap down so freed slots can be claimed.
  await db.query(
    'UPDATE login_share_wave SET next_index=? WHERE token=? AND pc_scope=? AND wave=? AND next_index > ?',
    [count, t, scope, w, count]
  ).catch(() => null);
}

async function claimShareSlot(token, pcScope, wave, maxSlots) {
  const t = String(token || '').trim();
  const scope = normalizePcScope(pcScope);
  const w = String(wave || '').trim().slice(0, 48);
  const cap = Math.max(0, parseInt(maxSlots, 10) || 0);
  if (!t) return { ok: false, idx: -1 };
  const conn = await db.pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      'SELECT next_index FROM login_share_wave WHERE token=? AND pc_scope=? AND wave=? FOR UPDATE',
      [t, scope, w]
    );
    let assigned = 0;
    if (!rows.length) {
      if (cap <= 0) {
        await conn.rollback();
        return { ok: false, idx: -1 };
      }
      await conn.execute(
        'INSERT INTO login_share_wave (token, pc_scope, wave, next_index) VALUES (?, ?, ?, 1)',
        [t, scope, w]
      );
      assigned = 0;
    } else {
      assigned = parseInt(rows[0].next_index, 10) || 0;
      if (assigned >= cap) {
        await conn.rollback();
        return { ok: false, idx: assigned };
      }
      await conn.execute(
        'UPDATE login_share_wave SET next_index = next_index + 1 WHERE token=? AND pc_scope=? AND wave=?',
        [t, scope, w]
      );
    }
    await conn.commit();
    return { ok: true, idx: assigned };
  } catch (e) {
    try { await conn.rollback(); } catch (_) {}
    throw e;
  } finally {
    conn.release();
  }
}

async function resetShareCursor(token, pcScope) {
  const t = String(token || '').trim();
  if (!t) return;
  if (pcScope == null) {
    await db.query('DELETE FROM login_share_cursor WHERE token=?', [t]).catch(() => null);
    await db.query('DELETE FROM login_share_wave WHERE token=?', [t]).catch(() => null);
    return;
  }
  const scope = normalizePcScope(pcScope);
  await db.query(
    'DELETE FROM login_share_cursor WHERE token=? AND pc_scope=?',
    [t, scope]
  ).catch(() => null);
  await db.query(
    'DELETE FROM login_share_wave WHERE token=? AND pc_scope=?',
    [t, scope]
  ).catch(() => null);
}

function ordRecordMobile(pdfData) {
  let p = pdfData;
  if (typeof p === 'string') {
    try { p = JSON.parse(p); } catch { p = {}; }
  }
  if (!p || typeof p !== 'object') return '';
  const d = String(p.customerMobile || '').replace(/\D/g, '');
  return d.length > 10 ? d.slice(-10) : d;
}

function loginUsernameMobile(username) {
  const d = String(username || '').replace(/\D/g, '');
  return d.length > 10 ? d.slice(-10) : d;
}

function startOfLocalDayMs() {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

/** Login IDs with portal-confirmed undelivered ORD, or delivered today — do not fill. */
async function heldLoginMobiles(token) {
  const held = new Set();
  const [rows] = await db.query(
    'SELECT delivery_status, pdf_data FROM ord_records WHERE token=?',
    [token]
  ).catch(() => [[]]);
  const day0 = startOfLocalDayMs();
  (rows || []).forEach((row) => {
    const mob = ordRecordMobile(row.pdf_data);
    if (mob.length !== 10) return;
    const st = String(row.delivery_status || '').toUpperCase();
    if (st === 'NOT_DELIVERED') {
      held.add(mob);
      return;
    }
    if (st !== 'DELIVERED') return;
    let p = row.pdf_data;
    if (typeof p === 'string') {
      try { p = JSON.parse(p); } catch { p = {}; }
    }
    const dts = Number((p && p.deliveryTs) || 0);
    if (dts >= day0) held.add(mob);
  });
  return held;
}

function isHeldLoginUsername(held, username) {
  const m = loginUsernameMobile(username);
  return m.length === 10 && held && held.has(m);
}

async function credsFromIdRow(token, row, browserId, cached) {
  const scope = row.pc_scope || '';
  return {
    success: true,
    username: row.username,
    password: aesDecrypt(row.password),
    browserId,
    pcScope: scope,
    districtBubbleYard: await effectiveBubbleYard(token, row.bubble_yard, scope),
    ...(await mergedOtpTimers(token, scope, row.login_timer, row.vehicle_timer)),
    cached: !!cached,
  };
}

async function resolveLoginRoundRobin(token, browserId, ip, pcScope, browsersPerId, shareWave) {
  const scope = normalizePcScope(pcScope);
  const ipNorm = (ip || '').trim();
  const wave = String(shareWave || '').trim().slice(0, 48);
  const perId = Math.max(1, parseInt(browsersPerId, 10) || 1);
  const held = await heldLoginMobiles(token);

  const [settingsRows] = await db.query(
    'SELECT login_ids_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  if (settingsRows[0]?.login_ids_enabled === 0) {
    return { success: false, message: 'login_ids_disabled' };
  }

  // Sticky for this BID until wave wipe / manual release — NOT on every page reload.
  // Booked / Hold IDs are dropped so AutoFill cannot keep filling them.
  const sticky = await findStickyLoginBinding(token, browserId, scope, wave);
  if (sticky && isHeldLoginUsername(held, sticky.username)) {
    await db.query('DELETE FROM browser_login_bindings WHERE id=?', [sticky.bindingId]).catch(() => null);
    console.log('[LOGIN-SHARE] drop-held-sticky token=' + token
      + ' user=' + sticky.username + ' bid=' + browserId);
  } else if (sticky) {
    await touchLoginBinding(sticky.bindingId, browserId, ipNorm);
    return credsFromIdRow(token, sticky, browserId, true);
  }

  // Same proxy IP + new BID (fresh page) → reclaim old binding, do not reshuffle.
  const stickyIp = await findStickyLoginBindingByIp(token, ipNorm, scope, wave);
  if (stickyIp && isHeldLoginUsername(held, stickyIp.username)) {
    await db.query('DELETE FROM browser_login_bindings WHERE id=?', [stickyIp.bindingId]).catch(() => null);
    console.log('[LOGIN-SHARE] drop-held-ip-sticky token=' + token
      + ' user=' + stickyIp.username + ' ip=' + ipNorm);
  } else if (stickyIp) {
    await reclaimLoginBinding(token, stickyIp.bindingId, browserId, ipNorm);
    console.log('[LOGIN-SHARE] ip-sticky token=' + token
      + ' scope=' + (scope || '(global)')
      + ' wave=' + wave
      + ' bid=' + browserId
      + ' ip=' + ipNorm
      + ' user=' + stickyIp.username);
    return credsFromIdRow(token, stickyIp, browserId, true);
  }

  const [allIds] = await db.query(
    scope
      ? `SELECT id, username, password, pc_scope, bubble_yard, login_timer, vehicle_timer
         FROM ssmms_ids WHERE token=? AND pc_scope=?
         ORDER BY sort_order ASC, id ASC`
      : `SELECT id, username, password, pc_scope, bubble_yard, login_timer, vehicle_timer
         FROM ssmms_ids WHERE token=?
         ORDER BY pc_scope ASC, sort_order ASC, id ASC`,
    scope ? [token, scope] : [token]
  );
  if (!allIds.length) {
    if (scope) {
      const [[{ inScope }]] = await db.query(
        'SELECT COUNT(*) AS inScope FROM ssmms_ids WHERE token=? AND pc_scope=?',
        [token, scope]
      );
      return { success: false, message: inScope ? 'pool_empty' : 'pool_empty_scope' };
    }
    return { success: false, message: 'no_free_ids' };
  }
  const pool = allIds.filter((r) => !isHeldLoginUsername(held, r.username));
  if (!pool.length) {
    return { success: false, message: 'no_free_ids' };
  }

  const maxSlots = pool.length * perId;
  await syncShareCursorFromBindings(token, scope, wave);
  let slot = await claimShareSlot(token, scope, wave, maxSlots);
  if (!slot.ok) {
    // Cursor may have drifted after single Release — sync + retry once.
    await syncShareCursorFromBindings(token, scope, wave);
    slot = await claimShareSlot(token, scope, wave, maxSlots);
  }
  if (!slot.ok) {
    // Last chance: IP binding from empty-wave / prior wave still present.
    const againIp = await findStickyLoginBindingByIp(token, ipNorm, scope, wave);
    if (againIp && !isHeldLoginUsername(held, againIp.username)) {
      await reclaimLoginBinding(token, againIp.bindingId, browserId, ipNorm);
      return credsFromIdRow(token, againIp, browserId, true);
    }
    console.log('[LOGIN-SHARE] DENIED token=' + token
      + ' scope=' + (scope || '(global)')
      + ' wave=' + wave
      + ' bid=' + browserId
      + ' ip=' + (ipNorm || '-')
      + ' cap=' + maxSlots
      + ' perId=' + perId);
    return { success: false, message: 'no_free_ids' };
  }
  const pick = pool[slot.idx % pool.length];
  // Never overwrite an existing BID→ID on conflict (sticky). Only refresh ip/seen.
  await db.query(
    `INSERT INTO browser_login_bindings (token, browser_id, ssmms_id, ip, share_wave)
     VALUES (?,?,?,?,?)
     ON DUPLICATE KEY UPDATE ip=VALUES(ip), last_seen=NOW()`,
    [token, browserId, pick.id, ipNorm || null, wave]
  );
  // If a concurrent request already bound this BID, return that sticky ID (not pick).
  const after = await findStickyLoginBinding(token, browserId, scope, wave);
  if (after && !isHeldLoginUsername(held, after.username)) {
    console.log('[LOGIN-SHARE] token=' + token
      + ' scope=' + (scope || '(global)')
      + ' wave=' + wave
      + ' bid=' + browserId
      + ' idx=' + slot.idx
      + '/' + maxSlots
      + ' user=' + after.username
      + ' perId=' + perId
      + (after.ssmms_id === pick.id ? '' : ' (sticky-kept)'));
    return credsFromIdRow(token, after, browserId, after.ssmms_id !== pick.id);
  }
  console.log('[LOGIN-SHARE] token=' + token
    + ' scope=' + (scope || '(global)')
    + ' wave=' + wave
    + ' bid=' + browserId
    + ' idx=' + slot.idx
    + '/' + maxSlots
    + ' user=' + pick.username
    + ' perId=' + perId);
  return credsFromIdRow(token, pick, browserId, false);
}

// Same shortcuts GK/BR_Counter 7.4 uses — server always returns {value,label} objects.
const COUNTER_ADDRESS_SHORTCUTS = {
  HYD: {
    name: 'HYD',
    district: { value: '16', label: 'HYDERABAD' },
    mandal: { value: '82', label: 'HMDA' },
    village: { value: '167', label: 'HMDA' },
  },
  MEDCHAL: {
    name: 'MEDCHAL',
    district: { value: '33', label: 'MEDCHAL' },
    mandal: { value: '04', label: 'Kapra' },
    village: { value: '003', label: 'Cherlapally' },
  },
};

function addrPartValue(p, fallback) {
  if (p == null || p === '') return String(fallback == null ? '' : fallback);
  if (typeof p === 'object') return String(p.value != null ? p.value : (fallback || ''));
  return String(p);
}
function addrPartLabel(p, fallback) {
  if (p && typeof p === 'object') return String(p.label || p.value || fallback || '');
  return String(p || fallback || '');
}

function normalizeAddressConfig(cfg) {
  if (!cfg || typeof cfg !== 'object') return null;
  const scName = String(cfg.name || cfg.delivery || '').trim().toUpperCase();
  const sc = COUNTER_ADDRESS_SHORTCUTS[scName] || COUNTER_ADDRESS_SHORTCUTS.HYD;
  const district = {
    value: addrPartValue(cfg.district, sc.district.value),
    label: addrPartLabel(cfg.district, sc.district.label),
  };
  const mandal = {
    value: addrPartValue(cfg.mandal, sc.mandal.value),
    label: addrPartLabel(cfg.mandal, sc.mandal.label),
  };
  const village = {
    value: addrPartValue(cfg.village, sc.village.value),
    label: addrPartLabel(cfg.village, sc.village.label),
  };
  if (!district.value || district.value === '00') return null;
  if (!mandal.value || !village.value) return null;
  return { name: scName || sc.name, district, mandal, village };
}

function shortcutFromDelivery(text) {
  const raw = String(text || '').trim().toUpperCase();
  if (!raw) return '';
  if (COUNTER_ADDRESS_SHORTCUTS[raw]) return raw;
  const first = raw.split(/[\/|,]/)[0].trim();
  if (COUNTER_ADDRESS_SHORTCUTS[first]) return first;
  if (first.indexOf('HYDERABAD') === 0 || first === 'HYD') return 'HYD';
  if (first.indexOf('MEDCHAL') === 0) return 'MEDCHAL';
  return '';
}

function parseStoredAddressConfig(address, delivery) {
  const raw = String(address || '').trim();
  if (raw.startsWith('{')) {
    try {
      const cfg = JSON.parse(raw);
      const norm = normalizeAddressConfig(cfg);
      if (norm) return norm;
    } catch (_) {}
  }
  const key = shortcutFromDelivery(raw) || shortcutFromDelivery(delivery);
  if (key && COUNTER_ADDRESS_SHORTCUTS[key]) {
    return normalizeAddressConfig(COUNTER_ADDRESS_SHORTCUTS[key]);
  }
  return null;
}

function htmlDecodeYard(s) {
  return String(s || '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&#(\d+);/g, (_, n) => {
      const code = parseInt(n, 10);
      return Number.isFinite(code) ? String.fromCharCode(code) : ' ';
    })
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}
function yardKey(s) {
  return htmlDecodeYard(s).toLowerCase();
}
function yardsMatch(a, b) {
  const x = yardKey(a);
  const y = yardKey(b);
  if (!x || !y) return false;
  if (x === y || x.includes(y) || y.includes(x)) return true;
  const nx = x.replace(/^\d+[).\-\s]+/, '').trim();
  const ny = y.replace(/^\d+[).\-\s]+/, '').trim();
  return !!(nx && ny && (nx === ny || nx.includes(ny) || ny.includes(nx)));
}

function isYardShellNumber(n) {
  const s = String(n || '').trim();
  return !s || s === '__YARD__';
}

function shapeDailyVehicleRow(r) {
  const number = String(r.vehicle_number || r.vehicle || '').trim();
  const delivery = String(r.delivery || '').trim();
  const address = String(r.address || '').trim();
  const addressConfig = parseStoredAddressConfig(address, delivery);
  const out = {
    id: r.id,
    yard: r.yard,
    number,
    vehicle: number,
    delivery: addressConfig ? (addressConfig.name || delivery) : delivery,
    address: addressConfig ? '' : address,
    pcScope: r.pc_scope || r.pcScope || '',
    sortOrder: r.sort_order != null ? r.sort_order : r.sortOrder,
    randomToken: r.random_token || r.randomToken || null,
  };
  if (addressConfig) out.addressConfig = addressConfig;
  return out;
}

async function yardMapsForToken(token) {
  const bubbleYards = {};
  const pcBubbleYards = {};
  const [ids] = await db.query(
    'SELECT id, bubble_yard FROM ssmms_ids WHERE token=?', [token]
  ).catch(() => [[]]);
  ids.forEach(r => {
    if (r.bubble_yard) bubbleYards[r.id] = r.bubble_yard;
  });
  const [pcs] = await db.query(
    'SELECT pc_scope, yard FROM pc_bubble_yards WHERE token=? AND yard<>\'\'', [token]
  ).catch(() => [[]]);
  pcs.forEach(r => {
    if (r.yard) pcBubbleYards[r.pc_scope || ''] = r.yard;
  });
  return { bubbleYards, pcBubbleYards };
}

function normalizePcScope(raw) {
  if (raw == null || raw === '') return '';
  const s = String(raw).trim();
  if (!s || /^global$/i.test(s)) return '';
  return s.replace(/\s+/g, '-').replace(/[^a-zA-Z0-9._-]/g, '').slice(0, 48);
}

// GK_OTP_Submit 2.4.8 only accepts HH:MM:SS:MS (2-digit hour + millis).
function normalizeOtpSubmitTime(s) {
  const v = String(s || '').trim();
  if (!v) return '';
  const m = v.match(/^(\d{1,2}):([0-5]\d):([0-5]\d)(?:[:.](\d{1,3}))?$/);
  if (!m) return v;
  const h = Number(m[1]);
  if (!Number.isFinite(h) || h > 23) return v;
  const pad = (x, n) => String(x).padStart(n, '0');
  return `${pad(m[1], 2)}:${pad(m[2], 2)}:${pad(m[3], 2)}:${pad(m[4] || '0', 3)}`;
}

// Per-ID yard first. If the ID has none, use that PC's header yard so
// District_Bubble can select the stockyard set on the Login IDs card.
async function effectiveBubbleYard(token, idYard, pcScope) {
  const id = String(idYard || '').trim();
  if (id) return id;
  const scope = normalizePcScope(pcScope);
  if (!scope) return '';
  const [rows] = await db.query(
    'SELECT yard FROM pc_bubble_yards WHERE token=? AND pc_scope=? LIMIT 1',
    [token, scope]
  ).catch(() => [[]]);
  return String(rows[0]?.yard || '').trim();
}

function usernameDigits(u) {
  let d = String(u || '').replace(/\D/g, '');
  if (d.length === 12 && d.startsWith('91')) d = d.slice(2);
  if (d.length === 11 && d.startsWith('0')) d = d.slice(1);
  return d;
}

function districtShortCode(label, short) {
  const MAP = {
    'ADILABAD': 'ADB',
    'BHADRADRI': 'BHK', 'BHADRADRI KOTHAGUDEM': 'BHK',
    'HYDERABAD': 'HYD',
    'JAGITIAL': 'JGL', 'JAGITYAL': 'JGL', 'JAGITHYAL': 'JGL',
    'JANGAON': 'JGN',
    'JAYASHANKAR': 'JSB', 'JAYASHANKAR BHUPALPALLY': 'JSB',
    'JOGULAMBA': 'GWL', 'JOGULAMBA GADWAL': 'GWL',
    'KAMAREDDY': 'KMR',
    'KARIMNAGAR': 'KRM',
    'KHAMMAM': 'KHM',
    'KUMURAM BHEEM': 'KBA', 'KUMARAMBHEEM': 'KBA', 'KUMARAMBHEEM ASIFABAD': 'KBA',
    'MAHABUBABAD': 'MBD',
    'MAHABUBNAGAR': 'MBN',
    'MANCHERIAL': 'MNC',
    'MEDAK': 'MDK',
    'MEDCHAL': 'MDC', 'MEDCHAL MALKAJGIRI': 'MDC',
    'MULUGU': 'MLG',
    'NAGARKURNOOL': 'NKL',
    'NALGONDA': 'NLG',
    'NARAYANPET': 'NPT',
    'NIRMAL': 'NRM',
    'NIZAMABAD': 'NIZ', 'NIZ': 'NIZ',
    'PEDDAPALLI': 'PDP',
    'RAJANNA': 'RJS', 'RAJANNA SIRCILLA': 'RJS', 'RAJANNA SIRICILLA': 'RJS',
    'RANGA REDDY': 'RR', 'RANGAREDDY': 'RR',
    'SANGAREDDY': 'SRD',
    'SIDDIPET': 'SDP',
    'SURYAPET': 'SRT',
    'VIKARABAD': 'VKB',
    'WANAPARTHY': 'WNP',
    'WARANGAL RURAL': 'WGR',
    'WARANGAL URBAN': 'WGU', 'WARANGAL': 'WGU',
    'YADADRI': 'YDR', 'YADADRI BHUVANAGIRI': 'YDR',
    'YADADRI BHONGIR': 'YDR', 'YADADRI BHONGIRI': 'YDR',
  };
  function lookup(raw) {
    const u = String(raw || '').trim().toUpperCase().replace(/\s+/g, ' ');
    if (!u) return '';
    if (MAP[u]) return MAP[u];
    for (const [k, v] of Object.entries(MAP)) {
      if (u.startsWith(k) || u.includes(k)) return v;
    }
    const first = u.split(/[\s-]/)[0];
    if (MAP[first]) return MAP[first];
    return '';
  }
  const fromLabel = lookup(label);
  if (fromLabel) return fromLabel;
  const fromShort = lookup(short);
  if (fromShort) return fromShort;
  const s = String(short || '').trim().toUpperCase();
  if (/^[A-Z]{2,4}$/.test(s)) return s;
  return '';
}

function normalizeLoginClickSlots(slots) {
  if (!slots || typeof slots !== 'object' || Array.isArray(slots)) return slots || null;
  const out = { ...slots };
  const fb10 = out.fallbackMs10 != null ? out.fallbackMs10 : out.fallbackMs;
  const fbOther = out.fallbackMsOther != null ? out.fallbackMsOther : out.fallbackMs;
  if (out.gt == null && fb10 != null && Number.isFinite(Number(fb10))) out.gt = Number(fb10);
  if (out.fallbackMs10 == null && out.gt != null && Number.isFinite(Number(out.gt))) {
    out.fallbackMs10 = Number(out.gt);
  }
  if (out.fallbackMs10 == null && fb10 != null) out.fallbackMs10 = Number(fb10);
  if (out.fallbackMsOther == null && fbOther != null) out.fallbackMsOther = Number(fbOther);
  return out;
}

function phonesEqual(a, b) {
  const da = usernameDigits(a);
  const db = usernameDigits(b);
  if (!da || !db) return String(a || '').toUpperCase() === String(b || '').toUpperCase();
  return da === db || da.slice(-10) === db.slice(-10);
}

/** Same key the NLF script uses: 10-digit phone, else uppercase username. */
function normalizeRacePhone(phone) {
  const raw = String(phone || '').replace(/\s+/g, '').trim();
  if (!raw) return '';
  const d = usernameDigits(raw);
  if (d.length >= 10) return d.slice(-10);
  return raw.toUpperCase();
}

/** Form arrived: LOGIN_SUCCESS (OTP hook) or NEWBOOKING.aspx / BOOKINGHOME (page=BOOKING). */
function isLoginSuccessPage(page) {
  const p = String(page || '').toUpperCase();
  if (!p) return false;
  return /LOGIN_SUCCESS/.test(p)
    || /NEWBOOKING/.test(p)
    || /BOOKINGHOME/.test(p)
    || p === 'BOOKING'
    || /^BOOKING(\b|_)/.test(p);
}

/** Who may send CALLOGIN. Not a dashboard Login Success row. */
function isLoginPermitPage(page) {
  const p = String(page || '').toUpperCase().replace(/\s+/g, '');
  return p === 'PERMIT' || p === 'LOGIN_PERMIT' || p === 'ATTEMPT';
}

async function getEffectiveToken(req) {
  if (req.tokenAuth) return req.tokenAuth;
  if (req.session?.adminView && req.session?.adminViewToken) {
    return req.session.adminViewToken;
  }
  return req.session?.token || null;
}

// ── SSE clients map  (token → Set of res objects) ────────────────────────────
const sseClients = new Map();
function sseNotify(token, event, data) {
  const clients = sseClients.get(token);
  if (!clients) return;
  const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  clients.forEach(r => { try { r.write(msg); } catch {} });
}
global.sseNotify = sseNotify;

// ══════════════════════════════════════════════════════════════════════════════
//  WEBSOCKET SUPPORT  (wss://<host>/ws?token=...)
//
//  Built to unblock GK_Login_AutoFill / GK_New_Login_Found / GK_Counter style
//  scripts, which need real-time, two-way coordination that plain SSE (server
//  → browser only) can't give them:
//    • otp                        — same OTP push SSE already does, mirrored over WS
//    • login-click/resolve-login  — "which SSMMS login should THIS browser use"
//    • login-click/release        — free up a browser's login-id binding
//    • race-lock/register-login   — same as POST /api/race-lock, + live broadcast
//    • race-lock/release          — same as POST /api/race-unlock, + live broadcast
//    • yard-sync/register         — a browser announces yard/vehicle progress
//    • yard-sync/pending          — fetch what other browsers announced recently
//
//  Every message is JSON: { type: 'namespace/action', ...payload }. The server
//  always answers a request with the SAME `type`, plus either `ok:true,...` or
//  `ok:false, reason:'...'`. Broadcast (server-initiated) events reuse the same
//  `type` strings so one handler can listen for both request-replies and pushes.
// ══════════════════════════════════════════════════════════════════════════════

const wsClients = new Map(); // token -> Set of ws connections
// BR_Login_AutoFill (all versions through 6.21.6) tests for
// type === 'login-creds-updated', while this file has always emitted
// 'login-credentials-updated' — so credential and OTP-submit-time pushes never
// reached the browsers. Emit both names rather than renaming, so old and new
// script builds both keep working. Verified against the deobfuscated 6.9/6.21.6
// message handler.
const WS_TYPE_ALIASES = {
  'login-credentials-updated': 'login-creds-updated',
};

function wsFrames(type, payload) {
  const frames = [JSON.stringify({ type, ...payload })];
  const alias = WS_TYPE_ALIASES[type];
  if (alias) frames.push(JSON.stringify({ type: alias, ...payload }));
  return frames;
}

function wsNotify(token, type, payload, exceptWs) {
  const clients = wsClients.get(token);
  if (!clients) return;
  const frames = wsFrames(type, payload);
  clients.forEach(ws => {
    if (ws === exceptWs || ws.readyState !== 1 /* OPEN */) return;
    for (const f of frames) { try { ws.send(f); } catch {} }
  });
}
global.wsNotify = wsNotify;

// Writes a vehicle halt row and broadcasts it so OTHER browsers stop
// submitting OTP for that vehicle. Auto OTP listens for OTP_SUBMIT_SKIP
// (not OTP_HALT), so we emit BOTH: OTP_HALT keeps the dashboard/halt UI in
// sync, OTP_SUBMIT_SKIP is what actually pauses the scripts. exceptWs is the
// winning browser — it keeps going, everyone else on the vehicle halts.
async function applyVehicleHalt(token, opts, exceptWs) {
  const vehicle = String((opts && opts.vehicle) || '').trim();
  if (!token || !vehicle) return false;
  if (!await tokenIsValid(token)) return false;
  const yard    = String((opts && opts.yard) || '').trim();
  const seconds = Number((opts && opts.seconds) || 120) || 120;
  const action  = String((opts && opts.action) || '').trim();
  const exp = new Date(Date.now() + seconds * 1000);
  if (yard) {
    await db.query(
      'DELETE FROM vehicle_halts WHERE token=? AND vehicle_number=? AND yard=?',
      [token, vehicle, yard]
    );
  } else {
    await db.query('DELETE FROM vehicle_halts WHERE token=? AND vehicle_number=?', [token, vehicle]);
  }
  await db.query(
    `INSERT INTO vehicle_halts (token,vehicle_number,yard,expires_at,action)
     VALUES (?,?,?,?,?)`,
    [token, vehicle, yard, exp, action]
  );
  const haltPayload = {
    key: token, token, vehicle,
    yard, yardKey: yard, yardWide: false, all: false,
    seconds, expiresAt: exp.getTime(), action,
  };
  wsNotify(token, 'OTP_HALT', haltPayload, exceptWs);
  wsNotify(token, 'OTP_SUBMIT_SKIP', haltPayload, exceptWs);
  sseNotify(token, 'message', { type: 'refresh', reason: 'vehicle_halt', vehicle, yard, seconds });
  return true;
}
global.applyVehicleHalt = applyVehicleHalt;

function dashRefresh(token, reason, extra) {
  sseNotify(token, 'message', { type: 'refresh', reason, ts: Date.now(), ...(extra || {}) });
}

function wsSend(ws, payload) {
  if (!ws || ws.readyState !== 1) return;
  const { type, ...rest } = payload || {};
  for (const f of wsFrames(type, rest)) { try { ws.send(f); } catch {} }
}

const BID_PC_MEM = new Map();
function rememberBidPc(token, bid, pc) {
  const b = String(bid || '').trim();
  const p = normalizePcScope(pc);
  if (b && p) BID_PC_MEM.set(String(token) + '|' + b, p);
}
async function yardForBrowser(token, bid, pcScope) {
  const [rows] = await db.query(
    `SELECT s.bubble_yard, s.pc_scope
     FROM browser_login_bindings b
     JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
     WHERE b.token=? AND b.browser_id=? LIMIT 1`,
    [token, String(bid || '').trim()]
  ).catch(() => [[]]);
  if (rows.length) {
    rememberBidPc(token, bid, rows[0].pc_scope);
    return effectiveBubbleYard(token, rows[0].bubble_yard, rows[0].pc_scope || pcScope);
  }
  return effectiveBubbleYard(token, '', pcScope);
}

async function pushYardForPc(token, pcScope, pcYard) {
  const scope = String(pcScope || '').trim();
  const fallback = String(pcYard || '').trim();
  setLiveYardMem(token, fallback, { pcScope: scope, source: 'pc_write' });
  const [binds] = await db.query(
    `SELECT b.browser_id, s.bubble_yard
     FROM browser_login_bindings b
     JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
     WHERE b.token=? AND s.pc_scope=?`,
    [token, scope]
  ).catch(() => [[]]);
  const byBid = new Map();
  for (const b of binds) {
    const y = await effectiveBubbleYard(token, b.bubble_yard, scope);
    byBid.set(String(b.browser_id), y);
    setLiveYardMem(token, y, { pcScope: scope, browserId: b.browser_id, source: 'pc_write' });
  }
  const clients = wsClients.get(token);
  if (!clients) return;
  clients.forEach(ws => {
    if (ws.readyState !== 1) return;
    const wsScope = String(ws.pcScope || '').trim();
    if (scope && wsScope && wsScope !== scope) return;
    const bid = String(ws.browserId || '').trim();
    const y = (bid && byBid.has(bid)) ? byBid.get(bid) : fallback;
    wsSend(ws, {
      type: 'login-credentials-updated',
      success: true,
      pcScope: scope,
      browserId: bid,
      districtBubbleYard: y,
    });
  });
}

async function pushYardForId(token, idKey, yard) {
  const [idRows] = await db.query(
    'SELECT pc_scope FROM ssmms_ids WHERE token=? AND id=? LIMIT 1',
    [token, idKey]
  ).catch(() => [[]]);
  const scope = idRows[0]?.pc_scope || '';
  const y = String(yard || '').trim();
  setLiveYardMem(token, y, { pcScope: scope, source: 'id_write' });
  const [binds] = await db.query(
    'SELECT browser_id FROM browser_login_bindings WHERE token=? AND ssmms_id=?',
    [token, idKey]
  ).catch(() => [[]]);
  const bids = new Set(binds.map(b => String(b.browser_id)));
  for (const bid of bids) {
    setLiveYardMem(token, y, { pcScope: scope, browserId: bid, source: 'id_write' });
  }
  if (!bids.size) return;
  const clients = wsClients.get(token);
  if (!clients) return;
  clients.forEach(ws => {
    if (ws.readyState !== 1) return;
    const bid = String(ws.browserId || '').trim();
    if (!bids.has(bid)) return;
    wsSend(ws, {
      type: 'login-credentials-updated',
      success: true,
      pcScope: scope,
      browserId: bid,
      districtBubbleYard: y,
    });
  });
}

function racePageLabel(pageStore) {
  return String(pageStore || '').split('\0')[0] || '';
}

function normalizeClientIp(ip) {
  let s = String(ip || '').trim();
  if (s.indexOf('::ffff:') === 0) s = s.slice(7);
  if (s === '::1') s = '127.0.0.1';
  return s;
}

function raceLockMeta(pageStore) {
  const p = String(pageStore || '').split('\0');
  return { page: p[0] || '', bid: p[1] || '', ip: p[2] || '' };
}

function buildRacePageStore(page, bid, ip) {
  return `${page || ''}\0${bid || ''}\0${ip || ''}`;
}

function dashLoginSuccessLabel(page) {
  return isLoginSuccessPage(page) ? 'Login Success' : (racePageLabel(page) || '');
}

async function findNullLoginBrowserByIp(token, ip) {
  const want = normalizeClientIp(ip);
  if (!token || !want) return { label: '', ip: want };
  const layout = await nlLoadLayout(token).catch(() => ({}));
  let matched = '';
  for (const pc of Object.values(layout || {})) {
    const bids = pc && pc.bids && typeof pc.bids === 'object' ? pc.bids : {};
    for (const entry of Object.values(bids)) {
      if (!entry) continue;
      if (normalizeClientIp(entry.ip) !== want) continue;
      const label = String(entry.label || (entry.serial != null ? 'B' + entry.serial : '')).trim();
      if (matched && matched !== label) return { label: '', ip: want };
      matched = label || matched;
    }
  }
  return { label: matched, ip: want };
}

/** Push Home / My IP / Logout / Resume shortly to AutoFill tabs. Empty pcScope = all PCs.
 *  AutoFill 6.7 listens for `auto-logout-logout` (clicks #btnLogout), not auto-logout-click. */
function dispatchBrowserNav(token, type, pcScope) {
  const scope = pcScope ? String(pcScope).trim() : '';
  const payload = { success: true, pcScope: scope, clickId: 'btnLogout' };
  if (type === 'auto-logout-click' || type === 'auto-logout-logout') {
    wsNotify(token, 'auto-logout-logout', payload);
    wsNotify(token, 'auto-logout-click', payload);
    return;
  }
  wsNotify(token, type, payload);
}

function pushNullLoginWs(token, payload) {
  const body = { success: true, ...payload };
  wsNotify(token, 'null-login-timer-updated', body);
  wsNotify(token, 'null-login-updated', body);
}

function pushLoginClickWs(token, payload) {
  const body = {
    success: true,
    ...payload,
    loginClickSlots: normalizeLoginClickSlots(payload.loginClickSlots),
  };
  wsNotify(token, 'login-click-timer-updated', body);
  wsNotify(token, 'login-clicker-updated', body);
}

function sendNullLoginToWs(ws, payload) {
  const body = { success: true, ...payload };
  wsSend(ws, { type: 'null-login-timer-updated', ...body });
  wsSend(ws, { type: 'null-login-updated', ...body });
}

function sendLoginClickToWs(ws, payload) {
  const body = {
    success: true,
    ...payload,
    loginClickSlots: normalizeLoginClickSlots(payload.loginClickSlots),
  };
  wsSend(ws, { type: 'login-click-timer-updated', ...body });
  wsSend(ws, { type: 'login-clicker-updated', ...body });
}

function wsRaceBids(ws) {
  return [ws.browserId, ws.raceBid, ws.raceLockBid]
    .map(v => String(v || '').trim())
    .filter(Boolean);
}

function wsIsLoginSuccessWinner(ws, winnerBid, exceptWs, winnerIp) {
  if (!ws) return false;
  if (exceptWs && ws === exceptWs) return true;
  if (ws.loginSuccessWinner) return true;
  if (winnerBid && wsRaceBids(ws).includes(String(winnerBid))) {
    const winIp = normalizeClientIp(winnerIp || '');
    const wsIp = normalizeClientIp(ws.clientIp || '');
    // Cloned Cyberfox profiles share RACE_BID — only same bid+IP is the winner.
    if (winIp && wsIp && wsIp !== winIp) return false;
    return true;
  }
  return false;
}

function sendRaceLimiter(ws, phone, winnerBid, page) {
  wsSend(ws, {
    type: 'LIMITER',
    phone,
    bid: winnerBid || '',
    page: page || 'LOGIN_SUCCESS',
    reason: 'login_success',
    immediate: true,
  });
}

/** History tab: phone → browsers (BID labels). Memory only; Clear All wipes. */
const idFillMap = new Map(); // token -> Map(phone -> Map(bidKey -> {bid, label, ts}))

function idFillPhoneKey(phone) {
  return normalizeRacePhone(phone) || String(phone || '').trim();
}

function isPcBrowserLabel(s) {
  return /^B\d+$/i.test(String(s || '').trim());
}

function normalizePcBrowserLabel(s) {
  const m = String(s || '').trim().match(/^B(\d+)$/i);
  return m ? ('B' + m[1]) : '';
}

/** History chips: only B1 / B16 — never raw BID_BRNLF_… */
function displayBidLabel(bid, label) {
  return normalizePcBrowserLabel(label) || normalizePcBrowserLabel(bid) || '';
}

/** One-shot index: BID / IP → B1… (no DB). Used by History + resolve. */
function buildBrowserLabelIndex(layout) {
  const byBid = new Map();
  const byIp = new Map(); // ip → Set of labels (unique → one B#)
  for (const pc of Object.values(layout || {})) {
    const bids = pc && pc.bids && typeof pc.bids === 'object' ? pc.bids : {};
    for (const [key, entry] of Object.entries(bids)) {
      if (!entry) continue;
      const lab = normalizePcBrowserLabel(
        entry.label || (entry.serial != null ? 'B' + entry.serial : '')
      );
      if (!lab) continue;
      const keys = [
        key,
        entry.id,
        entry.bid,
        entry.browserId,
        entry.browser_id,
      ].map((v) => String(v || '').trim()).filter(Boolean);
      for (const k of keys) byBid.set(k, lab);
      const ip = normalizeClientIp(entry.ip);
      if (ip) {
        let set = byIp.get(ip);
        if (!set) {
          set = new Set();
          byIp.set(ip, set);
        }
        set.add(lab);
      }
    }
  }
  return { byBid, byIp };
}

function labelFromBrowserIndex(index, bid, ip) {
  const b = String(bid || '').trim();
  if (!b) return '';
  const direct = normalizePcBrowserLabel(b);
  if (direct) return direct;
  if (!index) return '';
  // Exact Map only — never scan all BIDs (blocks OTP / race under load)
  if (index.byBid.has(b)) return index.byBid.get(b);
  const ipNorm = normalizeClientIp(ip);
  if (ipNorm && index.byIp.has(ipNorm)) {
    const set = index.byIp.get(ipNorm);
    if (set && set.size === 1) return [...set][0];
  }
  return '';
}

/** Race/OTP hot path: sync only — never await DB here. */
function resolveBrowserLabelFast(token, bid, ip) {
  return labelFromBrowserIndex(getCachedBrowserLabelIndex(token), bid, ip);
}

async function resolveBrowserLabel(token, bid, ip, indexOpt) {
  const b = String(bid || '').trim();
  if (!b) return '';
  const direct = normalizePcBrowserLabel(b);
  if (direct) return direct;
  let index = indexOpt || getCachedBrowserLabelIndex(token);
  if (!index) {
    try {
      await nlLoadLayoutCached(token);
      index = getCachedBrowserLabelIndex(token);
    } catch (e) {
      index = null;
    }
  }
  return labelFromBrowserIndex(index, bid, ip);
}

function recordIdFill(token, phone, bid, label, opts) {
  const p = idFillPhoneKey(phone);
  const b = String(bid || '').trim();
  if (!token || !p || !b) return;
  let byPhone = idFillMap.get(token);
  if (!byPhone) {
    byPhone = new Map();
    idFillMap.set(token, byPhone);
  }
  let byBid = byPhone.get(p);
  if (!byBid) {
    byBid = new Map();
    byPhone.set(p, byBid);
  }
  const ip = normalizeClientIp((opts && opts.ip) || '') || (byBid.get(b) && byBid.get(b).ip) || '';
  let shown = normalizePcBrowserLabel(label);
  if (!shown) shown = normalizePcBrowserLabel(bid);
  // Never persist raw BID_BRNLF_… as chip text
  const prev = byBid.get(b);
  if (!shown && prev && normalizePcBrowserLabel(prev.label)) shown = normalizePcBrowserLabel(prev.label);
  byBid.set(b, { bid: b, label: shown || '', ip, ts: Date.now() });
  // History tab removed — never SSE-refresh dashboard from fill map.
}

function getIdFillEntries(token, phone) {
  const byPhone = idFillMap.get(token);
  if (!byPhone) return [];
  const byBid = byPhone.get(idFillPhoneKey(phone));
  if (!byBid) return [];
  return [...byBid.values()];
}

function clearIdFills(token, phone) {
  if (!token) return;
  if (!phone) {
    idFillMap.delete(token);
    return;
  }
  const byPhone = idFillMap.get(token);
  if (byPhone) byPhone.delete(idFillPhoneKey(phone));
}

/** Clear All / unlock: drop live race phone so History stays fresh. */
function resetRaceClientsForToken(token) {
  const clients = wsClients.get(token);
  if (!clients) return;
  clients.forEach(ws => {
    try {
      ws.racePhone = '';
      ws.loginSuccessWinner = false;
      ws.raceBid = '';
      ws.raceLockBid = '';
    } catch (e) {}
  });
}

/** 0ms close: LIMITER + CLOSE_NOW. No setTimeout. */
function sendImmediateClose(ws, phone, winnerBid, page, closeBids) {
  sendRaceLimiter(ws, phone, winnerBid, page);
  wsSend(ws, {
    type: 'CLOSE_NOW',
    phone,
    bid: winnerBid || '',
    page: page || 'LOGIN_SUCCESS',
    closeBids: Array.isArray(closeBids) ? closeBids : [],
    immediate: true,
    reason: 'login_found',
  });
}

/** Race is bid+phone (+IP when bid is cloned across profiles). */
function markRaceWinnerSockets(token, winnerBid, exceptWs, winnerIp) {
  if (exceptWs) {
    exceptWs.loginSuccessWinner = true;
    if (winnerBid) exceptWs.raceBid = exceptWs.raceBid || String(winnerBid);
  }
  const want = String(winnerBid || '').trim();
  const winIp = normalizeClientIp(winnerIp || '');
  const clients = wsClients.get(token);
  if (!clients || !want) return;
  clients.forEach(ws => {
    if (ws.readyState !== 1) return;
    if (!wsRaceBids(ws).includes(want)) return;
    const wsIp = normalizeClientIp(ws.clientIp || '');
    if (winIp && wsIp && wsIp !== winIp) return;
    ws.loginSuccessWinner = true;
    ws.raceBid = ws.raceBid || want;
  });
}

/** First Submit on this ID. Memory only — not a LOGIN FOUND row. Extra browsers get PERMIT_STOP. */
// Long enough for captcha + login-click timer; extras must not reclaim mid-wait.
const RACE_PERMIT_TTL_MS = 180000;
const racePermitMem = new Map();

function permitMemKey(token, phone) {
  return String(token) + '|' + normalizeRacePhone(phone);
}

function clearRacePermitMem(token, phone) {
  if (phone) {
    racePermitMem.delete(permitMemKey(token, phone));
    return;
  }
  const prefix = String(token) + '|';
  for (const k of [...racePermitMem.keys()]) {
    if (k.indexOf(prefix) === 0) racePermitMem.delete(k);
  }
}

/** Mark GO winner on WS before cutting — HTTP claim often arrives before bid is on the socket. */
function markPermitWinnerSockets(token, winnerBid, winnerIp, phone) {
  const want = String(winnerBid || '').trim();
  const winIp = normalizeClientIp(winnerIp || '');
  const clients = wsClients.get(token);
  if (!clients || !want) return;
  clients.forEach(ws => {
    if (!ws || ws.readyState !== 1) return;
    const wsIp = normalizeClientIp(ws.clientIp || '');
    const bids = wsRaceBids(ws);
    const sameBid = bids.includes(want);
    const sameIp = !!(winIp && wsIp && wsIp === winIp);
    const samePhone = !!(phone && ws.racePhone && phonesEqual(ws.racePhone, phone));
    if (sameBid && (!winIp || !wsIp || sameIp)) {
      ws.raceBid = want;
      ws.browserId = ws.browserId || want;
      if (phone) ws.racePhone = normalizeRacePhone(phone) || ws.racePhone;
      ws.permitWinner = true;
      return;
    }
    // HTTP GO won; WS lag — same proxy IP + same phone
    if (sameIp && samePhone) {
      ws.raceBid = want;
      ws.browserId = ws.browserId || want;
      ws.permitWinner = true;
    }
  });
}

/** Extra browsers on this ID: soft OTP-block only. Never cut the GO winner or idle tabs. */
function cutOthersOnPermit(token, winnerBid, phone, winnerIp) {
  const clients = wsClients.get(token);
  if (!clients) return;
  const want = String(winnerBid || '').trim();
  const winIp = normalizeClientIp(winnerIp || '');
  markPermitWinnerSockets(token, want, winIp, phone);
  clients.forEach(ws => {
    if (!ws || ws.readyState !== 1) return;
    if (ws.permitWinner) return;
    const wsIp = normalizeClientIp(ws.clientIp || '');
    // Same bid + same IP = winner
    if (want && wsRaceBids(ws).includes(want) && (!winIp || !wsIp || wsIp === winIp)) {
      ws.permitWinner = true;
      return;
    }
    // Same IP as GO winner + same phone → treat as winner (avoid self PERMIT_STOP)
    if (winIp && wsIp && wsIp === winIp && phone && ws.racePhone && phonesEqual(ws.racePhone, phone)) {
      ws.permitWinner = true;
      ws.raceBid = want || ws.raceBid;
      return;
    }
    const racing = String(ws.racePhone || '').trim();
    // Only cut browsers actually racing THIS phone (idle HOME tabs must stay GO-capable)
    if (!phone || !racing || !phonesEqual(racing, phone)) return;
    wsSend(ws, {
      type: 'PERMIT_STOP',
      phone,
      bid: want,
      reason: 'permit',
    });
  });
}

/** Same number, N browsers / N IPs: cut extras only. Winner socket never gets LIMITER.
 *  History fill-map BIDs also get CLOSE_NOW at 0ms (no timer). */
function cutOtherBrowsersOnLoginSuccess(token, winnerBid, phone, page, exceptWs, winnerIp) {
  const clients = wsClients.get(token);
  if (!clients) return;
  markRaceWinnerSockets(token, winnerBid, exceptWs, winnerIp);
  const winIp = normalizeClientIp(winnerIp || '');
  const winner = String(winnerBid || '').trim();
  const fills = getIdFillEntries(token, phone);
  const closeBids = fills
    .map(f => f.bid)
    .filter(b => b && b !== winner);
  const closeSet = new Set(closeBids);
  clients.forEach(ws => {
    if (ws.readyState !== 1) return;
    if (wsIsLoginSuccessWinner(ws, winnerBid, exceptWs, winIp)) return;
    const racing = String(ws.racePhone || '').trim();
    const mappedExtra = wsRaceBids(ws).some(b => closeSet.has(b));
    // STRICT per-phone. A browser racing a DIFFERENT phone must NEVER be cut —
    // that was closing other IDs on an unrelated Login Success. Cut only:
    //   • same phone (positive match), or
    //   • history-mapped extra for THIS phone while its racePhone still lags.
    // Empty/unknown phone that is not a mapped extra is left open.
    if (phone && racing && !phonesEqual(racing, phone)) return;
    const samePhone = !!(phone && racing && phonesEqual(racing, phone));
    if (!samePhone && !mappedExtra) return;
    sendImmediateClose(ws, phone, winnerBid, page, closeBids);
  });
}

async function findLoginSuccessLock(token, phone) {
  const want = normalizeRacePhone(phone);
  const memKey = want ? (String(token) + '|' + want) : '';
  if (memKey) {
    const hit = SUCCESS_LOCK_MEM.get(memKey);
    if (hit && (Date.now() - (hit.at || 0)) < 120000) {
      return {
        id: hit.id || 0,
        phone: want,
        bid: hit.bid || '',
        ip: hit.ip || '',
        lockedAt: hit.lockedAt || hit.at || Date.now(),
      };
    }
  }
  let rows = [];
  if (want) {
    try {
      const [r] = await db.query(
        `SELECT id, phone, page, locked_at,
                UNIX_TIMESTAMP(locked_at)*1000 AS lockedAt
         FROM race_locks WHERE token=? AND phone=? LIMIT 5`,
        [token, want]
      );
      rows = r || [];
    } catch (e) {
      rows = [];
    }
  }
  if (!rows.length) {
    const [all] = await db.query(
      `SELECT id, phone, page, locked_at,
              UNIX_TIMESTAMP(locked_at)*1000 AS lockedAt
       FROM race_locks WHERE token=?`, [token]
    ).catch(() => [[]]);
    rows = all || [];
  }
  for (const r of rows || []) {
    if (!isLoginSuccessPage(racePageLabel(r.page))) continue;
    if (phone && !phonesEqual(r.phone, phone)) continue;
    const meta = raceLockMeta(r.page);
    const out = {
      id: r.id,
      phone: r.phone,
      bid: meta.bid,
      ip: meta.ip || '',
      lockedAt: raceLockMs(r),
    };
    if (memKey) {
      SUCCESS_LOCK_MEM.set(memKey, {
        id: out.id, bid: out.bid, ip: out.ip, lockedAt: out.lockedAt, at: Date.now(),
      });
    }
    return out;
  }
  return null;
}

/** Hot path cache — race-status polls must not hit MySQL every time. */
const SUCCESS_LOCK_MEM = new Map();
function rememberSuccessLock(token, phone, bid, ip, id) {
  const want = normalizeRacePhone(phone);
  if (!token || !want) return;
  SUCCESS_LOCK_MEM.set(String(token) + '|' + want, {
    id: id || 0,
    bid: String(bid || ''),
    ip: normalizeClientIp(ip || ''),
    lockedAt: Date.now(),
    at: Date.now(),
  });
}
function forgetSuccessLock(token, phone) {
  if (!token) return;
  if (phone) {
    SUCCESS_LOCK_MEM.delete(String(token) + '|' + normalizeRacePhone(phone));
    return;
  }
  const prefix = String(token) + '|';
  for (const k of [...SUCCESS_LOCK_MEM.keys()]) {
    if (k.indexOf(prefix) === 0) SUCCESS_LOCK_MEM.delete(k);
  }
}

function hasLiveFormWinner(token, phone) {
  const clients = wsClients.get(token);
  if (!clients) return false;
  for (const ws of clients) {
    if (ws.readyState !== 1) continue;
    if (!ws.loginSuccessWinner) continue;
    if (phone && !phonesEqual(ws.racePhone || '', phone)) continue;
    return true;
  }
  return false;
}

/** LOGIN FOUND row stays until dashboard Clear. No 20s expire. */
function successLockStillActive(token, phone, lock) {
  return !!lock;
}

async function afterRaceLockResult(token, result, phone, page, bid, exceptWs, winnerIp) {
  if (result !== 'MASTER') return;
  if (isLoginSuccessPage(page)) {
    // Login Success on dashboard → no more GO / login attempts for this phone.
    try { clearRacePermitMem(token, phone); } catch (e) {}
    cutOtherBrowsersOnLoginSuccess(token, bid, phone, page, exceptWs, winnerIp);
  }
}

function parseResumeScheduleRow(raw) {
  const parsed = safeJsonParse(raw, []);
  if (Array.isArray(parsed)) return { times: parsed.map(String), pcScope: '' };
  if (parsed && typeof parsed === 'object') {
    return {
      times: Array.isArray(parsed.times) ? parsed.times.map(String) : [],
      pcScope: String(parsed.pcScope || '').trim(),
    };
  }
  return { times: [], pcScope: '' };
}

function parseIstTimeToDayMs(str) {
  const m = String(str || '').trim().match(/^(\d{1,2}):(\d{2}):(\d{2})(?::(\d{1,3}))?$/);
  if (!m) return null;
  const h = parseInt(m[1], 10);
  const mi = parseInt(m[2], 10);
  const s = parseInt(m[3], 10);
  let ms = parseInt(m[4] || '0', 10);
  const digits = String(m[4] || '').length;
  if (digits === 1) ms *= 100;
  else if (digits === 2) ms *= 10;
  if (h > 23 || mi > 59 || s > 59 || ms > 999) return null;
  return ((h * 60 + mi) * 60 + s) * 1000 + ms;
}

function istClock() {
  const fmt = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
    hour12: false,
  });
  const p = {};
  for (const part of fmt.formatToParts(new Date())) p[part.type] = part.value;
  let hour = parseInt(p.hour, 10);
  if (hour === 24) hour = 0;
  const dayMs = ((hour * 60 + parseInt(p.minute, 10)) * 60 + parseInt(p.second, 10)) * 1000 + (Date.now() % 1000);
  return { day: `${p.year}-${p.month}-${p.day}`, dayMs };
}

const resumeFired = new Map();
async function tickResumeShortly() {
  let rows;
  try {
    [rows] = await db.query('SELECT token, times FROM resume_shortly_schedule');
  } catch {
    return;
  }
  const clock = istClock();
  for (const row of rows || []) {
    const sched = parseResumeScheduleRow(row.times);
    for (const t of sched.times) {
      const target = parseIstTimeToDayMs(t);
      if (target == null) continue;
      if (clock.dayMs < target || clock.dayMs >= target + 900) continue;
      const key = `${row.token}|${clock.day}|${t}`;
      if (resumeFired.has(key)) continue;
      resumeFired.set(key, clock.day);
      dispatchBrowserNav(row.token, 'auto-logout-resume', sched.pcScope);
    }
  }
  if (resumeFired.size > 4000) {
    for (const [k, day] of resumeFired) {
      if (day !== clock.day) resumeFired.delete(k);
    }
  }
}
setInterval(() => { tickResumeShortly().catch(() => {}); }, 1000);
setInterval(() => { tickPcTimerSwitch().catch(() => {}); }, 200);

function serialRangeForRow(row, rowSizes) {
  const sizes = Array.isArray(rowSizes) ? rowSizes : [];
  const rix = Number(row) || 0;
  let start = 1;
  for (let i = 0; i < rix; i++) start += parseInt(sizes[i], 10) || 0;
  const size = parseInt(sizes[rix], 10) || 0;
  return { start, end: start + Math.max(size, 0) - 1 };
}

function rowForSerial(serial, rowSizes) {
  const sizes = Array.isArray(rowSizes) ? rowSizes : [];
  if (!sizes.length || !(serial > 0)) return 0;
  let cursor = 1;
  for (let i = 0; i < sizes.length; i++) {
    const size = parseInt(sizes[i], 10) || 0;
    if (serial >= cursor && serial < cursor + size) return i;
    cursor += size;
  }
  return Math.max(0, sizes.length - 1);
}

async function pushNullLoginForScope(token, pcScope, opts) {
  const layoutAll = await nlLoadLayout(token).catch(() => ({}));
  const layout = layoutAll[pcScope] || { rowSizes: [], bids: {}, rowTimers: {} };
  const rowSizes = layout.rowSizes || [];
  const bids = layout.bids && typeof layout.bids === 'object' ? layout.bids : {};
  const rowTimers = layout.rowTimers || {};
  const notify = (browserId, serial, row, redirectTime) => {
    pushNullLoginWs(token, {
      pcScope,
      browserId: browserId || '',
      serial: serial || 0,
      label: serial > 0 ? ('B' + serial) : '',
      row: row != null && row !== '' ? Number(row) : undefined,
      rowSizes,
      nullLoginRedirectTime: redirectTime != null ? String(redirectTime) : '',
    });
  };

  if (opts && opts.row != null && opts.row !== '' && !opts.timers) {
    const redirectTime = opts.redirectTime != null ? opts.redirectTime : (rowTimers[String(opts.row)] || '');
    const range = serialRangeForRow(opts.row, rowSizes);
    let any = false;
    for (const [bid, entry] of Object.entries(bids)) {
      const serial = entry && entry.serial != null ? parseInt(entry.serial, 10) : 0;
      if (serial > 0 && (serial < range.start || serial > range.end)) continue;
      any = true;
      const eff = await nlSwitchEffective(token, pcScope, opts.row, redirectTime, null);
      notify(bid, serial, opts.row, eff.redirectTime);
    }
    if (!any) {
      const eff = await nlSwitchEffective(token, pcScope, opts.row, redirectTime, null);
      notify('', 0, opts.row, eff.redirectTime);
    }
    try {
      const pcTimers = await lcLoadPcTimers(token);
      let rowSlots = pcTimers[pcScope];
      if (!rowSlots || !rowSlots.length) {
        const def = await lcLoadDefaultTimers(token);
        rowSlots = def.rowSlots;
      }
      await pushLoginClickForScope(token, pcScope, rowSlots);
    } catch {}
    return;
  }

  const timers = (opts && opts.timers) || rowTimers;
  let any = false;
  for (const [bid, entry] of Object.entries(bids)) {
    const serial = entry && entry.serial != null ? parseInt(entry.serial, 10) : 0;
    const row = serial > 0 ? rowForSerial(serial, rowSizes) : (entry && typeof entry.row === 'number' ? entry.row : 0);
    any = true;
    const general = timers[String(row)] || '';
    const eff = await nlSwitchEffective(token, pcScope, row, general, null);
    notify(bid, serial, row, eff.redirectTime);
  }
  if (!any) {
    const general = timers[String(0)] || '';
    const eff = await nlSwitchEffective(token, pcScope, 0, general, null);
    pushNullLoginWs(token, {
      pcScope, rowSizes, nullLoginRedirectTime: eff.redirectTime,
    });
  }
  try {
    const pcTimers = await lcLoadPcTimers(token);
    let rowSlots = pcTimers[pcScope];
    if (!rowSlots || !rowSlots.length) {
      const def = await lcLoadDefaultTimers(token);
      rowSlots = def.rowSlots;
    }
    await pushLoginClickForScope(token, pcScope, rowSlots);
  } catch {}
}

async function pushLoginClickForScope(token, pcScope, rowSlots) {
  const layoutAll = await nlLoadLayout(token).catch(() => ({}));
  const layout = layoutAll[pcScope] || { rowSizes: [], bids: {} };
  const bids = layout.bids && typeof layout.bids === 'object' ? layout.bids : {};
  const rowSizes = layout.rowSizes || [];
  const slotsList = Array.isArray(rowSlots) ? rowSlots : [];
  let any = false;
  for (const [bid, entry] of Object.entries(bids)) {
    const serial = entry && entry.serial != null ? parseInt(entry.serial, 10) : 0;
    const row = serial > 0 ? rowForSerial(serial, rowSizes) : 0;
    const slots = slotsList[row] || slotsList[0] || null;
    any = true;
    const eff = await nlSwitchEffective(token, pcScope, row, '', slots);
    pushLoginClickWs(token, {
      pcScope, browserId: bid, loginClickSlots: eff.loginClickSlots,
    });
  }
  if (!any) {
    const eff = await nlSwitchEffective(token, pcScope, 0, '', slotsList[0] || null);
    pushLoginClickWs(token, {
      pcScope, loginClickSlots: eff.loginClickSlots,
    });
  }
}

const NL_DEFAULT_ROW_SIZES = [8, 8, 8, 8];
const nlAssignLocks = new Map();
function withNlAssignLock(key, fn) {
  const prev = nlAssignLocks.get(key) || Promise.resolve();
  const next = prev.then(fn, fn);
  nlAssignLocks.set(key, next.catch(() => {}));
  return next;
}

function pickLoginClickSlot(rowSlotsRaw, row) {
  let parsed = rowSlotsRaw;
  if (typeof rowSlotsRaw === 'string') parsed = safeJsonParse(rowSlotsRaw, null);
  if (Array.isArray(parsed)) {
    const slot = parsed[row] || parsed[0] || null;
    return slot && typeof slot === 'object' && !Array.isArray(slot) ? slot : null;
  }
  if (parsed && typeof parsed === 'object') return parsed;
  return null;
}

async function assignNullLoginSlot(token, pcScope, browserId, ip) {
  const scope = String(pcScope || '').trim();
  const bid = String(browserId || '').trim();
  if (!token || !scope || !bid) return null;
  return withNlAssignLock(token + '\0' + scope, () => assignNullLoginSlotUnlocked(token, scope, bid, ip));
}

async function assignNullLoginSlotUnlocked(token, scope, bid, ip) {
  await ensureNullLoginPc(token, scope);
  const [rows] = await db.query(
    'SELECT row_sizes, row_timers, bids FROM null_login_layout WHERE token=? AND pc_scope=? LIMIT 1',
    [token, scope]
  ).catch(() => [[]]);
  if (!rows.length) return null;
  let rowSizes = safeJsonParse(rows[0].row_sizes, NL_DEFAULT_ROW_SIZES.slice());
  if (!Array.isArray(rowSizes) || !rowSizes.length) rowSizes = NL_DEFAULT_ROW_SIZES.slice();
  const rowTimers = safeJsonParse(rows[0].row_timers, {}) || {};
  const bids = safeJsonParse(rows[0].bids, {}) || {};
  const existing = bids[bid];
  const total = rowSizes.reduce((a, n) => a + (parseInt(n, 10) || 0), 0) || 32;
  const ipNorm = String(ip || '').trim();
  let serial;
  let assigned = false;
  if (existing && existing.serial > 0) {
    serial = parseInt(existing.serial, 10);
    if (ipNorm && existing.ip !== ipNorm) {
      bids[bid] = { ...existing, serial, ip: ipNorm, label: 'B' + serial };
      await db.query(
        'UPDATE null_login_layout SET bids=? WHERE token=? AND pc_scope=?',
        [JSON.stringify(bids), token, scope]
      );
      nlInvalidateLayoutCache(token);
    }
  } else {
    // Fresh page often regenerates BID; keep the same B# via proxy IP.
    let reclaimKey = null;
    let reclaimEntry = null;
    if (ipNorm) {
      for (const [k, e] of Object.entries(bids)) {
        if (!e || k === bid) continue;
        if (String(e.ip || '').trim() !== ipNorm) continue;
        const s = e.serial != null ? parseInt(e.serial, 10) : 0;
        if (s > 0) {
          reclaimKey = k;
          reclaimEntry = e;
          break;
        }
      }
    }
    if (reclaimEntry && reclaimKey) {
      serial = parseInt(reclaimEntry.serial, 10);
      delete bids[reclaimKey];
      bids[bid] = {
        ...reclaimEntry,
        serial,
        ip: ipNorm || reclaimEntry.ip || '',
        label: 'B' + serial,
      };
      await db.query(
        'UPDATE null_login_layout SET bids=? WHERE token=? AND pc_scope=?',
        [JSON.stringify(bids), token, scope]
      );
      nlInvalidateLayoutCache(token);
      // Not a new B# — do not dashRefresh (avoids PC Control full reset).
      assigned = false;
      console.log('[PC-CTRL] ip-sticky-serial token=' + token
        + ' scope=' + scope
        + ' bid=' + bid
        + ' ip=' + ipNorm
        + ' serial=B' + serial
        + ' from=' + reclaimKey);
    } else {
      const used = new Set();
      for (const e of Object.values(bids)) {
        const s = e && e.serial != null ? parseInt(e.serial, 10) : 0;
        if (s > 0) used.add(s);
      }
      serial = 0;
      for (let i = 1; i <= total; i++) {
        if (!used.has(i)) { serial = i; break; }
      }
      if (!serial) return { full: true, rowSizes };
      bids[bid] = { serial, ip: ipNorm || '', label: 'B' + serial };
      await db.query(
        'UPDATE null_login_layout SET bids=? WHERE token=? AND pc_scope=?',
        [JSON.stringify(bids), token, scope]
      );
      nlInvalidateLayoutCache(token);
      assigned = true;
    }
  }
  const row = rowForSerial(serial, rowSizes);
  const redirectTime = (rowTimers && rowTimers[String(row)]) || '';
  const pcTimers = await lcLoadPcTimers(token);
  let rowSlots = pcTimers[scope];
  if (!rowSlots || !rowSlots.length) {
    const def = await lcLoadDefaultTimers(token);
    rowSlots = def.rowSlots;
  }
  const generalLc = pickLoginClickSlot(rowSlots, row);
  const eff = await nlSwitchEffective(token, scope, row, redirectTime, generalLc);
  return {
    serial,
    row,
    rowSizes,
    label: 'B' + serial,
    nullLoginRedirectTime: eff.redirectTime,
    loginClickSlots: eff.loginClickSlots,
    assigned,
  };
}

async function pushAssignedSlotToWs(ws, token, pcScope, bid, ip) {
  const slot = await assignNullLoginSlot(token, pcScope, bid, ip);
  if (!slot || slot.full) return slot;
  sendNullLoginToWs(ws, {
    pcScope,
    browserId: bid,
    serial: slot.serial,
    label: slot.label,
    row: slot.row,
    rowSizes: slot.rowSizes,
    nullLoginRedirectTime: slot.nullLoginRedirectTime || '',
  });
  sendLoginClickToWs(ws, {
    pcScope,
    browserId: bid,
    loginClickSlots: slot.loginClickSlots || null,
  });
  try {
    const yard = await yardForBrowser(token, bid, pcScope);
    if (yard) {
      wsSend(ws, {
        type: 'login-credentials-updated',
        success: true,
        pcScope,
        browserId: bid,
        districtBubbleYard: yard,
      });
    }
  } catch {}
  if (slot.assigned) dashRefresh(token, 'null_login_slot', { pcScope, bid, serial: slot.serial });
  return slot;
}

// Shape that GK_Auto_OTP / BR_Auto_OTP actually reads on the wire
// (verified by deobfuscating v3.5): any WS frame with an `otp` field is
// treated as a realtime push. `category` MUST be 'login' or 'vehicle'
// (the script drops the wrong kind on the wrong page). `mobile` is the
// 10-digit SIM and `timestamp` is unix-ms — missing either still works
// but matching/freshness filters get sloppy.
function wsPushOtp(token, { category, phone, otp, sender, vehicle }) {
  const ts = Date.now();
  wsNotify(token, 'otp', {
    otp,
    timestamp: ts,
    ts,
    mobile: phone || '',
    phone: phone || '',
    category: category === 'vehicle' ? 'vehicle' : 'login',
    sender: sender || '',
    vehicle: vehicle || '',
  });
}

function normPhoneDigits(p) {
  let d = String(p || '').replace(/\D/g, '');
  if (d.length === 12 && d.startsWith('91')) d = d.slice(2);
  if (d.length === 11 && d.startsWith('0')) d = d.slice(1);
  return d;
}

// Yard-sync is short-lived tab-to-tab coordination chatter, not business data
// worth persisting — an in-memory ring buffer per token is enough, and avoids
// a DB write on every vehicle/yard tick from every browser tab.
const yardSyncState = new Map(); // token -> [{bid,yard,vehicle,meta,ts}, ...] (newest first, capped)
const YARD_SYNC_MAX = 50;
const YARD_SYNC_TTL_MS = 10 * 60 * 1000; // stale entries older than 10 min are dropped on read

function pushYardSync(token, entry) {
  const list = yardSyncState.get(token) || [];
  list.unshift(entry);
  yardSyncState.set(token, list.slice(0, YARD_SYNC_MAX));
}
function getYardSyncPending(token) {
  const now = Date.now();
  const list = (yardSyncState.get(token) || []).filter(e => now - e.ts < YARD_SYNC_TTL_MS);
  yardSyncState.set(token, list);
  return list;
}

// Hybrid IP-binding: resolve which ssmms_ids row a given (token, browserId,
// ip) should use.
//
// Assignment order (this is the part that matters to the reseller): the
// FIRST browser/PC that ever asks gets the FIRST-added login (lowest
// sort_order), the 2nd browser that asks gets the 2nd-added login, and so
// on — i.e. "N IPs <-> N logins, filled in the order they were added".
// Once assigned, a slot is STICKY so the same PC always keeps the same
// login. Stickiness is keyed primarily by IP (a PC/location keeps its
// login even if the browser's local-storage browserId ever resets —
// cache clear, script reinstall, etc.), falling back to browserId when the
// IP is blank/unknown. An admin can still hard-pin a specific login to a
// specific IP via ssmms_ids.bound_ip in the Login IDs tab — that pin wins
// over the natural first-come-first-served order.
//
// Response shape/error codes here are NOT ours to choose — they must match
// exactly what the real GK_Login_AutoFill userscript expects on the wire
// (verified by deobfuscating the script's own string table):
//   success:true  -> { username, password, browserId, districtBubbleYard,
//                       loginOtpSubmitTime, vehicleOtpSubmitTime, cached }
//   success:false -> { message: 'no_free_ids' | 'pool_empty' |
//                       'pool_empty_scope' | 'login_ids_disabled' }
async function resolveLoginForBrowser(token, browserId, ip, pcScope, opts) {
  const shared = await tryResolveShare(token, browserId, ip, pcScope, opts);
  if (shared) return shared;
  const scope = normalizePcScope(pcScope);
  const ipNorm = (ip || '').trim();
  const held = await heldLoginMobiles(token);

  const [settingsRows] = await db.query(
    'SELECT login_ids_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  if (settingsRows[0]?.login_ids_enabled === 0) {
    return { success: false, message: 'login_ids_disabled' };
  }

  // Sticky BID→ID until wave wipe / manual release — page reload must not reassign.
  const sticky = await findStickyLoginBinding(token, browserId, scope, '');
  if (sticky && isHeldLoginUsername(held, sticky.username)) {
    await db.query('DELETE FROM browser_login_bindings WHERE id=?', [sticky.bindingId]).catch(() => null);
    console.log('[LOGIN] drop-held-sticky token=' + token + ' user=' + sticky.username);
  } else if (sticky) {
    await touchLoginBinding(sticky.bindingId, browserId, ipNorm);
    if (ipNorm) {
      await db.query(
        'UPDATE ssmms_ids SET bound_ip=? WHERE id=? AND token=?',
        [ipNorm, sticky.ssmms_id, token]
      ).catch(() => null);
    }
    return {
      success: true,
      username: sticky.username,
      password: aesDecrypt(sticky.password),
      browserId,
      pcScope: sticky.pc_scope || scope,
      districtBubbleYard: await effectiveBubbleYard(token, sticky.bubble_yard, sticky.pc_scope),
      ...(await mergedOtpTimers(token, sticky.pc_scope, sticky.login_timer, sticky.vehicle_timer)),
      cached: true,
    };
  }

  const stickyIp = await findStickyLoginBindingByIp(token, ipNorm, scope, '');
  if (stickyIp && isHeldLoginUsername(held, stickyIp.username)) {
    await db.query('DELETE FROM browser_login_bindings WHERE id=?', [stickyIp.bindingId]).catch(() => null);
    console.log('[LOGIN] drop-held-ip-sticky token=' + token + ' user=' + stickyIp.username);
  } else if (stickyIp) {
    await reclaimLoginBinding(token, stickyIp.bindingId, browserId, ipNorm);
    if (ipNorm) {
      await db.query(
        'UPDATE ssmms_ids SET bound_ip=? WHERE id=? AND token=?',
        [ipNorm, stickyIp.ssmms_id, token]
      ).catch(() => null);
    }
    return {
      success: true,
      username: stickyIp.username,
      password: aesDecrypt(stickyIp.password),
      browserId,
      pcScope: stickyIp.pc_scope || scope,
      districtBubbleYard: await effectiveBubbleYard(token, stickyIp.bubble_yard, stickyIp.pc_scope),
      ...(await mergedOtpTimers(token, stickyIp.pc_scope, stickyIp.login_timer, stickyIp.vehicle_timer)),
      cached: true,
    };
  }

  const [[{ total }]] = await db.query('SELECT COUNT(*) AS total FROM ssmms_ids WHERE token=?', [token]);
  if (!total) return { success: false, message: 'no_free_ids' };

  // Exclude any currently bound ID (share or non-share) so new BIDs get next free ID.
  const [candidates] = await db.query(
    scope
      ? `SELECT s.id, s.username, s.password, s.pc_scope, s.bubble_yard, s.login_timer, s.vehicle_timer, s.bound_ip
         FROM ssmms_ids s
         WHERE s.token=? AND s.pc_scope=?
           AND s.id NOT IN (SELECT ssmms_id FROM browser_login_bindings WHERE token=?)
         ORDER BY (s.bound_ip IS NOT NULL AND s.bound_ip=?) DESC, s.sort_order ASC, s.id ASC
         LIMIT 80`
      : `SELECT s.id, s.username, s.password, s.pc_scope, s.bubble_yard, s.login_timer, s.vehicle_timer, s.bound_ip
         FROM ssmms_ids s
         WHERE s.token=?
           AND s.id NOT IN (SELECT ssmms_id FROM browser_login_bindings WHERE token=?)
         ORDER BY (s.bound_ip IS NOT NULL AND s.bound_ip=?) DESC, s.sort_order ASC, s.id ASC
         LIMIT 80`,
    scope ? [token, scope, token, ipNorm] : [token, token, ipNorm]
  );
  if (!candidates.length) {
    if (scope) {
      const [[{ inScope }]] = await db.query(
        `SELECT COUNT(*) AS inScope FROM ssmms_ids WHERE token=? AND pc_scope=?`,
        [token, scope]
      );
      return { success: false, message: inScope ? 'pool_empty' : 'pool_empty_scope' };
    }
    return { success: false, message: 'pool_empty' };
  }

  const c = candidates.find((r) => !isHeldLoginUsername(held, r.username));
  if (!c) return { success: false, message: 'no_free_ids' };
  // Never overwrite ssmms_id on conflict — sticky bind.
  await db.query(
    `INSERT INTO browser_login_bindings (token, browser_id, ssmms_id, ip, share_wave) VALUES (?,?,?,?,?)
     ON DUPLICATE KEY UPDATE ip=VALUES(ip), last_seen=NOW()`,
    [token, browserId, c.id, ipNorm || null, '']
  );
  const after = await findStickyLoginBinding(token, browserId, scope, '');
  if (after && !isHeldLoginUsername(held, after.username)) {
    if (ipNorm) {
      await db.query(
        'UPDATE ssmms_ids SET bound_ip=? WHERE id=? AND token=?',
        [ipNorm, after.ssmms_id, token]
      ).catch(() => null);
    }
    return {
      success: true,
      username: after.username,
      password: aesDecrypt(after.password),
      browserId,
      pcScope: after.pc_scope || scope,
      districtBubbleYard: await effectiveBubbleYard(token, after.bubble_yard, after.pc_scope),
      ...(await mergedOtpTimers(token, after.pc_scope, after.login_timer, after.vehicle_timer)),
      cached: after.ssmms_id !== c.id,
    };
  }
  // Pin / refresh bound_ip so dashboard Release + Free see this assignment.
  if (ipNorm) {
    await db.query(
      'UPDATE ssmms_ids SET bound_ip=? WHERE id=? AND token=?',
      [ipNorm, c.id, token]
    ).catch(() => null);
  }
  return {
    success: true,
    username: c.username,
    password: aesDecrypt(c.password),
    browserId,
    pcScope: c.pc_scope || scope,
    districtBubbleYard: await effectiveBubbleYard(token, c.bubble_yard, c.pc_scope),
    ...(await mergedOtpTimers(token, c.pc_scope, c.login_timer, c.vehicle_timer)),
    cached: false,
  };
}

async function mergedOtpTimers(token, pcScope, idLogin, idVehicle) {
  const login = String(idLogin || '').trim();
  const vehicle = String(idVehicle || '').trim();
  if (login && vehicle) {
    return {
      loginOtpSubmitTime: normalizeOtpSubmitTime(login),
      vehicleOtpSubmitTime: normalizeOtpSubmitTime(vehicle),
    };
  }
  const scope = String(pcScope || '').trim();
  const norm = normalizePcScope(scope);
  const [t] = await db.query(
    `SELECT login_timer, vehicle_timer FROM pc_scope_timers
     WHERE token=? AND (
       pc_scope=? OR pc_scope=? OR pc_scope='' OR REPLACE(pc_scope,' ','-')=?
     )
     ORDER BY (pc_scope='' ) ASC, LENGTH(pc_scope) DESC
     LIMIT 1`,
    [token, scope, norm, norm]
  ).catch(() => [[]]);
  return {
    loginOtpSubmitTime: normalizeOtpSubmitTime(login || t[0]?.login_timer || ''),
    vehicleOtpSubmitTime: normalizeOtpSubmitTime(vehicle || t[0]?.vehicle_timer || ''),
  };
}

// Website Timers → script click. AutoFill PC_SCOPE often does not match the
// Login IDs card name, so we resolve by sticky BID first, then phone, then
// the only (or soonest) PC timer saved on the dashboard.
async function resolveOtpSubmitTimers(token, bid, phone) {
  const b = String(bid || '').trim();
  const p = usernameDigits(phone);
  if (b) {
    const sticky = await findStickyLoginBinding(token, b, '', '').catch(() => null);
    if (sticky) {
      return mergedOtpTimers(token, sticky.pc_scope, sticky.login_timer, sticky.vehicle_timer);
    }
  }
  if (p) {
    const [ids] = await db.query(
      'SELECT username, pc_scope, login_timer, vehicle_timer FROM ssmms_ids WHERE token=?',
      [token]
    ).catch(() => [[]]);
    const hit = (ids || []).find((row) => {
      const d = usernameDigits(row.username);
      return d && (d === p || d.slice(-10) === p.slice(-10));
    });
    if (hit) return mergedOtpTimers(token, hit.pc_scope, hit.login_timer, hit.vehicle_timer);
  }
  const [pcs] = await db.query(
    `SELECT pc_scope, login_timer, vehicle_timer FROM pc_scope_timers
     WHERE token=? AND (login_timer <> '' OR vehicle_timer <> '')`,
    [token]
  ).catch(() => [[]]);
  if ((pcs || []).length === 1) {
    return {
      loginOtpSubmitTime: normalizeOtpSubmitTime(pcs[0].login_timer || ''),
      vehicleOtpSubmitTime: normalizeOtpSubmitTime(pcs[0].vehicle_timer || ''),
    };
  }
  if ((pcs || []).length > 1) {
    const logins = [...new Set(pcs.map((x) => String(x.login_timer || '').trim()))];
    const vehs = [...new Set(pcs.map((x) => String(x.vehicle_timer || '').trim()))];
    if (logins.length === 1 && vehs.length === 1) {
      return {
        loginOtpSubmitTime: normalizeOtpSubmitTime(logins[0]),
        vehicleOtpSubmitTime: normalizeOtpSubmitTime(vehs[0]),
      };
    }
    const now = Date.now();
    let best = pcs[0];
    let bestWait = Infinity;
    for (const row of pcs) {
      const t = String(row.login_timer || '').trim();
      const m = t.match(/^(\d{1,2}):(\d{2}):(\d{2})(?::(\d{1,3}))?$/);
      if (!m) continue;
      const d = new Date();
      d.setHours(+m[1] || 0, +m[2] || 0, +m[3] || 0, parseInt(m[4] || '0', 10) || 0);
      let wait = d.getTime() - now;
      if (wait < -2000) wait += 86400000;
      if (wait < bestWait) { bestWait = wait; best = row; }
    }
    return {
      loginOtpSubmitTime: normalizeOtpSubmitTime(best.login_timer || ''),
      vehicleOtpSubmitTime: normalizeOtpSubmitTime(best.vehicle_timer || ''),
    };
  }
  const [idOnly] = await db.query(
    `SELECT pc_scope, login_timer, vehicle_timer FROM ssmms_ids
     WHERE token=? AND (login_timer <> '' OR vehicle_timer <> '')
     LIMIT 1`,
    [token]
  ).catch(() => [[]]);
  if (idOnly[0]) {
    return mergedOtpTimers(token, idOnly[0].pc_scope, idOnly[0].login_timer, idOnly[0].vehicle_timer);
  }
  return { loginOtpSubmitTime: '', vehicleOtpSubmitTime: '' };
}

// Login IDs → PC card → "Timers" saves pc_scope_timers, but the time then has
// to actually reach the browsers on that PC. A plain wsNotify broadcast does
// NOT work: BR_Login_AutoFill only applies a credentials frame whose
// bindingKey / browserId / proxyIp identifies the receiving browser, so a
// broadcast carrying none of those is dropped on arrival and the typed time
// never lands in localStorage (gkOtpSubmitTimers_v1).
//
// So send one frame per socket, stamped with that socket's own browserId, and
// only to sockets sitting on the PC the timer was set for. An empty pcScope
// means "every PC" (that is what Clear-all sends).
function sendOtpSubmitTimerFrame(ws, pcScope, loginTime, vehicleTime) {
  if (!ws || ws.readyState !== 1) return false;
  wsSend(ws, {
    type: 'login-credentials-updated',
    success: true,
    pcScope: String(pcScope || '').trim(),
    browserId: ws.browserId || '',
    loginOtpSubmitTime: normalizeOtpSubmitTime(loginTime),
    vehicleOtpSubmitTime: normalizeOtpSubmitTime(vehicleTime),
  });
  return true;
}

async function otpTimersForSocket(token, ws, pcScope) {
  const bid = String((ws && ws.browserId) || '').trim();
  let scope = String(pcScope || (ws && ws.pcScope) || '').trim();
  let idLogin = '', idVehicle = '';
  if (bid) {
    // Empty PC filter: AutoFill PC_SCOPE (PC-3) often ≠ dashboard card (RAJU-PC-1).
    const sticky = await findStickyLoginBinding(token, bid, '', '').catch(() => null);
    if (sticky) {
      idLogin = sticky.login_timer || '';
      idVehicle = sticky.vehicle_timer || '';
      scope = sticky.pc_scope || scope;
    }
  }
  return mergedOtpTimers(token, scope, idLogin, idVehicle);
}

async function pushOtpSubmitTimersToToken(token, pcScope, opts) {
  const clients = wsClients.get(token);
  if (!clients) return 0;
  const want = String(pcScope || '').trim();
  const allowEmpty = !!(opts && opts.allowEmpty);
  const jobs = [];
  clients.forEach((ws) => {
    if (!ws || ws.readyState !== 1) return;
    jobs.push((async () => {
      let t = await otpTimersForSocket(token, ws, want);
      if (!t.loginOtpSubmitTime && !t.vehicleOtpSubmitTime && want) {
        t = await mergedOtpTimers(token, want, '', '');
      }
      if (!t.loginOtpSubmitTime && !t.vehicleOtpSubmitTime && !allowEmpty) return false;
      return sendOtpSubmitTimerFrame(
        ws,
        want || String(ws.pcScope || '').trim(),
        t.loginOtpSubmitTime,
        t.vehicleOtpSubmitTime
      );
    })().catch(() => false));
  });
  const results = await Promise.all(jobs);
  const sent = results.filter(Boolean).length;
  console.log('[OTP-TIMERS] push scope=' + (want || '*') + ' -> ' + sent + ' browser(s)');
  return sent;
}

async function pushOtpSubmitTimersForId(token, idKey, username, pcScope) {
  const clients = wsClients.get(token);
  if (!clients) return 0;
  const [binds] = await db.query(
    'SELECT browser_id FROM browser_login_bindings WHERE token=? AND ssmms_id=?',
    [token, idKey]
  ).catch(() => [[]]);
  const bids = new Set(
    (binds || []).map((b) => String(b.browser_id || '').trim()).filter(Boolean)
  );
  const [idRows] = await db.query(
    'SELECT login_timer, vehicle_timer, pc_scope FROM ssmms_ids WHERE id=? AND token=? LIMIT 1',
    [idKey, token]
  ).catch(() => [[]]);
  const idLogin = idRows[0]?.login_timer || '';
  const idVehicle = idRows[0]?.vehicle_timer || '';
  const merged = await mergedOtpTimers(token, idRows[0]?.pc_scope || pcScope, idLogin, idVehicle);
  let sent = 0;
  clients.forEach((ws) => {
    if (!ws || ws.readyState !== 1) return;
    const bid = String(ws.browserId || '').trim();
    const phoneHit = username && (
      phonesEqual(ws.racePhone, username) || phonesEqual(ws.mobile, username)
    );
    const bidHit = bid && bids.has(bid);
    if (!phoneHit && !bidHit) return;
    if (sendOtpSubmitTimerFrame(ws, idRows[0]?.pc_scope || pcScope, merged.loginOtpSubmitTime, merged.vehicleOtpSubmitTime)) {
      sent++;
    }
  });
  console.log('[OTP-TIMERS] id=' + idKey + ' user=' + (username || '-')
    + ' login=' + (merged.loginOtpSubmitTime || '-') + ' vehicle=' + (merged.vehicleOtpSubmitTime || '-')
    + ' -> ' + sent + ' browser(s)');
  return sent;
}

// A browser that opens (or reconnects) AFTER the Timers box was saved never
// learns the time, because the dashboard POST only reaches sockets that were
// already connected. Replay the stored time on subscribe.
// Only when something is actually set: AutoFill reads an empty pair as
// "clear my saved timers", so replaying blanks would wipe a good time.
async function replayOtpSubmitTimersToWs(ws, token, pcScope, bid) {
  if (!ws || ws.readyState !== 1 || !token) return;
  if (bid) ws.browserId = ws.browserId || bid;
  const t = await otpTimersForSocket(token, ws, pcScope);
  if (!t.loginOtpSubmitTime && !t.vehicleOtpSubmitTime) return;
  sendOtpSubmitTimerFrame(ws, pcScope, t.loginOtpSubmitTime, t.vehicleOtpSubmitTime);
}

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — AUTH
// ══════════════════════════════════════════════════════════════════════════════

// POST /api/login  (served from public/index.html login page)
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.json({ success: false, message: 'Missing fields' });

  const [rows] = await db.query(
    'SELECT * FROM users WHERE username = ? AND is_active = 1 LIMIT 1', [username]
  );
  if (!rows.length) return res.json({ success: false, message: 'Invalid credentials' });

  const user = rows[0];
  const ok   = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.json({ success: false, message: 'Invalid credentials' });

  if (user.role !== 'admin' && user.subscription_end) {
    const today = new Date(); today.setHours(0,0,0,0);
    if (new Date(user.subscription_end) < today) {
      return res.json({ success: false, message: 'Your subscription has expired. Contact admin to renew.' });
    }
  }

  req.session.userId   = user.id;
  req.session.username = user.username;
  req.session.role     = user.role;
  req.session.token    = user.token;

  res.json({ success: true, role: user.role });
});

// GET /api/session
app.get('/api/session', requireUserOrAdmin, async (req, res) => {
  const [rows] = await db.query(
    'SELECT id,username,role,token FROM users WHERE id=? LIMIT 1', [req.session.userId]
  );
  if (!rows.length) return res.json({ authenticated: false });

  const u = rows[0];
  const effectiveToken = req.session.adminView ? req.session.adminViewToken : u.token;
  const [labelRows] = await db.query(
    'SELECT server_label FROM users WHERE token=? LIMIT 1', [effectiveToken]
  ).catch(() => [[]]);
  const [srv] = await db.query('SELECT label, ssl_expiry_date FROM server_labels LIMIT 1').catch(() => [[]]);
  res.json({
    authenticated: true,
    userId:       u.id,
    username:     req.session.adminView ? `[ADMIN VIEW] ${u.username}` : u.username,
    role:         u.role,
    token:        effectiveToken,
    adminView:    !!req.session.adminView,
    // Per-user label (set in admin panel per token) wins; falls back to the
    // old global server_labels singleton, then a sane default.
    serverLabel:  labelRows[0]?.server_label || srv[0]?.label || 'BR OTP',
    sslExpiry:    srv[0]?.ssl_expiry_date || null,
  });
});

// POST /api/logout
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

// POST /api/change-password
app.post('/api/change-password', requireUser, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword || newPassword.length < 6)
    return res.json({ success: false, message: 'Invalid input' });

  const [rows] = await db.query('SELECT password_hash FROM users WHERE id=?', [req.session.userId]);
  if (!rows.length) return res.json({ success: false, message: 'User not found' });

  const ok = await bcrypt.compare(oldPassword, rows[0].password_hash);
  if (!ok) return res.json({ success: false, message: 'Old password incorrect' });

  const hash = await bcrypt.hash(newPassword, 12);
  await db.query('UPDATE users SET password_hash=? WHERE id=?', [hash, req.session.userId]);
  res.json({ success: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — MAIN OTP DATA
// ══════════════════════════════════════════════════════════════════════════════

// GET /data  — main OTP table data
app.get('/data', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  if (!token) return res.json({ otpData: { login: {}, vehicle: {} }, token: '', limit: 0 });

  const [loginRows]   = await db.query(
    `SELECT phone, otp_code AS otp,
            DATE_FORMAT(CONVERT_TZ(created_at,'+00:00','+05:30'),'%h:%i:%s %p') AS time,
            UNIX_TIMESTAMP(created_at)*1000 AS timestamp
     FROM otp_logins WHERE token=? ORDER BY created_at DESC LIMIT 3000`, [token]
  );
  const [vehicleRows] = await db.query(
    `SELECT vehicle_number, phone, otp_code AS otp,
            DATE_FORMAT(CONVERT_TZ(created_at,'+00:00','+05:30'),'%h:%i:%s %p') AS time,
            UNIX_TIMESTAMP(created_at)*1000 AS timestamp
     FROM otp_vehicles WHERE token=? ORDER BY created_at DESC LIMIT 3000`, [token]
  );

  // Group flat rows into { key: [ {otp,time,timestamp}, ... ] } as the dashboard expects
  const loginData = {};
  for (const r of loginRows) {
    (loginData[r.phone] ||= []).push({ otp: r.otp, time: r.time, timestamp: r.timestamp });
  }
  const vehicleData = {};
  for (const r of vehicleRows) {
    (vehicleData[r.vehicle_number] ||= []).push({
      otp: r.otp, mobile: r.phone || 'N/A', time: r.time, timestamp: r.timestamp,
    });
  }

  const [userRows] = await db.query(
    `SELECT login_id_limit, subscription_end, captcha_allotted, captcha_used, server_label
     FROM users WHERE token=? LIMIT 1`, [token]
  ).catch(() => [[]]);
  const userRow = userRows[0] || {};

  res.json({
    otpData:      { login: loginData, vehicle: vehicleData },
    token,
    limit:        userRow.login_id_limit ?? 0,
    tokenExpiry:  userRow.subscription_end || null,
    captchaCounts: {
      [token]: {
        allotted: userRow.captcha_allotted ?? 0,
        used:     userRow.captcha_used ?? 0,
      },
    },
    serverLabel: userRow.server_label || 'BR OTP',
    adminView:   !!req.session.adminView,
  });
});

// POST /api/user/clear-login-otps
app.post('/api/user/clear-login-otps', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM otp_logins WHERE token=?', [token]);
  res.json({ success: true });
});

// POST /api/user/clear-vehicle-otps
app.post('/api/user/clear-vehicle-otps', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM otp_vehicles WHERE token=?', [token]);
  res.json({ success: true });
});

// POST /api/user/clear-all-otps
app.post('/api/user/clear-all-otps', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM otp_logins WHERE token=?',   [token]);
  await db.query('DELETE FROM otp_vehicles WHERE token=?', [token]);
  await db.query('DELETE FROM race_locks WHERE token=?',   [token]);
  clearRacePermitMem(token);
  forgetSuccessLock(token);
  clearIdFills(token);
  resetRaceClientsForToken(token);
  dashRefresh(token, 'race_unlock_all');
  wsNotify(token, 'UNLOCK', { all: true });
  wsNotify(token, 'race-lock/released', { all: true });
  res.json({ success: true });
});

async function clearRaceLocksForReq(req, res) {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM race_locks WHERE token=?', [token]);
  clearRacePermitMem(token);
  forgetSuccessLock(token);
  clearIdFills(token);
  resetRaceClientsForToken(token);
  dashRefresh(token, 'race_unlock_all');
  wsNotify(token, 'UNLOCK', { all: true });
  wsNotify(token, 'race-lock/released', { all: true });
  res.send('CLEARED_ALL');
}
// Dashboard Clear All Logins uses GET; keep POST too.
app.get('/clear-all', requireUserOrAdmin, clearRaceLocksForReq);
app.post('/clear-all', requireUserOrAdmin, clearRaceLocksForReq);

// ── OTP RECEIVE (from Tampermonkey / SMS forwarder) ───────────────────────────

// POST /push-otp  (from BROTP Android app - SMS forwarder)
// The Android app (SmsReceiver.sendOTP) posts type/token/otp/vehicle/sim/sender —
// it has never sent a "phone" field. Older docs/patch scripts assumed
// phone/license_key/mobile/message naming, which the real app never sends
// either, so this route silently no-op'd on every real push. Accept the
// app's actual field names (falling back to the older aliases too, in case
// any other caller does use them) and require the subscription to still be
// valid, matching every other ingest route.
app.post('/push-otp', async (req, res) => {
  const b = req.body || {};
  const token   = b.token || b.license_key;
  const phone   = b.phone || b.sim || b.mobile;
  const otp     = b.otp || b.message;
  const vehicle = b.vehicle;
  const sender  = b.sender || '';
  const share_token1 = b.share_token1 || b.share_key1;
  const share_token2 = b.share_token2 || b.share_key2;
  if (!token || !phone || !otp) return res.json({ ok: false });
  if (!await tokenIsValid(token)) return res.json({ ok: false, reason: 'expired' });

  const targets = [token, share_token1, share_token2].filter(t => t && String(t).trim());
  for (const t of targets) {
    // Share tokens (secondary accounts a vehicle OTP is fanned out to) are
    // validated independently so one expired share target can't block the
    // primary token, and can't accept OTPs after its own subscription ends.
    if (t !== token && !await tokenIsValid(t)) continue;
    if (vehicle && String(vehicle).trim()) {
      await db.query(
        'INSERT INTO otp_vehicles (token,vehicle_number,phone,otp_code,status) VALUES (?,?,?,?,?)',
        [t, vehicle, phone, otp, 'Pending']
      );
      sseNotify(t, 'message', { type: 'refresh', reason: 'otp_vehicle', vehicle, phone, otp, sender, ts: Date.now() });
      wsPushOtp(t, { category: 'vehicle', vehicle, phone, otp, sender });
    } else {
      await db.query(
        'INSERT INTO otp_logins (token,phone,otp_code,status) VALUES (?,?,?,?)',
        [t, phone, otp, 'Pending']
      );
      sseNotify(t, 'message', { type: 'refresh', reason: 'otp_login', phone, otp, sender, ts: Date.now() });
      wsPushOtp(t, { category: 'login', phone, otp, sender });
    }
  }
  res.json({ ok: true });
});

// POST /api/receive-login-otp
app.post('/api/receive-login-otp', async (req, res) => {
  const { token, phone, otp } = req.body;
  if (!token || !phone || !otp) return res.json({ ok: false });
  if (!await tokenIsValid(token)) return res.json({ ok: false, reason: 'expired' });
  await db.query(
    'INSERT INTO otp_logins (token,phone,otp_code,status) VALUES (?,?,?,?)',
    [token, phone, otp, 'Pending']
  );
  sseNotify(token, 'message', { type: 'refresh', reason: 'otp_login', phone, otp, ts: Date.now() });
  wsPushOtp(token, { category: 'login', phone, otp });
  res.json({ ok: true });
});

// POST /api/receive-vehicle-otp
app.post('/api/receive-vehicle-otp', async (req, res) => {
  const { token, vehicle, phone, otp } = req.body;
  if (!token || !phone || !otp) return res.json({ ok: false });
  if (!await tokenIsValid(token)) return res.json({ ok: false, reason: 'expired' });
  await db.query(
    'INSERT INTO otp_vehicles (token,vehicle_number,phone,otp_code,status) VALUES (?,?,?,?,?)',
    [token, vehicle || '', phone, otp, 'Pending']
  );
  sseNotify(token, 'message', { type: 'refresh', reason: 'otp_vehicle', vehicle, phone, otp, ts: Date.now() });
  wsPushOtp(token, { category: 'vehicle', vehicle, phone, otp });
  res.json({ ok: true });
});

// GET /api/public/otp/:token
// HTTP fallback poll used by BR_Auto_OTP when the WS is down. CORS is
// required because the userscript runs on the SSMMS portal origin and
// calls this with the page's own fetch() (no GM_xmlhttpRequest).
function setPublicOtpCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}
async function handlePublicOtpGet(req, res) {
  setPublicOtpCors(res);
  const token = (req.params.token || '').trim();
  if (!token) return res.json({ success: false, reason: 'no_token' });
  if (!await tokenIsValid(token)) return res.json({ success: false, reason: 'expired' });

  // Both tables in parallel — these were serial awaits, so the poll paid the
  // sum of the two round-trips instead of the slower one.
  const [[loginRows], [vehRows]] = await Promise.all([
    db.query(
      `SELECT phone, otp_code AS otp, UNIX_TIMESTAMP(created_at)*1000 AS timestamp
       FROM otp_logins
       WHERE token=? AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)
       ORDER BY created_at DESC LIMIT 80`, [token]
    ).catch(() => [[]]),
    db.query(
      `SELECT vehicle_number, phone, otp_code AS otp, UNIX_TIMESTAMP(created_at)*1000 AS timestamp
       FROM otp_vehicles
       WHERE token=? AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)
       ORDER BY created_at DESC LIMIT 80`, [token]
    ).catch(() => [[]]),
  ]);

  const login = {};
  for (const r of loginRows) {
    const k = normPhoneDigits(r.phone);
    if (!k) continue;
    if (!login[k]) login[k] = [];
    login[k].push({ otp: r.otp, timestamp: Number(r.timestamp) || Date.now(), sender: '', mobile: k });
  }
  const vehicle = {};
  for (const r of vehRows) {
    const vk = String(r.vehicle_number || '').trim().toUpperCase();
    if (!vk) continue;
    if (!vehicle[vk]) vehicle[vk] = [];
    const mobile = normPhoneDigits(r.phone);
    vehicle[vk].push({ otp: r.otp, timestamp: Number(r.timestamp) || Date.now(), sender: '', mobile });
  }
  res.json({ success: true, login, vehicle });
}
app.options('/api/public/otp/:token', (req, res) => {
  setPublicOtpCors(res);
  res.status(204).end();
});
app.get('/api/public/otp/:token', handlePublicOtpGet);
// GK Auto_OTP HTTP poll path (same payload as /api/public/otp/:token)
app.options('/c/otp/:token', (req, res) => {
  setPublicOtpCors(res);
  res.status(204).end();
});
app.get('/c/otp/:token', handlePublicOtpGet);

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — RACE LOCKS & HALTS
// ══════════════════════════════════════════════════════════════════════════════

function raceLockMs(row) {
  function toMs(v) {
    if (v == null || v === '') return 0;
    if (typeof v === 'bigint') v = Number(v);
    if (v instanceof Date) {
      const t = v.getTime();
      return Number.isFinite(t) ? t : 0;
    }
    if (typeof v === 'string') v = v.trim();
    let n = Number(v);
    if (!Number.isFinite(n) || n <= 0) {
      const parsed = Date.parse(v);
      return Number.isFinite(parsed) ? parsed : 0;
    }
    if (n > 0 && n < 1e12) n *= 1000;
    return n;
  }
  return toMs(row && row.lockedAt) || toMs(row && row.locked_at);
}

// BR_New_Login_Found runs with @grant none so that window.close() acts on the
// real page window. That means it calls these endpoints with the portal's own
// XMLHttpRequest instead of GM_xmlhttpRequest, so they need CORS. All of them
// are token-gated GETs and read no cookies, so a wildcard origin is safe.
function setRaceCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}
function raceCorsPreflight(req, res) {
  setRaceCors(res);
  res.status(204).end();
}

// GET /api/race-status is registered once below (handleRaceStatusRoute):
//   • dashboard session, no phone → JSON lock list
//   • script ?token=&phone= → plain text OK | MASTER | LIMITER

// Claim a race slot for BR_New_Login_Found.
// Wire contract (plain text body for GET, JSON type field for WS):
//   MASTER  — this bid won / already owns the phone lock
//   LIMITER — another bid owns it, or login_id_limit reached
//   BLOCKED — token invalid / inactive
async function claimRaceLock(token, phone, page, bid, ip) {
  phone = normalizeRacePhone(phone);
  if (!token || !phone) return 'LIMITER';
  if (!await tokenIsValid(token)) return 'BLOCKED';

  // IP is stored only for dashboard Browser/IP. Win/lose is bid + phone.
  const ipNorm = normalizeClientIp(ip);
  if (bid) {
    try {
      // Silent — race flood must not SSE-refresh dashboard (blocks OTP / NLF)
      const lab = resolveBrowserLabelFast(token, bid, ipNorm);
      recordIdFill(token, phone, bid, lab, { ip: ipNorm, silent: true });
    } catch (e) {}
  }
  const pageStore = buildRacePageStore(page, bid, ipNorm);
  const incomingSuccess = isLoginSuccessPage(page);

  const successLock = await findLoginSuccessLock(token, phone);
  if (successLock) {
    const sameBid = !!(bid && successLock.bid && bid === successLock.bid);
    const lockIp = normalizeClientIp(successLock.ip || '');
    const sameIp = !lockIp || !ipNorm || lockIp === ipNorm;
    // Cloned profiles share RACE_BID — only same bid + same IP stays MASTER.
    if (sameBid && sameIp) {
      rememberSuccessLock(token, phone, bid || successLock.bid, ipNorm, successLock.id);
      if (incomingSuccess) {
        await db.query(
          'UPDATE race_locks SET page=?, locked_at=NOW(3) WHERE id=?',
          [pageStore, successLock.id]
        ).catch(() => null);
        dashRefresh(token, 'race_lock', { phone, page: 'LOGIN_SUCCESS', ip: ipNorm });
      }
      return 'MASTER';
    }
    // Extra browser (different bid, or same bid on another IP) — lock stays.
    return 'LIMITER';
  }

  // HOME / login-page checks must never create dashboard rows.
  // Only BOOKINGHOME / NEWBOOKING / LOGIN_SUCCESS writes the lock.
  if (!incomingSuccess) return 'MASTER';

  const [existing] = await db.query(
    'SELECT id, page FROM race_locks WHERE token=? AND phone=? LIMIT 1',
    [token, phone]
  );
  if (existing.length) {
    const prevMeta = raceLockMeta(existing[0].page);
    const storedBid = prevMeta.bid;
    const prevPage = prevMeta.page;
    const storedSuccess = isLoginSuccessPage(prevPage);
    if (bid && storedBid && storedBid === bid) {
      const storedIp = normalizeClientIp(prevMeta.ip || '');
      if (storedIp && ipNorm && storedIp !== ipNorm) return 'LIMITER';
      await db.query('UPDATE race_locks SET page=?, locked_at=NOW(3) WHERE id=?', [pageStore, existing[0].id]);
      rememberSuccessLock(token, phone, bid || storedBid, ipNorm, existing[0].id);
      dashRefresh(token, 'race_lock', { phone, page: 'LOGIN_SUCCESS', ip: ipNorm });
      return 'MASTER';
    }
    if (incomingSuccess && !storedSuccess) {
      // PERMIT is not a winner. First real Login Success (any bid) takes the ID.
      await db.query('UPDATE race_locks SET page=?, locked_at=NOW(3) WHERE id=?', [pageStore, existing[0].id]);
      rememberSuccessLock(token, phone, bid, ipNorm, existing[0].id);
      dashRefresh(token, 'race_lock', { phone, page: 'LOGIN_SUCCESS', ip: ipNorm });
      return 'MASTER';
    }
    // Same number still on HOME — all browsers may keep trying until one form arrives.
    if (!incomingSuccess && !storedSuccess) return 'MASTER';
    return 'LIMITER';
  }

  // One lock per phone (unique token+phone). Do not cap other IDs on this
  // token — 16 logins must all be able to claim MASTER independently.
  try {
    const [r] = await db.query(
      'INSERT INTO race_locks (token,phone,page) VALUES (?,?,?)',
      [token, phone, pageStore]
    );
    if (r.affectedRows > 0) {
      rememberSuccessLock(token, phone, bid, ipNorm, r.insertId);
      dashRefresh(token, 'race_lock', { phone, page: 'LOGIN_SUCCESS', ip: ipNorm });
      return 'MASTER';
    }
  } catch (e) {
    return 'LIMITER';
  }
  return 'LIMITER';
}

// Release a race lock when the owning browser tab disconnects (WS close /
// beforeunload). Only clears if stored bid matches (or lock has no bid).
async function releaseRaceLockForConnection(token, phone, bid) {
  if (!token || !phone) return false;
  const [rows] = await db.query(
    'SELECT id, page FROM race_locks WHERE token=? AND phone=? LIMIT 1',
    [token, phone]
  );
  if (!rows.length) return false;
  if (isLoginSuccessPage(racePageLabel(rows[0].page))) return false;
  const storedBid = raceLockMeta(rows[0].page).bid;
  if (storedBid && bid && storedBid !== bid) return false;
  await db.query('DELETE FROM race_locks WHERE id=?', [rows[0].id]);
  wsNotify(token, 'race-lock/released', { phone, bid: bid || storedBid });
  dashRefresh(token, 'race_unlock', { phone });
  return true;
}

// GET /api/race-lock?token=&phone=&bid=&page=  (BR_New_Login_Found)
// Returns plain text MASTER | LIMITER | BLOCKED — NOT JSON.
async function handleRaceLockGet(req, res) {
  setRaceCors(res);
  const token = String(req.query.token || '').trim();
  const phone = String(req.query.phone || '').trim();
  const page  = String(req.query.page || '').trim();
  const bid   = String(req.query.bid || '').trim();
  const ip    = normalizeClientIp((req.headers['x-forwarded-for'] || '').split(',')[0] || req.ip);
  const result = await claimRaceLock(token, phone, page, bid, ip);
  if (result === 'MASTER' && token) {
    await afterRaceLockResult(token, result, phone, page, bid, null, ip);
  }
  res.type('text/plain').send(result);
}
app.options('/api/race-lock', raceCorsPreflight);
app.get('/api/race-lock', handleRaceLockGet);

/** Only one browser per phone may Submit OTP after Login Success. GO = submit, STOP = soft OTP-block. */
async function claimRacePermit(token, phone, bid, ip) {
  phone = normalizeRacePhone(phone);
  bid = String(bid || '').trim();
  const ipNorm = normalizeClientIp(ip);
  if (!token || !phone || !bid) return 'STOP';

  const k = permitMemKey(token, phone);
  const now = Date.now();

  if (!await tokenIsValid(token)) {
    clearRacePermitMem(token, phone);
    return 'BLOCKED';
  }

  // Login Success lock FIRST — permit/GO only after Success exists.
  const successLock = await findLoginSuccessLock(token, phone);
  if (successLock) {
    const lockIp = normalizeClientIp(successLock.ip || '');
    const okBid = !!(bid && successLock.bid && bid === successLock.bid);
    const okIp = !lockIp || !ipNorm || lockIp === ipNorm;
    if (okBid && okIp) {
      // Winner — keep GO so OTP Submit continues.
      racePermitMem.set(k, { bid, at: now, ip: ipNorm });
      return 'GO';
    }
    const cur = racePermitMem.get(k);
    if (cur && cur.bid === bid && (!cur.ip || !ipNorm || cur.ip === ipNorm)) {
      clearRacePermitMem(token, phone);
    }
    return 'LIMITER';
  }

  // No Login Success yet — do NOT assign exclusive GO slot.
  // Early phone/LOGIN_SEND claims used to soft-stop OTP on extras before Success.
  clearRacePermitMem(token, phone);
  return 'WAIT';
}

async function releaseRacePermit(token, phone, bid) {
  phone = normalizeRacePhone(phone);
  if (!token || !phone) return false;
  const k = permitMemKey(token, phone);
  const cur = racePermitMem.get(k);
  if (cur && bid && cur.bid && cur.bid !== bid) return false;
  clearRacePermitMem(token, phone);
  return true;
}

async function handleRacePermitGet(req, res) {
  setRaceCors(res);
  const token = String(req.query.token || '').trim();
  const phone = normalizeRacePhone(req.query.phone);
  const bid = String(req.query.bid || '').trim();
  const ip = normalizeClientIp((req.headers['x-forwarded-for'] || '').split(',')[0] || req.ip);
  const result = await claimRacePermit(token, phone, bid, ip);
  // Soft-cut extras only AFTER this bid already has Login Success for the phone.
  // Early LOGIN_SEND claims must not PERMIT_STOP others before Success.
  if (result === 'GO' && token && phone && bid) {
    try {
      const successLock = await findLoginSuccessLock(token, phone);
      const okBid = !!(successLock && successLock.bid && successLock.bid === bid);
      if (okBid) cutOthersOnPermit(token, bid, phone, ip);
    } catch (e) {}
  }
  res.type('text/plain').send(result);
}

async function handleRacePermitReleaseGet(req, res) {
  setRaceCors(res);
  const token = String(req.query.token || '').trim();
  const phone = String(req.query.phone || '').trim();
  const bid = String(req.query.bid || '').trim();
  const ok = await releaseRacePermit(token, phone, bid);
  res.type('text/plain').send(ok ? 'OK' : 'NO');
}

app.options('/api/race-permit', raceCorsPreflight);
app.get('/api/race-permit', handleRacePermitGet);
app.options('/api/race-permit-release', raceCorsPreflight);
app.get('/api/race-permit-release', handleRacePermitReleaseGet);

// Read-only: extras poll this on HOME. Never writes. Never awaits DB (flood path).
async function handleRaceStatusGet(req, res) {
  setRaceCors(res);
  const token = String(req.query.token || '').trim();
  const phone = normalizeRacePhone(req.query.phone);
  const bid   = String(req.query.bid || '').trim();
  if (!token || !phone) return res.type('text/plain').send('OK');

  const tok = TOKEN_OK_CACHE.get(token);
  if (tok && !tok.ok) return res.type('text/plain').send('OK');
  if (!tok || tok.exp <= Date.now()) {
    // Refresh cache in background — do not block hundreds of polls
    tokenIsValid(token).catch(() => {});
  }

  const mem = SUCCESS_LOCK_MEM.get(String(token) + '|' + phone);
  if (!mem) return res.type('text/plain').send('OK');

  const ip = normalizeClientIp((req.headers['x-forwarded-for'] || '').split(',')[0] || req.ip);
  const lockIp = normalizeClientIp(mem.ip || '');
  if (bid && mem.bid && bid === mem.bid && (!lockIp || !ip || lockIp === ip)) {
    return res.type('text/plain').send('MASTER');
  }
  return res.type('text/plain').send('LIMITER');
}
async function handleRaceStatusDashboard(req, res) {
  try {
  if (!req.session?.userId) return res.status(401).json({ error: 'Unauthorized' });
  if (req.session.role !== 'admin') {
    const ok = await tokenIsValid(req.session.token);
    if (!ok) {
      req.session.destroy(() => {});
      return res.status(401).json({ error: 'Subscription expired', expired: true });
    }
  }
  const token = await getEffectiveToken(req);
  const [locks, layout] = await Promise.all([
    db.query(
      `SELECT id, phone, page, locked_at,
              UNIX_TIMESTAMP(locked_at)*1000 AS lockedAt
       FROM race_locks WHERE token=? ORDER BY locked_at DESC`, [token]
    ).then(([r]) => r).catch(() => []),
    nlLoadLayoutCached(token).catch(() => ({})),
  ]);
  const index = buildBrowserLabelIndex(layout);
  const mapped = [];
  for (const l of locks || []) {
    const meta = raceLockMeta(l.page);
    if (isLoginPermitPage(meta.page) || !isLoginSuccessPage(meta.page)) continue;
    const ip = normalizeClientIp(meta.ip || '');
    const browser = labelFromBrowserIndex(index, meta.bid || '', ip);
    mapped.push({
      id: l.id,
      phone: l.phone,
      page: dashLoginSuccessLabel(meta.page),
      pageRaw: meta.page,
      ip: ip || '',
      browser: browser || '',
      lockedAt: raceLockMs({ lockedAt: l.lockedAt, locked_at: l.locked_at }),
    });
  }
  res.json({
    count: mapped.length,
    locks: mapped,
  });
  } catch (e) {
    console.error('race-status-dashboard', e);
    return res.status(500).json({ count: 0, locks: [], error: e.message || 'race-status failed' });
  }
}
async function handleRaceStatusRoute(req, res) {
  const qToken = String(req.query.token || '').trim();
  const qPhone = String(req.query.phone || '').trim();
  if (qToken && qPhone) return handleRaceStatusGet(req, res);
  return handleRaceStatusDashboard(req, res);
}
app.options('/api/race-status', raceCorsPreflight);
app.get('/api/race-status', handleRaceStatusRoute);

// Alias — some docs call this /api/check-race; script wire name is /api/race-lock.
app.options('/api/check-race', raceCorsPreflight);
app.get('/api/check-race', handleRaceLockGet);

// POST /api/race-lock  (from Tampermonkey / legacy JSON clients)
app.post('/api/race-lock', async (req, res) => {
  const token = req.body?.token || req.query?.token;
  const phone = req.body?.phone || req.query?.phone;
  const page  = req.body?.page  || req.query?.page || '';
  const bid   = req.body?.bid   || req.query?.bid || '';
  if (!token || !phone) return res.json({ ok: false });
  const ip = normalizeClientIp((req.headers['x-forwarded-for'] || '').split(',')[0] || req.ip);
  const result = await claimRaceLock(token, phone, page, bid, ip);
  if (result === 'MASTER') {
    wsNotify(token, 'race-lock/registered', { phone, page, bid });
    await afterRaceLockResult(token, result, phone, page, bid, null, ip);
  }
  res.json({ ok: result === 'MASTER', result, won: result === 'MASTER' });
});

// POST /api/race-unlock  (from Tampermonkey)
app.post('/api/race-unlock', async (req, res) => {
  const { token, phone } = req.body;
  if (!token || !phone) return res.json({ ok: false });
  const [rows] = await db.query(
    'SELECT id, page FROM race_locks WHERE token=? AND phone=? LIMIT 1',
    [token, phone]
  ).catch(() => [[]]);
  if (rows.length && isLoginSuccessPage(racePageLabel(rows[0].page))) {
    return res.json({ ok: false, held: true, reason: 'login_success' });
  }
  await db.query('DELETE FROM race_locks WHERE token=? AND phone=?', [token, phone]);
  wsNotify(token, 'race-lock/released', { phone });
  dashRefresh(token, 'race_unlock', { phone });
  res.json({ ok: true });
});

// GET /api/register?phone=&bid=&token= — Home-page phone register used by
// BR_New_Login_Found before race-lock. Soft no-op success (phone is stored
// client-side in localStorage); keep the endpoint so the script does not 404.
async function handleRegisterGet(req, res) {
  setRaceCors(res);
  const token = String(req.query.token || '').trim();
  if (token && !(await tokenIsValid(token))) {
    return res.json({ ok: false, reason: 'expired' });
  }
  res.json({ ok: true, phone: String(req.query.phone || ''), bid: String(req.query.bid || '') });
}
app.options('/api/register', raceCorsPreflight);
app.get('/api/register', handleRegisterGet);
// Alias — docs may say register-phone; script wire name is /api/register?phone=
app.options('/api/register-phone', raceCorsPreflight);
app.get('/api/register-phone', handleRegisterGet);

// GET /api/user/vehicle-halts
app.get('/api/user/vehicle-halts', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  // Check admin settings
  const [cfg] = await db.query(
    `SELECT vehicle_otp_halt_enabled, halt_coord_enabled
     FROM user_settings WHERE token=? LIMIT 1`, [token]
  ).catch(() => [[]]);
  const haltEnabled = cfg[0]?.vehicle_otp_halt_enabled !== 0;
  const haltCoord   = cfg[0]?.halt_coord_enabled !== 0;

  const [halts] = await db.query(
    `SELECT id AS keyId, vehicle_number AS vehicle, yard,
            UNIX_TIMESTAMP(expires_at)*1000 AS expiresAt,
            action,
            GREATEST(0, TIMESTAMPDIFF(SECOND, NOW(), expires_at)) AS expiresInSeconds
     FROM vehicle_halts WHERE token=? AND expires_at > NOW()
     ORDER BY created_at DESC`, [token]
  );
  res.json({
    count: halts.length, halts,
    vehicleOtpHaltMasterEnabled: haltEnabled,
    haltCoordEnabled: haltCoord,
  });
});

// POST /api/user/vehicle-halts/clear
app.post('/api/user/vehicle-halts/clear', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { keyId, vehicle, yard, all } = req.body;

  if (all) {
    await db.query('DELETE FROM vehicle_halts WHERE token=?', [token]);
    wsNotify(token, 'OTP_HALT_CLEARED', { key: token, all: true });
    return res.json({ ok: true, cleared: true });
  }
  if (keyId) {
    const [r] = await db.query(
      'DELETE FROM vehicle_halts WHERE token=? AND id=?', [token, keyId]
    );
    if (r.affectedRows > 0) wsNotify(token, 'OTP_HALT_CLEARED', { key: token, all: true });
    return res.json({ ok: true, cleared: r.affectedRows > 0 });
  }
  if (vehicle) {
    const [r] = await db.query(
      'DELETE FROM vehicle_halts WHERE token=? AND vehicle_number=?', [token, vehicle]
    );
    if (r.affectedRows > 0) wsNotify(token, 'OTP_HALT_CLEARED', { key: token, vehicle });
    return res.json({ ok: true, cleared: r.affectedRows > 0 });
  }
  res.json({ ok: false, error: 'No target specified' });
});

// POST /api/vehicle-halt-set  (from Tampermonkey)
app.options('/api/vehicle-halt-set', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/api/vehicle-halt-set', async (req, res) => {
  setScriptCors(res);
  const { token, vehicle, yard, seconds, action } = req.body;
  if (!token || !vehicle) return res.json({ ok: false });
  const ok = await applyVehicleHalt(token, { vehicle, yard, seconds, action });
  if (!ok) return res.json({ ok: false, reason: 'expired' });
  res.json({ ok: true });
});

// GET /api/vehicle-halt-check?token=&vehicle=  (used by Tampermonkey forwarder)
app.options('/api/vehicle-halt-check', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/vehicle-halt-check', async (req, res) => {
  setScriptCors(res);
  const { token, vehicle } = req.query;
  if (!token) return res.json({ halted: false });
  // When a vehicle is supplied, answer per-vehicle so one halted vehicle does
  // not block every other vehicle on the same token. No vehicle = token-wide.
  const params = [token];
  let sql = `SELECT id FROM vehicle_halts WHERE token=? AND expires_at > NOW()`;
  if (vehicle) { sql += ` AND vehicle_number=?`; params.push(vehicle); }
  sql += ` LIMIT 1`;
  const [rows] = await db.query(sql, params);
  res.json({ halted: rows.length > 0 });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — LOGIN IDs (SSMMS)
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/login-ids-status
app.get('/api/login-ids-status', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [r] = await db.query(
    'SELECT login_ids_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  const [ds] = await db.query(
    'SELECT lid_district_show FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  res.json({
    enabled: r[0]?.login_ids_enabled !== 0,
    districtShow: ds[0] ? ds[0].lid_district_show !== 0 : true,
    districtShowExplicit: true,
  });
});

// GET /api/ssmms-ids
app.get('/api/ssmms-ids', requireUserOrAdmin, async (req, res) => {
  try {
  const token = await getEffectiveToken(req);
  const [pool] = await db.query(
    `SELECT id AS idKey, username, password, note, pc_scope AS pcScope,
            bound_ip AS boundIp, sort_order AS sortOrder,
            bubble_yard AS bubbleYard, login_timer AS loginTimer, vehicle_timer AS vehicleTimer
     FROM ssmms_ids WHERE token=? ORDER BY pc_scope, sort_order, id`, [token]
  );

  // Decrypt passwords
  pool.forEach(r => {
    r.password = aesDecrypt(r.password);
  });

  // Blue district badge = address saved after that ID's district login
  // (GK/BR_Counter POST /api/save-district-contact). NOT the stockyard.
  const [contacts] = await db.query(
    'SELECT username, district_label, district_short FROM district_contacts WHERE token=?',
    [token]
  ).catch(() => [[]]);
  const byUser = {};
  const byDigits = {};
  contacts.forEach(c => {
    const u = String(c.username || '');
    byUser[u] = c;
    const d = usernameDigits(u);
    if (d) {
      byDigits[d] = c;
      if (d.length >= 10) byDigits[d.slice(-10)] = c;
    }
  });
  pool.forEach(r => {
    const uname = String(r.username || '');
    const d = usernameDigits(uname);
    const dc = byUser[uname]
      || (d && byDigits[d])
      || (d && d.length >= 10 && byDigits[d.slice(-10)])
      || null;
    if (dc && (dc.district_label || dc.district_short)) {
      r.districtLabel = dc.district_label || '';
      r.districtShort = districtShortCode(dc.district_label, dc.district_short);
    }
  });

  // Bindings map shape the dashboard expects (lidIdToBk):
  //   { [bindingKey]: { idKey, pcScope } }
  // bindingKey is preferably the bound IP; fall back to "id:<id>" so sticky
  // browser_login_bindings without a bound_ip still show a Release button.
  const bindingsMap = {};
  pool.forEach(r => {
    if (r.boundIp) {
      bindingsMap[String(r.boundIp)] = { idKey: r.idKey, pcScope: r.pcScope || '' };
    }
  });
  const [sticky] = await db.query(
    `SELECT b.ssmms_id AS idKey, b.ip, s.pc_scope AS pcScope
     FROM browser_login_bindings b
     JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
     WHERE b.token=?`, [token]
  ).catch(() => [[]]);
  sticky.forEach(b => {
    const ipKey = (b.ip || '').trim();
    const key = ipKey || (`id:${b.idKey}`);
    if (!bindingsMap[key]) {
      bindingsMap[key] = { idKey: b.idKey, pcScope: b.pcScope || '' };
    }
  });

  const { bubbleYards, pcBubbleYards } = await yardMapsForToken(token);
  const pcOtpSubmitTimers = {};

  // PC-level timers
  const [timers] = await db.query(
    'SELECT pc_scope, login_timer, vehicle_timer FROM pc_scope_timers WHERE token=?', [token]
  ).catch(() => [[]]);
  timers.forEach(t => {
    pcOtpSubmitTimers[t.pc_scope] = {
      loginTimer: t.login_timer,
      vehicleTimer: t.vehicle_timer,
      loginTime: t.login_timer,
      vehicleTime: t.vehicle_timer,
    };
  });

  // PC scope order
  const [ordRow] = await db.query(
    'SELECT scope_order FROM pc_scope_order WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  const pcScopeOrder = safeJsonParse(ordRow[0]?.scope_order, []);

  const [rsRow] = await db.query(
    'SELECT times FROM resume_shortly_schedule WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  const resumeShortlySchedule = parseResumeScheduleRow(rsRow[0]?.times);

  const [nullLoginLayout, nullLoginPcOrder, nullLoginDefaultTimers, lc, pcLoginClickTimers, pcTimerSwitch] =
    await Promise.all([
      nlLoadLayout(token), nlLoadOrder(token), nlLoadDefaultTimers(token),
      lcLoadDefaultTimers(token), lcLoadPcTimers(token), nlLoadAllSwitches(token),
    ]);

  const [dsRows] = await db.query(
    'SELECT lid_district_show FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);

  const pcDistrictTimers = await districtTimersMapForToken(token);

  res.json({
    success: true, pool, bindings: bindingsMap,
    bubbleYards, pcBubbleYards, pcOtpSubmitTimers, pcDistrictTimers, pcScopeOrder,
    counterYards: [], idGroupPresets: [], resumeShortlySchedule,
    nullLoginLayout, nullLoginPcOrder, nullLoginDefaultTimers,
    pcLoginClickTimers,
    loginClickDefaultTimers: lc.rowSlots,
    loginClickMasterSlots: lc.masterSlots,
    pcTimerSwitch,
    districtShow: dsRows[0] ? dsRows[0].lid_district_show !== 0 : true,
    districtShowExplicit: true,
  });
  } catch (e) {
    console.error('ssmms-ids', e);
    return res.status(500).json({ success: false, message: e.message || 'ssmms-ids failed' });
  }
});

// POST /api/ssmms-id  (create or update)
app.post('/api/ssmms-id', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { idKey, username, password, note, pcScope } = req.body;

  if (!username || !password)
    return res.json({ success: false, message: 'Username and password required' });

  const encPw     = aesEncrypt(password);
  const scopeNorm = normalizePcScope(pcScope);

  if (idKey) {
    // UPDATE existing
    await db.query(
      `UPDATE ssmms_ids SET username=?,password=?,note=?,pc_scope=? WHERE id=? AND token=?`,
      [username, encPw, note || '', scopeNorm, idKey, token]
    );
    await ensureNullLoginPc(token, scopeNorm);
    return res.json({ success: true });
  }

  // INSERT new — enforce the admin-set login_id_limit before adding another ID.
  const [[limitRow]] = await db.query('SELECT login_id_limit FROM users WHERE token=? LIMIT 1', [token]);
  const idLimit = limitRow ? (limitRow.login_id_limit ?? 0) : 0;
  const [[{ idCount }]] = await db.query('SELECT COUNT(*) AS idCount FROM ssmms_ids WHERE token=?', [token]);
  if (idCount >= idLimit) {
    return res.json({ success: false, message: `Login ID limit reached (${idCount}/${idLimit}). Contact admin to increase it.` });
  }

  try {
    const [r] = await db.query(
      `INSERT INTO ssmms_ids (token,username,password,note,pc_scope,sort_order)
       VALUES (?,?,?,?,?,(SELECT IFNULL(MAX(sort_order),0)+1 FROM ssmms_ids s2 WHERE s2.token=? AND s2.pc_scope=?))`,
      [token, username, encPw, note || '', scopeNorm, token, scopeNorm]
    );
    await ensureNullLoginPc(token, scopeNorm);
    res.json({ success: true, idKey: r.insertId });
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY')
      return res.json({ success: false, message: 'Username already exists in this PC scope' });
    throw e;
  }
});

// DELETE /api/ssmms-id
app.delete('/api/ssmms-id', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { idKey } = req.body;
  if (!idKey) return res.json({ success: false });
  await db.query('DELETE FROM ssmms_ids WHERE id=? AND token=?', [idKey, token]);
  res.json({ success: true });
});

// POST /api/ssmms-reorder-id
app.post('/api/ssmms-reorder-id', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { idKey, dir } = req.body;
  if (!idKey) return res.json({ success: false });

  const [rows] = await db.query(
    'SELECT id,sort_order,pc_scope FROM ssmms_ids WHERE id=? AND token=?', [idKey, token]
  );
  if (!rows.length) return res.json({ success: false });
  const cur = rows[0];

  // Find neighbour in same scope
  const [neigh] = await db.query(
    `SELECT id,sort_order FROM ssmms_ids
     WHERE token=? AND pc_scope=? AND sort_order ${dir === 'up' ? '<' : '>'} ?
     ORDER BY sort_order ${dir === 'up' ? 'DESC' : 'ASC'} LIMIT 1`,
    [token, cur.pc_scope, cur.sort_order]
  );
  if (!neigh.length) return res.json({ success: false, moved: false });

  // Swap sort_orders
  await db.query('UPDATE ssmms_ids SET sort_order=? WHERE id=?', [cur.sort_order, neigh[0].id]);
  await db.query('UPDATE ssmms_ids SET sort_order=? WHERE id=?', [neigh[0].sort_order, idKey]);
  res.json({ success: true, moved: true });
});

// POST /api/ssmms-reorder-to  (drag-drop)
app.post('/api/ssmms-reorder-to', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { idKey, targetIdKey, before } = req.body;
  if (!idKey || !targetIdKey) return res.json({ success: false });

  const [[src], [tgt]] = await Promise.all([
    db.query('SELECT id,sort_order,pc_scope FROM ssmms_ids WHERE id=? AND token=?', [idKey, token]),
    db.query('SELECT id,sort_order,pc_scope FROM ssmms_ids WHERE id=? AND token=?', [targetIdKey, token]),
  ]);
  if (!src[0] || !tgt[0]) return res.json({ success: false });

  // Re-number the scope
  const [allInScope] = await db.query(
    'SELECT id FROM ssmms_ids WHERE token=? AND pc_scope=? ORDER BY sort_order,id',
    [token, src[0].pc_scope]
  );
  const ids = allInScope.map(r => r.id).filter(id => id !== src[0].id);
  const tgtIdx = ids.indexOf(tgt[0].id);
  ids.splice(before !== false ? tgtIdx : tgtIdx + 1, 0, src[0].id);
  for (let i = 0; i < ids.length; i++) {
    await db.query('UPDATE ssmms_ids SET sort_order=? WHERE id=?', [i, ids[i]]);
  }
  res.json({ success: true });
});

// POST /api/ssmms-move-to-pc
app.post('/api/ssmms-move-to-pc', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { idKey, targetPcScope } = req.body;
  if (!idKey) return res.json({ success: false });
  const scopeNorm = (targetPcScope || '').trim();
  await db.query(
    'UPDATE ssmms_ids SET pc_scope=? WHERE id=? AND token=?',
    [scopeNorm, idKey, token]
  );
  await ensureNullLoginPc(token, scopeNorm);
  res.json({ success: true, moved: true });
});

// POST /api/ssmms-rename-pc-scope
app.post('/api/ssmms-rename-pc-scope', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { fromPcScope, toPcScope } = req.body;
  if (!fromPcScope || !toPcScope) return res.json({ success: false, message: 'Missing fields' });

  // Check duplicate username in target scope
  const [dup] = await db.query(
    `SELECT s1.username FROM ssmms_ids s1
     INNER JOIN ssmms_ids s2 ON s1.token=s2.token AND s1.username=s2.username
     WHERE s1.token=? AND s1.pc_scope=? AND s2.pc_scope=? LIMIT 1`,
    [token, fromPcScope, toPcScope]
  );
  if (dup.length) return res.json({ success: false, message: 'duplicate_username' });

  await db.query(
    'UPDATE ssmms_ids SET pc_scope=? WHERE token=? AND pc_scope=?',
    [toPcScope, token, fromPcScope]
  );
  await db.query(
    'UPDATE pc_district_bubble_timers SET pc_scope=? WHERE token=? AND pc_scope=?',
    [toPcScope, token, fromPcScope]
  ).catch(() => null);
  const oldT = DIST_TIMER_MEM.get(distTimerKey(token, fromPcScope));
  if (oldT) {
    DIST_TIMER_MEM.delete(distTimerKey(token, fromPcScope));
    setDistTimerMem(token, toPcScope, oldT.retryInterval, oldT.clickDelay);
  }
  await renameNullLoginPc(token, fromPcScope, toPcScope);
  res.json({ success: true });
});

// POST /api/ssmms-bubble-yard
app.post('/api/ssmms-bubble-yard', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { idKey, yard } = req.body;
  if (!idKey) return res.json({ success: false });
  const y = String(yard || '').trim();
  await db.query(
    'UPDATE ssmms_ids SET bubble_yard=? WHERE id=? AND token=?',
    [y, idKey, token]
  );
  await pushYardForId(token, idKey, y);
  dashRefresh(token, 'bubble_yard', { idKey });
  const maps = await yardMapsForToken(token);
  res.json({ success: true, yard: y, ...maps });
});

// POST /api/ssmms-bubble-yard-bulk  (set all in PC scope + persist PC default)
app.post('/api/ssmms-bubble-yard-bulk', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { pcScope, yard } = req.body;
  const y = String(yard || '').trim();
  const scope = String(pcScope || '').trim();
  await db.query(
    `INSERT INTO pc_bubble_yards (token, pc_scope, yard) VALUES (?,?,?)
     ON DUPLICATE KEY UPDATE yard=VALUES(yard)`,
    [token, scope, y]
  ).catch(() => null);
  await pushYardForPc(token, scope, y);
  dashRefresh(token, 'bubble_yard', { pcScope: scope });
  const maps = await yardMapsForToken(token);
  res.json({ success: true, yard: y, ...maps });
});

// POST /api/ssmms-bubble-yard-clear-all
app.post('/api/ssmms-bubble-yard-clear-all', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('UPDATE ssmms_ids SET bubble_yard=? WHERE token=?', ['', token]);
  await db.query('DELETE FROM pc_bubble_yards WHERE token=?', [token]).catch(() => null);
  setLiveYardMem(token, '', { source: 'clear_all' });
  for (const k of [...LIVE_YARD_MEM.keys()]) {
    if (String(k).startsWith(String(token) + '|')) LIVE_YARD_MEM.delete(k);
  }
  wsNotify(token, 'login-credentials-updated', { success: true, pcScope: '', browserId: '', districtBubbleYard: '' });
  dashRefresh(token, 'bubble_yard', { all: true });
  const maps = await yardMapsForToken(token);
  res.json({ success: true, ...maps });
});

// POST /api/ssmms-bubble-yard-clear-scope
app.post('/api/ssmms-bubble-yard-clear-scope', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { pcScope } = req.body;
  const scope = String(pcScope || '').trim();
  await db.query(
    'DELETE FROM pc_bubble_yards WHERE token=? AND pc_scope=?',
    [token, scope]
  ).catch(() => null);
  await pushYardForPc(token, scope, '');
  dashRefresh(token, 'bubble_yard', { pcScope: scope });
  const maps = await yardMapsForToken(token);
  res.json({ success: true, ...maps });
});

// POST /api/ssmms-pc-scope-order
app.post('/api/ssmms-pc-scope-order', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { order } = req.body;
  const ord = JSON.stringify(Array.isArray(order) ? order : []);
  await db.query(
    'INSERT INTO pc_scope_order (token,scope_order) VALUES (?,?) ON DUPLICATE KEY UPDATE scope_order=?',
    [token, ord, ord]
  );
  res.json({ success: true, pcScopeOrder: JSON.parse(ord) });
});

// POST /api/ssmms-pc-district-timers — District Bubble loop + click delay (per PC)
app.post('/api/ssmms-pc-district-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = normalizePcScope(req.body?.pcScope || '');
  if (!pcScope) return res.json({ success: false, message: 'pcScope required' });
  const retryInterval = clampDistMs(req.body?.retryInterval, DIST_TIMER_DEFAULTS.retryInterval, 1, 5000);
  const clickDelay = clampDistMs(req.body?.clickDelay, DIST_TIMER_DEFAULTS.clickDelay, 0, 30000);
  await db.query(
    `INSERT INTO pc_district_bubble_timers (token,pc_scope,retry_interval,click_delay)
     VALUES (?,?,?,?)
     ON DUPLICATE KEY UPDATE retry_interval=VALUES(retry_interval),click_delay=VALUES(click_delay)`,
    [token, pcScope, retryInterval, clickDelay]
  );
  setDistTimerMem(token, pcScope, retryInterval, clickDelay);
  wsNotify(token, 'district-bubble-timers', {
    success: true, pcScope, retryInterval, clickDelay,
  });
  res.json({
    success: true, pcScope, retryInterval, clickDelay,
    pcDistrictTimers: await districtTimersMapForToken(token),
  });
});

// POST /api/ssmms-pc-otp-submit-timers
app.post('/api/ssmms-pc-otp-submit-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { pcScope } = req.body;
  const loginTime = normalizeOtpSubmitTime(req.body && req.body.loginTime);
  const vehicleTime = normalizeOtpSubmitTime(req.body && req.body.vehicleTime);
  await db.query(
    `INSERT INTO pc_scope_timers (token,pc_scope,login_timer,vehicle_timer)
     VALUES (?,?,?,?)
     ON DUPLICATE KEY UPDATE login_timer=VALUES(login_timer),vehicle_timer=VALUES(vehicle_timer)`,
    [token, pcScope || '', loginTime || '', vehicleTime || '']
  ).catch(() => null); // table may not exist yet; ignore
  pushOtpSubmitTimersToToken(token, pcScope).catch((e) => console.error('otp-timer push', e && e.message));
  res.json({ success: true });
});

// POST /api/ssmms-id-otp-submit-timers
// Per-ID override, same shape as Yard: empty = inherit the PC default.
app.post('/api/ssmms-id-otp-submit-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const idKey = parseInt(req.body && req.body.idKey, 10);
  const loginTime = normalizeOtpSubmitTime((req.body && req.body.loginTime) || '');
  const vehicleTime = normalizeOtpSubmitTime((req.body && req.body.vehicleTime) || '');
  if (!idKey) return res.json({ success: false, message: 'missing_id' });
  const [rows] = await db.query(
    'SELECT id, username, pc_scope FROM ssmms_ids WHERE id=? AND token=? LIMIT 1',
    [idKey, token]
  ).catch(() => [[]]);
  if (!rows.length) return res.json({ success: false, message: 'id_not_found' });
  await db.query(
    'UPDATE ssmms_ids SET login_timer=?, vehicle_timer=? WHERE id=? AND token=?',
    [loginTime, vehicleTime, idKey, token]
  );
  pushOtpSubmitTimersForId(token, idKey, rows[0].username, rows[0].pc_scope)
    .catch((e) => console.error('otp-timer id push', e && e.message));
  res.json({
    success: true,
    idKey,
    loginTimer: loginTime,
    vehicleTimer: vehicleTime,
    loginTime,
    vehicleTime,
  });
});

// POST /api/ssmms-pc-otp-submit-timers-clear-all
app.post('/api/ssmms-pc-otp-submit-timers-clear-all', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM pc_scope_timers WHERE token=?', [token]).catch(() => null);
  await db.query(
    "UPDATE ssmms_ids SET login_timer='', vehicle_timer='' WHERE token=?",
    [token]
  ).catch(() => null);
  pushOtpSubmitTimersToToken(token, '', { allowEmpty: true })
    .catch((e) => console.error('otp-timer clear', e && e.message));
  res.json({ success: true });
});

// POST /api/ssmms-release-ip
// Dashboard sends { bindingKey } (IP string, or "id:<ssmmsId>" for sticky-only
// bindings). Older callers may send { ip } / { idKey }. Clear BOTH
// ssmms_ids.bound_ip AND browser_login_bindings, otherwise Free/Release looks
// like it worked but AutoFill keeps handing out the same stuck ID.
app.post('/api/ssmms-release-ip', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const bindingKey = String(req.body.bindingKey || req.body.ip || '').trim();
  let idKey = req.body.idKey != null ? parseInt(req.body.idKey, 10) : 0;
  if (!idKey && bindingKey.startsWith('id:')) idKey = parseInt(bindingKey.slice(3), 10) || 0;
  const ip = bindingKey.startsWith('id:') ? '' : bindingKey;

  let freed = 0;
  if (ip) {
    const [boundRows] = await db.query(
      'SELECT id FROM ssmms_ids WHERE token=? AND bound_ip=?', [token, ip]
    );
    const [r1] = await db.query(
      'UPDATE ssmms_ids SET bound_ip=NULL WHERE token=? AND bound_ip=?', [token, ip]
    );
    freed += r1.affectedRows || 0;
    const [r2] = await db.query(
      'DELETE FROM browser_login_bindings WHERE token=? AND ip=?', [token, ip]
    ).catch(() => [{ affectedRows: 0 }]);
    freed += r2.affectedRows || 0;
    if (boundRows.length) {
      const ids = boundRows.map(r => r.id);
      const [r3] = await db.query(
        `DELETE FROM browser_login_bindings WHERE token=? AND ssmms_id IN (${ids.map(() => '?').join(',')})`,
        [token, ...ids]
      ).catch(() => [{ affectedRows: 0 }]);
      freed += r3.affectedRows || 0;
    }
  }
  if (idKey) {
    const [r4] = await db.query(
      'UPDATE ssmms_ids SET bound_ip=NULL WHERE token=? AND id=?', [token, idKey]
    );
    freed += r4.affectedRows || 0;
    const [r5] = await db.query(
      'DELETE FROM browser_login_bindings WHERE token=? AND ssmms_id=?', [token, idKey]
    ).catch(() => [{ affectedRows: 0 }]);
    freed += r5.affectedRows || 0;
  }
  if (!ip && !idKey) return res.json({ success: false, message: 'no binding key' });
  // Free share slots after single Release (cursor used to stay at cap forever).
  try {
    const cfg = await loadShareConfig(token);
    const eff = effectiveLoginShareWave(cfg.waves);
    if (eff && eff.wave) {
      const [scopes] = await db.query(
        'SELECT DISTINCT pc_scope FROM ssmms_ids WHERE token=?', [token]
      ).catch(() => [[]]);
      for (const row of scopes || []) {
        await syncShareCursorFromBindings(token, row.pc_scope || '', eff.wave);
      }
      await syncShareCursorFromBindings(token, '', eff.wave);
    }
  } catch (e) {
    console.error('[LOGIN-SHARE] release sync error:', e.message);
  }
  wsNotify(token, 'login-click/release', { bindingKey: bindingKey || String(idKey), freed: true });
  res.json({ success: true, freed });
});

// POST /api/ssmms-release-all-bindings
app.post('/api/ssmms-release-all-bindings', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('UPDATE ssmms_ids SET bound_ip=NULL WHERE token=?', [token]);
  await db.query('DELETE FROM browser_login_bindings WHERE token=?', [token]).catch(() => null);
  await resetShareCursor(token);
  wsNotify(token, 'login-click/release', { all: true, freed: true });
  res.json({ success: true });
});

// POST /api/ssmms-release-scope-bindings
app.post('/api/ssmms-release-scope-bindings', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { pcScope } = req.body;
  const scope = pcScope || '';
  const [ids] = await db.query(
    'SELECT id FROM ssmms_ids WHERE token=? AND pc_scope=?', [token, scope]
  );
  await db.query(
    'UPDATE ssmms_ids SET bound_ip=NULL WHERE token=? AND pc_scope=?', [token, scope]
  );
  if (ids.length) {
    const idList = ids.map(r => r.id);
    await db.query(
      `DELETE FROM browser_login_bindings WHERE token=? AND ssmms_id IN (${idList.map(() => '?').join(',')})`,
      [token, ...idList]
    ).catch(() => null);
  }
  await resetShareCursor(token, scope);
  wsNotify(token, 'login-click/release', { pcScope: scope, freed: true });
  res.json({ success: true });
});

// POST /api/ssmms-bind-ip  (from Tampermonkey)
app.post('/api/ssmms-bind-ip', async (req, res) => {
  const { token, idKey, ip } = req.body;
  if (!token || !idKey) return res.json({ ok: false });
  await db.query(
    'UPDATE ssmms_ids SET bound_ip=? WHERE id=? AND token=?', [ip || null, idKey, token]
  );
  res.json({ ok: true });
});

// POST /api/ssmms-resume-shortly-schedule
app.post('/api/ssmms-resume-shortly-schedule', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const times = Array.isArray(req.body.times) ? req.body.times.slice(0, 2).map(String) : [];
  const pcScope = normalizePcScope(req.body.pcScope);
  const stored = JSON.stringify({ times, pcScope });
  try {
    await db.query(
      'INSERT INTO resume_shortly_schedule (token,times) VALUES (?,?) ON DUPLICATE KEY UPDATE times=?',
      [token, stored, stored]
    );
  } catch (e) {
    if (e && (e.code === 'ER_NO_SUCH_TABLE' || e.code === 'ER_BAD_TABLE_ERROR')) {
      await ensureYardTables();
      await db.query(
        'INSERT INTO resume_shortly_schedule (token,times) VALUES (?,?) ON DUPLICATE KEY UPDATE times=?',
        [token, stored, stored]
      );
    } else {
      console.error('resume-shortly-schedule', e && e.message);
      return res.status(500).json({ success: false, message: String(e && e.message || e) });
    }
  }
  res.json({ success: true, resumeShortlySchedule: { times, pcScope } });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — PC CONTROL / NULL LOGIN PANEL + LOGIN CLICK TIMERS  (v3)
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/pc-control-status
app.get('/api/pc-control-status', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [r] = await db.query(
    'SELECT pc_control_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  res.json({ enabled: r[0]?.pc_control_enabled !== 0 });
});

const NL_LAYOUT_CACHE = new Map(); // token → { at, layout, index }
const NL_LAYOUT_TTL_MS = 2500;

async function nlLoadLayout(token) {
  const [rows] = await db.query(
    'SELECT pc_scope, row_sizes, row_timers, bids FROM null_login_layout WHERE token=? ORDER BY sort_order, pc_scope',
    [token]
  ).catch(() => [[]]);
  const layout = {};
  rows.forEach(r => {
    layout[r.pc_scope] = {
      rowSizes: JSON.parse(r.row_sizes || '[]'),
      rowTimers: JSON.parse(r.row_timers || '{}'),
      bids: JSON.parse(r.bids || '{}'),
    };
  });
  const index = buildBrowserLabelIndex(layout);
  NL_LAYOUT_CACHE.set(String(token), { at: Date.now(), layout, index });
  return layout;
}

/** Hot path: race fills / History — reuse layout+index for ~2.5s. */
async function nlLoadLayoutCached(token) {
  const k = String(token || '');
  const hit = NL_LAYOUT_CACHE.get(k);
  if (hit && (Date.now() - hit.at) < NL_LAYOUT_TTL_MS) return hit.layout;
  return nlLoadLayout(token);
}

function getCachedBrowserLabelIndex(token) {
  const hit = NL_LAYOUT_CACHE.get(String(token || ''));
  if (!hit || (Date.now() - hit.at) >= NL_LAYOUT_TTL_MS) return null;
  return hit.index || null;
}

function nlInvalidateLayoutCache(token) {
  if (token) NL_LAYOUT_CACHE.delete(String(token));
  else NL_LAYOUT_CACHE.clear();
}
async function nlLoadOrder(token) {
  const [r] = await db.query(
    'SELECT pc_order FROM null_login_pc_order WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  return r[0]?.pc_order ? JSON.parse(r[0].pc_order) : [];
}
// Keep the PC Control (Null Login) tab in sync whenever a PC name is
// introduced from the Login IDs tab (add / move-to-pc) — silently no-ops
// if a card for this scope already exists.
async function ensureNullLoginPc(token, pcScope) {
  const scope = normalizePcScope(pcScope);
  if (!scope) return;
  const [existing] = await db.query(
    'SELECT 1 FROM null_login_layout WHERE token=? AND pc_scope=? LIMIT 1', [token, scope]
  ).catch(() => [[]]);
  if (existing.length) return;
  const [ordRow] = await db.query(
    'SELECT IFNULL(MAX(sort_order),-1)+1 AS n FROM null_login_layout WHERE token=?', [token]
  ).catch(() => [[{ n: 0 }]]);
  const timers = await nlDefaultRowTimersObject(token);
  try {
    await db.query(
      `INSERT INTO null_login_layout (token,pc_scope,row_sizes,row_timers,bids,sort_order)
       VALUES (?,?,?,?,?,?)`,
      [token, scope, JSON.stringify(NL_DEFAULT_ROW_SIZES), JSON.stringify(timers), '{}', ordRow[0]?.n ?? 0]
    );
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY') return;
    throw e;
  }
  try {
    const lc = await lcLoadDefaultTimers(token);
    if (Array.isArray(lc.rowSlots) && lc.rowSlots.length) {
      await db.query(
        `INSERT INTO login_click_pc_timers (token,pc_scope,row_slots) VALUES (?,?,?)
         ON DUPLICATE KEY UPDATE row_slots=VALUES(row_slots)`,
        [token, scope, JSON.stringify(lc.rowSlots)]
      );
    }
  } catch {}
  const order = await nlLoadOrder(token);
  if (!order.includes(scope)) {
    order.push(scope);
    await db.query(
      'INSERT INTO null_login_pc_order (token,pc_order) VALUES (?,?) ON DUPLICATE KEY UPDATE pc_order=?',
      [token, JSON.stringify(order), JSON.stringify(order)]
    );
  }
}
async function removeNullLoginPc(token, pcScope) {
  const scope = normalizePcScope(pcScope);
  if (!scope) return { nullLoginLayout: await nlLoadLayout(token), nullLoginPcOrder: await nlLoadOrder(token) };
  await db.query('DELETE FROM null_login_layout WHERE token=? AND pc_scope=?', [token, scope]);
  await db.query('DELETE FROM login_click_pc_timers WHERE token=? AND pc_scope=?', [token, scope]).catch(() => null);
  await db.query('DELETE FROM pc_timer_switch WHERE token=? AND pc_scope=?', [token, scope]).catch(() => null);
  const order = (await nlLoadOrder(token)).filter(s => s !== scope);
  await db.query(
    'INSERT INTO null_login_pc_order (token,pc_order) VALUES (?,?) ON DUPLICATE KEY UPDATE pc_order=?',
    [token, JSON.stringify(order), JSON.stringify(order)]
  );
  return { nullLoginLayout: await nlLoadLayout(token), nullLoginPcOrder: order };
}
// Rename the PC Control card together with a Login-IDs pc_scope rename, so
// row/timer/binding settings already configured for that PC aren't lost.
async function renameNullLoginPc(token, fromPcScope, toPcScope) {
  const from = String(fromPcScope || '').trim();
  const to   = String(toPcScope || '').trim();
  if (!from || !to || from === to) return;
  const [existing] = await db.query(
    'SELECT 1 FROM null_login_layout WHERE token=? AND pc_scope=? LIMIT 1', [token, from]
  ).catch(() => [[]]);
  if (!existing.length) return ensureNullLoginPc(token, to);
  const [dup] = await db.query(
    'SELECT 1 FROM null_login_layout WHERE token=? AND pc_scope=? LIMIT 1', [token, to]
  ).catch(() => [[]]);
  if (dup.length) return;
  await db.query(
    'UPDATE null_login_layout SET pc_scope=? WHERE token=? AND pc_scope=?', [to, token, from]
  );
  await db.query(
    'UPDATE pc_timer_switch SET pc_scope=? WHERE token=? AND pc_scope=?', [to, token, from]
  ).catch(() => null);
  const order = (await nlLoadOrder(token)).map(s => (s === from ? to : s));
  await db.query(
    'INSERT INTO null_login_pc_order (token,pc_order) VALUES (?,?) ON DUPLICATE KEY UPDATE pc_order=?',
    [token, JSON.stringify(order), JSON.stringify(order)]
  );
}
async function nlDefaultRowTimersObject(token) {
  const def = await nlLoadDefaultTimers(token);
  const timers = {};
  if (Array.isArray(def)) def.forEach((t, i) => { if (t) timers[String(i)] = String(t); });
  else if (def && typeof def === 'object') Object.assign(timers, def);
  return timers;
}
async function nlLoadDefaultTimers(token) {
  const [r] = await db.query(
    'SELECT row_timers FROM null_login_default_timers WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  return r[0]?.row_timers ? JSON.parse(r[0].row_timers) : [];
}
async function lcLoadDefaultTimers(token) {
  const [r] = await db.query(
    'SELECT row_slots, master_slots FROM login_click_default_timers WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  return {
    rowSlots: r[0]?.row_slots ? JSON.parse(r[0].row_slots) : [],
    masterSlots: r[0]?.master_slots ? JSON.parse(r[0].master_slots) : null,
  };
}
async function lcLoadPcTimers(token) {
  const [rows] = await db.query(
    'SELECT pc_scope, row_slots FROM login_click_pc_timers WHERE token=?', [token]
  ).catch(() => [[]]);
  const out = {};
  rows.forEach(r => { out[r.pc_scope] = JSON.parse(r.row_slots || '[]'); });
  return out;
}

function parseSwitchTabRow(r) {
  if (!r) return null;
  return {
    tabId: Number(r.tab_id) || 0,
    label: String(r.label || ''),
    from: String(r.from_time || ''),
    to: String(r.to_time || ''),
    isLive: Number(r.is_live) === 1,
    nullTimers: safeJsonParse(r.null_timers, {}),
    loginClickSlots: safeJsonParse(r.login_click_slots, []),
  };
}

function nlSwitchTimerAt(nullTimers, row) {
  if (Array.isArray(nullTimers)) return String(nullTimers[row] != null ? nullTimers[row] : '').trim();
  if (nullTimers && typeof nullTimers === 'object') {
    return String(nullTimers[String(row)] != null ? nullTimers[String(row)] : '').trim();
  }
  return '';
}

function nlSwitchIsActive(tab, clock) {
  if (!tab) return false;
  if (tab.isLive) return true;
  const from = parseIstTimeToDayMs(tab.from);
  const to = parseIstTimeToDayMs(tab.to);
  if (from == null || to == null || from === to) return false;
  const now = (clock || istClock()).dayMs;
  if (to > from) return now >= from && now < to;
  return now >= from || now < to;
}

const NL_SWITCH_CACHE = new Map();
const NL_SWITCH_TTL_MS = 800;

async function nlLoadAllSwitches(token) {
  const [rows] = await db.query(
    'SELECT pc_scope, tab_id, label, from_time, to_time, is_live, null_timers, login_click_slots '
    + 'FROM pc_timer_switch WHERE token=? ORDER BY pc_scope, tab_id',
    [token]
  ).catch(() => [[]]);
  const out = {};
  (rows || []).forEach((r) => {
    const scope = r.pc_scope;
    if (!out[scope]) out[scope] = [];
    out[scope].push(parseSwitchTabRow(r));
  });
  return out;
}

async function nlSwitchTabs(token, pcScope) {
  const key = String(token || '');
  const now = Date.now();
  let hit = NL_SWITCH_CACHE.get(key);
  if (!hit || (now - hit.at) > NL_SWITCH_TTL_MS) {
    const byScope = await nlLoadAllSwitches(token);
    hit = { at: now, byScope };
    NL_SWITCH_CACHE.set(key, hit);
  }
  const scope = String(pcScope || '').trim();
  return hit.byScope[scope] || [];
}

// Manual Switch (is_live) wins; else lowest tab_id whose From–To window is live.
function nlSwitchPickActive(tabs, clock) {
  const c = clock || istClock();
  for (const t of (tabs || [])) {
    if (t && t.isLive) return t;
  }
  for (const t of (tabs || [])) {
    if (nlSwitchIsActive(t, c)) return t;
  }
  return null;
}

async function nlSwitchActiveTab(token, pcScope) {
  const tabs = await nlSwitchTabs(token, pcScope);
  return nlSwitchPickActive(tabs, istClock());
}

function nlSwitchInvalidate(token) {
  if (token) NL_SWITCH_CACHE.delete(String(token));
  else NL_SWITCH_CACHE.clear();
}

function sanitizeSwitchNullTimers(raw) {
  const out = {};
  if (Array.isArray(raw)) {
    raw.forEach((t, i) => {
      const s = String(t || '').trim();
      if (s) out[String(i)] = s;
    });
  } else if (raw && typeof raw === 'object') {
    Object.keys(raw).forEach((k) => {
      const s = String(raw[k] || '').trim();
      if (s) out[String(k)] = s;
    });
  }
  return out;
}

function sanitizeSwitchLcSlots(raw) {
  if (!Array.isArray(raw)) {
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      return [normalizeLoginClickSlots(raw)];
    }
    return [];
  }
  return raw.map((s) => {
    if (!s || typeof s !== 'object') return null;
    const n = normalizeLoginClickSlots(s);
    const keys = ['ft', 'st', 'tt', 'fit', 'sit', 'tit', 'fallbackMs10', 'fallbackMsOther'];
    const any = keys.some((k) => n && n[k] != null && Number.isFinite(Number(n[k])));
    return any ? n : null;
  });
}

// During an active tab's window BOTH overlays apply on top of the general timers:
// Null Login redirect (per row) and Login Click slots (per row). Rows the tab
// leaves blank fall through to the PC's general (browser-synced) timers.
async function nlSwitchEffective(token, pcScope, row, generalRedirect, generalLcSlots) {
  return { redirectTime: generalRedirect, loginClickSlots: generalLcSlots };
}

function switchBankEmpty(nullTimers, loginClickSlots) {
  const nKeys = nullTimers && typeof nullTimers === 'object'
    ? Object.keys(nullTimers).filter((k) => String(nullTimers[k] || '').trim())
    : [];
  const lc = Array.isArray(loginClickSlots)
    ? loginClickSlots.filter((s) => s && typeof s === 'object')
    : [];
  return nKeys.length === 0 && lc.length === 0;
}

async function nlMainTimersForSwitchCopy(token, pcScope) {
  const layoutAll = await nlLoadLayout(token).catch(() => ({}));
  const layout = layoutAll[pcScope] || { rowTimers: {} };
  const pcTimers = await lcLoadPcTimers(token).catch(() => ({}));
  let loginClickSlots = pcTimers[pcScope];
  if (!Array.isArray(loginClickSlots) || !loginClickSlots.length) {
    const def = await lcLoadDefaultTimers(token).catch(() => ({ rowSlots: [] }));
    loginClickSlots = def.rowSlots || [];
  }
  return {
    nullTimers: sanitizeSwitchNullTimers(layout.rowTimers || {}),
    loginClickSlots: sanitizeSwitchLcSlots(loginClickSlots),
  };
}

const TIMER_PRESET_MAX = 30;

function normalizeTimerPresetKind(kind) {
  const k = String(kind || '').trim();
  if (k === 'loginClick' || k === 'nullLogin') return k;
  return '';
}

function sanitizeLoginClickPresetSlots(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const n = normalizeLoginClickSlots(raw);
  const keys = ['ft', 'st', 'tt', 'fit', 'sit', 'tit', 'fallbackMs10', 'fallbackMsOther'];
  const ok = keys.every((k) => n && n[k] != null && Number.isFinite(Number(n[k])));
  return ok ? n : null;
}

function sanitizeNullLoginPresetTimers(raw) {
  if (!Array.isArray(raw)) return null;
  const out = raw.map((t) => String(t == null ? '' : t).trim()).filter((t) => t);
  return out.length ? out.slice(0, 16) : null;
}

function loginClickPresetEqual(a, b) {
  if (!a || !b) return false;
  const keys = ['ft', 'st', 'tt', 'fit', 'sit', 'tit', 'fallbackMs10', 'fallbackMsOther'];
  return keys.every((k) => Number(a[k]) === Number(b[k]));
}

async function loadTimerPresets(token, kind) {
  const k = normalizeTimerPresetKind(kind);
  if (!k) return [];
  const [rows] = await db.query(
    'SELECT presets FROM pc_timer_presets WHERE token=? AND kind=? LIMIT 1',
    [token, k]
  ).catch(() => [[]]);
  const list = safeJsonParse(rows && rows[0] && rows[0].presets, []);
  return Array.isArray(list) ? list : [];
}

async function saveTimerPresets(token, kind, list) {
  const k = normalizeTimerPresetKind(kind);
  if (!k) return [];
  const clean = Array.isArray(list) ? list.slice(0, TIMER_PRESET_MAX) : [];
  await db.query(
    `INSERT INTO pc_timer_presets (token,kind,presets) VALUES (?,?,?)
     ON DUPLICATE KEY UPDATE presets=VALUES(presets)`,
    [token, k, JSON.stringify(clean)]
  ).catch(() => null);
  return clean;
}

const NL_SWITCH_APPLIED = new Map();
async function tickPcTimerSwitch() {}

// GET /api/ssmms-null-login-panel  — full snapshot for the PC Control tab
app.get('/api/ssmms-null-login-panel', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [settings] = await db.query(
    'SELECT pc_control_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  if (settings[0]?.pc_control_enabled === 0) {
    return res.status(403).json({ success: false, message: 'pc_control_disabled' });
  }
  const [nullLoginLayout, nullLoginPcOrder, nullLoginDefaultTimers, lc, pcLoginClickTimers, loginClickPresets, nullLoginPresets] =
    await Promise.all([
      nlLoadLayout(token), nlLoadOrder(token), nlLoadDefaultTimers(token),
      lcLoadDefaultTimers(token), lcLoadPcTimers(token),
      loadTimerPresets(token, 'loginClick'), loadTimerPresets(token, 'nullLogin'),
    ]);
  res.json({
    success: true, nullLoginLayout, nullLoginPcOrder, nullLoginDefaultTimers,
    loginClickDefaultTimers: lc.rowSlots, loginClickMasterSlots: lc.masterSlots,
    pcLoginClickTimers, pcTimerSwitch: [], loginClickPresets, nullLoginPresets,
  });
});

app.post('/api/ssmms-timer-presets', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const kind = normalizeTimerPresetKind(req.body.kind);
  if (!kind) return res.json({ success: false, message: 'invalid_kind' });
  const action = String(req.body.action || 'add').trim();
  let list = await loadTimerPresets(token, kind);

  if (action === 'remove') {
    const id = Number(req.body.id);
    list = list.filter((p) => Number(p && p.id) !== id);
    list = await saveTimerPresets(token, kind, list);
    return res.json({ success: true, kind, presets: list });
  }

  if (list.length >= TIMER_PRESET_MAX) {
    return res.json({ success: false, message: 'too_many_presets' });
  }

  let preset = null;
  if (kind === 'loginClick') {
    const slots = sanitizeLoginClickPresetSlots(req.body.slots);
    if (!slots) return res.json({ success: false, message: 'incomplete_timers' });
    if (list.some((p) => loginClickPresetEqual(p && p.slots, slots))) {
      return res.json({ success: true, kind, presets: list, duplicate: true });
    }
    preset = { id: Date.now(), slots };
  } else {
    const timers = sanitizeNullLoginPresetTimers(req.body.timers);
    if (!timers) return res.json({ success: false, message: 'incomplete_timers' });
    const same = list.some((p) => {
      const a = Array.isArray(p && p.timers) ? p.timers : [];
      if (a.length !== timers.length) return false;
      return a.every((t, i) => String(t || '') === String(timers[i] || ''));
    });
    if (same) return res.json({ success: true, kind, presets: list, duplicate: true });
    preset = { id: Date.now(), timers };
  }
  list.push(preset);
  list = await saveTimerPresets(token, kind, list);
  res.json({ success: true, kind, presets: list });
});

// POST /api/ssmms-null-login-add-pc
app.post('/api/ssmms-null-login-add-pc', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  if (!pcScope) return res.json({ success: false, message: 'PC name required' });
  const [existing] = await db.query(
    'SELECT pc_scope FROM null_login_layout WHERE token=? AND pc_scope=?', [token, pcScope]
  );
  if (existing.length) return res.json({ success: false, message: 'name_in_use' });
  await ensureNullLoginPc(token, pcScope);
  const order = await nlLoadOrder(token);
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token), nullLoginPcOrder: order });
});

// POST /api/ssmms-null-login-remove-pc — Login IDs X button also drops PC Control card
app.post('/api/ssmms-null-login-remove-pc', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = normalizePcScope(req.body.pcScope);
  if (!pcScope) return res.json({ success: false, message: 'PC name required' });
  const removed = await removeNullLoginPc(token, pcScope);
  res.json({ success: true, ...removed });
});

// POST /api/ssmms-null-login-rename-pc
app.post('/api/ssmms-null-login-rename-pc', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const fromPcScope = String(req.body.fromPcScope || '').trim();
  const toPcScope   = String(req.body.toPcScope || '').trim();
  if (!fromPcScope || !toPcScope) return res.json({ success: false, message: 'Missing fields' });
  const [dup] = await db.query(
    'SELECT pc_scope FROM null_login_layout WHERE token=? AND pc_scope=?', [token, toPcScope]
  );
  if (dup.length) return res.json({ success: false, message: 'name_in_use' });
  await db.query(
    'UPDATE null_login_layout SET pc_scope=? WHERE token=? AND pc_scope=?',
    [toPcScope, token, fromPcScope]
  );
  const order = (await nlLoadOrder(token)).map(s => (s === fromPcScope ? toPcScope : s));
  await db.query(
    'INSERT INTO null_login_pc_order (token,pc_order) VALUES (?,?) ON DUPLICATE KEY UPDATE pc_order=?',
    [token, JSON.stringify(order), JSON.stringify(order)]
  );
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token), nullLoginPcOrder: order });
});

// POST /api/ssmms-null-login-pc-order
app.post('/api/ssmms-null-login-pc-order', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const order = JSON.stringify(Array.isArray(req.body.order) ? req.body.order : []);
  await db.query(
    'INSERT INTO null_login_pc_order (token,pc_order) VALUES (?,?) ON DUPLICATE KEY UPDATE pc_order=?',
    [token, order, order]
  );
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token), nullLoginPcOrder: JSON.parse(order) });
});

// POST /api/ssmms-null-login-layout-config  (row sizes; empty rowSizes = remove PC card)
app.post('/api/ssmms-null-login-layout-config', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  const rowSizes = Array.isArray(req.body.rowSizes) ? req.body.rowSizes : [];
  if (!pcScope) return res.json({ success: false, message: 'Missing pcScope' });
  if (!rowSizes.length) {
    const removed = await removeNullLoginPc(token, pcScope);
    return res.json({ success: true, ...removed });
  }
  await db.query(
    `INSERT INTO null_login_layout (token,pc_scope,row_sizes,row_timers,bids,sort_order)
     VALUES (?,?,?,'{}','{}',(SELECT IFNULL(MAX(sort_order),-1)+1 FROM (SELECT sort_order FROM null_login_layout WHERE token=?) t))
     ON DUPLICATE KEY UPDATE row_sizes=VALUES(row_sizes)`,
    [token, pcScope, JSON.stringify(rowSizes), token]
  );
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token), nullLoginPcOrder: await nlLoadOrder(token) });
});

// POST /api/ssmms-null-login-row-timer  (single row redirect timer for one PC)
app.post('/api/ssmms-null-login-row-timer', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  const row = req.body.row;
  const redirectTime = String(req.body.redirectTime || '').trim();
  if (!pcScope || !isFinite(row)) return res.json({ success: false, message: 'Missing fields' });
  const [rows] = await db.query(
    'SELECT row_timers FROM null_login_layout WHERE token=? AND pc_scope=?', [token, pcScope]
  );
  if (!rows.length) return res.json({ success: false, message: 'PC not found' });
  const timers = JSON.parse(rows[0].row_timers || '{}');
  if (redirectTime) timers[String(row)] = redirectTime; else delete timers[String(row)];
  await db.query(
    'UPDATE null_login_layout SET row_timers=? WHERE token=? AND pc_scope=?',
    [JSON.stringify(timers), token, pcScope]
  );
  await pushNullLoginForScope(token, pcScope, { row, redirectTime });
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token) });
});

// POST /api/ssmms-null-login-pc-timers  (row timers for one PC, bulk)
app.post('/api/ssmms-null-login-pc-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  const rowTimers = Array.isArray(req.body.rowTimers) ? req.body.rowTimers : [];
  if (!pcScope) return res.json({ success: false, message: 'Missing pcScope' });
  const timers = {};
  rowTimers.forEach((t, i) => { if (t) timers[String(i)] = String(t); });
  await db.query(
    'UPDATE null_login_layout SET row_timers=? WHERE token=? AND pc_scope=?',
    [JSON.stringify(timers), token, pcScope]
  );
  await pushNullLoginForScope(token, pcScope, { timers });
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token) });
});

// POST /api/ssmms-null-login-default-timers  (apply row timers to ALL PC cards)
app.post('/api/ssmms-null-login-default-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const rowTimers = Array.isArray(req.body.rowTimers) ? req.body.rowTimers : [];
  const timers = {};
  rowTimers.forEach((t, i) => { if (t) timers[String(i)] = String(t); });
  const timersJson = JSON.stringify(timers);
  await db.query(
    'INSERT INTO null_login_default_timers (token,row_timers) VALUES (?,?) ON DUPLICATE KEY UPDATE row_timers=?',
    [token, JSON.stringify(rowTimers), JSON.stringify(rowTimers)]
  );
  await db.query('UPDATE null_login_layout SET row_timers=? WHERE token=?', [timersJson, token]);
  const layoutAll = await nlLoadLayout(token);
  for (const scope of Object.keys(layoutAll)) {
    await pushNullLoginForScope(token, scope, { timers });
  }
  res.json({
    success: true, nullLoginLayout: layoutAll,
    nullLoginDefaultTimers: rowTimers,
  });
});

// POST /api/ssmms-null-login-clear-numbering  (clear B1/B2 browser bindings for a PC)
app.post('/api/ssmms-null-login-clear-numbering', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  if (!pcScope) return res.json({ success: false, message: 'Missing pcScope' });
  await db.query(
    'UPDATE null_login_layout SET bids=? WHERE token=? AND pc_scope=?', ['{}', token, pcScope]
  );
  await pushNullLoginForScope(token, pcScope, { timers: {} });
  res.json({ success: true, nullLoginLayout: await nlLoadLayout(token) });
});

// POST /api/ssmms-auto-logout-timer  (Go Home / My IP / Logout / Resume shortly)
app.post('/api/ssmms-auto-logout-timer', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body?.pcScope || '').trim();
  const b = req.body || {};
  let type = null;
  if (b.goHome) type = 'auto-logout-home';
  else if (b.goMyIp) type = 'auto-logout-ip';
  else if (b.doLogout) type = 'auto-logout-click';
  else if (b.resumeShortly) type = 'auto-logout-resume';
  if (!type) return res.json({ success: false, message: 'Unknown action' });
  dispatchBrowserNav(token, type, pcScope);
  res.json({ success: true });
});

// POST /api/ssmms-pc-login-click-timer  (single row of Login Click slots for one PC)
app.post('/api/ssmms-pc-login-click-timer', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  const row = req.body.row;
  const rawSlots = req.body.slots;
  const slots = rawSlots && typeof rawSlots === 'object' && !Array.isArray(rawSlots)
    ? rawSlots
    : (Array.isArray(rawSlots) ? (rawSlots[0] || null) : null);
  if (!pcScope || !isFinite(row)) return res.json({ success: false, message: 'Missing fields' });
  const [rows] = await db.query(
    'SELECT row_slots FROM login_click_pc_timers WHERE token=? AND pc_scope=?', [token, pcScope]
  );
  const rowSlots = rows.length ? JSON.parse(rows[0].row_slots || '[]') : [];
  rowSlots[row] = slots;
  await db.query(
    `INSERT INTO login_click_pc_timers (token,pc_scope,row_slots) VALUES (?,?,?)
     ON DUPLICATE KEY UPDATE row_slots=VALUES(row_slots)`,
    [token, pcScope, JSON.stringify(rowSlots)]
  );
  await pushLoginClickForScope(token, pcScope, rowSlots);
  res.json({
    success: true, pcLoginClickTimers: await lcLoadPcTimers(token),
    loginClickDefaultTimers: (await lcLoadDefaultTimers(token)).rowSlots,
  });
});

// POST /api/ssmms-pc-login-click-row-timers  (all rows of Login Click slots for one PC)
app.post('/api/ssmms-pc-login-click-row-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  const rowSlots = Array.isArray(req.body.rowSlots) ? req.body.rowSlots : [];
  if (!pcScope) return res.json({ success: false, message: 'Missing pcScope' });
  await db.query(
    `INSERT INTO login_click_pc_timers (token,pc_scope,row_slots) VALUES (?,?,?)
     ON DUPLICATE KEY UPDATE row_slots=VALUES(row_slots)`,
    [token, pcScope, JSON.stringify(rowSlots)]
  );
  await pushLoginClickForScope(token, pcScope, rowSlots);
  res.json({ success: true, pcLoginClickTimers: await lcLoadPcTimers(token) });
});

// POST /api/ssmms-login-click-default-timers  (apply Login Click slots to ALL PC cards)
app.post('/api/ssmms-login-click-default-timers', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const rowSlots = Array.isArray(req.body.rowSlots) ? req.body.rowSlots : [];
  const masterSlots = req.body.masterSlots && typeof req.body.masterSlots === 'object'
    ? req.body.masterSlots : null;
  await db.query(
    `INSERT INTO login_click_default_timers (token,row_slots,master_slots) VALUES (?,?,?)
     ON DUPLICATE KEY UPDATE row_slots=VALUES(row_slots),master_slots=VALUES(master_slots)`,
    [token, JSON.stringify(rowSlots), masterSlots ? JSON.stringify(masterSlots) : null]
  );
  const scopes = Object.keys(await nlLoadLayout(token));
  for (const scope of scopes) {
    await db.query(
      `INSERT INTO login_click_pc_timers (token,pc_scope,row_slots) VALUES (?,?,?)
       ON DUPLICATE KEY UPDATE row_slots=VALUES(row_slots)`,
      [token, scope, JSON.stringify(rowSlots)]
    );
  }
  for (const scope of scopes) {
    await pushLoginClickForScope(token, scope, rowSlots);
  }
  if (!scopes.length) {
    wsNotify(token, 'login-clicker-updated', {
      success: true, pcScope: '', loginClickSlots: rowSlots[0] || masterSlots || null,
    });
  }
  res.json({
    success: true, pcLoginClickTimers: await lcLoadPcTimers(token),
    loginClickDefaultTimers: rowSlots, loginClickMasterSlots: masterSlots,
    updatedScopes: scopes.length,
  });
});

// POST /api/ssmms-pc-timer-switch  (overlay From–To tabs; does NOT write general timers)
//   action:'add'    → create a new empty tab, returns { tabId }
//   action:'delete' → drop one tab (needs tabId)
//   (default save)  → upsert tab fields (needs tabId): from,to,label,nullTimers,loginClickSlots
app.post('/api/ssmms-pc-timer-switch', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const pcScope = String(req.body.pcScope || '').trim();
  if (!pcScope) return res.json({ success: false, message: 'Missing pcScope' });
  const action = String(req.body.action || '').trim();

  const finish = async (extra) => {
    NL_SWITCH_APPLIED.delete(String(token) + '|' + pcScope);
    nlSwitchInvalidate(token);
    try { await pushNullLoginForScope(token, pcScope); } catch (e) {}
    res.json(Object.assign({ success: true, pcTimerSwitch: await nlLoadAllSwitches(token) }, extra || {}));
  };

  if (action === 'add') {
    const [mx] = await db.query(
      'SELECT IFNULL(MAX(tab_id),0)+1 AS nid FROM pc_timer_switch WHERE token=? AND pc_scope=?',
      [token, pcScope]
    ).catch(() => [[{ nid: 1 }]]);
    const tabId = (mx && mx[0] && Number(mx[0].nid)) ? Number(mx[0].nid) : 1;
    const label = String(req.body.label || ('Switch ' + tabId)).slice(0, 32);
    const nullTimers = sanitizeSwitchNullTimers(req.body.nullTimers);
    const loginClickSlots = sanitizeSwitchLcSlots(req.body.loginClickSlots);
    await db.query(
      `INSERT INTO pc_timer_switch (token,pc_scope,tab_id,label,from_time,to_time,is_live,null_timers,login_click_slots)
       VALUES (?,?,?,?,'','',0,?,?)`,
      [token, pcScope, tabId, label, JSON.stringify(nullTimers), JSON.stringify(loginClickSlots)]
    ).catch(() => null);
    return finish({ tabId });
  }

  if (action === 'toggle') {
    const SWITCH_TAB = 1;
    const all = await nlLoadAllSwitches(token);
    const tab = (all[pcScope] || []).find((t) => t.tabId === SWITCH_TAB) || null;
    const nextLive = tab ? !tab.isLive : true;
    let nullTimers = tab && tab.nullTimers && typeof tab.nullTimers === 'object' ? tab.nullTimers : {};
    let loginClickSlots = tab && Array.isArray(tab.loginClickSlots) ? tab.loginClickSlots : [];
    let label = tab && tab.label ? tab.label : 'Switch';
    const from = tab ? String(tab.from || '') : '';
    const to = tab ? String(tab.to || '') : '';
    if (!tab || (nextLive && switchBankEmpty(nullTimers, loginClickSlots))) {
      const copied = await nlMainTimersForSwitchCopy(token, pcScope);
      if (req.body.nullTimers != null) copied.nullTimers = sanitizeSwitchNullTimers(req.body.nullTimers);
      if (req.body.loginClickSlots != null) copied.loginClickSlots = sanitizeSwitchLcSlots(req.body.loginClickSlots);
      if (!tab || switchBankEmpty(nullTimers, loginClickSlots)) {
        nullTimers = copied.nullTimers;
        loginClickSlots = copied.loginClickSlots;
      }
    }
    await db.query(
      'UPDATE pc_timer_switch SET is_live=0 WHERE token=? AND pc_scope=?',
      [token, pcScope]
    ).catch(() => null);
    await db.query(
      `INSERT INTO pc_timer_switch
        (token,pc_scope,tab_id,label,from_time,to_time,is_live,null_timers,login_click_slots)
       VALUES (?,?,?,?,?,?,?, ?,?)
       ON DUPLICATE KEY UPDATE
         label=VALUES(label), from_time=VALUES(from_time), to_time=VALUES(to_time),
         is_live=VALUES(is_live), null_timers=VALUES(null_timers),
         login_click_slots=VALUES(login_click_slots)`,
      [
        token, pcScope, SWITCH_TAB, label, from, to, nextLive ? 1 : 0,
        JSON.stringify(nullTimers || {}),
        JSON.stringify(loginClickSlots || []),
      ]
    ).catch(() => null);
    return finish({ tabId: SWITCH_TAB, isLive: nextLive });
  }

  const tabId = Number(req.body.tabId);
  if (!Number.isFinite(tabId) || tabId <= 0) {
    return res.json({ success: false, message: 'Missing tabId' });
  }

  if (action === 'delete' || req.body.clear) {
    await db.query(
      'DELETE FROM pc_timer_switch WHERE token=? AND pc_scope=? AND tab_id=?',
      [token, pcScope, tabId]
    ).catch(() => null);
    return finish();
  }

  const all = await nlLoadAllSwitches(token);
  const existing = (all[pcScope] || []).find((t) => t.tabId === tabId)
    || { from: '', to: '', label: '', isLive: false, nullTimers: {}, loginClickSlots: [] };

  let from = existing.from;
  let to = existing.to;
  if (Object.prototype.hasOwnProperty.call(req.body, 'from')) {
    const s = String(req.body.from || '').trim();
    if (s && parseIstTimeToDayMs(s) == null) return res.json({ success: false, message: 'invalid_from' });
    from = s;
  }
  if (Object.prototype.hasOwnProperty.call(req.body, 'to')) {
    const s = String(req.body.to || '').trim();
    if (s && parseIstTimeToDayMs(s) == null) return res.json({ success: false, message: 'invalid_to' });
    to = s;
  }
  let label = existing.label;
  if (req.body.label != null) label = String(req.body.label).slice(0, 32);
  let nullTimers = existing.nullTimers && typeof existing.nullTimers === 'object' ? existing.nullTimers : {};
  if (req.body.nullTimers != null) nullTimers = sanitizeSwitchNullTimers(req.body.nullTimers);
  let loginClickSlots = Array.isArray(existing.loginClickSlots) ? existing.loginClickSlots : [];
  if (req.body.loginClickSlots != null) loginClickSlots = sanitizeSwitchLcSlots(req.body.loginClickSlots);
  let isLive = existing.isLive ? 1 : 0;
  if (req.body.isLive != null) isLive = req.body.isLive ? 1 : 0;

  await db.query(
    `INSERT INTO pc_timer_switch
      (token,pc_scope,tab_id,label,from_time,to_time,is_live,null_timers,login_click_slots)
     VALUES (?,?,?,?,?,?,?,?,?)
     ON DUPLICATE KEY UPDATE
       label=VALUES(label), from_time=VALUES(from_time), to_time=VALUES(to_time),
       is_live=VALUES(is_live), null_timers=VALUES(null_timers), login_click_slots=VALUES(login_click_slots)`,
    [
      token, pcScope, tabId, label, from, to, isLive,
      JSON.stringify(nullTimers || {}),
      JSON.stringify(loginClickSlots || []),
    ]
  ).catch(() => null);
  return finish();
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — MISC TOGGLES / STATIC DATA  (v3)
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/ssmms-lid-district-show + POST (toggle)
app.get('/api/ssmms-lid-district-show', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [r] = await db.query(
    'SELECT lid_district_show FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  res.json({ success: true, districtShow: r[0]?.lid_district_show !== 0 });
});
app.post('/api/ssmms-lid-district-show', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const show = req.body.show ? 1 : 0;
  try {
    await db.query(
      `INSERT INTO user_settings (token,lid_district_show) VALUES (?,?)
       ON DUPLICATE KEY UPDATE lid_district_show=?`,
      [token, show, show]
    );
  } catch (e) {
    if (e && (e.code === 'ER_BAD_FIELD_ERROR' || e.code === 'ER_NO_SUCH_TABLE')) {
      await ensureYardTables();
      await db.query(
        `INSERT INTO user_settings (token,lid_district_show) VALUES (?,?)
         ON DUPLICATE KEY UPDATE lid_district_show=?`,
        [token, show, show]
      ).catch(() => null);
    } else {
      console.error('lid-district-show', e && e.message);
      return res.status(500).json({ success: false, message: String(e && e.message || e) });
    }
  }
  res.json({ success: true, districtShow: !!show });
});

// GET/POST /api/ord/date-wise-sort
app.get('/api/ord/date-wise-sort', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [r] = await db.query(
    'SELECT ord_date_wise_sort FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  res.json({ success: true, enabled: r[0]?.ord_date_wise_sort === 1 });
});
app.post('/api/ord/date-wise-sort', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const enabled = req.body.enabled ? 1 : 0;
  await db.query(
    `INSERT INTO user_settings (token,ord_date_wise_sort) VALUES (?,?)
     ON DUPLICATE KEY UPDATE ord_date_wise_sort=?`,
    [token, enabled, enabled]
  );
  res.json({ success: true, enabled: !!enabled });
});

// GET /api/telangana-addresses  (static + live-cached district/mandal/village)
app.get('/api/telangana-addresses', (req, res) => {
  setScriptCors(res);
  res.json(mergeTelanganaAddresses());
});
app.options('/api/telangana-addresses', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.options('/api/address-tree-status', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/address-tree-status', (req, res) => {
  setScriptCors(res);
  const tree = mergeTelanganaAddresses();
  let districts = 0, withMandals = 0, mandals = 0, withVillages = 0, villages = 0;
  Object.keys(tree).forEach((dId) => {
    districts += 1;
    const ms = (tree[dId] && tree[dId].mandals) || {};
    const mKeys = Object.keys(ms);
    if (mKeys.length) withMandals += 1;
    mandals += mKeys.length;
    mKeys.forEach((mid) => {
      const vCount = Object.keys((ms[mid] && ms[mid].villages) || {}).length;
      villages += vCount;
      if (vCount) withVillages += 1;
    });
  });
  res.json({
    success: true,
    districts,
    withMandals,
    mandals,
    withVillages,
    villages,
    complete: withMandals >= 33 && withVillages > 0,
  });
});

// Live mandal/village from Bubble-filled cache (portal PageMethods cannot be
// called from this server without a live SSMMS browser session + STicket).
// Bubble userscript POSTs PopulateDel* results → address_live_cache.
const MANDAL_CACHE_TTL_MS = 12 * 60 * 60 * 1000; // 12h soft hint only
app.options('/api/mandals/:districtId', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/mandals/:districtId', (req, res) => {
  setScriptCors(res);
  const dId = String(req.params.districtId || '').trim();
  const tree = mergeTelanganaAddresses();
  const dist = tree[dId];
  if (!dist) return res.json({ success: false, districtId: dId, mandals: [], message: 'unknown district' });
  const mandals = Object.keys(dist.mandals || {}).map((mid) => ({
    MANDAL_ID: mid,
    MANDAL_NAME: (dist.mandals[mid] && dist.mandals[mid].label) || mid,
    villageCount: Object.keys((dist.mandals[mid] && dist.mandals[mid].villages) || {}).length,
  })).sort((a, b) => String(a.MANDAL_NAME).localeCompare(String(b.MANDAL_NAME)));
  res.json({
    success: true,
    districtId: dId,
    label: dist.label || dId,
    mandals,
    source: ADDRESS_LIVE_CACHE[dId] ? 'live_cache' : 'seed',
    hint: mandals.length ? null : 'Open NEWBOOKING once with BR_District_Bubble — it crawls PopulateDelMandals',
  });
});
app.options('/api/villages/:districtId/:mandalId', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/villages/:districtId/:mandalId', (req, res) => {
  setScriptCors(res);
  const dId = String(req.params.districtId || '').trim();
  const mId = String(req.params.mandalId || '').trim();
  const tree = mergeTelanganaAddresses();
  const dist = tree[dId];
  const man = dist && dist.mandals && dist.mandals[mId];
  if (!man) {
    return res.json({
      success: false, districtId: dId, mandalId: mId, villages: [],
      message: 'mandal not cached yet — open booking + Bubble crawl',
    });
  }
  const villages = Object.keys(man.villages || {}).map((vid) => ({
    VILLAGE_ID: vid,
    VILLAGE_NAME: man.villages[vid],
  })).sort((a, b) => String(a.VILLAGE_NAME).localeCompare(String(b.VILLAGE_NAME)));
  res.json({
    success: true,
    districtId: dId,
    mandalId: mId,
    label: man.label || mId,
    villages,
    source: ADDRESS_LIVE_CACHE[dId] ? 'live_cache' : 'seed',
    ttlMs: MANDAL_CACHE_TTL_MS,
  });
});

// POST /api/cache-address-tree — Bubble forwards PopulateDelMandals/Villages (CORS for portal origin)
app.options('/api/cache-address-tree', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/api/cache-address-tree', async (req, res) => {
  setScriptCors(res);
  const token = String(req.body?.token || req.query?.token || '').trim();
  if (!token || !(await tokenIsValid(token))) {
    return res.json({ success: false, message: 'invalid token' });
  }
  const districtId = String(req.body.districtId || req.body.district || '').trim();
  const label = String(req.body.label || req.body.districtLabel || '').trim();
  const mandals = req.body.mandals;
  if (!districtId || !mandals || typeof mandals !== 'object') {
    return res.json({ success: false, message: 'districtId + mandals required' });
  }
  const prev = ADDRESS_LIVE_CACHE[districtId] || { label: label || districtId, mandals: {} };
  const merged = { label: label || prev.label || districtId, mandals: Object.assign({}, prev.mandals) };
  Object.keys(mandals).forEach((mId) => {
    const m = mandals[mId] || {};
    const cur = merged.mandals[mId] || { label: m.label || mId, villages: {} };
    cur.label = m.label || cur.label || mId;
    cur.villages = Object.assign({}, cur.villages || {}, m.villages || {});
    merged.mandals[mId] = cur;
  });
  ADDRESS_LIVE_CACHE[districtId] = merged;
  await db.query(
    `INSERT INTO address_live_cache (district_id, payload) VALUES (?,?)
     ON DUPLICATE KEY UPDATE payload=VALUES(payload)`,
    [districtId, JSON.stringify(merged)]
  ).catch(() => null);
  const mandalCount = Object.keys(merged.mandals).length;
  let villageCount = 0;
  Object.keys(merged.mandals).forEach((mid) => {
    villageCount += Object.keys((merged.mandals[mid] && merged.mandals[mid].villages) || {}).length;
  });
  console.log('[ADDR] cached district=' + districtId + ' mandals=' + mandalCount + ' villages=' + villageCount);
  res.json({ success: true, districtId, mandalCount, villageCount });
});

// Counter dashboard asks the NEWBOOKING userscript to pull this district/mandal NOW.
const ADDRESS_PULL_REQ = Object.create(null);
app.options('/api/address-pull-request', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/api/address-pull-request', async (req, res) => {
  setScriptCors(res);
  const token = String(req.body?.token || req.query?.token || '').trim();
  if (!token || !(await tokenIsValid(token))) {
    return res.json({ success: false, message: 'invalid token' });
  }
  const districtId = String(req.body.districtId || '').trim();
  const mandalId = String(req.body.mandalId || '').trim();
  ADDRESS_PULL_REQ[token] = { districtId, mandalId, ts: Date.now() };
  res.json({ success: true, districtId, mandalId, ts: ADDRESS_PULL_REQ[token].ts });
});
app.get('/api/address-pull-request', async (req, res) => {
  setScriptCors(res);
  res.setHeader('Cache-Control', 'no-store');
  const token = String(req.query.token || '').trim();
  if (!token || !(await tokenIsValid(token))) {
    return res.json({ success: false, districtId: '', mandalId: '' });
  }
  const rec = ADDRESS_PULL_REQ[token];
  if (!rec || Date.now() - rec.ts > 120000) {
    return res.json({ success: true, districtId: '', mandalId: '', ts: 0 });
  }
  res.json({ success: true, districtId: rec.districtId, mandalId: rec.mandalId, ts: rec.ts });
});

// GET /api/random-order-status?slot=&yards=&refresh=
app.get('/api/random-order-status', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const slot  = parseInt(req.query.slot, 10) || 9;
  if (req.query.refresh === '1') {
    await db.query(
      `INSERT INTO random_order_cache (token,slot,status) VALUES (?,?,'fetching')
       ON DUPLICATE KEY UPDATE status='fetching'`,
      [token, slot]
    );
  }
  const [r] = await db.query(
    'SELECT status, by_vehicle, by_token, captured_at FROM random_order_cache WHERE token=? AND slot=? LIMIT 1',
    [token, slot]
  ).catch(() => [[]]);
  const row = r[0] || {};
  res.json({
    success: true, slot, status: row.status || 'idle',
    capturedAt: row.captured_at || '',
    byVehicle: row.by_vehicle ? JSON.parse(row.by_vehicle) : {},
    byToken: row.by_token ? JSON.parse(row.by_token) : {},
  });
});

// GET /api/stockyard-leftover — ?refresh=1 triggers portal-based leftover rebuild
app.get('/api/stockyard-leftover', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  if (req.query.refresh === '1') {
    await db.query(
      `INSERT INTO stockyard_leftover_cache (token,status) VALUES (?,'fetching')
       ON DUPLICATE KEY UPDATE status='fetching'`,
      [token]
    ).catch(() => null);
    sseNotify(token, 'message', { type: 'leftover_fetch', phase: 'start', capturedAtMs: Date.now() });
    setImmediate(() => {
      rebuildStockyardLeftover(token).catch(err =>
        console.error('[LEFTOVER] rebuild failed:', err.message)
      );
    });
  }
  const [r] = await db.query(
    'SELECT data, status, captured_at_ms FROM stockyard_leftover_cache WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  const row = r[0] || {};
  let parsed = {};
  if (row.data) {
    try { parsed = typeof row.data === 'string' ? JSON.parse(row.data) : row.data; } catch { parsed = {}; }
  }
  const rows = Array.isArray(parsed?.rows) ? parsed.rows
    : (Array.isArray(parsed) ? parsed : []);
  res.json({
    success: true,
    status: row.status || 'idle',
    fetching: row.status === 'fetching',
    capturedAtMs: row.captured_at_ms || null,
    capturedAt: row.captured_at_ms
      ? new Date(Number(row.captured_at_ms)).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' })
      : '',
    valuesChanged: !!parsed?.valuesChanged,
    rows,
    data: parsed,
  });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — COUNTER (daily vehicles, master vehicles, modes)
// ══════════════════════════════════════════════════════════════════════════════

// GET /get-daily-map?token=
// GET /api/check-token?token=X — lightweight auth-gate used by the
// Tampermonkey scripts (GK_Auto_Captcha, GK_Vehicle_Loop, Login_Click,
// Retry_Login_OTP, GK_OTP_Submit) to decide whether to proceed before doing
// anything else. Response shape verified by actually running those scripts
// in a sandbox — they read `.valid` (NOT `.success`) and `.reason`:
//   { valid: true }
//   { valid: false, reason: 'no_credentials' | 'invalid_token' | 'inactive' | 'expired' }
// POST /api/use-count?token=X  (from GK_Auto_Captcha, one call per solved
// captcha) — increments captcha_used by 1 and refuses once the allotted
// balance is used up, so filling stops automatically at 0 remaining.
// Path + response shape below were reverse-engineered directly from
// GK_Auto_Captcha's own obfuscated source (decoded string array): it POSTs
// to exactly '/api/use-count?token='+authKey and reads `.success` / `.remaining`
// from the JSON reply — NOT `.ok`, so the field names below must stay as-is.
app.post('/api/use-count', async (req, res) => {
  setScriptCors(res);
  const token = req.body?.token || req.query?.token;
  if (!token) return res.json({ success: false, reason: 'no_credentials' });
  if (!await tokenIsValid(token)) return res.json({ success: false, reason: 'expired' });

  const [existRows] = await db.query('SELECT 1 FROM users WHERE token=? LIMIT 1', [token]);
  if (!existRows.length) return res.json({ success: false, reason: 'invalid_token' });

  // Atomic conditional increment (read-then-write here previously let two
  // concurrent captcha solves both read the same `used` count and both get
  // approved, letting a user burn more credits than allotted).
  const [upd] = await db.query(
    `UPDATE users SET captcha_used = captcha_used + 1
     WHERE token=? AND (captcha_allotted IS NULL OR captcha_used < captcha_allotted)`,
    [token]
  );
  if (upd.affectedRows === 0) return res.json({ success: true, remaining: 0 });

  const [rows] = await db.query('SELECT captcha_allotted, captcha_used FROM users WHERE token=? LIMIT 1', [token]);
  const { captcha_allotted: allotted, captcha_used: used } = rows[0];
  const remaining = allotted != null ? Math.max(0, allotted - used) : null;
  res.json({ success: true, remaining });
});
// Back-compat alias — same behaviour, old path, in case anything else already calls it.
app.post('/api/captcha/consume', async (req, res) => {
  setScriptCors(res);
  const token = req.body?.token || req.query?.token;
  if (!token) return res.json({ success: false, reason: 'no_credentials' });
  if (!await tokenIsValid(token)) return res.json({ success: false, reason: 'expired' });

  const [existRows] = await db.query('SELECT 1 FROM users WHERE token=? LIMIT 1', [token]);
  if (!existRows.length) return res.json({ success: false, reason: 'invalid_token' });

  const [upd] = await db.query(
    `UPDATE users SET captcha_used = captcha_used + 1
     WHERE token=? AND (captcha_allotted IS NULL OR captcha_used < captcha_allotted)`,
    [token]
  );
  if (upd.affectedRows === 0) return res.json({ success: true, remaining: 0 });

  const [rows] = await db.query('SELECT captcha_allotted, captcha_used FROM users WHERE token=? LIMIT 1', [token]);
  const { captcha_allotted: allotted, captcha_used: used } = rows[0];
  const remaining = allotted != null ? Math.max(0, allotted - used) : null;
  res.json({ success: true, remaining });
});

app.options('/api/use-count', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.options('/api/captcha/consume', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.options('/api/check-token', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/check-token', async (req, res) => {
  setScriptCors(res);
  const token = req.query.token;
  if (!token) return res.json({ valid: false, reason: 'no_credentials' });

  const st = await tokenStatus(token);
  if (!st.ok) return res.json({ valid: false, reason: st.reason });
  res.json({ valid: true });
});

// GET /api/otp-submit-timers?token=&bid=&phone=
// BR_OTP_Submit polls this so dashboard Login IDs timers click even when
// AutoFill drops the WS frame (PC_SCOPE mismatch).
app.options('/api/otp-submit-timers', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/otp-submit-timers', async (req, res) => {
  setScriptCors(res);
  const token = String(req.query.token || '').trim();
  if (!token) return res.json({ success: false, reason: 'no_credentials' });
  const st = await tokenStatus(token);
  if (!st.ok) return res.json({ success: false, reason: st.reason });
  const t = await resolveOtpSubmitTimers(
    token,
    req.query.bid || req.query.browserId || '',
    req.query.phone || req.query.mobile || ''
  );
  res.json({
    success: true,
    loginOtpSubmitTime: t.loginOtpSubmitTime || '',
    vehicleOtpSubmitTime: t.vehicleOtpSubmitTime || '',
    loginTime: t.loginOtpSubmitTime || '',
    vehicleTime: t.vehicleOtpSubmitTime || '',
  });
});

// GET /api/check-vehicle-loop-token?token= — same gate as check-token
app.options('/api/check-vehicle-loop-token', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/check-vehicle-loop-token', async (req, res) => {
  setScriptCors(res);
  const token = req.query.token;
  if (!token) return res.json({ valid: false, reason: 'no_credits' });
  if (!(await tokenIsValid(token))) {
    const [rows] = await db.query('SELECT 1 FROM users WHERE token=? LIMIT 1', [token]).catch(() => [[]]);
    return res.json({ valid: false, reason: rows.length ? 'expired' : 'no_credits' });
  }
  res.json({ valid: true });
});

function setScriptCors(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}

function liveYardTimerPayload(token, resolvedPc) {
  const timers = getDistTimerMem(token, resolvedPc);
  const pcDistrictTimers = {};
  for (const [k, v] of DIST_TIMER_MEM) {
    if (!String(k).startsWith(String(token) + '|')) continue;
    pcDistrictTimers[k.slice(String(token).length + 1)] = v;
  }
  return {
    pcScope: resolvedPc || '',
    retryInterval: timers.retryInterval,
    clickDelay: timers.clickDelay,
    intervalTime: timers.retryInterval,
    waittime: timers.clickDelay,
    pcDistrictTimers,
  };
}

async function liveBubbleYardForToken(token, bid, pcScope) {
  const mem = getLiveYardMem(token, bid, pcScope);
  let resolvedPc = (bid && BID_PC_MEM.get(String(token) + '|' + bid)) || (mem && mem.pcScope) || pcScope;
  let yard = '';
  let source = '';
  let cached = false;
  if (mem && mem.yard) {
    yard = mem.yard;
    source = mem.source || 'mem';
    cached = true;
    if (mem.pcScope) resolvedPc = mem.pcScope;
  } else {
    if (bid) {
      yard = await yardForBrowser(token, bid, pcScope);
      if (yard) source = 'browser';
      const bidPc = BID_PC_MEM.get(String(token) + '|' + bid);
      if (bidPc) resolvedPc = bidPc;
    }
    if (!yard && pcScope) {
      yard = await effectiveBubbleYard(token, '', pcScope);
      if (yard) source = 'pc';
    }
    if (!yard) {
      const [pc] = await db.query(
        `SELECT pc_scope, yard FROM pc_bubble_yards WHERE token=? AND yard<>'' ORDER BY updated_at DESC LIMIT 1`,
        [token]
      ).catch(() => [[]]);
      if (pc[0]?.yard) {
        yard = String(pc[0].yard);
        source = 'pc_latest';
        if (pc[0].pc_scope) resolvedPc = normalizePcScope(pc[0].pc_scope);
      }
    }
    if (!yard) {
      const [id] = await db.query(
        `SELECT bubble_yard, pc_scope FROM ssmms_ids WHERE token=? AND IFNULL(bubble_yard,'')<>'' ORDER BY id DESC LIMIT 1`,
        [token]
      ).catch(() => [[]]);
      if (id[0]?.bubble_yard) {
        yard = String(id[0].bubble_yard);
        source = 'id';
        if (id[0].pc_scope) resolvedPc = normalizePcScope(id[0].pc_scope);
      }
    }
    if (yard) setLiveYardMem(token, yard, { pcScope: resolvedPc || pcScope, browserId: bid, source });
  }
  return { yard, source, cached, resolvedPc };
}

async function vehiclesForYard(token, yardRaw) {
  const yard = htmlDecodeYard(yardRaw);
  if (!token || !yard) return { yard, list: [] };
  const [rows] = await db.query(
    `SELECT id, yard, vehicle_number, delivery, address, pc_scope,
            sort_order, random_token
     FROM daily_vehicles WHERE token=? ORDER BY sort_order, id`,
    [token]
  ).catch(() => [[]]);
  let list = (rows || [])
    .filter((r) => yardsMatch(r.yard, yard))
    .map(shapeDailyVehicleRow)
    .filter((v) => v && !isYardShellNumber(v.number || v.vehicle));
  if (!list.length) {
    const map = await dailyMapForToken(token);
    const key = Object.keys(map).find((k) => yardsMatch(k, yard));
    if (key) list = map[key];
  }
  return { yard, list: list || [] };
}

async function peekNextAssignSlot(token) {
  const t = String(token || '').trim();
  if (!t) return 1;
  const [rows] = await db.query(
    'SELECT next_slot FROM counter_browser_slots WHERE token=? LIMIT 1', [t]
  ).catch(() => [[]]);
  if (!rows[0]) return 1;
  const next = parseInt(rows[0].next_slot, 10);
  if (!Number.isFinite(next) || next < 2) return 1;
  return next;
}

// GET /api/ssmms-live-yard — District_Bubble polls every ms; memory-first (instant)
app.options('/api/ssmms-live-yard', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/ssmms-live-yard', async (req, res) => {
  setScriptCors(res);
  res.setHeader('Cache-Control', 'no-store');
  const token = String(req.query.token || '').trim();
  const bid = String(req.query.browserId || req.query.bid || '').trim();
  const pcScope = normalizePcScope(req.query.pcScope || '');
  if (!token || !(await tokenIsValid(token))) {
    return res.json({ success: false, yard: '' });
  }
  const live = await liveBubbleYardForToken(token, bid, pcScope);
  res.json({
    success: true, yard: live.yard, source: live.source, browserId: bid || null, cached: live.cached,
    ...liveYardTimerPayload(token, live.resolvedPc),
  });
});

// GET /api/district-bubble-yard — GK Counter HAR: yard + vehicle + slot (does NOT increment form number)
app.options('/api/district-bubble-yard', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/district-bubble-yard', async (req, res) => {
  setScriptCors(res);
  res.setHeader('Cache-Control', 'no-store');
  const empty = {
    success: false, serialYard: false, yard: '', vehicle: '',
    slot: 0, total: 0, loopRound: 0, exhausted: false,
  };
  const token = String(req.query.token || '').trim();
  const bid = String(req.query.browserId || req.query.bid || '').trim();
  const pcScope = normalizePcScope(req.query.pcScope || '');
  if (!token || !(await tokenIsValid(token))) return res.json(empty);
  try {
    const live = await liveBubbleYardForToken(token, bid, pcScope);
    const yard = String(live.yard || '').trim();
    if (!yard) return res.json({ ...empty, success: true });
    const { list } = await vehiclesForYard(token, yard);
    const slot = await peekNextAssignSlot(token);
    const fastOnce = counterFastWindowNow();
    const exhausted = !!(fastOnce && list.length && slot > list.length);
    let vehicle = '';
    if (list.length && !exhausted) {
      const rec = list[(Math.max(slot, 1) - 1) % list.length];
      vehicle = String((rec && (rec.number || rec.vehicle)) || '').trim();
    }
    const loopRound = list.length ? Math.floor((Math.max(slot, 1) - 1) / list.length) + 1 : 0;
    res.json({
      success: true,
      serialYard: true,
      yard,
      vehicle,
      slot: Math.max(slot, 1),
      total: list.length,
      loopRound,
      exhausted,
    });
  } catch (e) {
    console.error('[district-bubble-yard]', e && e.message);
    res.json(empty);
  }
});

// POST /api/save-district-contact — NEWBOOKING consumer district + BR_Counter
const DIST_CONTACT_LAST = new Map(); // token|user|label -> ts
async function saveDistrictContactHandler(req, res) {
  setScriptCors(res);
  const token = String(req.body?.token || req.query?.token || '').trim();
  const username = String(req.body?.username || '').trim();
  const districtLabel = String(req.body?.districtLabel || req.body?.district_label || '').trim();
  let districtShort = String(req.body?.districtShort || req.body?.district_short || '').trim();
  if (!token || !username) return res.json({ ok: false, success: false });
  if (!(await tokenIsValid(token))) return res.json({ ok: false, success: false, reason: 'expired' });
  if (!districtLabel || /^-+select-*$/i.test(districtLabel) || /^select$/i.test(districtLabel)) {
    return res.json({ ok: false, success: false, reason: 'no_district' });
  }
  const dedupeKey = token + '|' + username + '|' + districtLabel;
  const lastTs = DIST_CONTACT_LAST.get(dedupeKey) || 0;
  if (Date.now() - lastTs < 2000) {
    return res.json({ ok: true, success: true, cached: true });
  }
  DIST_CONTACT_LAST.set(dedupeKey, Date.now());
  if (!districtShort && districtLabel) {
    districtShort = districtShortCode(districtLabel, '');
  } else if (districtShort) {
    districtShort = districtShortCode(districtLabel, districtShort);
  }
  const names = new Set([username]);
  const unameDigits = usernameDigits(username);
  if (unameDigits) {
    const [idRows] = await db.query(
      'SELECT username FROM ssmms_ids WHERE token=?', [token]
    ).catch(() => [[]]);
    for (const row of idRows || []) {
      const idU = String(row.username || '');
      const idD = usernameDigits(idU);
      if (idD && (idD === unameDigits || idD.slice(-10) === unameDigits.slice(-10))) {
        names.add(idU);
      }
    }
  }
  for (const uname of names) {
    await db.query(
      `INSERT INTO district_contacts (token, username, district_label, district_short)
       VALUES (?,?,?,?)
       ON DUPLICATE KEY UPDATE district_label=VALUES(district_label), district_short=VALUES(district_short)`,
      [token, uname, districtLabel, districtShort]
    ).catch(() => null);
  }
  sseNotify(token, 'message', { type: 'refresh', reason: 'district_contact', username });
  res.json({ ok: true, success: true });
}
app.options('/api/save-district-contact', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/api/save-district-contact', saveDistrictContactHandler);
app.options('/api/ssmms-id-district', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/api/ssmms-id-district', saveDistrictContactHandler);

// GET /api/check-race-token?token=X — same validation, used by
// GK_New_Login_Found before it starts polling for new logins.
app.options('/api/check-race-token', raceCorsPreflight);
app.get('/api/check-race-token', async (req, res) => {
  setRaceCors(res);
  const token = req.query.token;
  if (!token) return res.json({ valid: false, reason: 'no_credentials' });

  const st = await tokenStatus(token);
  if (!st.ok) return res.json({ valid: false, reason: st.reason });
  res.json({ valid: true });
});

async function dailyMapForToken(token) {
  if (!token) return {};
  try {
    const [rows] = await db.query(
      `SELECT id, yard, vehicle_number, delivery, address, pc_scope,
              sort_order, random_token
       FROM daily_vehicles WHERE token=? ORDER BY yard, sort_order, id`, [token]
    );
    const map = {};
    (rows || []).forEach(r => {
      if (!map[r.yard]) map[r.yard] = [];
      if (isYardShellNumber(r.vehicle_number)) return;
      map[r.yard].push(shapeDailyVehicleRow(r));
    });
    return map;
  } catch (e) {
    console.error('[get-daily-map]', e && e.message);
    return {};
  }
}

function notifyCounterMap(token) {
  const t = String(token || '').trim();
  if (!t) return;
  dailyMapForToken(t).then((mapping) => {
    wsNotify(t, 'counter-map-updated', { success: true, mapping });
  }).catch(() => null);
  dashRefresh(t, 'daily_vehicle');
}

function counterFastWindowNow() {
  const hour = Math.floor((istNowParts().hm || 0) / 60);
  return (hour >= 9 && hour < 10) || (hour >= 16 && hour < 17);
}

async function resolveGetYard(token, yardRaw) {
  const yard = htmlDecodeYard(yardRaw);
  if (!token || !yard) {
    return {
      slot: null, message: 'missing yard or token', yard, vehicle: null,
      count: 0, listCount: 0, success: false, counterPaused: false,
    };
  }
  try {
    const [modeRows] = await db.query(
      'SELECT mode FROM counter_modes WHERE token=? LIMIT 1', [token]
    ).catch(() => [[]]);
    const mode = String(modeRows[0]?.mode || 'ip').toLowerCase();
    const counterPaused = mode === 'paused' || mode === 'off';
    const slot = await nextBrowserSlot(token);
    const [rows] = await db.query(
      `SELECT id, yard, vehicle_number, delivery, address, pc_scope,
              sort_order, random_token
       FROM daily_vehicles WHERE token=? ORDER BY sort_order, id`,
      [token]
    ).catch(() => [[]]);
    let list = (rows || [])
      .filter((r) => yardsMatch(r.yard, yard))
      .map(shapeDailyVehicleRow)
      .filter((v) => v && !isYardShellNumber(v.number || v.vehicle));
    if (!list.length) {
      const map = await dailyMapForToken(token);
      const key = Object.keys(map).find((k) => yardsMatch(k, yard));
      if (key) list = map[key];
    }
    const idx = slot >= 1 ? slot : 1;
    const fastOnce = counterFastWindowNow();
    let vehicle = null;
    if (list.length && !(fastOnce && idx > list.length) && !counterPaused) {
      vehicle = list[(idx - 1) % list.length];
    }
    if (vehicle && !vehicle.number && vehicle.vehicle) vehicle.number = vehicle.vehicle;
    return {
      slot,
      mode,
      yard,
      vehicle: vehicle || null,
      count: slot,
      listCount: list.length,
      success: true,
      counterPaused,
    };
  } catch (e) {
    console.error('[get-yard]', e && e.message);
    return {
      slot: 1,
      mode: 'ip',
      yard,
      vehicle: null,
      count: 1,
      listCount: 0,
      success: false,
      counterPaused: false,
      message: e.message || 'get-yard failed',
    };
  }
}

app.options('/get-daily-map', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/get-daily-map', async (req, res) => {
  setScriptCors(res);
  try {
    res.json(await dailyMapForToken(req.query.token || req.session?.token));
  } catch (e) {
    console.error('[get-daily-map]', e && e.message);
    res.json({});
  }
});
app.options('/get-mapping', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/get-mapping', async (req, res) => {
  setScriptCors(res);
  try {
    res.json(await dailyMapForToken(req.query.token || req.session?.token));
  } catch (e) {
    console.error('[get-mapping]', e && e.message);
    res.json({});
  }
});

app.options('/get-yard', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/get-yard', async (req, res) => {
  setScriptCors(res);
  res.setHeader('Cache-Control', 'no-store');
  try {
    const token = req.query.token || req.session?.token;
    const yard = String(req.query.yard || '').trim();
    res.json(await resolveGetYard(token, yard));
  } catch (e) {
    console.error('[get-yard]', e && e.message);
    res.json({ success: false, vehicle: null, count: 0, yard: '', message: e.message });
  }
});

// Alias used by GK/BR_Counter — count = browser slot (overlay + map index).
app.options('/SSMMS_Master_Server', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/SSMMS_Master_Server', async (req, res) => {
  setScriptCors(res);
  res.setHeader('Cache-Control', 'no-store');
  try {
    const token = req.query.token || req.session?.token;
    const yard = String(req.query.yard || '').trim();
    const data = await resolveGetYard(token, yard);
    res.json({
      ...data,
      count: data.slot != null ? data.slot : data.count,
      listCount: data.listCount != null ? data.listCount : 0,
      _yard: data.yard,
      counterPaused: !!data.counterPaused,
    });
  } catch (e) {
    console.error('[SSMMS_Master_Server]', e && e.message);
    res.json({ success: false, vehicle: null, count: 0, yard: '', message: e.message });
  }
});

app.options('/get-master-vehicles', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.options('/get-master-veh', (req, res) => { setScriptCors(res); res.status(204).end(); });
// GET /get-master-vehicles?token=  (GK Counter 7.4 also hits /get-master-veh)
app.get(['/get-master-vehicles', '/get-master-veh'], async (req, res) => {
  setScriptCors(res);
  try {
    const token = req.query.token || req.session?.token;
    if (!token) return res.json({});
    const [rows] = await db.query(
      'SELECT id, shortcut, vehicle_number AS fullNumber, address FROM master_vehicles WHERE token=? ORDER BY shortcut',
      [token]
    );
    const out = {};
    (rows || []).forEach(r => {
      const key = String(r.shortcut || '').trim();
      if (!key) return;
      const addr = String(r.address || '').trim();
      const rec = { id: r.id, fullNumber: r.fullNumber, address: addr };
      const cfg = parseStoredAddressConfig(addr, addr);
      if (cfg) {
        rec.address = cfg.name || rec.address;
        rec.addressConfig = cfg;
      }
      out[key] = rec;
    });
    res.json(out);
  } catch (e) {
    console.error('[get-master-vehicles]', e && e.message);
    res.json({});
  }
});

// GET /get-mode?token=
app.get('/get-mode', async (req, res) => {
  setScriptCors(res);
  try {
    const token = req.query.token || req.session?.token;
    if (!token) return res.json({ mode: 'IP' });
    const [r] = await db.query('SELECT mode FROM counter_modes WHERE token=? LIMIT 1', [token]).catch(() => [[]]);
    const stored = String(r[0]?.mode || 'ip').toLowerCase();
    res.json({ mode: stored === 'global' ? 'GLOBAL' : 'IP' });
  } catch (e) {
    console.error('[get-mode]', e && e.message);
    res.json({ mode: 'IP' });
  }
});

// POST /set-mode
app.post('/set-mode', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const mode = String(req.body?.mode || '').trim().toLowerCase();
  if (!['ip','global'].includes(mode)) return res.json({ success: false });
  await db.query(
    'INSERT INTO counter_modes (token,mode) VALUES (?,?) ON DUPLICATE KEY UPDATE mode=?',
    [token, mode, mode]
  );
  res.json({ success: true, mode: mode === 'global' ? 'GLOBAL' : 'IP' });
});

// POST /ensure-daily-yard — empty yard placeholder so Counter Save yard shows Today's Vehicles
app.post('/ensure-daily-yard', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const yard = String(req.body?.yard || '').trim();
  if (!yard) return res.json({ success: false, message: 'Missing yard' });
  try {
    const [exist] = await db.query(
      'SELECT id FROM daily_vehicles WHERE token=? AND yard=? LIMIT 1',
      [token, yard]
    );
    if (exist.length) return res.json({ success: true, existed: true });
    await db.query(
      `INSERT INTO daily_vehicles (token,yard,vehicle_number,delivery,address,pc_scope,sort_order)
       VALUES (?,?,?,?,?,?,?)`,
      [token, yard, '__YARD__', '', '', '', 0]
    );
    notifyCounterMap(token);
    res.json({ success: true });
  } catch (e) {
    console.error('[ensure-daily-yard]', e.message);
    res.json({ success: false, message: e.message });
  }
});

// POST /add-daily-vehicle
app.post('/add-daily-vehicle', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const yard = String(req.body.yard || '').trim();
  const shortNumber = String(req.body.shortNumber || req.body.shortcut || '').trim().toUpperCase();
  let vehicle = String(req.body.vehicle || req.body.fullNumber || req.body.vehicleNumber || '').trim().toUpperCase();
  let delivery = String(req.body.delivery || '').trim();
  let address = String(req.body.address || '').trim();
  const pcScope = String(req.body.pcScope || '').trim();
  const addressConfig = req.body.addressConfig || null;

  if (!yard) return res.json({ success: false, message: 'Missing yard' });

  // Resolve last-4 / shortcut from master_vehicles → full number + address
  const lookupKey = shortNumber || (vehicle.length <= 6 ? vehicle : '');
  if (lookupKey) {
    const [masters] = await db.query(
      'SELECT shortcut, vehicle_number, address FROM master_vehicles WHERE token=? ORDER BY shortcut',
      [token]
    ).catch(() => [[]]);
    const key = lookupKey.toUpperCase();
    let hit = (masters || []).find(m => String(m.shortcut || '').toUpperCase() === key);
    if (!hit) {
      hit = (masters || []).find(m => {
        const sc = String(m.shortcut || '').toUpperCase();
        const vn = String(m.vehicle_number || '').toUpperCase();
        return sc.endsWith(key) || vn.endsWith(key) || vn === key;
      });
    }
    if (hit) {
      if (!vehicle || vehicle.length <= 6) vehicle = String(hit.vehicle_number || '').toUpperCase();
      if (!address && hit.address) address = String(hit.address || '').trim();
      if (!delivery && address && !addressConfig) delivery = address.toUpperCase();
    }
  }

  if (!vehicle) {
    if (shortNumber && shortNumber.length >= 4) vehicle = shortNumber;
    else return res.json({ success: false, message: 'Missing yard or vehicle' });
  }

  if (addressConfig && typeof addressConfig === 'object') {
    const norm = normalizeAddressConfig(addressConfig);
    if (norm) {
      delivery = [norm.district.label, norm.mandal.label, norm.village.label].filter(Boolean).join(' / ') || delivery;
      address = JSON.stringify(norm);
    } else {
      const dLab = (addressConfig.district && addressConfig.district.label) || addressConfig.district || '';
      const mLab = (addressConfig.mandal && addressConfig.mandal.label) || '';
      const vLab = (addressConfig.village && addressConfig.village.label) || '';
      delivery = [dLab, mLab, vLab].filter(Boolean).join(' / ') || delivery;
      address = JSON.stringify(addressConfig);
    }
  } else if (address && !delivery) {
    const key = shortcutFromDelivery(address);
    delivery = key || address.toUpperCase();
    if (key && COUNTER_ADDRESS_SHORTCUTS[key]) {
      address = JSON.stringify(normalizeAddressConfig(COUNTER_ADDRESS_SHORTCUTS[key]));
    } else {
      address = address.toUpperCase();
    }
  } else if (delivery && !String(address || '').startsWith('{')) {
    const key = shortcutFromDelivery(delivery) || shortcutFromDelivery(address);
    if (key && COUNTER_ADDRESS_SHORTCUTS[key]) {
      address = JSON.stringify(normalizeAddressConfig(COUNTER_ADDRESS_SHORTCUTS[key]));
    }
  }

  try {
    const [maxRows] = await db.query(
      'SELECT IFNULL(MAX(sort_order),0) AS mx FROM daily_vehicles WHERE token=? AND yard=?',
      [token, yard]
    ).catch(() => [[{ mx: 0 }]]);
    const sortOrder = (parseInt(maxRows[0]?.mx, 10) || 0) + 1;
    const [r] = await db.query(
      `INSERT INTO daily_vehicles (token,yard,vehicle_number,delivery,address,pc_scope,sort_order)
       VALUES (?,?,?,?,?,?,?)`,
      [token, yard, vehicle, delivery || '', address || '', pcScope || '', sortOrder]
    );
    // Notify dashboard clients so Today's Vehicles refreshes immediately
    sseNotify(token, 'message', { type: 'refresh', reason: 'daily_vehicle_add' });
    notifyCounterMap(token);
    res.json({
      success: true,
      id: r.insertId,
      vehicle,
      number: vehicle,
      delivery,
      addressConfig: parseStoredAddressConfig(address, delivery) || undefined,
    });
  } catch (e) {
    console.error('[add-daily-vehicle]', e.message);
    res.json({ success: false, message: e.message });
  }
});

// POST /delete-daily-vehicle
app.post('/delete-daily-vehicle', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { id, yard, vehicleNumber, vehicle } = req.body;
  const num = String(vehicleNumber || vehicle || '').trim().toUpperCase();
  if (id) {
    await db.query('DELETE FROM daily_vehicles WHERE id=? AND token=?', [id, token]);
    notifyCounterMap(token);
    return res.json({ success: true });
  }
  if (yard && num) {
    await db.query(
      'DELETE FROM daily_vehicles WHERE token=? AND yard=? AND UPPER(vehicle_number)=? LIMIT 1',
      [token, yard, num]
    );
    notifyCounterMap(token);
    return res.json({ success: true });
  }
  res.json({ success: false });
});

// POST /delete-daily-yard
app.post('/delete-daily-yard', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { yard } = req.body;
  if (!yard) return res.json({ success: false });
  await db.query('DELETE FROM daily_vehicles WHERE token=? AND yard=?', [token, yard]);
  res.json({ success: true });
});

// POST /rename-yard
app.post('/rename-yard', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { oldYard, newYard } = req.body;
  if (!oldYard || !newYard) return res.json({ success: false });
  await db.query(
    'UPDATE daily_vehicles SET yard=? WHERE token=? AND yard=?', [newYard, token, oldYard]
  );
  res.json({ success: true });
});

// POST /clone-yard
app.post('/clone-yard', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { sourceYard, newYard } = req.body;
  if (!sourceYard || !newYard) return res.json({ success: false });
  const [rows] = await db.query(
    'SELECT vehicle_number,delivery,address,pc_scope,sort_order FROM daily_vehicles WHERE token=? AND yard=?',
    [token, sourceYard]
  );
  for (const r of rows) {
    await db.query(
      'INSERT INTO daily_vehicles (token,yard,vehicle_number,delivery,address,pc_scope,sort_order) VALUES (?,?,?,?,?,?,?)',
      [token, newYard, r.vehicle_number, r.delivery, r.address, r.pc_scope, r.sort_order]
    );
  }
  res.json({ success: true });
});

// POST /move-daily-vehicle
app.post('/move-daily-vehicle', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { id, targetYard, fromYard, toYard, vehicleNumber, vehicle } = req.body;
  const dest = String(targetYard || toYard || '').trim();
  const num = String(vehicleNumber || vehicle || '').trim().toUpperCase();
  if (id && dest) {
    await db.query('UPDATE daily_vehicles SET yard=? WHERE id=? AND token=?', [dest, id, token]);
    return res.json({ success: true });
  }
  if (fromYard && dest && num) {
    await db.query(
      'UPDATE daily_vehicles SET yard=? WHERE token=? AND yard=? AND UPPER(vehicle_number)=? LIMIT 1',
      [dest, token, fromYard, num]
    );
    return res.json({ success: true });
  }
  res.json({ success: false });
});

// POST /reorder-daily-vehicle
app.post('/reorder-daily-vehicle', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { yard, orderedIds, fromIndex, toIndex } = req.body;
  if (!yard) return res.json({ success: false });
  if (Array.isArray(orderedIds) && orderedIds.length) {
    for (let i = 0; i < orderedIds.length; i++) {
      await db.query(
        'UPDATE daily_vehicles SET sort_order=? WHERE id=? AND token=? AND yard=?',
        [i, orderedIds[i], token, yard]
      );
    }
    return res.json({ success: true });
  }
  // Dashboard drag sends fromIndex/toIndex
  const from = parseInt(fromIndex, 10);
  const to = parseInt(toIndex, 10);
  if (!Number.isFinite(from) || !Number.isFinite(to) || from === to) {
    return res.json({ success: false });
  }
  const [rows] = await db.query(
    'SELECT id FROM daily_vehicles WHERE token=? AND yard=? ORDER BY sort_order, id',
    [token, yard]
  );
  if (from < 0 || to < 0 || from >= rows.length || to >= rows.length) {
    return res.json({ success: false });
  }
  const ids = rows.map(r => r.id);
  const [moved] = ids.splice(from, 1);
  ids.splice(to, 0, moved);
  for (let i = 0; i < ids.length; i++) {
    await db.query(
      'UPDATE daily_vehicles SET sort_order=? WHERE id=? AND token=? AND yard=?',
      [i, ids[i], token, yard]
    );
  }
  res.json({ success: true });
});

// POST /clear-daily?token=  (from Tampermonkey)
app.post('/clear-daily', async (req, res) => {
  const token = req.query.token || req.body.token || req.session?.token;
  if (!token) return res.json({ success: false });
  await db.query('DELETE FROM daily_vehicles WHERE token=?', [token]);
  res.json({ success: true });
});

// POST /clear-my-pc?token=
app.post('/clear-my-pc', async (req, res) => {
  const token  = req.query.token || req.body.token;
  const pcScope = req.body.pcScope || req.query.pcScope || '';
  if (!token) return res.json({ success: false });
  await db.query(
    'DELETE FROM daily_vehicles WHERE token=? AND pc_scope=?', [token, pcScope]
  );
  res.json({ success: true });
});

// POST /reset?token= — reset browser numbering only (does NOT wipe daily map)
app.post('/reset', async (req, res) => {
  const token = req.query.token || req.body.token;
  if (!token) return res.json({ success: false });
  await resetBrowserSlots(token);
  res.json({ success: true, reset: 'browser_slots' });
});

// POST /add-master-vehicle — create or update Saved Vehicles shortcut (EDIT → SAVE)
app.post('/add-master-vehicle', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  // Frontend (mAddVehicle) sends shortNumber/fullNumber
  const shortcut = String(req.body.shortcut || req.body.shortNumber || '').trim();
  const vehicle  = String(req.body.vehicle  || req.body.fullNumber || '').trim().toUpperCase();
  const address  = String(req.body.address || '').trim();
  if (!shortcut || !vehicle) return res.json({ success: false, message: 'Shortcut and vehicle number required' });
  try {
    const [r] = await db.query(
      `INSERT INTO master_vehicles (token,shortcut,vehicle_number,address) VALUES (?,?,?,?)
       ON DUPLICATE KEY UPDATE vehicle_number=VALUES(vehicle_number), address=VALUES(address)`,
      [token, shortcut, vehicle, address || '']
    );
    res.json({ success: true, id: r.insertId || null, updated: r.affectedRows === 2 });
  } catch (e) {
    res.json({ success: false, message: e.message });
  }
});

// POST /delete-master-vehicle
app.post('/delete-master-vehicle', requireUserOrToken, async (req, res) => {
  const token = await getEffectiveToken(req);
  // Frontend (mDeleteVehicle) sends shortNumber, not id — id was always
  // undefined here so the DELETE matched zero rows (silent no-op).
  const { id, shortNumber } = req.body;
  if (id) {
    await db.query('DELETE FROM master_vehicles WHERE id=? AND token=?', [id, token]);
  } else if (shortNumber) {
    await db.query('DELETE FROM master_vehicles WHERE shortcut=? AND token=?', [shortNumber, token]);
  }
  res.json({ success: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — DELIVERY (ORD)
// ══════════════════════════════════════════════════════════════════════════════

function uniqueEmails(list) {
  const seen = new Set();
  const out = [];
  (Array.isArray(list) ? list : []).forEach((raw) => {
    const e = String(raw || '').trim().toLowerCase();
    if (!e || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) return;
    if (seen.has(e)) return;
    seen.add(e);
    out.push(e);
  });
  return out;
}

function parseStoredMailList(raw) {
  try {
    const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return uniqueEmails(Array.isArray(parsed) ? parsed : []).filter((e) => e !== ORD_OFFICE_MAIL);
  } catch {
    return [];
  }
}

function mailSettingsPayload(list) {
  return {
    success: true,
    enabled: true,
    officeMail: ORD_OFFICE_MAIL,
    recipients: list,
    from: MAIL_FROM_ADDR,
    fromName: MAIL_FROM_NAME,
    fromDisplay: `${MAIL_FROM_NAME} <${MAIL_FROM_ADDR}>`,
    maxRecipients: ORD_MAIL_MAX,
    mailConfigured,
  };
}

async function loadOrdUserMails(token) {
  const [rows] = await db.query(
    'SELECT recipients FROM ord_email_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  return parseStoredMailList(rows[0] && rows[0].recipients);
}

async function saveOrdUserMails(token, list) {
  const clean = uniqueEmails(list).filter((e) => e !== ORD_OFFICE_MAIL).slice(0, ORD_MAIL_MAX);
  await db.query(
    `INSERT INTO ord_email_settings (token,enabled,recipients) VALUES (?,?,?)
     ON DUPLICATE KEY UPDATE enabled=1,recipients=?`,
    [token, 1, JSON.stringify(clean), JSON.stringify(clean)]
  );
  return clean;
}

// GET/POST /api/ord/email-settings
app.get('/api/ord/email-settings', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  res.json(mailSettingsPayload(await loadOrdUserMails(token)));
});
app.post('/api/ord/email-settings', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { action, email } = req.body || {};
  let list = await loadOrdUserMails(token);

  if (action === 'add') {
    const e = String(email || '').trim().toLowerCase();
    if (!e || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e))
      return res.json({ success: false, message: 'Enter a valid email address' });
    if (e === ORD_OFFICE_MAIL)
      return res.json({ success: false, message: ORD_OFFICE_MAIL + ' already gets every ORD PDF' });
    if (list.includes(e)) return res.json(mailSettingsPayload(list));
    if (list.length >= ORD_MAIL_MAX)
      return res.json({ success: false, message: 'Too many emails' });
    list.push(e);
  } else if (action === 'remove') {
    const e = String(email || '').trim().toLowerCase();
    list = list.filter((x) => x !== e);
  } else {
    return res.json({ success: false, message: 'Nothing to update' });
  }

  list = await saveOrdUserMails(token, list);
  res.json(mailSettingsPayload(list));
});

// POST /api/ord/send-email  — re-send one ORD receipt (office + user mails)
app.post('/api/ord/send-email', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { id } = req.body || {};
  if (!id) return res.json({ success: false, message: 'Missing id' });
  const [ordRows] = await db.query(
    'SELECT ord_number, pdf_data FROM ord_records WHERE id=? AND token=? LIMIT 1', [id, token]
  );
  if (!ordRows.length) return res.json({ success: false, message: 'ORD not found' });
  const result = await sendOrdReceiptMail(token, ordRows[0]);
  if (result.skipped) return res.json({ success: false, message: result.message || 'Server mail is not configured' });
  if (!result.ok) return res.json({ success: false, message: 'Mail send failed: ' + (result.message || '') });
  res.json({ success: true, recipientCount: (result.recipients || []).length, recipients: result.recipients });
});

// GET /api/delivery-status-access
app.get('/api/delivery-status-access', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [r] = await db.query(
    'SELECT delivery_status_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  res.json({ enabled: r[0]?.delivery_status_enabled !== 0 });
});

const ORD_PDF_ROOT = path.join(__dirname, 'data', 'ord-pdfs');
fs.mkdirSync(ORD_PDF_ROOT, { recursive: true });
fs.mkdirSync(path.join(__dirname, 'data', 'tessdata'), { recursive: true });

function parseOrdPdfData(raw) {
  if (!raw) return {};
  if (typeof raw === 'object') return raw;
  try { return JSON.parse(String(raw)); } catch { return {}; }
}

function mapOrdRow(row) {
  if (!row) return null;
  const p = parseOrdPdfData(row.pdf_data);
  const createdMs = row.created_at ? new Date(row.created_at).getTime() : 0;
  return {
    id: Number(row.id) || row.id,
    ordNumber: row.ord_number,
    ordCategory: row.ord_category || 'regular',
    deliveryStatus: row.delivery_status || 'PENDING',
    deliveryCheckPending: !!row.delivery_check_pending,
    lastFetchedTs: Number(row.last_fetched_ts || p.lastFetchedTs || 0) || 0,
    lastFetchError: row.last_fetch_error || p.lastFetchError || '',
    pdfPath: p.pdfPath || '',
    yard: p.yard || '',
    vehicleNumber: p.vehicleNumber || '',
    customerName: p.customerName || '',
    customerMobile: p.customerMobile || '',
    bookingTs: Number(p.bookingTs || 0) || 0,
    deliveryTs: Number(p.deliveryTs || 0) || 0,
    addedTs: Number(p.addedTs || createdMs || Date.now()) || Date.now(),
    portalStatus: p.portalStatus || '',
  };
}

function sanitizeOrdPathPart(s) {
  return String(s || '').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 64) || 'x';
}

function ordPdfAbs(token, ordNumber) {
  const dir = path.join(ORD_PDF_ROOT, sanitizeOrdPathPart(token));
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, sanitizeOrdPathPart(ordNumber) + '.pdf');
}

function resolveOrdPdfPath(rel) {
  if (!rel) return '';
  const abs = path.resolve(__dirname, String(rel));
  const root = path.resolve(ORD_PDF_ROOT);
  if (!abs.toLowerCase().startsWith(root.toLowerCase())) return '';
  return abs;
}

function unlinkOrdPdf(rel) {
  const abs = resolveOrdPdfPath(rel);
  if (abs && fs.existsSync(abs)) {
    try { fs.unlinkSync(abs); } catch {}
  }
}

function ordPdfAttachments(ord, parsed) {
  const attachments = [];
  const name = String((ord && ord.ord_number) || (parsed && parsed.ordNumber) || 'ORD') + '.pdf';
  if (parsed && parsed.pdfPath) {
    const abs = resolveOrdPdfPath(parsed.pdfPath);
    if (abs && fs.existsSync(abs)) attachments.push({ filename: name, path: abs });
  }
  if (!attachments.length && parsed && parsed.base64) {
    attachments.push({ filename: name, content: Buffer.from(parsed.base64, 'base64') });
  }
  return attachments;
}

async function sendOrdReceiptMail(token, ordRow) {
  const parsed = parseOrdPdfData(ordRow && ordRow.pdf_data);
  const extra = await loadOrdUserMails(token);
  const recipients = uniqueEmails([ORD_OFFICE_MAIL].concat(extra));
  const ordNumber = (ordRow && ordRow.ord_number) || parsed.ordNumber || 'ORD';
  const vehicle = parsed.vehicleNumber || '';
  if (!mailConfigured || !mailer) {
    console.warn('[ORD MAIL] SMTP not configured; skip ' + ordNumber + ' -> ' + recipients.join(','));
    return { ok: false, skipped: true, message: 'Server mail is not configured', recipients };
  }
  const lines = [
    'ORD ' + ordNumber + ' receipt attached.',
    vehicle ? 'Vehicle: ' + vehicle : '',
    parsed.customerName ? 'Customer: ' + parsed.customerName : '',
    parsed.customerMobile ? 'Mobile: ' + parsed.customerMobile : '',
    parsed.yard ? 'Yard: ' + parsed.yard : '',
  ].filter(Boolean);
  try {
    await mailer.sendMail({
      from: MAIL_FROM_NAME + ' <' + MAIL_FROM_ADDR + '>',
      to: ORD_OFFICE_MAIL,
      bcc: extra.length ? extra.join(',') : undefined,
      subject: 'ORD Receipt — ' + ordNumber + (vehicle ? ' — ' + vehicle : ''),
      text: lines.join('\n'),
      attachments: ordPdfAttachments(ordRow, parsed),
    });
    console.log('[ORD MAIL] sent ' + ordNumber + ' to ' + recipients.join(','));
    return { ok: true, recipients };
  } catch (e) {
    console.error('[ORD MAIL] fail ' + ordNumber + ' ' + (e && e.message));
    return { ok: false, message: (e && e.message) || 'send failed', recipients };
  }
}

async function deliveryEnabledFor(token) {
  const [r] = await db.query(
    'SELECT delivery_status_enabled FROM user_settings WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  return !r[0] || r[0].delivery_status_enabled !== 0;
}

async function requireDeliveryEnabled(req, res, next) {
  const token = await getEffectiveToken(req);
  if (!(await deliveryEnabledFor(token))) {
    return res.status(403).json({ success: false, message: 'delivery_status_disabled' });
  }
  next();
}

async function loadOrdRow(token, id, ordNumber) {
  if (id) {
    const [rows] = await db.query('SELECT * FROM ord_records WHERE id=? AND token=? LIMIT 1', [id, token]);
    return rows[0] || null;
  }
  const num = String(ordNumber || '').trim();
  if (!num) return null;
  const [rows] = await db.query(
    'SELECT * FROM ord_records WHERE token=? AND ord_number=? LIMIT 1', [token, num]
  );
  return rows[0] || null;
}

const ordFetchQueue = [];
let ordFetchRunning = false;
function enqueueOrdFetch(fn) {
  ordFetchQueue.push(fn);
  runOrdFetchQueue();
}
async function runOrdFetchQueue() {
  if (ordFetchRunning) return;
  ordFetchRunning = true;
  while (ordFetchQueue.length) {
    const fn = ordFetchQueue.shift();
    try { await fn(); } catch (e) { console.warn('[ORD FETCH]', e.message); }
  }
  ordFetchRunning = false;
}

async function fetchOneOrd(token, id) {
  const row = await loadOrdRow(token, id);
  if (!row) return;
  sseNotify(token, 'message', {
    type: 'ord_fetch_progress', stage: 'captcha', id: row.id, ordNumber: row.ord_number,
  });
  let result;
  try {
    result = await sandOrd.trackOrder(row.ord_number, { tries: 10 });
    if (result && !result.ok && result.reason === 'captcha') {
      result = await sandOrd.trackOrder(row.ord_number, { tries: 8 });
    }
  } catch (e) {
    result = { ok: false, reason: 'error', message: e.message };
  }
  const now = Date.now();
  const p = parseOrdPdfData(row.pdf_data);
  if (result && result.ok) {
    const veh = String(result.vehicleNumber || '').replace(/\s+/g, '').toUpperCase();
    if (/^[A-Z]{2}\d{1,2}[A-Z]{1,3}\d{3,4}$/.test(veh)) p.vehicleNumber = veh;
    if (result.yard && !p.yard) p.yard = result.yard;
    if (result.customerName && !p.customerName) p.customerName = result.customerName;
    const portalMob = String(result.customerMobile || '').replace(/\D/g, '').slice(-10);
    if (portalMob.length === 10 && !ordRecordMobile(p)) p.customerMobile = portalMob;
    p.deliveryTs = result.deliveryStatus === 'DELIVERED' ? Number(result.deliveryTs || 0) : 0;
    if (result.bookingTs && !p.bookingTs) p.bookingTs = result.bookingTs;
    p.portalStatus = result.portalStatus || result.deliveryStatus || '';
    p.lastFetchedTs = now;
    p.lastFetchError = '';
    const nextStatus = result.deliveryStatus === 'DELIVERED' ? 'DELIVERED'
      : result.deliveryStatus === 'NOT_DELIVERED' ? 'NOT_DELIVERED'
      : (row.delivery_status || 'PENDING');
    await db.query(
      `UPDATE ord_records
          SET delivery_status=?, delivery_check_pending=0, last_fetched_ts=?, last_fetch_error=NULL, pdf_data=?
        WHERE id=? AND token=?`,
      [nextStatus, now, JSON.stringify(p), id, token]
    );
  } else {
    const err = result && result.reason === 'not_found' ? 'Order not found on portal'
      : result && result.reason === 'captcha' ? 'Captcha failed — retry'
      : (result && (result.message || result.reason)) || 'Fetch failed';
    p.lastFetchedTs = now;
    p.lastFetchError = err;
    await db.query(
      `UPDATE ord_records
          SET delivery_check_pending=0, last_fetched_ts=?, last_fetch_error=?, pdf_data=?
        WHERE id=? AND token=?`,
      [now, err, JSON.stringify(p), id, token]
    );
  }
  const fresh = await loadOrdRow(token, id);
  sseNotify(token, 'message', { type: 'ord_update', record: mapOrdRow(fresh) });
  sseNotify(token, 'message', {
    type: 'ord_fetch_progress', stage: 'session_saved', id, ordNumber: row.ord_number,
  });
}

// GET /api/ord/list?token=
app.get('/api/ord/list', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [rows] = await db.query(
    'SELECT * FROM ord_records WHERE token=? ORDER BY created_at DESC', [token]
  );
  const [nums] = await db.query(
    'SELECT id, mobile, added_ts AS addedTs FROM tracked_numbers WHERE token=? ORDER BY added_ts DESC',
    [token]
  ).catch(() => [[]]);
  res.json({
    success: true,
    records: rows.map(mapOrdRow),
    trackedNumbers: nums || [],
  });
});

// POST /api/ord/upload-pdf
const pdfUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

// Real browse-and-upload storage for Tampermonkey scripts (.js/.user.js) and APKs.
// Files land in downloads/scripts and downloads/apks (already served by the
// existing GET /api/download/script|apk routes), so no other route needs to change.
const scriptsDir = path.join(__dirname, 'downloads', 'scripts');
const apksDir     = path.join(__dirname, 'downloads', 'apks');
fs.mkdirSync(scriptsDir, { recursive: true });
fs.mkdirSync(apksDir,     { recursive: true });

const scriptUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, scriptsDir),
    filename:    (req, file, cb) => cb(null, file.originalname),
  }),
  limits: { fileSize: 20 * 1024 * 1024 },
});
const apkUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, apksDir),
    filename:    (req, file, cb) => cb(null, file.originalname),
  }),
  limits: { fileSize: 200 * 1024 * 1024 },
});
app.post('/api/ord/upload-pdf', requireUserOrAdmin, requireDeliveryEnabled, pdfUpload.single('pdf'), async (req, res) => {
  const token = await getEffectiveToken(req);
  if (!req.file || !req.file.buffer) {
    return res.json({ success: false, message: 'PDF file required' });
  }
  let fields;
  try {
    fields = await sandOrd.parseReceiptPdf(req.file.buffer, req.file.originalname || '');
  } catch (e) {
    return res.json({ success: false, message: 'Could not read PDF: ' + e.message });
  }
  const ordNumber = String(fields.ordNumber || '').trim().toUpperCase();
  if (!ordNumber) {
    return res.json({ success: false, message: 'ORD number not found in PDF' });
  }
  const abs = ordPdfAbs(token, ordNumber);
  fs.writeFileSync(abs, req.file.buffer);
  const pdfPath = path.relative(__dirname, abs).replace(/\\/g, '/');
  const now = Date.now();
  const existing = await loadOrdRow(token, null, ordNumber);
  const prev = parseOrdPdfData(existing && existing.pdf_data);
  const pdfData = {
    ...prev,
    yard: fields.yard || prev.yard || '',
    vehicleNumber: fields.vehicleNumber || prev.vehicleNumber || '',
    customerName: fields.customerName || prev.customerName || '',
    customerMobile: fields.customerMobile || prev.customerMobile || '',
    bookingTs: fields.bookingTs || prev.bookingTs || 0,
    deliveryTs: prev.deliveryTs || 0,
    pdfPath,
    addedTs: prev.addedTs || now,
    lastFetchedTs: 0,
    lastFetchError: '',
    fileName: req.file.originalname || '',
  };
  try {
    await db.query(
      `INSERT INTO ord_records
         (token, ord_number, ord_category, delivery_status, delivery_check_pending, last_fetched_ts, last_fetch_error, pdf_data)
       VALUES (?,?,?,?,1,NULL,NULL,?)
       ON DUPLICATE KEY UPDATE
         ord_category=VALUES(ord_category),
         delivery_status=IF(delivery_status='DELIVERED', delivery_status, 'PENDING'),
         delivery_check_pending=1,
         last_fetched_ts=NULL,
         last_fetch_error=NULL,
         pdf_data=VALUES(pdf_data),
         updated_at=NOW()`,
      [token, ordNumber, 'regular', existing && existing.delivery_status === 'DELIVERED' ? 'DELIVERED' : 'PENDING', JSON.stringify(pdfData)]
    );
    const row = await loadOrdRow(token, null, ordNumber);
    const record = mapOrdRow(row);
    sseNotify(token, 'message', { type: 'ord_update', record });
    res.json({ success: true, record, mailQueued: true });
    setImmediate(() => {
      sendOrdReceiptMail(token, row).catch((err) => {
        console.error('[ORD MAIL] upload hook ' + ((err && err.message) || err));
      });
    });
  } catch (e) {
    res.json({ success: false, message: e.message });
  }
});

app.post('/api/ord/delete', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { id } = req.body || {};
  const row = await loadOrdRow(token, id);
  if (row) {
    unlinkOrdPdf(parseOrdPdfData(row.pdf_data).pdfPath);
    await db.query('DELETE FROM ord_records WHERE id=? AND token=?', [id, token]);
  }
  res.json({ success: true });
});

// POST /api/ord/clear
app.post('/api/ord/clear', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  const token = await getEffectiveToken(req);
  const scope = String((req.body && (req.body.scope || req.body.category)) || 'all');
  if (scope === 'numbers') {
    await db.query('DELETE FROM tracked_numbers WHERE token=?', [token]);
    return res.json({ success: true, removedRecords: false });
  }
  const [rows] = await db.query('SELECT pdf_data FROM ord_records WHERE token=?', [token]);
  rows.forEach((r) => unlinkOrdPdf(parseOrdPdfData(r.pdf_data).pdfPath));
  await db.query('DELETE FROM ord_records WHERE token=?', [token]);
  res.json({ success: true });
});

// POST /api/ord/auto-fetch  (check ORD on sand.telangana.gov.in trackorder)
app.post('/api/ord/auto-fetch', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { id, ordNumber } = req.body || {};
  const row = await loadOrdRow(token, id, ordNumber);
  if (!row) return res.json({ success: false, message: 'ORD not found' });
  await db.query(
    'UPDATE ord_records SET delivery_check_pending=1, last_fetch_error=NULL WHERE id=? AND token=?',
    [row.id, token]
  );
  sseNotify(token, 'message', {
    type: 'ord_fetch_progress', stage: 'captcha', id: row.id, ordNumber: row.ord_number,
  });
  res.json({ success: true, queued: true, background: true, id: row.id });
  enqueueOrdFetch(() => fetchOneOrd(token, row.id));
});

// GET /api/ord/receipt-pdf?id=&token=
app.get('/api/ord/receipt-pdf', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  const token = await getEffectiveToken(req);
  const id = req.query.id;
  const row = await loadOrdRow(token, id);
  if (!row) return res.status(404).end();
  const p = parseOrdPdfData(row.pdf_data);
  const abs = resolveOrdPdfPath(p.pdfPath);
  if (abs && fs.existsSync(abs)) {
    res.type('application/pdf');
    return res.sendFile(abs);
  }
  if (p.base64) {
    res.type('application/pdf');
    return res.send(Buffer.from(p.base64, 'base64'));
  }
  res.status(404).end();
});

// GET /api/ord/portal-session?token=
app.get('/api/ord/portal-session', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  res.json({ success: true, sessionReady: true, ready: true, hasSession: true });
});

// POST /api/ord/portal-warmup
app.post('/api/ord/portal-warmup', requireUserOrAdmin, requireDeliveryEnabled, async (req, res) => {
  try {
    const html = await fetch(sandOrd.TRACK_URL, {
      headers: { 'User-Agent': 'Mozilla/5.0', Accept: 'text/html' },
      redirect: 'follow',
    });
    res.json({ success: true, ready: html.ok, hasSession: html.ok });
  } catch (e) {
    res.json({ success: false, ready: false, message: e.message });
  }
});

// POST /api/ord/tracked-numbers/add
app.post('/api/ord/tracked-numbers/add', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { mobile } = req.body;
  if (!mobile) return res.json({ success: false });
  try {
    await db.query(
      'INSERT IGNORE INTO tracked_numbers (token,mobile,added_ts) VALUES (?,?,?)',
      [token, mobile.trim(), Date.now()]
    );
    res.json({ success: true });
  } catch { res.json({ success: false }); }
});

// POST /api/ord/tracked-numbers/delete
app.post('/api/ord/tracked-numbers/delete', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { mobile } = req.body;
  if (!mobile) return res.json({ success: false });
  await db.query('DELETE FROM tracked_numbers WHERE token=? AND mobile=?', [token, mobile]);
  res.json({ success: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — HANDOFF / PAYMENTS
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/handoff/list
app.get('/api/handoff/list', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [rows] = await db.query(
    `SELECT id, label, url, initial_url AS initialUrl, final_url AS finalUrl,
            has_final AS hasFinal, count, event_ts AS eventTs
     FROM handoff_history WHERE token=? ORDER BY event_ts DESC LIMIT 100`, [token]
  );
  res.json({ success: true, history: rows });
});

// POST /api/handoff/add  (from Tampermonkey)
app.options('/api/handoff/add', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/api/handoff/add', async (req, res) => {
  setScriptCors(res);
  const { token, label, url, initialUrl, finalUrl, hasFinal, eventTs } = req.body;
  if (!token || !url) return res.json({ ok: false });
  if (!(await tokenIsValid(token))) return res.status(403).json({ ok: false, reason: 'invalid_token' });
  await db.query(
    `INSERT INTO handoff_history (token,label,url,initial_url,final_url,has_final,event_ts)
     VALUES (?,?,?,?,?,?,?)`,
    [token, label||'', url, initialUrl||url, finalUrl||'', hasFinal?1:0, eventTs||Date.now()]
  );
  sseNotify(token, 'handoff', { label, url, ts: eventTs || Date.now() });
  res.json({ ok: true });
});

async function handoffPushJson(req, res) {
  setScriptCors(res);
  const token = req.body?.token || req.query?.token;
  const label = req.body?.label || req.query?.label || '';
  const url = req.body?.url || req.query?.url;
  if (!token || !url) return res.json({ ok: false, success: false });
  if (!(await tokenIsValid(token))) {
    return res.status(403).json({ ok: false, success: false, reason: 'invalid_token' });
  }
  await db.query(
    `INSERT INTO handoff_history (token,label,url,initial_url,final_url,has_final,event_ts)
     VALUES (?,?,?,?,?,?,?)`,
    [token, label, url, url, '', 0, Date.now()]
  );
  sseNotify(token, 'handoff', { label, url, ts: Date.now() });
  const listeners = (sseClients.get(token) || new Set()).size;
  if (!listeners) {
    return res.json({ ok: false, success: false, reason: 'no_listeners', listeners: 0 });
  }
  res.json({ ok: true, success: true, listeners });
}

async function handoffCheckToken(req, res) {
  setScriptCors(res);
  const token = req.query.token;
  if (!token) return res.json({ valid: false, reason: 'no_credentials' });
  res.json({ valid: await tokenIsValid(token) });
}

async function handoffPushPixel(req, res) {
  setScriptCors(res);
  const token = req.query.token;
  const label = req.query.label || '';
  const url = req.query.url || '';
  if (token && url && await tokenIsValid(token)) {
    await db.query(
      `INSERT INTO handoff_history (token,label,url,initial_url,final_url,has_final,event_ts)
       VALUES (?,?,?,?,?,?,?)`,
      [token, label, url, url, '', 0, Date.now()]
    ).catch(() => null);
    sseNotify(token, 'handoff', { label, url, ts: Date.now() });
  }
  const gif = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
  res.set('Content-Type', 'image/gif').send(gif);
}

// JS Injector / BR Bridge (CORS — runs on aptonline/payu). GK-style aliases + legacy paths.
app.options('/handoff/push', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.options('/handoff/push-url', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/handoff/push', handoffPushJson);
app.post('/handoff/push-url', handoffPushJson);
app.options('/handoff/check-token', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.options('/handoff/off/check-token', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/handoff/check-token', handoffCheckToken);
app.get('/handoff/off/check-token', handoffCheckToken);
app.get('/handoff/push-get', handoffPushPixel);
app.get('/handoff/off/pixel', handoffPushPixel);

// POST /api/handoff/clear-history
app.post('/api/handoff/clear-history', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM handoff_history WHERE token=?', [token]);
  res.json({ success: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — BOOKING HISTORY  (ID History tab + Tampermonkey push)
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/booking-history
app.get('/api/booking-history', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const search = (req.query.search || '').trim();
  let sql = `SELECT id, vehicle_no, order_id, customer_name, sold_qty,
                    district, stockyard, order_date, month_key, created_at
             FROM booking_history WHERE token=?`;
  const params = [token];
  if (search) {
    sql += ' AND (vehicle_no LIKE ? OR customer_name LIKE ? OR order_id LIKE ?)';
    params.push(`%${search}%`, `%${search}%`, `%${search}%`);
  }
  sql += ' ORDER BY order_date DESC, id DESC LIMIT 500';
  const [rows] = await db.query(sql, params);

  const [meta] = await db.query(
    'SELECT * FROM booking_history_meta WHERE token=? LIMIT 1', [token]
  ).catch(() => [[]]);
  res.json({ success: true, history: rows, meta: meta[0] || {} });
});

// POST /api/booking-history/add  (from Tampermonkey)
app.post('/api/booking-history/add', async (req, res) => {
  const { token, records } = req.body;
  if (!token || !Array.isArray(records)) return res.json({ ok: false });
  if (!await tokenIsValid(token)) return res.json({ ok: false, reason: 'expired' });
  for (const r of records) {
    await db.query(
      `INSERT IGNORE INTO booking_history
       (token,vehicle_no,order_id,customer_name,sold_qty,district,stockyard,order_date,month_key)
       VALUES (?,?,?,?,?,?,?,?,?)`,
      [token, r.vehicleNo||'', r.orderId||'', r.customerName||'', r.soldQty||null,
       r.district||'', r.stockyard||'', r.orderDate||null, r.monthKey||'']
    );
  }
  scheduleLeftoverRecompute(token);
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — YARD GROUPS, TODAY QUANTITIES, UPDATES
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/yard-groups
app.get('/api/yard-groups', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const [rows] = await db.query(
    'SELECT id, name, yards, sort_order FROM yard_groups WHERE token=? ORDER BY sort_order, id',
    [token]
  );
  rows.forEach(r => {
    if (typeof r.yards === 'string') r.yards = safeJsonParse(r.yards, []);
  });
  res.json({ success: true, groups: rows });
});

// POST /api/yard-groups
app.post('/api/yard-groups', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { name, yards } = req.body;
  if (!name) return res.json({ success: false });
  const [r] = await db.query(
    'INSERT INTO yard_groups (token,name,yards) VALUES (?,?,?)',
    [token, name, JSON.stringify(yards || [])]
  );
  res.json({ success: true, id: r.insertId });
});

// PUT /api/yard-groups/:id
app.put('/api/yard-groups/:id', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const { name, yards } = req.body;
  await db.query(
    'UPDATE yard_groups SET name=?,yards=? WHERE id=? AND token=?',
    [name, JSON.stringify(yards || []), req.params.id, token]
  );
  res.json({ success: true });
});

// DELETE /api/yard-groups/:id
app.delete('/api/yard-groups/:id', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  await db.query('DELETE FROM yard_groups WHERE id=? AND token=?', [req.params.id, token]);
  res.json({ success: true });
});

// GET /api/today-quantities?type=
app.get('/api/today-quantities', requireUserOrAdmin, async (req, res) => {
  const type = req.query.type || 'regular';
  const [rows] = await db.query(
    'SELECT data, fetched_at FROM today_quantities WHERE type=? LIMIT 1', [type]
  );
  if (!rows.length) return res.json({ success: false, data: null, rows: [] });
  let parsed = rows[0].data;
  if (typeof parsed === 'string') {
    try { parsed = JSON.parse(parsed); } catch { parsed = []; }
  }
  if (!Array.isArray(parsed)) parsed = [];
  // Dashboard cFetchQtyTab reads `.rows`. Older clients read `.data`.
  res.json({ success: true, data: parsed, rows: parsed, fetchedAt: rows[0].fetched_at });
});

// GET /api/latest-updates — portal UpdatesScrolling scrape (NOT admin posts)
app.get('/api/latest-updates', async (req, res) => {
  try {
    const [rows] = await db.query(
      "SELECT data, fetched_at FROM today_quantities WHERE type='updates' LIMIT 1"
    );
    if (rows.length) {
      let parsed = rows[0].data;
      if (typeof parsed === 'string') {
        try { parsed = JSON.parse(parsed); } catch { parsed = { html: parsed }; }
      }
      const html = (parsed && typeof parsed === 'object')
        ? String(parsed.html || '')
        : String(parsed || '');
      if (html.trim()) {
        return res.json({
          success: true,
          html,
          fetchedAt: rows[0].fetched_at,
          source: 'portal',
        });
      }
    }
  } catch (e) {
    console.error('[UPDATES] read cache failed:', e.message);
  }
  res.json({
    success: true,
    html: '<div class="ce">Portal updates not synced yet — wait for auto-refresh</div>',
    source: 'empty',
  });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — DOWNLOADS (Scripts & APKs)
// ══════════════════════════════════════════════════════════════════════════════

// GET /api/downloads/scripts
app.get('/api/downloads/scripts', requireUserOrAdmin, async (req, res) => {
  const [rows] = await db.query(
    'SELECT id,filename,display_name,version,description,tags,is_new FROM scripts ORDER BY created_at DESC'
  );
  rows.forEach(r => { if (typeof r.tags === 'string') r.tags = JSON.parse(r.tags); });

  // Dashboard's download center (dlLoadAllScripts) reads `.available`/`.files`
  // straight off disk metadata — not the DB rows above (those are what the
  // admin panel's own table uses). Build both shapes so neither breaks.
  const byName = Object.fromEntries(rows.map(r => [r.filename, r]));
  let files = [];
  try {
    files = fs.readdirSync(scriptsDir)
      .filter(f => !f.startsWith('.'))
      .map(f => {
        const st = fs.statSync(path.join(scriptsDir, f));
        const meta = byName[f] || {};
        return {
          filename: f,
          version: meta.version || '1.0.0',
          description: meta.description || '',
          tags: meta.tags || [],
          isNew: !!meta.is_new,
          mtime: st.mtimeMs,
          sizeKB: Math.max(1, Math.round(st.size / 1024)),
        };
      });
  } catch (e) { /* folder missing is fine — just no files yet */ }

  res.json({ success: true, scripts: rows, available: files.length > 0, files });
});

// GET /api/downloads/apks
app.get('/api/downloads/apks', requireUserOrAdmin, async (req, res) => {
  const [rows] = await db.query(
    'SELECT id,filename,display_name,version,description FROM apk_files ORDER BY created_at DESC'
  );

  const byName = Object.fromEntries(rows.map(r => [r.filename, r]));
  let files = [];
  try {
    files = fs.readdirSync(apksDir)
      .filter(f => !f.startsWith('.'))
      .map(f => {
        const st = fs.statSync(path.join(apksDir, f));
        const meta = byName[f] || {};
        return {
          filename: f,
          version: meta.version || '1.0.0',
          description: meta.description || '',
          mtime: st.mtimeMs,
          sizeMB: Math.max(0.1, Math.round((st.size / 1024 / 1024) * 10) / 10),
        };
      });
  } catch (e) { /* folder missing is fine — just no files yet */ }

  res.json({ success: true, apks: rows, available: files.length > 0, files });
});

// GET /api/download/script?file=
// Auto-configures the downloader's own token inside the script so users never
// have to manually paste it. Admin uploads scripts with the literal
// placeholder PASTE-YOUR-BR-TOKEN-HERE (see all files in downloads/scripts);
// on download we swap that placeholder for whoever is logged in right now.
//
// Path resolution: prefer DB `scripts.file_path`, but if admin only scp'd the
// file onto disk (no DB row yet) still serve from downloads/scripts/ so
// Install/Download is not a hard 404.
app.get('/api/download/script', requireUserOrAdmin, async (req, res) => {
  const filename = (req.query.file || '').replace(/[^a-zA-Z0-9_\-\.]/g, '');
  if (!filename) return res.status(400).send('Bad request');

  let fp = '';
  const [rows] = await db.query('SELECT file_path FROM scripts WHERE filename=? LIMIT 1', [filename]);
  if (rows.length && rows[0].file_path) {
    fp = path.resolve(rows[0].file_path);
  }
  if (!fp || !fs.existsSync(fp)) {
    const diskFp = path.resolve(path.join(scriptsDir, filename));
    if (fs.existsSync(diskFp) && diskFp.startsWith(path.resolve(scriptsDir) + path.sep)) {
      fp = diskFp;
      // Soft-register so admin list / future downloads stay consistent
      await db.query(
        `INSERT INTO scripts (filename,display_name,version,description,tags,is_new,file_path)
         VALUES (?,?,?,?,?,?,?)
         ON DUPLICATE KEY UPDATE file_path=VALUES(file_path)`,
        [filename, filename.replace(/\.user\.js$/i, ''), '1.0.0', '',
         JSON.stringify([]), 0, diskFp]
      ).catch(() => null);
    }
  }
  if (!fp || !fs.existsSync(fp)) return res.status(404).send('Not found');

  const token = await getEffectiveToken(req);
  if (!filename.toLowerCase().endsWith('.user.js') && !filename.toLowerCase().endsWith('.js')) {
    return res.download(fp, filename);
  }
  try {
    let content = fs.readFileSync(fp, 'utf8');
    // Strip UTF-8 BOM — Tampermonkey rejects / fails install when BOM is present
    if (content.charCodeAt(0) === 0xFEFF) content = content.slice(1);
    if (token) {
      content = content.split('PASTE-YOUR-BR-TOKEN-HERE').join(token);
    }
    // Auto-fill SERVER_VERSION with this user's Server Label (the same
    // short tag shown as "Server: B1" on their dashboard, editable in the
    // admin panel) — e.g. label "B1" -> const SERVER_VERSION = "B1"; the
    // script itself lower-cases it and builds "b1.brotp.in" for its actual
    // WS/API calls. Falls back to the request's own hostname (e.g.
    // b1.brotp.in) if no label is set, so it still works out of the box.
    let serverVersionValue = '';
    if (token) {
      const [labelRows] = await db.query(
        'SELECT server_label FROM users WHERE token=? LIMIT 1', [token]
      ).catch(() => [[]]);
      serverVersionValue = (labelRows[0]?.server_label || '').trim();
    }
    if (!serverVersionValue) {
      const [srv] = await db.query('SELECT label FROM server_labels LIMIT 1').catch(() => [[]]);
      serverVersionValue = (srv[0]?.label || '').trim();
    }
    if (!serverVersionValue) {
      serverVersionValue = (req.hostname || (req.get('host') || '').split(':')[0] || '').trim();
    }
    // Prefer short label (B1). If hostname leaked in (b1.brotp.in), keep it —
    // script resolveHost() accepts dotted hosts as-is.
    if (serverVersionValue) {
      content = content.replace(
        /(const|var)\s+SERVER_VERSION\s*=\s*["'][^"']*["'];/,
        `$1 SERVER_VERSION             = "${serverVersionValue}";`
      );
    }
    if (token) {
      content = content.replace(
        /(const|var)\s+AUTH_KEY\s*=\s*["'][^"']*["'];/,
        `$1 AUTH_KEY                   = "${token}";`
      );
      // Captcha / New Login Found / JS Injector use lowercase authKey
      content = content.replace(
        /(const|var)\s+authKey\s*=\s*["'][^"']*["'];/,
        `$1 authKey        = "${token}";`
      );
    }
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(content);
  } catch (e) {
    res.download(fp, filename);
  }
});

// GET /api/download/apk?file=
app.get('/api/download/apk', requireUserOrAdmin, async (req, res) => {
  const filename = (req.query.file || '').replace(/[^a-zA-Z0-9_\-\.]/g, '');
  if (!filename) return res.status(400).send('Bad request');
  const [rows] = await db.query('SELECT file_path FROM apk_files WHERE filename=? LIMIT 1', [filename]);
  if (!rows.length) return res.status(404).send('Not found');
  const fp = path.resolve(rows[0].file_path);
  if (!fs.existsSync(fp)) return res.status(404).send('File not found');
  res.download(fp, filename);
});

// ══════════════════════════════════════════════════════════════════════════════
//  ROUTES — SSE  (real-time push to dashboard)
// ══════════════════════════════════════════════════════════════════════════════

app.get('/api/sse', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();
  res.write('event: connected\ndata: {}\n\n');

  if (!sseClients.has(token)) sseClients.set(token, new Set());
  sseClients.get(token).add(res);

  const keepAlive = setInterval(() => res.write(': ping\n\n'), 20000);
  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.get(token)?.delete(res);
  });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ADMIN PANEL ROUTES
// ══════════════════════════════════════════════════════════════════════════════

// Serve admin panel HTML
app.get('/dashboard', requireAdmin, (req, res) => {
  res.sendFile(path.join(__dirname, 'admin/public/index.html'));
});

// GET /admin/api/users
app.get('/admin/api/users', requireAdmin, async (req, res) => {
  const [rows] = await db.query(
    `SELECT id, token, username, owner_name, role, is_active, created_at,
            login_id_limit, captcha_allotted, captcha_used, subscription_end,
            server_label, allow_admin_view,
            (SELECT COUNT(*) FROM ssmms_ids WHERE ssmms_ids.token=users.token) AS id_count
     FROM users ORDER BY created_at DESC`
  );
  res.json({ success: true, users: rows });
});

// POST /admin/api/users  (create user)
app.post('/admin/api/users', requireAdmin, async (req, res) => {
  const {
    username, password, ownerName, role,
    loginIdLimit, captchaAllotted, subscriptionEnd, serverLabel, allowAdminView,
    token: customToken,
  } = req.body;
  if (!username || !password)
    return res.json({ success: false, message: 'Username and password required' });

  const hash  = await bcrypt.hash(password, 12);
  let token = 'BR-' + crypto.randomBytes(12).toString('hex').toUpperCase();
  if (customToken && String(customToken).trim()) {
    token = String(customToken).trim().toUpperCase();
    const [existing] = await db.query('SELECT id FROM users WHERE token=? LIMIT 1', [token]);
    if (existing.length)
      return res.json({ success: false, message: 'That token is already in use — pick a different one' });
  }

  try {
    const [r] = await db.query(
      `INSERT INTO users
         (token,username,password_hash,owner_name,role,
          login_id_limit,captcha_allotted,subscription_end,server_label,allow_admin_view)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
      [
        token, username.trim(), hash, ownerName || '', role === 'admin' ? 'admin' : 'user',
        loginIdLimit != null ? parseInt(loginIdLimit) : 10,
        captchaAllotted != null ? parseInt(captchaAllotted) : 1000,
        subscriptionEnd || null,
        serverLabel || 'BR OTP',
        allowAdminView === false ? 0 : 1,
      ]
    );
    // Seed default settings row
    await db.query(
      `INSERT IGNORE INTO user_settings (token) VALUES (?)`, [token]
    ).catch(() => null);
    res.json({ success: true, id: r.insertId, token });
  } catch (e) {
    if (e.code === 'ER_DUP_ENTRY')
      return res.json({ success: false, message: /token/i.test(e.message) ? 'That token is already in use — pick a different one' : 'Username already exists' });
    res.json({ success: false, message: e.message });
  }
});

// PUT /admin/api/users/:id  (update user)
app.put('/admin/api/users/:id', requireAdmin, async (req, res) => {
  const {
    username, password, ownerName, isActive, role,
    loginIdLimit, captchaAllotted, captchaUsed, subscriptionEnd, serverLabel, allowAdminView,
  } = req.body;
  const id = req.params.id;

  const fields = [];
  const vals   = [];

  if (username)  { fields.push('username=?');    vals.push(username.trim()); }
  if (ownerName !== undefined) { fields.push('owner_name=?');  vals.push(ownerName); }
  if (role)      { fields.push('role=?');        vals.push(role === 'admin' ? 'admin' : 'user'); }
  if (isActive !== undefined) { fields.push('is_active=?'); vals.push(isActive ? 1 : 0); }
  if (loginIdLimit !== undefined)   { fields.push('login_id_limit=?');   vals.push(parseInt(loginIdLimit) || 0); }
  if (captchaAllotted !== undefined){ fields.push('captcha_allotted=?'); vals.push(parseInt(captchaAllotted) || 0); }
  if (captchaUsed !== undefined)    { fields.push('captcha_used=?');     vals.push(parseInt(captchaUsed) || 0); }
  if (subscriptionEnd !== undefined){ fields.push('subscription_end=?'); vals.push(subscriptionEnd || null); }
  if (serverLabel !== undefined)    { fields.push('server_label=?');     vals.push(serverLabel || 'BR OTP'); }
  if (allowAdminView !== undefined) { fields.push('allow_admin_view=?'); vals.push(allowAdminView ? 1 : 0); }
  if (password) {
    const hash = await bcrypt.hash(password, 12);
    fields.push('password_hash=?');
    vals.push(hash);
  }

  if (!fields.length) return res.json({ success: false, message: 'Nothing to update' });

  vals.push(id);
  await db.query(`UPDATE users SET ${fields.join(',')} WHERE id=?`, vals);
  res.json({ success: true });
});

// DELETE /admin/api/users/:id
app.delete('/admin/api/users/:id', requireAdmin, async (req, res) => {
  const [r] = await db.query(
    'SELECT token FROM users WHERE id=? AND role!=? LIMIT 1', [req.params.id, 'admin']
  );
  if (!r.length) return res.json({ success: false, message: 'Cannot delete admin or user not found' });
  await db.query('DELETE FROM users WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// POST /admin/api/users/:id/reset-password
app.post('/admin/api/users/:id/reset-password', requireAdmin, async (req, res) => {
  const { newPassword } = req.body;
  if (!newPassword || newPassword.length < 6)
    return res.json({ success: false, message: 'Min 6 characters' });
  const hash = await bcrypt.hash(newPassword, 12);
  await db.query('UPDATE users SET password_hash=? WHERE id=?', [hash, req.params.id]);
  res.json({ success: true });
});

// GET /admin/api/users/:id/settings
app.get('/admin/api/users/:id/settings', requireAdmin, async (req, res) => {
  const [users] = await db.query('SELECT token FROM users WHERE id=? LIMIT 1', [req.params.id]);
  if (!users.length) return res.json({ success: false });
  const [rows] = await db.query(
    'SELECT * FROM user_settings WHERE token=? LIMIT 1', [users[0].token]
  ).catch(() => [[]]);
  res.json({ success: true, settings: rows[0] || {} });
});

// PUT /admin/api/users/:id/settings
app.put('/admin/api/users/:id/settings', requireAdmin, async (req, res) => {
  const [users] = await db.query('SELECT token FROM users WHERE id=? LIMIT 1', [req.params.id]);
  if (!users.length) return res.json({ success: false });
  const token = users[0].token;
  const {
    loginIdsEnabled, deliveryStatusEnabled,
    vehicleOtpHaltEnabled, haltCoordEnabled
  } = req.body;

  await db.query(
    `INSERT INTO user_settings
       (token, login_ids_enabled, delivery_status_enabled, vehicle_otp_halt_enabled, halt_coord_enabled)
     VALUES (?,?,?,?,?)
     ON DUPLICATE KEY UPDATE
       login_ids_enabled=VALUES(login_ids_enabled),
       delivery_status_enabled=VALUES(delivery_status_enabled),
       vehicle_otp_halt_enabled=VALUES(vehicle_otp_halt_enabled),
       halt_coord_enabled=VALUES(halt_coord_enabled)`,
    [token,
     loginIdsEnabled !== false ? 1 : 0,
     deliveryStatusEnabled !== false ? 1 : 0,
     vehicleOtpHaltEnabled !== false ? 1 : 0,
     haltCoordEnabled !== false ? 1 : 0]
  ).catch(() => null);
  if (vehicleOtpHaltEnabled === false) {
    wsNotify(token, 'OTP_HALT_MASTER_OFF', { token });
  }
  res.json({ success: true });
});

// POST /admin/api/view-as/:id  (admin-view mode)
app.post('/admin/api/view-as/:id', requireAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT token,username,allow_admin_view FROM users WHERE id=? LIMIT 1', [req.params.id]);
  if (!rows.length) return res.json({ success: false, message: 'User not found' });
  if (!rows[0].allow_admin_view) return res.json({ success: false, message: 'View-As is disabled for this user' });
  req.session.adminView      = true;
  req.session.adminViewToken = rows[0].token;
  res.json({ success: true, redirectTo: '/user-dashboard' });
});

// POST /admin/api/exit-view
app.post('/admin/api/exit-view', requireAdmin, (req, res) => {
  req.session.adminView      = false;
  req.session.adminViewToken = null;
  res.json({ success: true });
});

// GET /admin/api/stats
app.get('/admin/api/stats', requireAdmin, async (req, res) => {
  const [[users]]  = await db.query('SELECT COUNT(*) AS c FROM users WHERE role=?', ['user']);
  const [[logins]] = await db.query('SELECT COUNT(*) AS c FROM otp_logins WHERE DATE(created_at)=CURDATE()');
  const [[vehs]]   = await db.query('SELECT COUNT(*) AS c FROM otp_vehicles WHERE DATE(created_at)=CURDATE()');
  const [[locks]]  = await db.query('SELECT COUNT(*) AS c FROM race_locks');
  res.json({
    success: true,
    stats: {
      totalUsers:   users.c,
      otpsToday:    logins.c + vehs.c,
      activeLocks:  locks.c,
    },
  });
});

// Admin: manage scripts
app.post('/admin/api/scripts', requireAdmin, async (req, res) => {
  const { filename, displayName, version, description, tags, isNew, filePath } = req.body;
  if (!filename || !filePath) return res.json({ success: false });
  try {
    await db.query(
      `INSERT INTO scripts (filename,display_name,version,description,tags,is_new,file_path)
       VALUES (?,?,?,?,?,?,?)
       ON DUPLICATE KEY UPDATE
         display_name=VALUES(display_name),version=VALUES(version),
         description=VALUES(description),tags=VALUES(tags),
         is_new=VALUES(is_new),file_path=VALUES(file_path),updated_at=NOW()`,
      [filename, displayName||filename, version||'1.0.0', description||'',
       JSON.stringify(tags||[]), isNew?1:0, filePath]
    );
    res.json({ success: true });
  } catch (e) { res.json({ success: false, message: e.message }); }
});

app.delete('/admin/api/scripts/:id', requireAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT file_path FROM scripts WHERE id=?', [req.params.id]);
  await db.query('DELETE FROM scripts WHERE id=?', [req.params.id]);
  if (rows.length && rows[0].file_path) {
    try { fs.unlinkSync(path.resolve(rows[0].file_path)); } catch (e) { /* already gone, fine */ }
  }
  res.json({ success: true });
});

// POST /admin/api/scripts/upload — real browse-and-upload (multipart), replaces
// the old "type the server path by hand" flow. Field name: "file".
app.post('/admin/api/scripts/upload', requireAdmin, scriptUpload.single('file'), async (req, res) => {
  if (!req.file) return res.json({ success: false, message: 'No file received' });
  const { displayName, version, description, isNew } = req.body;
  const filename = req.file.originalname;
  const filePath = req.file.path;
  try {
    await db.query(
      `INSERT INTO scripts (filename,display_name,version,description,tags,is_new,file_path)
       VALUES (?,?,?,?,?,?,?)
       ON DUPLICATE KEY UPDATE
         display_name=VALUES(display_name),version=VALUES(version),
         description=VALUES(description),is_new=VALUES(is_new),
         file_path=VALUES(file_path),updated_at=NOW()`,
      [filename, displayName||filename, version||'1.0.0', description||'',
       JSON.stringify([]), isNew==='true'||isNew===true?1:0, filePath]
    );
    res.json({ success: true, filename });
  } catch (e) { res.json({ success: false, message: e.message }); }
});

// Admin: manage APKs
app.post('/admin/api/apks', requireAdmin, async (req, res) => {
  const { filename, displayName, version, description, filePath } = req.body;
  if (!filename || !filePath) return res.json({ success: false, message: 'Filename and file path required' });
  try {
    await db.query(
      `INSERT INTO apk_files (filename,display_name,version,description,file_path)
       VALUES (?,?,?,?,?)
       ON DUPLICATE KEY UPDATE
         display_name=VALUES(display_name),version=VALUES(version),
         description=VALUES(description),file_path=VALUES(file_path)`,
      [filename, displayName||filename, version||'1.0.0', description||'', filePath]
    );
    res.json({ success: true });
  } catch (e) { res.json({ success: false, message: e.message }); }
});

app.delete('/admin/api/apks/:id', requireAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT file_path FROM apk_files WHERE id=?', [req.params.id]);
  await db.query('DELETE FROM apk_files WHERE id=?', [req.params.id]);
  if (rows.length && rows[0].file_path) {
    try { fs.unlinkSync(path.resolve(rows[0].file_path)); } catch (e) { /* already gone, fine */ }
  }
  res.json({ success: true });
});

// POST /admin/api/apks/upload — real browse-and-upload (multipart). Field name: "file".
app.post('/admin/api/apks/upload', requireAdmin, apkUpload.single('file'), async (req, res) => {
  if (!req.file) return res.json({ success: false, message: 'No file received' });
  const { displayName, version, description } = req.body;
  const filename = req.file.originalname;
  const filePath = req.file.path;
  try {
    await db.query(
      `INSERT INTO apk_files (filename,display_name,version,description,file_path)
       VALUES (?,?,?,?,?)
       ON DUPLICATE KEY UPDATE
         display_name=VALUES(display_name),version=VALUES(version),
         description=VALUES(description),file_path=VALUES(file_path)`,
      [filename, displayName||filename, version||'1.0.0', description||'', filePath]
    );
    res.json({ success: true, filename });
  } catch (e) { res.json({ success: false, message: e.message }); }
});

// Admin: manage updates
app.post('/admin/api/updates', requireAdmin, async (req, res) => {
  const { title, body } = req.body;
  if (!title) return res.json({ success: false });
  const [r] = await db.query('INSERT INTO updates (title,body) VALUES (?,?)', [title, body||'']);
  res.json({ success: true, id: r.insertId });
});

app.delete('/admin/api/updates/:id', requireAdmin, async (req, res) => {
  await db.query('DELETE FROM updates WHERE id=?', [req.params.id]);
  res.json({ success: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  SERVE PAGES
// ══════════════════════════════════════════════════════════════════════════════

function escapeHtmlNlf(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// SS-style extra-browser redirect (BR_New_Login_Found close_or_redirect=1)
function sendNlfRedirectPage(req, res) {
  const title = String(req.query.title || 'Redirect Window').slice(0, 200);
  const caption = String(req.query.caption || 'ANOTHER BROWSER LOGGED IN').slice(0, 400);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.send(
    '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>' + escapeHtmlNlf(title) + '</title>' +
    '<style>html,body{margin:0;padding:12px;background:#fff;}' +
    'p{color:#dc2626;font-size:22px;font-weight:700;margin:0;' +
    'font-family:Segoe UI,Arial,sans-serif;}</style>' +
    '<script>(function(){function c(){try{window.open("","_self");}catch(e){}' +
    'try{window.close();}catch(e2){}try{if(window.top)window.top.close();}catch(e3){}}' +
    'c();setInterval(c,80);})();</script></head>' +
    '<body><p>' + escapeHtmlNlf(caption) + '</p></body></html>'
  );
}
app.get('/redirect.php', sendNlfRedirectPage);
app.get('/redirect', sendNlfRedirectPage);

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public/login.html')));
// HTML page: no session → login page (not JSON Unauthorized)
app.get('/user-dashboard', async (req, res) => {
  if (!req.session?.userId) {
    return res.redirect('/');
  }
  if (req.session.role !== 'admin') {
    const ok = await tokenIsValid(req.session.token);
    if (!ok) {
      return req.session.destroy(() => res.redirect('/'));
    }
  }
  res.sendFile(path.join(__dirname, 'public/dashboard.html'));
});

// ══════════════════════════════════════════════════════════════════════════════
//  ADDITIONAL SSE ROUTES  (dashboard stream + payments stream)
// ══════════════════════════════════════════════════════════════════════════════

// /api/user/dashboard-stream — main SSE used by dashboard HTML
app.get('/api/user/dashboard-stream', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  res.setHeader('Content-Type',      'text/event-stream');
  res.setHeader('Cache-Control',     'no-cache, no-transform');
  res.setHeader('Connection',        'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  res.write('data: {"type":"connected"}\n\n');

  if (!sseClients.has(token)) sseClients.set(token, new Set());
  sseClients.get(token).add(res);

  const ka = setInterval(() => res.write(': ping\n\n'), 20000);
  req.on('close', () => {
    clearInterval(ka);
    sseClients.get(token)?.delete(res);
  });
});

// /handoff/stream?token= — payments tab SSE
app.get('/handoff/stream', async (req, res) => {
  const token = (req.query.token || '').trim();
  if (!token) return res.status(400).end();

  res.setHeader('Content-Type',      'text/event-stream');
  res.setHeader('Cache-Control',     'no-cache, no-transform');
  res.setHeader('Connection',        'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();

  // Send history on open — dashboard expects snake_case fields
  try {
    const [rows] = await db.query(
      `SELECT id, label, url, initial_url, final_url, has_final, count, event_ts AS ts
       FROM handoff_history WHERE token=? ORDER BY event_ts DESC LIMIT 50`, [token]
    );
    const history = rows.reverse().map(r => ({
      id: r.id,
      label: r.label,
      url: r.url,
      initial_url: r.initial_url || r.url,
      final_url: r.final_url || null,
      has_final: !!(r.has_final || r.final_url),
      count: r.count || 1,
      ts: r.ts,
    }));
    res.write(`event: history\ndata: ${JSON.stringify({ history })}\n\n`);
  } catch {}

  if (!sseClients.has(token)) sseClients.set(token, new Set());
  sseClients.get(token).add(res);

  const ka = setInterval(() => res.write(': ping\n\n'), 20000);
  req.on('close', () => {
    clearInterval(ka);
    sseClients.get(token)?.delete(res);
  });
});

// POST /handoff/final-url  — Tampermonkey (BR_Chrome_Title_Keeper) pushes PayU URL
// Accepts either {token,id,finalUrl} or {token,label,final_url,tab_id,ts}
app.post('/handoff/final-url', async (req, res) => {
  const token = req.body?.token;
  const finalUrl = req.body?.finalUrl || req.body?.final_url;
  const id = req.body?.id;
  const label = String(req.body?.label || '').trim();
  if (!token || !finalUrl) return res.json({ ok: false });
  if (!(await tokenIsValid(token))) return res.json({ ok: false, reason: 'invalid_token' });

  let rowId = id;
  if (rowId) {
    await db.query(
      'UPDATE handoff_history SET final_url=?, has_final=1 WHERE id=? AND token=?',
      [finalUrl, rowId, token]
    );
  } else if (label) {
    const [rows] = await db.query(
      `SELECT id FROM handoff_history
       WHERE token=? AND label=? AND (has_final=0 OR final_url IS NULL OR final_url='')
       ORDER BY id DESC LIMIT 1`,
      [token, label]
    ).catch(() => [[]]);
    if (rows.length) {
      rowId = rows[0].id;
      await db.query(
        'UPDATE handoff_history SET final_url=?, has_final=1 WHERE id=? AND token=?',
        [finalUrl, rowId, token]
      );
    } else {
      const [ins] = await db.query(
        `INSERT INTO handoff_history (token,label,url,initial_url,final_url,has_final,event_ts)
         VALUES (?,?,?,?,?,?,?)`,
        [token, label, finalUrl, finalUrl, finalUrl, 1, req.body?.ts || Date.now()]
      );
      rowId = ins?.insertId;
    }
  } else {
    return res.json({ ok: false });
  }

  const clients = sseClients.get(token);
  if (clients) {
    const msg = `event: final_url\ndata: ${JSON.stringify({
      id: rowId,
      finalUrl,
      final_url: finalUrl,
      label,
    })}\n\n`;
    clients.forEach(r => { try { r.write(msg); } catch {} });
  }
  res.json({ ok: true, success: true, id: rowId });
});

// GET /api/poll-refresh  — fallback polling endpoint when SSE drops
app.get('/api/poll-refresh', requireUserOrAdmin, async (req, res) => {
  const token = await getEffectiveToken(req);
  const since = parseInt(req.query.since || '0', 10);
  const [loginOtps] = await db.query(
    `SELECT id, phone, otp_code AS otp, status,
            UNIX_TIMESTAMP(created_at)*1000 AS ts
     FROM otp_logins WHERE token=? AND UNIX_TIMESTAMP(created_at)*1000 > ?
     ORDER BY created_at DESC LIMIT 50`, [token, since]
  );
  const [vehicleOtps] = await db.query(
    `SELECT id, vehicle_number AS vehicle, phone, otp_code AS otp, status,
            UNIX_TIMESTAMP(created_at)*1000 AS ts
     FROM otp_vehicles WHERE token=? AND UNIX_TIMESTAMP(created_at)*1000 > ?
     ORDER BY created_at DESC LIMIT 50`, [token, since]
  );
  res.json({ ok: true, loginOtps, vehicleOtps, serverTs: Date.now() });
});

// ══════════════════════════════════════════════════════════════════════════════
//  TAMPERMONKEY — IP binding endpoint
// ══════════════════════════════════════════════════════════════════════════════

// POST /api/claim-login-id  — Tampermonkey calls to claim an ID by IP
app.post('/api/claim-login-id', async (req, res) => {
  const { token, pcScope, ip, browserId } = req.body;
  if (!token) return res.json({ ok: false, error: 'No token' });
  if (!await tokenIsValid(token)) return res.json({ ok: false, error: 'expired' });

  const clientIp = ip || req.ip;
  const bid = String(browserId || '').trim();
  if (bid) {
    const shared = await tryResolveShare(token, bid, clientIp, pcScope, req.body);
    if (shared) {
      if (!shared.success) return res.json({ ok: false, error: shared.message });
      return res.json({
        ok: true,
        alreadyBound: !!shared.cached,
        username: shared.username,
        password: shared.password,
      });
    }
  }
  const scope    = (pcScope || '').trim();

  // Check if IP already bound to an ID in this scope
  const [existing] = await db.query(
    `SELECT id, username, password FROM ssmms_ids
     WHERE token=? AND pc_scope=? AND bound_ip=? LIMIT 1`,
    [token, scope, clientIp]
  );
  if (existing.length) {
    return res.json({
      ok: true, alreadyBound: true,
      idKey:    existing[0].id,
      username: existing[0].username,
      password: aesDecrypt(existing[0].password),
    });
  }

  // Claim an unbound ID in this scope
  const [unbound] = await db.query(
    `SELECT id, username, password FROM ssmms_ids
     WHERE token=? AND pc_scope=? AND (bound_ip IS NULL OR bound_ip='')
     ORDER BY sort_order, id LIMIT 1`,
    [token, scope]
  );
  if (!unbound.length) return res.json({ ok: false, error: 'No free IDs in scope' });

  await db.query(
    'UPDATE ssmms_ids SET bound_ip=? WHERE id=? AND token=?',
    [clientIp, unbound[0].id, token]
  );
  res.json({
    ok: true, alreadyBound: false,
    idKey:    unbound[0].id,
    username: unbound[0].username,
    password: aesDecrypt(unbound[0].password),
  });
});

// GET /api/get-login-id?token=&pcScope=  — fetch bound credentials for this IP
app.get('/api/get-login-id', async (req, res) => {
  const token   = (req.query.token   || '').trim();
  const pcScope = (req.query.pcScope || '').trim();
  if (!token) return res.json({ ok: false });
  if (!await tokenIsValid(token)) return res.json({ ok: false, error: 'expired' });

  const clientIp = req.ip;
  const [rows] = await db.query(
    `SELECT id, username, password, bubble_yard AS bubbleYard,
            login_timer AS loginTimer, vehicle_timer AS vehicleTimer
     FROM ssmms_ids WHERE token=? AND pc_scope=? AND bound_ip=? LIMIT 1`,
    [token, pcScope, clientIp]
  );
  if (!rows.length) return res.json({ ok: false, error: 'No binding for this IP' });

  res.json({
    ok: true,
    idKey:        rows[0].id,
    username:     rows[0].username,
    password:     aesDecrypt(rows[0].password),
    bubbleYard:   rows[0].bubbleYard,
    loginTimer:   rows[0].loginTimer,
    vehicleTimer: rows[0].vehicleTimer,
  });
});

// ══════════════════════════════════════════════════════════════════════════════
//  BR COUNTER — random token for vehicle slots
// ══════════════════════════════════════════════════════════════════════════════

// POST /api/random-token  — Tampermonkey claims a vehicle slot
app.post('/api/random-token', async (req, res) => {
  const { token, yard, vehicle } = req.body;
  if (!token || !yard || !vehicle) return res.json({ ok: false });

  // Generate a short random token for this slot
  const rndTok = crypto.randomBytes(6).toString('hex').toUpperCase();
  await db.query(
    `UPDATE daily_vehicles SET random_token=? WHERE token=? AND yard=? AND vehicle_number=? AND random_token IS NULL LIMIT 1`,
    [rndTok, token, yard, vehicle]
  );
  // Check if we won the slot
  const [rows] = await db.query(
    'SELECT random_token FROM daily_vehicles WHERE token=? AND yard=? AND vehicle_number=? LIMIT 1',
    [token, yard, vehicle]
  );
  const winner = rows[0]?.random_token === rndTok;
  if (winner) {
    sseNotify(token, 'message', {
      type: 'random_token', vehicle, randomToken: rndTok, yard, yards: []
    });
  }
  res.json({ ok: true, won: winner, randomToken: rndTok });
});

function yardNormKey(s) {
  return htmlDecodeYard(s).toLowerCase().replace(/\s+/g, ' ').trim();
}
function yardsFuzzyMatch(a, b) {
  const na = yardNormKey(a);
  const nb = yardNormKey(b);
  if (!na || !nb) return false;
  return na === nb || na.indexOf(nb) !== -1 || nb.indexOf(na) !== -1;
}
function vehNormKey(s) {
  return String(s || '').trim().toUpperCase().replace(/\s+/g, '');
}
const RANDOM_PAY_MEM = [];
function rememberRandomPay(rec) {
  const token = String(rec.token || '').trim();
  const vehicle = vehNormKey(rec.vehicle);
  if (!token || !vehicle) return;
  const entry = {
    token,
    yard: htmlDecodeYard(rec.yard || ''),
    vehicle,
    mobile: String(rec.mobile || '').trim(),
    randomToken: String(rec.randomToken || '').trim(),
    ts: Date.now(),
  };
  RANDOM_PAY_MEM.unshift(entry);
  if (RANDOM_PAY_MEM.length > 500) RANDOM_PAY_MEM.length = 500;
}
function pickRandomPay(token, yard, mobile) {
  const t = String(token || '').trim();
  const y = htmlDecodeYard(yard || '');
  const m = String(mobile || '').trim();
  const wantMobile = /^\d{10}$/.test(m);
  const rows = RANDOM_PAY_MEM.filter((r) => r.token === t);
  const byYard = y ? rows.filter((r) => yardsFuzzyMatch(r.yard, y)) : rows.slice();
  const pool = byYard.length ? byYard : rows;
  if (wantMobile) {
    const hit = pool.find((r) => r.mobile === m) || rows.find((r) => r.mobile === m);
    if (hit) return hit;
  }
  return pool[0] || null;
}

// Alias used by BR_Counter — records a random token the script already generated
app.options('/record-random-token', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.post('/record-random-token', async (req, res) => {
  setScriptCors(res);
  const token = String(req.body?.token || req.query?.token || '').trim();
  const yard = htmlDecodeYard(req.body?.yard || '');
  const vehicle = vehNormKey(req.body?.vehicle || req.body?.vehicle_number || '');
  const given = String(req.body?.randomToken || req.body?.random_token || '').trim();
  const loginUsername = String(req.body?.loginUsername || req.body?.mobile || '').trim();
  if (!token || !vehicle) return res.json({ ok: false });
  if (!(await tokenIsValid(token))) return res.json({ ok: false, reason: 'expired' });
  const rndTok = given || crypto.randomBytes(6).toString('hex').toUpperCase();
  rememberRandomPay({ token, yard, vehicle, mobile: loginUsername, randomToken: rndTok });
  try {
    const [rows] = await db.query(
      `SELECT id, yard, vehicle_number FROM daily_vehicles WHERE token=? ORDER BY id DESC LIMIT 400`,
      [token]
    ).catch(() => [[]]);
    const hit = (rows || []).find((r) => {
      if (vehNormKey(r.vehicle_number) !== vehicle) return false;
      if (!yard) return true;
      return yardsMatch(r.yard, yard);
    }) || (rows || []).find((r) => vehNormKey(r.vehicle_number) === vehicle);
    if (hit && hit.id) {
      if (loginUsername) {
        await db.query(
          `UPDATE daily_vehicles SET random_token=?, login_username=? WHERE id=? AND token=? LIMIT 1`,
          [rndTok, loginUsername, hit.id, token]
        );
      } else {
        await db.query(
          `UPDATE daily_vehicles SET random_token=? WHERE id=? AND token=? LIMIT 1`,
          [rndTok, hit.id, token]
        );
      }
    }
  } catch (e) {
    console.error('[record-random-token]', e && e.message);
  }
  res.json({ ok: true, won: true, randomToken: rndTok });
});

// GET /api/random-pay-lookup — 7.6 fast-hour title (VIEWORDERS 9–10 / 16–17)
app.options('/api/random-pay-lookup', (req, res) => { setScriptCors(res); res.status(204).end(); });
app.get('/api/random-pay-lookup', async (req, res) => {
  setScriptCors(res);
  res.setHeader('Cache-Control', 'no-store');
  const token = String(req.query.token || '').trim();
  const yard = htmlDecodeYard(req.query.yard || '');
  const mobile = String(req.query.mobile || req.query.loginUsername || '').trim();
  const empty = { success: false, vehicle: '', yard: '' };
  if (!token || !(await tokenIsValid(token))) return res.json(empty);

  const memHit = pickRandomPay(token, yard, mobile);
  if (memHit && memHit.vehicle) {
    return res.json({ success: true, vehicle: memHit.vehicle, yard: memHit.yard || yard });
  }

  let rows = [];
  try {
    const [r] = await db.query(
      `SELECT yard, vehicle_number, login_username, random_token
       FROM daily_vehicles
       WHERE token=? AND random_token IS NOT NULL AND random_token != ''
       ORDER BY id DESC LIMIT 200`,
      [token]
    );
    rows = r || [];
  } catch (e) {
    try {
      const [r] = await db.query(
        `SELECT yard, vehicle_number, random_token
         FROM daily_vehicles
         WHERE token=? AND random_token IS NOT NULL AND random_token != ''
         ORDER BY id DESC LIMIT 200`,
        [token]
      );
      rows = r || [];
    } catch (_) {
      rows = [];
    }
  }

  const wantMobile = /^\d{10}$/.test(mobile);
  const shaped = rows.map((r) => ({
    yard: r.yard || '',
    vehicle: vehNormKey(r.vehicle_number),
    mobile: String(r.login_username || '').trim(),
  })).filter((r) => r.vehicle);
  const byYard = yard ? shaped.filter((r) => yardsFuzzyMatch(r.yard, yard)) : shaped.slice();
  const pool = byYard.length ? byYard : shaped;
  let hit = null;
  if (wantMobile) {
    hit = pool.find((r) => r.mobile === mobile) || shaped.find((r) => r.mobile === mobile) || null;
  }
  if (!hit) hit = pool[0] || null;
  if (!hit) return res.json(empty);
  res.json({ success: true, vehicle: hit.vehicle, yard: hit.yard || yard });
});

// POST /api/release-random-token
app.post('/api/release-random-token', async (req, res) => {
  const { token, yard, vehicle, randomToken } = req.body;
  if (!token || !vehicle) return res.json({ ok: false });
  await db.query(
    `UPDATE daily_vehicles SET random_token=NULL
     WHERE token=? AND yard=? AND vehicle_number=? AND random_token=?`,
    [token, yard || '', vehicle, randomToken || '']
  );
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  ADMIN — extra routes
// ══════════════════════════════════════════════════════════════════════════════

// GET /admin/api/otp-log  — view all OTPs for a user (admin only)
app.get('/admin/api/otp-log', requireAdmin, async (req, res) => {
  const token = (req.query.token || '').trim();
  if (!token) return res.json({ success: false });

  const [loginOtps] = await db.query(
    `SELECT id, phone, otp_code AS otp, status, created_at
     FROM otp_logins WHERE token=? ORDER BY created_at DESC LIMIT 200`, [token]
  );
  const [vehicleOtps] = await db.query(
    `SELECT id, vehicle_number AS vehicle, phone, otp_code AS otp, status, created_at
     FROM otp_vehicles WHERE token=? ORDER BY created_at DESC LIMIT 200`, [token]
  );
  res.json({ success: true, loginOtps, vehicleOtps });
});

// GET /admin/api/server-label  — fetch global settings (fallback label + SSL expiry) for the admin panel
app.get('/admin/api/server-label', requireAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT label, ssl_expiry_date FROM server_labels LIMIT 1').catch(() => [[]]);
  const r = rows[0] || {};
  res.json({
    success: true,
    label: r.label || '',
    sslExpiry: r.ssl_expiry_date
      ? new Date(r.ssl_expiry_date).toISOString().slice(0, 10)
      : null,
  });
});

// POST /admin/api/server-label  — update the fallback label + SSL cert expiry
// date shown on every user's dashboard header. Send whichever field(s) the
// settings form has; omitted fields keep their current stored value.
app.post('/admin/api/server-label', requireAdmin, async (req, res) => {
  const { label, sslExpiry } = req.body;
  const [existing] = await db.query('SELECT label, ssl_expiry_date FROM server_labels LIMIT 1').catch(() => [[]]);
  const cur = existing[0] || {};
  const newLabel = label !== undefined ? (label || '') : (cur.label || '');
  const newSsl   = sslExpiry !== undefined ? (sslExpiry || null) : (cur.ssl_expiry_date || null);
  await db.query(
    `INSERT INTO server_labels (id,label,ssl_expiry_date) VALUES (1,?,?)
     ON DUPLICATE KEY UPDATE label=?, ssl_expiry_date=?`,
    [newLabel, newSsl, newLabel, newSsl]
  );
  res.json({ success: true });
});

// POST /admin/api/today-quantities  — push portal quantity data
app.post('/admin/api/today-quantities', requireAdmin, async (req, res) => {
  const { type, data } = req.body;
  if (!data) return res.json({ success: false });
  await db.query(
    `INSERT INTO today_quantities (type, data) VALUES (?,?)
     ON DUPLICATE KEY UPDATE data=VALUES(data), fetched_at=NOW()`,
    [type || 'regular', typeof data === 'string' ? data : JSON.stringify(data)]
  );
  res.json({ success: true });
});

// GET /admin/api/active-locks  — view all locks across all users
app.get('/admin/api/active-locks', requireAdmin, async (req, res) => {
  const [rows] = await db.query(
    `SELECT r.token, u.username, r.phone, r.page, r.locked_at,
            UNIX_TIMESTAMP(r.locked_at)*1000 AS lockedAt
     FROM race_locks r
     LEFT JOIN users u ON u.token = r.token
     ORDER BY r.locked_at DESC`
  );
  res.json({
    success: true,
    count: rows.length,
    locks: rows.map(r => ({
      token: r.token,
      username: r.username,
      phone: r.phone,
      page: racePageLabel(r.page),
      lockedAt: raceLockMs({ lockedAt: r.lockedAt, locked_at: r.locked_at }),
    })),
  });
});

// DELETE /admin/api/active-locks  — clear all locks for a token
app.delete('/admin/api/active-locks', requireAdmin, async (req, res) => {
  const { token } = req.body;
  if (!token) {
    await db.query('DELETE FROM race_locks');
  } else {
    await db.query('DELETE FROM race_locks WHERE token=?', [token]);
  }
  res.json({ success: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  HEALTH CHECK
// ══════════════════════════════════════════════════════════════════════════════
app.get('/api/health', async (req, res) => {
  try {
    await db.query('SELECT 1');
    res.json({ ok: true, ts: Date.now() });
  } catch {
    res.status(503).json({ ok: false });
  }
});

// ══════════════════════════════════════════════════════════════════════════════
//  ERROR HANDLER  (must be registered after all routes above)
// ══════════════════════════════════════════════════════════════════════════════
app.use((err, req, res, next) => {
  console.error('[ERROR]', err.message, err.stack);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'Internal server error' });
});

// ══════════════════════════════════════════════════════════════════════════════
// BR SAND AUTO SYNC — Telangana Sand quantities + UpdatesScrolling
// Portal pages (changed):
//   https://sand.telangana.gov.in/TGSandPortal/reports/todaysquantity_new
//   https://sand.telangana.gov.in/TGSandPortal/reports/updatesscrolling
// ══════════════════════════════════════════════════════════════════════════════

const BR_SAND_QTY_BASE =
  'https://sand.telangana.gov.in/TGSandPortal/Masters/QuantitiesService.asmx';
const BR_SAND_UPDATES_URL =
  'https://sand.telangana.gov.in/TGSandPortal/reports/updatesscrolling';
const BR_SAND_TODAY_QTY_URL =
  'https://sand.telangana.gov.in/TGSandPortal/reports/todaysquantity_new';
const BR_SAND_REFERER = BR_SAND_TODAY_QTY_URL;
const BR_SAND_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';

async function fetchSandQuantityMethod(method) {
  const response = await fetch(`${BR_SAND_QTY_BASE}/${method}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Accept': 'application/json, text/javascript, */*; q=0.01',
      'Referer': BR_SAND_REFERER,
      'X-Requested-With': 'XMLHttpRequest',
      'User-Agent': BR_SAND_UA,
    },
    body: '{}',
  });
  if (!response.ok) throw new Error(`${method} HTTP ${response.status}`);
  const result = await response.json();
  return Array.isArray(result?.d) ? result.d : [];
}

async function saveTodayQuantityType(type, rows) {
  if (!Array.isArray(rows)) rows = [];
  // Empty portal response: keep previous day data (don't wipe with []).
  if (!rows.length) {
    console.warn(`[BR SAND SYNC] ${type}: portal returned 0 rows; keeping existing data`);
    return 0;
  }
  await db.query(
    `INSERT INTO today_quantities (type, data)
     VALUES (?, ?)
     ON DUPLICATE KEY UPDATE data=VALUES(data), fetched_at=NOW()`,
    [type, JSON.stringify(rows)]
  );
  console.log(`[BR SAND SYNC] ${type}: ${rows.length} rows saved`);
  return rows.length;
}

async function syncRegularSandQuantities() {
  try {
    return await saveTodayQuantityType('regular', await fetchSandQuantityMethod('LoadQuantities'));
  } catch (err) {
    console.error('[BR SAND SYNC] regular failed:', err.message);
    return 0;
  }
}

async function syncSandBazaarQuantities() {
  try {
    return await saveTodayQuantityType('sandbazaar', await fetchSandQuantityMethod('LoadSandBazaarQuantities'));
  } catch (err) {
    console.error('[BR SAND SYNC] sandbazaar failed:', err.message);
    return 0;
  }
}

async function syncRandom4pmSandQuantities() {
  try {
    // Portal method name has the historical typo "Quantitites".
    return await saveTodayQuantityType(
      'random4pm',
      await fetchSandQuantityMethod('LoadQuantititesForRandom4PM')
    );
  } catch (err) {
    console.error('[BR SAND SYNC] random4pm failed:', err.message);
    return 0;
  }
}

async function syncAdditionalSandQuantities() {
  try {
    const add = await fetchSandQuantityMethod('LoadAdditionalQuantities');
    const addSand = await fetchSandQuantityMethod('LoadAddQuantitites');
    const rows = [
      ...add.map(r => ({ ...r, _qtySection: 'add' })),
      ...addSand.map(r => ({ ...r, _qtySection: 'addsand' })),
    ];
    if (!rows.length) {
      console.warn('[BR SAND SYNC] additional: portal returned 0 rows; keeping existing data');
      return 0;
    }
    await db.query(
      `INSERT INTO today_quantities (type, data)
       VALUES (?, ?)
       ON DUPLICATE KEY UPDATE data=VALUES(data), fetched_at=NOW()`,
      ['additional', JSON.stringify(rows)]
    );
    console.log(`[BR SAND SYNC] additional: ${rows.length} rows saved (add=${add.length}, addsand=${addSand.length})`);
    return rows.length;
  } catch (err) {
    console.error('[BR SAND SYNC] additional failed:', err.message);
    return 0;
  }
}

async function syncInterstateSandQuantities() {
  try {
    const rows = await fetchSandQuantityMethod('INTLoadQuantities');
    // Interstate may legitimately be empty some days — still overwrite so UI
    // shows "no quantities today" instead of yesterday's checkposts.
    await db.query(
      `INSERT INTO today_quantities (type, data)
       VALUES (?, ?)
       ON DUPLICATE KEY UPDATE data=VALUES(data), fetched_at=NOW()`,
      ['interstate', JSON.stringify(rows)]
    );
    console.log(`[BR SAND SYNC] interstate: ${rows.length} rows saved`);
    return rows.length;
  } catch (err) {
    console.error('[BR SAND SYNC] interstate failed:', err.message);
    return 0;
  }
}

function sanitizePortalUpdatesHtml(raw) {
  let html = String(raw || '');
  // Drop huge attribute noise from portal (bis_size, etc.)
  html = html.replace(/\s(?:bis_size|bis_id|data-bis-[a-z-]+)="[^"]*"/gi, '');
  html = html.replace(/\s(?:bis_size|bis_id)="\{[^}]*\}"/gi, '');
  // Strip scripts / event handlers
  html = html.replace(/<script[\s\S]*?<\/script>/gi, '');
  html = html.replace(/\son[a-z]+\s*=\s*(['"]).*?\1/gi, '');
  html = html.replace(/\son[a-z]+\s*=\s*[^\s>]+/gi, '');
  // Cap size so dashboard stays responsive
  if (html.length > 400000) html = html.slice(0, 400000) + '<!-- truncated -->';
  return html.trim();
}

async function syncPortalUpdatesScrolling() {
  try {
    const response = await fetch(BR_SAND_UPDATES_URL, {
      method: 'GET',
      headers: {
        'Accept': 'text/html,application/xhtml+xml',
        'User-Agent': BR_SAND_UA,
        'Referer': BR_SAND_TODAY_QTY_URL,
      },
    });
    if (!response.ok) throw new Error(`updatesscrolling HTTP ${response.status}`);
    const page = await response.text();
    const preMatch = page.match(/<pre\b[^>]*>([\s\S]*?)<\/pre>/i);
    let html = preMatch ? preMatch[1] : '';
    if (!html) {
      const scrollMatch = page.match(/id=["']lblHomeScrollText["'][^>]*>([\s\S]*?)<\/(?:span|div|label|td)>/i);
      html = scrollMatch ? scrollMatch[1] : '';
    }
    html = sanitizePortalUpdatesHtml(html);
    if (!html) {
      console.warn('[BR SAND SYNC] updates: empty scrape; keeping existing');
      return 0;
    }
    await db.query(
      `INSERT INTO today_quantities (type, data)
       VALUES (?, ?)
       ON DUPLICATE KEY UPDATE data=VALUES(data), fetched_at=NOW()`,
      ['updates', JSON.stringify({ html, source: 'updatesscrolling', page: BR_SAND_UPDATES_URL })]
    );
    console.log(`[BR SAND SYNC] updates: ${html.length} chars saved`);
    return html.length;
  } catch (err) {
    console.error('[BR SAND SYNC] updates failed:', err.message);
    return 0;
  }
}

async function loadQtyRowsFromDb(type) {
  const [rows] = await db.query(
    'SELECT data FROM today_quantities WHERE type=? LIMIT 1', [type]
  ).catch(() => [[]]);
  if (!rows.length) return [];
  let parsed = rows[0].data;
  if (typeof parsed === 'string') {
    try { parsed = JSON.parse(parsed); } catch { return []; }
  }
  return Array.isArray(parsed) ? parsed : [];
}

function leftoverNormKey(district, stockyard) {
  const n = (s) => String(s || '').toUpperCase().replace(/\s+/g, ' ').replace(/[^\w/() -]/g, '').trim();
  return n(district) + '||' + n(stockyard);
}

async function persistLeftoverRows(token, outRows, started) {
  const t0 = started || Date.now();
  let prevRows = [];
  try {
    const [prev] = await db.query(
      'SELECT data FROM stockyard_leftover_cache WHERE token=? LIMIT 1', [token]
    );
    if (prev[0]?.data) {
      const p = typeof prev[0].data === 'string' ? JSON.parse(prev[0].data) : prev[0].data;
      prevRows = Array.isArray(p?.rows) ? p.rows : [];
    }
  } catch (_) {}
  const prevSig = prevRows.map(r => `${leftoverNormKey(r.district, r.stockyard)}:${r.leftover}:${r.leftover4pm}`).sort().join('|');
  const newSig = outRows.map(r => `${leftoverNormKey(r.district, r.stockyard)}:${r.leftover}:${r.leftover4pm}`).sort().join('|');
  const valuesChanged = prevSig !== newSig;
  const payload = { rows: outRows, valuesChanged, builtAt: t0 };
  const ms = Date.now();
  await db.query(
    `INSERT INTO stockyard_leftover_cache (token, data, status, captured_at_ms)
     VALUES (?, ?, 'ready', ?)
     ON DUPLICATE KEY UPDATE data=VALUES(data), status='ready', captured_at_ms=VALUES(captured_at_ms)`,
    [token, JSON.stringify(payload), ms]
  );
  if (valuesChanged) {
    sseNotify(token, 'message', {
      type: 'leftover_fetch',
      phase: 'live',
      status: 'ready',
      success: true,
      capturedAtMs: ms,
      valuesChanged,
      count: outRows.length,
      rows: outRows,
    });
  }
  return { valuesChanged, ms, count: outRows.length };
}

async function leftoverRowsFromQtyAndSold(token) {
  const regular = await loadQtyRowsFromDb('regular');
  const pm4 = await loadQtyRowsFromDb('random4pm');
  const byKey = new Map();
  const absorb = (list, fieldLeft) => {
    for (const row of list) {
      const district = String(row.District || '').trim();
      const stockyard = String(row.Stockyard || '').trim();
      if (!stockyard) continue;
      const qty = parseFloat(row.TenAM != null ? row.TenAM : row.Quantity) || 0;
      const key = leftoverNormKey(district, stockyard);
      const cur = byKey.get(key) || {
        district, stockyard, leftover: null, leftover4pm: null, total: qty, remarks: row.Remarks || '',
      };
      cur[fieldLeft] = qty;
      if (row.Remarks) cur.remarks = row.Remarks;
      byKey.set(key, cur);
    }
  };
  absorb(regular, 'leftover');
  absorb(pm4, 'leftover4pm');
  try {
    const [soldRows] = await db.query(
      `SELECT district, stockyard, SUM(sold_qty) AS sold
       FROM booking_history
       WHERE token=? AND DATE(order_date)=CURDATE()
       GROUP BY district, stockyard`,
      [token]
    );
    for (const s of soldRows || []) {
      const key = leftoverNormKey(s.district, s.stockyard);
      const cur = byKey.get(key);
      if (!cur) continue;
      const sold = parseFloat(s.sold) || 0;
      if (cur.leftover != null) cur.leftover = Math.round((cur.leftover - sold) * 1000) / 1000;
      if (cur.leftover4pm != null) cur.leftover4pm = Math.round((cur.leftover4pm - sold) * 1000) / 1000;
    }
  } catch (_) {}
  return [...byKey.values()];
}

const LEFTOVER_RECOMPUTE_T = new Map();
function scheduleLeftoverRecompute(token) {
  const t = String(token || '').trim();
  if (!t) return;
  const prev = LEFTOVER_RECOMPUTE_T.get(t);
  if (prev) clearTimeout(prev);
  LEFTOVER_RECOMPUTE_T.set(t, setTimeout(() => {
    LEFTOVER_RECOMPUTE_T.delete(t);
    recomputeLeftoverFromDb(t).catch((err) =>
      console.error('[LEFTOVER] recompute failed:', err.message)
    );
  }, 250));
}

async function recomputeLeftoverFromDb(token) {
  const outRows = await leftoverRowsFromQtyAndSold(token);
  await persistLeftoverRows(token, outRows);
}

async function leftoverTokensToUpdate() {
  const set = new Set();
  for (const t of sseClients.keys()) {
    if (t) set.add(String(t));
  }
  try {
    const [rows] = await db.query('SELECT token FROM stockyard_leftover_cache');
    for (const r of rows || []) {
      if (r.token) set.add(String(r.token));
    }
  } catch (_) {}
  return [...set];
}

async function refreshLeftoverFromPortal() {
  await Promise.all([
    syncRegularSandQuantities(),
    syncRandom4pmSandQuantities(),
  ]);
  const tokens = await leftoverTokensToUpdate();
  for (const t of tokens) {
    try {
      await recomputeLeftoverFromDb(t);
    } catch (err) {
      console.error('[LEFTOVER] recompute failed:', t, err.message);
    }
  }
}

async function rebuildStockyardLeftover(token) {
  try {
    await refreshLeftoverFromPortal();
    if (token) await recomputeLeftoverFromDb(token);
    console.log(`[LEFTOVER] ${token || 'all'}: rebuilt from portal`);
  } catch (err) {
    await db.query(
      `INSERT INTO stockyard_leftover_cache (token, status, captured_at_ms)
       VALUES (?, 'error', ?)
       ON DUPLICATE KEY UPDATE status='error', captured_at_ms=VALUES(captured_at_ms)`,
      [token, Date.now()]
    ).catch(() => null);
    sseNotify(token, 'message', { type: 'leftover_fetch', phase: 'done', status: 'error' });
    throw err;
  }
}

async function syncAllSandPortalData() {
  await Promise.all([
    syncRegularSandQuantities(),
    syncSandBazaarQuantities(),
    syncRandom4pmSandQuantities(),
    syncAdditionalSandQuantities(),
    syncInterstateSandQuantities(),
    syncPortalUpdatesScrolling(),
  ]);
  const tokens = await leftoverTokensToUpdate();
  for (const t of tokens) {
    try { await recomputeLeftoverFromDb(t); } catch (err) {
      console.error('[LEFTOVER] after qty sync:', t, err.message);
    }
  }
}

// Initial sync shortly after server startup.
setTimeout(() => {
  syncAllSandPortalData().catch(err =>
    console.error('[BR SAND SYNC] startup error:', err.message)
  );
}, 3000);

// Refresh regularly so Counter qty/updates tabs stay live.
setInterval(() => {
  syncAllSandPortalData().catch(err =>
    console.error('[BR SAND SYNC] interval error:', err.message)
  );
}, 300000);

// Leftover Left: portal qty + today's sold. 60s is enough — qty sync already
// recomputes, and a 15s tick was burning MySQL for every leftover token.
setInterval(() => {
  leftoverTokensToUpdate().then(async (tokens) => {
    for (const t of tokens) {
      try { await recomputeLeftoverFromDb(t); } catch (err) {
        console.error('[LEFTOVER] tick failed:', t, err.message);
      }
    }
  }).catch(err => console.error('[LEFTOVER] tick error:', err.message));
}, 60000);

// ══════════════════════════════════════════════════════════════════════════════
//  WEBSOCKET SERVER  (attached to the same HTTP server/port as Express — no
//  separate port to open in Nginx/security-group; just proxy Upgrade requests
//  for /ws through to this same port, same as the rest of the app)
// ══════════════════════════════════════════════════════════════════════════════
const httpServer = http.createServer(app);

// Nagle batches small writes for up to ~40ms waiting for more data. Every hot
// reply here is tiny (`MASTER`, `LIMITER`, a few bytes of JSON), so that wait
// is pure added latency with nothing to coalesce. `ws` already does this for
// upgraded sockets; plain HTTP never had it.
httpServer.on('connection', (socket) => {
  try { socket.setNoDelay(true); } catch {}
});

const wss = new WebSocketServer({ server: httpServer, path: '/ws' });

wss.on('connection', async (ws, req) => {
  // Everything here MUST be try/caught — this runs outside Express, so a
  // thrown/rejected error (e.g. a transient DB hiccup in tokenIsValid) is an
  // unhandled rejection that would crash the ENTIRE process for ALL users,
  // not just fail this one connection.
  try {
    // Two auth styles are supported on the wire, because not every userscript
    // authenticates the same way:
    //  1) ?token=... in the WS URL itself — validated immediately below.
    //  2) NO token in the URL at all. This is what the real
    //     GK_Login_AutoFill userscript actually does (confirmed by
    //     deobfuscating its own source): it opens a bare wss://.../ws with
    //     no query string, then sends its token as `key` inside the very
    //     first `{type:'subscribe'}` message. Closing the socket the moment
    //     it opens (the old behaviour here) killed it before that message
    //     ever arrived, causing an endless connect→close→reconnect loop and
    //     login IDs never filling in the browser.
    // So: accept the connection either way, and authenticate off whichever
    // arrives first — the URL token, or a `key`/`token` field on the first
    // message — closing only if nothing valid shows up within the grace
    // window below.
    let urlToken = null;
    try { urlToken = new URL(req.url, 'http://internal').searchParams.get('token'); } catch {}

    ws.token = null;
    ws.isAlive = true;
    const remoteIp = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
    ws.clientIp = normalizeClientIp(remoteIp);

    const AUTH_GRACE_MS = 10000;
    let authTimer = setTimeout(() => {
      if (!ws.token) { try { ws.close(4001, 'no auth received'); } catch {} }
    }, AUTH_GRACE_MS);

    async function authenticate(candidateToken) {
      if (ws.token) return true;
      if (!candidateToken) return false;
      let valid = false;
      try { valid = await tokenIsValid(candidateToken); } catch (e) {
        console.error('[WS] token validation error:', e.message);
        valid = false;
      }
      if (!valid) return false;
      ws.token = candidateToken;
      if (authTimer) { clearTimeout(authTimer); authTimer = null; }
      if (!wsClients.has(candidateToken)) wsClients.set(candidateToken, new Set());
      wsClients.get(candidateToken).add(ws);
      return true;
    }

    if (urlToken) {
      const ok = await authenticate(urlToken);
      if (!ok) { try { ws.close(4001, 'invalid or expired token'); } catch {} return; }
      try { ws.send(JSON.stringify({ type: 'connected', ok: true })); } catch {}
    }

    ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', async (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
    const type = msg && msg.type;
    if (!type) return;

    if (!ws.token) {
      const ok = await authenticate(msg.key || msg.token || urlToken);
      if (!ok) {
        try { ws.send(JSON.stringify({ type, ok: false, success: false, message: 'invalid_token' })); } catch {}
        try { ws.close(4001, 'invalid or expired token'); } catch {}
        return;
      }
      try { ws.send(JSON.stringify({ type: 'connected', ok: true })); } catch {}
    }
    const token    = ws.token;
    const bid      = msg.bid || msg.browserId || '';
    const ip       = msg.ip || remoteIp;
    const pcScope  = msg.pcScope || '';
    const reqId    = msg.requestId; // echoed back so request()-style callers can match the reply

    if (msg.shareWaves || msg.SHARE_WAVES || msg.browsersPerId != null || msg.BROWSERS_PER_ID != null) {
      try { await saveShareConfig(token, msg); } catch (_) {}
    }

    try {
      switch (type) {
        // Fire-and-forget registration sent once right after the socket opens
        // (GK_Login_AutoFill's `ac()`). No reply expected/sent.
        case 'subscribe':
        case 'subscribe-race': {
          ws.pcScope = pcScope;
          if (bid) ws.browserId = bid;
          if (msg.mobile) ws.mobile = msg.mobile;
          if (msg.vehicle) ws.vehicle = msg.vehicle;
          // Not awaited — a DB read here would sit in front of the MASTER /
          // LIMITER frame below, and the NLF cut has to stay at 0ms.
          replayOtpSubmitTimersToWs(ws, token, pcScope, bid)
            .catch((e) => console.error('otp-timer replay', e && e.message));
          if (bid && pcScope) {
            try { await pushAssignedSlotToWs(ws, token, pcScope, bid, ip); } catch (e) {
              console.error('null-login assign', e && e.message);
            }
          }
          if (msg.phone) {
            ws.racePhone = String(msg.phone);
            ws.raceBid = bid || ws.raceBid;
            if (bid) {
              try {
                const lab = resolveBrowserLabelFast(token, bid, ip);
                recordIdFill(token, msg.phone, bid, lab, { ip: normalizeClientIp(ip) });
              } catch (eFill) {}
            }
          }
          if (type === 'subscribe-race' && msg.phone) {
            const racePage = msg.page || '';
            if (isLoginSuccessPage(racePage)) {
              const result = await claimRaceLock(token, msg.phone, racePage, bid, normalizeClientIp(ip));
              if (result === 'MASTER') ws.loginSuccessWinner = true;
              else ws.loginSuccessWinner = false;
              ws.send(JSON.stringify({ type: result, phone: msg.phone, bid, page: racePage }));
              if (result === 'MASTER') {
                wsNotify(token, 'race-lock/registered', { phone: msg.phone, bid }, ws);
                await afterRaceLockResult(token, result, msg.phone, racePage, bid, ws, normalizeClientIp(ip));
              }
            } else {
              const successLock = await findLoginSuccessLock(token, msg.phone);
              const lockIp = normalizeClientIp((successLock && successLock.ip) || '');
              const wsIp = normalizeClientIp(ip);
              if (
                successLock && bid && successLock.bid && successLock.bid === bid &&
                (!lockIp || !wsIp || lockIp === wsIp)
              ) {
                ws.loginSuccessWinner = true;
              } else if (successLock) {
                ws.loginSuccessWinner = false;
                sendRaceLimiter(ws, msg.phone, successLock.bid);
              } else {
                ws.loginSuccessWinner = false;
              }
            }
          }
          break;
        }
        case 'ping': {
          ws.send(JSON.stringify({ type: 'pong' }));
          break;
        }
        case 'pong':
        case 'ack':
          break;
        case 'vehicle-otp-portal-result': {
          // Stockyard busy / queue / quantity — halt OTP submit on THAT yard
          // only. Payment does not create a halt. Other yards keep submitting.
          try {
            const vehicle = String(msg.vehicle || '').trim();
            const yard = String(msg.yard || '').trim();
            const text = String(msg.message || msg.errorText || '');
            const inactive = msg.stockyardInactive === true
              || msg.stockyardInactive === 1
              || String(msg.stockyardInactive || '').toLowerCase() === 'true';
            const busyText = /not\s+active|quantity\s+is\s+less|orders?\s+in\s+queue|please\s+try\s+after\s+some\s+time/i.test(text);
            if (vehicle && yard && (inactive || busyText)) {
              await applyVehicleHalt(token, { vehicle, yard, seconds: 120, action: 'queue' }, ws);
            }
          } catch (e) { console.log('[HALT] portal-result error ' + (e && e.message)); }
          break;
        }
        // Real wire protocol used by the actual GK_Login_AutoFill userscript —
        // verified directly from the script's own (deobfuscated) source, NOT
        // the `login-click/...` naming we originally guessed at. Keep both:
        // the namespaced cases below stay for any other GK_* script that may
        // use them, this one is what GK_Login_AutoFill itself speaks.
        case 'resolve-login': {
          if (!bid) {
            console.log('[LOGIN] resolve missing bid token=' + token);
            ws.send(JSON.stringify({ type, requestId: reqId, success: false, message: 'invalid_browserId' }));
            break;
          }
          console.log('[LOGIN] resolve token=' + token
            + ' scope=' + (pcScope || '')
            + ' bid=' + bid
            + ' rr=' + !!msg.roundRobin
            + ' perId=' + (msg.browsersPerId || '')
            + ' wave=' + (msg.shareWave || ''));
          const result = await resolveLoginForBrowser(token, bid, msg.proxyIp || ip, pcScope, msg);
          if (!result || !result.success) {
            console.log('[LOGIN] fail token=' + token + ' bid=' + bid + ' msg=' + (result && result.message));
          } else {
            console.log('[LOGIN] ok token=' + token + ' user=' + (result.username || '') + ' bid=' + bid);
          }
          ws.send(JSON.stringify({ type, requestId: reqId, ...result }));
          if (result && result.success && bid && pcScope) {
            try { await pushAssignedSlotToWs(ws, token, pcScope, bid, ip); } catch {}
          }
          if (result && result.success && bid && result.username) {
            try {
              const lab = resolveBrowserLabelFast(token, bid, ip);
              recordIdFill(token, result.username, bid, lab, { ip: normalizeClientIp(ip) });
              ws.racePhone = String(result.username || '');
              if (bid) ws.browserId = bid;
            } catch (eFill) {}
          }
          break;
        }
        case 'check-login-binding': {
          if (!bid) { ws.send(JSON.stringify({ type, requestId: reqId, success: false, message: 'invalid_browserId' })); break; }
          const scopeFilter = normalizePcScope(pcScope);
          const [existing] = await db.query(
            `SELECT s.pc_scope, s.login_timer, s.vehicle_timer, s.bubble_yard
             FROM browser_login_bindings b
             JOIN ssmms_ids s ON s.id = b.ssmms_id AND s.token = b.token
             WHERE b.token=? AND b.browser_id=?
               AND (? = '' OR s.pc_scope = ?)
             LIMIT 1`, [token, bid, scopeFilter, scopeFilter]
          );
          if (!existing.length) {
            ws.send(JSON.stringify({ type, requestId: reqId, success: false, message: 'invalid_browserId' }));
            break;
          }
          const scope = existing[0].pc_scope || pcScope || '';
          const slotInfo = scope ? await assignNullLoginSlot(token, scope, bid, ip) : null;
          const row = slotInfo && !slotInfo.full ? slotInfo.row : 0;
          let loginClickSlots = slotInfo && slotInfo.loginClickSlots;
          if (!loginClickSlots) {
            const [slotRows] = await db.query(
              'SELECT row_slots FROM login_click_pc_timers WHERE token=? AND pc_scope=? LIMIT 1', [token, scope]
            );
            let rowSlots = slotRows[0]?.row_slots;
            if (!rowSlots) {
              const [defRows] = await db.query(
                'SELECT row_slots FROM login_click_default_timers WHERE token=? LIMIT 1', [token]
              );
              rowSlots = defRows[0]?.row_slots;
            }
            loginClickSlots = pickLoginClickSlot(rowSlots, row);
          }
          ws.send(JSON.stringify({
            type, requestId: reqId, success: true,
            bound: true,
            loginClickSlots: normalizeLoginClickSlots(loginClickSlots),
            ...(await mergedOtpTimers(token, scope, existing[0].login_timer, existing[0].vehicle_timer)),
            districtBubbleYard:   await effectiveBubbleYard(token, existing[0].bubble_yard, scope),
            serial: slotInfo && slotInfo.serial || 0,
            row,
            label: slotInfo && slotInfo.label || '',
          }));
          break;
        }
        case 'login-click/resolve-login': {
          if (!bid) { ws.send(JSON.stringify({ type, ok: false, reason: 'missing_bid' })); break; }
          const result = await resolveLoginForBrowser(token, bid, msg.proxyIp || ip, pcScope, msg);
          ws.send(JSON.stringify({ type, ...result }));
          break;
        }
        case 'login-click/release': {
          if (bid) await db.query('DELETE FROM browser_login_bindings WHERE token=? AND browser_id=?', [token, bid]);
          ws.send(JSON.stringify({ type, ok: true }));
          break;
        }
        case 'login-click/logout': {
          // Coordination-only signal (e.g. "this tab hit the SSMMS logout
          // button") — binding stays sticky so the tab gets the same login
          // back on its next resolve-login. Just relay it to sibling tabs.
          wsNotify(token, 'login-click/logout', { bid, username: msg.username || '' }, ws);
          ws.send(JSON.stringify({ type, ok: true }));
          break;
        }
        case 'race-lock/register-login': {
          const phone = msg.phone;
          if (!phone) { ws.send(JSON.stringify({ type, ok: false, reason: 'missing_phone' })); break; }
          const result = await claimRaceLock(token, phone, msg.page || '', bid, normalizeClientIp(ip));
          const won = result === 'MASTER';
          if (won) {
            ws.racePhone = String(phone);
            ws.raceBid = bid || ws.raceBid;
            if (isLoginSuccessPage(msg.page || '')) ws.loginSuccessWinner = true;
          }
          ws.send(JSON.stringify({ type, ok: true, won, result }));
          if (won) {
            ws.send(JSON.stringify({ type: 'MASTER', phone, bid }));
            wsNotify(token, 'race-lock/registered', { phone, page: msg.page || '', bid }, ws);
            await afterRaceLockResult(token, result, phone, msg.page || '', bid, ws, normalizeClientIp(ip));
          } else if (result === 'BLOCKED') {
            ws.send(JSON.stringify({ type: 'BLOCKED', phone, bid }));
          } else {
            const lock = await findLoginSuccessLock(token, phone);
            sendRaceLimiter(ws, phone, lock && lock.bid);
          }
          break;
        }
        case 'race-permit': {
          const phone = msg.phone;
          if (!phone || !bid) {
            wsSend(ws, { type: 'PERMIT_STOP', phone: phone || '', bid: '', reason: 'missing' });
            break;
          }
          ws.racePhone = String(phone);
          ws.raceBid = bid || ws.raceBid;
          const result = await claimRacePermit(token, phone, bid, normalizeClientIp(ip));
          if (result === 'GO') {
            wsSend(ws, { type: 'GO', phone, bid });
            // Soft-cut only after Login Success for this bid (not on early LOGIN_SEND)
            try {
              const successLock = await findLoginSuccessLock(token, phone);
              if (successLock && successLock.bid === bid) {
                cutOthersOnPermit(token, bid, phone, normalizeClientIp(ip));
              }
            } catch (eCut) {}
          } else if (result === 'WAIT') {
            // Pre-Success — no exclusive permit yet; do not soft-stop OTP
            wsSend(ws, { type: 'WAIT', phone, bid });
          } else if (result === 'BLOCKED') {
            wsSend(ws, { type: 'BLOCKED', phone, bid });
          } else if (result === 'LIMITER') {
            // Login Success already on dashboard — hard-cut this browser now.
            const lock = await findLoginSuccessLock(token, phone);
            sendRaceLimiter(ws, phone, (lock && lock.bid) || '', 'LOGIN_SUCCESS');
          } else {
            const lock = await findLoginSuccessLock(token, phone);
            wsSend(ws, {
              type: 'PERMIT_STOP',
              phone,
              bid: (lock && lock.bid) || '',
              reason: 'permit',
            });
          }
          break;
        }
        // Wire name used by BR_New_Login_Found (type: 'race-lock')
        case 'race-lock': {
          const phone = msg.phone;
          if (!phone) { ws.send(JSON.stringify({ type: 'LIMITER' })); break; }
          const result = await claimRaceLock(token, phone, msg.page || '', bid, normalizeClientIp(ip));
          if (result === 'MASTER') {
            ws.racePhone = String(phone);
            ws.raceBid = bid || ws.raceBid;
            if (isLoginSuccessPage(msg.page || '')) ws.loginSuccessWinner = true;
          }
          if (result === 'MASTER') {
            ws.send(JSON.stringify({
              type: 'MASTER',
              phone,
              bid,
              page: msg.page || '',
            }));
            wsNotify(token, 'race-lock/registered', { phone, page: msg.page || '', bid }, ws);
            await afterRaceLockResult(token, result, phone, msg.page || '', bid, ws, normalizeClientIp(ip));
          } else if (result === 'BLOCKED') {
            ws.send(JSON.stringify({ type: 'BLOCKED', phone, bid }));
          } else {
            const lock = await findLoginSuccessLock(token, phone);
            sendRaceLimiter(ws, phone, lock && lock.bid);
          }
          break;
        }
        case 'race-lock/release': {
          const phone = msg.phone;
          if (phone) {
            const [held] = await db.query(
              'SELECT page FROM race_locks WHERE token=? AND phone=? LIMIT 1',
              [token, phone]
            ).catch(() => [[]]);
            if (held.length && isLoginSuccessPage(racePageLabel(held[0].page))) {
              ws.send(JSON.stringify({ type, ok: false, held: true, reason: 'login_success' }));
              break;
            }
            await db.query('DELETE FROM race_locks WHERE token=? AND phone=?', [token, phone]);
          }
          ws.send(JSON.stringify({ type, ok: true }));
          if (phone) {
            wsNotify(token, 'race-lock/released', { phone }, ws);
            dashRefresh(token, 'race_unlock', { phone });
          }
          break;
        }
        case 'yard-sync/register': {
          const entry = { bid, yard: msg.yard || '', vehicle: msg.vehicle || '', meta: msg.meta || null, ts: Date.now() };
          pushYardSync(token, entry);
          ws.send(JSON.stringify({ type, ok: true }));
          wsNotify(token, 'yard-sync/update', entry, ws);
          break;
        }
        case 'yard-sync/pending': {
          ws.send(JSON.stringify({ type, ok: true, items: getYardSyncPending(token) }));
          break;
        }
        case 'counter/get-mapping':
        case 'get-mapping': {
          const mapping = await dailyMapForToken(token);
          ws.send(JSON.stringify({ type: 'counter/get-mapping', ok: true, success: true, mapping, requestId: reqId }));
          break;
        }
        case 'counter/get-yard':
        case 'get-yard': {
          const y = String(msg.yard || '').trim();
          const payload = await resolveGetYard(token, y);
          ws.send(JSON.stringify({
            type: 'counter/get-yard',
            ok: true,
            requestId: reqId,
            ...payload,
          }));
          break;
        }
        default:
          ws.send(JSON.stringify({ type, ok: false, reason: 'unknown_type' }));
      }
    } catch (e) {
      console.error('[WS]', type, e && e.message, e && e.stack);
      try {
        ws.send(JSON.stringify({
          type,
          requestId: reqId,
          ok: false,
          success: false,
          message: 'server_error',
          reason: (e && e.message) || 'server_error',
        }));
      } catch (_) {}
    }
  });

    ws.on('close', () => {
      if (authTimer) { clearTimeout(authTimer); authTimer = null; }
      const tok = ws.token;
      const phone = ws.racePhone;
      const bid = ws.raceBid || ws.browserId || '';
      if (tok && phone) {
        releaseRaceLockForConnection(tok, phone, bid).catch(e => {
          console.error('[WS] race-lock auto-release error:', e.message);
        });
      }
      const set = tok && wsClients.get(tok);
      if (set) { set.delete(ws); if (!set.size) wsClients.delete(tok); }
    });
  } catch (e) {
    console.error('[WS] connection setup error:', e.message);
    try { ws.close(1011, 'server error'); } catch {}
  }
});

// Drop dead sockets (client crashed/network dropped without a close frame)
setInterval(() => {
  wss.clients.forEach(ws => {
    if (ws.isAlive === false) { try { ws.terminate(); } catch {} return; }
    ws.isAlive = false;
    try { ws.ping(); } catch {}
  });
}, 30000);

setInterval(() => { expireShareWaves().catch(() => {}); }, 10000);

httpServer.listen(PORT, async () => {
  // One phone lock per customer token — required for INSERT race → LIMITER.
  try {
    await db.query(
      'ALTER TABLE race_locks ADD UNIQUE KEY uq_token_phone (token, phone)'
    );
    console.log('[DB] race_locks unique (token,phone) ensured');
  } catch (e) {
    // ER_DUP_KEYNAME / already exists — fine
  }
  try {
    const [homeRows] = await db.query(
      "DELETE FROM race_locks WHERE page LIKE 'HOME%'"
    );
    if (homeRows && homeRows.affectedRows) {
      console.log('[DB] removed', homeRows.affectedRows, 'HOME placeholder race locks');
    }
  } catch (e2) {}
  await ensureYardTables();
  await expireShareWaves();
  await loadAddressLiveCache();
  console.log(`BR OTP Backend running on :${PORT} (HTTP + WebSocket /ws)`);
  console.log('[LOGIN-SHARE] timers follow AutoFill SHARE_WAVES per token (default '
    + DEFAULT_LOGIN_SHARE_WAVES.map((w) => w.start + '-' + w.clear).join(',') + ')');
});
module.exports = app;
