// MoX 官网服务器侧边缘网关（等价迁移 Cloudflare Pages Functions）
// 纯 Node.js 内置模块实现，零 npm 依赖，Node 18+ 可运行。
// 覆盖：_middleware / [[path]] / api-proxy / contact / submit/* / api/afdian-probe / turnstile
// 部署位置：/www/wwwroot/mox-edge/server.mjs，静态根目录：/www/wwwroot/mox-site
// 监听：127.0.0.1:3789（由 Nginx 反向代理全部请求）

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

const ROOT = process.env.MOX_SITE_ROOT || '/www/wwwroot/mox-site';
const PORT = Number(process.env.MOX_EDGE_PORT || 3789);
const HOST = process.env.MOX_EDGE_HOST || '127.0.0.1';
const CONFIG_FILE = process.env.MOX_EDGE_ENV || path.join(path.dirname(fileURLToPath(import.meta.url)), '.env');

// ── 环境变量（与 CF Pages secrets 对齐，fail-closed）────────────────────
function loadEnv() {
  const env = { ...process.env };
  try {
    for (const line of fs.readFileSync(CONFIG_FILE, 'utf8').split(/\r?\n/)) {
      const s = line.trim();
      if (!s || s.startsWith('#')) continue;
      const i = s.indexOf('=');
      if (i < 0) continue;
      const k = s.slice(0, i).trim();
      let v = s.slice(i + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
      if (!(k in process.env)) env[k] = v;
    }
  } catch { /* 缺省配置不阻断启动 */ }
  return env;
}
const ENV = loadEnv();

// ── 私有运维与身份配置（全部来自本地 .env，不进公开仓库）─────────────────
const STATUS_TOKEN = ENV.MOX_STATUS_TOKEN || '';
const ADMIN_EMAIL = String(ENV.MOX_ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = ENV.MOX_ADMIN_PASSWORD || '';
const GRANT_PUBKEY_PEM = ENV.MOX_GRANT_PUBKEY || ''; // Ed25519 SPKI PEM（base64 单行亦可）
const ACCOUNT_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), '.local-accounts.json');

// ── Redis 可选加速层（纯 RESP/TCP，零 npm 依赖；不可用时自动回退内存）──────
const REDIS_HOST = ENV.MOX_REDIS_HOST || '127.0.0.1';
const REDIS_PORT = Number(ENV.MOX_REDIS_PORT || 6379);
const REDIS_PASS = ENV.MOX_REDIS_PASS || '';
const REDIS_TIMEOUT = 1200;
const STARTED_AT = Date.now();
let redisConn = null;
let redisState = { ok: false, lastErr: 'not_checked', checkedAt: 0 };

function encodeResp(...args) {
  let out = `*${args.length}\r\n`;
  for (const a of args) {
    const s = String(a);
    out += `$${Buffer.byteLength(s)}\r\n${s}\r\n`;
  }
  return out;
}
function parseResp(buf) {
  if (!buf.length) return null;
  const nl = buf.indexOf('\r\n');
  if (nl < 0) return null;
  const type = String.fromCharCode(buf[0]);
  const line = buf.subarray(1, nl).toString('utf8');
  const rest = buf.subarray(nl + 2);
  if (type === '+' || type === '-') return { error: type === '-', value: line, rest };
  if (type === ':') return { error: false, value: Number(line), rest };
  if (type === '$') {
    const n = Number(line);
    if (n < 0) return { error: false, value: null, rest };
    if (rest.length < n + 2) return null;
    return { error: false, value: rest.subarray(0, n).toString('utf8'), rest: rest.subarray(n + 2) };
  }
  return { error: true, value: 'unsupported_resp_type_' + type, rest };
}
function redisCmd(...args) {
  return new Promise((resolve, reject) => {
    const fresh = !redisConn || redisConn.destroyed;
    const sock = fresh ? net.createConnection({ host: REDIS_HOST, port: REDIS_PORT }) : redisConn;
    if (fresh) redisConn = sock;
    let buf = Buffer.alloc(0);
    let replies = 0;
    let settled = false;
    const needAuth = fresh && REDIS_PASS;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.removeListener('data', onData);
      sock.removeListener('error', onErr);
      sock.removeListener('close', onClose);
      if (err) { if (redisConn === sock) { redisConn = null; sock.destroy(); } reject(err); }
      else resolve(val);
    };
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        const r = parseResp(buf);
        if (!r) return;
        buf = r.rest;
        replies += 1;
        if (r.error) return finish(new Error('redis_err:' + r.value));
        if (needAuth && replies === 1) continue; // AUTH 的 +OK
        return finish(null, r.value);
      }
    };
    const onErr = (e) => finish(e);
    const onClose = () => finish(new Error('redis_closed'));
    const timer = setTimeout(() => finish(new Error('redis_timeout')), REDIS_TIMEOUT);
    sock.on('data', onData);
    sock.on('error', onErr);
    sock.on('close', onClose);
    const send = () => sock.write((needAuth ? encodeResp('AUTH', REDIS_PASS) : '') + encodeResp(...args));
    if (fresh) sock.once('connect', send);
    else send();
  });
}
async function redisGetJson(key) {
  try {
    const s = await redisCmd('GET', key);
    redisState = { ok: true, lastErr: '', checkedAt: Date.now() };
    return s ? JSON.parse(s) : null;
  } catch (e) {
    redisState = { ok: false, lastErr: String(e.message || e), checkedAt: Date.now() };
    return null;
  }
}
async function redisSetJson(key, val, ttl) {
  try {
    await redisCmd('SET', key, JSON.stringify(val), 'EX', String(ttl));
    redisState = { ok: true, lastErr: '', checkedAt: Date.now() };
    return true;
  } catch (e) {
    redisState = { ok: false, lastErr: String(e.message || e), checkedAt: Date.now() };
    return false;
  }
}

// ── 常量（与 _middleware.js 保持一致）────────────────────────────────────
const GH_PREFIX = 'https://github.com/codecloud-dev/';
const GE_PREFIX = 'https://gitee.com/codecloud-dev/';
const LANG_COOKIE = 'mox_lang';
const LANG_COOKIE_AGE = 31536000;
const ZH_REGIONS = new Set(['CN', 'HK', 'MO', 'TW', 'SG']);
const PAIRED_STEMS = new Set([
  '/', '/404', '/changelog', '/docs', '/downloads', '/experience',
  '/go', '/me-center', '/prototype', '/status', '/security', '/report', '/webgpu/dev',
]);
const STATIC_EXT = /\.(?:js|mjs|cjs|css|json|xml|txt|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|eot|otf|map|webmanifest|wasm|mp4|webm|ogg|mp3|pdf|zip)$/i;
const STATIC_EXT_SET = new Set([
  'html', 'htm', 'css', 'js', 'mjs', 'cjs', 'svg', 'png', 'jpg', 'jpeg', 'gif',
  'webp', 'avif', 'ico', 'json', 'map', 'txt', 'webmanifest', 'xml',
  'woff', 'woff2', 'ttf', 'eot', 'otf', 'pdf', 'webm', 'mp4', 'ogg', 'mp3',
]);
const MIME = {
  '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8', '.cjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.gif': 'image/gif', '.webp': 'image/webp', '.avif': 'image/avif',
  '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8', '.webmanifest': 'application/manifest+json',
  '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf',
  '.pdf': 'application/pdf', '.wasm': 'application/wasm',
  '.mp4': 'video/mp4', '.webm': 'video/webm', '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg',
};
const SECURITY_HEADERS = {
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), interest-cohort=()',
  'cross-origin-opener-policy': 'same-origin',
  'content-security-policy': 'frame-ancestors \'none\'',
};
const UPSTREAM = 'https://mox-id.moxsh.app';
const LEGACY_UPSTREAM = 'https://mox-id.3042980037.workers.dev';
const ALLOWED_ORIGINS = new Set([
  'https://moxsh.app', 'https://www.moxsh.app',
  'https://mox-site.pages.dev', 'https://codecloud-dev.github.io',
]);
const CRAWLER_UA = /(?:googlebot|bingbot|baiduspider|yandexbot|duckduckbot|slurp|sogou|360spider|applebot|facebookexternalhit|twitterbot|linkedinbot|whatsapp|telegrambot|discordbot|gptbot|claude(?:-web|bot)|perplexitybot|ccbot|semrushbot|ahrefsbot|mj12bot|petalbot|bytespider|spider|crawler|\bbot\b)/i;
const POW_WINDOW_MS = 120000;
const POW_DIFFICULTY = 3;
const POW_PUBLIC_SALT = 'mox-contact-pow-v1';
const AI_UPSTREAM = ENV.MOX_AI_ORIGIN || 'http://127.0.0.1:11434';
const AI_MODEL = ENV.MOX_AI_MODEL || 'mox-qwen05';
const AI_MAX_MESSAGE = 4;
// 每日免费额度：普通登录用户 20 次/天，管理员/运维 200 次/天；签到可追加。
const AI_DAILY_FREE = Number(ENV.MOX_AI_DAILY_FREE || 20);
const AI_DAILY_ADMIN = Number(ENV.MOX_AI_DAILY_ADMIN || 200);
const AI_MINUTE_LIMIT = Number(ENV.MOX_AI_MINUTE_LIMIT || 6);
const PASTE_TTL_MAX = 86400 * 7;
const PASTE_SECRET = ENV.MOX_PASTE_SECRET || challengeSecret();
const EDGE_WINDOW_MS = 60000;
const EDGE_MAX_MESSAGE = 8;
const EDGE_MAX_REPORT = 5;
const EDGE_MAX_PROGRESS = 30;

// ── 工具函数 ─────────────────────────────────────────────────────────────
// 登录上游候选：CF Pages 作为鉴权桥（mox-id.moxsh.app 自定义域未解析时仍可经
// mox-site.pages.dev/me → CF Functions 反代到真实 mox-id worker），与 CF 互补。
function upstreamCandidates() {
  return [...new Set([
    ENV.MOX_LOGIN_BRIDGE || 'https://mox-site.pages.dev',
    ENV.MOX_ID_ORIGIN || '', UPSTREAM,
    'https://mox-id.codecloud.workers.dev', LEGACY_UPSTREAM,
  ].filter(Boolean))];
}
function resolveCorsOrigin(origin) {
  if (!origin) return null;
  if (ALLOWED_ORIGINS.has(origin)) return origin;
  if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return origin;
  // 服务器自身域名/IP 同源
  try {
    const h = new URL(origin).hostname;
    if (h === ENV.MOX_SERVER_HOST) return origin;
  } catch { /* ignore */ }
  return null;
}
function corsHeaders(origin) {
  const allowed = resolveCorsOrigin(origin);
  const h = {
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'authorization, content-type',
    'access-control-max-age': '86400',
  };
  if (allowed) {
    h['access-control-allow-origin'] = allowed;
    h['access-control-allow-credentials'] = 'true';
  }
  return h;
}
function applySecurityHeaders(headers) {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return headers;
}
function readCookie(cookieHeader, name, allowed) {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) {
      const v = part.slice(i + 1).trim();
      return allowed.includes(v) ? v : null;
    }
  }
  return null;
}
function readRoutePref(h) { return readCookie(h, 'mox_route', ['github', 'gitee']); }
function clientIp(req) {
  const fwd = (req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return (req.headers['cf-connecting-ip'] || fwd || req.socket.remoteAddress || 'unknown').replace(/^::ffff:/, '');
}
function isCrawler(req) { return CRAWLER_UA.test(req.headers['user-agent'] || ''); }
function isBypass(pathname) {
  if (pathname.startsWith('/api/') || pathname.startsWith('/.well-known/')) return true;
  if (pathname === '/region.js' || pathname === '/turnstile.js' || pathname === '/_headers') return true;
  return STATIC_EXT.test(pathname);
}
function toGitee(url) {
  return url.startsWith(GH_PREFIX) ? GE_PREFIX + url.slice(GH_PREFIX.length) : null;
}
function decideLang(req, url, country) {
  const q = url.searchParams.get('lang');
  if (q === 'en' || q === 'zh') return { lang: q, src: 'url' };
  const ck = readCookie(req.headers.cookie, LANG_COOKIE, ['en', 'zh']);
  if (ck) return { lang: ck, src: 'user' };
  if (country && ZH_REGIONS.has(country)) return { lang: 'zh', src: 'ip' };
  const al = (req.headers['accept-language'] || '').toLowerCase();
  const zhHit = /(?:^|,)\s*zh(?:[-_]|$)/.test(al) && !/(?:^|,)\s*zh[^,;]*;\s*q=0(?:\.0+)?(?:\s*[,;]|$)/.test(al);
  if (zhHit) return { lang: 'zh', src: 'browser' };
  if (country || al) return { lang: 'en', src: country ? 'ip' : 'browser' };
  return { lang: 'zh', src: 'default' };
}
function langPair(pathname) {
  let p = pathname;
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  if (/\.html?$/i.test(p)) p = p.replace(/\.html?$/i, '');
  const isEn = /\.en$/i.test(p);
  let stem = isEn ? p.replace(/\.en$/i, '') : p;
  if (stem === '/index') stem = '/';
  if (!PAIRED_STEMS.has(stem)) return null;
  return { cur: isEn ? 'en' : 'zh', zh: stem === '/' ? '/' : stem, en: stem === '/' ? '/index.en' : stem + '.en' };
}
function json(status, data, extra = {}) {
  return {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
    body: Buffer.from(JSON.stringify(data)),
  };
}
function resp(status, body, headers = {}) {
  return { status, headers, body: Buffer.isBuffer(body) ? body : Buffer.from(body) };
}
function isStaticAsset(pathname) {
  if (pathname === '/' || pathname.endsWith('/')) return true;
  const last = pathname.split('/').pop();
  if (!last.includes('.')) return false;
  return STATIC_EXT_SET.has(last.split('.').pop().toLowerCase());
}
function safeResolve(p) {
  const decoded = decodeURIComponent(p);
  const full = path.resolve(ROOT, '.' + decoded);
  if (full !== ROOT && !full.startsWith(ROOT + path.sep)) return null;
  return full;
}
async function readStatic(pathname) {
  let rel = pathname;
  if (rel.endsWith('/')) rel += 'index.html';
  let full = safeResolve(rel);
  if (!full) return null;
  try {
    let st = await fsp.stat(full);
    if (st.isDirectory()) {
      full = path.join(full, 'index.html');
      st = await fsp.stat(full);
    }
    if (!st.isFile()) return null;
    const body = await fsp.readFile(full);
    return { body, ct: MIME[path.extname(full).toLowerCase()] || 'application/octet-stream' };
  } catch { return null; }
}

// ── 上游反代（等价 api-proxy.js / [[path]].js）───────────────────────────
async function proxyUpstream(method, pathname, search, req, bodyBuf) {
  const hdr = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (['host', 'connection', 'content-length', 'transfer-encoding'].includes(k.toLowerCase())) continue;
    hdr[k] = v;
  }
  hdr['x-forwarded-host'] = req.headers.host || '';
  hdr['x-forwarded-for'] = clientIp(req);
  let lastErr;
  for (const base of upstreamCandidates()) {
    const target = base + pathname + search;
    try {
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), 12000);
      const init = { method, headers: hdr, redirect: 'manual', signal: ac.signal };
      if (method !== 'GET' && method !== 'HEAD' && bodyBuf && bodyBuf.length) init.body = bodyBuf;
      const up = await fetch(target, init);
      clearTimeout(timer);
      if ([521, 522, 523, 524, 530].includes(up.status)) {
        lastErr = new Error('upstream origin error ' + up.status + ' @ ' + base);
        continue;
      }
      const outHeaders = {};
      up.headers.forEach((v, k) => {
        if (k.toLowerCase() !== 'set-cookie') outHeaders[k] = v;
      });
      const setCookies = typeof up.headers.getSetCookie === 'function' ? up.headers.getSetCookie() : [];
      if (setCookies.length) outHeaders['set-cookie'] = setCookies;
      outHeaders['x-content-type-options'] = 'nosniff';
      delete outHeaders['x-frame-options'];
      for (const [k, v] of Object.entries(corsHeaders(req.headers.origin))) {
        if (!(k in outHeaders)) outHeaders[k] = v;
      }
      return { status: up.status, headers: outHeaders, body: Buffer.from(await up.arrayBuffer()) };
    } catch (e) { lastErr = e; }
  }
  return json(502, { error: 'auth_proxy_unavailable', path: pathname, detail: String(lastErr) },
    corsHeaders(req.headers.origin));
}

// ── 人机验证（等价 contact.js verifyHuman + PoW）─────────────────────────
function hmacHex(secret, msg) {
  return crypto.createHmac('sha256', secret).update(msg).digest('hex');
}
function powDigest(nonce, counter) {
  return crypto.createHash('sha256').update(nonce + ':' + counter).digest('hex');
}
function challengeSecret() {
  return ENV.CONTACT_CHALLENGE_SECRET || ENV.TURNSTILE_SECRET || ENV.CONTACT_MAIL || POW_PUBLIC_SALT;
}
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  const ba = Buffer.from(a), bb = Buffer.from(b);
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
async function verifyHuman(req, body) {
  const token = body.token || body['cf-turnstile-response'];
  if (token) {
    const secret = ENV.TURNSTILE_SECRET;
    if (!secret) return 'captcha_not_configured';
    try {
      const v = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ secret, response: String(token), remoteip: clientIp(req) }).toString(),
        signal: AbortSignal.timeout(6000),
      });
      const vr = await v.json();
      return vr.success ? null : 'captcha_failed';
    } catch { return 'captcha_failed'; }
  }
  const p = body.pow;
  if (p) {
    const secret = challengeSecret();
    if (!secret) return 'challenge_unavailable';
    const { nonce, ts, sig, counter } = p || {};
    if (typeof nonce !== 'string' || typeof sig !== 'string' ||
        !Number.isFinite(Number(ts)) || !Number.isInteger(Number(counter)) ||
        Number(counter) < 0 || Number(counter) > 5000000) return 'pow_failed';
    if (Math.abs(Date.now() - Number(ts)) > POW_WINDOW_MS) return 'pow_expired';
    const expected = hmacHex(secret, `${nonce}.${ts}.${clientIp(req)}`);
    if (!safeEqual(sig, expected)) return 'pow_failed';
    if (!powDigest(nonce, Number(counter)).startsWith('0'.repeat(POW_DIFFICULTY))) return 'pow_failed';
    return null;
  }
  return 'missing_captcha';
}
// ── 邮箱账号、验证码与会话（Redis 主存，本地私有文件回退）─────────────────
const memoryAccounts = new Map();
const memorySessions = new Map();
const memoryMailCodes = new Map();
const memoryGrants = new Map();
const SESSION_TTL = 86400 * 30;

function loadLocalAccounts() {
  try { const j = JSON.parse(fs.readFileSync(ACCOUNT_FILE, 'utf8')); return j && typeof j === 'object' ? j : {}; }
  catch { return {}; }
}
function saveLocalAccounts(obj) {
  try { fs.writeFileSync(ACCOUNT_FILE, JSON.stringify(obj, null, 2), { mode: 0o600 }); return true; }
  catch { return false; }
}
function derivePassword(pw, saltB64) {
  const salt = saltB64 ? Buffer.from(saltB64, 'base64') : crypto.randomBytes(16);
  const iterations = 200000;
  const hash = crypto.pbkdf2Sync(String(pw), salt, iterations, 32, 'sha256').toString('base64');
  return { salt: salt.toString('base64'), hash, iterations };
}
function verifyAccountPassword(acc, pw) {
  if (!acc || typeof acc.hash !== 'string' || typeof acc.salt !== 'string') return false;
  try {
    const got = crypto.pbkdf2Sync(String(pw), Buffer.from(acc.salt, 'base64'), Number(acc.iterations || 200000), 32, 'sha256');
    const want = Buffer.from(acc.hash, 'base64');
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  } catch { return false; }
}
async function getAccount(email) {
  const k = 'mox:acct:' + email;
  try { const s = await redisCmd('GET', k); if (s) return JSON.parse(s); } catch {}
  if (memoryAccounts.has(k)) return memoryAccounts.get(k);
  return loadLocalAccounts()[email] || null;
}
async function putAccount(email, acc) {
  const k = 'mox:acct:' + email;
  memoryAccounts.set(k, acc);
  try { await redisCmd('SET', k, JSON.stringify(acc)); } catch {}
  const local = loadLocalAccounts(); local[email] = acc;
  saveLocalAccounts(local);
}
async function ensureAdminAccount() {
  if (!ADMIN_EMAIL || !ADMIN_PASSWORD) return;
  const existing = await getAccount(ADMIN_EMAIL);
  if (existing && existing.role === 'admin' && verifyAccountPassword(existing, ADMIN_PASSWORD)) return;
  const { salt, hash, iterations } = derivePassword(ADMIN_PASSWORD);
  await putAccount(ADMIN_EMAIL, {
    email: ADMIN_EMAIL, salt, hash, iterations,
    role: 'admin', name: 'MoX 管理员', createdAt: Date.now(),
  });
}
async function createSession(email, role) {
  const token = crypto.randomBytes(32).toString('hex');
  const rec = { email, role, name: role === 'admin' ? 'MoX 管理员' : email.split('@')[0], createdAt: Date.now() };
  memorySessions.set(token, rec);
  try { await redisCmd('SET', 'mox:sess:' + token, JSON.stringify(rec), 'EX', String(SESSION_TTL)); } catch {}
  return token;
}
async function getSession(token) {
  if (!token || typeof token !== 'string' || token.length > 128) return null;
  const k = 'mox:sess:' + token;
  try { const s = await redisCmd('GET', k); if (s) return JSON.parse(s); } catch {}
  return memorySessions.get(token) || null;
}
async function destroySession(token) {
  memorySessions.delete(token);
  try { await redisCmd('DEL', 'mox:sess:' + token); } catch {}
}

// 最小 SMTP over TLS（465）发信，零 npm 依赖；凭据只从本地 .env 读取
function smtpSendMail(to, subject, text) {
  return new Promise((resolve, reject) => {
    const host = ENV.SMTP_HOST, port = Number(ENV.SMTP_PORT || 465);
    const user = ENV.SMTP_USER, pass = ENV.SMTP_PASS, from = ENV.SMTP_FROM || user;
    if (!host || !user || !pass) return reject(new Error('smtp_not_configured'));
    const sock = tls.connect({ host, port, servername: host });
    const CRLF = '\r\n';
    let stage = 'greeting', buf = '', settled = false;
    const timer = setTimeout(() => done(new Error('smtp_timeout')), 15000);
    const done = (err) => {
      if (settled) return; settled = true; clearTimeout(timer);
      try { sock.destroy(); } catch {}
      err ? reject(err) : resolve();
    };
    const send = (line) => sock.write(line + CRLF);
    const body = [
      'From: ' + from, 'To: ' + to, 'Subject: ' + String(subject).replace(/[\r\n]/g, ''),
      'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', '', text, '.',
    ].join(CRLF);
    sock.on('error', done);
    sock.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let idx;
      while (!settled && (idx = buf.indexOf(CRLF)) >= 0) {
        const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
        if (stage === 'greeting') {
          if (!line.startsWith('220')) return done(new Error('smtp_greeting_failed'));
          stage = 'ehlo'; send('EHLO mox-edge');
        } else if (stage === 'ehlo') {
          // EHLO 多行能力列表：只有最后一行是 "250 "（无连字符）才结束
          if (!line.startsWith('250')) return done(new Error('smtp_ehlo_failed'));
          if (line.startsWith('250-')) continue;
          stage = 'mail_from';
          send('AUTH PLAIN ' + Buffer.from('\0' + user + '\0' + pass).toString('base64'));
        } else if (stage === 'mail_from') {
          if (!line.startsWith('235')) return done(new Error('smtp_auth_failed'));
          stage = 'rcpt_to'; send('MAIL FROM:<' + from + '>');
        } else if (stage === 'rcpt_to') {
          if (!line.startsWith('250')) return done(new Error('smtp_mail_from_failed'));
          stage = 'data_cmd'; send('RCPT TO:<' + to + '>');
        } else if (stage === 'data_cmd') {
          if (!line.startsWith('250')) return done(new Error('smtp_rcpt_failed'));
          stage = 'sending'; send('DATA');
        } else if (stage === 'sending') {
          if (!line.startsWith('354')) return done(new Error('smtp_data_failed'));
          stage = 'quit'; send(body);
        } else if (stage === 'quit') {
          if (!line.startsWith('250')) return done(new Error('smtp_send_failed'));
          send('QUIT'); done(null); return;
        }
      }
    });
  });
}

function mailCodeKey(email, purpose) { return `mox:mailcode:${purpose}:${email}`; }
async function readMailCode(key) {
  try { const s = await redisCmd('GET', key); if (s) return JSON.parse(s); } catch {}
  return memoryMailCodes.get(key) || null;
}
async function writeMailCode(key, rec, ttl = 600) {
  memoryMailCodes.set(key, rec);
  try { await redisCmd('SET', key, JSON.stringify(rec), 'EX', String(ttl)); } catch {}
}
async function issueMailCode(email, purpose) {
  const key = mailCodeKey(email, purpose);
  const old = await readMailCode(key);
  const now = Date.now();
  if (old && now < (old.cooldownUntil || 0)) return { ok: false, cooldownSec: Math.ceil((old.cooldownUntil - now) / 1000) };
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const rec = {
    hash: crypto.createHash('sha256').update(code).digest('hex'),
    expiresAt: now + 5 * 60 * 1000, attempts: 0, cooldownUntil: now + 60 * 1000,
  };
  await writeMailCode(key, rec);
  await smtpSendMail(email, 'MoX 邮箱验证码', `你的 MoX ${purpose === 'register' ? '注册' : '登录'}验证码：${code}\n5 分钟内有效，一次性使用。若非本人操作请忽略。`);
  return { ok: true };
}
async function verifyMailCode(email, purpose, code) {
  const key = mailCodeKey(email, purpose);
  const rec = await readMailCode(key);
  const now = Date.now();
  if (!rec || rec.expiresAt < now || rec.attempts >= 5) return false;
  const got = crypto.createHash('sha256').update(String(code || '').trim()).digest('hex');
  if (!safeEqual(got, rec.hash)) {
    rec.attempts++;
    await writeMailCode(key, rec, Math.max(1, Math.ceil((rec.expiresAt - now) / 1000)));
    return false;
  }
  memoryMailCodes.delete(key);
  try { await redisCmd('DEL', key); } catch {}
  return true;
}

// ── 授权闭环：订单号 + Ed25519 签名收据 + 幂等键 ──────────────────────────
let grantPublicKey = null;
function getGrantPublicKey() {
  if (grantPublicKey) return grantPublicKey;
  if (!GRANT_PUBKEY_PEM) return null;
  try {
    const pem = GRANT_PUBKEY_PEM.includes('-----BEGIN') ? GRANT_PUBKEY_PEM :
      '-----BEGIN PUBLIC KEY-----\n' + GRANT_PUBKEY_PEM.match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
    grantPublicKey = crypto.createPublicKey(pem);
    return grantPublicKey;
  } catch { return null; }
}

// 登录态解析：与官网 app.js 的 Authorization: Bearer <mox_token> / HttpOnly Cookie 同源。
// 返回 user 对象与 admin_path（仅 /me 下发），供 AI 每日额度与运维接口使用。
async function fetchMe(req) {
  // 本地邮箱会话优先（Bearer token 或 Cookie mox_sid），不依赖第三方登录
  const auth = String(req.headers.authorization || '');
  const bearer = auth.replace(/^Bearer\s+/i, '').trim();
  const cookieSid = String(req.headers.cookie || '').match(/(?:^|;\s*)mox_sid=([^;]+)/)?.[1] || '';
  const local = await getSession(bearer || cookieSid);
  if (local) {
    return {
      authed: true,
      user: { id: local.email, email: local.email, name: local.name, role: local.role, is_admin: local.role === 'admin' },
      adminPath: local.role === 'admin' ? '/console' : '',
    };
  }
  const h = {};
  if (req.headers.authorization) h.authorization = req.headers.authorization;
  if (req.headers.cookie) h.cookie = req.headers.cookie;
  for (const base of upstreamCandidates()) {
    try {
      const me = await fetch(base + '/me', { headers: h, signal: AbortSignal.timeout(6000) });
      if (me.status !== 200) continue;
      const ct = me.headers.get('content-type') || '';
      if (!ct.includes('json')) return { authed: true, user: {}, adminPath: '' };
      const j = await me.json();
      return { authed: true, user: j.user || j, adminPath: j.admin_path || '' };
    } catch { /* 试下一个候选 */ }
  }
  return { authed: false, user: null, adminPath: '' };
}
async function fetchMeAuthed(req) { return (await fetchMe(req)).authed; }

function userKey(u) {
  const id = u && (u.id || u.uid || u.user_id || u.login || u.name || u.email);
  return String(id || '').replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 80);
}
function isOpsUser(me) {
  if (!me || !me.authed || !me.user) return false;
  const u = me.user;
  return !!me.adminPath || u.role === 'admin' || u.is_admin === true || u.admin === true ||
    (ADMIN_EMAIL && String(u.email || '').toLowerCase() === ADMIN_EMAIL);
}

// ── 每日免费额度（Redis 原子计数，宕机自动回退内存）──────────────────────
const memoryQuota = new Map();
function utcDay() { return new Date().toISOString().slice(0, 10); }
function quotaKey(uid, day) { return `mox:ai:day:${uid}:${day}`; }
function bonusKey(uid) { return `mox:ai:bonus:${uid}`; }
function resetAtIso() {
  const d = new Date();
  d.setUTCHours(24, 0, 0, 0);
  return d.toISOString();
}
async function getBonus(uid) {
  try { return Math.max(0, Number(await redisCmd('GET', bonusKey(uid))) || 0); }
  catch { return Math.max(0, Number(memoryQuota.get(bonusKey(uid)) || 0)); }
}
async function getQuota(uid, ops) {
  const day = utcDay();
  const key = quotaKey(uid, day);
  const base = ops ? AI_DAILY_ADMIN : AI_DAILY_FREE;
  const bonus = ops ? 0 : await getBonus(uid);
  let used = 0;
  try { used = Number(await redisCmd('GET', key)) || 0; }
  catch { used = Number(memoryQuota.get(key) || 0); }
  const limit = base + bonus;
  return { limit, base, bonus, used, remaining: Math.max(0, limit - used), day, resetAt: resetAtIso(), key, store: 'redis' };
}
// 预扣：请求上游前原子占位，超限立即回滚；失败由 rollbackQuota 归还。
async function reserveQuota(q) {
  let n;
  try {
    n = Number(await redisCmd('INCR', q.key));
    if (n === 1) await redisCmd('EXPIRE', q.key, String(86400 * 2)).catch(() => {});
    q.store = 'redis';
  } catch {
    n = Number(memoryQuota.get(q.key) || 0) + 1;
    memoryQuota.set(q.key, n);
    q.store = 'memory';
  }
  if (n > q.limit) {
    try { await redisCmd('DECR', q.key); } catch { memoryQuota.set(q.key, n - 1); }
    return false;
  }
  q.used = n;
  q.remaining = Math.max(0, q.limit - n);
  return true;
}
async function rollbackQuota(q) {
  try {
    await redisCmd('DECR', q.key);
  } catch {
    const n = Number(memoryQuota.get(q.key) || 0) - 1;
    memoryQuota.set(q.key, Math.max(0, n));
  }
  q.used = Math.max(0, q.used - 1);
  q.remaining = Math.min(q.limit, q.remaining + 1);
}

// ── 运维审计日志（Redis List，保留最近 50 条）───────────────────────────
async function auditLog(actor, action, detail) {
  const rec = JSON.stringify({ ts: new Date().toISOString(), actor, action, detail: String(detail || '').slice(0, 300) });
  try {
    await redisCmd('LPUSH', 'mox:ops:audit', rec);
    await redisCmd('LTRIM', 'mox:ops:audit', '0', '49');
    await redisCmd('EXPIRE', 'mox:ops:audit', String(86400 * 7)).catch(() => {});
  } catch { /* 审计失败不阻断主流程 */ }
}
async function getAuditLog() {
  try {
    const arr = await redisCmd('LRANGE', 'mox:ops:audit', '0', '9');
    return Array.isArray(arr) ? arr.map(s => { try { return JSON.parse(s); } catch { return null; } }).filter(Boolean) : [];
  } catch { return []; }
}

// ── 加密便签 / Paste（AES-256-GCM 服务端加密，Redis TTL + 阅后即焚）──────
const pasteKey = crypto.createHash('sha256').update(String(PASTE_SECRET)).digest();
function pasteEncrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', pasteKey, iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]).toString('base64');
}
function pasteDecrypt(b64) {
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 29) throw new Error('bad_cipher');
  const c = crypto.createDecipheriv('aes-256-gcm', pasteKey, buf.subarray(0, 12));
  c.setAuthTag(buf.subarray(12, 28));
  return Buffer.concat([c.update(buf.subarray(28)), c.final()]).toString('utf8');
}

// ── 线路探针缓存（CF / GitHub / mox-id，60s 一轮，写入 Redis）─────────────
const PROBE_TARGETS = [
  { id: 'cf', name: 'Cloudflare Pages', url: 'https://mox-site.pages.dev/' },
  { id: 'github', name: 'GitHub 主源', url: 'https://github.com/codecloud-dev' },
  { id: 'moxid', name: 'MoX 登录桥 (CF)', url: (ENV.MOX_LOGIN_BRIDGE || 'https://mox-site.pages.dev') + '/me' },
  { id: 'ai', name: '本地推理引擎', url: AI_UPSTREAM + '/api/tags' },
];
let probeTimer = null;
async function runProbe() {
  const results = await Promise.all(PROBE_TARGETS.map(async (t) => {
    const t0 = Date.now();
    try {
      const r = await fetch(t.url, { signal: AbortSignal.timeout(7000), redirect: 'manual' });
      return { id: t.id, name: t.name, ok: r.status < 500, status: r.status, ms: Date.now() - t0 };
    } catch (e) {
      return { id: t.id, name: t.name, ok: false, status: 0, ms: Date.now() - t0, error: String(e.message || e).slice(0, 80) };
    }
  }));
  const data = { at: Date.now(), results };
  await redisSetJson('mox:probe:latest', data, 600).catch(() => {});
  return data;
}
function getProbe() { return redisGetJson('mox:probe:latest'); }
if (!probeTimer) {
  probeTimer = setInterval(() => { runProbe().catch(() => {}); }, 60000);
  probeTimer.unref?.();
  setTimeout(() => { runProbe().catch(() => {}); }, 3000).unref?.();
}

// ── Gatus 自托管监控展示（真实数据源，官网液态玻璃视觉）──────────────────
const MONITOR_UPSTREAM = ENV.MOX_MONITOR_ORIGIN || 'http://127.0.0.1:8080';

// ── MoX 共创墙后端（Memos 26 单二进制 Go + SQLite，约 56 MiB 常驻）─────────
const MEMOS_ORIGIN = ENV.MOX_MEMOS_ORIGIN || 'http://127.0.0.1:5230';
const MEMOS_TOKEN = ENV.MOX_MEMOS_TOKEN || (() => {
  try { return JSON.parse(fs.readFileSync('/www/mox-memos/pat.json', 'utf8')).token || ''; }
  catch { return ''; }
})();
const WALL_DAILY_LIMIT = Number(ENV.MOX_WALL_DAILY_LIMIT || 10);
function wallDayKey(uid, day) { return `mox:wall:day:${uid}:${day}`; }
async function memosApi(method, p, body) {
  if (!MEMOS_TOKEN) throw new Error('memos_token_missing');
  const r = await fetch(MEMOS_ORIGIN + p, {
    method,
    headers: { 'Authorization': 'Bearer ' + MEMOS_TOKEN, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(6000),
  });
  const t = await r.text();
  let data = {};
  try { data = JSON.parse(t); } catch { data = { raw: t.slice(0, 400) }; }
  return { status: r.status, ok: r.ok, data };
}
async function wallPublicStatus() {
  try {
    const r = await fetch(MEMOS_ORIGIN + '/api/auth/me', {
      headers: { 'Authorization': 'Bearer ' + MEMOS_TOKEN }, signal: AbortSignal.timeout(1500),
    });
    return { ok: r.ok, backend: 'memos', version: '26.11.3' };
  } catch { return { ok: false, backend: 'memos' }; }
}
async function wallQuota(uid) {
  const day = utcDay();
  const key = wallDayKey(uid, day);
  let used = 0;
  try { used = Number(await redisCmd('GET', key)) || 0; }
  catch { used = Number(memoryQuota.get(key) || 0); }
  return { limit: WALL_DAILY_LIMIT, used, remaining: Math.max(0, WALL_DAILY_LIMIT - used), day };
}

async function gatusStatus() {
  try {
    const r = await fetch(MONITOR_UPSTREAM + '/api/v1/endpoints/statuses', { signal: AbortSignal.timeout(4000) });
    if (!r.ok) return { ok: false, endpoints: [], error: 'monitor_http_' + r.status };
    const arr = await r.json();
    const endpoints = (Array.isArray(arr) ? arr : []).map(e => {
      const rs = Array.isArray(e.results) ? e.results : [];
      const last = rs.length ? rs.slice().sort((a, b) => Date.parse(a.timestamp || 0) - Date.parse(b.timestamp || 0)).pop() : null;
      const up = e.uptime && typeof e.uptime === 'object' ? e.uptime : null;
      return {
        name: e.name || '',
        group: e.group || '',
        ok: last ? !!last.success : false,
        durationMs: last ? Math.round((last.duration || 0) / 1e6) : null,
        uptime: up ? { '24h': up['24h'] ?? null, '7d': up['7d'] ?? null } : null,
        avgMs: e.averageResponseTime ? Math.round(e.averageResponseTime / 1e6) : null,
        history: rs.slice().sort((a, b) => Date.parse(a.timestamp || 0) - Date.parse(b.timestamp || 0)).slice(-24).map(x => !!x.success),
      };
    });
    return { ok: true, at: Date.now(), source: 'gatus', endpoints };
  } catch (e) {
    return { ok: false, endpoints: [], error: String(e.message || e) };
  }
}
// ── 全仓健康快照（管理员控制台「运行不了的问题」数据源）─────────────────
// 由 scripts/gen-repo-health.py 生成并随网关部署；fresh=1 时尝试直连 GitHub API
// 刷新开放 Issue，网络不通则如实回退快照并标注 offline，绝不伪造状态。
const EDGE_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_HEALTH_FILE = path.join(EDGE_DIR, 'repo-health.json');
const REPO_NAMES = [
  'moxsh-terminal', 'moxsh-proot', 'moxsh-plugins', 'Fenestra',
  'mox-llm-studio', 'agent-core', 'moxwebgpu', 'mox-id',
  'pdf-lib-plus', 'moxsh-suite', 'mox-site', 'mox-edge',
];
const ROOT_CAUSE_NOTES = {
  'moxsh-terminal#121': '点 + 创建 PTY 必崩：旧版 1.1.0 的 libmoxshcore.so 缺少 Java_* JNI 符号，触发 UnsatisfiedLinkError。当前 1.3.0.0100 已导出全部 38 个符号，并加入 CI 符号守卫防回归。',
  'moxsh-terminal#122': '#121 的补充设备信息（64 位、versionCode 67、官方包），与 #121 同源，随 #121 一并关闭。',
  'mox-site#28': '历史安全验证失败：边缘注入与 CSP 检查竞态导致检测到内联脚本。当前线上内联脚本 0、安全验证全绿，已关闭。',
  'mox-id#15': '历史部署告警：workers.dev 子域未注册（10405，需 Dashboard 手动点一次）+ 控制台内联脚本语法错误。已加 node --check 守卫，现役自定义域与 Pages 反代正常，已关闭。',
};
async function repoHealthSnapshot(fresh) {
  let snap = null;
  try { snap = JSON.parse(await fsp.readFile(REPO_HEALTH_FILE, 'utf8')); }
  catch { snap = { generatedAt: '', source: 'unavailable', repos: [], openIssues: [] }; }
  if (fresh) {
    const results = await Promise.all(REPO_NAMES.map(async (r) => {
      try {
        const res = await fetch(`https://api.github.com/repos/codecloud-dev/${r}/issues?state=open&per_page=30`, {
          headers: { 'user-agent': 'mox-edge-console', accept: 'application/vnd.github+json' },
          signal: AbortSignal.timeout(3500),
        });
        if (!res.ok) return { repo: r, ok: false, issues: [] };
        const arr = await res.json();
        return {
          repo: r, ok: true,
          issues: (Array.isArray(arr) ? arr : []).filter(x => !x.pull_request).map(x => ({
            key: `${r}#${x.number}`, repo: r, number: x.number, title: x.title,
            url: x.html_url, createdAt: x.created_at,
            rootCause: ROOT_CAUSE_NOTES[`${r}#${x.number}`] || '尚未归档根因说明，需人工核对 Actions / 复现日志。',
          })),
        };
      } catch { return { repo: r, ok: false, issues: [] }; }
    }));
    const live = results.filter(x => x.ok).length;
    if (live > 0) {
      const openIssues = results.flatMap(x => x.issues);
      const counts = new Map(results.map(x => [x.repo, x.issues.length]));
      snap = {
        generatedAt: new Date().toISOString(),
        source: `GitHub API 实时（${live}/${REPO_NAMES.length} 仓可达）`,
        repos: (snap.repos || []).map(r => ({ ...r, openIssueCount: counts.has(r.name) ? counts.get(r.name) : r.openIssueCount })),
        openIssues,
      };
      await fsp.writeFile(REPO_HEALTH_FILE, JSON.stringify(snap, null, 2)).catch(() => {});
    } else {
      snap = { ...snap, offline: true, source: (snap.source || '离线快照') + '（GitHub API 暂不可达）' };
    }
  }
  return { ok: true, ...snap };
}
function monitorHtml() {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MoX 自托管状态面板 · Gatus</title>
<style>
:root{--bg:#fbfbfd;--text:#1d1d1f;--dim:rgba(0,0,0,.56);--faint:rgba(0,0,0,.38);--stroke:rgba(0,0,0,.08);--glass:rgba(255,255,255,.74);--a:#0bb89e;--b:#5b6cff;--grad:linear-gradient(120deg,#0bb89e,#5b6cff);--ok:#0bb89e;--err:#e5484d}
html[data-theme="dark"]{--bg:#0d1017;--text:#eef1f8;--dim:rgba(238,241,248,.62);--faint:rgba(238,241,248,.40);--stroke:rgba(255,255,255,.10);--glass:rgba(24,27,38,.68)}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font:15px/1.6 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
body::before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:radial-gradient(48rem 40rem at 8% -8%,rgba(11,184,158,.08),transparent 55%),radial-gradient(46rem 40rem at 102% 4%,rgba(91,108,255,.09),transparent 55%)}
.glass{background:var(--glass);backdrop-filter:saturate(180%) blur(8px);-webkit-backdrop-filter:saturate(180%) blur(8px);border:1px solid var(--stroke);box-shadow:0 10px 30px -14px rgba(20,24,60,.28)}
nav{position:sticky;top:0;z-index:9;display:flex;align-items:center;gap:16px;padding:12px max(20px,calc((100vw - 1120px)/2));border-width:0 0 1px}
.brand{display:flex;align-items:center;gap:10px;font-weight:750;text-decoration:none;color:inherit}
.brand i{width:30px;height:30px;border-radius:10px;background:var(--grad);display:grid;place-items:center;color:#fff;font-style:normal}
nav a{color:var(--dim);text-decoration:none;font-size:13px}nav a:hover{color:var(--text)}
nav .sp{margin-left:auto;display:flex;gap:14px;align-items:center}
.wrap{max-width:1120px;margin:0 auto;padding:34px 20px 64px}
h1{font-size:clamp(26px,4vw,40px);letter-spacing:-.03em;margin:0 0 8px}
h1 em{font-style:normal;background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}
.lead{color:var(--dim);margin:0 0 24px;font-size:14px}
.summary{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin-bottom:22px}
.card{border-radius:22px;padding:18px 20px}.card .k{font-size:12px;color:var(--dim)}.card .v{font-size:26px;font-weight:750;letter-spacing:-.02em;margin-top:4px}
.group{font-size:12px;font-weight:700;color:var(--dim);letter-spacing:.04em;margin:22px 0 10px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:14px}
.ep{border-radius:20px;padding:17px 18px}
.ep-h{display:flex;align-items:center;gap:9px;font-weight:650;font-size:14px}
.dot{width:9px;height:9px;border-radius:50%;background:var(--ok);flex:0 0 auto;box-shadow:0 0 0 3px rgba(11,184,158,.15)}
.dot.bad{background:var(--err);box-shadow:0 0 0 3px rgba(229,72,77,.15)}
.ep-m{display:flex;gap:14px;font-size:12px;color:var(--dim);margin:9px 0 11px}
.bars{display:flex;gap:3px;height:22px;align-items:stretch}
.bars i{flex:1;border-radius:3px;background:var(--ok);opacity:.85}.bars i.bad{background:var(--err)}
.foot{margin-top:26px;font-size:12px;color:var(--faint);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}
@media(max-width:640px){.summary{grid-template-columns:1fr}}
</style></head><body>
<nav class="glass"><a class="brand" href="/"><i>M</i><span>MoX 状态</span></a>
<a href="/">官网首页</a><a href="/status.html">服务状态</a><a href="/ai.html">AI 工作台</a>
<div class="sp"><span id="clock" style="font-size:12px;color:var(--dim)"></span><button class="glass" id="theme" style="border-radius:10px;padding:5px 10px;cursor:pointer;font-size:12px">◐</button></div></nav>
<div class="wrap">
<h1>基础设施<em>实时监控</em></h1>
<p class="lead">由自托管 Gatus 引擎持续探测：自有服务器边缘网关、Redis、本地推理节点，以及 Cloudflare Pages 备用线路与 GitHub 主源。数据来自真实探测结果，每 30 秒刷新。</p>
<div class="summary">
  <div class="card glass"><div class="k">监控目标</div><div class="v" id="sTotal">—</div></div>
  <div class="card glass"><div class="k">当前正常</div><div class="v" id="sOk" style="color:var(--ok)">—</div></div>
  <div class="card glass"><div class="k">监控引擎</div><div class="v" style="font-size:19px">Gatus · 约 10 MiB</div></div>
</div>
<div id="groups"></div>
<div class="foot"><span>SQLite 持久化 · 单二进制 Go 服务 · 与 Cloudflare Pages 双活互补</span><span><a href="/api/monitor" style="color:var(--a)">原始 JSON</a> · <a href="/_edge_status" style="color:var(--a)">网关状态</a></span></div>
</div>
<script>
(function(){
  function esc(s){return String(s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
  var th=localStorage.getItem('mox_ai_theme')||'light';
  function apply(t){document.documentElement.setAttribute('data-theme',t);}
  apply(th);document.getElementById('theme').onclick=function(){th=th==='dark'?'light':'dark';apply(th);localStorage.setItem('mox_ai_theme',th);};
  function render(j){
    var eps=j.endpoints||[];
    document.getElementById('sTotal').textContent=eps.length;
    document.getElementById('sOk').textContent=eps.filter(function(e){return e.ok;}).length+' / '+eps.length;
    document.getElementById('clock').textContent='更新于 '+new Date(j.at||Date.now()).toLocaleTimeString('zh-CN');
    var groups={};eps.forEach(function(e){(groups[e.group||'其他']=groups[e.group||'其他']||[]).push(e);});
    var h='';Object.keys(groups).forEach(function(g){
      h+='<div class="group">'+esc(g)+'</div><div class="grid">';
      groups[g].forEach(function(e){
        var bars=(e.history||[]).map(function(x){return '<i class="'+(x?'':'bad')+'"></i>';}).join('');
        var up=e.uptime&&e.uptime['24h']!=null?('24h '+Number(e.uptime['24h']).toFixed(2)+'%'):'';
        h+='<div class="ep glass"><div class="ep-h"><span class="dot '+(e.ok?'':'bad')+'"></span>'+esc(e.name)+'</div>'+
          '<div class="ep-m"><span>响应 '+(e.durationMs!=null?e.durationMs+' ms':'—')+'</span><span>'+esc(up)+'</span></div>'+
          '<div class="bars">'+(bars||'<span style="font-size:11px;color:var(--faint)">等待首轮探测…</span>')+'</div></div>';
      });h+='</div>';
    });
    document.getElementById('groups').innerHTML=h||'<div class="card glass">监控引擎暂时不可达，请稍后刷新。</div>';
  }
  function load(){fetch('/api/monitor',{cache:'no-store'}).then(function(r){return r.json();}).then(render).catch(function(){});}
  load();setInterval(load,30000);
})();
</script></body></html>`;
}

// ── IP 限流（等价 submit/[[path]].js 边缘窗口）───────────────────────────
const buckets = new Map();
function memoryRate(ip, max) {
  const now = Date.now();
  let b = buckets.get(ip);
  if (!b || now - b.start >= EDGE_WINDOW_MS) { b = { start: now, n: 0 }; buckets.set(ip, b); }
  b.n += 1;
  if (buckets.size > 4000) {
    for (const [k, v] of buckets) if (now - v.start >= EDGE_WINDOW_MS) buckets.delete(k);
  }
  return { limited: b.n > max, retryAfter: Math.max(1, Math.ceil((EDGE_WINDOW_MS - (now - b.start)) / 1000)), store: 'memory' };
}
async function edgeRate(ip, max) {
  try {
    const key = 'mox:rl:' + String(ip).replace(/[^A-Za-z0-9._:-]/g, '_');
    const n = Number(await redisCmd('INCR', key));
    if (n === 1) await redisCmd('EXPIRE', key, String(Math.ceil(EDGE_WINDOW_MS / 1000))).catch(() => {});
    const ttl = Number(await redisCmd('TTL', key).catch(() => Math.ceil(EDGE_WINDOW_MS / 1000)));
    redisState = { ok: true, lastErr: '', checkedAt: Date.now() };
    return { limited: n > max, retryAfter: Math.max(1, ttl > 0 ? ttl : Math.ceil(EDGE_WINDOW_MS / 1000)), store: 'redis' };
  } catch (e) {
    redisState = { ok: false, lastErr: String(e.message || e), checkedAt: Date.now() };
    return memoryRate(ip, max);
  }
}
function rateHeaders(r, rl, max) {
  r.headers['x-ratelimit-limit'] = String(max);
  r.headers['x-ratelimit-remaining'] = rl.limited ? '0' : '1';
  r.headers['x-ratelimit-store'] = rl.store || 'memory';
  if (rl.limited) r.headers['retry-after'] = String(rl.retryAfter);
  return r;
}
function cleanBody(body, kind) {
  const out = {};
  for (const k of ['subject', 'body', 'lang']) if (typeof body[k] === 'string') out[k] = body[k];
  if (kind === 'report') {
    if (body.kind === 'security' || body.kind === 'conduct') out.kind = body.kind;
    if (typeof body.contact === 'string') out.contact = body.contact;
  }
  return out;
}
async function upstreamPost(path, init) {
  let last;
  for (const base of upstreamCandidates()) {
    try { return await fetch(base + path, { ...init, signal: AbortSignal.timeout(10000) }); }
    catch (e) { last = e; }
  }
  return json(502, { error: 'upstream_unavailable', detail: String(last || '') });
}

// ── 爱发电探测缓存（等价 api/afdian-probe.js）────────────────────────────
const AFDIAN_BASES = ['https://afdian.com', 'https://afdian.net', 'https://ifdian.net'];
const AFDIAN_PATH = '/a/cloudharbor';
let afdianCache = null;
async function afdianProbe(fresh) {
  if (!fresh) {
    if (afdianCache && Date.now() - afdianCache.ts < 120000) return afdianCache.data;
    const fromRedis = await redisGetJson('mox:afdian-probe');
    if (fromRedis && typeof fromRedis.ok === 'boolean') {
      afdianCache = { ts: Date.now(), data: fromRedis };
      return fromRedis;
    }
  }
  let best = null;
  for (const base of AFDIAN_BASES) {
    try {
      const res = await fetch(base + AFDIAN_PATH, {
        method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(4000),
        headers: { 'user-agent': 'Mozilla/5.0 (compatible; mox-site-probe/1.0)' },
      });
      if (res.status < 400 || res.status === 403) { best = base; break; }
    } catch { /* 试下一个 */ }
  }
  const data = best ? { ok: true, base: best, url: best + AFDIAN_PATH } : { ok: false };
  afdianCache = { ts: Date.now(), data };
  await redisSetJson('mox:afdian-probe', data, 120);
  return data;
}

// ── HTML 注入与改写（等价 _middleware.js HTMLRewriter）──────────────────
function transformHtml(html, region, routePref) {
  const regionTag = '<script src="/region.js"></script>';
  let out = html;
  if (region === 'cn' && routePref !== 'github') {
    out = out.replace(/href="https:\/\/github\.com\/codecloud-dev\//g, 'href="https://gitee.com/codecloud-dev/');
  }
  if (/<\/body>/i.test(out)) out = out.replace(/<\/body>/i, regionTag + '</body>');
  else out += regionTag;
  return out;
}

// ── 主请求处理 ───────────────────────────────────────────────────────────
async function handle(req, bodyBuf) {
  const u = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  const pathname = u.pathname;
  const method = req.method;

  // 国家/区域判定：CF-IPCountry > ?region= > X-Mox-Country > 中文浏览器默认 cn
  const override = u.searchParams.get('region');
  let country = (req.headers['cf-ipcountry'] || req.headers['x-mox-country'] || '').toUpperCase();
  if (override === 'cn' || override === 'global') country = override === 'cn' ? 'CN' : 'US';
  const al = (req.headers['accept-language'] || '').toLowerCase();
  const zhBrowser = /(?:^|,)\s*zh(?:[-_]|$)/.test(al);
  // 与 CF 一致：有明确国家头时按国家判定，否则按浏览器语言推断；两者都无时默认中文。
  const region = country === 'CN' ? 'cn'
    : country ? 'global'
    : (al ? (zhBrowser ? 'cn' : 'global') : 'cn');
  const crawler = (method === 'GET' || method === 'HEAD') && isCrawler(req);
  const d = decideLang(req, u, country);
  const routePref = readRoutePref(req.headers.cookie);
  const setCookies = [];

  // 1) 平台配置说明 / 动态区域脚本 / Turnstile 配置
  if (pathname === '/_headers') {
    return resp(200, 'This is a platform configuration file and is not served as a public resource.\n',
      { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'public, max-age=3600', ...SECURITY_HEADERS });
  }
  if (pathname === '/region.js') {
    const cc = /^[A-Z0-9]{2}$/.test(country) ? country : '';
    const script = `window.__mox_region=${JSON.stringify(region)};` +
      `window.__mox_country=${JSON.stringify(cc)};` +
      `window.__mox_bot=${crawler ? '1' : '0'};` +
      (crawler ? '' : `window.__mox_lang_hint=${JSON.stringify(d.lang)};`) +
      `window.__mox_lang_src=${JSON.stringify(crawler ? 'default' : d.src)};`;
    return resp(200, script, {
      'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store',
      'access-control-allow-origin': '*', 'vary': 'Accept-Language, Cookie', ...SECURITY_HEADERS,
    });
  }
  if (pathname === '/turnstile.js') {
    const raw = ENV.TURNSTILE_SITEKEY || '';
    const valid = raw && !/__TURNSTILE_SITEKEY__|xxx|your[-_]?site[-_]?key/i.test(raw);
    const key = valid ? raw.replace(/[^0-9A-Za-z0-9_-]/g, '') : '';
    return resp(200, `window.MOX_TURNSTILE_SITEKEY=${JSON.stringify(key)};\nwindow.MOX_TURNSTILE_READY=true;\n`,
      { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store', ...SECURITY_HEADERS });
  }

  // 2) 短链与语言 302
  if (method === 'GET' || method === 'HEAD') {
    if (pathname === '/security.txt') {
      return resp(301, '', { location: '/.well-known/security.txt', 'cache-control': 'public, max-age=86400' });
    }
    if (pathname === '/en' || pathname === '/en/') {
      const nu = new URL(u); nu.pathname = '/index.en'; nu.searchParams.delete('lang');
      return resp(302, '', { location: nu.pathname + nu.search + nu.hash, 'cache-control': 'no-store',
        vary: 'Accept-Language, Cookie', ...SECURITY_HEADERS });
    }
    if (!isBypass(pathname)) {
      const q = u.searchParams.get('lang');
      const pair = langPair(pathname);
      if (pair && (q === 'en' || q === 'zh')) {
        const nu = new URL(u); nu.pathname = q === 'en' ? pair.en : pair.zh; nu.searchParams.delete('lang');
        const h = { location: nu.pathname + nu.search + nu.hash, 'cache-control': 'no-store',
          vary: 'Accept-Language, Cookie', ...SECURITY_HEADERS };
        h['set-cookie'] = [`${LANG_COOKIE}=${q}; Path=/; Max-Age=${LANG_COOKIE_AGE}; SameSite=Lax`];
        return resp(302, '', h);
      }
      if (pair) {
        if (pair.cur === 'zh' && !crawler && d.lang === 'en') {
          const nu = new URL(u); nu.pathname = pair.en; nu.searchParams.delete('lang');
          return resp(302, '', { location: nu.pathname + nu.search + nu.hash, 'cache-control': 'no-store',
            vary: 'Accept-Language, Cookie', ...SECURITY_HEADERS });
        }
      } else if (q === 'en' || q === 'zh') {
        setCookies.push(`${LANG_COOKIE}=${q}; Path=/; Max-Age=${LANG_COOKIE_AGE}; SameSite=Lax`);
      }
    }
  }

  // 3) 动态 API 路由（优先于静态）
  if (pathname === '/_edge_status' && method === 'GET') {
    const gotToken = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    const hasLocalCred = !!(gotToken || String(req.headers.cookie || '').includes('mox_sid='));
    let adminSession = false;
    if (hasLocalCred) {
      const me = await fetchMe(req);
      adminSession = !!(me.authed && me.user && (me.user.role === 'admin' || me.user.is_admin));
    }
    if (!adminSession && (!STATUS_TOKEN || !gotToken || !safeEqual(gotToken, STATUS_TOKEN))) {
      return json(401, { ok: false, error: 'status_token_required' },
        { 'cache-control': 'no-store', 'www-authenticate': 'Bearer realm="mox-edge"' });
    }
    let ai = { ok: false, model: AI_MODEL };
    try {
      const r = await fetch(AI_UPSTREAM + '/api/version', { signal: AbortSignal.timeout(1500) });
      if (r.ok) ai = { ok: true, model: AI_MODEL, version: (await r.json()).version };
    } catch { /* AI 服务未启动时如实标注 */ }
    let redisLive = false;
    try {
      redisLive = (await redisCmd('PING')) === 'PONG';
      redisState = { ok: redisLive, lastErr: redisLive ? '' : 'pong_failed', checkedAt: Date.now() };
    } catch (e) {
      redisState = { ok: false, lastErr: String(e.message || e), checkedAt: Date.now() };
    }
    let sys = null;
    try {
      const load = fs.readFileSync('/proc/loadavg', 'utf8').trim().split(/\s+/).slice(0, 3).map(Number);
      const memTxt = fs.readFileSync('/proc/meminfo', 'utf8');
      const memVal = (k) => Number((memTxt.match(new RegExp('^' + k + ':\\s+(\\d+)', 'm')) || [0, 0])[1]) / 1024;
      const st = fs.statfsSync('/');
      sys = {
        load1_5_15: load,
        cpuCores: os.cpus().length,
        memMiB: { total: Math.round(memVal('MemTotal')), available: Math.round(memVal('MemAvailable')) },
        swapMiB: { total: Math.round(memVal('SwapTotal')), free: Math.round(memVal('SwapFree')) },
        diskGiB: { total: +(st.blocks * st.bsize / 1073741824).toFixed(1), free: +(st.bavail * st.bsize / 1073741824).toFixed(1) },
      };
    } catch { /* 非 Linux 宿主忽略 */ }
    return json(200, {
      ok: true,
      node: process.version,
      uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000),
      redis: { host: REDIS_HOST, port: REDIS_PORT, live: redisLive, ...redisState },
      ai,
      wall: await wallPublicStatus(),
      sys,
      staticRoot: ROOT,
    }, { 'cache-control': 'no-store' });
  }
  if (pathname === '/api/ai/models' && method === 'GET') {
    try {
      const r = await fetch(AI_UPSTREAM + '/api/tags', { signal: AbortSignal.timeout(4000) });
      const j = await r.json();
      return json(200, {
        ok: true,
        provider: 'mox-local-inference',
        models: (j.models || []).map(m => ({ name: m.name, size: m.size })),
      }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    } catch (e) {
      return json(503, { ok: false, error: 'ai_unavailable', detail: String(e.message || e) },
        corsHeaders(req.headers.origin));
    }
  }
  // ── AI 体验：登录态 + Redis 每日免费额度 + 运维副驾 ────────────────────
  if (pathname === '/api/ai/status' && method === 'GET') {
    let online = false;
    try {
      const r = await fetch(AI_UPSTREAM + '/api/tags', { signal: AbortSignal.timeout(1500) });
      online = r.ok;
    } catch { /* 离线如实展示 */ }
    return json(200, {
      ok: true, online, model: AI_MODEL, authRequired: true,
      dailyFree: AI_DAILY_FREE, dailyAdmin: AI_DAILY_ADMIN,
      minuteLimit: AI_MINUTE_LIMIT,
    }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }
  if (pathname === '/api/ai/quota' && method === 'GET') {
    const me = await fetchMe(req);
    if (!me.authed) return json(401, { ok: false, error: 'login_required' }, corsHeaders(req.headers.origin));
    const uid = userKey(me.user);
    if (!uid) return json(403, { ok: false, error: 'identity_unresolved' }, corsHeaders(req.headers.origin));
    const ops = isOpsUser(me);
    const q = await getQuota(uid, ops);
    return json(200, {
      ok: true, tier: ops ? 'ops' : 'free', model: AI_MODEL,
      user: { name: me.user.name || me.user.login || '', login: me.user.login || '', avatar_url: me.user.avatar_url || '' },
      quota: { limit: q.limit, base: q.base, bonus: q.bonus, used: q.used, remaining: q.remaining, resetAt: q.resetAt, day: q.day },
      features: ['chat', 'checkin', 'paste'], opsFeatures: ops ? ['overview', 'probe', 'audit', 'ops-chat'] : [],
    }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }
  if (pathname === '/api/ai/chat') {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    if (method !== 'POST') return json(405, { error: 'method_not_allowed' });
    if (bodyBuf.length > 16000) return json(413, { error: 'payload_too_large' });
    const me = await fetchMe(req);
    if (!me.authed) return json(401, { ok: false, error: 'login_required', hint: '请先用 MoX 账号登录，登录即享每日免费额度' }, corsHeaders(req.headers.origin));
    const uid = userKey(me.user);
    if (!uid) return json(403, { ok: false, error: 'identity_unresolved' }, corsHeaders(req.headers.origin));
    const ops = isOpsUser(me);
    const q = await getQuota(uid, ops);
    if (q.remaining <= 0) {
      return json(429, { ok: false, error: 'quota_exceeded', quota: { limit: q.limit, used: q.used, remaining: 0, resetAt: q.resetAt }, hint: '今日免费额度已用完，可明日再来或签到领取额外额度' },
        { ...corsHeaders(req.headers.origin), 'x-ai-quota-remaining': '0' });
    }
    const rl = await edgeRate('aiu:' + uid, AI_MINUTE_LIMIT);
    if (rl.limited) return rateHeaders(json(429, { ok: false, error: 'too_many_requests' }, corsHeaders(req.headers.origin)), rl, AI_MINUTE_LIMIT);
    let body;
    try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
    if (Array.isArray(body.messages) && body.messages.some(m => m && m.role === 'system')) {
      return json(400, { ok: false, error: 'system_role_forbidden', hint: '系统提示词只能由服务端注入' }, corsHeaders(req.headers.origin));
    }
    const messages = Array.isArray(body.messages) ? body.messages
      .filter(m => m && ['user', 'assistant'].includes(m.role) && typeof m.content === 'string')
      .slice(-8).map(m => ({ role: m.role, content: m.content.slice(0, 2000) })) : [];
    if (!messages.length) return json(400, { error: 'empty_messages' });
    // 运维副驾：仅管理员注入实时系统摘要与运维人设；普通登录用户为官网体验助手。
    let sysPrompt;
    if (ops) {
      let sysText = '';
      try {
        const load = fs.readFileSync('/proc/loadavg', 'utf8').trim().split(/\s+/).slice(0, 3).map(Number);
        const memTxt = fs.readFileSync('/proc/meminfo', 'utf8');
        const memVal = (k) => Number((memTxt.match(new RegExp('^' + k + ':\\s+(\\d+)', 'm')) || [0, 0])[1]) / 1024;
        const st = fs.statfsSync('/');
        sysText = JSON.stringify({
          load1_5_15: load, cpuCores: os.cpus().length,
          memAvailableMiB: Math.round(memVal('MemAvailable')), memTotalMiB: Math.round(memVal('MemTotal')),
          swapFreeMiB: Math.round(memVal('SwapFree')),
          diskFreeGiB: +(st.bavail * st.bsize / 1073741824).toFixed(1),
          redis: redisState.ok ? 'up' : 'degraded', model: AI_MODEL,
        });
      } catch { /* 非 Linux 宿主留空 */ }
      sysPrompt = '你是 MoX 服务器运维副驾，使用简洁中文，聚焦网关、Redis、Ollama、Nginx 与资源诊断，给出可执行排查步骤，不编造未观测到的指标。实时摘要：' + sysText;
    } else {
      sysPrompt = '你是 MoX 官方体验助手，使用简洁友好的中文，回答 MoX 终端、插件、PROOT、Fenestra、推理引擎与官网使用问题；不确定时如实说明，不编造数据。';
    }
    const payload = {
      model: AI_MODEL,
      messages: [{ role: 'system', content: sysPrompt }, ...messages],
      stream: false,
      options: {
        num_threads: 2,
        num_ctx: 768,
        temperature: typeof body.temperature === 'number' ? Math.min(2, Math.max(0, body.temperature)) : 0.7,
      },
    };
    if (!await reserveQuota(q)) {
      return json(429, { ok: false, error: 'quota_exceeded', quota: { limit: q.limit, used: q.used, remaining: 0, resetAt: q.resetAt } },
        { ...corsHeaders(req.headers.origin), 'x-ai-quota-remaining': '0' });
    }
    try {
      const up = await fetch(AI_UPSTREAM + '/api/chat', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(90000),
      });
      const txt = await up.text();
      let parsed;
      try { parsed = JSON.parse(txt); } catch { parsed = { raw: txt.slice(0, 1000) }; }
      if (!up.ok) {
        await rollbackQuota(q);
        return json(up.status, { ok: false, error: 'ai_upstream_error', detail: String(parsed.error || '').slice(0, 200) }, corsHeaders(req.headers.origin));
      }
      if (ops) await auditLog(uid, 'ops.ai_chat', (messages.at(-1)?.content || '').slice(0, 120));
      const out = json(200, {
        ok: true,
        model: AI_MODEL,
        tier: ops ? 'ops' : 'free',
        reply: parsed.message?.content || parsed.response || '',
        eval_count: parsed.eval_count ?? null,
        eval_duration: parsed.eval_duration ?? null,
        total_duration: parsed.total_duration ?? null,
        quota: { limit: q.limit, used: q.used, remaining: q.remaining, resetAt: q.resetAt },
      }, { ...corsHeaders(req.headers.origin), 'x-ai-quota-remaining': String(q.remaining) });
      return rateHeaders(out, rl, AI_MINUTE_LIMIT);
    } catch (e) {
      await rollbackQuota(q);
      return rateHeaders(json(503, { ok: false, error: 'ai_unavailable', detail: String(e.message || e) },
        corsHeaders(req.headers.origin)), rl, AI_MINUTE_LIMIT);
    }
  }
  if (pathname === '/api/checkin') {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    if (method !== 'POST') return json(405, { error: 'method_not_allowed' });
    const me = await fetchMe(req);
    if (!me.authed) return json(401, { ok: false, error: 'login_required' }, corsHeaders(req.headers.origin));
    const uid = userKey(me.user);
    if (!uid) return json(403, { ok: false, error: 'identity_unresolved' });
    const day = utcDay();
    const ck = `mox:checkin:${uid}`;
    try {
      const last = await redisCmd('GET', ck);
      if (last === day) {
        return json(200, { ok: true, already: true, streak: Number(await redisCmd('GET', ck + ':streak')) || 1, bonus: await getBonus(uid), hint: '今天已经签到过啦' }, corsHeaders(req.headers.origin));
      }
      const yesterday = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
      const streak = last === yesterday ? (Number(await redisCmd('GET', ck + ':streak')) || 1) + 1 : 1;
      const reward = Math.min(10, 2 + Math.floor(streak / 3));
      const bk = bonusKey(uid);
      await redisCmd('INCRBY', bk, String(reward));
      await redisCmd('EXPIRE', bk, String(86400 * 3)).catch(() => {});
      await redisCmd('SET', ck, day, 'EX', String(86400 * 35));
      await redisCmd('SET', ck + ':streak', String(streak), 'EX', String(86400 * 35));
      return json(200, { ok: true, already: false, streak, reward, bonus: await getBonus(uid), hint: `签到成功 · 连续 ${streak} 天 · 额外 +${reward} 次 AI 额度` }, corsHeaders(req.headers.origin));
    } catch (e) {
      return json(503, { ok: false, error: 'checkin_unavailable', detail: String(e.message || e) }, corsHeaders(req.headers.origin));
    }
  }
  if (pathname === '/api/paste') {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    if (method === 'POST') {
      if (bodyBuf.length > 64000) return json(413, { error: 'payload_too_large' });
      const me = await fetchMe(req);
      const uid = me.authed ? userKey(me.user) : 'ip:' + clientIp(req);
      const max = me.authed ? 30 : 5;
      const rl = await edgeRate('paste:' + uid, max);
      if (rl.limited) return rateHeaders(json(429, { error: 'too_many_requests' }, corsHeaders(req.headers.origin)), rl, max);
      let body;
      try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
      const text = typeof body.text === 'string' ? body.text.slice(0, 60000) : '';
      if (!text.trim()) return json(400, { error: 'empty_text' });
      const ttl = Math.min(PASTE_TTL_MAX, Math.max(60, Number(body.ttl) || 3600));
      const burn = body.burn === true;
      const id = crypto.randomBytes(9).toString('base64url');
      const rec = JSON.stringify({ c: pasteEncrypt(text), burn, at: Date.now() });
      let stored = false;
      try { stored = (await redisCmd('SET', 'mox:paste:' + id, rec, 'EX', String(ttl))) === 'OK'; }
      catch { /* Redis 不可用时如实失败，不假装保存 */ }
      if (!stored) return json(503, { ok: false, error: 'storage_unavailable' }, corsHeaders(req.headers.origin));
      return rateHeaders(json(200, {
        ok: true, id, url: '/paste.html?id=' + id, burn, ttl, expiresAt: Date.now() + ttl * 1000,
      }, corsHeaders(req.headers.origin)), rl, max);
    }
    if (method === 'GET') {
      const id = u.searchParams.get('id') || '';
      if (!/^[A-Za-z0-9_-]{8,24}$/.test(id)) return json(400, { error: 'bad_id' });
      const key = 'mox:paste:' + id;
      try {
        const raw = await redisCmd('GET', key);
        if (!raw) return json(404, { ok: false, error: 'not_found_or_expired' });
        const rec = JSON.parse(raw);
        if (rec.burn) await redisCmd('DEL', key).catch(() => {});
        return json(200, { ok: true, text: pasteDecrypt(rec.c), burn: !!rec.burn, at: rec.at },
          { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
      } catch { return json(404, { ok: false, error: 'not_found_or_expired' }); }
    }
  }
  // ── MoX 共创墙：登录态发布 + Redis 每日免费额度 + Memos/SQLite 持久化 ──
  if (pathname === '/api/wall' || pathname === '/api/wall/status' || pathname === '/api/wall/quota') {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    if (pathname === '/api/wall/quota' && method === 'GET') {
      const me = await fetchMe(req);
      if (!me.authed) return json(401, { ok: false, error: 'login_required' }, corsHeaders(req.headers.origin));
      return json(200, { ok: true, ...(await wallQuota(userKey(me.user))) },
        { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    }
    if (pathname === '/api/wall/status' && method === 'GET') {
      const st = await wallPublicStatus();
      return json(200, { ok: st.ok, status: st, dailyLimit: WALL_DAILY_LIMIT },
        { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    }
    if (pathname === '/api/wall' && method === 'GET') {
      let items = [];
      let backendOk = false;
      try {
        const r = await memosApi('GET', '/api/memos?pageSize=40');
        backendOk = r.ok;
        const list = Array.isArray(r.data.memos) ? r.data.memos : [];
        items = list
          .filter(m => m && m.visibility !== 'PRIVATE' && m.visibility !== 'ARCHIVED')
          .map(m => ({
            id: String(m.name || m.id || '').replace(/^memos\//, ''),
            content: String(m.content || '').trim(),
            author: (m.creator && (m.creator.displayName || m.creator.username)) || 'MoX 用户',
            createTime: m.createTime || m.create_time || '',
          }))
          .filter(m => m.content && m.id)
          .sort((a, b) => String(b.createTime).localeCompare(String(a.createTime)))
          .slice(0, 30);
      } catch { /* 后端不可用时如实返回空列表与 ok:false */ }
      return json(200, { ok: backendOk, source: 'memos', items, status: await wallPublicStatus() },
        { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    }
    if (pathname === '/api/wall' && method === 'POST') {
      if (bodyBuf.length > 4096) return json(413, { ok: false, error: 'payload_too_large' }, corsHeaders(req.headers.origin));
      const me = await fetchMe(req);
      if (!me.authed) return json(401, { ok: false, error: 'login_required', hint: '登录 MoX 账号后每天免费发布 10 条共创卡片' },
        corsHeaders(req.headers.origin));
      const uid = userKey(me.user);
      const q = await wallQuota(uid);
      if (q.remaining <= 0) return json(429, { ok: false, error: 'quota_exceeded', quota: q },
        corsHeaders(req.headers.origin));
      const rl = await edgeRate('wall:' + uid, 3);
      if (rl.limited) return rateHeaders(json(429, { ok: false, error: 'too_many_requests' }, corsHeaders(req.headers.origin)), rl, 3);
      let body;
      try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { ok: false, error: 'invalid_json' }); }
      const text = typeof body.content === 'string'
        ? body.content.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').trim().slice(0, 400) : '';
      if (text.length < 2) return json(400, { ok: false, error: 'content_too_short' });
      const dupHash = crypto.createHash('sha256').update(uid + '|' + text).digest('hex').slice(0, 24);
      try {
        const dup = await redisCmd('SET', 'mox:wall:dup:' + dupHash, '1', 'EX', '60', 'NX');
        if (dup !== 'OK') return json(429, { ok: false, error: 'duplicate_content' }, corsHeaders(req.headers.origin));
      } catch { /* Redis 不可用时仍由每日额度与分钟限流兜底 */ }
      try {
        const res = await memosApi('POST', '/api/memos', { content: text, visibility: 'PUBLIC' });
        if (!res.ok) return json(502, { ok: false, error: 'wall_backend_error', status: res.status },
          corsHeaders(req.headers.origin));
        const k = wallDayKey(uid, utcDay());
        try {
          await redisCmd('INCR', k);
          await redisCmd('EXPIRE', k, '86400');
        } catch { memoryQuota.set(k, (Number(memoryQuota.get(k)) || 0) + 1); }
        return rateHeaders(json(200, {
          ok: true,
          memo: { content: text, id: String(res.data.name || res.data.id || '').replace(/^memos\//, '') },
          quota: await wallQuota(uid),
        }, corsHeaders(req.headers.origin)), rl, 3);
      } catch (e) {
        return json(503, { ok: false, error: 'wall_unavailable', detail: String(e.message || e) },
          corsHeaders(req.headers.origin));
      }
    }
  }
  if (pathname === '/api/health/probe' && method === 'GET') {
    const cached = await getProbe();
    return json(200, { ok: true, ...(cached || { at: 0, results: [] }) },
      { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }
  if (pathname === '/api/monitor' && method === 'GET') {
    return json(200, await gatusStatus(), { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }
  if ((pathname === '/monitor' || pathname === '/monitor.html') && method === 'GET') {
    return resp(200, monitorHtml(), {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...SECURITY_HEADERS,
    });
  }
  // AI 工作台与 CF 降级页同名隔离：服务器优先读取网关目录的完整工作台
  if ((pathname === '/ai' || pathname === '/ai.html') && method === 'GET') {
    let ai = null;
    try {
      ai = { body: await fsp.readFile(path.join(path.dirname(fileURLToPath(import.meta.url)), 'ai.html')), ct: MIME['.html'] };
    } catch { /* 回退站点静态降级页 */ }
    if (!ai) ai = await readStatic('/ai.html');
    if (!ai) return resp(404, 'MoX AI 工作台暂不可用', { 'content-type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    return resp(200, ai.body, {
      'content-type': ai.ct, 'cache-control': 'no-store', ...SECURITY_HEADERS,
    });
  }
  if ((pathname === '/wall' || pathname === '/wall.html') && method === 'GET') {
    let wall = null;
    try {
      wall = { body: await fsp.readFile(path.join(path.dirname(fileURLToPath(import.meta.url)), 'wall.html')), ct: MIME['.html'] };
    } catch { /* 回退站点静态降级页 */ }
    if (!wall) wall = await readStatic('/wall.html');
    if (!wall) return resp(404, 'MoX 共创墙暂不可用', { 'content-type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    return resp(200, wall.body, {
      'content-type': wall.ct, 'cache-control': 'no-store', ...SECURITY_HEADERS,
    });
  }
  if (pathname.startsWith('/api/ops/')) {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    const me = await fetchMe(req);
    if (!me.authed) return json(401, { ok: false, error: 'login_required' }, corsHeaders(req.headers.origin));
    if (!isOpsUser(me)) return json(403, { ok: false, error: 'ops_only' }, corsHeaders(req.headers.origin));
    const uid = userKey(me.user);
    if (pathname === '/api/ops/overview' && method === 'GET') {
      let ai = { ok: false };
      try { const r = await fetch(AI_UPSTREAM + '/api/version', { signal: AbortSignal.timeout(1500) }); if (r.ok) ai = { ok: true, version: (await r.json()).version, model: AI_MODEL }; } catch {}
      let redisLive = false;
      try { redisLive = (await redisCmd('PING')) === 'PONG'; } catch {}
      let sys = null;
      try {
        const load = fs.readFileSync('/proc/loadavg', 'utf8').trim().split(/\s+/).slice(0, 3).map(Number);
        const memTxt = fs.readFileSync('/proc/meminfo', 'utf8');
        const memVal = (k) => Number((memTxt.match(new RegExp('^' + k + ':\\s+(\\d+)', 'm')) || [0, 0])[1]) / 1024;
        const st = fs.statfsSync('/');
        sys = {
          load1_5_15: load, cpuCores: os.cpus().length,
          memMiB: { total: Math.round(memVal('MemTotal')), available: Math.round(memVal('MemAvailable')) },
          swapMiB: { total: Math.round(memVal('SwapTotal')), free: Math.round(memVal('SwapFree')) },
          diskGiB: { total: +(st.blocks * st.bsize / 1073741824).toFixed(1), free: +(st.bavail * st.bsize / 1073741824).toFixed(1) },
        };
      } catch {}
      return json(200, {
        ok: true, node: process.version, uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000),
        ai, redis: { ok: redisLive, ...redisState }, sys,
        probes: await getProbe(), audit: await getAuditLog(),
        quota: await getQuota(uid, true),
      }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    }
    if (pathname === '/api/ops/action' && method === 'POST') {
      let body;
      try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
      const action = String(body.action || '');
      let result = null;
      if (action === 'probe') result = await runProbe();
      else if (action === 'ai.ping') {
        const t0 = Date.now();
        const r = await fetch(AI_UPSTREAM + '/api/tags', { signal: AbortSignal.timeout(5000) });
        result = { ok: r.ok, status: r.status, ms: Date.now() - t0 };
      } else if (action === 'cache.clear') {
        try { await redisCmd('DEL', 'mox:probe:latest', 'mox:afdian:probe'); } catch {}
        result = { ok: true, cleared: ['mox:probe:latest', 'mox:afdian:probe'] };
      } else if (action === 'health.refresh') {
        result = await repoHealthSnapshot(true);
      } else return json(400, { error: 'unknown_action', allowed: ['probe', 'ai.ping', 'cache.clear', 'health.refresh'] });
      await auditLog(uid, action, body.detail || '');
      return json(200, { ok: true, action, result }, corsHeaders(req.headers.origin));
    }
    return json(404, { error: 'not_found' });
  }
  // ── 邮箱注册 / 登录（服务器自有发信，不依赖第三方 OAuth）───────────────
  if (pathname === '/api/auth/email/code' && method === 'POST') {
    const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,24}$/;
    let body;
    try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
    const email = String(body.email || '').trim().toLowerCase();
    const purpose = body.purpose === 'register' ? 'register' : 'login';
    if (!EMAIL_RE.test(email)) return json(400, { error: 'bad_email' });
    try {
      const r = await issueMailCode(email, purpose);
      if (!r.ok) return json(429, { error: 'resend_cooldown', cooldownSec: r.cooldownSec });
      return json(200, { ok: true, purpose, ttlSec: 300 }, corsHeaders(req.headers.origin));
    } catch (e) {
      return json(503, { ok: false, error: 'email_not_configured', detail: String(e.message || e) }, corsHeaders(req.headers.origin));
    }
  }
  if (pathname === '/api/auth/email/register' && method === 'POST') {
    const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,24}$/;
    let body;
    try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!EMAIL_RE.test(email)) return json(400, { error: 'bad_email' });
    if (password.length < 8 || password.length > 128) return json(400, { error: 'weak_password' });
    if (!await verifyMailCode(email, 'register', body.code)) return json(400, { error: 'invalid_code' });
    if (await getAccount(email)) return json(409, { error: 'email_exists' });
    const { salt, hash, iterations } = derivePassword(password);
    await putAccount(email, { email, salt, hash, iterations, role: 'user', name: email.split('@')[0], createdAt: Date.now() });
    const token = await createSession(email, 'user');
    await auditLog(email, 'auth.email_register', '');
    return json(200, { ok: true, token, user: { email, name: email.split('@')[0], role: 'user' } }, corsHeaders(req.headers.origin));
  }
  if (pathname === '/api/auth/email/login' || pathname === '/api/auth/password') {
    if (method !== 'POST') return json(405, { error: 'method_not_allowed' });
    let body;
    try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
    const email = String(body.email || body.account || '').trim().toLowerCase();
    const password = String(body.password || '');
    const acc = await getAccount(email);
    if (!acc || !verifyAccountPassword(acc, password)) return json(401, { ok: false, error: 'invalid_credentials' });
    const token = await createSession(email, acc.role || 'user');
    await auditLog(email, 'auth.email_login', '');
    return json(200, {
      ok: true, token,
      user: { email, name: acc.name || email.split('@')[0], role: acc.role || 'user' },
      adminPath: acc.role === 'admin' ? '/console' : '',
    }, corsHeaders(req.headers.origin));
  }
  if (pathname === '/api/auth/me' && method === 'GET') {
    const me = await fetchMe(req);
    return json(me.authed ? 200 : 401, me.authed ? { ok: true, user: me.user, adminPath: me.adminPath } : { ok: false, error: 'unauthorized' },
      { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }
  if (pathname === '/api/auth/logout' && method === 'POST') {
    const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    await destroySession(auth);
    return json(200, { ok: true }, corsHeaders(req.headers.origin));
  }

  // ── 授权闭环：订单号 + Ed25519 签名收据 + 幂等键（可重放不出错）─────────
  if (pathname === '/api/entitlement/grant' && method === 'POST') {
    let body;
    try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
    const { order_no, receipt, idempotency_key, device_token } = body;
    const pub = getGrantPublicKey();
    if (!pub) return json(503, { ok: false, error: 'grant_pubkey_not_configured' });
    if (!order_no || !receipt || !idempotency_key || !device_token) return json(400, { error: 'missing_fields' });
    const parts = String(receipt).split('.');
    if (parts.length !== 2) return json(400, { error: 'invalid_receipt' });
    let payload;
    try { payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); }
    catch { return json(400, { error: 'invalid_receipt' }); }
    let valid = false;
    try { valid = crypto.verify(null, Buffer.from(parts[0], 'utf8'), pub, Buffer.from(parts[1], 'base64url')); }
    catch { valid = false; }
    if (!valid) return json(400, { ok: false, error: 'receipt_signature_invalid' });
    if (String(payload.order_no) !== String(order_no) || String(payload.device_token) !== String(device_token)) {
      return json(400, { ok: false, error: 'receipt_mismatch' });
    }
    const idemHash = crypto.createHash('sha256').update(String(idempotency_key)).digest('hex');
    const idemKey = 'mox:grant:idem:' + idemHash;
    let existing = null;
    try { const s = await redisCmd('GET', idemKey); if (s) existing = JSON.parse(s); }
    catch { if (memoryGrants.has(idemKey)) existing = memoryGrants.get(idemKey); }
    if (existing) return json(200, { ok: true, idempotent: true, entitlement: existing }, corsHeaders(req.headers.origin));
    const ent = {
      order_no: String(order_no).slice(0, 120),
      device_token: String(device_token).slice(0, 120),
      tier: String(payload.tier || 'pro').slice(0, 40),
      exp: Number(payload.exp || 0),
      grantedAt: new Date().toISOString(),
      idempotency_key: idemHash,
    };
    let claimed = false;
    try { claimed = (await redisCmd('SET', idemKey, JSON.stringify(ent), 'NX', 'EX', String(86400 * 7))) === 'OK'; }
    catch { claimed = !memoryGrants.has(idemKey); memoryGrants.set(idemKey, ent); }
    if (!claimed) {
      try { const s = await redisCmd('GET', idemKey); if (s) existing = JSON.parse(s); } catch {}
      return json(200, { ok: true, idempotent: true, entitlement: existing || ent }, corsHeaders(req.headers.origin));
    }
    try { await redisCmd('SET', 'mox:entitlement:' + ent.device_token, JSON.stringify(ent)); }
    catch { memoryGrants.set('mox:entitlement:' + ent.device_token, ent); }
    await auditLog('grant', 'entitlement.grant', `${ent.order_no} → ${ent.tier}`);
    return json(200, { ok: true, idempotent: false, entitlement: ent }, corsHeaders(req.headers.origin));
  }
  if (pathname === '/api/entitlement' && method === 'GET') {
    const device = String(u.searchParams.get('device_token') || '').replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 120);
    if (!device) return json(400, { error: 'missing_device_token' });
    let ent = null;
    try { const s = await redisCmd('GET', 'mox:entitlement:' + device); if (s) ent = JSON.parse(s); }
    catch { ent = memoryGrants.get('mox:entitlement:' + device) || null; }
    return json(200, { ok: true, entitlement: ent }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }

  // ── 管理员统一控制台（全站状态 + 全仓 Issue 根因 + 一键运维）───────────
  if (pathname === '/api/console/overview' && method === 'GET') {
    const me = await fetchMe(req);
    if (!me.authed) return json(401, { ok: false, error: 'login_required' }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    if (!isOpsUser(me)) return json(403, { ok: false, error: 'admin_only' }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
    let ai = { ok: false, model: AI_MODEL };
    try { const r = await fetch(AI_UPSTREAM + '/api/version', { signal: AbortSignal.timeout(1500) }); if (r.ok) ai = { ok: true, model: AI_MODEL, version: (await r.json()).version }; } catch {}
    let redisLive = false;
    try { redisLive = (await redisCmd('PING')) === 'PONG'; } catch {}
    let sys = null;
    try {
      const load = fs.readFileSync('/proc/loadavg', 'utf8').trim().split(/\s+/).slice(0, 3).map(Number);
      const memTxt = fs.readFileSync('/proc/meminfo', 'utf8');
      const memVal = (k) => Number((memTxt.match(new RegExp('^' + k + ':\\s+(\\d+)', 'm')) || [0, 0])[1]) / 1024;
      const st = fs.statfsSync('/');
      sys = {
        load1_5_15: load, cpuCores: os.cpus().length,
        memMiB: { total: Math.round(memVal('MemTotal')), available: Math.round(memVal('MemAvailable')) },
        swapMiB: { total: Math.round(memVal('SwapTotal')), free: Math.round(memVal('SwapFree')) },
        diskGiB: { total: +(st.blocks * st.bsize / 1073741824).toFixed(1), free: +(st.bavail * st.bsize / 1073741824).toFixed(1) },
      };
    } catch {}
    return json(200, {
      ok: true, node: process.version, uptimeSec: Math.floor((Date.now() - STARTED_AT) / 1000),
      user: me.user, adminPath: me.adminPath,
      gateway: { ok: true }, redis: { ok: redisLive, ...redisState },
      ai, wall: await wallPublicStatus(), monitor: await gatusStatus(), sys,
      probes: await getProbe(), audit: await getAuditLog(),
      quota: await getQuota(userKey(me.user), true),
      repoHealth: await repoHealthSnapshot(u.searchParams.get('refresh') === '1'),
    }, { 'cache-control': 'no-store', ...corsHeaders(req.headers.origin) });
  }
  if (pathname === '/api/console/action' && method === 'POST') {
    const me = await fetchMe(req);
    if (!me.authed) return json(401, { ok: false, error: 'login_required' }, corsHeaders(req.headers.origin));
    if (!isOpsUser(me)) return json(403, { ok: false, error: 'admin_only' }, corsHeaders(req.headers.origin));
    let body;
    try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
    const action = String(body.action || '');
    const uid = userKey(me.user);
    let result = null;
    if (action === 'probe') result = await runProbe();
    else if (action === 'ai.ping') {
      const t0 = Date.now();
      const r = await fetch(AI_UPSTREAM + '/api/tags', { signal: AbortSignal.timeout(5000) });
      result = { ok: r.ok, status: r.status, ms: Date.now() - t0 };
    } else if (action === 'cache.clear') {
      try { await redisCmd('DEL', 'mox:probe:latest', 'mox:afdian:probe'); } catch {}
      result = { ok: true, cleared: ['mox:probe:latest', 'mox:afdian:probe'] };
    } else if (action === 'health.refresh') result = await repoHealthSnapshot(true);
    else return json(400, { error: 'unknown_action', allowed: ['probe', 'ai.ping', 'cache.clear', 'health.refresh'] });
    await auditLog(uid, action, body.detail || '');
    return json(200, { ok: true, action, result }, corsHeaders(req.headers.origin));
  }
  if ((pathname === '/console' || pathname === '/console.html') && method === 'GET') {
    let page = null;
    try { page = await fsp.readFile(path.join(EDGE_DIR, 'console.html')); }
    catch { /* 未部署控制台页 */ }
    if (!page) return resp(404, 'MoX 管理控制台暂不可用', { 'content-type': 'text/plain; charset=utf-8', ...SECURITY_HEADERS });
    return resp(200, page, {
      'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
      'x-robots-tag': 'noindex, nofollow, noarchive', ...SECURITY_HEADERS,
    });
  }
  if (pathname === '/api/afdian-probe' && method === 'GET') {
    return json(200, await afdianProbe(u.searchParams.get('fresh') === '1'),
      { 'cache-control': 'public, max-age=120', ...corsHeaders(req.headers.origin) });
  }
  if (pathname === '/contact') {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    if (method === 'GET') {
      const nonce = crypto.randomUUID();
      const ts = Date.now();
      const sig = hmacHex(challengeSecret(), `${nonce}.${ts}.${clientIp(req)}`);
      return json(200, { nonce, ts, sig, difficulty: POW_DIFFICULTY });
    }
    if (method === 'POST') {
      let body = {};
      try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { body = {}; }
      const humanErr = await verifyHuman(req, body);
      if (humanErr) {
        const status = humanErr === 'missing_captcha' ? 400 : humanErr === 'challenge_unavailable' ? 503 : 403;
        return json(status, { error: humanErr });
      }
      if (!(await fetchMeAuthed(req))) return json(403, { error: 'login_required' });
      if (!ENV.CONTACT_MAIL) return json(500, { error: 'contact_not_configured' });
      return json(200, { mail: ENV.CONTACT_MAIL });
    }
  }
  if (pathname.startsWith('/submit/')) {
    if (method === 'OPTIONS') return resp(204, '', corsHeaders(req.headers.origin));
    const ip = clientIp(req);
    if (pathname === '/submit/progress' && method === 'GET') {
      const rl = await edgeRate(ip, EDGE_MAX_PROGRESS);
      if (rl.limited) return rateHeaders(json(429, { error: 'too_many_requests' }), rl, EDGE_MAX_PROGRESS);
      const ticket = u.searchParams.get('ticket') || '';
      if (!/^[A-Za-z0-9_-]{32,128}$/.test(ticket)) return json(400, { error: 'bad_ticket' });
      const up = await upstreamPost('/contact/progress?ticket=' + encodeURIComponent(ticket), { method: 'GET' });
      const out = { status: up.status, headers: { ...up.headers }, body: up.body };
      return rateHeaders(out, rl, EDGE_MAX_PROGRESS);
    }
    const kind = pathname === '/submit/message' ? 'message' : pathname === '/submit/report' ? 'report' : null;
    if (kind && method === 'POST') {
      const max = kind === 'message' ? EDGE_MAX_MESSAGE : EDGE_MAX_REPORT;
      const rl = await edgeRate(ip, max);
      if (rl.limited) return rateHeaders(json(429, { error: 'too_many_requests' }), rl, max);
      if (bodyBuf.length > 18000) return json(413, { error: 'payload_too_large' });
      let body;
      try { body = JSON.parse(bodyBuf.toString('utf8') || '{}'); } catch { return json(400, { error: 'invalid_json' }); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return json(400, { error: 'invalid_json' });
      const humanErr = await verifyHuman(req, body);
      if (humanErr) {
        const status = humanErr === 'missing_captcha' ? 400 : humanErr === 'challenge_unavailable' ? 503 : 403;
        return json(status, { error: humanErr });
      }
      if (kind === 'message') {
        if (!(await fetchMeAuthed(req))) return json(403, { error: 'login_required' });
      }
      const target = kind === 'message' ? '/contact/messages' : '/contact/report';
      const h = { 'content-type': 'application/json', 'x-mox-edge-verified': '1' };
      if (req.headers.authorization) h.authorization = req.headers.authorization;
      if (req.headers.cookie) h.cookie = req.headers.cookie;
      const up = await upstreamPost(target, { method: 'POST', headers: h, body: JSON.stringify(cleanBody(body, kind)) });
      return rateHeaders({ status: up.status, headers: { ...up.headers }, body: up.body }, rl, max);
    }
    return json(404, { error: 'not_found' });
  }

  // 4) 静态/动态分流（等价 [[path]].js）
  let out;
  const asResp = (s) => s ? {
    status: 200,
    headers: {
      'content-type': s.ct,
      'cache-control': /\.(?:js|mjs|cjs|css)$/i.test(pathname) ? 'public, max-age=43200'
        : /\.(?:png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf)$/i.test(pathname) ? 'public, max-age=2592000'
        : 'public, max-age=300',
    },
    body: s.body,
  } : null;
  if (isStaticAsset(pathname)) {
    out = asResp(await readStatic(pathname));
    if (!out) out = await proxyUpstream(method, pathname, u.search, req, bodyBuf);
  } else {
    // 无扩展名：先探测 .html / index.html
    const candidates = [pathname + '.html', pathname.replace(/\/$/, '') + '/index.html'];
    out = null;
    for (const c of candidates) {
      out = asResp(await readStatic(c));
      if (out) break;
    }
    if (!out) out = await proxyUpstream(method, pathname, u.search, req, bodyBuf);
  }

  // 5) 统一安全头 + HTML 改写注入
  const headers = new Headers();
  for (const [k, v] of Object.entries(out.headers || {})) {
    if (k.toLowerCase() === 'set-cookie') {
      const arr = Array.isArray(v) ? v : [v];
      for (const c of arr) headers.append('set-cookie', c);
    } else headers.set(k, v);
  }
  applySecurityHeaders(headers);
  const ct = headers.get('content-type') || '';
  let body = out.body;
  if (ct.includes('text/html')) {
    headers.set('cache-control', 'no-store');
    headers.set('vary', 'Accept-Language, Cookie');
    body = Buffer.from(transformHtml(body.toString('utf8'), region, routePref));
  }
  for (const c of setCookies) headers.append('set-cookie', c);
  return { status: out.status, headers, body };
}

// ── HTTP 服务启动 ────────────────────────────────────────────────────────
const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyBuf = Buffer.concat(chunks);
    const out = await handle(req, bodyBuf);
    const hdrs = out.headers instanceof Headers ? out.headers : new Headers(out.headers);
    const setCookies = typeof hdrs.getSetCookie === 'function' ? hdrs.getSetCookie() : [];
    hdrs.forEach((v, k) => { if (k.toLowerCase() !== 'set-cookie') res.setHeader(k, v); });
    if (setCookies.length) res.setHeader('set-cookie', setCookies);
    res.writeHead(out.status);
    res.end(req.method === 'HEAD' ? undefined : out.body);
  } catch (e) {
    console.error('[mox-edge] error:', e);
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'application/json; charset=utf-8', ...SECURITY_HEADERS });
      res.end(JSON.stringify({ error: 'edge_internal_error', detail: String(e) }));
    }
  }
});
ensureAdminAccount().catch((e) => console.error('[mox-edge] admin account init failed:', e.message));
server.listen(PORT, HOST, () => {
  console.log(`[mox-edge] listening http://${HOST}:${PORT} root=${ROOT}`);
  console.log(`[mox-edge] upstreams=${upstreamCandidates().join(',')}`);
  console.log(`[mox-edge] status_auth=${STATUS_TOKEN ? 'bearer' : 'disabled'} email_auth=${ADMIN_EMAIL ? 'enabled' : 'disabled'}`);
});
