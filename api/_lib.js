// Shared helpers for the server functions. Files starting with "_" are not deployed as routes.
import pg from 'pg';
import crypto from 'node:crypto';

let pool;
export function db() {
  if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL not set');
  if (!pool) {
    pool = new pg.Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
      max: 1,
      idleTimeoutMillis: 5000,
    });
  }
  return pool;
}

export function readBody(req) {
  const b = req.body;
  if (!b) return {};
  if (typeof b === 'string') { try { return JSON.parse(b); } catch { return {}; } }
  return b;
}

export function clientIp(req) {
  return String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || null;
}

export const clip = (v, n = 500) => (v == null ? null : String(v).slice(0, n));

// ---- Admin session: HMAC-signed, HttpOnly cookie. Secret derived from ADMIN_PASSWORD (+ optional ADMIN_SESSION_SECRET),
// so changing the password signs everyone out.
const COOKIE = 'gadmin';
const TTL_S = 12 * 3600;
function key() {
  const p = process.env.ADMIN_PASSWORD || '';
  return crypto.createHash('sha256').update('graham-admin|' + p + '|' + (process.env.ADMIN_SESSION_SECRET || '')).digest();
}
function sign(s) { return crypto.createHmac('sha256', key()).update(s).digest('base64url'); }

export function passwordOk(given) {
  const p = process.env.ADMIN_PASSWORD;
  if (!p || p.length < 12 || typeof given !== 'string') return false;
  const a = crypto.createHash('sha256').update(given).digest();
  const b = crypto.createHash('sha256').update(p).digest();
  return crypto.timingSafeEqual(a, b);
}

export function setSession(res) {
  const exp = Math.floor(Date.now() / 1000) + TTL_S;
  const v = `${exp}.${sign(String(exp))}`;
  res.setHeader('Set-Cookie', `${COOKIE}=${v}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${TTL_S}`);
}
export function clearSession(res) {
  res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`);
}
export function isAuthed(req) {
  if (!process.env.ADMIN_PASSWORD) return false;
  const m = String(req.headers.cookie || '').match(new RegExp(`(?:^|;\\s*)${COOKIE}=([^;]+)`));
  if (!m) return false;
  const [exp, sig] = m[1].split('.');
  if (!exp || !sig || Number(exp) < Date.now() / 1000) return false;
  const want = sign(exp);
  return sig.length === want.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want));
}
