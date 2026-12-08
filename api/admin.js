// Admin API for /admin. Every data action needs the signed session cookie.
// Env: DATABASE_URL, ADMIN_PASSWORD (12+ characters).
import { db, readBody, clientIp, clip, passwordOk, setSession, clearSession, isAuthed } from './_lib.js';

const TYPES = {
  leads: {
    table: 'graham.leads',
    stages: ['New', 'Contacted', 'Statements received', 'Pre-approved', 'Closed', 'Lost'],
    cols: ['id', 'created_at', 'source', 'name', 'phone', 'email', 'years', 'biz', 'what', 'best_time', 'note', 'consent_at', 'stage', 'notes', 'follow_up', 'updated_at'],
  },
  partners: {
    table: 'graham.partners',
    stages: ['To contact', 'Contacted', 'Meeting set', 'Referring', 'Not interested'],
    cols: ['id', 'created_at', 'name', 'category', 'address', 'city', 'state', 'zip', 'phone', 'website', 'area', 'source', 'stage', 'notes', 'follow_up', 'updated_at'],
  },
};

function csvCell(v) {
  if (v == null) return '';
  let s = v instanceof Date ? v.toISOString() : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // stop spreadsheet formulas
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  const body = req.method === 'POST' ? readBody(req) : {};
  const action = req.method === 'POST' ? body.action : req.query.action;

  try {
    if (req.method === 'POST' && action === 'login') {
      const ip = clientIp(req) || 'unknown';
      const pool = db();
      const { rows } = await pool.query(
        "select count(*) filter (where ip = $1)::int mine, count(*)::int alln from graham.login_attempts where not ok and at > now() - interval '15 minutes'", [ip]);
      if (rows[0].mine >= 8 || rows[0].alln >= 40) return res.status(429).json({ ok: false, error: 'Too many tries. Wait 15 minutes.' });
      const ok = passwordOk(body.password);
      await pool.query('insert into graham.login_attempts (ip, ok) values ($1, $2)', [ip, ok]);
      if (!ok) {
        await new Promise((r) => setTimeout(r, 800));
        return res.status(401).json({ ok: false, error: process.env.ADMIN_PASSWORD ? 'Wrong password.' : 'Admin password isn’t set up yet.' });
      }
      setSession(res);
      return res.status(200).json({ ok: true });
    }
    if (req.method === 'POST' && action === 'logout') { clearSession(res); return res.status(200).json({ ok: true }); }
    if (action === 'me') return res.status(200).json({ ok: true, authed: isAuthed(req) });

    if (!isAuthed(req)) return res.status(401).json({ ok: false, error: 'Please sign in.' });
    // CSRF guard on writes: JSON only (cookie is also SameSite=Strict).
    if (req.method === 'POST' && !String(req.headers['content-type'] || '').includes('application/json')) {
      return res.status(415).json({ ok: false });
    }
    const t = TYPES[req.method === 'POST' ? body.type : req.query.type];
    if (!t) return res.status(400).json({ ok: false, error: 'Unknown list.' });
    const pool = db();

    if (req.method === 'GET' && (action === 'list' || action === 'csv')) {
      const { rows } = await pool.query(`select ${t.cols.join(',')} from ${t.table} order by created_at desc limit 5000`);
      if (action === 'list') return res.status(200).json({ ok: true, stages: t.stages, rows });
      const out = [t.cols.join(',')].concat(rows.map((r) => t.cols.map((c) => csvCell(r[c])).join(','))).join('\r\n');
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${req.query.type}-${new Date().toISOString().slice(0, 10)}.csv"`);
      return res.status(200).send('﻿' + out);
    }

    if (req.method === 'POST' && action === 'update') {
      const id = Number(body.id);
      if (!Number.isInteger(id)) return res.status(400).json({ ok: false });
      const sets = [], vals = [];
      if ('stage' in body) {
        if (!t.stages.includes(body.stage)) return res.status(400).json({ ok: false, error: 'Unknown stage.' });
        vals.push(body.stage); sets.push(`stage = $${vals.length}`);
      }
      if ('notes' in body) { vals.push(clip(body.notes, 5000)); sets.push(`notes = $${vals.length}`); }
      if ('follow_up' in body) {
        const f = body.follow_up ? String(body.follow_up) : null;
        if (f && !/^\d{4}-\d{2}-\d{2}$/.test(f)) return res.status(400).json({ ok: false });
        vals.push(f); sets.push(`follow_up = $${vals.length}`);
      }
      if (!sets.length) return res.status(400).json({ ok: false });
      vals.push(id);
      const { rows } = await pool.query(
        `update ${t.table} set ${sets.join(', ')}, updated_at = now() where id = $${vals.length} returning ${t.cols.join(',')}`, vals);
      return res.status(200).json({ ok: true, row: rows[0] || null });
    }

    if (req.method === 'POST' && action === 'add' && t === TYPES.partners) {
      const name = String(body.name || '').trim();
      if (!name) return res.status(400).json({ ok: false, error: 'Add a business name.' });
      const { rows } = await pool.query(
        `insert into graham.partners (name, category, address, city, state, zip, phone, website, area, source)
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,'manual') returning ${t.cols.join(',')}`,
        [clip(name, 200), clip(body.category, 60), clip(body.address, 200), clip(body.city, 80), clip(body.state || 'VA', 2),
         clip(body.zip, 10), clip(body.phone, 40), clip(body.website, 300), clip(body.city, 80)]);
      return res.status(200).json({ ok: true, row: rows[0] });
    }

    return res.status(400).json({ ok: false });
  } catch (e) {
    console.error('admin error', e.message);
    return res.status(500).json({ ok: false, error: 'Server error.' });
  }
}
