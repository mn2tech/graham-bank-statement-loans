// Request-a-call form handler: saves every request to the database, then (optionally) emails Graham.
// Env: DATABASE_URL (required). Email is off until all three are set:
//   RESEND_API_KEY, LEAD_EMAIL_TO (Graham's address), LEAD_FROM_EMAIL (sender on a Resend-verified domain).
import { db, readBody, clientIp, clip } from './_lib.js';

const CONSENT_TEXT = 'I agree that Graham Pruitt of ALCOVA Mortgage may contact me by phone, text or email about this request, including with automated technology. Consent isn\'t a condition of any purchase. Message and data rates may apply; reply STOP to opt out of texts.';
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const d = readBody(req);
  if (d.company_site) return res.status(200).json({ ok: true }); // honeypot: pretend success, save nothing
  const name = String(d.name || '').trim(), email = String(d.email || '').trim(), phone = String(d.phone || '').trim();
  if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || phone.replace(/\D/g, '').length < 10 || d.consent !== true) {
    return res.status(400).json({ ok: false });
  }
  const ip = clientIp(req);
  try {
    const pool = db();
    // Light flood guard: at most 5 requests per IP per hour.
    if (ip) {
      const { rows } = await pool.query("select count(*)::int n from graham.leads where ip = $1 and created_at > now() - interval '1 hour'", [ip]);
      if (rows[0].n >= 5) return res.status(429).json({ ok: false });
    }
    const src = clip(String(d.src || 'direct').replace(/[^\w.\-]/g, '').toLowerCase() || 'direct', 60);
    await pool.query(
      `insert into graham.leads (source, name, phone, email, years, biz, what, best_time, note, consent_at, consent_text, ip, user_agent)
       values ($1,$2,$3,$4,$5,$6,$7,$8,$9, now(), $10, $11, $12)`,
      [src, clip(name, 120), clip(phone, 40), clip(email, 200), clip(d.years, 60), clip(d.biz, 60), clip(d.what, 200),
       clip(d.time, 40), clip(d.note, 2000), CONSENT_TEXT, ip, clip(req.headers['user-agent'], 300)]
    );
  } catch (e) {
    console.error('lead save failed', e.message);
    return res.status(500).json({ ok: false });
  }

  const { RESEND_API_KEY, LEAD_EMAIL_TO, LEAD_FROM_EMAIL } = process.env;
  if (RESEND_API_KEY && LEAD_EMAIL_TO && LEAD_FROM_EMAIL) {
    const rows = [['Name', name], ['Phone', phone], ['Email', email], ['Self-employed for', d.years],
      ['Business type', d.biz], ['Business', d.what], ['Best time to call', d.time], ['Notes', d.note], ['Source', d.src || 'direct']];
    const html = '<h2>New bank statement loan call request</h2><table>' +
      rows.map(([k, v]) => `<tr><td><b>${esc(k)}</b></td><td>${esc(v)}</td></tr>`).join('') + '</table>' +
      '<p>Saved in your admin page as a New lead.</p>';
    try {
      await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: { Authorization: `Bearer ${RESEND_API_KEY}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ from: LEAD_FROM_EMAIL, to: LEAD_EMAIL_TO, reply_to: email,
          subject: `Call request: ${name.slice(0, 80)}`, html }),
      });
    } catch (e) { console.error('lead email failed', e.message); }
  }
  return res.status(200).json({ ok: true });
}
