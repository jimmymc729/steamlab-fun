/* MoveIt.fun teacher accounts. Runs as a Cloudflare Pages Function at /api/...
   Settings: DB (D1 database), RESEND_API_KEY (secret), FROM_EMAIL, ALLOWED_EMAILS (comma list, or * for everyone).
   Rules this file keeps: only teachers sign in, students are numbers, and any field not listed in clean() is thrown away. */
const MIN = 60e3, DAY = 864e5;
const KEEP = 400 * DAY;                         // results, and accounts nobody uses, are erased after this long
const CODE_LIFE = 10 * MIN, CODE_TRIES = 5;
const MAX_ROWS = 200, MAX_STORED = 60000, PAGE = 500;
const COOKIE = '__Host-moveit';

export async function onRequest({ request, env }) {
  try {
    const path = new URL(request.url).pathname.replace(/^\/api\/?/, '').replace(/\/$/, '');
    const go = ROUTES[`${request.method} ${path}`];
    if (!go) throw oops(404, 'Not found.');
    if (!env.DB || !secret(env)) throw oops(503, 'Accounts are not set up yet.');
    if (request.method !== 'GET') {             // only our own pages may change anything
      if (request.headers.get('Origin') !== new URL(request.url).origin) throw oops(403, 'Please use moveit.fun.');
      if (!/^application\/json/i.test(request.headers.get('Content-Type') || '')) throw oops(415, 'Wrong kind of request.');
    }
    return await go(request, env);
  } catch (e) {
    if (e.status) return json({ error: e.message }, e.status);
    console.error('api', e && e.message);       // never log the request: it can hold an email address
    return json({ error: 'Something went wrong. Please try again.' }, 500);
  }
}

const ROUTES = {
  /* send a sign-in code. The answer is the same whether or not the address is on the list */
  async 'POST code'(request, env) {
    const now = Date.now(), email = cleanEmail((await body(request)).email), db = env.DB;
    const ip = await hmac(env, 'ip:' + (request.headers.get('CF-Connecting-IP') || ''));
    await db.prepare('DELETE FROM codes WHERE created < ?').bind(now - DAY).run();
    const n = await db.prepare(`SELECT COALESCE(SUM(email = ?1 AND created > ?2), 0) mine, COALESCE(SUM(email = ?1 AND created > ?3), 0) justNow,
      COALESCE(SUM(ip_hash = ?4 AND created > ?2), 0) ip, COUNT(*) total FROM codes`).bind(email, now - 60 * MIN, now - 30e3, ip).first();
    if (n.justNow) throw oops(429, 'A code was just requested. Wait half a minute, then try again.');
    if (n.mine >= 5 || n.ip >= 20) throw oops(429, 'Too many codes requested. Try again in an hour.');
    if (n.total >= 90) throw oops(429, 'We can’t send more codes today. Please try again tomorrow.');
    const code = sixDigits(), id = token(), ok = allowed(env, email);
    await db.prepare('INSERT INTO codes (id, email, code_hash, ip_hash, created, expires) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(id, email, ok ? await hmac(env, `code:${email}:${code}`) : '-', ip, now, now + CODE_LIFE).run();
    if (ok) {
      const sent = await sendCode(env, email, code);
      if (!sent) { await db.prepare('UPDATE codes SET used = 1 WHERE id = ?').bind(id).run(); throw oops(502, 'The email didn’t send. Please try again in a minute.'); }
    }
    return json({ ok: true });
  },

  async 'POST signin'(request, env) {
    const now = Date.now(), b = await body(request), email = cleanEmail(b.email), code = String(b.code || '').replace(/\D/g, ''), db = env.DB;
    if (code.length !== 6) throw oops(400, 'The code has 6 numbers.');
    // count the try first, in one step, so many guesses at once can't slip past the limit
    const row = await db.prepare(`UPDATE codes SET tries = tries + 1 WHERE id = (SELECT id FROM codes WHERE email = ? ORDER BY created DESC LIMIT 1)
      AND used = 0 AND expires > ? AND tries < ? RETURNING id, code_hash`).bind(email, now, CODE_TRIES).first();
    if (!row) throw oops(400, 'That code has run out. Ask for a new one.');
    if (!same(row.code_hash, await hmac(env, `code:${email}:${code}`))) throw oops(400, 'That code isn’t right. Check the email and try again.');
    const took = await db.prepare('UPDATE codes SET used = 1 WHERE id = ? AND used = 0 RETURNING id').bind(row.id).first();
    if (!took || !allowed(env, email)) throw oops(400, 'That code has run out. Ask for a new one.');
    await db.prepare('INSERT INTO teachers (id, email, created, seen) VALUES (?1, ?2, ?3, ?3) ON CONFLICT (email) DO UPDATE SET seen = ?3').bind(token(), email, now).run();
    const me = await db.prepare('SELECT id FROM teachers WHERE email = ?').bind(email).first();
    const tok = token(), life = b.stay === true ? 30 * DAY : DAY / 2;
    await db.prepare('INSERT INTO sessions (token_hash, teacher, expires) VALUES (?, ?, ?)').bind(await sha(tok), me.id, now + life).run();
    await tidy(env, now);
    return json({ ok: true }, 200, `${COOKIE}=${tok}; Path=/; Secure; HttpOnly; SameSite=Strict${b.stay === true ? `; Max-Age=${life / 1000}` : ''}`);
  },

  async 'GET me'(request, env) { await teacher(request, env); return json({ ok: true }); },

  async 'POST signout'(request, env) {
    const tok = cookie(request);
    if (tok) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha(tok)).run();
    return json({ ok: true }, 200, `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`);
  },

  async 'POST save'(request, env) {
    const me = await teacher(request, env), b = await body(request), now = Date.now(), db = env.DB;
    if (!Array.isArray(b.rows) || b.rows.length > MAX_ROWS) throw oops(400, 'Too many results at once.');
    const rows = b.rows.map(r => clean(r, now)).filter(Boolean);
    const n = (await db.prepare('SELECT COUNT(*) n FROM results WHERE teacher = ?').bind(me).first()).n;
    if (n + rows.length > MAX_STORED) throw oops(409, 'This account is full. Delete a student you no longer need.');
    // one statement for the whole lot: the free plan allows 50 database calls per request
    if (rows.length) await db.prepare(`INSERT OR IGNORE INTO results (teacher, id, student, t, game, subject, topic, level, q, ok, wrong, sec, mode, side, v, u)
      SELECT ?1, j.value ->> 'id', j.value ->> 'student', j.value ->> 't', j.value ->> 'game', j.value ->> 'subject', j.value ->> 'topic', j.value ->> 'level', j.value ->> 'q', j.value ->> 'ok',
        j.value ->> 'wrong', j.value ->> 'sec', j.value ->> 'mode', j.value ->> 'side', j.value ->> 'v', j.value ->> 'u'
      FROM json_each(?2) j WHERE (j.value ->> 'student') NOT IN (SELECT student FROM gone WHERE teacher = ?1)`).bind(me, JSON.stringify(rows)).run();
    return json({ ok: true, saved: rows.length, skipped: b.rows.length - rows.length });
  },

  async 'GET load'(request, env) {
    const me = await teacher(request, env), after = Math.max(0, Math.floor(+new URL(request.url).searchParams.get('after')) || 0), db = env.DB;
    const { results } = await db.prepare('SELECT seq, id, student, t, game, subject, topic, level, q, ok, wrong, sec, mode, side, v, u FROM results WHERE teacher = ? AND seq > ? ORDER BY seq LIMIT ?').bind(me, after, PAGE).all();
    const gone = (await db.prepare('SELECT student FROM gone WHERE teacher = ?').bind(me).all()).results.map(x => x.student);
    return json({ rows: results, gone, more: results.length === PAGE, after: results.length ? results[results.length - 1].seq : after });
  },

  /* delete one student everywhere */
  async 'POST forget'(request, env) {
    const me = await teacher(request, env), s = studentNo((await body(request)).student);
    if (s == null) throw oops(400, 'Which student?');
    await env.DB.batch([
      env.DB.prepare('INSERT OR IGNORE INTO gone (teacher, student, t) VALUES (?, ?, ?)').bind(me, s, Date.now()),
      env.DB.prepare('DELETE FROM results WHERE teacher = ? AND student = ?').bind(me, s)
    ]);
    return json({ ok: true });
  },

  /* delete the account and everything in it */
  async 'POST wipe'(request, env) {
    const me = await teacher(request, env);
    if ((await body(request)).sure !== 'delete everything') throw oops(400, 'Please confirm first.');
    await env.DB.batch(erase(env, me));
    return json({ ok: true }, 200, `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0`);
  }
};

/* ---------- what may be stored ---------- */
const LINE_TOPICS = ['count', 'add', 'sub', 'miss', 'skip'];
const MOVE_TOPICS = ['Reaching up', 'Reaching out', 'Reaching across', 'One-foot balance'];
const num = (v, lo, hi) => v == null || v === '' || !Number.isFinite(+v) ? null : Math.min(hi, Math.max(lo, +v));
const studentNo = v => Number.isInteger(v) && v >= 100000 && v <= 999999 ? v : null;
function clean(r, now) {
  if (!r || typeof r !== 'object') return null;
  const student = studentNo(r.student), id = String(r.id || ''), t = num(r.t, 0, now + DAY), line = r.game === 'line', reach = r.game === 'reach';
  if (student == null || !/^[a-z0-9]{12,40}$/.test(id) || !t || t < now - KEEP || !(line || reach)) return null;
  const topic = String(r.topic || ''), q = String(r.q || ''), side = reach && (r.side === 'left' || r.side === 'right') ? r.side : null;
  if (line ? !LINE_TOPICS.includes(topic) : !MOVE_TOPICS.includes(topic)) return null;
  return {
    id, student, t: Math.round(t), game: r.game, subject: line ? 'math' : 'move', topic, level: num(r.level, 1, 3), ok: r.ok ? 1 : 0, side,
    // only number sentences and our own movement labels: anything with other words in it is dropped
    q: (line ? LINE_Q : /^(left|right) (hand|foot, \d{1,2} seconds)$/).test(q) ? q : null,
    wrong: /^-?\d{1,4}$/.test(String(r.wrong ?? '')) ? String(r.wrong) : null,
    sec: num(r.sec, 0, 3600), mode: ['touch', 'jump', 'camera'].includes(r.mode) ? r.mode : null,
    v: reach ? num(r.v, 0, 360) : null, u: reach && r.v != null && (r.u === 's' || r.u === '°') ? r.u : null
  };
}
const LINE_Q = /^(Hop to \d{1,3}|Count by \d{1,2}s to \d{1,3}|\d{1,3} [+−] [\d?]{1,3} = [\d?]{1,3})$/;

/* ---------- helpers ---------- */
const oops = (status, message) => Object.assign(new Error(message), { status });
function json(o, status = 200, setCookie) {
  const h = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
  if (setCookie) h['Set-Cookie'] = setCookie;
  return new Response(JSON.stringify(o), { status, headers: h });
}
async function body(request) {
  const s = await request.text(); if (s.length > 100000) throw oops(413, 'That’s too much at once.');
  try { const o = JSON.parse(s); if (o && typeof o === 'object' && !Array.isArray(o)) return o; } catch (e) {}
  throw oops(400, 'That didn’t come through. Please try again.');
}
function cleanEmail(v) {
  const e = String(v || '').trim().toLowerCase();
  if (e.length > 200 || !/^[^\s@<>"',;:]+@[^\s@<>"',;:]+\.[a-z]{2,}$/.test(e)) throw oops(400, 'Please check the email address.');
  return e;
}
const allowed = (env, email) => { const l = String(env.ALLOWED_EMAILS || '').toLowerCase().split(',').map(x => x.trim()); return l.includes('*') || l.includes(email); };
function cookie(request) { const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-z0-9]{20,80})(?:;|$)')); return m ? m[1] : null; }
async function teacher(request, env) {
  const tok = cookie(request);
  const s = tok && await env.DB.prepare('SELECT s.teacher, t.email FROM sessions s JOIN teachers t ON t.id = s.teacher WHERE s.token_hash = ? AND s.expires > ?').bind(await sha(tok), Date.now()).first();
  if (!s || !allowed(env, s.email)) throw oops(401, 'Please sign in again.');
  return s.teacher;
}
const erase = (env, id) => ['results', 'gone', 'sessions'].map(x => env.DB.prepare(`DELETE FROM ${x} WHERE teacher = ?`).bind(id))
  .concat(env.DB.prepare('DELETE FROM codes WHERE email = (SELECT email FROM teachers WHERE id = ?)').bind(id), env.DB.prepare('DELETE FROM teachers WHERE id = ?').bind(id));
async function tidy(env, now) {
  const db = env.DB;
  await db.batch([db.prepare('DELETE FROM sessions WHERE expires < ?').bind(now), db.prepare('DELETE FROM results WHERE t < ?').bind(now - KEEP), db.prepare('DELETE FROM gone WHERE t < ?').bind(now - KEEP)]);
  for (const x of (await db.prepare('SELECT id FROM teachers WHERE seen < ? LIMIT 4').bind(now - KEEP).all()).results) await db.batch(erase(env, x.id));
}
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const secret = env => env.SECRET || env.RESEND_API_KEY || '';   // only protects codes that live for 10 minutes, so it can change at any time
const enc = s => new TextEncoder().encode(s);
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc(s)));
async function hmac(env, s) { const k = await crypto.subtle.importKey('raw', enc(secret(env)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return hex(await crypto.subtle.sign('HMAC', k, enc(s))); }
const token = () => hex(crypto.getRandomValues(new Uint8Array(24)));
function sixDigits() { const a = new Uint32Array(1); do crypto.getRandomValues(a); while (a[0] >= 4294000000); return String(a[0] % 1e6).padStart(6, '0'); }
function same(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; }
async function sendCode(env, email, code) {
  if (!env.RESEND_API_KEY) return false;
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST', headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: env.FROM_EMAIL || 'MoveIt.fun <signin@moveit.fun>', to: [email], subject: `${code} is your MoveIt.fun code`,
      text: `Your MoveIt.fun sign-in code is ${code}\n\nType it on the screen where you’re signing in. It works for 10 minutes.\n\nIf you didn’t ask for this, you can ignore this email.`,
      html: `<div style="font-family:system-ui,sans-serif;font-size:17px;color:#141a2e;max-width:460px"><p>Your MoveIt.fun sign-in code is</p><p style="font-size:38px;font-weight:700;letter-spacing:6px;margin:12px 0">${code}</p><p>Type it on the screen where you’re signing in. It works for 10 minutes.</p><p style="color:#5a6480;font-size:14px">If you didn’t ask for this, you can ignore this email.</p></div>`
    })
  });
  return r.ok;
}
