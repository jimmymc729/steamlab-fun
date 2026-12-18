/* Moveit.fun teacher accounts. Runs as a Cloudflare Pages Function at /api/...
   Settings: DB (D1 database), RESEND_API_KEY (secret), FROM_EMAIL, ALLOWED_EMAILS (comma list, or * for everyone),
   NOTIFY_EMAIL (who hears about new teachers, hello@moveit.fun if not set).
   Rules this file keeps: only teachers sign in, students are numbers, and any field not listed in clean() is thrown away. */
const MIN = 60e3, DAY = 864e5;
const KEEP = 400 * DAY;                         // results, and accounts nobody uses, are erased after this long
const CODE_LIFE = 10 * MIN, CODE_TRIES = 5;
const MAX_ROWS = 200, MAX_STORED = 60000, PAGE = 500;
const COOKIE = '__Host-moveit';

export async function onRequest(context) {
  const { request, env } = context;
  try {
    const path = new URL(request.url).pathname.replace(/^\/api\/?/, '').replace(/\/$/, '');
    const go = ROUTES[`${request.method} ${path}`];
    if (!go) throw oops(404, 'Not found.');
    if (!env.DB || !secret(env)) throw oops(503, 'Accounts are not set up yet.');
    if (request.method !== 'GET') {             // only our own pages may change anything
      if (request.headers.get('Origin') !== new URL(request.url).origin) throw oops(403, 'Please use moveit.fun.');
      if (!/^application\/json/i.test(request.headers.get('Content-Type') || '')) throw oops(415, 'Wrong kind of request.');
    }
    return await go(request, env, context);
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
    if (n.total >= 70) throw oops(429, 'We can’t send more codes today. Please try again tomorrow.');
    const code = sixDigits(), id = token(), ok = allowed(env, email);
    await db.prepare('INSERT INTO codes (id, email, code_hash, ip_hash, created, expires) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(id, email, ok ? await hmac(env, `code:${email}:${code}`) : '-', ip, now, now + CODE_LIFE).run();
    if (ok) {
      const sent = await sendCode(env, email, code);
      if (!sent) { await db.prepare('UPDATE codes SET used = 1 WHERE id = ?').bind(id).run(); throw oops(502, 'The email didn’t send. Please try again in a minute.'); }
    }
    return json({ ok: true });
  },

  async 'POST signin'(request, env, context) {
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
    const me = await db.prepare('SELECT id, created FROM teachers WHERE email = ?').bind(email).first();
    const tok = token(), life = b.stay === true ? 30 * DAY : DAY / 2;
    await db.prepare('INSERT INTO sessions (token_hash, teacher, expires) VALUES (?, ?, ?)').bind(await sha(tok), me.id, now + life).run();
    await tidy(env, now);
    if (me.created === now) { const p = newTeacher(env, email, now).catch(() => {}); if (context.waitUntil) context.waitUntil(p); else await p; }   // a new account. Signing in never waits for this or fails because of it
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
const POP_TOPICS = { count: 'math', add: 'math', sub: 'math', times: 'math', div: 'math', comp: 'math', even: 'math', place: 'math', letters: 'read', starts: 'read', rhyme: 'read', words: 'read', living: 'sci', facts: 'sci', my: 'my' };
/* every word used in Pop the Answer's own questions. A question with any other word in it (a name, say) is dropped.
   Adding questions to the site? Add their words here too */
const POP_WORDS = new Set('above afraid after all always an ancient and angry animals apples as awake ball banana bat bear bed bee bees before begin beside between big biggest bird blood blue boat body bone box brain brand brave break breathe broken bug bumpy cake called can candy car carrot carry cat caterpillar causes caves chair clean closest cloud clouds coat coldest comes cooled cow cup day deep difficult digestion dish do does dog door down duck eagle ear early earth easy eggs elephant enormous erosion even everything eye fall falls fast find finish first fish flowers fly food foot for forms fox freezing frog from fruit full fun funny gas gives goat gravity ground grow hand happy hat have hear heavy helium hen hide honey horse hot house how hug hundred hundreds hungry hydrogen ice in insect into is it jar juice kind king know lake large largest late lava lay leaf leaves legs lemon lend letter light limestone lion liquid listen live living lizard log lonely magnet make mammals many mars mat means melting melts mercury metal metamorphic milk monkey moon morning mouse mouth near need nests new next night north nose number numbers ocean octopus odd of often on one ones open opposite organ over oxygen panda paper part pen penguin petals pig pizza planet plant plants plastic play pop press pull pulls pumps purchase push quick rabbit rain rainbow red remember repair rhyme rhymes ring robot rock rocks rough round rug run same sand saturn score season seasons sedimentary seeds sell shark sharp shoes shout silly simple sing sky sled sleepy slow small smallest smart smell smile snake snow soap socks solid sometimes soon sound spider spoon spring star stars start starts steam stick stop strong summer sun sunny tadpole take tall ten tens that the their things think three tiger tiny tired to tomato toys tree trees try turn turns turtle underground up us vapor venus vowels wait wall water we week wet what when where which whisper wide win wind wish with wood words worth you'.split(' '));
const FIRST_WORDS = new Set('ant apple car cat cow fish fox frog ice kangaroo key kite leaf lemon lion monkey moon mouse octopus owl panda pig pizza rabbit rainbow robot taco tiger turtle umbrella watermelon wolf x-ray yo-yo'.split(' '));
const num = (v, lo, hi) => v == null || v === '' || !Number.isFinite(+v) ? null : Math.min(hi, Math.max(lo, +v));
const studentNo = v => Number.isInteger(v) && v >= 100000 && v <= 999999 ? v : null;
const ours = v => { const x = String(v ?? ''); return x && x.length <= 60 && !/\d{6}/.test(x) && /^[\p{L}\p{N}\p{Extended_Pictographic}\uFE0F ,.?’+−×÷=]+$/u.test(x) && (x.match(/\p{L}+/gu) || []).every(w => /^[a-z]$/i.test(w) || POP_WORDS.has(w.toLowerCase())) ? x : null; };
// the pose names in Copy Me. A new pose has to be added here too
const COPY_POSES = new Set(["Airplane", "Bear claws", "Bird wings", "Bunny ears", "Crab claws", "Eagle wings", "Flamingo", "Flex!", "Giraffe", "Goddess", "Hands on your head", "Hands up!", "Hero landing", "Letter A", "Letter I", "Letter K", "Letter L", "Letter O", "Letter T", "Letter X", "Letter Y", "Lightning bolt", "Mountain", "Muscles", "Octopus", "Penguin", "Power pose", "Robot", "Shoot a beam", "Side bend", "Star", "Super punch!", "Teapot", "Touchdown", "Tree", "Up, up and away!", "Victory", "Warrior", "Wave hello"]);
const GAMES = {   // for each game: what the skill, question and wrong answer may be
  line: { subject: () => 'math', topic: t => LINE_TOPICS.includes(t), q: q => LINE_Q.test(q) ? q : null, wrong: w => /^-?\d{1,4}$/.test(w) ? w : null },
  reach: { subject: () => 'move', topic: t => MOVE_TOPICS.includes(t), q: q => /^(left|right) (hand|foot, \d{1,2} seconds)$/.test(q) ? q : null, wrong: () => null },
  freeze: { subject: () => 'move', topic: t => t === 'Holding still', q: q => /^Freeze for \d seconds$/.test(q) ? q : null, wrong: () => null },
  copy: { subject: () => 'move', topic: t => t === 'Copying poses', q: q => COPY_POSES.has(q) ? q : null, wrong: () => null },
  // a teacher's own questions: only that one was answered, never its words
  pop: { subject: t => POP_TOPICS[t], topic: t => Object.hasOwn(POP_TOPICS, t), q: (q, t) => t === 'my' ? null : ours(q), wrong: (w, t) => t === 'my' ? null : ours(w) },
  letters: { subject: () => 'read', topic: t => t === 'make' || t === 'first', q: (q, t) => (t === 'first' ? FIRST_WORDS.has(q) : /^[A-Z]$/.test(q)) ? q : null, wrong: w => /^[A-Z]$/.test(w) ? w : null }
};
const MODES = ['touch', 'jump', 'camera', 'make', 'sound', 'spell'];
function clean(r, now) {
  if (!r || typeof r !== 'object') return null;
  const G = Object.hasOwn(GAMES, r.game) ? GAMES[r.game] : null, student = studentNo(r.student), id = String(r.id || ''), t = num(r.t, 0, now + DAY), topic = String(r.topic || ''), reach = r.game === 'reach', timed = reach || r.game === 'freeze';
  if (!G || student == null || !/^[a-z0-9]{12,40}$/.test(id) || !t || t < now - KEEP || !G.topic(topic)) return null;
  return {
    id, student, t: Math.round(t), game: r.game, subject: G.subject(topic), topic, level: num(r.level, 1, 3), ok: r.ok ? 1 : 0, side: reach && (r.side === 'left' || r.side === 'right') ? r.side : null,
    q: G.q(String(r.q ?? ''), topic), wrong: G.wrong(String(r.wrong ?? ''), topic),
    sec: num(r.sec, 0, 3600), mode: MODES.includes(r.mode) ? r.mode : null,
    v: timed ? num(r.v, 0, 360) : null, u: timed && r.v != null && (r.u === 's' || r.u === '°') ? r.u : null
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
/* tells the site owner about a new teacher: how many there are and the part of the address after the @, never the whole address.
   At most 20 a day, so sign-in codes always have room in the daily email limit */
async function newTeacher(env, email, now) {
  const n = await env.DB.prepare('SELECT COUNT(*) AS total, SUM(created > ?) AS today FROM teachers').bind(now - DAY).first();
  if (n.today > 20) return;
  const at = email.split('@').pop(), text = `A new teacher made a Moveit.fun account.\n\nEmail ends in: ${at}\nTeachers so far: ${n.total}${n.today === 20 ? '\n\nThat’s 20 in one day, so these emails will pause until tomorrow.' : ''}`;
  await fetch('https://api.resend.com/emails', {
    method: 'POST', headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: env.FROM_EMAIL || 'Moveit.fun <signin@moveit.fun>', to: [env.NOTIFY_EMAIL || 'hello@moveit.fun'], subject: `New teacher on Moveit.fun (${n.total} so far)`, text })
  });
}
async function sendCode(env, email, code) {
  if (!env.RESEND_API_KEY) return false;
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST', headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: env.FROM_EMAIL || 'Moveit.fun <signin@moveit.fun>', to: [email], subject: `${code} is your Moveit.fun code`,
      text: `Your Moveit.fun sign-in code is ${code}\n\nType it on the screen where you’re signing in. It works for 10 minutes.\n\nIf you didn’t ask for this, you can ignore this email.`,
      html: `<div style="font-family:system-ui,sans-serif;font-size:17px;color:#141a2e;max-width:460px"><p>Your Moveit.fun sign-in code is</p><p style="font-size:38px;font-weight:700;letter-spacing:6px;margin:12px 0">${code}</p><p>Type it on the screen where you’re signing in. It works for 10 minutes.</p><p style="color:#5a6480;font-size:14px">If you didn’t ask for this, you can ignore this email.</p></div>`
    })
  });
  return r.ok;
}
