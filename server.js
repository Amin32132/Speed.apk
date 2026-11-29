const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const { Pool } = require('pg');
const { Server } = require('socket.io');

const scrypt = promisify(crypto.scrypt);

// ---------- تنظیمات (از Variables در Railway خونده میشه) ----------
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);
// open = همه می‌تونن بنویسن | readonly = فقط مدیر می‌نویسه | off = گروه نیست
const GROUP_MODE = ['open', 'readonly', 'off'].includes(process.env.GROUP_MODE) ? process.env.GROUP_MODE : 'readonly';

if (!process.env.DATABASE_URL) {
  console.error('DATABASE_URL تنظیم نشده! توی Railway دیتابیس PostgreSQL رو به سرویس وصل کن.');
  process.exit(1);
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === '1' ? { rejectUnauthorized: false } : undefined,
  max: 10,
});
const q = (text, params) => pool.query(text, params);

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' }, maxHttpBufferSize: 1e5 });

// فقط همین مسیرها برای بیرون باز هستند
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/socket.io.min.js', (req, res) =>
  res.sendFile(path.join(__dirname, 'node_modules', 'socket.io', 'client-dist', 'socket.io.min.js'))
);
app.get('/health', (req, res) => res.send('ok'));

// ---------- ساخت جدول‌ها ----------
async function initDb() {
  await q(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    hash TEXT NOT NULL,
    suspended_until TIMESTAMPTZ,
    suspended_forever BOOLEAN NOT NULL DEFAULT FALSE,
    suspend_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower ON users (lower(username))');
  await q(`CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q(`CREATE TABLE IF NOT EXISTS messages (
    id BIGSERIAL PRIMARY KEY,
    from_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    to_id INT REFERENCES users(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE INDEX IF NOT EXISTS msg_from_to ON messages (from_id, to_id, id)');
  await q('CREATE INDEX IF NOT EXISTS msg_to ON messages (to_id, id)');
  await q('CREATE INDEX IF NOT EXISTS msg_group ON messages (id) WHERE to_id IS NULL');
  await q(`CREATE TABLE IF NOT EXISTS reads (
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    peer INT NOT NULL,
    last_id BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, peer)
  )`);
  await q(`CREATE TABLE IF NOT EXISTS admin_log (
    id BIGSERIAL PRIMARY KEY,
    admin_id INT,
    target_id INT,
    action TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  // تیک آبی (حساب پرمیوم)
  await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE');
  // کانال‌ها
  await q(`CREATE TABLE IF NOT EXISTS channels (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    owner_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE UNIQUE INDEX IF NOT EXISTS channels_name_lower ON channels (lower(name))');
  await q(`CREATE TABLE IF NOT EXISTS channel_members (
    channel_id INT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    last_id BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (channel_id, user_id)
  )`);
  await q('CREATE INDEX IF NOT EXISTS cm_user ON channel_members (user_id)');
  await q(`CREATE TABLE IF NOT EXISTS posts (
    id BIGSERIAL PRIMARY KEY,
    channel_id INT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    from_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE INDEX IF NOT EXISTS posts_ch ON posts (channel_id, id)');
}

const WELCOME_TEXT =
  process.env.WELCOME_TEXT ||
  'سلام {name} 👋\nبه اسپید نت خوش اومدی! 🚀\n\n' +
    '• با دکمه‌ی جستجو، دوستات رو پیدا کن و بهشون پیام بده\n' +
    '• با دکمه‌ی ➕ می‌تونی برای خودت کانال بسازی\n' +
    '• هر سوالی داشتی، همین‌جا برام بنویس 💜';

// ---------- ابزارها ----------
const NAME_RE = /^[A-Za-z0-9_؀-ۿ]{3,20}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const hashPw = async (pw, salt) => (await scrypt(pw, salt, 32)).toString('hex');
const sha = (t) => crypto.createHash('sha256').update(t).digest('hex');
const likeEsc = (s) => s.replace(/[\\%_]/g, '\\$&');

// محدودیت تعداد درخواست
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now();
  let h = hits.get(key);
  if (!h || h.reset < now) { h = { n: 0, reset: now + ms }; hits.set(key, h); }
  h.n++;
  return h.n > max;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
}, 60000).unref();

// ---------- تعلیق ----------
function suspOf(u) {
  if (u.suspended_forever) return { forever: true, until: null, reason: u.suspend_reason || '' };
  if (u.suspended_until) {
    const t = new Date(u.suspended_until).getTime();
    if (t > Date.now()) return { forever: false, until: t, reason: u.suspend_reason || '' };
  }
  return null;
}
const pubSusp = (u) => {
  const s = suspOf(u);
  return s ? { forever: s.forever, until: s.until } : null;
};
const isAdminRow = (u) => ADMIN_EMAILS.includes(u.email);

// ---------- ایمیل (Brevo) ----------
let mailDay = new Date().toDateString();
let mailCount = 0;
const MAIL_DAILY_LIMIT = 250;

async function sendCode(email, code) {
  const res = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': process.env.BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      sender: { name: 'اسپید نت', email: process.env.BREVO_SENDER },
      to: [{ email }],
      subject: 'کد تأیید اسپید نت',
      htmlContent:
        '<div dir="rtl" style="font-family:Tahoma,sans-serif;font-size:16px">' +
        '<p>کد تأیید شما:</p>' +
        '<p style="font-size:32px;font-weight:bold;letter-spacing:6px">' + code + '</p>' +
        '<p>این کد ۱۰ دقیقه اعتبار دارد. اگر شما درخواست نداده‌اید، این ایمیل را نادیده بگیرید.</p></div>',
    }),
  });
  if (!res.ok) {
    console.log('Brevo error:', res.status, await res.text());
    throw new Error('mail failed');
  }
}

const pending = new Map();
const RESEND_MS = Number(process.env.RESEND_MS || 60000); // فاصله‌ی بین دو بار ارسال کد
setInterval(() => {
  const now = Date.now();
  // بعد از انقضای کد، ۲۰ دقیقه‌ی دیگه نگه می‌داریم تا کاربر بتونه «کد جدید» بگیره
  for (const [k, v] of pending) if (v.expires + 20 * 60 * 1000 < now) pending.delete(k);
}, 10 * 60 * 1000).unref();

// ارسال یک کد شانسی جدید؛ در صورت مشکل پیام خطا برمی‌گردونه
async function issueCode(email) {
  const today = new Date().toDateString();
  if (today !== mailDay) { mailDay = today; mailCount = 0; }
  if (mailCount >= MAIL_DAILY_LIMIT) return { error: 'امروز سقف ارسال ایمیل پر شده، فردا امتحان کن' };
  const code = String(crypto.randomInt(100000, 1000000));
  try { await sendCode(email, code); } catch (e) { return { error: 'ایمیل ارسال نشد. بعداً امتحان کن' }; }
  mailCount++;
  return { code };
}

// ---------- آنلاین بودن ----------
const online = {};
const userInfo = (u) => ({ username: u.username, online: !!online[u.username], susp: pubSusp(u), verified: !!u.verified });
const announce = (u) => io.to('p:' + u.username).emit('presence', userInfo(u));

function meInfo(u) {
  return { username: u.username, admin: isAdminRow(u), verified: !!u.verified || isAdminRow(u), susp: suspOf(u), groupMode: GROUP_MODE };
}

// اطلاعات یک کانال برای نمایش
const CH_SELECT = `SELECT c.id, c.name, c.description, c.owner_id, c.created_at, u.username AS owner, u.verified AS ov,
    (SELECT COUNT(*) FROM channel_members x WHERE x.channel_id=c.id) AS members,
    EXISTS(SELECT 1 FROM channel_members y WHERE y.channel_id=c.id AND y.user_id=$2) AS joined
  FROM channels c JOIN users u ON u.id=c.owner_id`;
const chRow = (x, uid) => ({
  id: Number(x.id),
  name: x.name,
  description: x.description,
  owner: x.owner,
  ownerVerified: !!x.ov,
  members: Number(x.members),
  joined: !!x.joined,
  mine: x.owner_id === uid,
});

io.on('connection', (socket) => {
  const hdr = (socket.handshake && socket.handshake.headers) || {};
  const ip = String(hdr['x-forwarded-for'] || (socket.handshake && socket.handshake.address) || '').split(',')[0].trim();
  socket.watching = new Set();

  async function enter(u) {
    socket.uid = u.id;
    socket.user = u.username;
    socket.admin = isAdminRow(u);
    socket.join('u:' + u.id);
    if (GROUP_MODE !== 'off') socket.join('all');
    if (isAdminRow(u) && !u.verified) {
      await q('UPDATE users SET verified=TRUE WHERE id=$1', [u.id]);
      u.verified = true;
    }
    const mine = await q('SELECT channel_id FROM channel_members WHERE user_id=$1', [u.id]);
    for (const r of mine.rows) socket.join('c:' + r.channel_id);
    online[u.username] = (online[u.username] || 0) + 1;
    if (online[u.username] === 1) io.to('p:' + u.username).emit('presence', { username: u.username, online: true });
  }

  async function newToken(uid) {
    const token = crypto.randomBytes(24).toString('hex');
    await q('INSERT INTO tokens(token_hash, user_id) VALUES ($1,$2)', [sha(token), uid]);
    await q(
      `DELETE FROM tokens WHERE user_id=$1 AND token_hash NOT IN
       (SELECT token_hash FROM tokens WHERE user_id=$1 ORDER BY created_at DESC LIMIT 10)`,
      [uid]
    );
    return token;
  }

  const safe = (fn) => async (d, cb) => {
    if (typeof cb !== 'function') return;
    try { await fn(d || {}, cb); } catch (e) { console.error(e); cb({ ok: false, error: 'خطای سرور، دوباره امتحان کن' }); }
  };
  const auth = (fn) => safe((d, cb) => {
    if (!socket.uid) return cb({ ok: false, error: 'auth' });
    return fn(d, cb);
  });
  const adminOnly = (fn) => auth((d, cb) => {
    if (!socket.admin) return cb({ ok: false, error: 'دسترسی نداری' });
    return fn(d, cb);
  });
  const guest = (fn) => safe((d, cb) => {
    if (socket.uid) return;
    return fn(d, cb);
  });

  // ----- بررسی آزاد بودن نام کاربری (همزمان با تایپ) -----
  socket.on('check-username', guest(async (d, cb) => {
    if (limited('u:' + ip, 40, 60 * 1000)) return cb({ ok: false, error: 'آهسته‌تر' });
    const username = String(d.username || '').trim().replace(/^@/, '');
    if (!username) return cb({ ok: true, state: 'empty' });
    if (!NAME_RE.test(username)) return cb({ ok: true, state: 'invalid' });
    const r = await q('SELECT 1 FROM users WHERE lower(username)=lower($1)', [username]);
    cb({ ok: true, state: r.rows.length ? 'taken' : 'free' });
  }));

  // ----- ثبت‌نام، مرحله ۱: ارسال کد به ایمیل -----
  socket.on('register-start', guest(async (d, cb) => {
    if (limited('r:' + ip, 8, 10 * 60 * 1000)) return cb({ ok: false, error: 'تلاش زیاد. چند دقیقه بعد امتحان کن' });
    const email = String(d.email || '').trim().toLowerCase();
    const username = String(d.username || '').trim().replace(/^@/, '');
    const password = String(d.password || '');
    if (!EMAIL_RE.test(email) || email.length > 100) return cb({ ok: false, error: 'ایمیل درست نیست' });
    if (!NAME_RE.test(username)) return cb({ ok: false, error: 'نام کاربری باید ۳ تا ۲۰ حرف یا عدد باشد (بدون فاصله)' });
    if (password.length < 4 || password.length > 100) return cb({ ok: false, error: 'رمز باید حداقل ۴ حرف باشد' });

    const ex = await q('SELECT username, email FROM users WHERE lower(username)=lower($1) OR email=$2', [username, email]);
    if (ex.rows.length) {
      const sameName = ex.rows.some((r) => r.username.toLowerCase() === username.toLowerCase());
      return cb({ ok: false, error: sameName ? 'این نام کاربری قبلاً گرفته شده' : 'این ایمیل قبلاً ثبت شده' });
    }
    const old = pending.get(email);
    if (old && Date.now() - old.sent < RESEND_MS) return cb({ ok: false, error: 'کمی صبر کن و دوباره امتحان کن' });
    if (!process.env.BREVO_API_KEY || !process.env.BREVO_SENDER)
      return cb({ ok: false, error: 'ارسال ایمیل روی سرور تنظیم نشده' });

    const iss = await issueCode(email);
    if (iss.error) return cb({ ok: false, error: iss.error });

    const salt = crypto.randomBytes(16).toString('hex');
    pending.set(email, {
      username, salt, hash: await hashPw(password, salt), code: iss.code,
      sent: Date.now(), expires: Date.now() + 10 * 60 * 1000, attempts: 0,
    });
    cb({ ok: true, email, resendIn: Math.ceil(RESEND_MS / 1000) });
  }));

  // ----- ارسال کد شانسیِ جدید (وقتی کد اشتباه بود یا نرسید) -----
  socket.on('register-resend', guest(async (d, cb) => {
    const email = String(d.email || '').trim().toLowerCase();
    const p = pending.get(email);
    if (!p) return cb({ ok: false, restart: true, error: 'درخواستی پیدا نشد. از اول ثبت‌نام کن' });
    const wait = RESEND_MS - (Date.now() - p.sent);
    if (wait > 0) return cb({ ok: false, wait: Math.ceil(wait / 1000), error: 'کمی صبر کن (' + Math.ceil(wait / 1000) + ' ثانیه)' });
    if (limited('rr:' + ip, 8, 10 * 60 * 1000)) return cb({ ok: false, error: 'تلاش زیاد. چند دقیقه بعد امتحان کن' });
    const iss = await issueCode(email);
    if (iss.error) return cb({ ok: false, error: iss.error });
    p.code = iss.code; p.sent = Date.now(); p.expires = Date.now() + 10 * 60 * 1000; p.attempts = 0;
    cb({ ok: true, resendIn: Math.ceil(RESEND_MS / 1000) });
  }));

  // ----- ثبت‌نام، مرحله ۲: تأیید کد -----
  socket.on('register-verify', guest(async (d, cb) => {
    const email = String(d.email || '').trim().toLowerCase();
    const code = String(d.code || '').trim();
    const p = pending.get(email);
    if (!p) return cb({ ok: false, restart: true, error: 'درخواستی پیدا نشد. از اول ثبت‌نام کن' });
    if (p.expires < Date.now()) return cb({ ok: false, locked: true, error: '⏰ کد منقضی شده. روی «ارسال کد جدید» بزن' });
    if (!p.code) return cb({ ok: false, locked: true, error: '🔒 این کد باطل شده. روی «ارسال کد جدید» بزن' });
    if (p.code !== code) {
      p.attempts++;
      const left = 5 - p.attempts;
      if (left <= 0) {
        p.code = null; // کد باطل میشه تا کسی نتونه حدس بزنه
        return cb({ ok: false, locked: true, left: 0, error: '❌ ۵ بار اشتباه زدی و کد باطل شد. روی «ارسال کد جدید» بزن' });
      }
      return cb({ ok: false, left, error: '❌ کد اشتباه است. ' + left + ' تلاش باقی مونده' });
    }
    let row;
    try {
      row = (await q('INSERT INTO users(username,email,salt,hash) VALUES ($1,$2,$3,$4) RETURNING *', [p.username, email, p.salt, p.hash])).rows[0];
    } catch (e) {
      pending.delete(email);
      if (e.code === '23505') return cb({ ok: false, error: 'این نام کاربری یا ایمیل قبلاً گرفته شده' });
      throw e;
    }
    pending.delete(email);
    await q('INSERT INTO reads(user_id, peer, last_id) VALUES ($1, 0, (SELECT COALESCE(MAX(id),0) FROM messages WHERE to_id IS NULL))', [row.id]);
    const token = await newToken(row.id);
    // پیام خوش‌آمد از حساب پرمیوم (مدیر) توی پیوی کاربر جدید
    if (!isAdminRow(row)) {
      const adm = (await q('SELECT id FROM users WHERE verified AND id<>$1 ORDER BY id LIMIT 1', [row.id])).rows[0];
      if (adm) {
        await q('INSERT INTO messages(from_id,to_id,text) VALUES ($1,$2,$3)', [adm.id, row.id, WELCOME_TEXT.replace(/\{name\}/g, row.username)]);
      }
    }
    await enter(row);
    cb({ ok: true, username: row.username, token, me: meInfo(row) });
  }));

  // ----- ورود (با نام کاربری یا ایمیل) -----
  socket.on('login', guest(async (d, cb) => {
    if (limited('l:' + ip, 20, 10 * 60 * 1000)) return cb({ ok: false, error: 'تلاش زیاد. چند دقیقه بعد امتحان کن' });
    const id = String(d.username || '').trim();
    const password = String(d.password || '');
    const r = await q('SELECT * FROM users WHERE lower(username)=lower($1) OR email=lower($1) ORDER BY (username=$1) DESC LIMIT 1', [id]);
    const u = r.rows[0];
    const bad = () => cb({ ok: false, error: 'نام کاربری یا رمز اشتباه است' });
    if (!u) return bad();
    const a = Buffer.from(await hashPw(password, u.salt));
    const b = Buffer.from(u.hash);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return bad();
    const token = await newToken(u.id);
    await enter(u);
    cb({ ok: true, username: u.username, token, me: meInfo(u) });
  }));

  // ----- ورود خودکار با توکن -----
  socket.on('resume', guest(async (d, cb) => {
    const token = String(d.token || '');
    const r = await q('SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1', [sha(token)]);
    const u = r.rows[0];
    if (!u) return cb({ ok: false });
    await enter(u);
    cb({ ok: true, username: u.username, me: meInfo(u) });
  }));

  socket.on('logout', auth(async (d, cb) => {
    if (d.token) await q('DELETE FROM tokens WHERE token_hash=$1 AND user_id=$2', [sha(String(d.token)), socket.uid]);
    cb({ ok: true });
  }));

  // ----- لیست گفتگوها (فقط افرادی که باهاشون چت داری) -----
  socket.on('chats', auth(async (d, cb) => {
    const r = await q(
      `WITH conv AS (
         SELECT DISTINCT ON (peer) peer, id, text, from_id, created_at FROM (
           SELECT CASE WHEN from_id=$1 THEN to_id ELSE from_id END AS peer, id, text, from_id, created_at
           FROM messages WHERE to_id IS NOT NULL AND (from_id=$1 OR to_id=$1)
           ORDER BY id DESC LIMIT 2000
         ) t ORDER BY peer, id DESC
       )
       SELECT u.username, u.verified, u.suspended_until, u.suspended_forever, c.id, c.text, c.from_id, c.created_at,
         (SELECT COUNT(*) FROM messages m WHERE m.from_id=c.peer AND m.to_id=$1
            AND m.id > COALESCE((SELECT last_id FROM reads r WHERE r.user_id=$1 AND r.peer=c.peer),0)) AS unread
       FROM conv c JOIN users u ON u.id=c.peer ORDER BY c.id DESC LIMIT 60`,
      [socket.uid]
    );
    const chats = r.rows.map((x) => ({
      username: x.username,
      online: !!online[x.username],
      verified: !!x.verified,
      susp: pubSusp(x),
      last: { mine: x.from_id === socket.uid, text: String(x.text).slice(0, 80), time: new Date(x.created_at).getTime() },
      unread: Number(x.unread),
    }));
    let group = null;
    if (GROUP_MODE !== 'off') {
      const g = await q(
        `SELECT f.username AS "from", m.text, m.created_at FROM messages m JOIN users f ON f.id=m.from_id
         WHERE m.to_id IS NULL ORDER BY m.id DESC LIMIT 1`
      );
      const un = await q(
        `SELECT COUNT(*) AS n FROM (SELECT 1 FROM messages WHERE to_id IS NULL AND from_id<>$1
           AND id > COALESCE((SELECT last_id FROM reads WHERE user_id=$1 AND peer=0),0) LIMIT 100) x`,
        [socket.uid]
      );
      const last = g.rows[0];
      group = {
        last: last ? { from: last.from, text: String(last.text).slice(0, 80), time: new Date(last.created_at).getTime() } : null,
        unread: Number(un.rows[0].n),
      };
    }
    const cr = await q(
      `SELECT c.id, c.name, c.description, c.owner_id, u.username AS owner, u.verified AS ov,
         (SELECT COUNT(*) FROM channel_members x WHERE x.channel_id=c.id) AS members,
         lp.text AS ltext, lp.created_at AS ltime,
         (SELECT COUNT(*) FROM (SELECT 1 FROM posts p WHERE p.channel_id=c.id AND p.id > cm.last_id LIMIT 100) z) AS unread
       FROM channel_members cm JOIN channels c ON c.id=cm.channel_id JOIN users u ON u.id=c.owner_id
       LEFT JOIN LATERAL (SELECT text, created_at FROM posts WHERE channel_id=c.id ORDER BY id DESC LIMIT 1) lp ON TRUE
       WHERE cm.user_id=$1 ORDER BY COALESCE(lp.created_at, c.created_at) DESC LIMIT 60`,
      [socket.uid]
    );
    const channels = cr.rows.map((x) => ({
      ...chRow({ ...x, joined: true }, socket.uid),
      last: x.ltext ? { text: String(x.ltext).slice(0, 80), time: new Date(x.ltime).getTime() } : null,
      unread: Number(x.unread),
    }));
    cb({ ok: true, chats, group, channels });
  }));

  // ----- جستجوی کاربر -----
  socket.on('search-users', auth(async (d, cb) => {
    const text = String(d.q || '').trim().slice(0, 30);
    if (text.length < 2) return cb({ ok: true, list: [] });
    if (limited('s:' + socket.id, 12, 5000)) return cb({ ok: false, error: 'آهسته‌تر' });
    const r = await q(
      'SELECT username, verified, suspended_until, suspended_forever FROM users WHERE username ILIKE $1 AND id<>$2 ORDER BY username LIMIT 30',
      ['%' + likeEsc(text) + '%', socket.uid]
    );
    const ch = await q(CH_SELECT + ' WHERE c.name ILIKE $1 ORDER BY members DESC, c.name LIMIT 30', ['%' + likeEsc(text) + '%', socket.uid]);
    cb({ ok: true, list: r.rows.map(userInfo), channels: ch.rows.map((x) => chRow(x, socket.uid)) });
  }));

  // ----- دنبال کردن وضعیت چند نفر (آنلاین و تعلیق) -----
  socket.on('watch', auth(async (d, cb) => {
    const names = (Array.isArray(d.names) ? d.names : []).map(String).slice(0, 100);
    for (const room of socket.watching) socket.leave(room);
    socket.watching.clear();
    for (const n of names) { socket.join('p:' + n); socket.watching.add('p:' + n); }
    if (!names.length) return cb({ ok: true, list: [] });
    const r = await q('SELECT username, verified, suspended_until, suspended_forever FROM users WHERE username = ANY($1)', [names]);
    cb({ ok: true, list: r.rows.map(userInfo) });
  }));

  // ----- تاریخچه (صفحه‌به‌صفحه) -----
  socket.on('history', auth(async (d, cb) => {
    const w = String(d.with || 'all');
    const before = d.before ? Number(d.before) : null;
    if (before !== null && !Number.isFinite(before)) return cb({ ok: false });
    const PAGE = 30;
    let rows;
    if (w.startsWith('c:')) {
      const cid = Number(w.slice(2));
      if (!Number.isInteger(cid)) return cb({ ok: false });
      rows = (await q(
        `SELECT p.id, f.username AS "from", f.verified AS fv, p.text, p.created_at FROM posts p JOIN users f ON f.id=p.from_id
         WHERE p.channel_id=$2 AND ($1::bigint IS NULL OR p.id < $1) ORDER BY p.id DESC LIMIT ${PAGE}`,
        [before, cid]
      )).rows.map((x) => ({ ...x, to: w }));
    } else if (w === 'all') {
      if (GROUP_MODE === 'off') return cb({ ok: true, list: [], more: false });
      rows = (await q(
        `SELECT m.id, f.username AS "from", f.verified AS fv, m.text, m.created_at FROM messages m JOIN users f ON f.id=m.from_id
         WHERE m.to_id IS NULL AND ($1::bigint IS NULL OR m.id < $1) ORDER BY m.id DESC LIMIT ${PAGE}`,
        [before]
      )).rows.map((x) => ({ ...x, to: 'all' }));
    } else {
      const o = (await q('SELECT id, username FROM users WHERE username=$1', [w])).rows[0];
      if (!o) return cb({ ok: true, list: [], more: false });
      rows = (await q(
        `SELECT m.id, f.username AS "from", t.username AS "to", m.text, m.created_at
         FROM messages m JOIN users f ON f.id=m.from_id JOIN users t ON t.id=m.to_id
         WHERE ((m.from_id=$1 AND m.to_id=$2) OR (m.from_id=$2 AND m.to_id=$1)) AND ($3::bigint IS NULL OR m.id < $3)
         ORDER BY m.id DESC LIMIT ${PAGE}`,
        [socket.uid, o.id, before]
      )).rows;
    }
    const list = rows.reverse().map((x) => ({ id: Number(x.id), from: x.from, fv: !!x.fv, to: x.to, text: x.text, time: new Date(x.created_at).getTime() }));
    cb({ ok: true, list, more: rows.length === PAGE });
  }));

  // ----- خوانده شد -----
  socket.on('read', auth(async (d, cb) => {
    const w = String(d.with || 'all');
    let peer = 0, last;
    if (w.startsWith('c:')) {
      const cid = Number(w.slice(2));
      if (!Number.isInteger(cid)) return cb({ ok: false });
      await q(
        `UPDATE channel_members SET last_id = GREATEST(last_id, (SELECT COALESCE(MAX(id),0) FROM posts WHERE channel_id=$1))
         WHERE channel_id=$1 AND user_id=$2`,
        [cid, socket.uid]
      );
      return cb({ ok: true });
    }
    if (w === 'all') {
      last = (await q('SELECT COALESCE(MAX(id),0) AS m FROM messages WHERE to_id IS NULL')).rows[0].m;
    } else {
      const o = (await q('SELECT id FROM users WHERE username=$1', [w])).rows[0];
      if (!o) return cb({ ok: true });
      peer = o.id;
      last = (await q('SELECT COALESCE(MAX(id),0) AS m FROM messages WHERE from_id=$1 AND to_id=$2', [o.id, socket.uid])).rows[0].m;
    }
    await q(
      `INSERT INTO reads(user_id, peer, last_id) VALUES ($1,$2,$3)
       ON CONFLICT (user_id, peer) DO UPDATE SET last_id = GREATEST(reads.last_id, EXCLUDED.last_id)`,
      [socket.uid, peer, last]
    );
    cb({ ok: true });
  }));

  // ----- ارسال پیام -----
  socket.on('send', auth(async (d, cb) => {
    const text = String(d.text || '').trim().slice(0, 2000);
    const to = String(d.to || 'all');
    if (!text) return cb({ ok: false });
    if (limited('m:' + socket.id, 8, 5000)) return cb({ ok: false, error: 'خیلی سریع! کمی آهسته‌تر' });

    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (!me) return cb({ ok: false });
    const s = suspOf(me);
    if (s) return cb({ ok: false, error: 'حساب شما تعلیق است', suspended: true, susp: s });

    // ---- پست در کانال (فقط مالک کانال) ----
    if (to.startsWith('c:')) {
      const cid = Number(to.slice(2));
      if (!Number.isInteger(cid)) return cb({ ok: false });
      const ch = (await q('SELECT owner_id FROM channels WHERE id=$1', [cid])).rows[0];
      if (!ch) return cb({ ok: false, error: 'کانال پیدا نشد' });
      if (ch.owner_id !== socket.uid) return cb({ ok: false, error: 'فقط مالک کانال می‌تونه پست بذاره' });
      const p = (await q('INSERT INTO posts(channel_id, from_id, text) VALUES ($1,$2,$3) RETURNING id, created_at', [cid, socket.uid, text])).rows[0];
      io.to('c:' + cid).emit('message', { id: Number(p.id), from: socket.user, fv: !!me.verified, to, text, time: new Date(p.created_at).getTime() });
      return cb({ ok: true });
    }

    let toId = null;
    if (to === 'all') {
      if (GROUP_MODE === 'off') return cb({ ok: false, error: 'گروه فعال نیست' });
      if (GROUP_MODE === 'readonly' && !socket.admin) return cb({ ok: false, error: 'فقط مدیر می‌تونه توی این گروه پیام بده' });
    } else {
      const o = (await q('SELECT id FROM users WHERE username=$1', [to])).rows[0];
      if (!o || o.id === socket.uid) return cb({ ok: false });
      toId = o.id;
    }
    const ins = (await q('INSERT INTO messages(from_id,to_id,text) VALUES ($1,$2,$3) RETURNING id, created_at', [socket.uid, toId, text])).rows[0];
    const m = { id: Number(ins.id), from: socket.user, fv: !!me.verified, to, text, time: new Date(ins.created_at).getTime() };
    if (toId === null) io.to('all').emit('message', m);
    else io.to('u:' + toId).to('u:' + socket.uid).emit('message', m);
    cb({ ok: true });
  }));

  // ================= کانال‌ها =================
  const chById = async (id) => {
    const r = await q(CH_SELECT + ' WHERE c.id=$1', [id, socket.uid]);
    return r.rows[0] ? chRow(r.rows[0], socket.uid) : null;
  };

  socket.on('channel-create', auth(async (d, cb) => {
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    const name = String(d.name || '').trim().replace(/\s+/g, ' ');
    const desc = String(d.description || '').trim().slice(0, 200);
    if (name.length < 3 || name.length > 30) return cb({ ok: false, error: 'نام کانال باید ۳ تا ۳۰ حرف باشد' });
    if (!socket.admin) {
      if (limited('cc:' + socket.uid, 3, 60 * 60 * 1000)) return cb({ ok: false, error: 'تعداد ساخت کانال زیاد شد. بعداً امتحان کن' });
      const n = (await q('SELECT COUNT(*) AS n FROM channels WHERE owner_id=$1', [socket.uid])).rows[0].n;
      if (Number(n) >= 5) return cb({ ok: false, error: 'حداکثر ۵ کانال می‌تونی داشته باشی' });
    }
    let ch;
    try {
      ch = (await q('INSERT INTO channels(name, description, owner_id) VALUES ($1,$2,$3) RETURNING id', [name, desc, socket.uid])).rows[0];
    } catch (e) {
      if (e.code === '23505') return cb({ ok: false, error: 'این نام کانال قبلاً گرفته شده' });
      throw e;
    }
    await q('INSERT INTO channel_members(channel_id, user_id) VALUES ($1,$2)', [ch.id, socket.uid]);
    io.in('u:' + socket.uid).socketsJoin('c:' + ch.id);
    cb({ ok: true, channel: await chById(ch.id) });
  }));

  socket.on('channel-info', auth(async (d, cb) => {
    const c = await chById(Number(d.id));
    if (!c) return cb({ ok: false, error: 'کانال پیدا نشد' });
    cb({ ok: true, channel: c, canDelete: c.mine || socket.admin });
  }));

  socket.on('channel-join', auth(async (d, cb) => {
    const id = Number(d.id);
    try {
      await q(
        `INSERT INTO channel_members(channel_id, user_id, last_id)
         SELECT $1::int, $2::int, COALESCE(MAX(id),0) FROM posts WHERE channel_id=$1::int ON CONFLICT DO NOTHING`,
        [id, socket.uid]
      );
    } catch (e) {
      if (e.code === '23503') return cb({ ok: false, error: 'کانال پیدا نشد' });
      throw e;
    }
    io.in('u:' + socket.uid).socketsJoin('c:' + id);
    cb({ ok: true, channel: await chById(id) });
  }));

  socket.on('channel-leave', auth(async (d, cb) => {
    const id = Number(d.id);
    const ch = (await q('SELECT owner_id FROM channels WHERE id=$1', [id])).rows[0];
    if (ch && ch.owner_id === socket.uid) return cb({ ok: false, error: 'مالک نمی‌تونه کانال خودش رو ترک کنه (می‌تونی حذفش کنی)' });
    await q('DELETE FROM channel_members WHERE channel_id=$1 AND user_id=$2', [id, socket.uid]);
    io.in('u:' + socket.uid).socketsLeave('c:' + id);
    cb({ ok: true });
  }));

  socket.on('channel-delete', auth(async (d, cb) => {
    const id = Number(d.id);
    const r = await q('DELETE FROM channels WHERE id=$1 AND ($2::boolean OR owner_id=$3) RETURNING id', [id, !!socket.admin, socket.uid]);
    if (!r.rows.length) return cb({ ok: false, error: 'اجازه‌ی حذف نداری' });
    io.to('c:' + id).emit('channel-removed', { id });
    io.in('c:' + id).socketsLeave('c:' + id);
    cb({ ok: true });
  }));

  // ================= بخش مدیریت =================
  const adminRow = (u) => ({
    username: u.username,
    email: u.email,
    created: new Date(u.created_at).getTime(),
    online: !!online[u.username],
    admin: isAdminRow(u),
    susp: suspOf(u),
  });
  const log = (action, targetId, detail) =>
    q('INSERT INTO admin_log(admin_id, target_id, action, detail) VALUES ($1,$2,$3,$4)', [socket.uid, targetId, action, detail || null]).catch(() => {});

  socket.on('admin-stats', adminOnly(async (d, cb) => {
    const r = (await q(
      `SELECT (SELECT COUNT(*) FROM users) AS total,
              (SELECT COUNT(*) FROM users WHERE suspended_forever OR suspended_until > now()) AS suspended`
    )).rows[0];
    cb({ ok: true, total: Number(r.total), suspended: Number(r.suspended), online: Object.keys(online).length });
  }));

  socket.on('admin-users', adminOnly(async (d, cb) => {
    const text = String(d.q || '').trim().slice(0, 40);
    const onlySusp = d.filter === 'suspended';
    const offset = Math.max(0, Math.min(Number(d.offset) || 0, 100000));
    const like = '%' + likeEsc(text) + '%';
    const r = await q(
      `SELECT * FROM users
       WHERE ($1 = '' OR username ILIKE $2 OR email ILIKE $2)
         AND (NOT $3::boolean OR suspended_forever OR suspended_until > now())
       ORDER BY id DESC LIMIT 30 OFFSET $4::int`,
      [text, like, onlySusp, offset]
    );
    cb({ ok: true, list: r.rows.map(adminRow), more: r.rows.length === 30 });
  }));

  socket.on('admin-suspend', adminOnly(async (d, cb) => {
    const t = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    if (isAdminRow(t)) return cb({ ok: false, error: 'مدیر رو نمیشه تعلیق کرد' });
    const forever = d.forever === true;
    const minutes = Math.floor(Number(d.minutes));
    if (!forever && !(minutes >= 1 && minutes <= 525600)) return cb({ ok: false, error: 'مدت تعلیق درست نیست' });
    const reason = String(d.reason || '').trim().slice(0, 200);
    const u = (await q(
      `UPDATE users SET suspended_forever=$2::boolean,
         suspended_until = CASE WHEN $2::boolean THEN NULL ELSE now() + make_interval(mins => $3::int) END,
         suspend_reason = $4
       WHERE id=$1 RETURNING *`,
      [t.id, forever, forever ? 0 : minutes, reason]
    )).rows[0];
    await log('suspend', t.id, forever ? 'forever: ' + reason : minutes + ' min: ' + reason);
    announce(u);
    io.to('u:' + u.id).emit('my-status', { susp: suspOf(u) });
    cb({ ok: true, user: adminRow(u) });
  }));

  socket.on('admin-unsuspend', adminOnly(async (d, cb) => {
    const u = (await q(
      `UPDATE users SET suspended_forever=FALSE, suspended_until=NULL, suspend_reason=NULL WHERE username=$1 RETURNING *`,
      [String(d.username || '')]
    )).rows[0];
    if (!u) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    await log('unsuspend', u.id);
    announce(u);
    io.to('u:' + u.id).emit('my-status', { susp: null });
    cb({ ok: true, user: adminRow(u) });
  }));

  socket.on('disconnect', () => {
    if (socket.user) {
      online[socket.user] = (online[socket.user] || 1) - 1;
      if (online[socket.user] <= 0) {
        delete online[socket.user];
        io.to('p:' + socket.user).emit('presence', { username: socket.user, online: false });
      }
    }
  });
});

const PORT = process.env.PORT || 3000;
initDb()
  .then(() => server.listen(PORT, '0.0.0.0', () => console.log('SpeedNet running on port ' + PORT)))
  .catch((e) => { console.error('خطا در اتصال به دیتابیس:', e.message); process.exit(1); });
