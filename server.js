const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { promisify } = require('util');
const { Pool } = require('pg');
const { Server } = require('socket.io');
const { spawn } = require('child_process');

const scrypt = promisify(crypto.scrypt);

// ---------- تنظیمات (از Variables در Railway خونده میشه) ----------
// پوشه‌ی عکس و ویدیو. اگه توی Railway یه Volume با مسیر /data بسازی، فایل‌ها همیشه می‌مونن.
const UPLOAD_DIR = process.env.UPLOAD_DIR || (fs.existsSync('/data') ? '/data/uploads' : path.join(__dirname, 'uploads'));
try { fs.mkdirSync(UPLOAD_DIR, { recursive: true }); } catch (e) { console.error('پوشه‌ی آپلود ساخته نشد:', e.message); }
// حساب مدیر (پرمیوم، تیک آبی): با همین نام کاربری و رمز وارد میشی. حساب خودکار ساخته میشه.
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || '').trim();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
// open = همه می‌تونن بنویسن | readonly = فقط مدیر می‌نویسه | off = گروه نیست
const MAX_LIVE_VIDEO = 4;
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
app.get('/join/:code', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/socket.io.min.js', (req, res) =>
  res.sendFile(path.join(__dirname, 'node_modules', 'socket.io', 'client-dist', 'socket.io.min.js'))
);
app.get('/health', (req, res) => res.send('ok'));

// ---------- آپلود و نمایش عکس/ویدیو ----------
const MEDIA_RE = /^[a-f0-9]{32}\.(jpg|png|webp|gif|mp4|webm|mov|weba|ogg|m4a|mp3)$/;
const EXT_BY_TYPE = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp', 'image/gif': 'gif', 'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov', 'audio/webm': 'weba', 'audio/ogg': 'ogg', 'audio/mp4': 'm4a', 'audio/x-m4a': 'm4a', 'audio/mpeg': 'mp3' };
const kindOfExt = (e) => (['jpg', 'png', 'webp', 'gif'].includes(e) ? 'image' : ['weba', 'ogg', 'm4a', 'mp3'].includes(e) ? 'audio' : 'video');
const MAX_IMG = 8 * 1024 * 1024, MAX_VID = 25 * 1024 * 1024;
function magicOk(ext, b) {
  const h = (s, o = 0) => b.slice(o, o + s.length).toString('latin1') === s;
  if (ext === 'jpg') return b[0] === 0xff && b[1] === 0xd8;
  if (ext === 'png') return h('\x89PNG');
  if (ext === 'gif') return h('GIF8');
  if (ext === 'webp') return h('RIFF') && h('WEBP', 8);
  if (ext === 'mp4' || ext === 'mov') return h('ftyp', 4);
  if (ext === 'webm' || ext === 'weba') return b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3;
  if (ext === 'ogg') return h('OggS');
  if (ext === 'm4a') return h('ftyp', 4);
  if (ext === 'mp3') return h('ID3') || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0);
  return false;
}
app.use((req, res, next) => {
  if (req.path === '/upload' || req.path.startsWith('/f/') || req.path.startsWith('/admin/')) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'content-type, x-token');
    if (req.method === 'OPTIONS') return res.sendStatus(204);
  }
  next();
});
app.post('/upload', express.raw({ type: () => true, limit: '26mb' }), async (req, res) => {
  try {
    const token = String(req.headers['x-token'] || '');
    const u = (await q('SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1', [sha(token)])).rows[0];
    if (!u) return res.status(401).json({ ok: false, error: 'وارد نشدی' });
    if (suspOf(u)) return res.status(403).json({ ok: false, error: 'حساب شما تعلیق است' });
    if (limited('up:' + u.id, 20, 10 * 60 * 1000)) return res.status(429).json({ ok: false, error: 'آپلود زیاد. چند دقیقه صبر کن' });
    const ext = EXT_BY_TYPE[String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase()];
    const b = req.body;
    if (!ext || !Buffer.isBuffer(b) || b.length < 12) return res.status(400).json({ ok: false, error: 'فقط عکس، ویدیو و پیام صوتی مجازه' });
    const kd = kindOfExt(ext);
    if (b.length > (kd === 'video' ? MAX_VID : MAX_IMG)) return res.status(413).json({ ok: false, error: kd === 'image' ? 'عکس حداکثر ۸ مگ' : kd === 'audio' ? 'پیام صوتی حداکثر ۸ مگ' : 'ویدیو حداکثر ۲۵ مگ' });
    if (!magicOk(ext, b)) return res.status(400).json({ ok: false, error: 'فایل معتبر نیست' });
    const name = crypto.randomBytes(16).toString('hex') + '.' + ext;
    await fs.promises.writeFile(path.join(UPLOAD_DIR, name), b);
    res.json({ ok: true, name, kind: kindOfExt(ext) });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, error: 'خطای سرور' }); }
});
app.get('/f/:name', (req, res) => {
  if (!MEDIA_RE.test(req.params.name)) return res.sendStatus(404);
  res.sendFile(req.params.name, { root: UPLOAD_DIR, maxAge: '365d', immutable: true, headers: { 'X-Content-Type-Options': 'nosniff' } }, (err) => { if (err && !res.headersSent) res.sendStatus(404); });
});

// ---------- بکاپ و بازگردانی (فقط مدیر) ----------
const dlTokens = new Map(); // لینک‌های دانلود کوتاه‌مدت
const dlOk = (t) => { const e = dlTokens.get(t); if (!e || e < Date.now()) { dlTokens.delete(t); return false; } return true; };
const stamp = () => new Date().toISOString().slice(0, 10);
async function adminFromReq(req) {
  const token = String(req.headers['x-token'] || '');
  const u = (await q('SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=$1', [sha(token)])).rows[0];
  return u && isAdminRow(u) ? u : null;
}
const BK_ORDER = ['users', 'tokens', 'channels', 'channel_members', 'channel_bans', 'messages', 'posts', 'reads', 'reports', 'stories', 'reactions', 'blocks', 'user_gifts', 'admin_log'];
const qi = (n) => '"' + String(n).replace(/"/g, '""') + '"';
async function dbTables() {
  const r = await q("SELECT table_name FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE'");
  const all = r.rows.map((x) => x.table_name);
  return [...BK_ORDER.filter((t) => all.includes(t)), ...all.filter((t) => !BK_ORDER.includes(t))];
}
app.get('/admin/dl/db/:tok', async (req, res) => {
  try {
    if (!dlOk(req.params.tok)) return res.status(403).send('لینک منقضی شده؛ دوباره از پنل مدیر بگیر');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="speednet-backup-' + stamp() + '.json"');
    res.write('{"app":"speednet","version":1,"time":' + Date.now() + ',"tables":{');
    let first = true;
    for (const t of await dbTables()) {
      const rows = (await q('SELECT * FROM ' + qi(t))).rows;
      res.write((first ? '' : ',') + JSON.stringify(t) + ':' + JSON.stringify(rows));
      first = false;
    }
    res.end('}}');
  } catch (e) { console.error(e); if (!res.headersSent) res.status(500).send('خطا'); else res.end(); }
});
app.get('/admin/dl/media/:tok', (req, res) => {
  if (!dlOk(req.params.tok)) return res.status(403).send('لینک منقضی شده؛ دوباره از پنل مدیر بگیر');
  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Disposition', 'attachment; filename="speednet-files-' + stamp() + '.tar.gz"');
  const t = spawn('tar', ['-czf', '-', '-C', UPLOAD_DIR, '.']);
  t.stdout.pipe(res);
  t.on('error', () => { if (!res.headersSent) res.status(500).send('tar نیست'); else res.end(); });
});
app.post('/admin/restore', express.raw({ type: () => true, limit: '400mb' }), async (req, res) => {
  try {
    if (!(await adminFromReq(req))) return res.status(403).json({ ok: false, error: 'فقط مدیر' });
    let dump;
    try { dump = JSON.parse(req.body.toString('utf8')); } catch (e) { return res.status(400).json({ ok: false, error: 'فایل بکاپ خراب است' }); }
    if (!dump || dump.app !== 'speednet' || !dump.tables || typeof dump.tables !== 'object') return res.status(400).json({ ok: false, error: 'این فایل بکاپ اسپید نت نیست' });
    const have = await dbTables();
    const names = have.filter((t) => Array.isArray(dump.tables[t]));
    if (!names.includes('users')) return res.status(400).json({ ok: false, error: 'بکاپ ناقصه' });
    const tag = '$bk' + crypto.randomBytes(6).toString('hex') + '$';
    const realCols = {};
    for (const r of (await q("SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='public'")).rows) (realCols[r.table_name] = realCols[r.table_name] || []).push(r.column_name);
    let sql = 'BEGIN;\nTRUNCATE ' + have.map(qi).join(', ') + ' RESTART IDENTITY CASCADE;\n';
    for (const t of names) {
      const js = JSON.stringify(dump.tables[t]);
      if (js.includes(tag)) return res.status(400).json({ ok: false, error: 'دوباره امتحان کن' });
      if (dump.tables[t].length) {
        // فقط ستون‌هایی که توی بکاپ هست؛ ستون‌های جدیدتر (که بکاپ قدیمی نداره) مقدار پیش‌فرض می‌گیرن
        const cols = Object.keys(dump.tables[t][0] || {}).filter((k) => (realCols[t] || []).includes(k)).map(qi).join(', ');
        if (!cols) continue;
        sql += 'INSERT INTO ' + qi(t) + ' (' + cols + ') SELECT ' + cols + ' FROM json_populate_recordset(null::' + qi(t) + ', ' + tag + js + tag + '::json);\n';
      }
    }
    const idCols = (await q("SELECT table_name FROM information_schema.columns WHERE table_schema='public' AND column_name='id'")).rows.map((x) => x.table_name);
    for (const t of names.filter((x) => idCols.includes(x))) sql += "SELECT setval(pg_get_serial_sequence('" + qi(t).replace(/'/g, "''") + "', 'id'), GREATEST((SELECT COALESCE(MAX(id),0) FROM " + qi(t) + "), 1));\n";
    sql += 'COMMIT;';
    await pool.query(sql);
    await ensureAdmin();
    io.emit('restored', {});
    res.json({ ok: true, users: dump.tables.users.length, messages: (dump.tables.messages || []).length });
  } catch (e) {
    console.error(e); try { await pool.query('ROLLBACK'); } catch (x) {}
    res.status(500).json({ ok: false, error: 'بازگردانی نشد: ' + String(e.message).slice(0, 120) });
  }
});
app.post('/admin/restore-media', async (req, res) => {
  try {
    if (!(await adminFromReq(req))) return res.status(403).json({ ok: false, error: 'فقط مدیر' });
    const t = spawn('tar', ['-xzf', '-', '-C', UPLOAD_DIR, '--no-same-owner']);
    t.on('error', () => res.status(500).json({ ok: false, error: 'tar نیست' }));
    t.on('close', (code) => res.json({ ok: code === 0, error: code === 0 ? undefined : 'فایل خراب است' }));
    req.pipe(t.stdin);
  } catch (e) { console.error(e); res.status(500).json({ ok: false, error: 'خطا' }); }
});

// ---------- ساخت جدول‌ها ----------
async function initDb() {
  await q(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    email TEXT UNIQUE,
    salt TEXT NOT NULL,
    hash TEXT NOT NULL,
    suspended_until TIMESTAMPTZ,
    suspended_forever BOOLEAN NOT NULL DEFAULT FALSE,
    suspend_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('ALTER TABLE users ALTER COLUMN email DROP NOT NULL'); // ثبت‌نام قدیمی با ایمیل بود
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
  // ---- گروه‌های خصوصی ----
  await q("ALTER TABLE channels ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'channel'");
  await q('ALTER TABLE channels ADD COLUMN IF NOT EXISTS private BOOLEAN NOT NULL DEFAULT FALSE');
  await q('ALTER TABLE channels ADD COLUMN IF NOT EXISTS invite TEXT');
  await q('ALTER TABLE channels ADD COLUMN IF NOT EXISTS avatar TEXT');
  await q('DROP INDEX IF EXISTS channels_name_lower');
  await q('CREATE UNIQUE INDEX IF NOT EXISTS channels_public_name ON channels (lower(name)) WHERE NOT private');
  await q('CREATE UNIQUE INDEX IF NOT EXISTS channels_invite ON channels (invite) WHERE invite IS NOT NULL');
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
  // ---- امکانات جدید ----
  await q("ALTER TABLE channel_members ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'member'");
  await q(`CREATE TABLE IF NOT EXISTS channel_bans (
    channel_id INT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (channel_id, user_id)
  )`);
  for (const c of ["display_name TEXT", "bio TEXT", "avatar TEXT", "status_emoji TEXT"]) await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS ' + c);
  await q('ALTER TABLE channels ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE');
  for (const t of ['messages', 'posts']) {
    await q(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS media TEXT`);
    await q(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS media_kind TEXT`);
    await q(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS sticker TEXT`);
    await q(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS reply_to BIGINT`);
    await q(`ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS edited BOOLEAN NOT NULL DEFAULT FALSE`);
  }
  await q(`CREATE TABLE IF NOT EXISTS blocks (
    blocker INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blocked INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (blocker, blocked)
  )`);
  await q(`CREATE TABLE IF NOT EXISTS reports (
    id BIGSERIAL PRIMARY KEY,
    reporter_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    target_user INT REFERENCES users(id) ON DELETE CASCADE,
    target_channel INT,
    target_name TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    snapshot JSONB NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE INDEX IF NOT EXISTS reports_status ON reports (status, id DESC)');
  await q(`CREATE TABLE IF NOT EXISTS stories (
    id BIGSERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    media TEXT NOT NULL,
    kind TEXT NOT NULL,
    caption TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  // ---- سکه و گیفت ----
  await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS coins INT NOT NULL DEFAULT 0');
  await q(`CREATE TABLE IF NOT EXISTS user_gifts (
    id BIGSERIAL PRIMARY KEY,
    owner_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    gift TEXT NOT NULL,
    from_id INT REFERENCES users(id) ON DELETE SET NULL,
    serial INT NOT NULL DEFAULT 1,
    shown BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE INDEX IF NOT EXISTS ug_owner ON user_gifts (owner_id, id DESC)');
  await q(`CREATE TABLE IF NOT EXISTS push_tokens (
    token TEXT PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`);
  await q('CREATE INDEX IF NOT EXISTS pt_user ON push_tokens (user_id)');
  await q('CREATE TABLE IF NOT EXISTS app_meta (k TEXT PRIMARY KEY, v TEXT)');
  await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS login_blocked BOOLEAN NOT NULL DEFAULT FALSE');
  await q(`CREATE TABLE IF NOT EXISTS reactions (
    scope TEXT NOT NULL,
    msg_id BIGINT NOT NULL,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    emoji TEXT NOT NULL,
    PRIMARY KEY (scope, msg_id, user_id)
  )`);
}

const WELCOME_TEXT =
  process.env.WELCOME_TEXT ||
  'سلام {name} 👋\nبه اسپید نت خوش اومدی! 🚀\n\n' +
    '• با دکمه‌ی جستجو، دوستات رو پیدا کن و بهشون پیام بده\n' +
    '• با دکمه‌ی ➕ می‌تونی برای خودت کانال بسازی\n' +
    '• هر سوالی داشتی، همین‌جا برام بنویس 💜';

// ---------- ابزارها ----------
const NAME_RE = /^[A-Za-z0-9_؀-ۿ]{3,20}$/;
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
function banInfo(u) {
  if (!u || !u.login_blocked) return null;
  const s = suspOf(u);
  return s ? { forever: !!s.forever, until: s.until || null, reason: s.reason || '' } : null;
}
function banText(b) {
  let t = b.forever ? '🚫 اکانتت برای همیشه مسدود شده و نمی‌تونی واردش بشی.'
    : '🚫 تا ' + new Date(b.until).toLocaleString('fa-IR', { timeZone: 'Asia/Tehran', dateStyle: 'medium', timeStyle: 'short' }) + ' مسدود هستی و نمی‌تونی وارد اکانتت بشی.';
  if (b.reason) t += '\nدلیل: ' + b.reason;
  return t;
}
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
const isAdminRow = (u) => !!ADMIN_USERNAME && u.username.toLowerCase() === ADMIN_USERNAME.toLowerCase();

// ---------- وایس زنده ----------
const voices = new Map(); // key ('all' یا 'c:ID') -> { peers: Map(socketId -> {name, muted}), started }
const VOICE_MAX = Math.min(Number(process.env.VOICE_MAX) || 8, 12); // هر نفر به همه وصل میشه؛ بیشتر از ۸ نفر گوشی‌ها اذیت میشن
// اگه سرور TURN داشتی (برای شبکه‌هایی که مستقیم وصل نمیشن) توی Variables بذار: TURN_URL, TURN_USER, TURN_PASS
const ICE_SERVERS = [{ urls: 'stun:stun.l.google.com:19302' }, { urls: 'stun:stun1.l.google.com:19302' }];
if (process.env.TURN_URL) ICE_SERVERS.push({ urls: process.env.TURN_URL.split(',').map((x) => x.trim()), username: process.env.TURN_USER || '', credential: process.env.TURN_PASS || '' });

// ---------- گیفت‌ها ----------
// rarity: common | rare | epic | legendary ؛ قیمت‌ها به «سکه»
const GIFTS = [
  { id: 'bear', name: 'خرس عروسکی', emoji: '🧸', price: 50, rarity: 'common' },
  { id: 'rose', name: 'گل رز', emoji: '🌹', price: 100, rarity: 'common' },
  { id: 'cake', name: 'کیک تولد', emoji: '🎂', price: 150, rarity: 'common' },
  { id: 'box', name: 'جعبه‌ی هدیه', emoji: '🎁', price: 200, rarity: 'common' },
  { id: 'heart', name: 'قلب درخشان', emoji: '💖', price: 300, rarity: 'rare' },
  { id: 'diamond', name: 'الماس', emoji: '💎', price: 500, rarity: 'rare' },
  { id: 'trophy', name: 'جام قهرمانی', emoji: '🏆', price: 800, rarity: 'rare' },
  { id: 'rocket', name: 'موشک', emoji: '🚀', price: 1200, rarity: 'epic' },
  { id: 'unicorn', name: 'تک‌شاخ', emoji: '🦄', price: 2000, rarity: 'epic' },
  { id: 'crown', name: 'تاج سلطنتی', emoji: '👑', price: 3000, rarity: 'epic' },
  { id: 'phoenix', name: 'ققنوس', emoji: '🔥', price: 5000, rarity: 'legendary' },
  { id: 'dragon', name: 'اژدهای طلایی', emoji: '🐉', price: 8000, rarity: 'legendary' },
  { id: 'galaxy', name: 'کهکشان', emoji: '🌌', price: 12000, rarity: 'legendary' },
];

// ---------- آنلاین بودن ----------
const online = {};
const bgc = {}; // سوکت‌های پس‌زمینه‌ی برنامه (فقط برای رسیدن تماس؛ آنلاین حساب نمیشن)
const vsLast = new Map(); // آخرین باری که برای وایس گروه خبر دادیم
// ---- تماس صوتی یک‌به‌یک ----
const calls = new Map(); // id -> {id, from, to, fromName, toName, fromSock, toSock, state:'ring'|'live', t0}
const inCall = new Map(); // userId -> callId
let callSeq = 1;
// ---- اعلان تماس وقتی برنامه بسته است (Firebase / FCM) ----
// متغیر FCM_SERVICE_ACCOUNT توی Railway: کل محتوای فایل JSON حساب سرویس فایربیس. اگه نباشه این بخش خاموشه.
let FCM = null;
try { if (process.env.FCM_SERVICE_ACCOUNT) { FCM = JSON.parse(process.env.FCM_SERVICE_ACCOUNT); if (!FCM.private_key || !FCM.client_email || !FCM.project_id) FCM = null; } } catch (e) { console.log('⚠️ FCM_SERVICE_ACCOUNT درست نیست'); }
let fcmTok = { t: '', exp: 0 };
async function fcmAccessToken() {
  if (fcmTok.t && Date.now() < fcmTok.exp - 60000) return fcmTok.t;
  const now = Math.floor(Date.now() / 1000);
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const head = b64({ alg: 'RS256', typ: 'JWT' });
  const claim = b64({ iss: FCM.client_email, scope: 'https://www.googleapis.com/auth/firebase.messaging', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 });
  const sig = crypto.createSign('RSA-SHA256').update(head + '.' + claim).sign(FCM.private_key).toString('base64url');
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + head + '.' + claim + '.' + sig });
  const j = await r.json();
  if (!j.access_token) throw new Error('fcm auth failed');
  fcmTok = { t: j.access_token, exp: Date.now() + (Number(j.expires_in) || 3600) * 1000 };
  return fcmTok.t;
}
async function pushTo(uid, data) {
  if (!FCM) return 0;
  let n = 0;
  const rows = (await q('SELECT token FROM push_tokens WHERE user_id=$1', [uid])).rows;
  for (const { token } of rows) {
    try {
      const at = await fcmAccessToken();
      const r = await fetch('https://fcm.googleapis.com/v1/projects/' + FCM.project_id + '/messages:send', {
        method: 'POST', headers: { authorization: 'Bearer ' + at, 'content-type': 'application/json' },
        body: JSON.stringify({ message: { token, data, android: { priority: 'HIGH', ttl: '45s' } } }),
      });
      if (r.ok) { n++; console.log('fcm sent ok', data.type); }
      else { const t = await r.text(); console.error('fcm FAILED', r.status, t.slice(0, 600)); if (/UNREGISTERED/.test(t)) await q('DELETE FROM push_tokens WHERE token=$1', [token]); }
    } catch (e) { console.error('fcm', e.message); }
  }
  return n;
}
const hasPush = async (uid) => !!FCM && (await q('SELECT 1 FROM push_tokens WHERE user_id=$1 LIMIT 1', [uid])).rows.length > 0;
const userInfo = (u) => ({
  username: u.username, online: !!online[u.username], susp: pubSusp(u), verified: !!u.verified,
  name: u.display_name || '', avatar: u.avatar || '', emoji: u.verified ? u.status_emoji || '' : '',
});
const announce = (u) => io.to('p:' + u.username).emit('presence', userInfo(u));

function meInfo(u) {
  return {
    username: u.username, admin: isAdminRow(u), verified: !!u.verified || isAdminRow(u), susp: suspOf(u), groupMode: GROUP_MODE,
    name: u.display_name || '', bio: u.bio || '', avatar: u.avatar || '', emoji: u.status_emoji || '', coins: Number(u.coins || 0),
  };
}

// اطلاعات یک کانال برای نمایش
const CH_SELECT = `SELECT c.id, c.name, c.description, c.owner_id, c.created_at, c.verified, c.kind, c.private, c.avatar, u.username AS owner, u.verified AS ov,
    (SELECT COUNT(*) FROM channel_members x WHERE x.channel_id=c.id) AS members,
    EXISTS(SELECT 1 FROM channel_members y WHERE y.channel_id=c.id AND y.user_id=$2) AS joined,
    (SELECT role FROM channel_members z WHERE z.channel_id=c.id AND z.user_id=$2) AS myrole
  FROM channels c JOIN users u ON u.id=c.owner_id`;
const chRow = (x, uid) => ({
  id: Number(x.id),
  name: x.name,
  description: x.description,
  owner: x.owner,
  ownerVerified: !!x.ov,
  verified: !!x.verified,
  members: Number(x.members),
  joined: !!x.joined,
  mine: x.owner_id === uid,
  kind: x.kind || 'channel',
  avatar: x.avatar || '',
  private: !!x.private,
  role: x.owner_id === uid ? 'owner' : x.myrole || null,
  canManage: x.owner_id === uid || x.myrole === 'admin',
  canPost: x.kind === 'group' ? !!x.joined : x.owner_id === uid || x.myrole === 'admin',
});

// دسترسی به یک کانال/گروه: اگه خصوصی باشه فقط اعضا
async function chAccess(cid, uid) {
  if (!Number.isInteger(cid)) return null;
  const r = (await q(
    `SELECT c.id, c.kind, c.private, c.owner_id, (SELECT role FROM channel_members m WHERE m.channel_id=c.id AND m.user_id=$2) AS role,
            EXISTS(SELECT 1 FROM channel_members m WHERE m.channel_id=c.id AND m.user_id=$2) AS member
     FROM channels c WHERE c.id=$1`, [cid, uid]
  )).rows[0];
  if (!r) return null;
  if (r.private && !r.member) return null;
  return { ...r, isOwner: r.owner_id === uid, isAdmin: r.role === 'admin' };
}
const preview = (text, mk, sticker) =>
  (sticker ? (String(sticker).indexOf('gift:') === 0 ? '🎁 هدیه' : '🎭 استیکر') : (mk === 'image' ? '📷 عکس' : mk === 'video' ? '🎬 ویدیو' : mk === 'audio' ? '🎤 پیام صوتی' : '') + (mk && text ? ' ' : '') + String(text || '')).slice(0, 80);
const REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🔥', '👏', '🎉'];
const PREMIUM_REACTIONS = ['💎', '⚡', '👑', '🦄', '🚀', '💜'];
const STICKERS = ['🔥', '💜', '⚡', '🚀', '🎉', '😎', '🤩', '👑', '💎', '🦄', '🌈', '🥳'];
const STATUS_EMOJIS = ['⚡', '👑', '💎', '🔥', '🚀', '🦄', '🌟', '💜', '🎯', '😎'];
const checkMedia = (m) => {
  m = String(m || '');
  if (!MEDIA_RE.test(m) || !fs.existsSync(path.join(UPLOAD_DIR, m))) return null;
  return { name: m, kind: kindOfExt(m.split('.')[1]) };
};
const labelOf = (x) => (x.sticker ? 'استیکر' : x.media_kind === 'image' ? '📷 عکس' : x.media_kind === 'video' ? '🎬 ویدیو' : x.media_kind === 'audio' ? '🎤 پیام صوتی' : '');

// پیام‌ها رو برای ارسال به برنامه آماده می‌کنه (جواب‌ها و ری‌اکشن‌ها هم اضافه میشه)
async function decorate(scope, rows, meId) {
  if (!rows.length) return [];
  const tbl = scope === 'p' ? 'posts' : 'messages';
  const ids = rows.map((x) => Number(x.id));
  const rx = (await q(
    'SELECT msg_id, emoji, COUNT(*) AS n, bool_or(user_id=$3) AS mine FROM reactions WHERE scope=$1 AND msg_id=ANY($2::bigint[]) GROUP BY msg_id, emoji ORDER BY MIN(user_id)',
    [scope, ids, meId]
  )).rows;
  const rts = [...new Set(rows.map((x) => x.rt).filter((v) => v !== null && v !== undefined).map(Number))];
  const rmap = {};
  if (rts.length) {
    (await q(`SELECT t.id, t.text, t.media_kind, t.sticker, f.username FROM ${tbl} t JOIN users f ON f.id=t.from_id WHERE t.id=ANY($1::bigint[])`, [rts])).rows
      .forEach((r) => { rmap[Number(r.id)] = { id: Number(r.id), from: r.username, text: String(r.text || '').slice(0, 80) || labelOf(r) }; });
  }
  return rows.map((x) => ({
    id: Number(x.id), from: x.from, fv: !!x.fv, to: x.to, text: x.text,
    media: x.media || null, mk: x.mk || null, sticker: x.sticker || null,
    reply: x.rt ? rmap[Number(x.rt)] || null : null,
    rx: rx.filter((r) => Number(r.msg_id) === Number(x.id)).map((r) => ({ e: r.emoji, n: Number(r.n), mine: !!r.mine })),
    edited: !!x.edited,
    time: new Date(x.created_at).getTime(),
  }));
}

io.on('connection', (socket) => {
  const hdr = (socket.handshake && socket.handshake.headers) || {};
  const ip = String(hdr['x-forwarded-for'] || (socket.handshake && socket.handshake.address) || '').split(',')[0].trim();
  socket.watching = new Set();

  async function enter(u, bg) {
    socket.bg = !!bg;
    socket.uid = u.id;
    socket.user = u.username;
    socket.admin = isAdminRow(u);
    if (socket.admin) socket.join('admins');
    socket.join('u:' + u.id);
    if (GROUP_MODE !== 'off') socket.join('all');
    if (isAdminRow(u) && !u.verified) {
      await q('UPDATE users SET verified=TRUE WHERE id=$1', [u.id]);
      u.verified = true;
    }
    const mine = await q('SELECT channel_id FROM channel_members WHERE user_id=$1', [u.id]);
    for (const r of mine.rows) socket.join('c:' + r.channel_id);
    if (socket.bg) bgc[u.username] = (bgc[u.username] || 0) + 1;
    else {
      online[u.username] = (online[u.username] || 0) + 1;
      if (online[u.username] === 1) io.to('p:' + u.username).emit('presence', { username: u.username, online: true });
    }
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

  // ----- ثبت‌نام (فقط نام کاربری و رمز) -----
  socket.on('register', guest(async (d, cb) => {
    if (FORCE_UPDATE && (Number(d.ver) || 0) < APP_VER) return cb({ ok: false, error: updateRefusal(), update: true });
    if (limited('r:' + ip, 30, 60 * 60 * 1000)) return cb({ ok: false, error: 'تلاش زیاد. چند دقیقه بعد امتحان کن' });
    const username = String(d.username || '').trim().replace(/^@/, '');
    const password = String(d.password || '');
    if (!NAME_RE.test(username)) return cb({ ok: false, error: 'نام کاربری باید ۳ تا ۲۰ حرف یا عدد باشد (بدون فاصله)' });
    if (password.length < 4 || password.length > 100) return cb({ ok: false, error: 'رمز باید حداقل ۴ حرف باشد' });
    if (ADMIN_USERNAME && username.toLowerCase() === ADMIN_USERNAME.toLowerCase())
      return cb({ ok: false, error: 'این نام کاربری قبلاً گرفته شده' });
    const salt = crypto.randomBytes(16).toString('hex');
    let row;
    try {
      row = (await q('INSERT INTO users(username,salt,hash) VALUES ($1,$2,$3) RETURNING *', [username, salt, await hashPw(password, salt)])).rows[0];
    } catch (e) {
      if (e.code === '23505') return cb({ ok: false, error: 'این نام کاربری قبلاً گرفته شده' });
      throw e;
    }
    await q('INSERT INTO reads(user_id, peer, last_id) VALUES ($1, 0, (SELECT COALESCE(MAX(id),0) FROM messages WHERE to_id IS NULL))', [row.id]);
    const token = await newToken(row.id);
    // پیام خوش‌آمد از حساب پرمیوم (مدیر) توی پیوی کاربر جدید
    const adm = (await q('SELECT id FROM users WHERE verified AND id<>$1 ORDER BY id LIMIT 1', [row.id])).rows[0];
    if (adm) {
      await q('INSERT INTO messages(from_id,to_id,text) VALUES ($1,$2,$3)', [adm.id, row.id, WELCOME_TEXT.replace(/\{name\}/g, row.username)]);
    }
    await enter(row);
    cb({ ok: true, username: row.username, token, me: meInfo(row) });
  }));

  // ----- ورود -----
  socket.on('login', guest(async (d, cb) => {
    if (limited('l:' + ip, 20, 10 * 60 * 1000)) return cb({ ok: false, error: 'تلاش زیاد. چند دقیقه بعد امتحان کن' });
    const id = String(d.username || '').trim();
    const password = String(d.password || '');
    const r = await q('SELECT * FROM users WHERE lower(username)=lower($1) LIMIT 1', [id.replace(/^@/, '')]);
    const u = r.rows[0];
    const bad = () => cb({ ok: false, error: 'نام کاربری یا رمز اشتباه است' });
    if (!u) return bad();
    const a = Buffer.from(await hashPw(password, u.salt));
    const b = Buffer.from(u.hash);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return bad();
    const bn = banInfo(u);
    if (bn) return cb({ ok: false, error: banText(bn), ban: bn });
    if (FORCE_UPDATE && !isAdminRow(u) && (Number(d.ver) || 0) < APP_VER) return cb({ ok: false, error: updateRefusal(), update: true });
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
    const bn = banInfo(u);
    if (bn) return cb({ ok: false, error: banText(bn), ban: bn });
    if (FORCE_UPDATE && !isAdminRow(u) && (Number(d.ver) || 0) < APP_VER) return cb({ ok: false, error: updateRefusal(), update: true });
    await enter(u, d.bg === true);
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
         SELECT DISTINCT ON (peer) peer, id, text, media_kind, sticker, from_id, created_at FROM (
           SELECT CASE WHEN from_id=$1 THEN to_id ELSE from_id END AS peer, id, text, media_kind, sticker, from_id, created_at
           FROM messages WHERE to_id IS NOT NULL AND (from_id=$1 OR to_id=$1)
           ORDER BY id DESC LIMIT 2000
         ) t ORDER BY peer, id DESC
       )
       SELECT u.username, u.verified, u.display_name, u.avatar, u.status_emoji, u.suspended_until, u.suspended_forever, c.id, c.text, c.media_kind, c.sticker, c.from_id, c.created_at,
         EXISTS(SELECT 1 FROM blocks b WHERE b.blocker=$1 AND b.blocked=c.peer) AS blocked,
         (SELECT COUNT(*) FROM messages m WHERE m.from_id=c.peer AND m.to_id=$1
            AND m.id > COALESCE((SELECT last_id FROM reads r WHERE r.user_id=$1 AND r.peer=c.peer),0)) AS unread
       FROM conv c JOIN users u ON u.id=c.peer ORDER BY c.id DESC LIMIT 60`,
      [socket.uid]
    );
    const chats = r.rows.map((x) => ({
      ...userInfo(x),
      blocked: !!x.blocked,
      last: { mine: x.from_id === socket.uid, text: preview(x.text, x.media_kind, x.sticker), time: new Date(x.created_at).getTime() },
      unread: Number(x.unread),
    }));
    let group = null;
    if (GROUP_MODE !== 'off') {
      const g = await q(
        `SELECT f.username AS "from", m.text, m.media_kind, m.sticker, m.created_at FROM messages m JOIN users f ON f.id=m.from_id
         WHERE m.to_id IS NULL ORDER BY m.id DESC LIMIT 1`
      );
      const un = await q(
        `SELECT COUNT(*) AS n FROM (SELECT 1 FROM messages WHERE to_id IS NULL AND from_id<>$1
           AND id > COALESCE((SELECT last_id FROM reads WHERE user_id=$1 AND peer=0),0) LIMIT 100) x`,
        [socket.uid]
      );
      const last = g.rows[0];
      group = {
        last: last ? { from: last.from, text: preview(last.text, last.media_kind, last.sticker), time: new Date(last.created_at).getTime() } : null,
        unread: Number(un.rows[0].n),
      };
    }
    const cr = await q(
      `SELECT c.id, c.name, c.description, c.owner_id, c.verified, c.kind, c.private, c.avatar, cm.role AS myrole, u.username AS owner, u.verified AS ov,
         (SELECT COUNT(*) FROM channel_members x WHERE x.channel_id=c.id) AS members,
         lp.text AS ltext, lp.media_kind AS lmk, lp.fname AS lfrom, lp.created_at AS ltime,
         (SELECT COUNT(*) FROM (SELECT 1 FROM posts p WHERE p.channel_id=c.id AND p.id > cm.last_id LIMIT 100) z) AS unread
       FROM channel_members cm JOIN channels c ON c.id=cm.channel_id JOIN users u ON u.id=c.owner_id
       LEFT JOIN LATERAL (SELECT p.text, p.media_kind, p.created_at, f.username AS fname FROM posts p JOIN users f ON f.id=p.from_id WHERE p.channel_id=c.id ORDER BY p.id DESC LIMIT 1) lp ON TRUE
       WHERE cm.user_id=$1 ORDER BY COALESCE(lp.created_at, c.created_at) DESC LIMIT 60`,
      [socket.uid]
    );
    const channels = cr.rows.map((x) => ({
      ...chRow({ ...x, joined: true }, socket.uid),
      last: x.ltime ? { text: (x.kind === 'group' && x.lfrom ? x.lfrom + ': ' : '') + preview(x.ltext, x.lmk, null), time: new Date(x.ltime).getTime() } : null,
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
      'SELECT username, verified, display_name, avatar, status_emoji, suspended_until, suspended_forever FROM users WHERE username ILIKE $1 AND id<>$2 ORDER BY username LIMIT 30',
      ['%' + likeEsc(text) + '%', socket.uid]
    );
    const ch = await q(CH_SELECT + ' WHERE c.name ILIKE $1 AND NOT c.private ORDER BY members DESC, c.name LIMIT 30', ['%' + likeEsc(text) + '%', socket.uid]);
    cb({ ok: true, list: r.rows.map(userInfo), channels: ch.rows.map((x) => chRow(x, socket.uid)) });
  }));

  // ----- دنبال کردن وضعیت چند نفر (آنلاین و تعلیق) -----
  socket.on('watch', auth(async (d, cb) => {
    const names = (Array.isArray(d.names) ? d.names : []).map(String).slice(0, 100);
    for (const room of socket.watching) socket.leave(room);
    socket.watching.clear();
    for (const n of names) { socket.join('p:' + n); socket.watching.add('p:' + n); }
    if (!names.length) return cb({ ok: true, list: [] });
    const r = await q('SELECT username, verified, display_name, avatar, status_emoji, suspended_until, suspended_forever FROM users WHERE username = ANY($1)', [names]);
    cb({ ok: true, list: r.rows.map(userInfo) });
  }));

  // ----- تاریخچه (صفحه‌به‌صفحه) -----
  socket.on('history', auth(async (d, cb) => {
    const w = String(d.with || 'all');
    const before = d.before ? Number(d.before) : null;
    if (before !== null && !Number.isFinite(before)) return cb({ ok: false });
    const PAGE = 30;
    let rows, scope = 'm', seen = 0;
    if (w.startsWith('c:')) {
      const cid = Number(w.slice(2));
      if (!Number.isInteger(cid) || !(await chAccess(cid, socket.uid))) return cb({ ok: false });
      scope = 'p';
      rows = (await q(
        `SELECT p.id, f.username AS "from", f.verified AS fv, p.text, p.media, p.media_kind AS mk, p.sticker, p.reply_to AS rt, p.edited, p.created_at
         FROM posts p JOIN users f ON f.id=p.from_id
         WHERE p.channel_id=$2 AND ($1::bigint IS NULL OR p.id < $1) ORDER BY p.id DESC LIMIT ${PAGE}`,
        [before, cid]
      )).rows.map((x) => ({ ...x, to: w }));
    } else if (w === 'all') {
      if (GROUP_MODE === 'off') return cb({ ok: true, list: [], more: false });
      rows = (await q(
        `SELECT m.id, f.username AS "from", f.verified AS fv, m.text, m.media, m.media_kind AS mk, m.sticker, m.reply_to AS rt, m.edited, m.created_at
         FROM messages m JOIN users f ON f.id=m.from_id
         WHERE m.to_id IS NULL AND ($1::bigint IS NULL OR m.id < $1) ORDER BY m.id DESC LIMIT ${PAGE}`,
        [before]
      )).rows.map((x) => ({ ...x, to: 'all' }));
    } else {
      const o = (await q('SELECT id, username FROM users WHERE username=$1', [w])).rows[0];
      if (!o) return cb({ ok: true, list: [], more: false });
      seen = Number(((await q('SELECT last_id FROM reads WHERE user_id=$1 AND peer=$2', [o.id, socket.uid])).rows[0] || {}).last_id || 0);
      rows = (await q(
        `SELECT m.id, f.username AS "from", f.verified AS fv, t.username AS "to", m.text, m.media, m.media_kind AS mk, m.sticker, m.reply_to AS rt, m.edited, m.created_at
         FROM messages m JOIN users f ON f.id=m.from_id JOIN users t ON t.id=m.to_id
         WHERE ((m.from_id=$1 AND m.to_id=$2) OR (m.from_id=$2 AND m.to_id=$1)) AND ($3::bigint IS NULL OR m.id < $3)
         ORDER BY m.id DESC LIMIT ${PAGE}`,
        [socket.uid, o.id, before]
      )).rows;
    }
    rows.reverse();
    cb({ ok: true, list: await decorate(scope, rows, socket.uid), more: rows.length === PAGE, seen });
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
    if (peer) io.to('u:' + peer).emit('seen', { by: socket.user, upTo: Number(last) });
    cb({ ok: true });
  }));

  // ----- ارسال پیام (متن، عکس، ویدیو، استیکر، جواب) -----
  socket.on('send', auth(async (d, cb) => {
    const text = String(d.text || '').trim().slice(0, 2000);
    const to = String(d.to || 'all');
    const media = d.media ? checkMedia(d.media) : null;
    if (d.media && !media) return cb({ ok: false, error: 'فایل پیدا نشد، دوباره بفرست' });
    const sticker = d.sticker ? String(d.sticker) : null;
    if (sticker && !STICKERS.includes(sticker)) return cb({ ok: false });
    if (!text && !media && !sticker) return cb({ ok: false });
    if (limited('m:' + socket.id, 8, 5000)) return cb({ ok: false, error: 'خیلی سریع! کمی آهسته‌تر' });

    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (!me) return cb({ ok: false });
    const s = suspOf(me);
    if (s) return cb({ ok: false, error: 'حساب شما تعلیق است', suspended: true, susp: s });
    const premium = !!me.verified || isAdminRow(me);
    if (sticker && !premium) return cb({ ok: false, error: '⭐ استیکرها فقط برای حساب‌های پرمیوم است' });
    const replyTo = Number.isFinite(Number(d.reply)) && d.reply ? Number(d.reply) : null;
    const mk = media ? media.kind : null;

    // ---- پست در کانال (فقط مالک کانال) ----
    if (to.startsWith('c:')) {
      const cid = Number(to.slice(2));
      if (!Number.isInteger(cid)) return cb({ ok: false });
      const ch = await chAccess(cid, socket.uid);
      if (!ch) return cb({ ok: false, error: 'پیدا نشد' });
      if (ch.kind === 'group') { if (!ch.member) return cb({ ok: false, error: 'عضو این گروه نیستی' }); }
      else if (!ch.isOwner && !ch.isAdmin) return cb({ ok: false, error: 'فقط مالک و مدیرهای کانال می‌تونن پست بذارن' });
      let rt = null;
      if (replyTo) rt = (await q('SELECT id FROM posts WHERE id=$1 AND channel_id=$2', [replyTo, cid])).rows[0] ? replyTo : null;
      const p = (await q(
        'INSERT INTO posts(channel_id, from_id, text, media, media_kind, sticker, reply_to) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at',
        [cid, socket.uid, text, media && media.name, mk, sticker, rt]
      )).rows[0];
      const [m] = await decorate('p', [{ id: p.id, from: socket.user, fv: premium, to, text, media: media && media.name, mk, sticker, rt, created_at: p.created_at }], socket.uid);
      io.to('c:' + cid).emit('message', m);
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
      const bl = (await q('SELECT blocker FROM blocks WHERE (blocker=$1 AND blocked=$2) OR (blocker=$2 AND blocked=$1)', [socket.uid, toId])).rows;
      if (bl.some((x) => x.blocker === socket.uid)) return cb({ ok: false, error: 'این کاربر رو مسدود کردی. اول از حالت مسدود درش بیار' });
      if (bl.length) return cb({ ok: false, error: 'نمی‌تونی به این کاربر پیام بدی' });
    }
    let rt = null;
    if (replyTo) {
      const ok = toId === null
        ? (await q('SELECT id FROM messages WHERE id=$1 AND to_id IS NULL', [replyTo])).rows[0]
        : (await q('SELECT id FROM messages WHERE id=$1 AND ((from_id=$2 AND to_id=$3) OR (from_id=$3 AND to_id=$2))', [replyTo, socket.uid, toId])).rows[0];
      rt = ok ? replyTo : null;
    }
    const ins = (await q(
      'INSERT INTO messages(from_id,to_id,text,media,media_kind,sticker,reply_to) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at',
      [socket.uid, toId, text, media && media.name, mk, sticker, rt]
    )).rows[0];
    const [m] = await decorate('m', [{ id: ins.id, from: socket.user, fv: premium, to, text, media: media && media.name, mk, sticker, rt, created_at: ins.created_at }], socket.uid);
    if (toId === null) io.to('all').emit('message', m);
    else io.to('u:' + toId).to('u:' + socket.uid).emit('message', m);
    cb({ ok: true });
  }));

  // ----- ویرایش و حذف پیام -----
  // پیدا کردن پیام + مشخص کردن اینکه چه کسی مجازه (صاحب پیام؛ برای حذف: مالک/ادمین گروه یا کانال و مدیر برنامه برای گروه عمومی)
  async function findMsg(d) {
    const id = Number(d.id), to = String(d.to || 'all');
    if (!Number.isFinite(id)) return null;
    if (to.startsWith('c:')) {
      const cid = Number(to.slice(2)); const ch = await chAccess(cid, socket.uid);
      if (!ch || !ch.member && !ch.isOwner) return null;
      const r = (await q('SELECT id, from_id, text, media FROM posts WHERE id=$1 AND channel_id=$2', [id, cid])).rows[0];
      if (!r) return null;
      return { r, tbl: 'posts', scope: 'p', room: 'c:' + cid, key: to, own: r.from_id === socket.uid, mod: ch.isOwner || (ch.kind === 'group' && ch.isAdmin) };
    }
    const r = (await q('SELECT id, from_id, to_id, text, media FROM messages WHERE id=$1', [id])).rows[0];
    if (!r) return null;
    if (to === 'all') {
      if (r.to_id !== null) return null;
      return { r, tbl: 'messages', scope: 'm', room: 'all', key: 'all', own: r.from_id === socket.uid, mod: !!socket.admin };
    }
    if (r.to_id === null || (r.from_id !== socket.uid && r.to_id !== socket.uid)) return null;
    const ou = (await q('SELECT username FROM users WHERE id=$1', [r.to_id])).rows[0];
    return { r, tbl: 'messages', scope: 'm', room: 'u:' + r.to_id, key: ou && ou.username, own: r.from_id === socket.uid, mod: false, dm: true };
  }
  const sendEv = (f, ev, data) => { if (f.dm) io.to('u:' + f.r.to_id).to('u:' + socket.uid).emit(ev, data); else io.to(f.room).emit(ev, data); };

  socket.on('edit-msg', auth(async (d, cb) => {
    const text = String(d.text || '').trim().slice(0, 2000);
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (!me || suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    if (limited('ed:' + socket.id, 10, 10000)) return cb({ ok: false, error: 'آهسته‌تر' });
    const f = await findMsg(d);
    if (!f || !f.own) return cb({ ok: false, error: 'فقط پیام خودت رو می‌تونی ویرایش کنی' });
    if (!text && !f.r.media) return cb({ ok: false, error: 'متن خالیه' });
    await q(`UPDATE ${f.tbl} SET text=$2, edited=TRUE WHERE id=$1`, [f.r.id, text]);
    sendEv(f, 'message-edited', { to: f.dm ? f.key : f.key, id: Number(f.r.id), text, user: socket.user });
    cb({ ok: true });
  }));

  socket.on('delete-msg', auth(async (d, cb) => {
    if (limited('dl:' + socket.id, 15, 10000)) return cb({ ok: false, error: 'آهسته‌تر' });
    const f = await findMsg(d);
    if (!f || !(f.own || f.mod)) return cb({ ok: false, error: 'اجازه نداری' });
    await q('DELETE FROM reactions WHERE scope=$1 AND msg_id=$2', [f.scope, f.r.id]);
    await q(`DELETE FROM ${f.tbl} WHERE id=$1`, [f.r.id]);
    sendEv(f, 'message-deleted', { to: f.key, id: Number(f.r.id), user: socket.user });
    cb({ ok: true });
  }));

  // ----- ری‌اکشن روی پیام -----
  socket.on('react', auth(async (d, cb) => {
    const emoji = String(d.emoji || '');
    const id = Number(d.id);
    const to = String(d.to || 'all');
    if (!Number.isFinite(id)) return cb({ ok: false });
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    const premium = !!me.verified || isAdminRow(me);
    if (!REACTIONS.includes(emoji) && !(PREMIUM_REACTIONS.includes(emoji) && premium)) return cb({ ok: false, error: 'این ری‌اکشن فقط برای پرمیوم‌هاست' });
    if (limited('rx:' + socket.id, 15, 5000)) return cb({ ok: false, error: 'آهسته‌تر' });
    let scope = 'm', room, ok;
    if (to.startsWith('c:')) {
      const cid = Number(to.slice(2));
      if (!(await chAccess(cid, socket.uid))) return cb({ ok: false });
      scope = 'p'; room = 'c:' + cid;
      ok = (await q('SELECT id FROM posts WHERE id=$1 AND channel_id=$2', [id, cid])).rows[0];
    } else if (to === 'all') {
      room = 'all';
      ok = (await q('SELECT id FROM messages WHERE id=$1 AND to_id IS NULL', [id])).rows[0];
    } else {
      const o = (await q('SELECT id FROM users WHERE username=$1', [to])).rows[0];
      if (!o) return cb({ ok: false });
      ok = (await q('SELECT id FROM messages WHERE id=$1 AND ((from_id=$2 AND to_id=$3) OR (from_id=$3 AND to_id=$2))', [id, socket.uid, o.id])).rows[0];
      room = ['u:' + o.id, 'u:' + socket.uid];
    }
    if (!ok) return cb({ ok: false });
    const cur = (await q('SELECT emoji FROM reactions WHERE scope=$1 AND msg_id=$2 AND user_id=$3', [scope, id, socket.uid])).rows[0];
    let prev = null, now = emoji;
    if (cur) {
      prev = cur.emoji;
      if (cur.emoji === emoji) { await q('DELETE FROM reactions WHERE scope=$1 AND msg_id=$2 AND user_id=$3', [scope, id, socket.uid]); now = null; }
      else await q('UPDATE reactions SET emoji=$4 WHERE scope=$1 AND msg_id=$2 AND user_id=$3', [scope, id, socket.uid, emoji]);
    } else await q('INSERT INTO reactions(scope,msg_id,user_id,emoji) VALUES ($1,$2,$3,$4)', [scope, id, socket.uid, emoji]);
    const ev = { to, id, user: socket.user, prev, now };
    (Array.isArray(room) ? room : [room]).reduce((r, x) => r.to(x), io).emit('reaction', ev);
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
    const kind = d.kind === 'group' ? 'group' : 'channel';
    const name = String(d.name || '').trim().replace(/\s+/g, ' ');
    const desc = String(d.description || '').trim().slice(0, 200);
    if (name.length < 3 || name.length > 30) return cb({ ok: false, error: 'نام باید ۳ تا ۳۰ حرف باشد' });
    if (!socket.admin) {
      if (limited('cc:' + socket.uid, 5, 60 * 60 * 1000)) return cb({ ok: false, error: 'تعداد ساخت زیاد شد. بعداً امتحان کن' });
      const n = (await q('SELECT COUNT(*) AS n FROM channels WHERE owner_id=$1 AND kind=$2', [socket.uid, kind])).rows[0].n;
      if (Number(n) >= 5) return cb({ ok: false, error: kind === 'group' ? 'حداکثر ۵ گروه می‌تونی داشته باشی' : 'حداکثر ۵ کانال می‌تونی داشته باشی' });
    }
    let ch;
    try {
      ch = (await q(
        'INSERT INTO channels(name, description, owner_id, kind, private, invite) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id',
        [name, desc, socket.uid, kind, kind === 'group', kind === 'group' ? crypto.randomBytes(8).toString('hex') : null]
      )).rows[0];
    } catch (e) {
      if (e.code === '23505') return cb({ ok: false, error: 'این نام کانال قبلاً گرفته شده' });
      throw e;
    }
    await q("INSERT INTO channel_members(channel_id, user_id, role) VALUES ($1,$2,'admin')", [ch.id, socket.uid]);
    io.in('u:' + socket.uid).socketsJoin('c:' + ch.id);
    cb({ ok: true, channel: await chById(ch.id) });
  }));

  socket.on('channel-info', auth(async (d, cb) => {
    const c = await chById(Number(d.id));
    if (!c || (c.private && !c.joined)) return cb({ ok: false, error: 'پیدا نشد' });
    cb({ ok: true, channel: c, canDelete: c.mine || socket.admin });
  }));

  socket.on('channel-join', auth(async (d, cb) => {
    const id = Number(d.id);
    const pc = (await q('SELECT private FROM channels WHERE id=$1', [id])).rows[0];
    if (!pc) return cb({ ok: false, error: 'کانال پیدا نشد' });
    if (pc.private) return cb({ ok: false, error: 'این گروه خصوصیه؛ فقط با لینک دعوت میشه عضو شد' });
    if ((await q('SELECT 1 FROM channel_bans WHERE channel_id=$1 AND user_id=$2', [id, socket.uid])).rows.length) return cb({ ok: false, error: 'مالک شما رو از این کانال حذف کرده' });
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


  socket.on('channel-update', auth(async (d, cb) => {
    const cid = Number(d.id);
    const ch = await chAccess(cid, socket.uid);
    if (!ch || !ch.isOwner) return cb({ ok: false, error: 'فقط مالک می‌تونه تغییر بده' });
    const cur = (await q('SELECT avatar, description FROM channels WHERE id=$1', [cid])).rows[0];
    let avatar = cur.avatar, desc = cur.description;
    if (d.avatar === '') avatar = null;
    else if (d.avatar) { const m = checkMedia(d.avatar); if (!m || m.kind !== 'image') return cb({ ok: false, error: 'عکس معتبر نیست' }); avatar = m.name; }
    if (d.description !== undefined) desc = String(d.description || '').trim().slice(0, 200);
    await q('UPDATE channels SET avatar=$2, description=$3 WHERE id=$1', [cid, avatar, desc]);
    io.to('c:' + cid).emit('channel-updated', { id: cid, avatar: avatar || '', description: desc });
    cb({ ok: true });
  }));

  // ================= گروه‌های خصوصی (لینک دعوت، مدیرها، حذف عضو) =================
  const groupLink = (code) => '/join/' + code;
  socket.on('group-invite', auth(async (d, cb) => {
    const cid = Number(d.id);
    const ch = await chAccess(cid, socket.uid);
    if (!ch || ch.kind !== 'group' || !(ch.isOwner || ch.isAdmin)) return cb({ ok: false, error: 'اجازه نداری' });
    let code = (await q('SELECT invite FROM channels WHERE id=$1', [cid])).rows[0].invite;
    if (d.reset === true) {
      if (!ch.isOwner) return cb({ ok: false, error: 'فقط مالک می‌تونه لینک رو عوض کنه' });
      code = crypto.randomBytes(8).toString('hex');
      await q('UPDATE channels SET invite=$2 WHERE id=$1', [cid, code]);
    }
    cb({ ok: true, code, path: groupLink(code) });
  }));

  socket.on('group-preview', auth(async (d, cb) => {
    if (limited('gp:' + socket.uid, 20, 60 * 1000)) return cb({ ok: false, error: 'آهسته‌تر' });
    const code = String(d.code || '').trim().toLowerCase().replace(/^.*\/join\//, '');
    if (!/^[a-f0-9]{16}$/.test(code)) return cb({ ok: false, error: 'لینک درست نیست' });
    const r = (await q(
      `SELECT c.id, c.name, c.description, u.username AS owner, (SELECT COUNT(*) FROM channel_members m WHERE m.channel_id=c.id) AS members,
              EXISTS(SELECT 1 FROM channel_members m WHERE m.channel_id=c.id AND m.user_id=$2) AS joined,
              EXISTS(SELECT 1 FROM channel_bans b WHERE b.channel_id=c.id AND b.user_id=$2) AS banned
       FROM channels c JOIN users u ON u.id=c.owner_id WHERE c.invite=$1 AND c.kind='group'`, [code, socket.uid]
    )).rows[0];
    if (!r) return cb({ ok: false, error: 'این لینک معتبر نیست یا عوض شده' });
    cb({ ok: true, code, group: { id: r.id, name: r.name, description: r.description, owner: r.owner, members: Number(r.members), joined: r.joined, banned: r.banned } });
  }));

  socket.on('group-join', auth(async (d, cb) => {
    if (limited('gj:' + socket.uid, 10, 60 * 1000)) return cb({ ok: false, error: 'آهسته‌تر' });
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    const code = String(d.code || '').trim().toLowerCase().replace(/^.*\/join\//, '');
    const g = (await q("SELECT id FROM channels WHERE invite=$1 AND kind='group'", [code])).rows[0];
    if (!g) return cb({ ok: false, error: 'این لینک معتبر نیست یا عوض شده' });
    if ((await q('SELECT 1 FROM channel_bans WHERE channel_id=$1 AND user_id=$2', [g.id, socket.uid])).rows.length) return cb({ ok: false, error: 'از این گروه حذف شدی و نمی‌تونی دوباره عضو بشی' });
    const cnt = Number((await q('SELECT COUNT(*) AS n FROM channel_members WHERE channel_id=$1', [g.id])).rows[0].n);
    if (cnt >= 500) return cb({ ok: false, error: 'ظرفیت گروه پر است' });
    await q(
      `INSERT INTO channel_members(channel_id, user_id, last_id)
       SELECT $1::int, $2::int, COALESCE(MAX(id),0) FROM posts WHERE channel_id=$1::int ON CONFLICT DO NOTHING`, [g.id, socket.uid]
    );
    io.in('u:' + socket.uid).socketsJoin('c:' + g.id);
    cb({ ok: true, channel: await chById(g.id) });
  }));

  socket.on('group-members', auth(async (d, cb) => {
    const cid = Number(d.id);
    const ch = await chAccess(cid, socket.uid);
    if (!ch || !ch.member || (ch.kind !== 'group' && !ch.isOwner)) return cb({ ok: false, error: 'اجازه نداری' });
    const r = await q(
      `SELECT u.username, u.display_name, u.avatar, u.verified, m.role, (u.id=c.owner_id) AS is_owner
       FROM channel_members m JOIN users u ON u.id=m.user_id JOIN channels c ON c.id=m.channel_id
       WHERE m.channel_id=$1 ORDER BY (u.id=c.owner_id) DESC, (m.role='admin') DESC, u.username LIMIT 300`, [cid]
    );
    cb({
      ok: true, me: ch.isOwner ? 'owner' : ch.role || 'member',
      list: r.rows.map((x) => ({ username: x.username, name: x.display_name || '', avatar: x.avatar || '', verified: !!x.verified, role: x.is_owner ? 'owner' : x.role, online: !!online[x.username] })),
    });
  }));

  // مالک: مدیر کردن یا برداشتن مدیر
  socket.on('group-admin', auth(async (d, cb) => {
    const cid = Number(d.id);
    const ch = await chAccess(cid, socket.uid);
    if (!ch || ch.kind !== 'group' || !ch.isOwner) return cb({ ok: false, error: 'فقط مالک می‌تونه مدیر تعیین کنه' });
    const t = (await q('SELECT u.id FROM users u JOIN channel_members m ON m.user_id=u.id WHERE u.username=$1 AND m.channel_id=$2', [String(d.username || ''), cid])).rows[0];
    if (!t || t.id === socket.uid) return cb({ ok: false, error: 'کاربر عضو گروه نیست' });
    await q('UPDATE channel_members SET role=$3 WHERE channel_id=$1 AND user_id=$2', [cid, t.id, d.on === false ? 'member' : 'admin']);
    io.to('u:' + t.id).emit('group-role', { id: cid, role: d.on === false ? 'member' : 'admin' });
    cb({ ok: true });
  }));

  // مالک و مدیرها: حذف عضو (مدیر فقط عضو عادی رو می‌تونه حذف کنه)
  socket.on('group-kick', auth(async (d, cb) => {
    const cid = Number(d.id);
    const ch = await chAccess(cid, socket.uid);
    if (!ch || !(ch.isOwner || (ch.kind === 'group' && ch.isAdmin))) return cb({ ok: false, error: 'اجازه نداری' });
    const t = (await q(
      'SELECT u.id, m.role, (u.id=c.owner_id) AS is_owner FROM users u JOIN channel_members m ON m.user_id=u.id JOIN channels c ON c.id=m.channel_id WHERE u.username=$1 AND m.channel_id=$2',
      [String(d.username || ''), cid]
    )).rows[0];
    if (!t || t.id === socket.uid) return cb({ ok: false, error: 'کاربر عضو گروه نیست' });
    if (t.is_owner) return cb({ ok: false, error: 'مالک رو نمیشه حذف کرد' });
    if (t.role === 'admin' && !ch.isOwner) return cb({ ok: false, error: 'مدیر رو فقط مالک می‌تونه حذف کنه' });
    await q('DELETE FROM channel_members WHERE channel_id=$1 AND user_id=$2', [cid, t.id]);
    await q('INSERT INTO channel_bans(channel_id, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING', [cid, t.id]);
    io.in('u:' + t.id).socketsLeave('c:' + cid);
    io.to('u:' + t.id).emit('kicked', { id: cid });
    cb({ ok: true });
  }));

  // ================= بخش مدیریت =================
  const adminRow = (u) => ({
    username: u.username,
    loginBlocked: !!banInfo(u),
    created: new Date(u.created_at).getTime(),
    online: !!online[u.username],
    admin: isAdminRow(u),
    verified: !!u.verified,
    coins: Number(u.coins || 0),
    name: u.display_name || '',
    avatar: u.avatar || '',
    susp: suspOf(u),
  });
  const log = (action, targetId, detail) =>
    q('INSERT INTO admin_log(admin_id, target_id, action, detail) VALUES ($1,$2,$3,$4)', [socket.uid, targetId, action, detail || null]).catch(() => {});

  // ===== گیفت: ساخت هدیه برای یه کاربر (اگه از کسی دیگه باشه، یه پیام قشنگ هم تو چتشون میاد) =====
  async function giveGift(fromU, toU, gift) {
    const serial = Number((await q('SELECT COALESCE(MAX(serial),0)+1 AS n FROM user_gifts WHERE gift=$1', [gift.id])).rows[0].n);
    const g = (await q('INSERT INTO user_gifts(owner_id,gift,from_id,serial) VALUES ($1,$2,$3,$4) RETURNING id', [toU.id, gift.id, fromU.id, serial])).rows[0];
    if (toU.id !== fromU.id) {
      const text = '🎁 ' + (fromU.display_name || fromU.username) + ' یه هدیه فرستاد: ' + gift.name;
      const stk = 'gift:' + gift.id + ':' + serial;
      const ins = (await q('INSERT INTO messages(from_id,to_id,text,sticker) VALUES ($1,$2,$3,$4) RETURNING id, created_at', [fromU.id, toU.id, text, stk])).rows[0];
      const [m] = await decorate('m', [{ id: ins.id, from: fromU.username, fv: !!fromU.verified, to: toU.username, text, media: null, mk: null, sticker: stk, rt: null, created_at: ins.created_at }], fromU.id);
      io.to('u:' + toU.id).to('u:' + fromU.id).emit('message', m);
      io.to('u:' + toU.id).emit('gift-received', { id: Number(g.id), gift: gift.id, serial, from: fromU.username });
    }
    return { id: Number(g.id), serial };
  }

  socket.on('gifts-catalog', auth(async (d, cb) => {
    const me = (await q('SELECT coins FROM users WHERE id=$1', [socket.uid])).rows[0];
    cb({ ok: true, gifts: GIFTS, coins: Number(me.coins) });
  }));

  socket.on('gift-send', auth(async (d, cb) => {
    if (limited('gf:' + socket.uid, 12, 60 * 1000)) return cb({ ok: false, error: 'آهسته‌تر 🙂' });
    const gift = GIFTS.find((g) => g.id === String(d.gift || ''));
    if (!gift) return cb({ ok: false, error: 'گیفت پیدا نشد' });
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (!me || suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    let to = me;
    const toName = String(d.to || '').trim();
    if (toName && toName !== me.username) {
      to = (await q('SELECT * FROM users WHERE username=$1', [toName])).rows[0];
      if (!to) return cb({ ok: false, error: 'کاربر پیدا نشد' });
      const bl = (await q('SELECT 1 FROM blocks WHERE (blocker=$1 AND blocked=$2) OR (blocker=$2 AND blocked=$1)', [me.id, to.id])).rows;
      if (bl.length) return cb({ ok: false, error: 'نمی‌تونی برای این کاربر گیفت بفرستی' });
    }
    const upd = (await q('UPDATE users SET coins=coins-$2 WHERE id=$1 AND coins>=$2 RETURNING *', [me.id, gift.price])).rows[0];
    if (!upd) return cb({ ok: false, error: 'سکه‌ات کافی نیست 🪙' });
    try { await giveGift(upd, to, gift); }
    catch (e) { await q('UPDATE users SET coins=coins+$2 WHERE id=$1', [me.id, gift.price]); throw e; }
    io.to('u:' + me.id).emit('my-info', meInfo(upd));
    cb({ ok: true, coins: Number(upd.coins) });
  }));

  socket.on('my-gifts', auth(async (d, cb) => {
    const t = (await q('SELECT id FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    const own = t.id === socket.uid;
    const r = await q(
      `SELECT g.id, g.gift, g.serial, g.shown, g.created_at, f.username AS "from"
       FROM user_gifts g LEFT JOIN users f ON f.id=g.from_id
       WHERE g.owner_id=$1 ${own ? '' : 'AND g.shown'} ORDER BY g.id DESC LIMIT 60`, [t.id]
    );
    cb({ ok: true, list: r.rows.map((x) => ({ id: Number(x.id), gift: x.gift, serial: x.serial, shown: x.shown, from: x.from || '', time: new Date(x.created_at).getTime() })) });
  }));

  socket.on('gift-toggle', auth(async (d, cb) => {
    await q('UPDATE user_gifts SET shown=$3 WHERE id=$1 AND owner_id=$2', [Number(d.id), socket.uid, d.shown === true]);
    cb({ ok: true });
  }));

  // ===== مدیر: سکه، گیفت رایگان، حذف کامل اکانت =====
  socket.on('admin-coins', adminOnly(async (d, cb) => {
    const t = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    const n = Math.trunc(Number(d.amount));
    if (!Number.isFinite(n) || Math.abs(n) > 100000000) return cb({ ok: false, error: 'عدد معتبر نیست' });
    const u = (await q(d.mode === 'set' ? 'UPDATE users SET coins=GREATEST(0,$2) WHERE id=$1 RETURNING *' : 'UPDATE users SET coins=GREATEST(0,coins+$2) WHERE id=$1 RETURNING *', [t.id, n])).rows[0];
    io.to('u:' + u.id).emit('my-info', meInfo(u));
    await log('coins', t.id, (d.mode === 'set' ? '=' : '+') + n);
    cb({ ok: true, coins: Number(u.coins), user: adminRow(u) });
  }));

  socket.on('admin-gift', adminOnly(async (d, cb) => {
    const gift = GIFTS.find((g) => g.id === String(d.gift || ''));
    if (!gift) return cb({ ok: false, error: 'گیفت پیدا نشد' });
    const t = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    await giveGift(me, t, gift);
    await log('gift', t.id, gift.id);
    cb({ ok: true });
  }));

  socket.on('admin-delete-user', adminOnly(async (d, cb) => {
    const t = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    if (isAdminRow(t) || t.id === socket.uid) return cb({ ok: false, error: 'حساب مدیر حذف نمیشه' });
    if (d.confirm !== t.username) return cb({ ok: false, error: 'تایید اشتباهه' });
    await q('DELETE FROM reads WHERE peer=$1', [t.id]);
    await q('DELETE FROM users WHERE id=$1', [t.id]);
    await q("DELETE FROM reactions WHERE scope='m' AND msg_id NOT IN (SELECT id FROM messages)");
    await q("DELETE FROM reactions WHERE scope='p' AND msg_id NOT IN (SELECT id FROM posts)");
    io.to('u:' + t.id).emit('account-deleted', {});
    try { io.in('u:' + t.id).disconnectSockets(true); } catch (e) {}
    delete online[t.username];
    await log('delete-user', null, t.username);
    cb({ ok: true });
  }));

  // ===== بکاپ: یه لینک کوتاه‌مدت برای دانلود دیتابیس و فایل‌ها =====
  socket.on('admin-backup-link', adminOnly(async (d, cb) => {
    const tok = crypto.randomBytes(16).toString('hex');
    dlTokens.set(tok, Date.now() + 3 * 60 * 1000);
    cb({ ok: true, db: '/admin/dl/db/' + tok, media: '/admin/dl/media/' + tok });
  }));

  socket.on('admin-stats', adminOnly(async (d, cb) => {
    const r = (await q(
      `SELECT (SELECT COUNT(*) FROM users) AS total,
              (SELECT COUNT(*) FROM users WHERE suspended_forever OR suspended_until > now()) AS suspended,
              (SELECT COUNT(*) FROM reports WHERE status='open') AS reports`
    )).rows[0];
    cb({ ok: true, total: Number(r.total), suspended: Number(r.suspended), reports: Number(r.reports), online: Object.keys(online).length });
  }));

  socket.on('admin-users', adminOnly(async (d, cb) => {
    const text = String(d.q || '').trim().slice(0, 40);
    const onlySusp = d.filter === 'suspended';
    const offset = Math.max(0, Math.min(Number(d.offset) || 0, 100000));
    const like = '%' + likeEsc(text) + '%';
    const r = await q(
      `SELECT * FROM users
       WHERE ($1 = '' OR username ILIKE $2)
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
    const block = d.block === true;
    const u = (await q(
      `UPDATE users SET login_blocked=$5::boolean, suspended_forever=$2::boolean,
         suspended_until = CASE WHEN $2::boolean THEN NULL ELSE now() + make_interval(mins => $3::int) END,
         suspend_reason = $4
       WHERE id=$1 RETURNING *`,
      [t.id, forever, forever ? 0 : minutes, reason, block]
    )).rows[0];
    await log(block ? 'ban' : 'suspend', t.id, forever ? 'forever: ' + reason : minutes + ' min: ' + reason);
    announce(u);
    io.to('u:' + u.id).emit('my-status', { susp: suspOf(u) });
    if (block) {
      const bn = banInfo(u);
      io.to('u:' + u.id).emit('banned', { ban: bn, text: banText(bn) });
      setTimeout(() => { try { io.in('u:' + u.id).disconnectSockets(true); } catch (e) {} }, 300);
    }
    cb({ ok: true, user: adminRow(u) });
  }));

  socket.on('admin-unsuspend', adminOnly(async (d, cb) => {
    const u = (await q(
      `UPDATE users SET login_blocked=FALSE, suspended_forever=FALSE, suspended_until=NULL, suspend_reason=NULL WHERE username=$1 RETURNING *`,
      [String(d.username || '')]
    )).rows[0];
    if (!u) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    await log('unsuspend', u.id);
    announce(u);
    io.to('u:' + u.id).emit('my-status', { susp: null });
    cb({ ok: true, user: adminRow(u) });
  }));


  // ================= پروفایل =================
  socket.on('profile-get', auth(async (d, cb) => {
    const u = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!u) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    const bl = (await q('SELECT blocker FROM blocks WHERE (blocker=$1 AND blocked=$2) OR (blocker=$2 AND blocked=$1)', [socket.uid, u.id])).rows;
    const gf = (await q('SELECT COUNT(*) AS n FROM user_gifts WHERE owner_id=$1 AND shown', [u.id])).rows[0];
    cb({ ok: true, profile: { ...userInfo(u), bio: u.bio || '', created: new Date(u.created_at).getTime(), me: u.id === socket.uid, blockedByMe: bl.some((x) => x.blocker === socket.uid), admin: isAdminRow(u), giftCount: Number(gf.n) } });
  }));

  socket.on('profile-update', auth(async (d, cb) => {
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    const name = String(d.name || '').trim().replace(/\s+/g, ' ').slice(0, 30);
    const bio = String(d.bio || '').trim().slice(0, 100);
    let avatar = me.avatar || null;
    if (d.avatar === '') avatar = null;
    else if (d.avatar) {
      const m = checkMedia(d.avatar);
      if (!m || m.kind !== 'image') return cb({ ok: false, error: 'عکس پروفایل معتبر نیست' });
      avatar = m.name;
    }
    let emoji = me.status_emoji || null;
    const premium = !!me.verified || isAdminRow(me);
    if (d.emoji !== undefined) {
      if (d.emoji === '') emoji = null;
      else if (premium && STATUS_EMOJIS.includes(String(d.emoji))) emoji = String(d.emoji);
      else return cb({ ok: false, error: 'علامت ویژه فقط برای پرمیوم‌هاست' });
    }
    const u = (await q('UPDATE users SET display_name=$2, bio=$3, avatar=$4, status_emoji=$5 WHERE id=$1 RETURNING *', [socket.uid, name || null, bio || null, avatar, emoji])).rows[0];
    announce(u);
    cb({ ok: true, me: meInfo(u) });
  }));

  socket.on('change-password', auth(async (d, cb) => {
    if (limited('pw:' + socket.uid, 5, 10 * 60 * 1000)) return cb({ ok: false, error: 'تلاش زیاد. بعداً امتحان کن' });
    const u = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    const a = Buffer.from(await hashPw(String(d.old || ''), u.salt)), b = Buffer.from(u.hash);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return cb({ ok: false, error: 'رمز فعلی اشتباهه' });
    const np = String(d.new || '');
    if (np.length < 4 || np.length > 100) return cb({ ok: false, error: 'رمز جدید باید حداقل ۴ حرف باشد' });
    if (isAdminRow(u)) return cb({ ok: false, error: 'رمز مدیر رو از Railway (ADMIN_PASSWORD) عوض کن' });
    const salt = crypto.randomBytes(16).toString('hex');
    await q('UPDATE users SET salt=$2, hash=$3 WHERE id=$1', [u.id, salt, await hashPw(np, salt)]);
    cb({ ok: true });
  }));

  // ================= مسدود کردن =================
  socket.on('block', auth(async (d, cb) => {
    const t = (await q('SELECT id, username FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t || t.id === socket.uid) return cb({ ok: false });
    if (d.on !== false && isAdminRow(t)) return cb({ ok: false, error: 'مدیر رو نمیشه مسدود کرد' });
    if (d.on === false) await q('DELETE FROM blocks WHERE blocker=$1 AND blocked=$2', [socket.uid, t.id]);
    else await q('INSERT INTO blocks(blocker, blocked) VALUES ($1,$2) ON CONFLICT DO NOTHING', [socket.uid, t.id]);
    cb({ ok: true, blocked: d.on !== false });
  }));

  // ================= گزارش =================
  socket.on('report', auth(async (d, cb) => {
    if (limited('rp:' + socket.uid, 10, 60 * 60 * 1000)) return cb({ ok: false, error: 'تعداد گزارش‌ها زیاد شد. بعداً امتحان کن' });
    const reason = String(d.reason || '').trim().slice(0, 300);
    let kind, tu = null, tc = null, tname, snap = [];
    if (d.kind === 'channel') {
      const c = (await q('SELECT c.id, c.name, c.owner_id FROM channels c WHERE c.id=$1', [Number(d.id)])).rows[0];
      if (!c) return cb({ ok: false, error: 'کانال پیدا نشد' });
      if (c.owner_id === socket.uid) return cb({ ok: false });
      kind = 'channel'; tc = c.id; tu = c.owner_id; tname = c.name;
      snap = (await q('SELECT text, media_kind, created_at FROM posts WHERE channel_id=$1 ORDER BY id DESC LIMIT 10', [c.id])).rows
        .map((x) => ({ from: 'کانال', text: x.text || labelOf(x), time: new Date(x.created_at).getTime() })).reverse();
    } else {
      const t = (await q('SELECT id, username FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
      if (!t || t.id === socket.uid) return cb({ ok: false, error: 'کاربر پیدا نشد' });
      if (isAdminRow(t)) return cb({ ok: false, error: 'نمی‌تونی مدیر رو گزارش کنی' });
      kind = 'user'; tu = t.id; tname = t.username;
      snap = (await q(
        `SELECT f.username AS "from", m.text, m.media_kind, m.sticker, m.created_at FROM messages m JOIN users f ON f.id=m.from_id
         WHERE (m.from_id=$1 AND m.to_id=$2) OR (m.from_id=$2 AND m.to_id=$1) ORDER BY m.id DESC LIMIT 15`, [socket.uid, t.id]
      )).rows.map((x) => ({ from: x.from, text: String(x.text || '').slice(0, 300) || labelOf(x), time: new Date(x.created_at).getTime() })).reverse();
    }
    const dup = (await q(
      `SELECT id FROM reports WHERE reporter_id=$1 AND kind=$2 AND status='open' AND COALESCE(target_channel,0)=COALESCE($3::int,0) AND target_user=$4`,
      [socket.uid, kind, tc, tu]
    )).rows[0];
    if (dup) await q('UPDATE reports SET reason=$2, snapshot=$3::jsonb, created_at=now() WHERE id=$1', [dup.id, reason, JSON.stringify(snap)]);
    else await q('INSERT INTO reports(reporter_id, kind, target_user, target_channel, target_name, reason, snapshot) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)', [socket.uid, kind, tu, tc, tname, reason, JSON.stringify(snap)]);
    io.to('admins').emit('new-report', {});
    cb({ ok: true });
  }));

  // ================= استوری =================
  socket.on('story-add', auth(async (d, cb) => {
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    const m = checkMedia(d.media);
    if (!m || m.kind === 'audio') return cb({ ok: false, error: 'فایل پیدا نشد، دوباره بفرست' });
    if (!socket.admin && limited('st:' + socket.uid, 10, 24 * 60 * 60 * 1000)) return cb({ ok: false, error: 'امروز دیگه نمی‌تونی استوری بذاری' });
    await q('INSERT INTO stories(user_id, media, kind, caption) VALUES ($1,$2,$3,$4)', [socket.uid, m.name, m.kind, String(d.caption || '').trim().slice(0, 150)]);
    io.emit('stories-updated', {});
    cb({ ok: true });
  }));

  socket.on('stories', auth(async (d, cb) => {
    const r = await q(
      `SELECT s.id, s.media, s.kind, s.caption, s.created_at, u.username, u.verified, u.display_name, u.avatar
       FROM stories s JOIN users u ON u.id=s.user_id
       WHERE s.created_at > now() - interval '24 hours'
         AND NOT (u.suspended_forever OR COALESCE(u.suspended_until > now(), FALSE))
         AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker=$1 AND b.blocked=s.user_id) OR (b.blocker=s.user_id AND b.blocked=$1))
         AND (s.user_id=$1 OR lower(u.username)=lower($2) OR EXISTS (
               SELECT 1 FROM messages m WHERE m.to_id IS NOT NULL AND ((m.from_id=$1 AND m.to_id=s.user_id) OR (m.from_id=s.user_id AND m.to_id=$1))))
       ORDER BY s.id`,
      [socket.uid, ADMIN_USERNAME || '\u0000']
    );
    const by = {};
    for (const x of r.rows) {
      const g = by[x.username] || (by[x.username] = { username: x.username, verified: !!x.verified, name: x.display_name || '', avatar: x.avatar || '', admin: !!ADMIN_USERNAME && x.username.toLowerCase() === ADMIN_USERNAME.toLowerCase(), items: [] });
      g.items.push({ id: Number(x.id), media: x.media, kind: x.kind, caption: x.caption, time: new Date(x.created_at).getTime() });
    }
    const list = Object.values(by).sort((a, b) => (b.admin - a.admin) || (b.username === socket.user) - (a.username === socket.user));
    cb({ ok: true, list });
  }));

  socket.on('story-delete', auth(async (d, cb) => {
    const r = await q('DELETE FROM stories WHERE id=$1 AND ($2::boolean OR user_id=$3) RETURNING media', [Number(d.id), !!socket.admin, socket.uid]);
    if (!r.rows.length) return cb({ ok: false });
    fs.promises.unlink(path.join(UPLOAD_DIR, r.rows[0].media)).catch(() => {});
    io.emit('stories-updated', {});
    cb({ ok: true });
  }));

  // ================= مدیریت پیشرفته =================
  socket.on('admin-reports', adminOnly(async (d, cb) => {
    const done = d.status === 'done';
    const r = await q(
      `SELECT r.*, rp.username AS reporter,
         (SELECT COUNT(*) FROM reports x WHERE x.kind=r.kind AND COALESCE(x.target_channel,0)=COALESCE(r.target_channel,0) AND x.target_user IS NOT DISTINCT FROM r.target_user) AS total,
         tu.username AS tuser
       FROM reports r JOIN users rp ON rp.id=r.reporter_id LEFT JOIN users tu ON tu.id=r.target_user
       WHERE (r.status='open') <> $1::boolean ORDER BY r.id DESC LIMIT 40`, [done]
    );
    cb({
      ok: true,
      list: r.rows.map((x) => ({
        id: Number(x.id), kind: x.kind, target: x.target_name, owner: x.kind === 'channel' ? x.tuser : null, channelId: x.target_channel,
        reporter: x.reporter, reason: x.reason, snapshot: x.snapshot, status: x.status, total: Number(x.total), time: new Date(x.created_at).getTime(),
      })),
    });
  }));

  socket.on('admin-report-resolve', adminOnly(async (d, cb) => {
    const rp = (await q('SELECT * FROM reports WHERE id=$1', [Number(d.id)])).rows[0];
    if (!rp) return cb({ ok: false, error: 'گزارش پیدا نشد' });
    const action = d.action === 'ban' ? 'ban' : 'dismiss';
    if (action === 'ban') {
      if (rp.kind === 'channel' && rp.target_channel) {
        const dl = await q('DELETE FROM channels WHERE id=$1 RETURNING id', [rp.target_channel]);
        if (dl.rows.length) { io.to('c:' + rp.target_channel).emit('channel-removed', { id: rp.target_channel }); io.in('c:' + rp.target_channel).socketsLeave('c:' + rp.target_channel); }
      }
      if (rp.target_user && !(d.keepUser === true && rp.kind === 'channel')) {
        const t = (await q('SELECT * FROM users WHERE id=$1', [rp.target_user])).rows[0];
        if (t && !isAdminRow(t)) {
          const u = (await q(`UPDATE users SET suspended_forever=TRUE, suspended_until=NULL, suspend_reason=$2 WHERE id=$1 RETURNING *`, [t.id, 'بن شده بعد از گزارش'])).rows[0];
          announce(u); io.to('u:' + u.id).emit('my-status', { susp: suspOf(u) });
        }
      }
    }
    if (action === 'ban' && rp.target_user) await q("UPDATE reports SET status='banned' WHERE status='open' AND target_user=$1", [rp.target_user]);
    await q(
      `UPDATE reports SET status=$2 WHERE status='open' AND kind=$1 AND target_user IS NOT DISTINCT FROM $3::int AND COALESCE(target_channel,0)=COALESCE($4::int,0)`,
      [rp.kind, action === 'ban' ? 'banned' : 'dismissed', rp.target_user, rp.target_channel]
    );
    await log('report-' + action, rp.target_user, rp.target_name);
    cb({ ok: true });
  }));

  socket.on('admin-user-detail', adminOnly(async (d, cb) => {
    const u = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!u) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    const st = (await q(
      `SELECT (SELECT COUNT(*) FROM messages WHERE from_id=$1) AS msgs, (SELECT COUNT(*) FROM stories WHERE user_id=$1) AS stories,
              (SELECT COUNT(*) FROM reports WHERE target_user=$1) AS reports, (SELECT COUNT(*) FROM blocks WHERE blocked=$1) AS blocked_by`, [u.id]
    )).rows[0];
    const chs = (await q('SELECT id, name, verified FROM channels WHERE owner_id=$1 ORDER BY id', [u.id])).rows;
    const rps = (await q(
      `SELECT r.reason, r.status, r.created_at, rp.username AS reporter FROM reports r JOIN users rp ON rp.id=r.reporter_id WHERE r.target_user=$1 ORDER BY r.id DESC LIMIT 10`, [u.id]
    )).rows;
    cb({
      ok: true, user: { ...adminRow(u), bio: u.bio || '' },
      stats: { msgs: Number(st.msgs), stories: Number(st.stories), reports: Number(st.reports), blockedBy: Number(st.blocked_by) },
      channels: chs.map((c) => ({ id: c.id, name: c.name, verified: !!c.verified })),
      reports: rps.map((x) => ({ reason: x.reason, status: x.status, reporter: x.reporter, time: new Date(x.created_at).getTime() })),
    });
  }));

  socket.on('admin-verify', adminOnly(async (d, cb) => {
    const on = d.on !== false;
    if (d.kind === 'channel') {
      const c = (await q('UPDATE channels SET verified=$2 WHERE id=$1 RETURNING id', [Number(d.id), on])).rows[0];
      if (!c) return cb({ ok: false, error: 'کانال پیدا نشد' });
      io.to('c:' + c.id).emit('channel-updated', { id: c.id, verified: on });
      await log('verify-channel', null, c.id + ':' + on);
      return cb({ ok: true, verified: on });
    }
    const t = (await q('SELECT * FROM users WHERE username=$1', [String(d.username || '')])).rows[0];
    if (!t) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    if (isAdminRow(t) && !on) return cb({ ok: false, error: 'تیک مدیر برداشته نمیشه' });
    const u = (await q('UPDATE users SET verified=$2, status_emoji = CASE WHEN $2 THEN status_emoji ELSE NULL END WHERE id=$1 RETURNING *', [t.id, on])).rows[0];
    announce(u);
    io.to('u:' + u.id).emit('my-info', meInfo(u));
    await log('verify-user', t.id, String(on));
    cb({ ok: true, verified: on, user: adminRow(u) });
  }));

  socket.on('admin-broadcast', adminOnly(async (d, cb) => {
    const text = String(d.text || '').trim().slice(0, 1000);
    if (!text) return cb({ ok: false, error: 'متن رو بنویس' });
    if (limited('bc:' + socket.uid, 5, 60 * 60 * 1000)) return cb({ ok: false, error: 'تعداد پیام همگانی زیاد شد' });
    const r = await q(
      `INSERT INTO messages(from_id,to_id,text) SELECT $1::int, id, $2::text FROM users WHERE id<>$1::int AND NOT (suspended_forever OR COALESCE(suspended_until > now(), FALSE)) RETURNING id, to_id, created_at`,
      [socket.uid, text]
    );
    for (const x of r.rows) {
      io.to('u:' + x.to_id).emit('message', { id: Number(x.id), from: socket.user, fv: true, to: '', text, media: null, mk: null, sticker: null, reply: null, rx: [], time: new Date(x.created_at).getTime() });
    }
    await log('broadcast', null, text.slice(0, 100));
    cb({ ok: true, count: r.rows.length });
  }));


  // ================= وایس گروهی (همه‌ی اعضا می‌تونن وارد بشن، صحبت کنن و میکروفونشون رو قطع/وصل کنن) =================
  // صدا مستقیم بین گوشی‌ها (WebRTC) رد میشه؛ سرور فقط هماهنگ می‌کنه.
  const voiceOf = () => { for (const [k, v] of voices) if (v.peers.has(socket.id)) return k; return null; };
  const voiceBroadcast = (key) => {
    const v = voices.get(key);
    io.to(key).emit('voice-state', { key, live: !!v, count: v ? v.peers.size : 0, names: v ? [...v.peers.values()].map((p) => p.name).slice(0, 6) : [] });
  };
  function voiceLeaveAll() {
    const k = voiceOf(); if (!k) return;
    const v = voices.get(k); v.peers.delete(socket.id);
    for (const id of v.peers.keys()) io.to(id).emit('voice-peer-leave', { key: k, peer: socket.id });
    if (!v.peers.size) voices.delete(k);
    voiceBroadcast(k);
  }

  // وقتی وایس گروه شروع شد به اعضا خبر بده (حتی اگه برنامه‌شون بسته باشه)
  async function voiceNotify(key, me) {
    if (Date.now() - (vsLast.get(key) || 0) < 2 * 60 * 1000) return;
    vsLast.set(key, Date.now());
    let title = 'گروه همگانی', ids = [];
    if (key !== 'all') {
      const cid = Number(key.slice(2));
      const ch = (await q('SELECT name FROM channels WHERE id=$1', [cid])).rows[0];
      if (!ch) return;
      title = ch.name;
      ids = (await q('SELECT u.id, u.username FROM channel_members m JOIN users u ON u.id=m.user_id WHERE m.channel_id=$1 AND u.id<>$2 LIMIT 300', [cid, me.id])).rows;
    }
    const by = me.display_name || me.username;
    socket.to(key).emit('voice-started', { key, title, by });
    if (!FCM) return;
    for (const x of ids) {
      if (online[x.username] || bgc[x.username]) continue;
      pushTo(x.id, { type: 'voice', key, title, by }).catch(() => {});
    }
  }

  socket.on('voice-join', auth(async (d, cb) => {
    const key = String(d.key || '');
    if (!(key === 'all' ? GROUP_MODE !== 'off' : /^c:\d+$/.test(key))) return cb({ ok: false });
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    if (!socket.rooms.has(key)) return cb({ ok: false, error: key === 'all' ? 'گروه فعال نیست' : 'اول عضو کانال شو' });
    let v = voices.get(key);
    if (v && v.peers.has(socket.id)) return cb({ ok: false });
    if (v && v.peers.size >= VOICE_MAX) return cb({ ok: false, error: 'ظرفیت وایس پر است (' + VOICE_MAX + ' نفر)' });
    const host = await canHost(key);
    if (!v && !host) return cb({ ok: false, error: 'فقط مدیر می‌تونه وایس رو شروع کنه؛ وقتی شروع شد می‌تونی بپیوندی' });
    if (voiceOf()) voiceLeaveAll();
    const fresh = !v;
    if (!v) { v = { peers: new Map(), started: Date.now() }; voices.set(key, v); }
    const others = [...v.peers.entries()].map(([id, p]) => ({ id, name: p.name, muted: p.muted, video: !!p.video }));
    v.peers.set(socket.id, { name: socket.user, muted: false });
    for (const o of others) io.to(o.id).emit('voice-peer-join', { key, peer: socket.id, name: socket.user });
    voiceBroadcast(key);
    if (fresh) voiceNotify(key, me).catch(() => {});
    cb({ ok: true, iceServers: ICE_SERVERS, peers: others, max: VOICE_MAX, host });
  }));

  // فقط مدیر می‌تونه وایس رو شروع کنه؛ ویدیو زنده رو هر عضوِ توی وایس می‌تونه بذاره
  async function canHost(key) {
    if (key === 'all') return !!socket.admin;
    const ch = await chAccess(Number(key.slice(2)), socket.uid);
    return !!(ch && (ch.isOwner || (ch.kind === 'group' && ch.isAdmin)));
  }
  socket.on('voice-can-host', auth(async (d, cb) => cb({ ok: true, host: await canHost(String(d.key || '')) })));
  socket.on('voice-video', auth(async (d, cb) => {
    const k = voiceOf(); if (!k) return cb({ ok: false });
    const v = voices.get(k); const on = d.on === true;
    if (on && [...v.peers.values()].filter((p) => p.video).length >= MAX_LIVE_VIDEO && !v.peers.get(socket.id).video) return cb({ ok: false, error: 'حداکثر ' + MAX_LIVE_VIDEO + ' نفر هم‌زمان می‌تونن تصویر زنده بذارن' });
    v.peers.get(socket.id).video = on;
    for (const id of v.peers.keys()) if (id !== socket.id) io.to(id).emit('voice-peer-video', { key: k, peer: socket.id, name: socket.user, on });
    cb({ ok: true });
  }));
  socket.on('voice-leave', auth(async (d, cb) => { voiceLeaveAll(); cb({ ok: true }); }));

  socket.on('voice-mute', auth(async (d, cb) => {
    const k = voiceOf(); if (!k) return cb({ ok: false });
    const v = voices.get(k); v.peers.get(socket.id).muted = d.muted === true;
    for (const id of v.peers.keys()) if (id !== socket.id) io.to(id).emit('voice-peer-state', { key: k, peer: socket.id, muted: d.muted === true });
    cb({ ok: true });
  }));

  socket.on('voice-status', auth(async (d, cb) => {
    const key = String(d.key || ''); const v = voices.get(key);
    cb({ ok: true, live: !!v, count: v ? v.peers.size : 0, names: v ? [...v.peers.values()].map((p) => p.name).slice(0, 6) : [] });
  }));

  // رد و بدل کردن پیام‌های اتصال (offer / answer / candidate) فقط بین دو نفری که توی یک وایس هستن
  socket.on('voice-signal', auth(async (d, cb) => {
    const key = voiceOf(); const v = key && voices.get(key);
    const to = String(d.to || '');
    if (!v || to === socket.id || !v.peers.has(to)) return cb({ ok: false });
    const data = d.data;
    if (!data || JSON.stringify(data).length > 12000) return cb({ ok: false });
    io.to(to).emit('voice-signal', { from: socket.id, key, data });
    cb({ ok: true });
  }));

  // ================= تماس صوتی توی پیوی =================
  const fmtDur = (sec) => String(Math.floor(sec / 60)).padStart(2, '0') + ':' + String(sec % 60).padStart(2, '0');
  async function callEnd(c, reason) {
    if (!calls.has(c.id)) return;
    calls.delete(c.id); clearTimeout(c.timer);
    if (inCall.get(c.from) === c.id) inCall.delete(c.from);
    if (inCall.get(c.to) === c.id) inCall.delete(c.to);
    io.to('u:' + c.from).to('u:' + c.to).emit('call-ended', { id: c.id, reason });
    if (c.pushed && c.state === 'ring') pushTo(c.to, { type: 'call-end', id: String(c.id) }).catch(() => {});
    try {
      let text;
      if (c.state === 'live') text = '📞 تماس صوتی • ' + fmtDur(Math.max(1, Math.round((Date.now() - c.t0) / 1000)));
      else if (reason === 'rejected') text = '📞 تماس رد شد';
      else text = '📞 تماس بی‌پاسخ';
      const ins = (await q('INSERT INTO messages(from_id,to_id,text) VALUES ($1,$2,$3) RETURNING id, created_at', [c.from, c.to, text])).rows[0];
      const fu = (await q('SELECT * FROM users WHERE id=$1', [c.from])).rows[0];
      const tu = (await q('SELECT username FROM users WHERE id=$1', [c.to])).rows[0];
      if (fu && tu) {
        const [m] = await decorate('m', [{ id: ins.id, from: fu.username, fv: !!fu.verified, to: tu.username, text, media: null, mk: null, sticker: null, rt: null, created_at: ins.created_at }], c.from);
        io.to('u:' + c.from).to('u:' + c.to).emit('message', m);
      }
    } catch (e) { console.error(e); }
  }
  const callOfSocket = () => { for (const c of calls.values()) if (c.fromSock === socket.id || c.toSock === socket.id) return c; return null; };

  socket.on('call-start', auth(async (d, cb) => {
    if (limited('call:' + socket.uid, 8, 60 * 1000)) return cb({ ok: false, error: 'آهسته‌تر 🙂' });
    const me = (await q('SELECT * FROM users WHERE id=$1', [socket.uid])).rows[0];
    if (!me || suspOf(me)) return cb({ ok: false, error: 'حساب شما تعلیق است' });
    const t = (await q('SELECT * FROM users WHERE username=$1', [String(d.to || '')])).rows[0];
    if (!t || t.id === me.id) return cb({ ok: false, error: 'کاربر پیدا نشد' });
    const bl = (await q('SELECT blocker FROM blocks WHERE (blocker=$1 AND blocked=$2) OR (blocker=$2 AND blocked=$1)', [me.id, t.id])).rows;
    if (bl.some((x) => x.blocker === me.id)) return cb({ ok: false, error: 'این کاربر رو مسدود کردی' });
    if (bl.length) return cb({ ok: false, error: 'نمی‌تونی به این کاربر زنگ بزنی' });
    if (suspOf(t)) return cb({ ok: false, error: 'این کاربر تعلیق است' });
    if (inCall.has(me.id)) return cb({ ok: false, error: 'خودت توی تماس هستی' });
    const offline = !online[t.username];
    if (offline && !bgc[t.username] && !(await hasPush(t.id))) return cb({ ok: false, error: 'کاربر در دسترس نیست (برنامه‌اش بازه و نت داره؟)' });
    if (inCall.has(t.id)) return cb({ ok: false, error: 'کاربر الان توی تماس دیگه‌ایه' });
    const c = { id: callSeq++, from: me.id, to: t.id, fromSock: socket.id, toSock: null, state: 'ring', t0: Date.now() };
    c.timer = setTimeout(() => callEnd(c, 'missed'), 45 * 1000);
    calls.set(c.id, c); inCall.set(me.id, c.id); inCall.set(t.id, c.id);
    io.to('u:' + t.id).emit('call-incoming', { id: c.id, from: userInfo(me) });
    if (offline) { c.pushed = true; pushTo(t.id, { type: 'call', id: String(c.id), from: me.username, name: me.display_name || me.username }).catch(() => {}); }
    cb({ ok: true, id: c.id, iceServers: ICE_SERVERS });
  }));

  socket.on('call-pending', auth(async (d, cb) => {
    const id = inCall.get(socket.uid); const c = id && calls.get(id);
    if (c && c.state === 'ring' && c.to === socket.uid) {
      const f = (await q('SELECT * FROM users WHERE id=$1', [c.from])).rows[0];
      if (f) socket.emit('call-incoming', { id: c.id, from: userInfo(f) });
    }
    cb({ ok: true });
  }));

  socket.on('push-register', auth(async (d, cb) => {
    const tok = String((d && d.token) || '');
    if (tok.length < 20 || tok.length > 4096) return cb({ ok: false });
    await q('INSERT INTO push_tokens(token,user_id) VALUES ($1,$2) ON CONFLICT (token) DO UPDATE SET user_id=$2', [tok, socket.uid]);
    cb({ ok: true, push: !!FCM });
  }));
  socket.on('push-unregister', auth(async (d, cb) => {
    await q('DELETE FROM push_tokens WHERE token=$1 AND user_id=$2', [String((d && d.token) || ''), socket.uid]);
    cb({ ok: true });
  }));

  socket.on('call-answer', auth(async (d, cb) => {
    const c = calls.get(Number(d.id));
    if (!c || c.to !== socket.uid || c.state !== 'ring') return cb({ ok: false, error: 'تماس تموم شده' });
    clearTimeout(c.timer);
    c.state = 'live'; c.toSock = socket.id; c.t0 = Date.now();
    c.timer = setTimeout(() => callEnd(c, 'ended'), 4 * 60 * 60 * 1000);
    socket.to('u:' + c.to).emit('call-ended', { id: c.id, reason: 'handled' }); // بقیه‌ی دستگاه‌های همین کاربر دیگه زنگ نخورن
    io.to(c.fromSock).emit('call-accepted', { id: c.id, sock: socket.id });
    cb({ ok: true, iceServers: ICE_SERVERS });
  }));

  socket.on('call-reject', auth(async (d, cb) => {
    const c = calls.get(Number(d.id));
    if (!c || c.to !== socket.uid || c.state !== 'ring') return cb({ ok: true });
    await callEnd(c, 'rejected'); cb({ ok: true });
  }));

  socket.on('call-end', auth(async (d, cb) => {
    const c = calls.get(Number(d.id));
    if (!c || (c.from !== socket.uid && c.to !== socket.uid)) return cb({ ok: true });
    await callEnd(c, c.state === 'live' ? 'ended' : 'missed'); cb({ ok: true });
  }));

  socket.on('call-signal', auth(async (d, cb) => {
    const c = calls.get(Number(d.id));
    if (!c || c.state !== 'live') return cb({ ok: false });
    const target = socket.id === c.fromSock ? c.toSock : socket.id === c.toSock ? c.fromSock : null;
    if (!target) return cb({ ok: false });
    const data = d.data;
    if (!data || JSON.stringify(data).length > 12000) return cb({ ok: false });
    io.to(target).emit('call-signal', { id: c.id, data });
    cb({ ok: true });
  }));

  socket.on('disconnect', () => {
    try { voiceLeaveAll(); } catch (e) { console.error(e); }
    try { const cc = callOfSocket(); if (cc && (cc.state === 'live' || cc.fromSock === socket.id)) callEnd(cc, cc.state === 'live' ? 'ended' : 'missed'); } catch (e) { console.error(e); }
    if (socket.user && socket.bg) {
      bgc[socket.user] = (bgc[socket.user] || 1) - 1;
      if (bgc[socket.user] <= 0) delete bgc[socket.user];
    } else if (socket.user) {
      online[socket.user] = (online[socket.user] || 1) - 1;
      if (online[socket.user] <= 0) {
        delete online[socket.user];
        io.to('p:' + socket.user).emit('presence', { username: socket.user, online: false });
      }
    }
  });
});

const PORT = process.env.PORT || 3000;

// ===== پیام آپدیت برای همه‌ی کاربرها =====
// هر وقت قابلیت جدید اضافه کردی APP_VER رو یکی زیاد کن تا دوباره برای همه پیام بره
const APP_VER = 26;
const UPDATE_LINK = (process.env.UPDATE_LINK || '').trim(); // لینک تلگرام برای دانلود APK جدید
const FORCE_UPDATE = process.env.FORCE_UPDATE === '1'; // اگه 1 باشه نسخه‌ی قدیمی دیگه وارد نمیشه
const UPDATE_TEXT = [
  '🚀 آپدیت جدید اسپید نت اومد!',
  '',
  '✨ قابلیت‌های جدید:',
  '📞 تماس صوتی توی پیوی (حتی وقتی برنامه بسته‌ست زنگ می‌خوره)',
  '🎁 گیفت و سکه، با انیمیشن‌های خفن',
  '🎵 موسیقی ورود به برنامه',
  '🎬 انیمیشن‌های جدید توی همه‌ی بخش‌ها',
  '🔒 سیستم مسدودی و پیام مسدودی',
  '🎙 صدا توی پس‌زمینه بدون قطع',
  '🛠 رفع کلی باگ و سریع‌تر شدن',
  '',
  '⚠️ نسخه‌ی قدیمی بعد از این درست کار نمیکنه و بزودی بسته میشه.',
].join('\n');
function updateText() { return UPDATE_TEXT + (UPDATE_LINK ? '\n\n⬇️ دانلود نسخه‌ی جدید:\n' + UPDATE_LINK : ''); }
const updateRefusal = () => 'نسخه‌ی برنامه‌ات قدیمیه 😕 برای ورود باید نسخه‌ی جدید رو نصب کنی.' + (UPDATE_LINK ? '\n\n⬇️ ' + UPDATE_LINK : '');
async function sendUpdateNotice() {
  try {
    if (!ADMIN_USERNAME) return;
    if (!UPDATE_LINK) { console.log('ℹ️ UPDATE_LINK تنظیم نشده؛ پیام آپدیت فعلاً فرستاده نشد'); return; }
    const key = APP_VER + '|' + UPDATE_LINK;
    const m = (await q("SELECT v FROM app_meta WHERE k='notice'")).rows[0];
    if (m && m.v === key) return;
    const a = (await q('SELECT id, username FROM users WHERE lower(username)=lower($1)', [ADMIN_USERNAME])).rows[0];
    if (!a) return;
    const text = updateText();
    const r = await q(
      `INSERT INTO messages(from_id,to_id,text) SELECT $1::int, id, $2::text FROM users WHERE id<>$1::int AND NOT (suspended_forever OR COALESCE(suspended_until > now(), FALSE)) RETURNING id, to_id, created_at`,
      [a.id, text]
    );
    for (const x of r.rows) {
      io.to('u:' + x.to_id).emit('message', { id: Number(x.id), from: a.username, fv: true, to: '', text, media: null, mk: null, sticker: null, reply: null, rx: [], time: new Date(x.created_at).getTime() });
    }
    await q("INSERT INTO app_meta(k,v) VALUES('notice',$1) ON CONFLICT (k) DO UPDATE SET v=EXCLUDED.v", [key]);
    console.log('📣 پیام آپدیت برای ' + r.rows.length + ' نفر فرستاده شد');
  } catch (e) { console.log('update notice error', e.message); }
}
// هر ساعت استوری‌های قدیمی (بیشتر از ۲۴ ساعت) و فایلشون پاک میشه
setInterval(async () => {
  try {
    const r = await q("DELETE FROM stories WHERE created_at < now() - interval '25 hours' RETURNING media");
    for (const x of r.rows) fs.promises.unlink(path.join(UPLOAD_DIR, x.media)).catch(() => {});
  } catch (e) { /* ignore */ }
}, 60 * 60 * 1000).unref();
async function ensureAdmin() {
  if (!ADMIN_USERNAME || !ADMIN_PASSWORD) { console.log('⚠️ ADMIN_USERNAME و ADMIN_PASSWORD تنظیم نشده؛ حساب مدیر ساخته نشد'); return; }
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await hashPw(ADMIN_PASSWORD, salt);
  const ex = (await q('SELECT id FROM users WHERE lower(username)=lower($1)', [ADMIN_USERNAME])).rows[0];
  if (ex) await q('UPDATE users SET salt=$2, hash=$3, verified=TRUE, suspended_forever=FALSE, suspended_until=NULL WHERE id=$1', [ex.id, salt, hash]);
  else await q('INSERT INTO users(username,salt,hash,verified) VALUES ($1,$2,$3,TRUE)', [ADMIN_USERNAME, salt, hash]);
}

initDb()
  .then(ensureAdmin)
  .then(sendUpdateNotice)
  .then(() => server.listen(PORT, '0.0.0.0', () => console.log('SpeedNet running on port ' + PORT)))
  .catch((e) => { console.error('خطا در اتصال به دیتابیس:', e.message); process.exit(1); });
