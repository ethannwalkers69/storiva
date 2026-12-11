// Storiva v2 - server (Node.js + Neon Postgres)
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const { Pool } = require('pg');

const scrypt = promisify(crypto.scrypt);
const PORT = process.env.PORT || 3000;
const { DATABASE_URL, ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
const SESSION_DAYS = 30;

if (!DATABASE_URL) {
  console.error('Kulang ang DATABASE_URL (kunin sa Neon dashboard).');
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: /localhost|127\.0\.0\.1/.test(DATABASE_URL) ? false : true,
});
// Nagsasara ang Neon ng idle connections; huwag hayaang mag-crash ang server.
pool.on('error', (err) => console.error('DB idle error:', err.message));

const q = async (text, params) => (await pool.query(text, params)).rows;

/* ---------------------------- Database setup ---------------------------- */
async function initDb() {
  await q(`CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await q(`CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS stories (
    id SERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    author TEXT NOT NULL,
    genre TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    cover_url TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL,
    published BOOLEAN NOT NULL DEFAULT TRUE,
    views INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await q(`CREATE TABLE IF NOT EXISTS ratings (
    story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    stars INTEGER NOT NULL CHECK (stars BETWEEN 1 AND 5),
    PRIMARY KEY (story_id, user_id))`);
  await q(`CREATE TABLE IF NOT EXISTS comments (
    id SERIAL PRIMARY KEY,
    story_id INTEGER NOT NULL REFERENCES stories(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await q(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY)`);

  // Sample stories: isang beses lang ilalagay.
  const first = await q(`INSERT INTO meta (key) VALUES ('seeded') ON CONFLICT DO NOTHING RETURNING key`);
  if (first.length) await seedStories();

  // Admin account mula sa environment variables.
  if (ADMIN_EMAIL && ADMIN_PASSWORD) {
    await q(
      `INSERT INTO users (name, email, password, is_admin) VALUES ('Admin', $1, $2, TRUE)
       ON CONFLICT (email) DO UPDATE SET password = EXCLUDED.password, is_admin = TRUE`,
      [ADMIN_EMAIL.trim().toLowerCase(), await hashPassword(ADMIN_PASSWORD)]
    );
  } else {
    console.warn('Walang ADMIN_EMAIL / ADMIN_PASSWORD, kaya walang admin account.');
  }
  await q('DELETE FROM sessions WHERE expires_at < NOW()');
}

async function seedStories() {
  const samples = [
    {
      title: 'Ang Huling Parola', author: 'Storiva Originals', genre: 'Mystery',
      description: 'Isang parolang matagal nang patay ang biglang umilaw.',
      content: `Dalawampung taon nang walang ilaw ang parola sa dulo ng San Isidro. Kaya nang umilaw ito isang gabi ng Nobyembre, lumabas ang buong baryo.

Si Lira lang ang naglakad papunta roon. Bitbit niya ang lumang flashlight ng kanyang lolo, ang huling bantay ng parola.

Bukas ang pinto. Sa mesa, may tasa ng kape na umuusok pa, at isang kuwadernong nakabukas sa huling pahina.

"Kung binabasa mo ito," sabi ng sulat, "ibig sabihin, may bangkang hindi pa nakakauwi."

Mula sa bintana, natanaw ni Lira ang isang maliit na ilaw sa gitna ng dagat. Kumukurap ito. Tatlong beses, tapos hinto. Iyon ang senyas na itinuro sa kanya ng lolo niya noong bata pa siya.

Umakyat siya sa hagdan at sumagot.`,
    },
    {
      title: 'Kape sa Ika-pitong Palapag', author: 'Storiva Originals', genre: 'Romance',
      description: 'Dalawang taong laging nagkakasabay sa sirang vending machine.',
      content: `Tuwing alas-tres ng hapon, sira ang vending machine sa ika-pitong palapag. At tuwing alas-tres, naroon si Marco.

"Kailangan mo lang tapikin sa kaliwa," sabi ng babae sa likod niya. Tinapik niya. Nahulog ang dalawang lata ng kape.

"Sa iyo ang isa," sabi ni Marco.

Mula noon, naging ritwal na nila iyon. Hindi nila itinanong ang pangalan ng isa't isa sa loob ng tatlong linggo, na parang masisira ang hiwaga kapag nalaman.

Isang araw, may bago nang vending machine. Gumagana ito nang maayos.

Alas-tres, pumunta pa rin si Marco. Naroon din siya.

"Ako nga pala si Dana," sabi niya.`,
    },
    {
      title: 'Ang Batang Nag-ipon ng Ulap', author: 'Storiva Originals', genre: 'Fantasy',
      description: 'May garapon si Niko, at may baryong naghihintay ng ulan.',
      content: `Nag-iipon si Niko ng ulap sa mga garapon ng mayonesa. Maliliit lang, iyong mga naiiwan sa tuktok ng bundok tuwing umaga.

Pinagtawanan siya ng mga kalaro niya. "Anong gagawin mo diyan?"

Dumating ang tag-init na walang ulan. Nagbitak ang lupa at natuyo ang balon.

Isang hapon, dinala ni Niko ang lahat ng garapon sa gitna ng bukid. Isa-isa niyang binuksan ang mga ito.

Umakyat ang mga ulap, nagsama-sama, at lumaki. Nang pumatak ang unang ulan, walang tumawa. Kinabukasan, ang buong baryo ay may dalang garapon.`,
    },
  ];
  for (const s of samples) {
    await q(
      'INSERT INTO stories (title, author, genre, description, content) VALUES ($1,$2,$3,$4,$5)',
      [s.title, s.author, s.genre, s.description, s.content]
    );
  }
}

/* -------------------------------- Helpers ------------------------------- */
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = await scrypt(password, salt, 64);
  return `${salt}:${hash.toString('hex')}`;
}

async function checkPassword(password, stored) {
  const [salt, hex] = stored.split(':');
  const hash = await scrypt(password, salt, 64);
  return crypto.timingSafeEqual(hash, Buffer.from(hex, 'hex'));
}

const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');

function getToken(req) {
  const m = /(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie || '');
  return m ? m[1] : null;
}

function setCookie(req, res, value, maxAge) {
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure}`);
}

async function startSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  await q(
    `INSERT INTO sessions (token, user_id, expires_at) VALUES ($1, $2, NOW() + INTERVAL '${SESSION_DAYS} days')`,
    [sha(token), userId]
  );
  setCookie(req, res, token, SESSION_DAYS * 86400);
}

async function currentUser(req) {
  const token = getToken(req);
  if (!token) return null;
  const rows = await q(
    `SELECT u.id, u.name, u.email, u.is_admin FROM sessions s
     JOIN users u ON u.id = s.user_id WHERE s.token = $1 AND s.expires_at > NOW()`,
    [sha(token)]
  );
  return rows[0] || null;
}

function requireUser(user) {
  if (!user) throw new HttpError(401, 'Mag-login muna.');
}
function requireAdmin(user) {
  requireUser(user);
  if (!user.is_admin) throw new HttpError(403, 'Para sa admin lang ito.');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    // JSON lang ang tinatanggap (proteksyon din laban sa CSRF).
    if (!(req.headers['content-type'] || '').startsWith('application/json')) {
      return reject(new HttpError(415, 'JSON lang ang tinatanggap.'));
    }
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 1024 * 1024) {
        reject(new HttpError(413, 'Masyadong mahaba ang laman.'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      try {
        const data = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        resolve(data && typeof data === 'object' ? data : {});
      } catch {
        reject(new HttpError(400, 'Mali ang JSON.'));
      }
    });
    req.on('error', reject);
  });
}

function text(value, label, max, required = true) {
  const v = typeof value === 'string' ? value.trim() : '';
  if (required && !v) throw new HttpError(400, `Ilagay ang ${label}.`);
  if (v.length > max) throw new HttpError(400, `Masyadong mahaba ang ${label} (max ${max}).`);
  return v;
}

function storyInput(b) {
  const cover = text(b.cover_url, 'cover URL', 1000, false);
  if (cover && !/^https:\/\//i.test(cover)) throw new HttpError(400, 'Dapat nagsisimula sa https:// ang cover URL.');
  return [
    text(b.title, 'title', 150),
    text(b.author, 'author', 80),
    text(b.genre, 'genre', 40),
    text(b.description, 'description', 400, false),
    cover,
    text(b.content, 'story', 200000),
    b.published !== false,
  ];
}

// Simpleng limit laban sa paulit-ulit na paghula ng password.
const attempts = new Map();
function rateLimit(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();
  const now = Date.now();
  const entry = attempts.get(ip);
  if (!entry || now > entry.reset) {
    attempts.set(ip, { count: 1, reset: now + 15 * 60 * 1000 });
  } else if (++entry.count > 30) {
    throw new HttpError(429, 'Sobrang daming subok. Maghintay ng ilang minuto.');
  }
}
setInterval(() => {
  for (const [ip, e] of attempts) if (Date.now() > e.reset) attempts.delete(ip);
}, 15 * 60 * 1000).unref();

const STORY_LIST = `
  SELECT s.id, s.title, s.author, s.genre, s.description, s.cover_url, s.published, s.views,
         COALESCE(AVG(r.stars), 0)::float AS rating, COUNT(r.stars)::int AS rating_count,
         array_length(regexp_split_to_array(btrim(s.content), '\\s+'), 1) AS words,
         (SELECT COUNT(*)::int FROM comments c WHERE c.story_id = s.id) AS comment_count
  FROM stories s LEFT JOIN ratings r ON r.story_id = s.id`;

/* ------------------------------- API routes ------------------------------ */
const routes = [];
const route = (method, pattern, handler) => routes.push({ method, pattern, handler });

route('GET', /^\/api\/me$/, async ({ user }) => ({ user }));

route('POST', /^\/api\/signup$/, async ({ req, res, body }) => {
  rateLimit(req);
  const name = text(body.name, 'pangalan', 40);
  const email = text(body.email, 'email', 120).toLowerCase();
  const password = typeof body.password === 'string' ? body.password : '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, 'Mali ang email.');
  if (password.length < 8 || password.length > 200) throw new HttpError(400, 'Password: 8 characters pataas.');
  const rows = await q(
    `INSERT INTO users (name, email, password) VALUES ($1,$2,$3)
     ON CONFLICT (email) DO NOTHING RETURNING id, name, email, is_admin`,
    [name, email, await hashPassword(password)]
  );
  if (!rows.length) throw new HttpError(409, 'May account na ang email na iyan.');
  await startSession(req, res, rows[0].id);
  return { user: rows[0] };
});

route('POST', /^\/api\/login$/, async ({ req, res, body }) => {
  rateLimit(req);
  const email = text(body.email, 'email', 120).toLowerCase();
  const password = typeof body.password === 'string' ? body.password.slice(0, 200) : '';
  const [u] = await q('SELECT * FROM users WHERE email = $1', [email]);
  if (!u || !(await checkPassword(password, u.password))) throw new HttpError(401, 'Mali ang email o password.');
  await startSession(req, res, u.id);
  return { user: { id: u.id, name: u.name, email: u.email, is_admin: u.is_admin } };
});

route('POST', /^\/api\/logout$/, async ({ req, res }) => {
  const token = getToken(req);
  if (token) await q('DELETE FROM sessions WHERE token = $1', [sha(token)]);
  setCookie(req, res, '', 0);
  return { ok: true };
});

route('GET', /^\/api\/stories$/, async () => ({
  stories: await q(`${STORY_LIST} WHERE s.published GROUP BY s.id ORDER BY s.created_at DESC, s.id DESC`),
}));

route('GET', /^\/api\/stories\/(\d{1,9})$/, async ({ params, user }) => {
  const id = Number(params[0]);
  const admin = Boolean(user && user.is_admin);
  const [story] = await q('SELECT * FROM stories WHERE id = $1', [id]);
  if (!story || (!story.published && !admin)) throw new HttpError(404, 'Walang ganyang story.');
  await q('UPDATE stories SET views = views + 1 WHERE id = $1 RETURNING id', [id]);
  const [stats] = await q(
    'SELECT COALESCE(AVG(stars),0)::float AS rating, COUNT(*)::int AS rating_count FROM ratings WHERE story_id = $1',
    [id]
  );
  const mine = user
    ? await q('SELECT stars FROM ratings WHERE story_id = $1 AND user_id = $2', [id, user.id])
    : [];
  const comments = await q(
    `SELECT c.id, c.body, c.created_at, c.user_id, u.name FROM comments c
     JOIN users u ON u.id = c.user_id WHERE c.story_id = $1 ORDER BY c.id DESC LIMIT 200`,
    [id]
  );
  return { story: { ...story, ...stats }, my_rating: mine[0] ? mine[0].stars : 0, comments };
});

async function publishedStory(id, user) {
  const [s] = await q('SELECT published FROM stories WHERE id = $1', [id]);
  if (!s || (!s.published && !user.is_admin)) throw new HttpError(404, 'Walang ganyang story.');
}

route('POST', /^\/api\/stories\/(\d{1,9})\/rate$/, async ({ params, user, body }) => {
  requireUser(user);
  const id = Number(params[0]);
  const stars = Number(body.stars);
  if (!Number.isInteger(stars) || stars < 1 || stars > 5) throw new HttpError(400, 'Rating: 1 hanggang 5.');
  await publishedStory(id, user);
  await q(
    `INSERT INTO ratings (story_id, user_id, stars) VALUES ($1,$2,$3)
     ON CONFLICT (story_id, user_id) DO UPDATE SET stars = EXCLUDED.stars RETURNING stars`,
    [id, user.id, stars]
  );
  const [stats] = await q(
    'SELECT COALESCE(AVG(stars),0)::float AS rating, COUNT(*)::int AS rating_count FROM ratings WHERE story_id = $1',
    [id]
  );
  return { ...stats, my_rating: stars };
});

route('POST', /^\/api\/stories\/(\d{1,9})\/comments$/, async ({ params, user, body }) => {
  requireUser(user);
  const id = Number(params[0]);
  const comment = text(body.body, 'comment', 1000);
  await publishedStory(id, user);
  const [row] = await q(
    'INSERT INTO comments (story_id, user_id, body) VALUES ($1,$2,$3) RETURNING id, body, created_at, user_id',
    [id, user.id, comment]
  );
  return { comment: { ...row, name: user.name } };
});

route('DELETE', /^\/api\/comments\/(\d{1,9})$/, async ({ params, user }) => {
  requireUser(user);
  const rows = await q(
    'DELETE FROM comments WHERE id = $1 AND (user_id = $2 OR $3::boolean) RETURNING id',
    [Number(params[0]), user.id, user.is_admin]
  );
  if (!rows.length) throw new HttpError(403, 'Hindi mo mabubura ang comment na ito.');
  return { ok: true };
});

/* ------ Admin ------ */
route('GET', /^\/api\/admin\/stories$/, async ({ user }) => {
  requireAdmin(user);
  return { stories: await q(`${STORY_LIST} GROUP BY s.id ORDER BY s.created_at DESC, s.id DESC`) };
});

// Hiwalay sa public route para hindi madagdagan ang views tuwing nag-e-edit.
route('GET', /^\/api\/admin\/stories\/(\d{1,9})$/, async ({ params, user }) => {
  requireAdmin(user);
  const [story] = await q('SELECT * FROM stories WHERE id = $1', [Number(params[0])]);
  if (!story) throw new HttpError(404, 'Walang ganyang story.');
  return { story };
});

route('POST', /^\/api\/admin\/stories$/, async ({ user, body }) => {
  requireAdmin(user);
  const [row] = await q(
    `INSERT INTO stories (title, author, genre, description, cover_url, content, published)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
    storyInput(body)
  );
  return { id: row.id };
});

route('PUT', /^\/api\/admin\/stories\/(\d{1,9})$/, async ({ params, user, body }) => {
  requireAdmin(user);
  const rows = await q(
    `UPDATE stories SET title=$1, author=$2, genre=$3, description=$4, cover_url=$5, content=$6, published=$7
     WHERE id=$8 RETURNING id`,
    [...storyInput(body), Number(params[0])]
  );
  if (!rows.length) throw new HttpError(404, 'Walang ganyang story.');
  return { id: rows[0].id };
});

route('DELETE', /^\/api\/admin\/stories\/(\d{1,9})$/, async ({ params, user }) => {
  requireAdmin(user);
  await q('DELETE FROM stories WHERE id = $1 RETURNING id', [Number(params[0])]);
  return { ok: true };
});

/* --------------------------------- Server -------------------------------- */
const indexHtml = fs.readFileSync(path.join(__dirname, 'index.html'));

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(data));
}

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  try {
    const pathname = req.url.split('?')[0];

    if (pathname.startsWith('/api/')) {
      for (const r of routes) {
        const match = req.method === r.method && r.pattern.exec(pathname);
        if (!match) continue;
        const body = req.method === 'POST' || req.method === 'PUT' ? await readBody(req) : {};
        const user = await currentUser(req);
        const result = await r.handler({ req, res, body, user, params: match.slice(1) });
        return sendJson(res, 200, result);
      }
      throw new HttpError(404, 'Walang ganyang API.');
    }

    // Lahat ng ibang page (/, /admin, /story/1, ...) ay index.html.
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    res.end(indexHtml);
  } catch (err) {
    const status = err.status || 500;
    if (status === 500) console.error(err);
    if (!res.headersSent) sendJson(res, status, { error: status === 500 ? 'May error sa server.' : err.message });
  }
});

initDb()
  .then(() => server.listen(PORT, '0.0.0.0', () => console.log(`Storiva running on port ${PORT}`)))
  .catch((err) => {
    console.error('Hindi makakonekta sa database:', err);
    process.exit(1);
  });
