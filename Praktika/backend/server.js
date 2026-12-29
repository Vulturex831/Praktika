const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
require('express-async-errors');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { body, validationResult } = require('express-validator');
require('dotenv').config();

const { pool, initDatabase } = require('../database/db');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET должен быть задан в .env и содержать минимум 32 символа');
}
const COOKIE_NAME = 'meken_token';
const frontendDir = path.resolve(process.cwd(), 'frontend');
const uploadDir = path.resolve(process.cwd(), 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: { error: 'Слишком много попыток входа. Попробуйте через 15 минут.' },
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024, files: 8 },
  fileFilter: (_req, file, cb) => {
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.mimetype)) {
      return cb(Object.assign(new Error('Допустимы только JPEG, PNG и WebP'), { status: 400 }));
    }
    cb(null, true);
  },
});
function setAuthCookie(res, user) {
  const token = jwt.sign({ v: user.session_version || 0, sub: user.id, role: user.role }, JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || '7d',
  });
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/',
  });
}

async function getUserFromReq(req) {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) return null;
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const { rows } = await pool.query(
      'SELECT id, first_name, last_name, email, phone, role, status, phone_verified, is_blocked, created_at FROM users WHERE id = $1 AND session_version=$2 AND role=$3',
      [payload.sub, payload.v, payload.role],
    );
    return rows[0] || null;
  } catch {
    return null;
  }
}

async function attachUser(req, _res, next) {
  const user = await getUserFromReq(req);
  if (user && user.status === 'ACTIVE') req.user = user;
  next();
}

async function requireAuth(req, res, next) {
  const user = await getUserFromReq(req);
  if (!user) return res.status(401).json({ error: 'Требуется авторизация' });
  if (user.status !== 'ACTIVE') return res.status(403).json({ error: 'Аккаунт заблокирован' });
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Доступ только для администратора' });
  }
  next();
}

function validate(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: errors.array()[0].msg });
  next();
}
app.get(['/admin', '/admin.html'], async (req, res) => {
  const user = await getUserFromReq(req);

  if (!user || user.status !== 'ACTIVE' || user.role !== 'admin') {
    return res.redirect('/account.html?denied=1');
  }

  return res.sendFile(path.join(frontendDir, 'admin.html'));
});

app.use('/uploads', express.static(uploadDir));
app.use(express.static(frontendDir));
app.post(
  '/api/auth/register',
  authLimiter,
  [
    body('first_name').isString().trim().isLength({ min: 2, max: 100 }).withMessage('Укажите имя'),
    body('last_name').isString().trim().isLength({ min: 2, max: 100 }).withMessage('Укажите фамилию'),
    body('email').isString().trim().isEmail().isLength({ max: 255 }).withMessage('Введите корректный email'),
    body('password')
      .isString()
      .isLength({ min: 8 })
      .custom((v) => Buffer.byteLength(v, 'utf8') <= 72)
      .withMessage('Пароль: от 8 символов до 72 байт'),
    body('password_confirm')
      .custom((v, { req }) => v === req.body.password)
      .withMessage('Пароли не совпадают'),
    body('legal_consent').equals('2026-12-14').withMessage('Примите правила и политику конфиденциальности'),
  ],
  validate,
  async (req, res) => {
    const { first_name, last_name, email, password, legal_consent } = req.body;
    const hash = await bcrypt.hash(password, 12);
    try {
      const { rows } = await pool.query(
        `INSERT INTO users (first_name, last_name, email, phone, password_hash, role, legal_accepted_at, legal_version)
       VALUES ($1, $2, $3, '', $4, $6, NOW(), $5)
       RETURNING id, first_name, last_name, email, phone, role, status`,
        [first_name, last_name, email.toLowerCase(), hash, legal_consent, 'user'],
      );
      setAuthCookie(res, rows[0]);
      res.status(201).json({ message: 'Аккаунт создан', user: rows[0] });
    } catch (error) {
      if (error.code === '23505') return res.status(409).json({ error: 'Email уже зарегистрирован' });
      throw error;
    }
  },
);

app.post(
  '/api/auth/login',
  authLimiter,
  [
    body('email').isString().trim().isEmail().withMessage('Введите корректный email'),
    body('password').isString().notEmpty().withMessage('Введите пароль'),
  ],
  validate,
  async (req, res) => {
    const emailNorm = req.body.email.trim().toLowerCase();
    const { rows } = await pool.query('SELECT * FROM users WHERE email = $1', [emailNorm]);
    const user = rows[0];
    if (!user || !(await bcrypt.compare(req.body.password, user.password_hash))) {
      return res.status(401).json({ error: 'Неверный email или пароль' });
    }
    if (user.status !== 'ACTIVE') {
      const [notice] = (
        await pool.query(
          "SELECT message FROM notifications WHERE user_id=$1 AND message LIKE 'Аккаунт заблокирован%' ORDER BY id DESC LIMIT 1",
          [user.id],
        )
      ).rows;
      return res.status(403).json({ error: notice?.message || 'Аккаунт заблокирован администратором' });
    }
    const safeUser = {
      id: user.id,
      first_name: user.first_name,
      last_name: user.last_name,
      email: user.email,
      phone: user.phone,
      role: user.role,
      status: user.status,
    };
    setAuthCookie(res, user);
    res.json({ message: 'Вход выполнен', user: safeUser });
  },
);

app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie(COOKIE_NAME, { path: '/' });
  res.json({ message: 'Выход выполнен' });
});

app.get('/api/auth/me', attachUser, (req, res) => {
  res.json({ user: req.user || null });
});

app.patch('/api/users/profile', requireAuth, async (req, res) => {
  const { first_name, last_name, phone } = req.body;
  if (req.user.role === 'admin' && phone !== undefined && phone !== req.user.phone)
    fail('Телефон администратора меняется через администратора БД');
  if (phone !== undefined && typeof phone !== 'string')
    return res.status(400).json({ error: 'Некорректный телефон' });
  const { rows } = await pool.query(
    `UPDATE users
     SET first_name = COALESCE(NULLIF($1, ''), first_name),
         last_name = COALESCE(NULLIF($2, ''), last_name),
         phone_verified=phone_verified AND ($4::varchar IS NULL OR phone=$4),
         phone = COALESCE($4, phone)
     WHERE id = $3
     RETURNING id, first_name, last_name, email, phone, phone_verified, role, status`,
    [
      first_name?.trim(),
      last_name?.trim(),
      req.user.id,
      phone === undefined
        ? null
        : !phone.trim()
          ? ''
          : normalize(phone) || fail('Введите номер +7XXXXXXXXXX'),
    ],
  );
  res.json({ message: 'Профиль обновлён', user: rows[0] });
});

app.post('/api/users/change-password', requireAuth, async (req, res) => {
  const { current_password, new_password, new_password_confirm } = req.body;
  if (!new_password || new_password.length < 8 || new_password !== new_password_confirm) {
    return res
      .status(400)
      .json({ error: 'Новый пароль должен быть от 8 символов и совпадать с подтверждением' });
  }
  const { rows } = await pool.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
  if (!(await bcrypt.compare(current_password || '', rows[0].password_hash))) {
    return res.status(400).json({ error: 'Текущий пароль неверен' });
  }
  const hash = await bcrypt.hash(new_password, 12);
  await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hash, req.user.id]);
  res.json({ message: 'Пароль изменён' });
});
const phoneRevealLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: { error: 'Слишком много запросов телефона. Попробуйте позже.' },
});

app.post(
  '/api/applications',
  attachUser,
  [
    body('name').trim().isLength({ min: 2 }).withMessage('Укажите имя'),
    body('phone').trim().isLength({ min: 7 }).withMessage('Укажите телефон'),
  ],
  validate,
  async (req, res) => {
    const { property_id, name, phone, email, preferred_time, message, request_type } = req.body;
    if (property_id) await visible(property_id, true);
    const { rows } = await pool.query(
      `INSERT INTO applications (user_id, property_id, name, phone, email, preferred_time, message, status)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 'NEW') RETURNING *`,
      [
        req.user?.id || null,
        property_id ? Number(property_id) : null,
        name.trim(),
        phone.trim(),
        email?.trim() || req.user?.email || null,
        preferred_time || null,
        `${request_type ? `[${String(request_type).slice(0, 30)}] ` : ''}${message?.trim() || ''}`,
      ],
    );
    res.status(201).json({ message: 'Заявка отправлена', application: rows[0] });
  },
);

app.get('/api/applications/my', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT a.*, p.title AS property_title
     FROM applications a LEFT JOIN properties p ON p.id = a.property_id
     WHERE a.user_id = $1 ORDER BY a.created_at DESC`,
    [req.user.id],
  );
  res.json({ applications: rows });
});
app.get('/api/admin/stats', requireAuth, requireAdmin, async (_req, res) => {
  const [u, p, a] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS c FROM users'),
    pool.query('SELECT COUNT(*)::int AS c FROM properties'),
    pool.query('SELECT COUNT(*)::int AS c FROM applications'),
  ]);
  res.json({
    stats: { usersCount: u.rows[0].c, propertiesCount: p.rows[0].c, applicationsCount: a.rows[0].c },
  });
});

app.get('/api/incoming', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT a.*,p.title AS property_title FROM applications a
    JOIN properties p ON p.id=a.property_id WHERE p.created_by=$1 ORDER BY a.created_at DESC`,
    [req.user.id],
  );
  res.json({ applications: rows });
});

app.post(
  '/api/contacts',
  rateLimit({ windowMs: 600000, max: 20 }),
  [
    body('name').isString().trim().isLength({ min: 2, max: 150 }).withMessage('Проверьте имя'),
    body('email').isString().trim().isEmail().isLength({ max: 255 }).withMessage('Проверьте email'),
    body('message')
      .isString()
      .trim()
      .isLength({ min: 1, max: 4000 })
      .withMessage('Введите сообщение до 4000 символов'),
  ],
  validate,
  async (req, res) => {
    const { name, email, message } = req.body;
    await pool.query('INSERT INTO contact_messages(name,email,message) VALUES ($1,$2,$3)', [
      name,
      email,
      message,
    ]);
    res.status(201).json({ message: 'Сообщение передано администратору' });
  },
);
app.get('/api/admin/contacts', requireAuth, requireAdmin, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM contact_messages ORDER BY processed,id DESC');
  res.json({ messages: rows });
});
app.get('/api/admin/applications', requireAuth, requireAdmin, async (req, res) => {
  const params = [];
  let where = '';
  if (req.query.status && ['NEW', 'IN_REVIEW', 'APPROVED', 'REJECTED'].includes(req.query.status)) {
    params.push(req.query.status);
    where = 'WHERE a.status = $1';
  }
  const { rows } = await pool.query(
    `SELECT a.*, p.title AS property_title
     FROM applications a LEFT JOIN properties p ON p.id = a.property_id
     ${where} ORDER BY a.created_at DESC`,
    params,
  );
  res.json({ applications: rows });
});

const { normalize } = require('./sms');
const sharp = require('sharp');
function fail(message, status = 400) {
  throw Object.assign(new Error(message), { status });
}
const rows = async (sql, args = [], db = pool) => (await db.query(sql, args)).rows;
const one = async (...args) => (await rows(...args))[0] || fail('Запись не найдена', 404);
function tx(fn) {
  return async (req, res) => {
    const db = await pool.connect();
    try {
      await db.query('BEGIN');
      const result = await fn(req, db);
      await db.query('COMMIT');
      req.newPhotos = [];
      res.json(result || { message: 'Сохранено' });
    } catch (e) {
      await db.query('ROLLBACK');
      await Promise.allSettled((req.newPhotos || []).map((file) => fs.promises.unlink(file)));
      throw e;
    } finally {
      db.release();
    }
  };
}
const digest = (u, p, c) =>
  crypto.createHmac('sha256', JWT_SECRET).update([u.id, u.phone, p, c].join(':')).digest('hex');
async function sendCode(u, p) {
  if (!normalize(u.phone)) fail('Сначала сохраните телефон в профиле');
  const code = String(crypto.randomInt(100000, 1000000));
  const sent = await rows(
    `INSERT INTO otp_challenges(user_id,purpose,phone,digest) VALUES($1,$2,$3,$4)
 ON CONFLICT(user_id,purpose) DO UPDATE SET attempts=0,sent_at=now(),phone=$3,digest=$4
 WHERE otp_challenges.sent_at<now()-interval '60 seconds' RETURNING user_id`,
    [u.id, p, u.phone, digest(u, p, code)],
  );
  if (!sent.length) fail('Повторите через минуту', 429);
  let message = 'Код отправлен на телефон';
  if (process.env.NODE_ENV === 'development') {
    console.log('[MEKEN OTP]', u.phone, code);
    message = 'Код в терминале сервера';
  } else {
    const { SMS_URL, SMS_TOKEN } = process.env;
    if (!SMS_URL?.startsWith('https://') || !SMS_TOKEN) fail('SMS-шлюз не настроен', 503);
    const r = await fetch(SMS_URL, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
      headers: { Authorization: 'Bearer ' + SMS_TOKEN, 'Content-Type': 'application/json' },
      body: JSON.stringify({ phone: normalize(u.phone), text: 'MEKEN — код ' + code }),
    });
    if (!r.ok) fail('Не удалось отправить SMS', 503);
  }
  return { requiresCode: true, message };
}
async function verifyCode(u, p, c) {
  const [hit] = await rows(
    `UPDATE otp_challenges SET attempts=CASE WHEN digest=$4 THEN 5 ELSE attempts+1 END
 WHERE user_id=$1 AND purpose=$2 AND phone=$3 AND attempts<5 AND sent_at>now()-interval '5 minutes' RETURNING digest=$4 AS ok`,
    [u.id, p, u.phone, digest(u, p, String(c))],
  );
  if (!hit?.ok) fail('Код неверен или истёк');
  await one('UPDATE users SET phone_verified=true WHERE id=$1 AND phone=$2 RETURNING id', [u.id, u.phone]);
}
app.post('/api/users/otp', requireAuth, authLimiter, async (req, res) =>
  res.json(await sendCode(req.user, 'verify')),
);
app.post('/api/users/verify', requireAuth, authLimiter, async (req, res) => {
  await verifyCode(req.user, 'verify', req.body.code);
  res.json({ message: 'Номер подтверждён' });
});

const fields =
  'title description price city district deal_type property_type rooms area floor floors_total land_area deposit utilities_included furnished pets_allowed max_guests min_stay check_in_time check_out_time complex_name build_year condition balcony wall_material heating street house_number show_exact_address images'.split(
    ' ',
  );
const pick = (p, keys = fields) =>
  Object.fromEntries(keys.filter((k) => Object.hasOwn(p, k)).map((k) => [k, p[k]]));
function publicView(p) {
  const out = pick(p, [...fields, 'id', 'status', 'price_per_sqm', 'created_at']);
  if (!p.show_exact_address) {
    delete out.street;
    delete out.house_number;
  } else out.address = p.street ? [p.street, p.house_number].filter(Boolean).join(', ') : p.address;
  return out;
}
const activeOwner = 'NOT EXISTS(SELECT FROM users u WHERE u.id=p.created_by AND u.is_blocked)';
function visible(id, live = false) {
  return one(
    `SELECT p.* FROM properties p WHERE p.id=$1 AND ${activeOwner} AND p.status IN (${live ? "'published'" : "'published','sold','rented'"})`,
    [id],
  );
}
const favIds = async (u) =>
  u
    ? (await rows('SELECT property_id FROM favorites WHERE user_id=$1', [u.id])).map((x) =>
        Number(x.property_id),
      )
    : [];
app.get('/api/properties', attachUser, async (req, res) => {
  const q = req.query,
    args = [],
    w = ["p.status='published'", activeOwner];
  const filters =
    'deal_type property_type city district price_min price_max rooms area_min area_max floor floors_total land_area furnished pets_allowed'.split(
      ' ',
    );
  for (const key of filters) {
    const val = q[key];
    if (val == null || val === '') continue;
    const col = key.replace(/_(min|max)$/, '');
    const op = key.endsWith('_min') ? '>=' : key.endsWith('_max') ? '<=' : '=';
    w.push(`p.${col}${op}$${args.push(val)}`);
  }
  const orders = {
    newest: 'created_at DESC',
    price_asc: 'price',
    price_desc: 'price DESC',
    area_desc: 'area DESC',
  };
  const order = Object.hasOwn(orders, q.sort) ? orders[q.sort] : orders.newest;
  const page = Math.max(1, parseInt(q.page) || 1),
    limit = Math.min(48, Math.max(1, parseInt(q.limit) || 6));
  const from = ' FROM properties p WHERE ' + w.join(' AND ');
  const { total } = await one('SELECT count(*)::int total' + from, args);
  const list = await rows(
    'SELECT p.*' + from + ` ORDER BY ${order},id DESC LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
    [...args, limit, (page - 1) * limit],
  );
  res.json({ properties: list.map(publicView), total, page, limit, favoriteIds: await favIds(req.user) });
});
app.get('/api/properties/:id', attachUser, async (req, res) =>
  res.json({ property: publicView(await visible(req.params.id)), favoriteIds: await favIds(req.user) }),
);
app.post('/api/properties/:id/phone', phoneRevealLimiter, async (req, res) => {
  const contact = await one(
    `SELECT CASE WHEN u.phone_verified THEN u.phone ELSE d.phone END phone,
 coalesce(u.first_name,d.owner_name) owner_name,d.property_id IS NOT NULL demo
 FROM properties p LEFT JOIN users u ON p.created_by=u.id LEFT JOIN demo_property_contacts d ON p.id=d.property_id AND p.created_by IS NULL
 WHERE p.id=$1 AND p.status='published' AND ${activeOwner}`,
    [req.params.id],
  );
  if (!contact.phone) fail('Телефон пока не подтверждён', 404);
  res.json(contact);
});
app.get('/api/favorites', requireAuth, async (req, res) => {
  const list = await rows(
    `SELECT p.*,${activeOwner} AS available FROM favorites f JOIN properties p ON p.id=f.property_id WHERE f.user_id=$1 ORDER BY f.id DESC`,
    [req.user.id],
  );
  res.json({
    properties: list.map((p) =>
      p.available && ['published', 'sold', 'rented'].includes(p.status)
        ? publicView(p)
        : { id: p.id, title: 'Объявление №' + p.id, status: 'unpublished' },
    ),
  });
});
app.post('/api/favorites/:id/toggle', requireAuth, async (req, res) => {
  const args = [req.user.id, req.params.id];
  const removed = await rows('DELETE FROM favorites WHERE user_id=$1 AND property_id=$2 RETURNING id', args);
  if (!removed.length) {
    await visible(req.params.id);
    await pool.query('INSERT INTO favorites(user_id,property_id) VALUES($1,$2) ON CONFLICT DO NOTHING', args);
  }
  res.json({ favoriteIds: await favIds(req.user), favorited: !removed.length });
});
app.post(['/api/complaints', '/api/properties/:id/complaints'], requireAuth, async (req, res) => {
  const p = await visible(req.params.id || req.body.property_id, true);
  await pool.query('INSERT INTO complaints(property_id,user_id,reason,comment) VALUES($1,$2,$3,$4)', [
    p.id,
    req.user.id,
    req.body.reason,
    String(req.body.comment || '').slice(0, 1000),
  ]);
  res.json({ message: 'Жалоба отправлена' });
});
app.get('/api/my/properties', requireAuth, async (req, res) =>
  res.json({
    properties: await rows('SELECT * FROM properties WHERE created_by=$1 ORDER BY updated_at DESC', [
      req.user.id,
    ]),
    notifications: await rows('SELECT * FROM notifications WHERE user_id=$1 ORDER BY id DESC', [req.user.id]),
    legacy: await rows('SELECT * FROM property_requests WHERE user_id=$1 ORDER BY id DESC', [req.user.id]),
  }),
);
app.get('/api/directories', async (req, res) =>
  res.json(await rows('SELECT * FROM meken_directories ORDER BY kind,parent,name')),
);
async function patch(db, id, data) {
  const args = [id],
    sets = ['revision=revision+1'];
  if (data.street !== undefined || data.house_number !== undefined) data.address = '';
  for (const [key, v] of Object.entries(data)) {
    if (
      ![...fields, 'status', 'pending_changes', 'review_status', 'moderation_note', 'address'].includes(key)
    )
      fail('Недопустимое поле');
    sets.push(key + '=$' + args.push(key === 'images' ? JSON.stringify(v) : v));
  }
  return one('UPDATE properties SET ' + sets.join(',') + ' WHERE id=$1 RETURNING *', args, db);
}
function compare(old, next) {
  return Object.fromEntries(
    Object.entries(pick(next))
      .filter(([k, v]) => JSON.stringify(old[k]) !== JSON.stringify(v))
      .map(([k, v]) => [k, { old: old[k] ?? null, new: v }]),
  );
}
function validateListing(p) {
  if (
    !p.title.trim() ||
    !p.description.trim() ||
    !p.city ||
    !p.district ||
    !(p.area > 0) ||
    !(p.price > 0) ||
    !(p.rooms > 0)
  )
    fail('Заполните название, описание, город, район, цену, комнаты и площадь');
  if (p.show_exact_address && !p.street && (!p.address || p.street === '')) fail('Укажите улицу');
  if (p.floor && p.floors_total && p.floor > p.floors_total) fail('Проверьте этаж');
}
async function listingInput(req, p) {
  const input = pick(req.body);
  if (req.body.photo_order) input.images = req.body.photo_order;
  for (const [k, v] of Object.entries(input)) {
    if (k === 'images') continue;
    if (['show_exact_address', 'utilities_included', 'balcony', 'furnished', 'pets_allowed'].includes(k)) {
      if (![true, false, 'true', 'false', '', null].includes(v)) fail('Проверьте переключатели');
      input[k] = (v === '' || v === null) && k !== 'show_exact_address' ? null : String(v) === 'true';
    } else if (
      'price rooms area floor floors_total land_area deposit max_guests min_stay build_year'
        .split(' ')
        .includes(k)
    ) {
      if (v === '' || v === null) input[k] = null;
      else {
        if (!/^\d+(\.\d{1,2})?$/.test(String(v))) fail('Проверьте числовые поля');
        input[k] = ['price', 'area', 'land_area', 'deposit'].includes(k) ? Number(v).toFixed(2) : Number(v);
        if (!Number.isInteger(input[k]) && typeof input[k] === 'number') fail('Введите целое число');
      }
    } else {
      if (typeof v !== 'string' || v.length > (k === 'description' ? 10000 : 255))
        fail('Проверьте текстовые поля');
      input[k] = v.trim();
      if (k.endsWith('_time')) {
        if (v && !/^([01]\d|2[0-3]):[0-5]\d(:[0-5]\d)?$/.test(v)) fail('Проверьте время');
        input[k] = v ? (v.length === 5 ? v + ':00' : v) : null;
      }
    }
  }
  if (input.deal_type !== undefined && !['sale', 'rent_long', 'rent_short'].includes(input.deal_type))
    fail('Выберите вид сделки');
  if (input.property_type !== undefined && !['house', 'room', 'apartment'].includes(input.property_type))
    fail('Выберите тип жилья');
  for (const key of ['max_guests', 'min_stay', 'floors_total', 'area']) {
    if (input[key] != null && Number(input[key]) <= 0) fail('Значение должно быть положительным');
  }
  for (const [key, max] of Object.entries({ city: 100, district: 100, street: 150, house_number: 40 })) {
    if (input[key]?.length > max) fail('Слишком длинное поле адреса');
  }
  const files = req.files || [];
  if (input.images !== undefined || files.length) {
    let order = input.images ?? files.map((_, i) => 'new:' + i);
    if (typeof order === 'string') {
      try {
        order = JSON.parse(order);
      } catch {
        fail('Некорректная галерея');
      }
    }
    if (!Array.isArray(order) || order.length > 8) fail('Максимум 8 фото');
    const allowed = [...p.images, ...(p.pending_changes?.images || [])];
    input.images = [];
    for (const ref of order) {
      if (allowed.includes(ref)) {
        input.images.push(ref);
        continue;
      }
      const file = typeof ref === 'string' && /^new:[0-7]$/.test(ref) && files[Number(ref.slice(4))];
      if (!file) fail('Недоступное фото');
      let data;
      try {
        const img = sharp(file.buffer, { limitInputPixels: 36000000, failOn: 'error' });
        const meta = await img.metadata();
        if ('image/' + meta.format !== file.mimetype || meta.pages > 1) throw Error();
        data = await img
          .rotate()
          .resize({ width: 2400, height: 2400, fit: 'inside', withoutEnlargement: true })
          .webp({ quality: 88 })
          .toBuffer();
      } catch {
        fail('Файл повреждён или формат не соответствует JPEG, PNG, WebP');
      }
      const filename = crypto.randomUUID() + '.webp';
      const target = path.join(uploadDir, filename);
      await fs.promises.writeFile(target, data, { flag: 'wx' });
      (req.newPhotos ??= []).push(target);
      input.images.push('/uploads/' + filename);
    }
  }
  return input;
}
const clear = { pending_changes: null, review_status: null, moderation_note: null };
async function ownerAction(req, db) {
  const id = req.params.id;
  const p = id
    ? await one('SELECT * FROM properties WHERE id=$1 FOR UPDATE', [id], db)
    : await one('INSERT INTO properties(created_by) VALUES($1) RETURNING *', [req.user.id], db);
  if (p.created_by !== req.user.id) fail('Чужое объявление', 403);
  if (p.status === 'blocked') fail('Объявление заблокировано', 409);
  const action =
    req.method === 'DELETE' ? 'delete' : req.body.action || (p.status === 'published' ? 'submit' : 'draft');
  if (action === 'delete') {
    await db.query('DELETE FROM properties WHERE id=$1', [id]);
    return;
  }
  if (['unpublish', 'sold', 'rented'].includes(action)) {
    if (
      action !== 'unpublish' &&
      (p.status !== 'published' || action !== (p.deal_type === 'sale' ? 'sold' : 'rented'))
    )
      fail('Недоступное действие');
    return {
      property: await patch(db, id, { ...clear, status: action === 'unpublish' ? 'unpublished' : action }),
    };
  }
  if (!['draft', 'submit'].includes(action)) fail('Неизвестное действие');
  const input = await listingInput(req, p);
  const submit = action === 'submit';
  let update;
  if (p.status === 'published') {
    const direct = {};
    if (Object.hasOwn(input, 'price')) {
      if (!(input.price > 0)) fail('Укажите цену');
      direct.price = input.price;
    }
    if (input.show_exact_address === false) direct.show_exact_address = false;
    const changes = { ...p.pending_changes, ...input };
    delete changes.price;
    if (direct.show_exact_address === false) delete changes.show_exact_address;
    const delta = Object.fromEntries(Object.keys(compare(p, changes)).map((k) => [k, changes[k]]));
    const has = Object.keys(delta).length > 0;
    const fresh =
      Object.keys(compare(p.pending_changes || {}, delta)).length > 0 ||
      Object.keys(p.pending_changes || {}).length !== Object.keys(delta).length;
    if (submit && (fresh || req.body.action)) validateListing({ ...p, ...direct, ...delta });
    update = {
      ...direct,
      pending_changes: has ? delta : null,
      review_status: has
        ? fresh || req.body.action
          ? submit
            ? 'pending'
            : 'draft'
          : p.review_status
        : null,
    };
    if (fresh || req.body.action) update.moderation_note = null;
  } else {
    update = { ...clear, ...input, status: submit ? 'pending' : 'draft' };
    if (submit) validateListing({ ...p, ...input });
  }
  if (
    submit &&
    (update.status === 'pending' || update.review_status === 'pending') &&
    !req.user.phone_verified &&
    !(p.status === 'published' && !req.body.action && p.review_status === 'pending')
  )
    fail('Подтвердите номер в профиле');
  return { property: await patch(db, p.id, update) };
}
const save = [requireAuth, upload.array('images', 8), tx(ownerAction)];
app.post(['/api/properties', '/api/my/properties'], ...save);
app.patch(['/api/properties/:id', '/api/my/properties/:id'], ...save);
app.delete(['/api/properties/:id', '/api/my/properties/:id'], requireAuth, tx(ownerAction));

app.use('/api/admin', requireAuth, requireAdmin);
function audit(db, req, type, id, action, reason = '') {
  return db.query(
    'INSERT INTO audit_logs(admin_id,object_type,object_id,action,reason) VALUES($1,$2,$3,$4,$5)',
    [req.user.id, type, id, action, reason],
  );
}
function notify(db, p, message) {
  if (p.created_by)
    return db.query('INSERT INTO notifications(user_id,property_id,message) VALUES($1,$2,$3)', [
      p.created_by,
      p.id,
      message,
    ]);
}
app.get('/api/admin/moderation', async (req, res) => {
  const list = await rows(
    `SELECT p.* FROM properties p WHERE (status='pending' OR review_status='pending') AND ${activeOwner} ORDER BY updated_at`,
  );
  res.json(
    list.map((p) => ({ ...p, diff: p.pending_changes ? compare(p, p.pending_changes) : compare({}, p) })),
  );
});
app.post(
  '/api/admin/moderation/:id',
  tx(async (req, db) => {
    const p = await one(
      "SELECT * FROM properties WHERE id=$1 AND (status='pending' OR review_status='pending') FOR UPDATE",
      [req.params.id],
      db,
    );
    const { action, revision } = req.body,
      reason = String(req.body.reason || '').trim();
    if (p.revision !== Number(revision)) fail('Объявление изменилось. Обновите очередь', 409);
    if (action === 'approve') {
      await one(
        'SELECT id FROM users WHERE id=$1 AND NOT is_blocked AND phone_verified FOR SHARE',
        [p.created_by],
        db,
      );
      validateListing({ ...p, ...p.pending_changes });
      await patch(db, p.id, { ...clear, ...pick(p.pending_changes || {}), status: 'published' });
      await notify(db, p, 'Объявление опубликовано');
    } else if (action === 'return' && reason) {
      await patch(db, p.id, {
        [p.pending_changes ? 'review_status' : 'status']: 'changes_requested',
        moderation_note: reason,
      });
      await notify(db, p, 'Требуются исправления — ' + reason);
    } else fail('Укажите причину возврата');
    await audit(db, req, 'property', p.id, action, reason);
  }),
);
app.get('/api/admin/users', async (req, res) =>
  res.json(
    await rows(
      `SELECT id,email,first_name,last_name,role,phone,is_blocked,phone_verified FROM users WHERE concat_ws(' ',first_name,last_name,email,phone) ILIKE $1 ORDER BY id`,
      ['%' + (req.query.q || '') + '%'],
    ),
  ),
);
async function blockUser(db, req, id, blocked, reason) {
  if (!reason || typeof blocked !== 'boolean') fail('Укажите решение и причину');
  await one(
    "UPDATE users SET status=$2,session_version=session_version+1 WHERE id=$1 AND role='user' RETURNING id",
    [id, blocked ? 'BLOCKED' : 'ACTIVE'],
    db,
  );
  await notify(
    db,
    { created_by: id, id: null },
    (blocked ? 'Аккаунт заблокирован — ' : 'Аккаунт разблокирован — ') + reason,
  );
  await audit(db, req, 'user', id, blocked ? 'block' : 'unblock', reason);
}
app.patch(
  '/api/admin/users/:id',
  tx(async (req, db) => {
    await blockUser(db, req, req.params.id, req.body.is_blocked, String(req.body.reason || '').trim());
  }),
);
app.get('/api/admin/complaints', async (req, res) => {
  const { date, reason, status } = req.query;
  res.json(
    await rows(
      `SELECT c.*,p.title,p.created_by FROM complaints c LEFT JOIN properties p ON p.id=c.property_id
 WHERE ($1::date IS NULL OR (c.created_at AT TIME ZONE 'Asia/Almaty')::date=$1) AND ($2::text IS NULL OR c.reason=$2) AND ($3::text IS NULL OR c.status=$3) ORDER BY c.id DESC`,
      [date || null, reason || null, status || null],
    ),
  );
});
app.patch(
  '/api/admin/complaints/:id',
  tx(async (req, db) => {
    const { action } = req.body,
      reason = String(req.body.reason || '').trim();
    if (!['close', 'hide', 'block'].includes(action) || (!reason && action !== 'close'))
      fail('Укажите решение и причину');
    const c = await one(
      "UPDATE complaints SET status='RESOLVED',reviewed_at=now(),reviewed_by=$2 WHERE id=$1 AND status='PENDING' RETURNING *",
      [req.params.id, req.user.id],
      db,
    );
    if (action !== 'close') {
      const p = await one('SELECT * FROM properties WHERE id=$1 FOR UPDATE', [c.property_id], db);
      if (action === 'block') await blockUser(db, req, p.created_by, true, reason);
      else {
        await patch(db, p.id, { ...clear, status: 'blocked', moderation_note: reason });
        await notify(db, p, 'Объявление заблокировано — ' + reason);
        await audit(db, req, 'property', p.id, 'hide', reason);
      }
    }
    await audit(db, req, 'complaint', c.id, action, reason);
  }),
);
app.get('/api/admin/audit_logs', async (req, res) =>
  res.json(
    await rows('SELECT l.*,u.email FROM audit_logs l JOIN users u ON l.admin_id=u.id ORDER BY l.id DESC'),
  ),
);
app.get('/api/admin/directories', async (req, res) =>
  res.json(await rows('SELECT * FROM meken_directories ORDER BY kind,parent,name')),
);
app.post(
  '/api/admin/directories',
  tx(async (req, db) => {
    const { kind, id, parent } = req.body,
      name = String(req.body.name || '').trim();
    let item;
    if (id) {
      const old = await one('SELECT * FROM meken_directories WHERE id=$1 FOR UPDATE', [id], db);
      if (!name && old.code) fail('Базовый тип нельзя удалить');
      if (old.kind === 'city') {
        if (!name && (await rows('SELECT id FROM meken_directories WHERE parent=$1', [old.name], db)).length)
          fail('Сначала удалите районы');
        if (name) await db.query('UPDATE meken_directories SET parent=$1 WHERE parent=$2', [name, old.name]);
      }
      item = await one(
        name
          ? 'UPDATE meken_directories SET name=$2 WHERE id=$1 RETURNING *'
          : 'DELETE FROM meken_directories WHERE id=$1 RETURNING *',
        name ? [id, name] : [id],
        db,
      );
    } else {
      if (!['city', 'district'].includes(kind)) fail('Выберите раздел');
      if (kind === 'district')
        await one("SELECT id FROM meken_directories WHERE kind='city' AND name=$1", [parent], db);
      item = await one(
        'INSERT INTO meken_directories(kind,parent,name) VALUES($1,$2,$3) RETURNING *',
        [kind, kind === 'district' ? parent : '', name],
        db,
      );
    }
    await audit(db, req, 'directory', item.id, id ? (name ? 'rename' : 'delete') : 'add', item.name);
  }),
);
app.patch(
  '/api/admin/contacts/:id',
  tx(async (req, db) => {
    await one(
      'UPDATE contact_messages SET processed=NOT processed WHERE id=$1 RETURNING id',
      [req.params.id],
      db,
    );
    await audit(db, req, 'contact', req.params.id, 'toggle');
  }),
);
app.patch(
  '/api/admin/applications/:id/status',
  tx(async (req, db) => {
    await one(
      'UPDATE applications SET status=$2 WHERE id=$1 RETURNING id',
      [req.params.id, req.body.status],
      db,
    );
    await audit(db, req, 'application', req.params.id, req.body.status);
  }),
);
app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) return res.status(400).json({ error: 'До 8 фото, каждое до 5 МБ' });
  if (err.code === '23505') return res.status(409).json({ error: 'Такая запись уже есть' });
  if (/^22|^23/.test(err.code))
    return res.status(400).json({ error: 'Проверьте формат и диапазон значений' });
  next(err);
});
app.use((err, _req, res, _next) => {
  if (!err.status || err.status >= 500) console.error('[MEKEN] Ошибка:', err.message);

  const status = Number(err.status || err.statusCode);
  const safeStatus = status >= 400 && status < 600 ? status : 500;

  res.status(safeStatus).json({
    error: safeStatus === 500 ? 'Внутренняя ошибка сервера' : err.message || 'Ошибка запроса',
  });
});

initDatabase()
  .then(() => app.listen(PORT, () => console.log(`[MEKEN] Сервер запущен на http://localhost:${PORT}`)))
  .catch((err) => {
    console.error('[MEKEN] Ошибка БД:', err);
    process.exit(1);
  });
