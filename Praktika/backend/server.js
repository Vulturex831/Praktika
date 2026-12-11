const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
require('express-async-errors');
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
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

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: { error: 'Слишком много попыток входа. Попробуйте через 15 минут.' }
});

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, uploadDir),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase();
      cb(null, `prop_${Date.now()}_${crypto.randomBytes(8).toString('hex')}${ext}`);
    }
  }),
  limits: { fileSize: 5 * 1024 * 1024, files: 8 },
  fileFilter: (_req, file, cb) => {
    if (!['image/jpeg', 'image/png', 'image/webp'].includes(file.mimetype)) {
      return cb(new Error('Допустимы только JPEG, PNG и WebP'));
    }
    cb(null, true);
  }
});
function setAuthCookie(res, user) {
  const token = jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, {
    expiresIn: process.env.JWT_EXPIRES_IN || '7d'
  });
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: '/'
  });
}

async function getUserFromReq(req) {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) return null;
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const { rows } = await pool.query(
      'SELECT id, first_name, last_name, email, phone, role, status, created_at FROM users WHERE id = $1',
      [payload.sub]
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
  if (!req.user || req.user.role !== 'ADMIN') {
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

  if (!user || user.status !== 'ACTIVE' || user.role !== 'ADMIN') {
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
    body('first_name').trim().isLength({ min: 2 }).withMessage('Укажите имя'),
    body('last_name').trim().isLength({ min: 2 }).withMessage('Укажите фамилию'),
    body('email').isEmail().withMessage('Некорректный email'),
    body('phone').trim().isLength({ min: 7 }).withMessage('Некорректный телефон'),
    body('password')
      .isLength({ min: 8 }).withMessage('Пароль от 8 символов')
      .matches(/[A-ZА-Я]/).withMessage('Добавьте заглавную букву в пароль')
      .matches(/\d/).withMessage('Добавьте цифру в пароль'),
    body('password_confirm').notEmpty().withMessage('Подтвердите пароль')
  ],
  validate,
  async (req, res) => {
    const { first_name, last_name, email, phone, password, password_confirm } = req.body;
    if (password !== password_confirm) {
      return res.status(400).json({ error: 'Пароли не совпадают' });
    }
    const emailNorm = email.trim().toLowerCase();
    const exists = await pool.query('SELECT id FROM users WHERE email = $1', [emailNorm]);
    if (exists.rows.length) {
      return res.status(409).json({ error: 'Этот email уже зарегистрирован' });
    }
    const hash = await bcrypt.hash(password, 12);
    const { rows } = await pool.query(
      `INSERT INTO users (first_name, last_name, email, phone, password_hash, role, status)
       VALUES ($1, $2, $3, $4, $5, 'USER', 'ACTIVE')
       RETURNING id, first_name, last_name, email, phone, role, status, created_at`,
      [first_name.trim(), last_name.trim(), emailNorm, phone.trim(), hash]
    );
    setAuthCookie(res, rows[0]);
    res.status(201).json({ message: 'Регистрация выполнена', user: rows[0] });
  }
);

app.post(
  '/api/auth/login',
  authLimiter,
  [
    body('email').isEmail().withMessage('Введите корректный email'),
    body('password').notEmpty().withMessage('Введите пароль')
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
      return res.status(403).json({ error: 'Аккаунт заблокирован администратором' });
    }
    const safeUser = {
      id: user.id,
      first_name: user.first_name,
      last_name: user.last_name,
      email: user.email,
      phone: user.phone,
      role: user.role,
      status: user.status
    };
    setAuthCookie(res, safeUser);
    res.json({ message: 'Вход выполнен', user: safeUser });
  }
);

app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie(COOKIE_NAME, { path: '/' });
  res.json({ message: 'Выход выполнен' });
});

app.get('/api/auth/me', attachUser, (req, res) => {
  res.json({ user: req.user || null });
});

app.post('/api/auth/forgot-password', authLimiter, [body('email').isEmail()], validate, async (req, res) => {
  const emailNorm = req.body.email.trim().toLowerCase();
  const { rows } = await pool.query('SELECT id FROM users WHERE email = $1', [emailNorm]);
  const msg = 'Если email найден, код восстановления сформирован.';
  if (!rows.length) return res.json({ message: msg });

  const rawToken = crypto.randomBytes(16).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
  await pool.query(
    `UPDATE users SET reset_token_hash = $1, reset_token_expires = NOW() + INTERVAL '1 hour' WHERE id = $2`,
    [tokenHash, rows[0].id]
  );
  res.json({ message: msg, ...(process.env.NODE_ENV !== 'production' ? { reset_token: rawToken } : {}) });
});

app.post('/api/auth/reset-password', authLimiter, async (req, res) => {
  const { token, password, password_confirm } = req.body;
  if (!token || !password || password.length < 8 || password !== password_confirm) {
    return res.status(400).json({ error: 'Проверьте токен и совпадение нового пароля (от 8 символов)' });
  }
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const { rows } = await pool.query(
    'SELECT id FROM users WHERE reset_token_hash = $1 AND reset_token_expires > NOW()',
    [tokenHash]
  );
  if (!rows.length) return res.status(400).json({ error: 'Код недействителен или истёк' });

  const hash = await bcrypt.hash(password, 12);
  await pool.query(
    'UPDATE users SET password_hash = $1, reset_token_hash = NULL, reset_token_expires = NULL WHERE id = $2',
    [hash, rows[0].id]
  );
  res.json({ message: 'Пароль обновлён' });
});
app.patch('/api/users/profile', requireAuth, async (req, res) => {
  const { first_name, last_name, phone } = req.body;
  const { rows } = await pool.query(
    `UPDATE users
     SET first_name = COALESCE(NULLIF($1, ''), first_name),
         last_name = COALESCE(NULLIF($2, ''), last_name),
         phone = COALESCE(NULLIF($3, ''), phone)
     WHERE id = $4
     RETURNING id, first_name, last_name, email, phone, role, status`,
    [first_name?.trim(), last_name?.trim(), phone?.trim(), req.user.id]
  );
  res.json({ message: 'Профиль обновлён', user: rows[0] });
});

app.post('/api/users/change-password', requireAuth, async (req, res) => {
  const { current_password, new_password, new_password_confirm } = req.body;
  if (!new_password || new_password.length < 8 || new_password !== new_password_confirm) {
    return res.status(400).json({ error: 'Новый пароль должен быть от 8 символов и совпадать с подтверждением' });
  }
  const { rows } = await pool.query('SELECT password_hash FROM users WHERE id = $1', [req.user.id]);
  if (!(await bcrypt.compare(current_password || '', rows[0].password_hash))) {
    return res.status(400).json({ error: 'Текущий пароль неверен' });
  }
  const hash = await bcrypt.hash(new_password, 12);
  await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [hash, req.user.id]);
  res.json({ message: 'Пароль изменён' });
});
app.get('/api/properties/:id', attachUser, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Некорректный номер объекта' });
  const { rows } = await pool.query(
    `SELECT * FROM properties WHERE id = $1 AND status = 'PUBLISHED'`,
    [id]
  );
  if (!rows.length) return res.status(404).json({ error: 'Объект не найден или уже недоступен' });
  let favorite = false;
  if (req.user) {
    const result = await pool.query('SELECT 1 FROM favorites WHERE user_id = $1 AND property_id = $2', [req.user.id, id]);
    favorite = result.rowCount > 0;
  }
  res.json({ property: rows[0], favorite });
});

app.get('/api/properties', attachUser, async (req, res) => {
  const params = [];
  const conds = [`status = 'PUBLISHED'`];
  if (req.query.deal && ['buy', 'rent', 'daily'].includes(req.query.deal)) {
    params.push(req.query.deal);
    conds.push(`deal_type = $${params.length}`);
  }
  const { rows } = await pool.query(
    `SELECT * FROM properties WHERE ${conds.join(' AND ')} ORDER BY created_at DESC`,
    params
  );
  let favoriteIds = [];
  if (req.user) {
    const favRes = await pool.query('SELECT property_id FROM favorites WHERE user_id = $1', [req.user.id]);
    favoriteIds = favRes.rows.map((r) => Number(r.property_id));
  }
  res.json({ properties: rows, favoriteIds });
});

app.get('/api/favorites', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT p.* FROM favorites f JOIN properties p ON p.id = f.property_id
     WHERE f.user_id = $1 ORDER BY f.created_at DESC`,
    [req.user.id]
  );
  res.json({ favorites: rows });
});

app.post('/api/favorites/:propertyId/toggle', requireAuth, async (req, res) => {
  const propertyId = Number(req.params.propertyId);
  const exists = await pool.query(
    'SELECT id FROM favorites WHERE user_id = $1 AND property_id = $2',
    [req.user.id, propertyId]
  );
  let favorited;
  if (exists.rows.length) {
    await pool.query('DELETE FROM favorites WHERE id = $1', [exists.rows[0].id]);
    favorited = false;
  } else {
    await pool.query('INSERT INTO favorites (user_id, property_id) VALUES ($1, $2)', [req.user.id, propertyId]);
    favorited = true;
  }
  const favRes = await pool.query('SELECT property_id FROM favorites WHERE user_id = $1', [req.user.id]);
  res.json({ favorited, favoriteIds: favRes.rows.map((r) => Number(r.property_id)) });
});

app.post(
  '/api/applications',
  attachUser,
  [
    body('name').trim().isLength({ min: 2 }).withMessage('Укажите имя'),
    body('phone').trim().isLength({ min: 7 }).withMessage('Укажите телефон')
  ],
  validate,
  async (req, res) => {
    const { property_id, name, phone, email, preferred_time, message, request_type } = req.body;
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
        `${request_type ? `[${String(request_type).slice(0, 30)}] ` : ''}${message?.trim() || ''}`
      ]
    );
    res.status(201).json({ message: 'Заявка отправлена', application: rows[0] });
  }
);

app.get('/api/applications/my', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT a.*, p.title AS property_title
     FROM applications a LEFT JOIN properties p ON p.id = a.property_id
     WHERE a.user_id = $1 ORDER BY a.created_at DESC`,
    [req.user.id]
  );
  res.json({ applications: rows });
});
app.get('/api/admin/stats', requireAuth, requireAdmin, async (_req, res) => {
  const [u, p, a] = await Promise.all([
    pool.query('SELECT COUNT(*)::int AS c FROM users'),
    pool.query('SELECT COUNT(*)::int AS c FROM properties'),
    pool.query('SELECT COUNT(*)::int AS c FROM applications')
  ]);
  res.json({ stats: { usersCount: u.rows[0].c, propertiesCount: p.rows[0].c, applicationsCount: a.rows[0].c } });
});

app.get('/api/my/properties', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM properties WHERE created_by = $1 ORDER BY created_at DESC`,
    [req.user.id]
  );
  res.json({ properties: rows });
});

app.get('/api/property-requests/my', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT pr.*, p.title AS current_property_title
     FROM property_requests pr
     LEFT JOIN properties p ON p.id = pr.property_id
     WHERE pr.user_id = $1
     ORDER BY pr.created_at DESC`,
    [req.user.id]
  );
  res.json({ requests: rows });
});

app.post('/api/property-requests', requireAuth, upload.array('images', 8), async (req, res) => {
  const requestType = ['create', 'edit', 'delete'].includes(req.body.request_type)
    ? req.body.request_type
    : 'create';
  const propertyId = req.body.property_id ? Number(req.body.property_id) : null;

  let existingProp = null;
  if (requestType === 'edit' || requestType === 'delete') {
    if (!propertyId || !Number.isInteger(propertyId)) {
      return res.status(400).json({ error: 'Укажите объект для изменения или удаления' });
    }
    const propRes = await pool.query('SELECT * FROM properties WHERE id = $1', [propertyId]);
    existingProp = propRes.rows[0];
    if (!existingProp) {
      return res.status(404).json({ error: 'Объект не найден' });
    }
    if (Number(existingProp.created_by) !== Number(req.user.id) && req.user.role !== 'ADMIN') {
      return res.status(403).json({ error: 'Можно управлять только своими объектами' });
    }
    const pendingDup = await pool.query(
      `SELECT id FROM property_requests WHERE property_id = $1 AND status = 'PENDING'`,
      [propertyId]
    );
    if (pendingDup.rows.length) {
      return res.status(409).json({ error: 'По этому объекту уже есть заявка на рассмотрении' });
    }
  }

  if (requestType === 'delete') {
    const { rows } = await pool.query(
      `INSERT INTO property_requests (
         user_id, property_id, request_type, status, title, price, address, city,
         property_type, deal_type, rooms, area, images, contact_phone, user_comment
       ) VALUES ($1, $2, 'delete', 'PENDING', $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12, $13)
       RETURNING *`,
      [
        req.user.id,
        propertyId,
        existingProp.title,
        existingProp.price,
        existingProp.address,
        existingProp.city,
        existingProp.property_type,
        existingProp.deal_type,
        existingProp.rooms,
        existingProp.area,
        JSON.stringify(existingProp.images || []),
        req.body.contact_phone?.trim() || req.user.phone,
        req.body.user_comment?.trim() || null
      ]
    );
    return res.status(201).json({ message: 'Заявка на удаление отправлена на модерацию', request: rows[0] });
  }

  const title = (req.body.title ?? existingProp?.title ?? '').trim();
  const description = (req.body.description ?? existingProp?.description ?? '').trim();
  const address = (req.body.address ?? existingProp?.address ?? '').trim();
  const city = (req.body.city || existingProp?.city || 'Алматы').trim();
  const propertyType = (req.body.property_type || existingProp?.property_type || 'Квартира').trim();
  const dealType = ['buy', 'rent', 'daily'].includes(req.body.deal_type)
    ? req.body.deal_type
    : (existingProp?.deal_type || 'buy');
  const price = req.body.price !== undefined && req.body.price !== ''
    ? Number(req.body.price)
    : Number(existingProp?.price);
  const rooms = req.body.rooms !== undefined && req.body.rooms !== ''
    ? Number(req.body.rooms)
    : Number(existingProp?.rooms ?? 1);
  const area = req.body.area !== undefined && req.body.area !== ''
    ? Number(req.body.area)
    : Number(existingProp?.area);
  const contactPhone = (req.body.contact_phone || req.user.phone || '').trim();

  if (title.length < 3 || description.length < 10 || address.length < 3) {
    return res.status(400).json({ error: 'Заполните название, описание (от 10 символов) и адрес' });
  }
  if (!Number.isFinite(price) || price < 0 || !Number.isFinite(area) || area <= 0) {
    return res.status(400).json({ error: 'Укажите корректную цену и площадь' });
  }

  const uploaded = (req.files || []).map((f) => `/uploads/${f.filename}`);
  const urls = (req.body.image_urls || '').split(',').map((s) => s.trim()).filter(Boolean);
  let keptImages = [];
  if (req.body.existing_images) {
    try {
      const parsed = JSON.parse(req.body.existing_images);
      if (Array.isArray(parsed)) keptImages = parsed.filter((u) => typeof u === 'string' && u.trim());
    } catch {
      keptImages = [];
    }
  } else if (requestType === 'edit' && Array.isArray(existingProp?.images)) {
    keptImages = existingProp.images;
  }
  const images = [...keptImages, ...uploaded, ...urls].slice(0, 8);

  const { rows } = await pool.query(
    `INSERT INTO property_requests (
       user_id, property_id, request_type, status, title, description, price, address,
       city, property_type, deal_type, rooms, area, images, contact_phone, user_comment
     ) VALUES ($1, $2, $3, 'PENDING', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14, $15)
     RETURNING *`,
    [
      req.user.id,
      propertyId,
      requestType,
      title,
      description,
      price,
      address,
      city,
      propertyType,
      dealType,
      Number.isInteger(rooms) && rooms >= 0 ? rooms : 1,
      area,
      JSON.stringify(images),
      contactPhone,
      req.body.user_comment?.trim() || null
    ]
  );

  res.status(201).json({
    message: requestType === 'create'
      ? 'Объявление отправлено на модерацию'
      : 'Заявка на редактирование отправлена на модерацию',
    request: rows[0]
  });
});

app.get('/api/admin/property-requests', requireAuth, requireAdmin, async (req, res) => {
  const params = [];
  let where = '';
  if (req.query.status && ['PENDING', 'APPROVED', 'REJECTED'].includes(req.query.status)) {
    params.push(req.query.status);
    where = 'WHERE pr.status = $1';
  }
  const { rows } = await pool.query(
    `SELECT pr.*,
            u.first_name AS user_first_name,
            u.last_name AS user_last_name,
            u.email AS user_email,
            u.phone AS user_phone,
            p.title AS current_property_title
     FROM property_requests pr
     JOIN users u ON u.id = pr.user_id
     LEFT JOIN properties p ON p.id = pr.property_id
     ${where}
     ORDER BY CASE WHEN pr.status = 'PENDING' THEN 0 ELSE 1 END, pr.created_at DESC`,
    params
  );
  res.json({ requests: rows });
});

app.post('/api/admin/property-requests/:id/approve', requireAuth, requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const adminComment = req.body?.admin_comment?.trim() || null;
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const reqRes = await client.query('SELECT * FROM property_requests WHERE id = $1 FOR UPDATE', [id]);
    const item = reqRes.rows[0];
    if (!item) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Заявка не найдена' });
    }
    if (item.status !== 'PENDING') {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Заявка уже обработана' });
    }

    let targetPropertyId = item.property_id;
    if (item.request_type === 'create') {
      const ins = await client.query(
        `INSERT INTO properties (
           title, description, price, address, city, property_type, deal_type,
           rooms, area, images, status, created_by
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, 'PUBLISHED', $11)
         RETURNING id`,
        [
          item.title,
          item.description,
          item.price,
          item.address,
          item.city || 'Алматы',
          item.property_type || 'Квартира',
          item.deal_type || 'buy',
          item.rooms ?? 1,
          item.area,
          JSON.stringify(item.images || []),
          item.user_id
        ]
      );
      targetPropertyId = ins.rows[0].id;
    } else if (item.request_type === 'edit') {
      if (!item.property_id) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Редактируемый объект уже удалён' });
      }
      await client.query(
        `UPDATE properties
         SET title = $1, description = $2, price = $3, address = $4, city = $5,
             property_type = $6, deal_type = $7, rooms = $8, area = $9, images = $10::jsonb
         WHERE id = $11`,
        [
          item.title,
          item.description,
          item.price,
          item.address,
          item.city || 'Алматы',
          item.property_type || 'Квартира',
          item.deal_type || 'buy',
          item.rooms ?? 1,
          item.area,
          JSON.stringify(item.images || []),
          item.property_id
        ]
      );
    } else if (item.request_type === 'delete') {
      if (item.property_id) {
        await client.query('DELETE FROM properties WHERE id = $1', [item.property_id]);
      }
      targetPropertyId = null;
    }

    const upd = await client.query(
      `UPDATE property_requests
       SET status = 'APPROVED', property_id = $1, admin_comment = $2
       WHERE id = $3
       RETURNING *`,
      [targetPropertyId, adminComment, id]
    );
    await client.query('COMMIT');
    res.json({ message: 'Заявка одобрена и применена', request: upd.rows[0] });
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
});

app.post('/api/admin/property-requests/:id/reject', requireAuth, requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const adminComment = req.body?.admin_comment?.trim() || 'Отклонено модератором';
  const { rows } = await pool.query(
    `UPDATE property_requests
     SET status = 'REJECTED', admin_comment = $1
     WHERE id = $2 AND status = 'PENDING'
     RETURNING *`,
    [adminComment, id]
  );
  if (!rows.length) {
    return res.status(400).json({ error: 'Заявка не найдена или уже обработана' });
  }
  res.json({ message: 'Заявка отклонена', request: rows[0] });
});

app.get('/api/admin/users', requireAuth, requireAdmin, async (req, res) => {
  const params = [];
  const conds = [];
  if (req.query.search) {
    params.push(`%${req.query.search}%`);
    conds.push(`(first_name ILIKE $${params.length} OR last_name ILIKE $${params.length} OR email ILIKE $${params.length} OR phone ILIKE $${params.length})`);
  }
  if (req.query.role && ['USER', 'ADMIN'].includes(req.query.role)) {
    params.push(req.query.role);
    conds.push(`role = $${params.length}`);
  }
  const where = conds.length ? `WHERE ${conds.join(' AND ')}` : '';
  const { rows } = await pool.query(
    `SELECT id, first_name, last_name, email, phone, role, status, created_at FROM users ${where} ORDER BY created_at DESC`,
    params
  );
  res.json({ users: rows });
});

app.patch('/api/admin/users/:id', requireAuth, requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const { role, status } = req.body;
  if (role !== undefined && !['USER', 'ADMIN'].includes(role)) {
    return res.status(400).json({ error: 'Некорректная роль' });
  }
  if (status !== undefined && !['ACTIVE', 'BLOCKED'].includes(status)) {
    return res.status(400).json({ error: 'Некорректный статус' });
  }
  if (id === req.user.id && status === 'BLOCKED') {
    return res.status(400).json({ error: 'Нельзя заблокировать самого себя' });
  }
  const { rows } = await pool.query(
    `UPDATE users
     SET role = COALESCE($1, role), status = COALESCE($2, status)
     WHERE id = $3 RETURNING id, first_name, last_name, email, phone, role, status`,
    [role || null, status || null, id]
  );
  res.json({ message: 'Пользователь обновлён', user: rows[0] });
});

app.get('/api/admin/properties', requireAuth, requireAdmin, async (req, res) => {
  const params = [];
  let where = '';
  if (req.query.search) {
    params.push(`%${req.query.search}%`);
    where = `WHERE title ILIKE $1 OR address ILIKE $1 OR city ILIKE $1`;
  }
  const { rows } = await pool.query(`SELECT * FROM properties ${where} ORDER BY created_at DESC`, params);
  res.json({ properties: rows });
});

app.post('/api/admin/properties', requireAuth, requireAdmin, upload.array('images', 8), async (req, res) => {
  const uploaded = (req.files || []).map((f) => `/uploads/${f.filename}`);
  const urls = (req.body.image_urls || '').split(',').map((s) => s.trim()).filter(Boolean);
  const images = [...uploaded, ...urls];
  const { rows } = await pool.query(
    `INSERT INTO properties (title, description, price, address, city, property_type, deal_type, rooms, area, images, status, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12) RETURNING *`,
    [
      req.body.title,
      req.body.description,
      Number(req.body.price),
      req.body.address,
      req.body.city || 'Алматы',
      req.body.property_type || 'Квартира',
      req.body.deal_type || 'buy',
      Number(req.body.rooms || 1),
      Number(req.body.area || 50),
      JSON.stringify(images),
      req.body.status || 'PUBLISHED',
      req.user.id
    ]
  );
  res.status(201).json({ message: 'Объект добавлен', property: rows[0] });
});

app.patch('/api/admin/properties/:id', requireAuth, requireAdmin, async (req, res) => {
  const id = Number(req.params.id);
  const { title, price, address, status } = req.body;
  const { rows } = await pool.query(
    `UPDATE properties
     SET title = COALESCE($1, title),
         price = COALESCE($2, price),
         address = COALESCE($3, address),
         status = COALESCE($4, status)
     WHERE id = $5 RETURNING *`,
    [title || null, price !== undefined ? Number(price) : null, address || null, status || null, id]
  );
  res.json({ message: 'Объект обновлён', property: rows[0] });
});

app.delete('/api/admin/properties/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.query('DELETE FROM properties WHERE id = $1', [Number(req.params.id)]);
  res.json({ message: 'Объект удалён' });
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
    params
  );
  res.json({ applications: rows });
});

app.patch('/api/admin/applications/:id/status', requireAuth, requireAdmin, async (req, res) => {
  const { status } = req.body;
  if (!['NEW', 'IN_REVIEW', 'APPROVED', 'REJECTED'].includes(status)) {
    return res.status(400).json({ error: 'Некорректный статус' });
  }
  const { rows } = await pool.query(
    'UPDATE applications SET status = $1 WHERE id = $2 RETURNING *',
    [status, Number(req.params.id)]
  );
  res.json({ message: 'Статус заявки обновлён', application: rows[0] });
});

app.delete('/api/admin/applications/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.query('DELETE FROM applications WHERE id = $1', [Number(req.params.id)]);
  res.json({ message: 'Заявка удалена' });
});

app.use((err, _req, res, _next) => {
  console.error('[MEKEN] Ошибка:', err);

  const status = Number(err.status || err.statusCode);
  const safeStatus = status >= 400 && status < 600 ? status : 500;

  res.status(safeStatus).json({
    error: safeStatus === 500 ? 'Внутренняя ошибка сервера' : (err.message || 'Ошибка запроса')
  });
});

initDatabase()
  .then(() => app.listen(PORT, () => console.log(`[MEKEN] Сервер запущен на http://localhost:${PORT}`)))
  .catch((err) => {
    console.error('[MEKEN] Ошибка БД:', err);
    process.exit(1);
  });
