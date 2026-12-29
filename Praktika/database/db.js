const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
require('dotenv').config();

const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME || 'meken_db',
  user: process.env.DB_USER || 'meken_user',
  password: process.env.DB_PASSWORD || '',
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
});

async function runMigrations() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version VARCHAR(100) PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  const migrationsDir = path.join(__dirname, 'migrations');
  // The shipped 008 migration still writes the original uppercase states.
  // Keep the requested filename while applying it after 008 and before 009.
  const migrations = fs
    .readdirSync(migrationsDir)
    .filter((name) => name.endsWith('.sql'))
    .sort((a, b) => {
      const key = (f) => (f === '004_tz_full.sql' ? '008_zz_tz_full.sql' : f);
      return key(a) < key(b) ? -1 : 1;
    });

  for (const file of migrations) {
    const version = file.replace(/\.sql$/, '');
    const applied = await pool.query('SELECT version FROM schema_migrations WHERE version = $1', [version]);
    if (applied.rows.length) continue;

    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [version]);
      await client.query('COMMIT');
      console.log(`[MEKEN] Миграция ${version} применена`);
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  }
}

async function ensureAdmin() {
  const adminEmail = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const adminPass = process.env.ADMIN_PASSWORD || '';

  if (!adminEmail || !adminPass) {
    console.warn('[MEKEN] ADMIN_EMAIL или ADMIN_PASSWORD не заданы. Администратор не создан.');
    return;
  }

  const { rows } = await pool.query('SELECT id, role FROM users WHERE email = $1', [adminEmail]);

  if (!rows.length) {
    const hash = await bcrypt.hash(adminPass, 12);
    await pool.query(
      `INSERT INTO users (first_name, last_name, email, phone, password_hash, role, status)
       VALUES ($1, $2, $3, $4, $5, 'admin', 'ACTIVE')`,
      [
        process.env.ADMIN_FIRST_NAME || 'Администратор',
        process.env.ADMIN_LAST_NAME || 'MEKEN',
        adminEmail,
        process.env.ADMIN_PHONE || '+77000000000',
        hash,
      ],
    );
    console.log(`[MEKEN] Создан администратор: ${adminEmail}`);
    return;
  }

  if (rows[0].role !== 'admin') throw Error('ADMIN_EMAIL уже занят обычным пользователем');
}

async function initDatabase() {
  await runMigrations();
  await ensureAdmin();
}

module.exports = { pool, initDatabase };
