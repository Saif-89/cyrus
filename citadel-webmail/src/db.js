'use strict';

const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const pool = new Pool({
  connectionString: process.env.DATABASE_URL
    || `postgres://${process.env.POSTGRES_USER || 'cyrus'}:${process.env.POSTGRES_PASSWORD || 'cyrus'}@${process.env.POSTGRES_HOST || 'postgres'}:${process.env.POSTGRES_PORT || 5432}/${process.env.POSTGRES_DB || 'cyrus'}`,
  max: Number(process.env.PG_POOL_MAX || 10),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
  application_name: 'citadel-webmail',
});

pool.on('error', (error) => {
  console.error(JSON.stringify({
    level: 'error',
    service: 'citadel-webmail',
    msg: 'Unexpected PostgreSQL pool error',
    error: error.message,
  }));
});

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForDatabase(attempts = 30) {
  let lastError;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    try {
      await pool.query('SELECT 1');
      return;
    } catch (error) {
      lastError = error;
      if (attempt === attempts) break;
      await sleep(2000);
    }
  }
  throw new Error(`PostgreSQL was not ready after ${attempts} attempts: ${lastError?.message}`);
}

const schema = `
  CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';

  CREATE TABLE IF NOT EXISTS emails (
    id BIGSERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder VARCHAR(16) NOT NULL CHECK (folder IN ('inbox', 'sent')),
    from_name TEXT NOT NULL,
    from_email TEXT NOT NULL,
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE INDEX IF NOT EXISTS idx_emails_user_folder_created
    ON emails (user_id, folder, created_at DESC);
`;

async function seedDatabase() {
  const { rows } = await pool.query('SELECT COUNT(*)::int AS count FROM users');
  if (rows[0].count > 0) return;

  const commanderPassword = process.env.CYRUS_DEMO_PASSWORD || 'DefendTheRealm!';
  const scoutPassword = process.env.CYRUS_SCOUT_PASSWORD || 'ScoutTheHorde!';

  const [commanderHash, scoutHash] = await Promise.all([
    bcrypt.hash(commanderPassword, 12),
    bcrypt.hash(scoutPassword, 12),
  ]);

  const commander = await pool.query(
    `INSERT INTO users (email, name, password_hash)
     VALUES ($1, $2, $3) RETURNING id`,
    ['commander@cyrus.local', 'Cyrus Commander', commanderHash]
  );
  const scout = await pool.query(
    `INSERT INTO users (email, name, password_hash)
     VALUES ($1, $2, $3) RETURNING id`,
    ['scout@cyrus.local', 'Frontier Scout', scoutHash]
  );

  const commanderId = commander.rows[0].id;
  const scoutId = scout.rows[0].id;

  const dispatches = [
    [commanderId, 'inbox', 'War Council', 'council@cyrus.local', 'commander@cyrus.local',
      'The Iron Gate holds', 'Commander, the Iron Gate held through the night. Forge Inspection and Spy Catcher report no critical breaches. Keep the Watchtower lit.'],
    [commanderId, 'inbox', 'Frontier Scout', 'scout@cyrus.local', 'commander@cyrus.local',
      'Horde movement detected', 'A horde of malformed requests is massing near the eastern gate. Horde Assault simulations are advised before dawn.'],
    [commanderId, 'inbox', 'Supply Line Audit', 'quartermaster@cyrus.local', 'commander@cyrus.local',
      'Supply line sealed', 'The latest Supply Line Audit found no unpatched high-severity defects in the Citadel image. Rations and dependencies are secure.'],
    [commanderId, 'inbox', 'The Watchtower', 'watchtower@cyrus.local', 'commander@cyrus.local',
      'Night watch summary', 'CPU held at 18 percent, p95 latency stayed below 120 milliseconds, and no 5xx alarms were raised. The realm rests.'],
    [commanderId, 'sent', 'Cyrus Commander', 'commander@cyrus.local', 'scout@cyrus.local',
      'Hold the eastern pass', 'Scout, reinforce the eastern pass and report any anomaly to the War Horn immediately.'],
    [scoutId, 'inbox', 'Cyrus Commander', 'commander@cyrus.local', 'scout@cyrus.local',
      'Hold the eastern pass', 'Scout, reinforce the eastern pass and report any anomaly to the War Horn immediately.'],
    [scoutId, 'sent', 'Frontier Scout', 'scout@cyrus.local', 'commander@cyrus.local',
      'Eyes on the horde', 'Commander, the horde is probing the archives gate. I am watching the scrolls closely.'],
  ];

  for (const dispatch of dispatches) {
    await pool.query(
      `INSERT INTO emails
        (user_id, folder, from_name, from_email, to_email, subject, body, is_read, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() - ($9 || ' hours')::interval)`,
      [dispatch[0], dispatch[1], dispatch[2], dispatch[3], dispatch[4], dispatch[5], dispatch[6], dispatch[1] === 'sent', Math.floor(Math.random() * 72)]
    );
  }
}

async function initDb() {
  await waitForDatabase();
  await pool.query(schema);
  await seedDatabase();
  await seedSecurityAdmin();
}

async function seedSecurityAdmin() {
  const email = String(process.env.CYRUS_SECURITY_ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.CYRUS_SECURITY_ADMIN_PASSWORD || '';
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error('CYRUS_SECURITY_ADMIN_EMAIL must be a valid email address');
  }
  if (password.length < 20 || password.startsWith('CHANGE_ME')) {
    throw new Error('CYRUS_SECURITY_ADMIN_PASSWORD must be set to a unique secret of at least 20 characters');
  }

  const existing = await pool.query(
    'SELECT id FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
    [email]
  );
  if (existing.rows.length > 0) {
    await pool.query(
      "UPDATE users SET role = 'security_admin' WHERE id = $1",
      [existing.rows[0].id]
    );
    return;
  }

  const passwordHash = await bcrypt.hash(password, 12);
  await pool.query(
    `INSERT INTO users (email, name, password_hash, role)
     VALUES ($1, 'Security Administrator', $2, 'security_admin')
     ON CONFLICT (email) DO UPDATE SET role = 'security_admin'`,
    [email, passwordHash]
  );
}

async function findUserByEmail(email) {
  const { rows } = await pool.query(
    'SELECT id, email, name, password_hash, role FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1',
    [email]
  );
  return rows[0] || null;
}

async function listEmails(userId, folder) {
  const { rows } = await pool.query(
    `SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at
       FROM emails
      WHERE user_id = $1 AND folder = $2
      ORDER BY created_at DESC
      LIMIT 100`,
    [userId, folder]
  );
  return rows;
}

async function getEmail(userId, emailId) {
  const { rows } = await pool.query(
    `SELECT id, folder, from_name, from_email, to_email, subject, body, is_read, created_at
       FROM emails
      WHERE user_id = $1 AND id = $2
      LIMIT 1`,
    [userId, emailId]
  );
  return rows[0] || null;
}

async function markEmailRead(userId, emailId) {
  const { rows } = await pool.query(
    'UPDATE emails SET is_read = TRUE WHERE user_id = $1 AND id = $2 RETURNING id',
    [userId, emailId]
  );
  return rows.length > 0;
}

async function createEmail(userId, payload) {
  const { rows } = await pool.query(
    `INSERT INTO emails
      (user_id, folder, from_name, from_email, to_email, subject, body, is_read)
     VALUES ($1, 'sent', $2, $3, $4, $5, $6, TRUE)
     RETURNING id, folder, from_name, from_email, to_email, subject, body, is_read, created_at`,
    [userId, payload.fromName, payload.fromEmail, payload.toEmail, payload.subject, payload.body]
  );
  return rows[0];
}

async function deleteEmail(userId, emailId) {
  const { rowCount } = await pool.query(
    'DELETE FROM emails WHERE user_id = $1 AND id = $2',
    [userId, emailId]
  );
  return rowCount > 0;
}

async function countEmails(userId) {
  const { rows } = await pool.query(
    `SELECT folder, COUNT(*)::int AS count,
            COUNT(*) FILTER (WHERE is_read = FALSE)::int AS unread
       FROM emails
      WHERE user_id = $1
      GROUP BY folder`,
    [userId]
  );
  return rows;
}

module.exports = {
  pool,
  initDb,
  findUserByEmail,
  listEmails,
  getEmail,
  markEmailRead,
  createEmail,
  deleteEmail,
  countEmails,
};
