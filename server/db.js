const { DatabaseSync } = require('node:sqlite');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

try {
  process.loadEnvFile(path.join(__dirname, '..', '.env'));
} catch {}

const file = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'store.db');
fs.mkdirSync(path.dirname(file), { recursive: true });

const db = new DatabaseSync(file);

db.exec(`
  PRAGMA journal_mode=WAL;
  PRAGMA foreign_keys=ON;

  CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    fullName TEXT,
    phone TEXT UNIQUE,
    email TEXT,
    city TEXT,
    carModel TEXT,
    pass TEXT,
    role TEXT DEFAULT 'customer'
  );

  CREATE TABLE IF NOT EXISTS sessions(
    token TEXT PRIMARY KEY,
    userId INTEGER,
    csrf TEXT,
    expires INTEGER
  );

  CREATE TABLE IF NOT EXISTS products(
    id INTEGER PRIMARY KEY,
    name TEXT,
    category TEXT,
    sku TEXT,
    priceSdg INTEGER,
    stock INTEGER,
    compatibility TEXT,
    partType TEXT DEFAULT 'original',
    vin TEXT DEFAULT '',
    active INTEGER DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS orders(
    id TEXT PRIMARY KEY,
    userId INTEGER,
    status TEXT,
    pay TEXT,
    data TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS settings(
    key TEXT PRIMARY KEY,
    value TEXT
  );

  CREATE TABLE IF NOT EXISTS audit(
    id INTEGER PRIMARY KEY,
    actor_label TEXT,
    action TEXT,
    entity_type TEXT,
    entity_id TEXT,
    ip_address TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS recovery_tokens(
    id INTEGER PRIMARY KEY,
    userId INTEGER NOT NULL,
    kind TEXT NOT NULL,
    codeHash TEXT NOT NULL,
    expires INTEGER NOT NULL,
    attempts INTEGER DEFAULT 0,
    used INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS recovery_lockouts(
    scope TEXT PRIMARY KEY,
    fails INTEGER DEFAULT 0,
    lockedUntil INTEGER DEFAULT 0,
    updatedAt INTEGER DEFAULT 0
  );
`);

// Safe migrations for pre-existing databases created before these columns existed
function ensureColumn(table, column, definition) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!cols.includes(column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

ensureColumn('users', 'email', 'TEXT');
ensureColumn('products', 'partType', "TEXT DEFAULT 'original'");
ensureColumn('products', 'vin', "TEXT DEFAULT ''");

const hash = (p, s = crypto.randomBytes(16).toString('hex')) =>
  s + ':' + crypto.scryptSync(p, s, 64).toString('hex');

function init() {
  const {
    ADMIN_PHONE: phone,
    ADMIN_PASSWORD: pw,
    ADMIN_EMAIL: email = '',
    ADMIN_FORCE_PASSWORD_SYNC: forceSync,
    STORE_PHONE: envStorePhone = '',
    WHATSAPP_PHONE: envWhatsappPhone = ''
  } = process.env;

  if (!phone || !pw || pw.length < 10) {
    throw new Error('ضع ADMIN_PHONE و ADMIN_PASSWORD (10 خانات على الأقل) في .env أو متغيرات البيئة');
  }

  const existingAdmin = db.prepare('SELECT id, role, email FROM users WHERE phone = ?').get(phone);
  if (!existingAdmin) {
    db.prepare(
      `INSERT INTO users(fullName, phone, email, pass, role) VALUES('المدير', ?, ?, ?, 'admin')`
    ).run(phone, email ? email.trim().toLowerCase() : null, hash(pw));
  } else if (forceSync === '1') {
    db.prepare(`UPDATE users SET pass = ?, role = 'admin', email = COALESCE(?, email) WHERE id = ?`).run(
      hash(pw),
      email ? email.trim().toLowerCase() : null,
      existingAdmin.id
    );
  } else {
    if (existingAdmin.role !== 'admin') {
      db.prepare(`UPDATE users SET role = 'admin' WHERE id = ?`).run(existingAdmin.id);
    }
    if (email && !existingAdmin.email) {
      db.prepare(`UPDATE users SET email = ? WHERE id = ?`).run(
        email.trim().toLowerCase(),
        existingAdmin.id
      );
    }
  }

  const s = db.prepare('INSERT OR IGNORE INTO settings VALUES(?, ?)');
  const defaults = {
    store_name: 'ود حميدة للاسبيرات الكورية واليابانية',
    store_phone: envStorePhone.trim(),
    whatsapp_phone: (envWhatsappPhone || envStorePhone).trim(),
    working_hours: 'السبت – الخميس • 8:00 ص – 8:00 م',
    usd_rate: '2500',
    shipping_fee: '10000',
    free_shipping_threshold: '150000',
    bankak_account_name: '',
    bankak_account_number: ''
  };
  for (const [k, v] of Object.entries(defaults)) {
    s.run(k, v);
  }

  // Replace the old placeholder demo phone automatically if STORE_PHONE is supplied via env
  const currentPhone = db.prepare(`SELECT value FROM settings WHERE key = 'store_phone'`).get()?.value;
  if (envStorePhone.trim() && (!currentPhone || currentPhone === '0912345678')) {
    db.prepare(`UPDATE settings SET value = ? WHERE key = 'store_phone'`).run(envStorePhone.trim());
  }
  const currentWa = db.prepare(`SELECT value FROM settings WHERE key = 'whatsapp_phone'`).get()?.value;
  if ((envWhatsappPhone || envStorePhone).trim() && (!currentWa || currentWa === '0912345678')) {
    db.prepare(`UPDATE settings SET value = ? WHERE key = 'whatsapp_phone'`).run(
      (envWhatsappPhone || envStorePhone).trim()
    );
  }
}

module.exports = { db, hash, init, file };
