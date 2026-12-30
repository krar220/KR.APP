const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { db, hash, init } = require('./db');

const WWW = path.join(__dirname, '..', 'www');
const PROD = process.env.NODE_ENV === 'production';

const all = (q, ...a) => db.prepare(q).all(...a);
const get = (q, ...a) => db.prepare(q).get(...a);
const run = (q, ...a) => db.prepare(q).run(...a);

class E extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const str = (v, max = 100, min = 1) => {
  if (typeof v !== 'string' || v.trim().length < min || v.length > max) {
    throw new E(400, 'بيانات غير صالحة');
  }
  return v.trim();
};

const int = (v, max = 1e10) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > max) {
    throw new E(400, 'رقم غير صالح');
  }
  return n;
};

const CATS = {
  brakes: 'الفرامل',
  engine: 'المحرك والفلاتر',
  electrical: 'الكهرباء والإضاءة',
  oils: 'الزيوت والصيانة'
};
const STATUS = ['new', 'processing', 'shipped', 'completed', 'cancelled'];
const PART_TYPES = ['original', 'aftermarket'];
const IMG = {
  brakes: 'brake_pads',
  engine: 'oil_filter',
  electrical: 'car_battery',
  oils: 'engine_oil'
};

const settings = () => Object.fromEntries(all('SELECT * FROM settings').map((r) => [r.key, r.value]));

const products = () =>
  all(
    'SELECT id, name, category, sku, priceSdg, stock, compatibility, partType, vin FROM products WHERE active=1 ORDER BY id DESC'
  ).map((p) => ({
    ...p,
    partType: PART_TYPES.includes(p.partType) ? p.partType : 'original',
    vin: p.vin || '',
    imageUrl: `/assets/${IMG[p.category] || 'oil_filter'}.jpg`
  }));

const orders = (w = '', ...a) =>
  all(`SELECT * FROM orders ${w} ORDER BY created_at DESC LIMIT 200`, ...a).map((r) => ({
    ...JSON.parse(r.data),
    id: r.id,
    status: r.status
  }));

const pub = (u) => ({
  id: u.id,
  fullName: u.fullName,
  phone: u.phone,
  email: u.email || '',
  city: u.city,
  carModel: u.carModel,
  role: u.role
});

const hits = new Map();
function limit(key, max, ms = 15 * 60e3) {
  const n = Date.now();
  const a = (hits.get(key) || []).filter((t) => n - t < ms);
  if (a.length >= max) {
    throw new E(429, 'محاولات كثيرة، حاول بعد قليل');
  }
  a.push(n);
  hits.set(key, a);
}

const sha = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');

function findUserByIdentifier(identifier) {
  const raw = identifier.trim();
  if (raw.includes('@')) {
    return get('SELECT * FROM users WHERE LOWER(email)=?', raw.toLowerCase());
  }
  return get('SELECT * FROM users WHERE phone=?', raw);
}

function cookie(res, v, age) {
  res.setHeader(
    'Set-Cookie',
    `sid=${v}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${age}${PROD ? '; Secure' : ''}`
  );
}

function login(res, u) {
  const t = crypto.randomBytes(32).toString('hex');
  const csrf = crypto.randomBytes(24).toString('hex');
  run('INSERT INTO sessions VALUES(?, ?, ?, ?)', sha(t), u.id, csrf, Date.now() + 864e5);
  cookie(res, t, 86400);
  return { user: pub(u), csrfToken: csrf };
}

const audit = (c, action, type, id, actorOverride) =>
  run(
    'INSERT INTO audit(actor_label, action, entity_type, entity_id, ip_address) VALUES(?, ?, ?, ?, ?)',
    actorOverride || c.user?.phone || '-',
    action,
    type,
    String(id),
    c.ip || '-'
  );

function buildWhatsappUrl(message) {
  const s = settings();
  const raw = String(s.whatsapp_phone || s.store_phone || process.env.WHATSAPP_PHONE || process.env.STORE_PHONE || '').replace(
    /[^0-9]/g,
    ''
  );
  if (!raw) return '';
  const intl = raw.startsWith('0') ? '249' + raw.slice(1) : raw;
  return `https://wa.me/${intl}?text=${encodeURIComponent(message)}`;
}

// Persistent lockout helpers for protected admin recovery
const ADMIN_LOCK_MAX_FAILS = 5;
const ADMIN_LOCK_DURATION_MS = 30 * 60 * 1000;

function checkLockout(scope) {
  const row = get('SELECT fails, lockedUntil FROM recovery_lockouts WHERE scope=?', scope);
  if (row && row.lockedUntil > Date.now()) {
    const mins = Math.max(1, Math.ceil((row.lockedUntil - Date.now()) / 60000));
    throw new E(429, `تم قفل الاستعادة مؤقتاً بسبب محاولات فاشلة. حاول بعد ${mins} دقيقة`);
  }
}

function recordRecoveryFailure(scope) {
  const now = Date.now();
  const row = get('SELECT fails, lockedUntil FROM recovery_lockouts WHERE scope=?', scope);
  const fails = row && row.lockedUntil <= now ? row.fails + 1 : row ? row.fails + 1 : 1;
  const lockedUntil = fails >= ADMIN_LOCK_MAX_FAILS ? now + ADMIN_LOCK_DURATION_MS : 0;
  run(
    `INSERT INTO recovery_lockouts(scope, fails, lockedUntil, updatedAt) VALUES(?, ?, ?, ?)
     ON CONFLICT(scope) DO UPDATE SET fails=excluded.fails, lockedUntil=excluded.lockedUntil, updatedAt=excluded.updatedAt`,
    scope,
    fails,
    lockedUntil,
    now
  );
  return { fails, locked: lockedUntil > now };
}

function clearRecoveryLockout(scope) {
  run('DELETE FROM recovery_lockouts WHERE scope=?', scope);
}

function verifyAdminRecoveryKey(c, providedKey) {
  const expectedKey = process.env.ADMIN_RECOVERY_KEY || '';
  if (!expectedKey || expectedKey.length < 16) {
    throw new E(
      503,
      'مفتاح استعادة الإدارة غير مُفعّل في متغيرات البيئة (ADMIN_RECOVERY_KEY بحد أدنى 16 حرفاً)'
    );
  }

  const ipScope = `admin_recovery:${c.ip || 'unknown'}`;
  const globalScope = 'admin_recovery:global';
  checkLockout(ipScope);
  checkLockout(globalScope);

  const key = str(providedKey, 256, 1);
  const a = Buffer.from(sha(key), 'hex');
  const b = Buffer.from(sha(expectedKey), 'hex');
  const valid = a.length === b.length && crypto.timingSafeEqual(a, b);

  if (!valid) {
    const rIp = recordRecoveryFailure(ipScope);
    const rGlobal = recordRecoveryFailure(globalScope);
    audit(c, 'admin_recovery_failed', 'admin', 'recovery', 'recovery-attempt');
    if (rIp.locked || rGlobal.locked) {
      audit(c, 'admin_recovery_locked', 'admin', 'recovery', 'recovery-attempt');
      throw new E(429, 'تم قفل استعادة الإدارة مؤقتاً لمدة 30 دقيقة بعد محاولات فاشلة متكررة');
    }
    throw new E(401, 'مفتاح الاستعادة غير صحيح');
  }

  clearRecoveryLockout(ipScope);
  clearRecoveryLockout(globalScope);
}

function product(b) {
  if (!CATS[b.category]) throw new E(400, 'تصنيف غير صالح');
  const partType = b.partType ? String(b.partType) : 'original';
  if (!PART_TYPES.includes(partType)) throw new E(400, 'نوع القطعة غير صالح');
  return [
    str(b.name, 150),
    b.category,
    str(b.sku, 60),
    int(b.priceSdg),
    int(b.stock, 1e6),
    str(b.compatibility || '', 300, 0),
    partType,
    str(b.vin || '', 60, 0)
  ];
}

function createOrder(c, b) {
  const s = settings();
  const pay = b.paymentMethod;
  if (!['cod', 'bankak'].includes(pay)) throw new E(400, 'طريقة دفع غير صالحة');
  if (!Array.isArray(b.items) || !b.items.length || b.items.length > 50) {
    throw new E(400, 'السلة غير صالحة');
  }
  const o = {
    customerName: str(b.customerName),
    customerPhone: str(b.customerPhone, 20, 9),
    city: str(b.city, 60),
    carModel: str(b.carModel || '', 100, 0),
    paymentMethod: pay
  };
  if (pay === 'bankak') {
    const r = b.receiptDataUrl;
    if (r && !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(r)) {
      throw new E(400, 'صورة الإشعار غير صالحة');
    }
    o.bankak = { transactionRef: str(b.bankakRef || '', 60, 0), receiptUrl: r || '' };
    if (!r && !o.bankak.transactionRef) throw new E(400, 'أرفق الإشعار أو رقم العملية');
  }
  db.exec('BEGIN IMMEDIATE');
  try {
    o.items = b.items.map((i) => {
      const qty = int(i.qty, 100);
      const p = get('SELECT * FROM products WHERE id=? AND active=1', int(i.productId));
      if (!qty || !p || !run('UPDATE products SET stock=stock-? WHERE id=? AND stock>=?', qty, p.id, qty).changes) {
        throw new E(400, 'الكمية غير متوفرة');
      }
      return { productId: p.id, name: p.name, qty, lineTotalSdg: p.priceSdg * qty };
    });
    const sub = o.items.reduce((a, i) => a + i.lineTotalSdg, 0);
    o.totalSdg = sub + (sub >= +s.free_shipping_threshold ? 0 : +s.shipping_fee);
    const id = 'WH-' + crypto.randomBytes(4).toString('hex').toUpperCase();
    run(
      'INSERT INTO orders(id, userId, status, pay, data) VALUES(?, ?, ?, ?, ?)',
      id,
      c.user?.id ?? null,
      'new',
      pay,
      JSON.stringify(o)
    );
    db.exec('COMMIT');
    return { order: { ...o, id, status: 'new' } };
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

function api(c, m, p, q, b, res) {
  const k = `${m} ${p}`;

  if (k === 'GET /api/store/config') {
    const s = settings();
    return {
      storeName: s.store_name,
      phone: s.store_phone || '',
      whatsappPhone: s.whatsapp_phone || s.store_phone || '',
      workingHours: s.working_hours || 'السبت – الخميس • 8:00 ص – 8:00 م',
      usdRate: +s.usd_rate,
      shippingFee: +s.shipping_fee,
      freeShippingThreshold: +s.free_shipping_threshold,
      bankakAccountName: s.bankak_account_name,
      bankakAccountNumber: s.bankak_account_number
    };
  }

  if (k === 'GET /api/categories') {
    const counts = Object.fromEntries(
      all('SELECT category, COUNT(*) as n FROM products WHERE active=1 GROUP BY category').map((r) => [
        r.category,
        Number(r.n)
      ])
    );
    return {
      categories: Object.entries(CATS).map(([slug, label]) => ({
        slug,
        label,
        count: counts[slug] || 0
      }))
    };
  }

  if (k === 'GET /api/products') return { products: products() };

  if (k === 'GET /api/auth/me') {
    return c.user
      ? { authenticated: true, user: pub(c.user), csrfToken: c.csrf }
      : { authenticated: false };
  }

  if (k === 'POST /api/auth/login' || k === 'POST /api/auth/admin/login') {
    limit('l' + c.ip, 10);
    const id = str(b.identifier, 120);
    const u = findUserByIdentifier(id);
    const pw = str(b.password, 100);
    const good =
      u && crypto.timingSafeEqual(Buffer.from(u.pass), Buffer.from(hash(pw, u.pass.split(':')[0])));
    const ok = good && (!p.includes('admin') || u.role === 'admin');
    audit(c, ok ? 'login' : 'login_failed', 'user', id);
    if (!ok) throw new E(401, 'بيانات الدخول غير صحيحة');
    return login(res, u);
  }

  if (k === 'POST /api/auth/register') {
    limit('r' + c.ip, 5);
    const phone = str(b.phone, 20, 9);
    const email = b.email ? str(b.email, 120, 5).toLowerCase() : null;
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new E(400, 'البريد الإلكتروني غير صالح');
    }
    if (get('SELECT 1 FROM users WHERE phone=?', phone)) {
      throw new E(409, 'الرقم مسجل مسبقاً');
    }
    if (email && get('SELECT 1 FROM users WHERE LOWER(email)=?', email)) {
      throw new E(409, 'البريد الإلكتروني مسجل مسبقاً');
    }
    run(
      'INSERT INTO users(fullName, phone, email, city, carModel, pass) VALUES(?, ?, ?, ?, ?, ?)',
      str(b.fullName),
      phone,
      email,
      str(b.city, 60),
      str(b.carModel || '', 100, 0),
      hash(str(b.password, 100, 8))
    );
    return login(res, get('SELECT * FROM users WHERE phone=?', phone));
  }

  // ==================== CUSTOMER RECOVERY ====================
  if (k === 'POST /api/auth/forgot-password') {
    limit('fp' + c.ip, 6);
    const identifier = str(b.identifier, 120, 4);
    const u = findUserByIdentifier(identifier);
    const requestRef = 'RC-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    // Always avoid revealing whether the account exists or exposing sensitive data
    if (u && u.role !== 'admin') {
      const code = String(crypto.randomInt(100000, 999999));
      const expires = Date.now() + 10 * 60 * 1000;
      run('UPDATE recovery_tokens SET used=1 WHERE userId=? AND kind=? AND used=0', u.id, 'password');
      run(
        'INSERT INTO recovery_tokens(userId, kind, codeHash, expires) VALUES(?, ?, ?, ?)',
        u.id,
        'password',
        sha(code),
        expires
      );
      audit(c, 'recovery_password_request', 'user', u.id, identifier);
    } else {
      audit(c, 'recovery_password_request_unknown', 'user', requestRef, identifier);
    }
    const waMsg = `مرحباً متجر ود حميدة، أطلب التحقق لاستعادة كلمة المرور.\nرقم الطلب: ${requestRef}\nالمعرّف: ${identifier}`;
    return {
      ok: true,
      requestRef,
      message:
        'إذا كان المعرّف مسجلاً لدينا، فقد تم تسجيل طلب استعادة كلمة المرور بنجاح. يمكنك متابعة طلب التحقق عبر واتساب دون مشاركة كلمة مرورك.',
      whatsappUrl: buildWhatsappUrl(waMsg)
    };
  }

  if (k === 'POST /api/auth/reset-password') {
    limit('rp' + c.ip, 8);
    const identifier = str(b.identifier, 120, 4);
    const code = str(b.code, 12, 4);
    const newPassword = str(b.newPassword, 100, 8);
    const u = findUserByIdentifier(identifier);
    if (!u || u.role === 'admin') {
      throw new E(400, 'رمز التحقق غير صالح أو منتهي الصلاحية');
    }
    const tok = get(
      'SELECT * FROM recovery_tokens WHERE userId=? AND kind=? AND used=0 ORDER BY id DESC LIMIT 1',
      u.id,
      'password'
    );
    if (!tok || tok.expires < Date.now() || tok.attempts >= 5) {
      throw new E(400, 'رمز التحقق غير صالح أو منتهي الصلاحية');
    }
    const a = Buffer.from(sha(code), 'hex');
    const bHash = Buffer.from(tok.codeHash, 'hex');
    if (a.length !== bHash.length || !crypto.timingSafeEqual(a, bHash)) {
      run('UPDATE recovery_tokens SET attempts=attempts+1 WHERE id=?', tok.id);
      audit(c, 'recovery_code_failed', 'user', u.id, identifier);
      throw new E(400, 'رمز التحقق غير صالح أو منتهي الصلاحية');
    }
    run('UPDATE recovery_tokens SET used=1 WHERE id=?', tok.id);
    run('UPDATE users SET pass=? WHERE id=?', hash(newPassword), u.id);
    run('DELETE FROM sessions WHERE userId=?', u.id);
    audit(c, 'password_reset', 'user', u.id, identifier);
    return {
      ok: true,
      message: 'تم إعادة تعيين كلمة المرور بنجاح. يمكنك تسجيل الدخول الآن بكلمة المرور الجديدة.'
    };
  }

  if (k === 'POST /api/auth/forgot-username') {
    limit('fu' + c.ip, 6);
    const identifier = str(b.identifier, 120, 4);
    const requestRef = 'UN-' + crypto.randomBytes(3).toString('hex').toUpperCase();
    const u = findUserByIdentifier(identifier);
    audit(
      c,
      u && u.role !== 'admin' ? 'recovery_username_request' : 'recovery_username_request_unknown',
      'user',
      u && u.role !== 'admin' ? u.id : requestRef,
      identifier
    );
    const waMsg = `مرحباً متجر ود حميدة، أطلب المساعدة لاستعادة اسم المستخدم / رقم الحساب.\nرقم الطلب: ${requestRef}\nالبيانات المرسلة: ${identifier}`;
    return {
      ok: true,
      requestRef,
      message:
        'تم استلام طلب استعادة اسم المستخدم. حفاظاً على خصوصية حسابك، لا نعرض بيانات الحساب قبل التحقق. يمكنك إرسال طلب التحقق عبر واتساب.',
      whatsappUrl: buildWhatsappUrl(waMsg)
    };
  }

  // ==================== ADMIN RECOVERY (ENV KEY ONLY) ====================
  if (k === 'POST /api/auth/admin/recovery/username') {
    limit('ar' + c.ip, 10);
    verifyAdminRecoveryKey(c, b.recoveryKey);
    const admin = get(`SELECT id, fullName, phone, email FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1`);
    if (!admin) throw new E(404, 'لا يوجد حساب مدير مسجل');
    audit(c, 'admin_recovery_username', 'admin', admin.id, admin.phone);
    return {
      ok: true,
      admin: {
        fullName: admin.fullName,
        phone: admin.phone,
        email: admin.email || ''
      },
      message: 'تم التحقق من مفتاح الاستعادة بنجاح.'
    };
  }

  if (k === 'POST /api/auth/admin/recovery/reset-password') {
    limit('ar' + c.ip, 10);
    verifyAdminRecoveryKey(c, b.recoveryKey);
    const newPassword = str(b.newPassword, 100, 10);
    const admin = get(`SELECT id, phone FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1`);
    if (!admin) throw new E(404, 'لا يوجد حساب مدير مسجل');
    run('UPDATE users SET pass=? WHERE id=?', hash(newPassword), admin.id);
    run('DELETE FROM sessions WHERE userId=?', admin.id);
    audit(c, 'admin_recovery_password_reset', 'admin', admin.id, admin.phone);
    return {
      ok: true,
      message: 'تم إعادة تعيين كلمة مرور الإدارة وإلغاء الجلسات السابقة بنجاح.'
    };
  }

  if (k === 'POST /api/auth/logout') {
    run('DELETE FROM sessions WHERE token=?', c.token);
    cookie(res, '', 0);
    return { ok: true };
  }

  if (k === 'POST /api/orders') {
    limit('o' + c.ip, 20);
    return createOrder(c, b);
  }

  if (k === 'GET /api/orders/mine') {
    if (!c.user) throw new E(401, 'سجل الدخول أولاً');
    return { orders: orders('WHERE userId=?', c.user.id) };
  }

  if (!p.startsWith('/api/admin/')) throw new E(404, 'غير موجود');
  if (c.user?.role !== 'admin') throw new E(403, 'غير مصرح');

  let x;
  if (k === 'GET /api/admin/overview') {
    const o = orders();
    return {
      kpis: {
        revenueSdg: o.filter((i) => i.status === 'completed').reduce((a, i) => a + i.totalSdg, 0),
        totalOrders: o.length,
        newOrders: o.filter((i) => i.status === 'new').length,
        bankakPending: o.filter(
          (i) => i.paymentMethod === 'bankak' && !i.bankak?.verification && i.status !== 'cancelled'
        ).length,
        lowStock: get('SELECT COUNT(*) n FROM products WHERE active=1 AND stock<5').n
      },
      recentOrders: o.slice(0, 8)
    };
  }

  if (k === 'GET /api/admin/orders') {
    const s = q.get('status');
    return { orders: STATUS.includes(s) ? orders('WHERE status=?', s) : orders() };
  }

  if (k === 'GET /api/admin/products') return { products: products() };
  if (k === 'GET /api/admin/settings') return { settings: settings() };
  if (k === 'GET /api/admin/audit-logs') {
    const lim = Math.min(200, Math.max(1, Number(q.get('limit')) || 80));
    return { logs: all('SELECT * FROM audit ORDER BY id DESC LIMIT ?', lim) };
  }

  if (k === 'PUT /api/admin/settings') {
    for (const key of Object.keys(settings())) {
      if (key in b) {
        const v = ['usd_rate', 'shipping_fee', 'free_shipping_threshold'].includes(key)
          ? String(int(b[key]))
          : str(String(b[key] ?? ''), 150, 0);
        run('UPDATE settings SET value=? WHERE key=?', v, key);
      }
    }
    audit(c, 'update', 'settings', '-');
    return { ok: true };
  }

  if (k === 'POST /api/admin/products') {
    const r = run(
      'INSERT INTO products(name, category, sku, priceSdg, stock, compatibility, partType, vin) VALUES(?, ?, ?, ?, ?, ?, ?, ?)',
      ...product(b)
    );
    audit(c, 'create', 'product', r.lastInsertRowid);
    return { ok: true, id: Number(r.lastInsertRowid) };
  }

  if ((x = p.match(/^\/api\/admin\/products\/(\d+)$/))) {
    if (m === 'PUT') {
      run(
        'UPDATE products SET name=?, category=?, sku=?, priceSdg=?, stock=?, compatibility=?, partType=?, vin=? WHERE id=?',
        ...product(b),
        +x[1]
      );
    } else if (m === 'DELETE') {
      run('UPDATE products SET active=0 WHERE id=?', +x[1]);
    } else {
      throw new E(404, 'غير موجود');
    }
    audit(c, m, 'product', x[1]);
    return { ok: true };
  }

  if (m === 'PATCH' && (x = p.match(/^\/api\/admin\/orders\/([\w-]+)\/(status|payment)$/))) {
    const r = get('SELECT * FROM orders WHERE id=?', x[1]);
    if (!r) throw new E(404, 'الطلب غير موجود');
    const o = JSON.parse(r.data);
    if (x[2] === 'status') {
      if (!STATUS.includes(b.status)) throw new E(400, 'حالة غير صالحة');
      if (r.status === 'cancelled') throw new E(400, 'الطلب ملغي');
      if (b.status === 'cancelled') {
        for (const i of o.items) run('UPDATE products SET stock=stock+? WHERE id=?', i.qty, i.productId);
      }
      run('UPDATE orders SET status=? WHERE id=?', b.status, r.id);
    } else {
      if (!o.bankak || !['verified', 'rejected'].includes(b.verificationStatus)) {
        throw new E(400, 'طلب غير صالح');
      }
      o.bankak.verification = b.verificationStatus;
      run('UPDATE orders SET data=? WHERE id=?', JSON.stringify(o), r.id);
    }
    audit(c, x[2], 'order', r.id);
    return { ok: true };
  }

  throw new E(404, 'غير موجود');
}

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.jpg': 'image/jpeg',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp'
};

init();

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

http
  .createServer(async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    if (PROD) res.setHeader('Strict-Transport-Security', 'max-age=31536000');

    try {
      const url = new URL(req.url, 'http://x');
      const p = url.pathname;

      if (p === '/health') {
        try {
          get('SELECT 1 AS ok');
          res.statusCode = 200;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store');
          return res.end(
            JSON.stringify({ status: 'ok', db: 'ok', uptime: Math.floor(process.uptime()) })
          );
        } catch {
          res.statusCode = 503;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          return res.end(JSON.stringify({ status: 'error', db: 'unavailable' }));
        }
      }

      if (!p.startsWith('/api/')) {
        const f = path.join(WWW, path.normalize(p === '/' ? 'index.html' : p));
        if (!f.startsWith(WWW + path.sep) || !TYPES[path.extname(f)] || !fs.existsSync(f)) {
          res.statusCode = 404;
          return res.end('Not found');
        }
        res.setHeader('Content-Type', TYPES[path.extname(f)]);
        if (path.basename(f) === 'admin.html' || path.basename(f) === 'sw.js') {
          res.setHeader('Cache-Control', 'no-store');
        }
        return fs.createReadStream(f).pipe(res);
      }

      // خلف وكيل الاستضافة: آخر عنوان في X-Forwarded-For هو الذي أضافه الوكيل
      const ip =
        (process.env.TRUST_PROXY && req.headers['x-forwarded-for']?.split(',').pop().trim()) ||
        req.socket.remoteAddress;
      const token = sha(/(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie || '')?.[1] || '');
      const s = get('SELECT * FROM sessions WHERE token=? AND expires>?', token, Date.now());
      const c = { ip, token, csrf: s?.csrf, user: s && get('SELECT * FROM users WHERE id=?', s.userId) };

      let body = {};
      if (req.method !== 'GET') {
        const o = req.headers.origin;
        if (o && new URL(o).host !== req.headers.host) throw new E(403, 'نطاق غير مسموح');
        const skipCsrf =
          /\/login$|\/register$|\/forgot-password$|\/reset-password$|\/forgot-username$|\/admin\/recovery\/(username|reset-password)$/.test(
            p
          );
        if (c.user && !skipCsrf && req.headers['x-csrf-token'] !== c.csrf) {
          throw new E(403, 'رمز الحماية غير صالح');
        }
        const parts = [];
        let n = 0;
        for await (const d of req) {
          if ((n += d.length) > 3e6) throw new E(413, 'الملف كبير جداً');
          parts.push(d);
        }
        if (n) {
          try {
            body = JSON.parse(Buffer.concat(parts));
          } catch {
            throw new E(400, 'طلب غير صالح');
          }
          if (!body || typeof body !== 'object') throw new E(400, 'طلب غير صالح');
        }
      }

      const out = api(c, req.method, p, url.searchParams, body, res);
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(JSON.stringify(out));
    } catch (e) {
      if (!e.status) console.error(e);
      res.statusCode = e.status || 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: e.status ? e.message : 'خطأ في الخادم' }));
    }
  })
  .listen(PORT, HOST, () => console.log(`ready on ${HOST}:${PORT}`));
