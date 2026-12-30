const { spawn } = require('child_process');
const os = require('os');
const path = require('path');
const fs = require('fs');
const assert = require('assert');

function runSuite(envExtra, testFn) {
  return new Promise((resolve, reject) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wh-'));
    const port = envExtra.PORT;
    const base = `http://127.0.0.1:${port}`;
    const s = spawn(process.execPath, [path.join(__dirname, '../server/server.js')], {
      env: {
        ...process.env,
        DB_PATH: path.join(dir, 't.db'),
        ADMIN_PHONE: '0900000000',
        ADMIN_PASSWORD: 'test-pass-123456',
        STORE_PHONE: '0955555555',
        NODE_ENV: 'test',
        ...envExtra
      }
    });
    const call = async (u, body, h = {}, method = body ? 'POST' : 'GET') => {
      const r = await fetch(base + u, {
        method,
        headers: body ? { 'Content-Type': 'application/json', ...h } : h,
        body: body ? JSON.stringify(body) : undefined
      });
      return { s: r.status, c: r.headers.get('set-cookie'), d: await r.json().catch(() => null) };
    };
    let done = false;
    s.stdout.once('data', async () => {
      try {
        await testFn({ base, call });
        done = true;
        resolve();
      } catch (e) {
        reject(e);
      } finally {
        s.kill();
      }
    });
    s.stderr.on('data', (d) => {
      if (!String(d).includes('Experimental')) process.stderr.write(d);
    });
    s.once('exit', (code) => {
      if (!done && code) reject(new Error(`server exited ${code}`));
    });
  });
}

(async () => {
  // Suite 1: Core security, products, categories, customer recovery, admin recovery with env key
  await runSuite(
    { PORT: '3999', ADMIN_RECOVERY_KEY: 'super-secret-recovery-key-2026' },
    async ({ base, call }) => {
      const health = await call('/health');
      assert.equal(health.s, 200);
      assert.equal(health.d.status, 'ok');
      assert.equal(health.d.db, 'ok');

      const cfg = await call('/api/store/config');
      assert.equal(cfg.s, 200);
      assert.equal(cfg.d.phone, '0955555555');

      assert.equal((await call('/api/admin/overview')).s, 403);
      assert.equal(
        (await call('/api/auth/admin/login', { identifier: '0900000000', password: 'wrong' })).s,
        401
      );

      const a = await call('/api/auth/admin/login', {
        identifier: '0900000000',
        password: 'test-pass-123456'
      });
      assert.equal(a.s, 200);
      const h = { cookie: a.c.split(';')[0] };
      const w = { ...h, 'x-csrf-token': a.d.csrfToken };

      const prod = {
        name: 'فحمات كورولا',
        category: 'brakes',
        sku: '58101-TEST',
        priceSdg: 1000,
        stock: 2,
        compatibility: 'تويوتا كورولا 2020',
        partType: 'aftermarket',
        vin: 'JTNBE46K'
      };
      assert.equal((await call('/api/admin/products', prod, h)).s, 403, 'CSRF');
      assert.equal(
        (await call('/api/admin/products', prod, { ...w, origin: 'https://evil.example' })).s,
        403,
        'CORS'
      );
      assert.equal((await call('/api/admin/products', prod, w)).s, 200);

      const cats = await call('/api/categories');
      assert.equal(cats.s, 200);
      assert.equal(cats.d.categories.find((c) => c.slug === 'brakes').count, 1);

      const prods = await call('/api/products');
      assert.equal(prods.d.products[0].partType, 'aftermarket');
      assert.equal(prods.d.products[0].vin, 'JTNBE46K');

      const u = await call('/api/auth/register', {
        fullName: 'عميل تجريبي',
        phone: '0911111111',
        email: 'cust@example.com',
        city: 'الخرطوم',
        password: 'password123'
      });
      assert.equal(u.s, 200);
      assert.equal((await call('/api/admin/overview', null, { cookie: u.c.split(';')[0] })).s, 403);

      // Customer recovery must not leak whether account exists or return codes
      const fp1 = await call('/api/auth/forgot-password', { identifier: '0911111111' });
      const fp2 = await call('/api/auth/forgot-password', { identifier: '0999999999' });
      assert.equal(fp1.s, 200);
      assert.equal(fp2.s, 200);
      assert.equal(fp1.d.message, fp2.d.message);
      assert.ok(!('code' in fp1.d));

      const fu = await call('/api/auth/forgot-username', { identifier: 'cust@example.com' });
      assert.equal(fu.s, 200);
      assert.ok(!JSON.stringify(fu.d).includes('0911111111'));

      const id = prods.d.products[0].id;
      const order = (q) =>
        call('/api/orders', {
          customerName: 'عميل',
          customerPhone: '0911111111',
          city: 'الخرطوم',
          paymentMethod: 'cod',
          items: [{ productId: id, qty: q }]
        });
      assert.equal((await order(5)).s, 400);
      assert.equal((await order(1)).d.order.totalSdg, 11000);
      assert.equal((await call('/api/admin/overview', null, h)).s, 200);
      assert.equal((await fetch(base + '/..%2f.env')).status, 404);

      // Admin recovery username + password reset with correct env key
      const recUser = await call('/api/auth/admin/recovery/username', {
        recoveryKey: 'super-secret-recovery-key-2026'
      });
      assert.equal(recUser.s, 200);
      assert.equal(recUser.d.admin.phone, '0900000000');

      const recReset = await call('/api/auth/admin/recovery/reset-password', {
        recoveryKey: 'super-secret-recovery-key-2026',
        newPassword: 'new-admin-password-2026'
      });
      assert.equal(recReset.s, 200);

      // Old session must be invalidated after password reset
      assert.equal((await call('/api/admin/overview', null, h)).s, 403);

      // Login with new password succeeds
      const a2 = await call('/api/auth/admin/login', {
        identifier: '0900000000',
        password: 'new-admin-password-2026'
      });
      assert.equal(a2.s, 200);

      // Admin recovery lockout after repeated bad keys
      let lastRec;
      for (let i = 0; i < 5; i++) {
        lastRec = await call('/api/auth/admin/recovery/username', { recoveryKey: 'wrong-key' });
      }
      assert.equal(lastRec.s, 429);

      // Login rate limit check
      let lastLogin;
      for (let i = 0; i < 10; i++) {
        lastLogin = await call('/api/auth/login', { identifier: 'x', password: 'y' });
      }
      assert.equal(lastLogin.s, 429);
    }
  );

  // Suite 2: Admin recovery disabled when ADMIN_RECOVERY_KEY is unset
  await runSuite({ PORT: '3998', ADMIN_RECOVERY_KEY: '' }, async ({ call }) => {
    const r = await call('/api/auth/admin/recovery/username', { recoveryKey: 'anything' });
    assert.equal(r.s, 503);
  });

  console.log('نجحت كل الفحوص');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
