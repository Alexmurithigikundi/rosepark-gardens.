// Rosepark Gardens API (Cloudflare Pages Function). Bindings needed: DB (D1), BUCKET (R2).
// Variables: ADMIN_EMAIL. Secrets: ADMIN_PASSWORD, SESSION_SECRET.
// Same features as before. Only change: a logged-in admin now sees the REAL reason for a failure.

const enc = new TextEncoder();
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { 'Content-Type': 'application/json', ...h } });
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const CATS = ['room', 'food', 'event', 'garden', 'gallery'];
const SUBS = ['Foods', 'Accompaniments', 'Buffet', 'Drinks'];
const SETS = ['phone', 'email', 'address'];

async function sign(env, txt) {
  const k = await crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(txt)));
}

async function same(a, b) { // constant-time comparison
  const x = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(String(a))));
  const y = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(String(b))));
  let d = 0;
  for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}

async function isAdmin(req, env) {
  if (!env.SESSION_SECRET) return false;
  const m = (req.headers.get('Cookie') || '').match(/rp_session=(\d+)\.([a-f0-9]+)/);
  if (!m || Date.now() > +m[1]) return false;
  return same(m[2], await sign(env, m[1]));
}

function clean(b) {
  const title = String(b.title || '').trim().slice(0, 120);
  if (!title) return { error: 'Title is required' };
  if (!CATS.includes(b.category)) return { error: 'Bad category' };
  const price = b.price === '' || b.price == null ? null : Math.round(Number(b.price));
  if (price !== null && !(price >= 0 && price <= 10000000)) return { error: 'Price is not valid' };
  const date = b.event_date ? String(b.event_date) : null;
  if (date && !/^\d{4}-\d\d-\d\d$/.test(date)) return { error: 'Date is not valid' };
  const img = b.image_key ? String(b.image_key) : null;
  if (img && !/^[a-f0-9]{40}\.(jpg|png|webp)$/.test(img)) return { error: 'Bad image' };
  return {
    category: b.category,
    sub: b.category === 'food' && SUBS.includes(b.subcategory) ? b.subcategory : null,
    title,
    desc: String(b.description || '').slice(0, 1000),
    price,
    avail: b.available === 0 || b.available === false ? 0 : 1,
    date,
    img
  };
}

// Delete an image from R2 only when no item uses it any more
async function dropImage(env, key) {
  if (!key) return;
  const r = await env.DB.prepare('SELECT COUNT(*) AS c FROM items WHERE image_key=?').bind(key).first();
  if (r.c === 0) {
    await env.BUCKET.delete(key);
    await env.DB.prepare('DELETE FROM images WHERE key=?').bind(key).run();
  }
}

export async function onRequest({ request, env, params }) {
  const p = (params.path || []).join('/'), m = request.method, db = env.DB;
  let admin = false;
  try {
    // ---------- setup checks (clear messages instead of a vague failure) ----------
    if (!env.DB) return J({ error: 'Setup problem: the DB binding (D1) is missing in Cloudflare.' }, 500);

    // ---------- public ----------
    if (p === 'content' && m === 'GET') {
      const items = await db.prepare('SELECT id,category,subcategory,title,description,price,available,event_date,image_key,sort FROM items ORDER BY sort,id').all();
      const set = await db.prepare('SELECT key,value FROM settings').all();
      const settings = {};
      set.results.forEach(r => settings[r.key] = r.value);
      return J({ items: items.results, settings }, 200, { 'Cache-Control': 'public, max-age=30' });
    }

    if (p === 'me') return J({ admin: await isAdmin(request, env) });

    if (p === 'login' && m === 'POST') {
      if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
        return J({ error: 'Setup problem: ADMIN_EMAIL, ADMIN_PASSWORD or SESSION_SECRET is missing.' }, 500);
      }
      const b = await request.json().catch(() => ({}));
      const okE = await same(String(b.email || '').trim().toLowerCase(), String(env.ADMIN_EMAIL).trim().toLowerCase());
      const okP = await same(b.password || '', env.ADMIN_PASSWORD);
      if (!(okE && okP)) {
        await new Promise(r => setTimeout(r, 600));
        return J({ error: 'Wrong email or password' }, 401);
      }
      const exp = String(Date.now() + 7 * 864e5);
      return J({ ok: true }, 200, { 'Set-Cookie': `rp_session=${exp}.${await sign(env, exp)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800` });
    }

    if (p === 'logout' && m === 'POST') {
      return J({ ok: true }, 200, { 'Set-Cookie': 'rp_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0' });
    }

    // ---------- admin only ----------
    if (!(await isAdmin(request, env))) return J({ error: 'Not logged in' }, 401);
    admin = true;
    if (request.headers.get('X-Requested-With') !== 'rosepark') return J({ error: 'Bad request' }, 403);

    if (p === 'upload' && m === 'POST') {
      if (!env.BUCKET) return J({ error: 'Setup problem: the BUCKET binding (R2) is missing in Cloudflare.' }, 500);
      const f = (await request.formData()).get('file');
      if (!f || typeof f === 'string') return J({ error: 'No file received' }, 400);
      if (f.size > 5 * 1024 * 1024) return J({ error: 'File is too large (max 5 MB)' }, 413);
      const buf = await f.arrayBuffer(), u = new Uint8Array(buf);
      let ext = null, ct = null;
      if (u[0] === 0xFF && u[1] === 0xD8) { ext = 'jpg'; ct = 'image/jpeg'; }
      else if (u[0] === 0x89 && u[1] === 0x50 && u[2] === 0x4E && u[3] === 0x47) { ext = 'png'; ct = 'image/png'; }
      else if (u[0] === 0x52 && u[1] === 0x49 && u[8] === 0x57 && u[9] === 0x45) { ext = 'webp'; ct = 'image/webp'; }
      if (!ext) return J({ error: 'Only JPG, PNG or WebP images are allowed' }, 415);
      const key = hex(await crypto.subtle.digest('SHA-256', buf)).slice(0, 40) + '.' + ext; // same file = same key (no duplicates)
      const have = await db.prepare('SELECT key FROM images WHERE key=?').bind(key).first();
      if (!have) {
        await env.BUCKET.put(key, buf, { httpMetadata: { contentType: ct } });
        await db.prepare('INSERT INTO images(key) VALUES(?)').bind(key).run();
      }
      return J({ key, url: '/img/' + key });
    }

    if (p === 'items' && m === 'POST') {
      const v = clean(await request.json());
      if (v.error) return J(v, 400);
      const r = await db.prepare('INSERT INTO items(category,subcategory,title,description,price,available,event_date,image_key) VALUES(?,?,?,?,?,?,?,?)')
        .bind(v.category, v.sub, v.title, v.desc, v.price, v.avail, v.date, v.img).run();
      return J({ ok: true, id: r.meta.last_row_id });
    }

    const mm = p.match(/^items\/(\d+)$/);
    if (mm && m === 'PUT') {
      const id = +mm[1], old = await db.prepare('SELECT image_key FROM items WHERE id=?').bind(id).first();
      if (!old) return J({ error: 'Not found' }, 404);
      const v = clean(await request.json());
      if (v.error) return J(v, 400);
      await db.prepare('UPDATE items SET category=?,subcategory=?,title=?,description=?,price=?,available=?,event_date=?,image_key=? WHERE id=?')
        .bind(v.category, v.sub, v.title, v.desc, v.price, v.avail, v.date, v.img, id).run();
      if (old.image_key && old.image_key !== v.img) await dropImage(env, old.image_key);
      return J({ ok: true });
    }

    if (mm && m === 'DELETE') {
      const id = +mm[1], old = await db.prepare('SELECT image_key FROM items WHERE id=?').bind(id).first();
      if (!old) return J({ error: 'Not found' }, 404);
      await db.prepare('DELETE FROM items WHERE id=?').bind(id).run();
      await dropImage(env, old.image_key);
      return J({ ok: true });
    }

    if (p === 'settings' && m === 'PUT') {
      const b = await request.json();
      for (const k of SETS) {
        if (typeof b[k] === 'string') {
          await db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').bind(k, b[k].trim().slice(0, 300)).run();
        }
      }
      return J({ ok: true });
    }

    return J({ error: 'Not found' }, 404);
  } catch (e) {
    // Visitors only ever see "Server error". A logged-in admin also sees the real reason.
    const msg = admin ? 'Server error: ' + String((e && e.message) || e).slice(0, 200) : 'Server error';
    return J({ error: msg }, 500);
  }
}
