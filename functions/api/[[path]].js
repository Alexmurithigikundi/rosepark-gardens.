// Rosepark Gardens API
// D1 binding: DB
// R2 binding: BUCKET
// Variable: ADMIN_EMAIL
// Secrets: ADMIN_PASSWORD, SESSION_SECRET

const enc = new TextEncoder();
const J = (o, s = 200, h = {}) =>
  new Response(JSON.stringify(o), {
    status: s,
    headers: { "Content-Type": "application/json", ...h }
  });

const hex = b =>
  [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");

const CATS = ["room", "food", "event", "garden", "gallery"];
const SUBS = ["Foods", "Accompaniments", "Buffet", "Drinks"];
const SETS = ["phone", "email", "address"];

async function sign(env, txt) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(env.SESSION_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(txt)));
}

async function same(a, b) {
  const x = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(String(a)))
  );
  const y = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(String(b)))
  );
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

async function isAdmin(req, env) {
  if (!env.SESSION_SECRET) return false;

  const cookie = req.headers.get("Cookie") || "";
  const match = cookie.match(/rp_session=(\d+)\.([a-f0-9]+)/);

  if (!match || Date.now() > Number(match[1])) return false;

  return same(match[2], await sign(env, match[1]));
}

function clean(b) {
  const title = String(b.title || "").trim().slice(0, 120);
  if (!title) return { error: "Title is required" };

  if (!CATS.includes(b.category)) {
    return { error: "Invalid category" };
  }

  const price =
    b.price === "" || b.price == null
      ? null
      : Math.round(Number(b.price));

  if (price !== null && !(price >= 0 && price <= 10000000)) {
    return { error: "Price is not valid" };
  }

  const date = b.event_date ? String(b.event_date) : null;
  if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return { error: "Date is not valid" };
  }

  const img = b.image_key ? String(b.image_key) : null;
  if (img && !/^[a-f0-9]{40}\.(jpg|png|webp)$/.test(img)) {
    return { error: "Invalid image" };
  }

  return {
    category: b.category,
    sub: b.category === "food" && SUBS.includes(b.subcategory)
      ? b.subcategory
      : null,
    title,
    desc: String(b.description || "").slice(0, 1000),
    price,
    avail: b.available === 0 || b.available === false ? 0 : 1,
    date,
    img
  };
}

async function dropImage(env, key) {
  if (!key) return;

  const result = await env.DB.prepare(
    "SELECT COUNT(*) AS c FROM items WHERE image_key = ?"
  ).bind(key).first();

  if (result && result.c === 0) {
    await env.BUCKET.delete(key);
    await env.DB.prepare(
      "DELETE FROM images WHERE key = ?"
    ).bind(key).run();
  }
}

export async function onRequest({ request, env, params }) {
  const path = (params.path || []).join("/");
  const method = request.method;
  const db = env.DB;
  let admin = false;

  try {
    if (!db) {
      return J({
        error: "Setup problem: D1 binding DB is missing."
      }, 500);
    }

    // PUBLIC: serve uploaded images from R2
    if (path.startsWith("img/") && method === "GET") {
      if (!env.BUCKET) {
        return new Response("Image storage is not configured", {
          status: 500
        });
      }

      const key = path.slice(4);

      if (!/^[a-f0-9]{40}\.(jpg|png|webp)$/.test(key)) {
        return new Response("Invalid image", { status: 400 });
      }

      const object = await env.BUCKET.get(key);
      if (!object) return new Response("Image not found", { status: 404 });

      const headers = new Headers();
      object.writeHttpMetadata(headers);
      headers.set("Cache-Control", "public, max-age=31536000, immutable");
      headers.set("X-Content-Type-Options", "nosniff");

      return new Response(object.body, { headers });
    }

    // PUBLIC: website content
    if (path === "content" && method === "GET") {
      const items = await db.prepare(
        `SELECT id, category, subcategory, title, description,
        price, available, event_date, image_key, sort
        FROM items ORDER BY sort, id`
      ).all();

      const settingsResult = await db.prepare(
        "SELECT key, value FROM settings"
      ).all();

      const settings = {};
      for (const row of settingsResult.results || []) {
        settings[row.key] = row.value;
      }

      return J(
        { items: items.results || [], settings },
        200,
        { "Cache-Control": "public, max-age=30" }
      );
    }

    // CHECK LOGIN
    if (path === "me" && method === "GET") {
      return J({ admin: await isAdmin(request, env) });
    }

    // ADMIN LOGIN
    if (path === "login" && method === "POST") {
      if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
        return J({
          error: "Setup problem: ADMIN_EMAIL, ADMIN_PASSWORD or SESSION_SECRET is missing."
        }, 500);
      }

      const body = await request.json().catch(() => ({}));

      const emailOK = await same(
        String(body.email || "").trim().toLowerCase(),
        String(env.ADMIN_EMAIL).trim().toLowerCase()
      );

      const passwordOK = await same(
        body.password || "",
        env.ADMIN_PASSWORD
      );

      if (!emailOK || !passwordOK) {
        await new Promise(resolve => setTimeout(resolve, 600));
        return J({ error: "Wrong email or password" }, 401);
      }

      const expiry = String(Date.now() + 7 * 864e5);
      const signature = await sign(env, expiry);

      return J({ ok: true }, 200, {
        "Set-Cookie":
          `rp_session=${expiry}.${signature}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`
      });
    }

    // ADMIN LOGOUT
    if (path === "logout" && method === "POST") {
      return J({ ok: true }, 200, {
        "Set-Cookie":
          "rp_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"
      });
    }

    // ALL REMAINING ROUTES REQUIRE ADMIN LOGIN
    admin = await isAdmin(request, env);

    if (!admin) {
      return J({ error: "Not logged in. Please log in again." }, 401);
    }

    if (request.headers.get("X-Requested-With") !== "rosepark") {
      return J({ error: "Bad request" }, 403);
    }

    // UPLOAD IMAGE
    if (path === "upload" && method === "POST") {
      if (!env.BUCKET) {
        return J({
          error: "Setup problem: R2 binding BUCKET is missing."
        }, 500);
      }

      const form = await request.formData();
      const file = form.get("file");

      if (!file || typeof file === "string") {
        return J({ error: "No image file received" }, 400);
      }

      if (file.size > 5 * 1024 * 1024) {
        return J({ error: "Image is too large. Maximum size is 5 MB." }, 413);
      }

      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);

      let ext = "";
      let contentType = "";

      if (bytes[0] === 0xff && bytes[1] === 0xd8) {
        ext = "jpg";
        contentType = "image/jpeg";
      } else if (
        bytes[0] === 0x89 &&
        bytes[1] === 0x50 &&
        bytes[2] === 0x4e &&
        bytes[3] === 0x47
      ) {
        ext = "png";
        contentType = "image/png";
      } else if (
        bytes[0] === 0x52 &&
        bytes[1] === 0x49 &&
        bytes[8] === 0x57 &&
        bytes[9] === 0x45
      ) {
        ext = "webp";
        contentType = "image/webp";
      } else {
        return J({
          error: "Only JPG, PNG and WebP images are allowed."
        }, 415);
      }

      const key =
        hex(await crypto.subtle.digest("SHA-256", buffer)).slice(0, 40) +
        "." + ext;

      const existing = await db.prepare(
        "SELECT key FROM images WHERE key = ?"
      ).bind(key).first();

      if (!existing) {
        await env.BUCKET.put(key, buffer, {
          httpMetadata: { contentType }
        });

        await db.prepare(
          "INSERT INTO images(key) VALUES(?)"
        ).bind(key).run();
      }

      return J({ key, url: "/api/img/" + key });
    }

    // CREATE ITEM
    if (path === "items" && method === "POST") {
      const value = clean(await request.json());
      if (value.error) return J(value, 400);

      const result = await db.prepare(
        `INSERT INTO items
        (category, subcategory, title, description, price,
        available, event_date, image_key)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        value.category,
        value.sub,
        value.title,
        value.desc,
        value.price,
        value.avail,
        value.date,
        value.img
      ).run();

      return J({ ok: true, id: result.meta.last_row_id });
    }

    // UPDATE OR DELETE ITEM
    const match = path.match(/^items\/(\d+)$/);

    if (match && method === "PUT") {
      const id = Number(match[1]);

      const old = await db.prepare(
        "SELECT image_key FROM items WHERE id = ?"
      ).bind(id).first();

      if (!old) return J({ error: "Item not found" }, 404);

      const value = clean(await request.json());
      if (value.error) return J(value, 400);

      await db.prepare(
        `UPDATE items SET category=?, subcategory=?, title=?,
        description=?, price=?, available=?, event_date=?,
        image_key=? WHERE id=?`
      ).bind(
        value.category,
        value.sub,
        value.title,
        value.desc,
        value.price,
        value.avail,
        value.date,
        value.img,
        id
      ).run();

      if (old.image_key && old.image_key !== value.img) {
        await dropImage(env, old.image_key);
      }

      return J({ ok: true });
    }

    if (match && method === "DELETE") {
      const id = Number(match[1]);

      const old = await db.prepare(
        "SELECT image_key FROM items WHERE id = ?"
      ).bind(id).first();

      if (!old) return J({ error: "Item not found" }, 404);

      await db.prepare(
        "DELETE FROM items WHERE id = ?"
      ).bind(id).run();

      await dropImage(env, old.image_key);

      return J({ ok: true });
    }

    // UPDATE CONTACT SETTINGS
    if (path === "settings" && method === "PUT") {
      const body = await request.json();

      for (const key of SETS) {
        if (typeof body[key] === "string") {
          await db.prepare(
            `INSERT INTO settings(key, value) VALUES(?, ?)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value`
          ).bind(key, body[key].trim().slice(0, 300)).run();
        }
      }

      return J({ ok: true });
    }

    return J({ error: "API route not found" }, 404);

  } catch (error) {
    const message = admin
      ? "Server error: " + String(error?.message || error).slice(0, 200)
      : "Server error";

    return J({ error: message }, 500);
  }
}
