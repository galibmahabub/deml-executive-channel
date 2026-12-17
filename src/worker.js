/**
 * DEML Student Body — NSU (Cloudflare Workers + D1 + R2)
 * Zero-dependency Web Crypto API Worker implementing the core REST API,
 * JWT (HS256) auth, D1 persistence, and R2 file uploads.
 *
 * Required bindings in wrangler.toml:
 *   - DB (D1 Database)
 *   - UPLOADS (R2 Bucket)
 * Required secrets (wrangler secret put ...):
 *   - JWT_SECRET
 *   - PRESIDENT_PASSWORD
 */

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64url(bytes) {
  let str = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) str += String.fromCharCode(arr[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64url(str) {
  str = str.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return `pbkdf2$${b64url(salt)}$${b64url(bits)}`;
}

async function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith('pbkdf2$')) return false;
  const [, saltB64, hashB64] = stored.split('$');
  const salt = unb64url(saltB64);
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return b64url(bits) === hashB64;
}

async function signJwt(payload, secret) {
  const header = b64url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const body = b64url(enc.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(`${header}.${body}`));
  return `${header}.${body}.${b64url(sig)}`;
}

async function verifyJwt(token, secret) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('HMAC', key, unb64url(sig), enc.encode(`${header}.${body}`));
  if (!ok) return null;
  const payload = JSON.parse(dec.decode(unb64url(body)));
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
  return payload;
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean);
  const allowOrigin = allowed.length === 0 ? '*' : (allowed.includes(origin) ? origin : allowed[0]);
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET,POST,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,Authorization',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
  };
}

function json(data, status, request, env, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(request, env), ...extraHeaders },
  });
}

function publicUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    designation: row.designation,
    role: row.role,
    avatarUrl: row.avatar_key ? `/api/files/${encodeURIComponent(row.avatar_key)}` : null,
  };
}

function getCookie(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const [k, ...rest] = part.trim().split('=');
    if (k === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

async function audit(env, event, details) {
  try {
    await env.DB.prepare('INSERT INTO audit_logs (ts, event, details) VALUES (?, ?, ?)')
      .bind(new Date().toISOString(), event, JSON.stringify(details || {})).run();
  } catch (_) {}
}

async function ensurePresidentSeed(env) {
  const existing = await env.DB.prepare("SELECT id FROM users WHERE role = 'PRESIDENT' LIMIT 1").first();
  if (existing) return;
  const pw = env.PRESIDENT_PASSWORD || 'ChangeMe123!';
  const id = crypto.randomUUID();
  const hash = await hashPassword(pw);
  await env.DB.prepare(
    'INSERT INTO users (id, username, password_hash, role, display_name, designation) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(id, 'president', hash, 'PRESIDENT', 'President', 'President').run();
}

async function getAuthUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  const token = bearer || getCookie(request, 'deml_session');
  if (!token) return null;
  const payload = await verifyJwt(token, env.JWT_SECRET);
  if (!payload || !payload.sub) return null;
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.sub).first();
  if (!user || (payload.tv || 0) !== (user.token_version || 0)) return null;
  return user;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {
      await ensurePresidentSeed(env);

      // Health
      if (path === '/api/health' && method === 'GET') {
        return json({ ok: true, time: Date.now() }, 200, request, env);
      }

      // Public Stats
      if (path === '/api/public/stats' && method === 'GET') {
        const users = (await env.DB.prepare('SELECT role FROM users').all()).results || [];
        return json({
          profileCount: users.length,
          executiveCount: users.filter(u => u.role === 'EXECUTIVE').length,
          onlineExecutiveCount: 0,
          subExecutiveCount: users.filter(u => u.role === 'SUB_EXECUTIVE').length,
        }, 200, request, env);
      }

      // Public Connectable List (President + Executives only)
      if (path === '/api/public/connectable' && method === 'GET') {
        const rows = (await env.DB.prepare(
          "SELECT id, display_name, designation, role FROM users WHERE role IN ('PRESIDENT', 'EXECUTIVE') ORDER BY CASE WHEN role = 'PRESIDENT' THEN 0 ELSE 1 END, display_name ASC"
        ).all()).results || [];
        return json(rows.map(r => ({ id: r.id, displayName: r.display_name, designation: r.designation, role: r.role, online: false })), 200, request, env);
      }

      // Auth: Login
      if (path === '/api/auth/login' && method === 'POST') {
        const { username, password } = await request.json();
        const user = await env.DB.prepare('SELECT * FROM users WHERE LOWER(username) = LOWER(?)').bind(String(username || '')).first();
        if (!user || !(await verifyPassword(String(password || ''), user.password_hash))) {
          await audit(env, 'auth.login_failed', { username });
          return json({ error: 'Invalid username or password.' }, 401, request, env);
        }
        const token = await signJwt({ sub: user.id, tv: user.token_version || 0, exp: Math.floor(Date.now() / 1000) + 7 * 86400 }, env.JWT_SECRET);
        await audit(env, 'auth.login_success', { userId: user.id, username: user.username });
        return json({ user: publicUser(user), token }, 200, request, env, {
          'Set-Cookie': `deml_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=${7 * 86400}`,
        });
      }

      // Auth: Logout
      if (path === '/api/auth/logout' && method === 'POST') {
        return json({ ok: true }, 200, request, env, {
          'Set-Cookie': 'deml_session=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0',
        });
      }

      // Public Profile Request
      if (path === '/api/profile-requests' && method === 'POST') {
        const b = await request.json();
        if (!b.name || !b.email || !b.phone) return json({ error: 'Name, email, and phone are required.' }, 400, request, env);
        const id = crypto.randomUUID();
        const role = ['EXECUTIVE', 'SUB_EXECUTIVE', 'MEMBER'].includes(String(b.role).toUpperCase()) ? String(b.role).toUpperCase() : 'MEMBER';
        await env.DB.prepare('INSERT INTO profile_requests (id, name, email, phone, role, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
          .bind(id, b.name, b.email, b.phone, role, 'pending', Date.now()).run();
        return json({ ok: true }, 201, request, env);
      }

      // Public Meeting Request
      if (path === '/api/meeting-requests' && method === 'POST') {
        const b = await request.json();
        if (!b.name || !b.organization || !b.designation || !b.contact || !b.reason || !b.connectToId) {
          return json({ error: 'All fields are required.' }, 400, request, env);
        }
        const target = await env.DB.prepare("SELECT * FROM users WHERE id = ? AND role IN ('PRESIDENT', 'EXECUTIVE')").bind(b.connectToId).first();
        if (!target) return json({ error: 'You can only request to connect with the President or an Executive.' }, 400, request, env);
        const id = crypto.randomUUID();
        const label = `${target.display_name} — ${target.designation}`;
        await env.DB.prepare('INSERT INTO meeting_requests (id, name, organization, designation, contact, reason, connect_to_id, connect_to_label, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
          .bind(id, b.name, b.organization, b.designation, b.contact, b.reason, target.id, label, 'pending', Date.now()).run();
        await audit(env, 'meeting_request.submitted', { requestId: id, connectToId: target.id });
        return json({ ok: true }, 201, request, env);
      }

      // R2 File Download (authenticated or avatar)
      if (path.startsWith('/api/files/') && method === 'GET') {
        const key = decodeURIComponent(path.slice('/api/files/'.length));
        const obj = await env.UPLOADS.get(key);
        if (!obj) return new Response('Not found', { status: 404, headers: corsHeaders(request, env) });
        const headers = new Headers(corsHeaders(request, env));
        obj.writeHttpMetadata(headers);
        return new Response(obj.body, { status: 200, headers });
      }

      // ---- Protected routes below ----
      const user = await getAuthUser(request, env);
      if (!user) return json({ error: 'Unauthorized' }, 401, request, env);

      // R2 File Upload
      if (path === '/api/uploads' && method === 'POST') {
        const form = await request.formData();
        const file = form.get('file');
        if (!file || typeof file === 'string') return json({ error: 'No file provided.' }, 400, request, env);
        const key = `${user.id}/${Date.now()}-${file.name.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
        await env.UPLOADS.put(key, file.stream(), { httpMetadata: { contentType: file.type || 'application/octet-stream' } });
        return json({ key, url: `/api/files/${encodeURIComponent(key)}`, name: file.name, mimeType: file.type, size: file.size }, 201, request, env);
      }

      // Executives
      if (path === '/api/executives' && method === 'GET') {
        const rows = (await env.DB.prepare('SELECT * FROM users').all()).results || [];
        return json(rows.map(r => ({ ...publicUser(r), online: false })), 200, request, env);
      }

      // Todos
      if (path === '/api/todos' && method === 'GET') {
        const rows = (await env.DB.prepare('SELECT id, content, done FROM todos WHERE user_id = ? ORDER BY created_at ASC').bind(user.id).all()).results || [];
        return json(rows.map(r => ({ id: r.id, content: r.content, done: !!r.done })), 200, request, env);
      }
      if (path === '/api/todos' && method === 'POST') {
        const { content } = await request.json();
        if (!content || !content.trim()) return json({ error: 'Task content is required.' }, 400, request, env);
        const id = crypto.randomUUID();
        await env.DB.prepare('INSERT INTO todos (id, user_id, content, done, created_at) VALUES (?, ?, ?, 0, ?)').bind(id, user.id, content.trim(), Date.now()).run();
        return json({ id, content: content.trim(), done: false }, 201, request, env);
      }

      // Announcements
      if (path === '/api/announcements' && method === 'GET') {
        const rows = (await env.DB.prepare('SELECT * FROM announcements ORDER BY created_at DESC').all()).results || [];
        return json(rows, 200, request, env);
      }
      if (path === '/api/announcements' && method === 'POST' && user.role === 'PRESIDENT') {
        const { title, body } = await request.json();
        const id = crypto.randomUUID();
        await env.DB.prepare('INSERT INTO announcements (id, author_id, title, body, created_at) VALUES (?, ?, ?, ?, ?)').bind(id, user.id, title, body, Date.now()).run();
        return json({ id, title, body, createdAt: Date.now() }, 201, request, env);
      }

      // President-only queues
      if (path === '/api/profile-requests' && method === 'GET' && user.role === 'PRESIDENT') {
        const rows = (await env.DB.prepare('SELECT * FROM profile_requests ORDER BY created_at DESC').all()).results || [];
        return json(rows, 200, request, env);
      }
      if (path === '/api/meeting-requests' && method === 'GET' && user.role === 'PRESIDENT') {
        const rows = (await env.DB.prepare('SELECT * FROM meeting_requests ORDER BY created_at DESC').all()).results || [];
        return json(rows, 200, request, env);
      }

      return json({ error: 'Not found' }, 404, request, env);
    } catch (err) {
      return json({ error: err.message || 'Internal error' }, 500, request, env);
    }
  },
};
