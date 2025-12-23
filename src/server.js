import Fastify from "fastify";
import cors from "@fastify/cors";
import jwt from "@fastify/jwt";
import multipart from "@fastify/multipart";
import bcrypt from "bcryptjs";
import { getPool } from "./db.js";
import { encryptString } from "./crypto.js";

const app = Fastify({ logger: { level: process.env.LOG_LEVEL || "info" } });

const PORT = Number(process.env.PORT || 8080);
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 16) {
  throw new Error("JWT_SECRET ausente ou muito curto (min 16)");
}

const MASTER_ADMINS = (process.env.MASTER_ADMINS || "")
  .split(",")
  .map(s => s.trim().toLowerCase())
  .filter(Boolean);

const ADMIN_INVITE_CODE = process.env.ADMIN_INVITE_CODE || "";

const pool = getPool();

async function migrate() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('user','admin')),
      status TEXT NOT NULL DEFAULT 'approved' CHECK (status IN ('pending','approved','disabled')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS kb_files (
      id SERIAL PRIMARY KEY,
      filename TEXT NOT NULL,
      mime TEXT,
      size_bytes BIGINT,
      uploaded_by INTEGER REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
  `);
}

function ok(res, data={}) { return Object.assign({ ok:true }, data); }
function fail(code, msg) { const e=new Error(msg); e.statusCode=code; return e; }

await app.register(cors, {
  origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map(s=>s.trim()) : true,
  credentials: true
});
await app.register(jwt, { secret: JWT_SECRET });
await app.register(multipart, { limits: { fileSize: 25 * 1024 * 1024 } });

app.decorate("authUser", async function(request) {
  try {
    await request.jwtVerify();
    return request.user;
  } catch {
    throw fail(401, "Unauthorized");
  }
});

function requireRole(role) {
  return async (request) => {
    const u = await app.authUser(request);
    if (u.role !== role) throw fail(403, "Forbidden");
    request.currentUser = u;
  };
}

app.get("/health", async () => ok(null, {
  service: "orkio-backend",
  env: process.env.NODE_ENV || "production",
  ts: new Date().toISOString()
}));

app.get("/api/public/config", async () => {
  // Expose minimal info for frontend
  const r = await pool.query("SELECT key, value FROM settings WHERE key='openai_key'");
  return ok(null, { openaiKeyStored: r.rowCount > 0 });
});

// --- Auth: user ---
app.post("/api/auth/register", async (request, reply) => {
  const { email, name, password } = request.body || {};
  if (!email || !name || !password) throw fail(400, "Campos obrigatórios: email, name, password");
  const em = String(email).trim().toLowerCase();
  const hash = await bcrypt.hash(String(password), 10);
  try {
    const result = await pool.query(
      "INSERT INTO users(email,name,password_hash,role,status) VALUES($1,$2,$3,'user','pending') RETURNING id,email,role,status",
      [em, String(name).trim(), hash]
    );
    reply.code(201);
    return ok(null, { user: result.rows[0], message: "Cadastro realizado. Aguardando aprovação do admin." });
  } catch (e) {
    if (String(e.message||"").includes("duplicate")) throw fail(409, "Email already exists");
    throw e;
  }
});

app.post("/api/auth/login", async (request) => {
  const { email, password } = request.body || {};
  if (!email || !password) throw fail(400, "Campos obrigatórios: email, password");
  const em = String(email).trim().toLowerCase();
  const r = await pool.query("SELECT id,email,name,password_hash,role,status FROM users WHERE email=$1 AND role='user'", [em]);
  if (!r.rowCount) throw fail(401, "Invalid credentials");
  const u = r.rows[0];
  const okPass = await bcrypt.compare(String(password), u.password_hash);
  if (!okPass) throw fail(401, "Invalid credentials");
  if (u.status !== "approved") throw fail(403, "User not approved");
  const token = app.jwt.sign({ sub: u.id, role: u.role, email: u.email, name: u.name });
  return ok(null, { token });
});

// --- Auth: admin ---
app.post("/api/admin/register", async (request, reply) => {
  const { email, name, password, inviteCode } = request.body || {};
  if (!email || !name || !password) throw fail(400, "Campos obrigatórios: email, name, password");
  const em = String(email).trim().toLowerCase();
  if (MASTER_ADMINS.length && !MASTER_ADMINS.includes(em)) throw fail(403, "Not allowed");
  if (ADMIN_INVITE_CODE && String(inviteCode||"") !== ADMIN_INVITE_CODE) throw fail(403, "Invalid invite code");
  const hash = await bcrypt.hash(String(password), 10);
  try {
    const result = await pool.query(
      "INSERT INTO users(email,name,password_hash,role,status) VALUES($1,$2,$3,'admin','approved') RETURNING id,email,role,status",
      [em, String(name).trim(), hash]
    );
    reply.code(201);
    return ok(null, { admin: result.rows[0] });
  } catch (e) {
    if (String(e.message||"").includes("duplicate")) throw fail(409, "Email already exists");
    throw e;
  }
});

app.post("/api/admin/login", async (request) => {
  const { email, password } = request.body || {};
  if (!email || !password) throw fail(400, "Campos obrigatórios: email, password");
  const em = String(email).trim().toLowerCase();
  const r = await pool.query("SELECT id,email,name,password_hash,role,status FROM users WHERE email=$1 AND role='admin'", [em]);
  if (!r.rowCount) throw fail(401, "Invalid credentials");
  const u = r.rows[0];
  const okPass = await bcrypt.compare(String(password), u.password_hash);
  if (!okPass) throw fail(401, "Invalid credentials");
  if (u.status !== "approved") throw fail(403, "Admin disabled");
  const token = app.jwt.sign({ sub: u.id, role: u.role, email: u.email, name: u.name });
  return ok(null, { token });
});

app.get("/api/me", { preHandler: [async (req)=>{ await app.authUser(req); }] }, async (request) => {
  const u = request.user;
  return ok(null, { me: u });
});

// --- Admin console ---
app.get("/api/admin/users", { preHandler: [requireRole("admin")] }, async () => {
  const r = await pool.query("SELECT id,email,name,role,status,created_at FROM users ORDER BY created_at DESC");
  return ok(null, { users: r.rows });
});

app.post("/api/admin/users/:id/approve", { preHandler: [requireRole("admin")] }, async (request) => {
  const id = Number(request.params.id);
  await pool.query("UPDATE users SET status='approved' WHERE id=$1 AND role='user'", [id]);
  return ok(null, {});
});

app.post("/api/admin/openai-key", { preHandler: [requireRole("admin")] }, async (request) => {
  const { apiKey } = request.body || {};
  if (!apiKey || typeof apiKey !== "string") throw fail(400, "apiKey obrigatório");
  const enc = encryptString(apiKey.trim());
  await pool.query(
    "INSERT INTO settings(key,value,updated_at) VALUES('openai_key',$1,now()) ON CONFLICT (key) DO UPDATE SET value=$1, updated_at=now()",
    [enc]
  );
  return ok(null, { stored: true });
});

app.post("/api/admin/kb/upload", { preHandler: [requireRole("admin")] }, async (request) => {
  const parts = request.parts();
  let saved = [];
  for await (const part of parts) {
    if (part.file) {
      const chunks = [];
      let size = 0;
      for await (const chunk of part.file) { chunks.push(chunk); size += chunk.length; }
      // We only store metadata for now
      const r = await pool.query(
        "INSERT INTO kb_files(filename,mime,size_bytes,uploaded_by) VALUES($1,$2,$3,$4) RETURNING id,filename",
        [part.filename, part.mimetype, size, request.currentUser.sub]
      );
      saved.push(r.rows[0]);
    }
  }
  return ok(null, { files: saved });
});

app.setErrorHandler((err, req, reply) => {
  const code = err.statusCode || 500;
  reply.code(code).send({ ok:false, error: err.message || "Internal Server Error" });
});

await migrate();
app.log.info("DB migrated");
await app.listen({ port: PORT, host: "0.0.0.0" });
