import pg from "pg";

const { Pool } = pg;

export function getPool() {
  const connectionString = process.env.DATABASE_URL || process.env.DATABASE_PUBLIC_URL || process.env.DATABASE_URL_PUBLIC || process.env.DATABASE_URL;
  if (!connectionString) {
    throw new Error("DATABASE_URL ausente");
  }
  return new Pool({ connectionString, ssl: process.env.PGSSLMODE === "require" ? { rejectUnauthorized: false } : undefined });
}
