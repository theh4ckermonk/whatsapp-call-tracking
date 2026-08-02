import initSqlJs from 'sql.js';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DB_PATH = path.join(__dirname, '..', '..', 'storage', 'forensic.db');

let dbInstance = null;

/**
 * Initialize the SQLite database (sql.js — pure JS, no native deps).
 * Creates all tables and indexes if they don't exist.
 */
export async function initDb() {
  if (dbInstance) return dbInstance;

  // Ensure storage directory exists
  const storageDir = path.dirname(DB_PATH);
  if (!fs.existsSync(storageDir)) {
    fs.mkdirSync(storageDir, { recursive: true });
  }

  const SQL = await initSqlJs();

  // Load existing DB file if present, otherwise create new
  let db;
  if (fs.existsSync(DB_PATH)) {
    const buffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(buffer);
  } else {
    db = new SQL.Database();
  }

  // Create tables
  db.run(`
    CREATE TABLE IF NOT EXISTS voip_captures (
      id              TEXT PRIMARY KEY,
      mode            TEXT NOT NULL,
      status          TEXT DEFAULT 'running',
      operator        TEXT DEFAULT 'investigator',
      started_at      TEXT DEFAULT (datetime('now')),
      stopped_at      TEXT,
      total_packets   INTEGER DEFAULT 0,
      total_bytes     INTEGER DEFAULT 0,
      total_sessions  INTEGER DEFAULT 0,
      source_file     TEXT,
      interface_name  TEXT,
      consent_given   INTEGER DEFAULT 0,
      notes           TEXT DEFAULT ''
    );
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS voip_sessions (
      id              TEXT PRIMARY KEY,
      capture_id      TEXT NOT NULL,
      source          TEXT NOT NULL,
      source_file     TEXT,
      src_ip          TEXT,
      dst_ip          TEXT,
      src_port        INTEGER,
      dst_port        INTEGER,
      protocol        TEXT DEFAULT 'UDP',
      packet_count    INTEGER DEFAULT 0,
      byte_count      INTEGER DEFAULT 0,
      first_seen      TEXT,
      last_seen       TEXT,
      duration_ms     INTEGER DEFAULT 0,
      direction       TEXT DEFAULT 'unknown',
      geo_city        TEXT,
      geo_region      TEXT,
      geo_country     TEXT,
      geo_lat         REAL,
      geo_lng         REAL,
      geo_isp         TEXT,
      created_at      TEXT DEFAULT (datetime('now'))
    );
  `);

  db.run(`
    CREATE INDEX IF NOT EXISTS idx_voip_sessions_capture
    ON voip_sessions(capture_id);
  `);

  db.run(`
    CREATE INDEX IF NOT EXISTS idx_voip_sessions_first_seen
    ON voip_sessions(first_seen);
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS audit_log (
      id          INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp   TEXT DEFAULT (datetime('now')),
      action      TEXT NOT NULL,
      operator    TEXT DEFAULT 'investigator',
      ip_address  TEXT,
      details     TEXT,
      capture_id  TEXT
    );
  `);

  db.run(`
    CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp
    ON audit_log(timestamp);
  `);

  dbInstance = db;
  console.log('[DB] SQLite database initialized');
  return db;
}

/**
 * Get the current database instance.
 */
export function getDb() {
  if (!dbInstance) {
    throw new Error('Database not initialized. Call initDb() first.');
  }
  return dbInstance;
}

/**
 * Persist the in-memory database to disk.
 */
export function saveDb() {
  if (!dbInstance) return;
  const data = dbInstance.export();
  const buffer = Buffer.from(data);
  fs.writeFileSync(DB_PATH, buffer);
}

/**
 * Helper: run a query and return all rows as an array of objects.
 */
export function queryAll(sql, params = []) {
  const db = getDb();
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const results = [];
  while (stmt.step()) {
    results.push(stmt.getAsObject());
  }
  stmt.free();
  return results;
}

/**
 * Helper: run a query and return the first row as an object, or null.
 */
export function queryOne(sql, params = []) {
  const results = queryAll(sql, params);
  return results.length > 0 ? results[0] : null;
}

/**
 * Helper: execute a statement (INSERT, UPDATE, DELETE).
 */
export function execute(sql, params = []) {
  const db = getDb();
  db.run(sql, params);
  saveDb();
}
