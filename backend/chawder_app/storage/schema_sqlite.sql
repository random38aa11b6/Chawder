CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  created_at REAL NOT NULL, last_login_at REAL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  expires_at REAL NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, attempted_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS login_attempts_key ON login_attempts (key, attempted_at);
CREATE TABLE IF NOT EXISTS people (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS face_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT, person_id INTEGER NOT NULL REFERENCES people(id) ON DELETE CASCADE,
  descriptor TEXT NOT NULL, thumbnail BLOB, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, target TEXT,
  verdict TEXT NOT NULL, summary TEXT NOT NULL, pivots TEXT NOT NULL, created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS scans_created ON scans (created_at);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, pivot_kind TEXT NOT NULL, pivot_value TEXT NOT NULL, status TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL, UNIQUE (pivot_kind, pivot_value));
CREATE TABLE IF NOT EXISTS provider_cache (
  provider TEXT NOT NULL, key TEXT NOT NULL, value TEXT, expires_at REAL NOT NULL,
  PRIMARY KEY (provider, key));
CREATE TABLE IF NOT EXISTS ai_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ip_hash TEXT NOT NULL, used_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ai_usage_ip ON ai_usage (ip_hash, used_at)
