-- Verify Discord Authentication Bot D1 Schema

CREATE TABLE IF NOT EXISTS guild_configs (
  guild_id TEXT PRIMARY KEY,
  verified_role_id TEXT NOT NULL,
  log_channel_id TEXT NOT NULL,
  verify_channel_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelisted_email_domains (
  domain TEXT PRIMARY KEY,
  added_by TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blacklisted_guilds (
  guild_id TEXT PRIMARY KEY,
  reason TEXT,
  added_by TEXT,
  created_at INTEGER NOT NULL
);

-- Union-Find structure for Identity Clusters (person_id)
CREATE TABLE IF NOT EXISTS identity_clusters (
  person_id TEXT PRIMARY KEY,
  parent_id TEXT NOT NULL,
  is_banned INTEGER NOT NULL DEFAULT 0,
  ban_reason TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_identity_clusters_parent ON identity_clusters(parent_id);
CREATE INDEX IF NOT EXISTS idx_identity_clusters_banned ON identity_clusters(is_banned);

CREATE TABLE IF NOT EXISTS users (
  discord_id TEXT PRIMARY KEY,
  person_id TEXT NOT NULL,
  username TEXT NOT NULL,
  email TEXT,
  normalized_email TEXT,
  email_verified INTEGER NOT NULL DEFAULT 0,
  is_verified INTEGER NOT NULL DEFAULT 0,
  is_manually_approved INTEGER NOT NULL DEFAULT 0,
  account_created_at INTEGER NOT NULL,
  has_default_avatar INTEGER NOT NULL DEFAULT 0,
  connections_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (person_id) REFERENCES identity_clusters(person_id)
);

CREATE INDEX IF NOT EXISTS idx_users_person_id ON users(person_id);
CREATE INDEX IF NOT EXISTS idx_users_normalized_email ON users(normalized_email);

CREATE TABLE IF NOT EXISTS user_connections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discord_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  connection_id TEXT NOT NULL,
  name TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE(provider, connection_id, discord_id),
  FOREIGN KEY (discord_id) REFERENCES users(discord_id)
);

CREATE INDEX IF NOT EXISTS idx_user_connections_lookup ON user_connections(provider, connection_id);
CREATE INDEX IF NOT EXISTS idx_user_connections_discord ON user_connections(discord_id);

CREATE TABLE IF NOT EXISTS device_tokens (
  token_id TEXT PRIMARY KEY,
  discord_id TEXT NOT NULL,
  person_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  FOREIGN KEY (discord_id) REFERENCES users(discord_id),
  FOREIGN KEY (person_id) REFERENCES identity_clusters(person_id)
);

CREATE INDEX IF NOT EXISTS idx_device_tokens_discord ON device_tokens(discord_id);
CREATE INDEX IF NOT EXISTS idx_device_tokens_person ON device_tokens(person_id);

CREATE TABLE IF NOT EXISTS fingerprint_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discord_id TEXT NOT NULL,
  person_id TEXT NOT NULL,
  guild_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  ip_prefix24 TEXT NOT NULL,
  asn TEXT,
  is_mobile INTEGER NOT NULL DEFAULT 0,
  stable_hw_json TEXT NOT NULL,
  stable_hw_hash TEXT NOT NULL,
  canvas_hash TEXT,
  audio_hash TEXT,
  webgl_hash TEXT,
  anti_fp_json TEXT NOT NULL,
  anti_fp_detected INTEGER NOT NULL DEFAULT 0,
  risk_score INTEGER NOT NULL DEFAULT 0,
  decision TEXT NOT NULL,
  reasons_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  FOREIGN KEY (discord_id) REFERENCES users(discord_id),
  FOREIGN KEY (person_id) REFERENCES identity_clusters(person_id)
);

CREATE INDEX IF NOT EXISTS idx_fp_discord ON fingerprint_records(discord_id);
CREATE INDEX IF NOT EXISTS idx_fp_person ON fingerprint_records(person_id);
CREATE INDEX IF NOT EXISTS idx_fp_ip ON fingerprint_records(ip);
CREATE INDEX IF NOT EXISTS idx_fp_prefix_asn ON fingerprint_records(ip_prefix24, asn);
CREATE INDEX IF NOT EXISTS idx_fp_stable_hw ON fingerprint_records(stable_hw_hash);
CREATE INDEX IF NOT EXISTS idx_fp_canvas ON fingerprint_records(canvas_hash);

CREATE TABLE IF NOT EXISTS verification_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discord_id TEXT NOT NULL,
  guild_id TEXT NOT NULL,
  person_id TEXT,
  phase TEXT NOT NULL,
  decision TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  ip TEXT NOT NULL,
  details_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vlogs_discord ON verification_logs(discord_id);
CREATE INDEX IF NOT EXISTS idx_vlogs_created ON verification_logs(created_at);

-- Seed common safe email domains (can be managed via /whitelist-domain)
INSERT OR IGNORE INTO whitelisted_email_domains (domain, added_by, created_at) VALUES
  ('gmail.com', 'system', 0),
  ('googlemail.com', 'system', 0),
  ('outlook.com', 'system', 0),
  ('hotmail.com', 'system', 0),
  ('live.com', 'system', 0),
  ('icloud.com', 'system', 0),
  ('me.com', 'system', 0),
  ('yahoo.com', 'system', 0),
  ('yahoo.co.jp', 'system', 0),
  ('proton.me', 'system', 0),
  ('protonmail.com', 'system', 0);
