/**
 * Test doubles for the Cloudflare bindings.
 *
 * - `createTestDb()` is a real SQLite database (node:sqlite) migrated with the
 *   production migration, exposed through the D1 prepared-statement API.
 * - `createTestKv()` is an in-memory KVNamespace with TTL support.
 * - The factories build `Env`, `VerificationSession`, and
 *   `ClientFingerprintPayload` values with deterministic, valid defaults.
 * - `createMockFetch()` routes every external dependency the Worker talks to.
 */

import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import type {
  ClientFingerprintPayload,
  FingerprintRecordRow,
  StableHardwareLayer,
  VerificationSession,
} from '../../src/types/domain';
import type { Env } from '../../src/types/env';

/* -------------------------------------------------------------------------- */
/* D1 over node:sqlite                                                        */
/* -------------------------------------------------------------------------- */

type SqlValue = null | number | bigint | string | Uint8Array;

function toSqlValue(value: unknown): SqlValue {
  if (value === undefined || value === null) return null;
  if (typeof value === 'boolean') return value ? 1 : 0;
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'string') {
    return value;
  }
  if (value instanceof Uint8Array) return value;
  return String(value);
}

const MIGRATION_SQL = readFileSync(
  new URL('../../migrations/0001_init.sql', import.meta.url),
  'utf8',
);

interface RunInfo {
  changes: number;
  lastRowId: number;
}

class TestStatement {
  constructor(
    private readonly sqlite: DatabaseSync,
    private readonly sql: string,
    private readonly params: SqlValue[] = [],
  ) {}

  bind(...values: unknown[]): TestStatement {
    return new TestStatement(
      this.sqlite,
      this.sql,
      values.map((value) => toSqlValue(value)),
    );
  }

  async first<T = Record<string, unknown>>(column?: string): Promise<T | null> {
    const row = this.sqlite.prepare(this.sql).get(...this.params) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;
    if (typeof column === 'string') return (row[column] as T | undefined) ?? null;
    return { ...row } as T;
  }

  async all<T = Record<string, unknown>>(): Promise<{
    results: T[];
    success: true;
    meta: Record<string, unknown>;
  }> {
    const rows = this.sqlite.prepare(this.sql).all(...this.params) as Array<
      Record<string, unknown>
    >;
    return {
      results: rows.map((row) => ({ ...row })) as T[],
      success: true,
      meta: this.meta(0, 0),
    };
  }

  async run(): Promise<{
    results: never[];
    success: true;
    meta: Record<string, unknown>;
  }> {
    const info = this.execute();
    return {
      results: [],
      success: true,
      meta: this.meta(info.changes, info.lastRowId),
    };
  }

  async raw<T = unknown[]>(): Promise<T[]> {
    const rows = this.sqlite.prepare(this.sql).all(...this.params) as Array<
      Record<string, unknown>
    >;
    return rows.map((row) => Object.values(row) as unknown as T);
  }

  execute(): RunInfo {
    const info = this.sqlite.prepare(this.sql).run(...this.params);
    return {
      changes: Number(info.changes),
      lastRowId: Number(info.lastInsertRowid),
    };
  }

  private meta(changes: number, lastRowId: number): Record<string, unknown> {
    return {
      changes,
      last_row_id: lastRowId,
      duration: 0,
      rows_read: 0,
      rows_written: changes,
      changed_db: changes > 0,
      size_after: 0,
    };
  }
}

export interface TestDatabase {
  /** The raw node:sqlite handle, for direct assertions when needed. */
  raw: DatabaseSync;
  /** The D1-compatible binding passed to the Worker. */
  db: D1Database;
}

/** Create an in-memory D1 database migrated with `migrations/0001_init.sql`. */
export function createTestDatabase(): TestDatabase {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec('PRAGMA foreign_keys = ON;');
  sqlite.exec(MIGRATION_SQL);

  const db = {
    prepare(sql: string): TestStatement {
      return new TestStatement(sqlite, sql);
    },
    async batch(statements: TestStatement[]): Promise<Array<Record<string, unknown>>> {
      const results: Array<Record<string, unknown>> = [];
      for (const statement of statements) {
        results.push(await statement.run());
      }
      return results;
    },
    async exec(sql: string): Promise<{ count: number; duration: number }> {
      sqlite.exec(sql);
      return { count: 0, duration: 0 };
    },
    async dump(): Promise<ArrayBuffer> {
      return new ArrayBuffer(0);
    },
  };

  return { raw: sqlite, db: db as unknown as D1Database };
}

/** Convenience wrapper when only the D1 binding is needed. */
export function createTestDb(): D1Database {
  return createTestDatabase().db;
}

/* -------------------------------------------------------------------------- */
/* KV                                                                         */
/* -------------------------------------------------------------------------- */

export interface TestKv {
  kv: KVNamespace;
  store: Map<string, { value: string; expiresAt: number | null }>;
}

/** In-memory KVNamespace supporting `get` (text/json), `put`, and `delete`. */
export function createTestKv(): TestKv {
  const store = new Map<string, { value: string; expiresAt: number | null }>();

  function liveEntry(key: string): { value: string; expiresAt: number | null } | null {
    const entry = store.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && entry.expiresAt <= Date.now()) {
      store.delete(key);
      return null;
    }
    return entry;
  }

  const kv = {
    async get(key: string, options?: unknown): Promise<unknown> {
      const entry = liveEntry(key);
      if (!entry) return null;

      const type =
        typeof options === 'string'
          ? options
          : typeof options === 'object' && options !== null
            ? ((options as { type?: string }).type ?? 'text')
            : 'text';

      if (type === 'json') {
        try {
          return JSON.parse(entry.value) as unknown;
        } catch {
          return null;
        }
      }
      if (type === 'arrayBuffer') {
        return new TextEncoder().encode(entry.value).buffer;
      }
      return entry.value;
    },
    async put(key: string, value: string, options?: unknown): Promise<void> {
      let expiresAt: number | null = null;
      if (typeof options === 'object' && options !== null) {
        const opts = options as { expirationTtl?: number; expiration?: number };
        if (typeof opts.expirationTtl === 'number') {
          expiresAt = Date.now() + opts.expirationTtl * 1000;
        } else if (typeof opts.expiration === 'number') {
          expiresAt = opts.expiration * 1000;
        }
      }
      store.set(key, { value: String(value), expiresAt });
    },
    async delete(key: string): Promise<void> {
      store.delete(key);
    },
    async list(): Promise<{ keys: Array<{ name: string }>; list_complete: true }> {
      return {
        keys: [...store.keys()].filter((key) => liveEntry(key) !== null).map((name) => ({ name })),
        list_complete: true,
      };
    },
  };

  return { kv: kv as unknown as KVNamespace, store };
}

/* -------------------------------------------------------------------------- */
/* Env / domain factories                                                     */
/* -------------------------------------------------------------------------- */

export function makeEnv(overrides: Partial<Env> = {}): Env {
  return {
    DB: createTestDb(),
    CACHE: createTestKv().kv,
    APP_BASE_URL: 'https://verify.test',
    TURNSTILE_MODE: 'invisible',
    VPNGATE_CSV_URL: 'https://vpngate.test/list.csv',
    IPAPI_BASE_URL: 'https://ipapi.test/json',
    IPINFO_BASE_URL: 'https://ipinfo.test',
    DISCORD_PUBLIC_KEY: '00'.repeat(32),
    DISCORD_BOT_TOKEN: 'test-bot-token',
    DISCORD_APPLICATION_ID: '999999999999999999',
    DISCORD_CLIENT_ID: 'test-client-id',
    DISCORD_CLIENT_SECRET: 'test-client-secret',
    TURNSTILE_SITE_KEY: 'test-site-key',
    TURNSTILE_SECRET_KEY: 'test-turnstile-secret',
    HMAC_SECRET: 'test-hmac-secret',
    ...overrides,
  };
}

export interface SessionOverrides {
  sessionId?: string;
  guildId?: string;
  user?: Partial<VerificationSession['user']>;
  guilds?: VerificationSession['guilds'];
  connections?: VerificationSession['connections'];
  createdAt?: number;
}

export const TEST_GUILD_ID = '123456789012345678';
export const TEST_USER_ID = '100000000000000001';

/** Old enough that account-age scoring is zero by default. */
export function snowflakeFor(timestampMs: number): string {
  return ((BigInt(timestampMs) - 1420070400000n) << 22n).toString();
}

export function makeSession(overrides: SessionOverrides = {}): VerificationSession {
  const guildId = overrides.guildId ?? TEST_GUILD_ID;
  const userId = overrides.user?.id ?? TEST_USER_ID;

  return {
    sessionId: overrides.sessionId ?? crypto.randomUUID(),
    guildId,
    user: {
      id: userId,
      username: 'tester',
      global_name: 'Tester',
      avatar: '0123456789abcdef',
      email: 'tester@gmail.com',
      verified: true,
      ...overrides.user,
    },
    guilds: overrides.guilds ?? [{ id: guildId, name: 'Test Guild', permissions: '0' }],
    connections:
      overrides.connections ?? [
        { id: 'connection-1', name: 'steam-user', type: 'steam', verified: true },
      ],
    createdAt: overrides.createdAt ?? Date.now(),
  };
}

export function makeStableHardware(
  overrides: Partial<StableHardwareLayer> = {},
): StableHardwareLayer {
  return {
    gpuVendor: 'Google Inc. (Intel)',
    gpuRenderer: 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0)',
    webglMaxTextureSize: 16384,
    webglMaxViewportDims: [16384, 16384],
    webglExtensionsCount: 32,
    screenWidth: 1920,
    screenHeight: 1080,
    colorDepth: 24,
    devicePixelRatio: 1,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    timezone: 'Asia/Tokyo',
    language: 'ja-JP',
    languages: ['ja-JP', 'en-US'],
    platform: 'Win32',
    fontHash: 'font-hash-001',
    ...overrides,
  };
}

export function makePayload(
  overrides: {
    sessionId?: string;
    turnstileToken?: string;
    persistentTokens?: Partial<ClientFingerprintPayload['persistentTokens']>;
    stableHardware?: Partial<StableHardwareLayer>;
    highPrecision?: Partial<ClientFingerprintPayload['highPrecision']>;
    antiFp?: Partial<ClientFingerprintPayload['antiFp']>;
  } = {},
): ClientFingerprintPayload {
  return {
    sessionId: overrides.sessionId ?? crypto.randomUUID(),
    turnstileToken: overrides.turnstileToken ?? 'turnstile-token',
    persistentTokens: {
      localStorageToken: overrides.persistentTokens?.localStorageToken ?? null,
      indexedDbToken: overrides.persistentTokens?.indexedDbToken ?? null,
      cacheApiToken: overrides.persistentTokens?.cacheApiToken ?? null,
    },
    stableHardware: makeStableHardware(overrides.stableHardware),
    highPrecision: {
      canvasHash1: 'canvas-hash-1',
      canvasHash2: 'canvas-hash-1',
      audioHash1: 'audio-hash-1',
      audioHash2: 'audio-hash-1',
      webglRenderHash: 'webgl-hash-1',
      ...overrides.highPrecision,
    },
    antiFp: {
      isBrave: false,
      canvasFarblingDiff: false,
      audioFarblingDiff: false,
      prototypeTampered: false,
      tamperSignals: [],
      storageRestricted: false,
      localStorageAvailable: true,
      indexedDbAvailable: true,
      cacheApiAvailable: true,
      ...overrides.antiFp,
    },
  };
}

/* -------------------------------------------------------------------------- */
/* Seeding helpers                                                            */
/* -------------------------------------------------------------------------- */

export async function seedCluster(
  env: Env,
  personId: string,
  options: { banned?: boolean; reason?: string | null; now?: number } = {},
): Promise<string> {
  const now = options.now ?? Date.now();
  await env.DB.prepare(
    `INSERT OR REPLACE INTO identity_clusters
       (person_id, parent_id, is_banned, ban_reason, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(personId, personId, options.banned ? 1 : 0, options.reason ?? null, now, now)
    .run();
  return personId;
}

export async function seedUser(
  env: Env,
  options: {
    discordId: string;
    personId?: string;
    username?: string;
    email?: string | null;
    normalizedEmail?: string | null;
    emailVerified?: boolean;
    isVerified?: boolean;
    isManuallyApproved?: boolean;
    accountCreatedAt?: number;
    hasDefaultAvatar?: boolean;
    connectionsCount?: number;
    now?: number;
  },
): Promise<string> {
  const personId = options.personId ?? crypto.randomUUID();
  const now = options.now ?? Date.now();

  await seedCluster(env, personId, { now });
  await env.DB.prepare(
    `INSERT INTO users
       (discord_id, person_id, username, email, normalized_email, email_verified,
        is_verified, is_manually_approved, account_created_at, has_default_avatar,
        connections_count, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(discord_id) DO UPDATE SET
       person_id = excluded.person_id,
       username = excluded.username,
       email = excluded.email,
       normalized_email = excluded.normalized_email,
       email_verified = excluded.email_verified,
       is_verified = excluded.is_verified,
       is_manually_approved = excluded.is_manually_approved,
       updated_at = excluded.updated_at`,
  )
    .bind(
      options.discordId,
      personId,
      options.username ?? 'seeded-user',
      options.email ?? null,
      options.normalizedEmail ?? null,
      options.emailVerified ? 1 : 0,
      options.isVerified ? 1 : 0,
      options.isManuallyApproved ? 1 : 0,
      options.accountCreatedAt ?? 1_500_000_000_000,
      options.hasDefaultAvatar ? 1 : 0,
      options.connectionsCount ?? 1,
      now,
      now,
    )
    .run();

  return personId;
}

export async function seedFingerprint(
  env: Env,
  options: {
    discordId: string;
    personId: string;
    guildId?: string;
    ip?: string;
    ipPrefix24?: string;
    asn?: string | null;
    isMobile?: boolean;
    stableHardware?: Partial<StableHardwareLayer>;
    stableHwHash?: string;
    canvasHash?: string | null;
    audioHash?: string | null;
    webglHash?: string | null;
    antiFpDetected?: boolean;
    riskScore?: number;
    decision?: string;
    reasons?: unknown;
    createdAt?: number;
  },
): Promise<void> {
  const now = options.createdAt ?? Date.now();
  await env.DB.prepare(
    `INSERT INTO fingerprint_records
       (discord_id, person_id, guild_id, ip, ip_prefix24, asn, is_mobile,
        stable_hw_json, stable_hw_hash, canvas_hash, audio_hash, webgl_hash,
        anti_fp_json, anti_fp_detected, risk_score, decision, reasons_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      options.discordId,
      options.personId,
      options.guildId ?? TEST_GUILD_ID,
      options.ip ?? '203.0.113.10',
      options.ipPrefix24 ?? '203.0.113.0/24',
      options.asn ?? 'AS15169',
      options.isMobile ? 1 : 0,
      JSON.stringify(makeStableHardware(options.stableHardware)),
      options.stableHwHash ?? 'seeded-stable-hw-hash',
      options.canvasHash ?? null,
      options.audioHash ?? null,
      options.webglHash ?? null,
      JSON.stringify(makePayload().antiFp),
      options.antiFpDetected ? 1 : 0,
      options.riskScore ?? 0,
      options.decision ?? 'approved',
      JSON.stringify(options.reasons ?? []),
      now,
    )
    .run();
}

export async function seedDeviceToken(
  env: Env,
  options: {
    tokenId: string;
    discordId: string;
    personId: string;
    createdAt?: number;
    lastSeenAt?: number;
  },
): Promise<void> {
  const now = options.createdAt ?? Date.now();
  await env.DB.prepare(
    `INSERT INTO device_tokens (token_id, discord_id, person_id, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(options.tokenId, options.discordId, options.personId, now, options.lastSeenAt ?? now)
    .run();
}

export async function seedUserConnection(
  env: Env,
  options: {
    discordId: string;
    provider: string;
    connectionId: string;
    name?: string | null;
    createdAt?: number;
  },
): Promise<void> {
  const now = options.createdAt ?? Date.now();
  await env.DB.prepare(
    `INSERT INTO user_connections (discord_id, provider, connection_id, name, created_at)
     VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(options.discordId, options.provider, options.connectionId, options.name ?? null, now)
    .run();
}

export async function seedGuildConfig(
  env: Env,
  options: {
    guildId?: string;
    verifiedRoleId?: string;
    logChannelId?: string;
    verifyChannelId?: string | null;
    now?: number;
  } = {},
): Promise<void> {
  const now = options.now ?? Date.now();
  await env.DB.prepare(
    `INSERT INTO guild_configs
       (guild_id, verified_role_id, log_channel_id, verify_channel_id, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      options.guildId ?? TEST_GUILD_ID,
      options.verifiedRoleId ?? '222222222222222222',
      options.logChannelId ?? '333333333333333333',
      options.verifyChannelId ?? null,
      now,
      now,
    )
    .run();
}

export async function getFingerprintRows(env: Env): Promise<FingerprintRecordRow[]> {
  const rows = await env.DB.prepare(
    'SELECT * FROM fingerprint_records ORDER BY id ASC',
  ).all<FingerprintRecordRow>();
  return rows.results;
}

/* -------------------------------------------------------------------------- */
/* External HTTP mock                                                         */
/* -------------------------------------------------------------------------- */

export interface MockFetchOptions {
  turnstileSuccess?: boolean;
  accessToken?: string;
  discordUser?: Record<string, unknown>;
  discordGuilds?: unknown[];
  discordConnections?: unknown[];
  vpngateCsv?: string | null;
  ipApi?: Record<string, unknown>;
  ipInfo?: Record<string, unknown>;
  discordRestStatus?: number;
  /** Return a Response to short-circuit the default routing. */
  handler?: (url: string, init: RequestInit) => Response | Promise<Response> | undefined;
}

export interface MockFetch {
  (input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  calls: Array<{ url: string; init: RequestInit }>;
  findCalls(fragment: string): Array<{ url: string; init: RequestInit }>;
}

const BENIGN_VPNGATE_CSV = [
  '*vpn gate public relay list',
  '*hostname,ip,score,ping,speed,country,openvpn_config',
  '*relay-1.example.net,198.51.100.7,100,10,1000000,JP,',
  '',
].join('\n');

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

/** Route every external dependency; unknown URLs resolve to a 204. */
export function createMockFetch(options: MockFetchOptions = {}): MockFetch {
  const calls: Array<{ url: string; init: RequestInit }> = [];

  const mock = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    const requestInit = init ?? {};
    calls.push({ url, init: requestInit });

    if (options.handler) {
      const handled = await options.handler(url, requestInit);
      if (handled) return handled;
    }

    if (url.includes('challenges.cloudflare.com')) {
      return jsonResponse({ success: options.turnstileSuccess ?? true });
    }

    if (url.includes('discord.com/api/v10/oauth2/token')) {
      return jsonResponse({
        access_token: options.accessToken ?? 'test-access-token',
        token_type: 'Bearer',
        expires_in: 3600,
        refresh_token: 'test-refresh-token',
        scope: 'identify email guilds connections',
      });
    }

    if (url.endsWith('/users/@me/connections')) {
      return jsonResponse(options.discordConnections ?? []);
    }
    if (url.endsWith('/users/@me/guilds')) {
      return jsonResponse(options.discordGuilds ?? []);
    }
    if (url.endsWith('/users/@me')) {
      return jsonResponse(
        options.discordUser ?? {
          id: TEST_USER_ID,
          username: 'tester',
          global_name: 'Tester',
          avatar: '0123456789abcdef',
          email: 'tester@gmail.com',
          verified: true,
        },
      );
    }
    if (url.includes('/users/')) {
      // Discord REST user lookup (manual approve).
      const id = url.slice(url.indexOf('/users/') + '/users/'.length);
      return jsonResponse(
        options.discordUser ?? {
          id,
          username: 'discord-user',
          global_name: 'Discord User',
          avatar: 'avatar',
        },
      );
    }

    if (url.includes('vpngate')) {
      if (options.vpngateCsv === null) {
        return new Response('upstream unavailable', { status: 503 });
      }
      return new Response(options.vpngateCsv ?? BENIGN_VPNGATE_CSV, {
        status: 200,
        headers: { 'content-type': 'text/csv' },
      });
    }

    if (url.includes('ipapi')) {
      return jsonResponse(
        options.ipApi ?? {
          status: 'success',
          countryCode: 'JP',
          isp: 'Example ISP',
          org: 'Example',
          as: 'AS15169 Example ISP',
          mobile: false,
          proxy: false,
          hosting: false,
          query: '203.0.113.10',
        },
      );
    }

    if (url.includes('ipinfo')) {
      return jsonResponse(
        options.ipInfo ?? {
          anonymous: {
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_hosting: false,
          },
          as: { asn: 15169, type: 'isp' },
          carrier: { is_mobile: false },
        },
      );
    }

    // Remaining Discord REST calls (role assignment, channel messages).
    return new Response(null, { status: options.discordRestStatus ?? 204 });
  };

  const wrapped = mock as MockFetch;
  wrapped.calls = calls;
  wrapped.findCalls = (fragment: string) => calls.filter((call) => call.url.includes(fragment));
  return wrapped;
}
