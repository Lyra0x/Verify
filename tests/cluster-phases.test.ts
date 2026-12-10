import { describe, expect, it } from 'vitest';
import type { Env } from '../src/types/env';
import type { ClientFingerprintPayload, VerificationSession } from '../src/types/domain';
import {
  banCluster,
  ensureCluster,
  findRoot,
  getClusterMembers,
  unbanCluster,
  unionClusters,
} from '../src/services/verify/cluster';
import { runPhase1HardGate } from '../src/services/verify/phase1';
import { runPhase2AltCheck } from '../src/services/verify/phase2';
import {
  checkIpApi,
  checkIpInfoUnlimited,
  checkVpnGateStream,
  runPhase3VpnCheck,
} from '../src/services/verify/phase3';
import { issueDeviceToken } from '../src/utils/crypto';
import {
  createMockFetch,
  createTestDatabase,
  createTestKv,
  jsonResponse,
  makeEnv,
  makePayload,
  makeSession,
  seedCluster,
  seedDeviceToken,
  seedFingerprint,
  seedUser,
  seedUserConnection,
  TEST_GUILD_ID,
} from './helpers/mocks';

async function makeTestEnv(): Promise<Env> {
  const { db } = createTestDatabase();
  return makeEnv({ DB: db });
}

/* -------------------------------------------------------------------------- */
/* Union-Find                                                                 */
/* -------------------------------------------------------------------------- */

describe('identity clusters (union-find)', () => {
  it('creates a singleton cluster and resolves it as its own root', async () => {
    const env = await makeTestEnv();
    const cluster = await ensureCluster(env.DB, 'person-solo');
    expect(cluster.person_id).toBe('person-solo');
    expect(cluster.parent_id).toBe('person-solo');
    expect(cluster.is_banned).toBe(0);
    expect(await findRoot(env.DB, 'person-missing')).toBeNull();
  });

  it('follows parent links and compresses the traversed path', async () => {
    const env = await makeTestEnv();
    await seedCluster(env, 'person-a');
    await seedCluster(env, 'person-b');
    await seedCluster(env, 'person-c');
    await env.DB.prepare('UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?')
      .bind('person-a', 'person-b')
      .run();
    await env.DB.prepare('UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?')
      .bind('person-b', 'person-c')
      .run();

    const root = await findRoot(env.DB, 'person-c');
    expect(root?.person_id).toBe('person-a');

    const rows = await env.DB.prepare(
      'SELECT person_id, parent_id FROM identity_clusters ORDER BY person_id',
    ).all<{ person_id: string; parent_id: string }>();
    expect(rows.results).toEqual([
      { person_id: 'person-a', parent_id: 'person-a' },
      { person_id: 'person-b', parent_id: 'person-a' },
      { person_id: 'person-c', parent_id: 'person-a' },
    ]);
  });

  it('unions clusters, bans the canonical root, and repoints users/tokens', async () => {
    const env = await makeTestEnv();
    const rootA = await seedUser(env, {
      discordId: 'discord-a',
      personId: 'person-aaa',
    });
    const rootB = await seedUser(env, {
      discordId: 'discord-b',
      personId: 'person-zzz',
    });
    await seedDeviceToken(env, {
      tokenId: 'token-b',
      discordId: 'discord-b',
      personId: rootB,
    });

    const merged = await unionClusters(
      env.DB,
      rootB,
      rootA,
      'Deterministic alt detection: device_token',
    );

    // Lexicographically smaller id is canonical when neither side is banned.
    expect(merged.person_id).toBe('person-aaa');
    expect(merged.is_banned).toBe(1);
    expect(merged.ban_reason).toBe('Deterministic alt detection: device_token');

    const users = await env.DB.prepare(
      'SELECT discord_id, person_id FROM users ORDER BY discord_id',
    ).all<{ discord_id: string; person_id: string }>();
    expect(users.results).toEqual([
      { discord_id: 'discord-a', person_id: 'person-aaa' },
      { discord_id: 'discord-b', person_id: 'person-aaa' },
    ]);

    const tokens = await env.DB.prepare(
      'SELECT token_id, person_id FROM device_tokens',
    ).all<{ token_id: string; person_id: string }>();
    expect(tokens.results).toEqual([{ token_id: 'token-b', person_id: 'person-aaa' }]);

    const members = await getClusterMembers(env.DB, 'person-zzz');
    expect(members.root?.person_id).toBe('person-aaa');
    expect(members.users.map((user) => user.discord_id).sort()).toEqual([
      'discord-a',
      'discord-b',
    ]);
  });

  it('bans and unbans a whole cluster', async () => {
    const env = await makeTestEnv();
    await seedCluster(env, 'person-ban');

    await banCluster(env.DB, 'person-ban', 'raid');
    let root = await findRoot(env.DB, 'person-ban');
    expect(root?.is_banned).toBe(1);
    expect(root?.ban_reason).toBe('raid');

    await unbanCluster(env.DB, 'person-ban');
    root = await findRoot(env.DB, 'person-ban');
    expect(root?.is_banned).toBe(0);
    expect(root?.ban_reason).toBeNull();

    // Missing clusters are a no-op.
    await expect(unbanCluster(env.DB, 'person-unknown')).resolves.toBeUndefined();
  });

  it('clears is_banned on descendant nodes too when unbanning', async () => {
    const env = await makeTestEnv();
    await seedCluster(env, 'person-tree-root');
    await seedCluster(env, 'person-tree-child', { banned: true, reason: 'stale' });
    await seedCluster(env, 'person-tree-grandchild', { banned: true, reason: 'stale' });
    await env.DB.prepare('UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?')
      .bind('person-tree-root', 'person-tree-child')
      .run();
    await env.DB.prepare('UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?')
      .bind('person-tree-root', 'person-tree-grandchild')
      .run();
    await banCluster(env.DB, 'person-tree-root', 'raid');

    // Unban through a descendant; every node must end up unbanned.
    await unbanCluster(env.DB, 'person-tree-grandchild');

    const rows = await env.DB.prepare(
      'SELECT person_id, is_banned, ban_reason FROM identity_clusters ORDER BY person_id',
    ).all<{ person_id: string; is_banned: number; ban_reason: string | null }>();
    expect(rows.results).toEqual([
      { person_id: 'person-tree-child', is_banned: 0, ban_reason: null },
      { person_id: 'person-tree-grandchild', is_banned: 0, ban_reason: null },
      { person_id: 'person-tree-root', is_banned: 0, ban_reason: null },
    ]);
  });

  it('repoints fingerprint_records.person_id when clusters are unioned', async () => {
    const env = await makeTestEnv();
    await seedUser(env, { discordId: 'discord-fp-a', personId: 'person-fp-a' });
    await seedUser(env, { discordId: 'discord-fp-b', personId: 'person-fp-b' });
    await seedFingerprint(env, {
      discordId: 'discord-fp-b',
      personId: 'person-fp-b',
    });

    const merged = await unionClusters(
      env.DB,
      'person-fp-a',
      'person-fp-b',
      'Deterministic alt detection: device_token',
    );
    expect(merged.person_id).toBe('person-fp-a');

    const rows = await env.DB.prepare(
      'SELECT person_id FROM fingerprint_records',
    ).all<{ person_id: string }>();
    expect(rows.results).toEqual([{ person_id: 'person-fp-a' }]);
  });

  it('retries unionClusters when a concurrent writer bumps updated_at', async () => {
    const env = await makeTestEnv();
    await seedUser(env, { discordId: 'discord-lock-a', personId: 'person-lock-a' });
    await seedUser(env, { discordId: 'discord-lock-b', personId: 'person-lock-b' });

    const realDb = env.DB;
    let interferences = 0;
    const racingDb = {
      prepare: (sql: string) => realDb.prepare(sql),
      batch: async (statements: D1PreparedStatement[]) => {
        if (interferences === 0) {
          interferences++;
          // Simulate another writer mutating the rows after we read them.
          await realDb
            .prepare('UPDATE identity_clusters SET updated_at = updated_at + 100')
            .run();
        }
        return realDb.batch(statements);
      },
      exec: (sql: string) => realDb.exec(sql),
      dump: () => realDb.dump(),
    } as unknown as D1Database;

    const merged = await unionClusters(
      racingDb,
      'person-lock-a',
      'person-lock-b',
      'race',
    );

    expect(interferences).toBe(1);
    expect(merged.person_id).toBe('person-lock-a');
    expect(merged.is_banned).toBe(1);

    const rows = await realDb
      .prepare(
        'SELECT person_id, parent_id, is_banned FROM identity_clusters ORDER BY person_id',
      )
      .all<{ person_id: string; parent_id: string; is_banned: number }>();
    expect(rows.results).toEqual([
      { person_id: 'person-lock-a', parent_id: 'person-lock-a', is_banned: 1 },
      { person_id: 'person-lock-b', parent_id: 'person-lock-a', is_banned: 1 },
    ]);
  });

  it('does not repoint child rows when unionClusters loses every optimistic lock', async () => {
    const env = await makeTestEnv();
    await seedUser(env, {
      discordId: 'discord-partial-a',
      personId: 'person-partial-a',
    });
    await seedUser(env, {
      discordId: 'discord-partial-b',
      personId: 'person-partial-b',
    });
    await seedDeviceToken(env, {
      tokenId: 'token-partial-b',
      discordId: 'discord-partial-b',
      personId: 'person-partial-b',
    });
    await seedFingerprint(env, {
      discordId: 'discord-partial-b',
      personId: 'person-partial-b',
    });

    const realDb = env.DB;
    let conflicts = 0;
    const racingDb = {
      prepare: (sql: string) => {
        const statement = realDb.prepare(sql);
        if (
          !sql.startsWith(
            'UPDATE identity_clusters SET parent_id = ?, is_banned = ?',
          )
        ) {
          return statement;
        }
        return {
          bind: (...args: unknown[]) => {
            const bound = statement.bind(...args);
            return {
              run: async () => {
                conflicts++;
                // A concurrent writer bumps updated_at after we read the root,
                // so our conditional UPDATE always matches zero rows.
                await realDb
                  .prepare(
                    'UPDATE identity_clusters SET updated_at = updated_at + 100',
                  )
                  .run();
                return bound.run();
              },
            };
          },
        } as unknown as D1PreparedStatement;
      },
      batch: (statements: D1PreparedStatement[]) => realDb.batch(statements),
      exec: (sql: string) => realDb.exec(sql),
      dump: () => realDb.dump(),
    } as unknown as D1Database;

    await expect(
      unionClusters(racingDb, 'person-partial-a', 'person-partial-b', 'race'),
    ).rejects.toThrow('optimistic lock retries exhausted');

    expect(conflicts).toBe(5);

    const clusters = await realDb
      .prepare(
        'SELECT person_id, parent_id FROM identity_clusters ORDER BY person_id',
      )
      .all<{ person_id: string; parent_id: string }>();
    expect(clusters.results).toEqual([
      { person_id: 'person-partial-a', parent_id: 'person-partial-a' },
      { person_id: 'person-partial-b', parent_id: 'person-partial-b' },
    ]);

    const users = await realDb
      .prepare('SELECT discord_id, person_id FROM users ORDER BY discord_id')
      .all<{ discord_id: string; person_id: string }>();
    expect(users.results).toEqual([
      { discord_id: 'discord-partial-a', person_id: 'person-partial-a' },
      { discord_id: 'discord-partial-b', person_id: 'person-partial-b' },
    ]);

    const tokens = await realDb
      .prepare('SELECT token_id, person_id FROM device_tokens')
      .all<{ token_id: string; person_id: string }>();
    expect(tokens.results).toEqual([
      { token_id: 'token-partial-b', person_id: 'person-partial-b' },
    ]);

    const fingerprints = await realDb
      .prepare('SELECT person_id FROM fingerprint_records')
      .all<{ person_id: string }>();
    expect(fingerprints.results).toEqual([
      { person_id: 'person-partial-b' },
    ]);
  });

  it('retries unbanCluster when a concurrent writer bumps the root updated_at', async () => {
    const env = await makeTestEnv();
    await seedCluster(env, 'person-unban-lock', { banned: true, reason: 'raid' });
    await seedCluster(env, 'person-unban-lock-child', {
      banned: true,
      reason: 'stale',
    });
    await env.DB.prepare(
      'UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?',
    )
      .bind('person-unban-lock', 'person-unban-lock-child')
      .run();

    const realDb = env.DB;
    let interferences = 0;
    const racingDb = {
      prepare: (sql: string) => realDb.prepare(sql),
      batch: async (statements: D1PreparedStatement[]) => {
        if (interferences === 0) {
          interferences++;
          // Simulate a concurrent ban landing between findRoot and the update.
          await realDb
            .prepare(
              'UPDATE identity_clusters SET is_banned = 1, ban_reason = ?, updated_at = updated_at + 100 WHERE person_id = ?',
            )
            .bind('concurrent ban', 'person-unban-lock')
            .run();
        }
        return realDb.batch(statements);
      },
      exec: (sql: string) => realDb.exec(sql),
      dump: () => realDb.dump(),
    } as unknown as D1Database;

    await unbanCluster(racingDb, 'person-unban-lock');

    expect(interferences).toBe(1);
    const rows = await realDb
      .prepare(
        'SELECT person_id, is_banned, ban_reason FROM identity_clusters ORDER BY person_id',
      )
      .all<{
        person_id: string;
        is_banned: number;
        ban_reason: string | null;
      }>();
    expect(rows.results).toEqual([
      { person_id: 'person-unban-lock', is_banned: 0, ban_reason: null },
      {
        person_id: 'person-unban-lock-child',
        is_banned: 0,
        ban_reason: null,
      },
    ]);
  });

  it('does not clear cluster bans when unbanCluster loses every optimistic lock', async () => {
    const env = await makeTestEnv();
    await seedCluster(env, 'person-unban-guard', { banned: true, reason: 'raid' });
    await seedCluster(env, 'person-unban-guard-child', {
      banned: true,
      reason: 'stale',
    });
    await env.DB.prepare(
      'UPDATE identity_clusters SET parent_id = ? WHERE person_id = ?',
    )
      .bind('person-unban-guard', 'person-unban-guard-child')
      .run();

    const realDb = env.DB;
    let conflicts = 0;
    const racingDb = {
      prepare: (sql: string) => realDb.prepare(sql),
      batch: async (statements: D1PreparedStatement[]) => {
        conflicts++;
        // Every attempt loses the race, so the guarded child clears must never
        // run and the concurrent ban must survive.
        await realDb
          .prepare(
            'UPDATE identity_clusters SET is_banned = 1, ban_reason = ?, updated_at = updated_at + 100 WHERE person_id = ?',
          )
          .bind('concurrent ban', 'person-unban-guard')
          .run();
        return realDb.batch(statements);
      },
      exec: (sql: string) => realDb.exec(sql),
      dump: () => realDb.dump(),
    } as unknown as D1Database;

    await expect(unbanCluster(racingDb, 'person-unban-guard')).rejects.toThrow(
      'optimistic lock retries exhausted',
    );

    expect(conflicts).toBe(5);
    const rows = await realDb
      .prepare(
        'SELECT person_id, is_banned, ban_reason FROM identity_clusters ORDER BY person_id',
      )
      .all<{
        person_id: string;
        is_banned: number;
        ban_reason: string | null;
      }>();
    expect(rows.results).toEqual([
      {
        person_id: 'person-unban-guard',
        is_banned: 1,
        ban_reason: 'concurrent ban',
      },
      {
        person_id: 'person-unban-guard-child',
        is_banned: 1,
        ban_reason: 'stale',
      },
    ]);
  });

  it('returns no root for getClusterMembers on an unknown person', async () => {
    const env = await makeTestEnv();
    await expect(getClusterMembers(env.DB, 'person-unknown')).resolves.toEqual({
      root: null,
      users: [],
    });
  });
});

/* -------------------------------------------------------------------------- */
/* Phase 1                                                                    */
/* -------------------------------------------------------------------------- */

describe('phase 1 hard gate', () => {
  it('blocks when Turnstile fails', async () => {
    const env = await makeTestEnv();
    const session = makeSession();
    const fetcher = createMockFetch({ turnstileSuccess: false });

    const result = await runPhase1HardGate(
      env,
      session,
      'token',
      '203.0.113.1',
      fetcher,
    );
    expect(result.passed).toBe(false);
    expect(result.reasonCode).toBe('turnstile_failed');
  });

  it('blocks unverified email', async () => {
    const env = await makeTestEnv();
    const session = makeSession({ user: { verified: false } });
    const fetcher = createMockFetch();

    const result = await runPhase1HardGate(env, session, 'token', '203.0.113.1', fetcher);
    expect(result.reasonCode).toBe('email_unverified');
  });

  it('blocks a non-whitelisted email domain', async () => {
    const env = await makeTestEnv();
    const session = makeSession({ user: { email: 'someone@not-allowed.example' } });
    const fetcher = createMockFetch();

    const result = await runPhase1HardGate(env, session, 'token', '203.0.113.1', fetcher);
    expect(result.reasonCode).toBe('email_domain_not_whitelisted');
    expect(result.reasonMessage).toContain('not-allowed.example');
  });

  it('finds blacklisted guilds across >50 member guilds (chunking)', async () => {
    const env = await makeTestEnv();
    const guilds = Array.from({ length: 60 }, (_, index) => ({
      id: `${900000000000000000n + BigInt(index)}`,
      name: `Guild ${index}`,
      permissions: '0',
    }));
    const blacklisted = guilds[55]!.id;
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO blacklisted_guilds (guild_id, reason, added_by, created_at)
       VALUES (?, ?, ?, ?)`,
    )
      .bind(blacklisted, 'raid', 'moderator', now)
      .run();

    const session = makeSession({ guilds });
    const fetcher = createMockFetch();

    const result = await runPhase1HardGate(env, session, 'token', '203.0.113.1', fetcher);
    expect(result.passed).toBe(false);
    expect(result.reasonCode).toBe('blacklisted_guild');
    expect(result.matchedBlacklistedGuildIds).toEqual([blacklisted]);
  });

  it('blocks a banned cluster', async () => {
    const env = await makeTestEnv();
    const personId = await seedUser(env, { discordId: 'discord-banned' });
    await banCluster(env.DB, personId, 'previous abuse');

    const session = makeSession({ user: { id: 'discord-banned' } });
    const fetcher = createMockFetch();

    const result = await runPhase1HardGate(env, session, 'token', '203.0.113.1', fetcher);
    expect(result.passed).toBe(false);
    expect(result.reasonCode).toBe('banned_cluster');
    expect(result.personId).toBe(personId);
  });

  it('passes a clean first-time user', async () => {
    const env = await makeTestEnv();
    const session = makeSession();
    const fetcher = createMockFetch();

    const result = await runPhase1HardGate(env, session, 'token', '203.0.113.1', fetcher);
    expect(result).toEqual({ passed: true });
  });
});

/* -------------------------------------------------------------------------- */
/* Phase 2                                                                    */
/* -------------------------------------------------------------------------- */

describe('phase 2 deterministic alt detection', () => {
  async function prepare(options: {
    discordId: string;
    personId: string;
    email?: string | null;
    normalizedEmail?: string | null;
  }): Promise<Env> {
    const env = await makeTestEnv();
    await seedUser(env, {
      discordId: options.discordId,
      personId: options.personId,
      email: options.email ?? null,
      normalizedEmail: options.normalizedEmail ?? null,
    });
    return env;
  }

  it('detects a reused device token', async () => {
    const env = await prepare({
      discordId: 'prior-device',
      personId: 'person-device',
    });
    const tokenId = crypto.randomUUID();
    await seedDeviceToken(env, {
      tokenId,
      discordId: 'prior-device',
      personId: 'person-device',
    });
    const token = await issueDeviceToken(tokenId, env.HMAC_SECRET);

    const session = makeSession({
      user: { id: 'current-device', email: 'device@outlook.com' },
      connections: [],
    });
    const payload = makePayload({
      persistentTokens: { localStorageToken: token },
    });

    const result = await runPhase2AltCheck(env, {
      session,
      ip: '203.0.113.30',
      payload,
      cookieDeviceToken: token,
    });

    expect(result.isDeterministicAlt).toBe(true);
    expect(result.matchType).toBe('device_token');
    expect(result.matchedDiscordIds).toEqual(['prior-device']);
    expect(result.matchedPersonIds.length).toBe(1);

    const { root } = await getClusterMembers(env.DB, result.resolvedPersonId);
    expect(root?.is_banned).toBe(1);
    expect(root?.ban_reason).toContain('Deterministic alt detection: device_token');
  });

  it('detects a normalized Gmail alias', async () => {
    const env = await prepare({
      discordId: 'prior-email',
      personId: 'person-email',
      email: 'John.Doe@gmail.com',
      normalizedEmail: 'johndoe@gmail.com',
    });

    const session = makeSession({
      user: {
        id: 'current-email',
        email: 'J.o.h.n.Doe+alt@googlemail.com',
      },
      connections: [],
    });

    const result = await runPhase2AltCheck(env, {
      session,
      ip: '203.0.113.31',
      payload: makePayload(),
    });

    expect(result.isDeterministicAlt).toBe(true);
    expect(result.matchType).toBe('normalized_email');
    expect(result.matchedDiscordIds).toEqual(['prior-email']);
  });

  it('detects a reused OAuth connection', async () => {
    const env = await prepare({
      discordId: 'prior-oauth',
      personId: 'person-oauth',
    });
    await seedUserConnection(env, {
      discordId: 'prior-oauth',
      provider: 'twitch',
      connectionId: 'twitch-42',
      name: 'prior',
    });

    const session = makeSession({
      user: { id: 'current-oauth', email: 'oauth@outlook.com' },
      connections: [
        { id: 'twitch-42', name: 'current', type: 'twitch', verified: true },
      ],
    });

    const result = await runPhase2AltCheck(env, {
      session,
      ip: '203.0.113.32',
      payload: makePayload(),
    });

    expect(result.isDeterministicAlt).toBe(true);
    expect(result.matchType).toBe('oauth_connection');
    expect(result.matchedDiscordIds).toEqual(['prior-oauth']);
  });

  it('bans on two high-precision layers with an exact IP but not on one layer alone', async () => {
    const env = await prepare({
      discordId: 'prior-fp',
      personId: 'person-fp',
    });
    await seedFingerprint(env, {
      discordId: 'prior-fp',
      personId: 'person-fp',
      ip: '198.51.100.20',
      canvasHash: 'shared-canvas',
      audioHash: 'shared-audio',
    });

    const session = makeSession({
      user: { id: 'current-fp', email: 'fp@outlook.com' },
      connections: [],
    });

    // A single layer (webgl / canvas / audio) can collide on shared Wi-Fi or
    // CGNAT, so it must not trigger a deterministic Phase 2 ban.
    const singleLayer = await runPhase2AltCheck(env, {
      session,
      ip: '198.51.100.20',
      payload: makePayload({ highPrecision: { canvasHash1: 'shared-canvas' } }),
    });
    expect(singleLayer.isDeterministicAlt).toBe(false);

    // Two distinct layers matching the same IP are a hard link.
    const twoLayers = await runPhase2AltCheck(env, {
      session,
      ip: '198.51.100.20',
      payload: makePayload({
        highPrecision: { canvasHash1: 'shared-canvas', audioHash1: 'shared-audio' },
      }),
    });

    expect(twoLayers.isDeterministicAlt).toBe(true);
    expect(twoLayers.matchType).toBe('ip_and_high_fp');
    expect(twoLayers.matchedDiscordIds).toEqual(['prior-fp']);
  });

  it('passes when nothing matches', async () => {
    const env = await prepare({
      discordId: 'prior-unrelated',
      personId: 'person-unrelated',
      email: 'unrelated@outlook.com',
      normalizedEmail: 'unrelated@outlook.com',
    });
    await seedFingerprint(env, {
      discordId: 'prior-unrelated',
      personId: 'person-unrelated',
      ip: '198.51.100.21',
      canvasHash: 'other-canvas',
    });
    await seedUserConnection(env, {
      discordId: 'prior-unrelated',
      provider: 'steam',
      connectionId: 'steam-other',
    });

    const session = makeSession({
      user: { id: 'current-clean', email: 'clean@gmail.com' },
      connections: [{ id: 'github-clean', name: 'clean', type: 'github', verified: true }],
    });

    const result = await runPhase2AltCheck(env, {
      session,
      ip: '203.0.113.99',
      payload: makePayload({ highPrecision: { canvasHash1: 'unique-canvas' } }),
    });

    expect(result.isDeterministicAlt).toBe(false);
    expect(result.matchedDiscordIds).toEqual([]);
    expect(result.matchedPersonIds).toEqual([]);
    expect(result.evidenceDetails).toEqual([]);
    expect(await findRoot(env.DB, result.resolvedPersonId)).not.toBeNull();
  });
});

/* -------------------------------------------------------------------------- */
/* Phase 3                                                                    */
/* -------------------------------------------------------------------------- */

interface TinyChunkStream {
  stream: ReadableStream<Uint8Array>;
  readonly cancelled: boolean;
  readonly chunks: number;
}

function tinyChunkStream(bytes: Uint8Array, chunkSize: number): TinyChunkStream {
  let offset = 0;
  let cancelled = false;
  let chunks = 0;

  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (cancelled) return;
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      const slice = bytes.slice(offset, offset + chunkSize);
      offset += slice.length;
      chunks++;
      controller.enqueue(slice);
    },
    cancel() {
      cancelled = true;
    },
  });

  return {
    stream,
    get cancelled() {
      return cancelled;
    },
    get chunks() {
      return chunks;
    },
  };
}

function streamResponse(bytes: Uint8Array, chunkSize: number): {
  fetcher: typeof fetch;
  source: TinyChunkStream;
} {
  const source = tinyChunkStream(bytes, chunkSize);
  const fetcher = (async () =>
    new Response(source.stream, {
      status: 200,
      headers: { 'content-type': 'text/csv' },
    })) as unknown as typeof fetch;
  return { fetcher, source };
}

describe('phase 3 VPN / proxy detection', () => {
  it('streams the vpngate CSV, skips 200KB Base64 columns, and cancels early', async () => {
    const huge = 'A'.repeat(200_000);
    const hugeTail = 'B'.repeat(200_000);
    const csv = [
      '*vpn gate public relay list',
      '*hostname,ip,score,ping,speed,country,openvpn_config',
      `relay-one,198.51.100.1,100,10,1000000,JP,${huge},padding`,
      `relay-two,203.0.113.77,100,10,1000000,JP,${huge},padding`,
      `relay-three,198.51.100.3,100,10,1000000,JP,${hugeTail},padding`,
      `relay-four,198.51.100.4,100,10,1000000,JP,${hugeTail},padding`,
      '',
    ].join('\r\n');

    const bytes = new TextEncoder().encode(csv);
    const { fetcher, source } = streamResponse(bytes, 7);
    const totalChunks = Math.ceil(bytes.length / 7);

    const result = await checkVpnGateStream('203.0.113.77', 'https://vpngate.test/list.csv', fetcher);

    expect(result).toMatchObject({
      source: 'vpngate',
      ok: true,
      detected: true,
      isVpn: true,
    });
    expect(source.cancelled).toBe(true);
    expect(source.chunks).toBeLessThan(totalChunks);
  });

  it('returns ok/not detected for a benign relay list', async () => {
    const csv = [
      '*hostname,ip,score',
      'relay-one,198.51.100.1,100',
      'relay-two,198.51.100.2,100',
      '',
    ].join('\n');

    const { fetcher } = streamResponse(new TextEncoder().encode(csv), 5);
    const result = await checkVpnGateStream('203.0.113.77', 'https://vpngate.test/list.csv', fetcher);

    expect(result.ok).toBe(true);
    expect(result.detected).toBe(false);
  });

  it('caches ip-api lookups in KV for 12 hours', async () => {
    const { kv, store } = createTestKv();
    let calls = 0;
    const fetcher = (async () => {
      calls++;
      return jsonResponse({
        status: 'success',
        as: 'AS64500 Example ISP',
        isp: 'Example ISP',
        proxy: true,
        hosting: false,
        mobile: true,
        query: '203.0.113.9',
      });
    }) as unknown as typeof fetch;

    const first = await checkIpApi('203.0.113.9', kv, 'https://ipapi.test/json', fetcher);
    expect(first).toMatchObject({
      source: 'ip-api',
      ok: true,
      detected: true,
      isProxy: true,
      isMobile: true,
      asn: 'AS64500',
    });
    expect(calls).toBe(1);

    const cachedEntry = store.get('vpn:ipapi:203.0.113.9');
    expect(cachedEntry).toBeDefined();
    expect(cachedEntry?.expiresAt).toBeGreaterThan(Date.now() + 11 * 60 * 60 * 1000);
    expect(cachedEntry?.expiresAt).toBeLessThanOrEqual(Date.now() + 12 * 60 * 60 * 1000);

    const second = await checkIpApi('203.0.113.9', kv, 'https://ipapi.test/json', fetcher);
    expect(second).toEqual(first);
    expect(calls).toBe(1);

    // Expired entries are refetched.
    const entry = store.get('vpn:ipapi:203.0.113.9');
    if (entry) entry.expiresAt = Date.now() - 1;
    await checkIpApi('203.0.113.9', kv, 'https://ipapi.test/json', fetcher);
    expect(calls).toBe(2);
  });

  it('reports ip-api non-success responses as source errors', async () => {
    const { kv } = createTestKv();
    const fetcher = (async () =>
      jsonResponse({ status: 'fail', message: 'private range' })) as unknown as typeof fetch;

    const result = await checkIpApi('10.0.0.1', kv, 'https://ipapi.test/json', fetcher);
    expect(result.ok).toBe(false);
    expect(result.error).toBe('private range');
  });

  it('parses ipinfo schema and caches the result', async () => {
    const { kv, store } = createTestKv();
    let calls = 0;
    const fetcher = (async () => {
      calls++;
      return jsonResponse({
        anonymous: {
          is_vpn: true,
          is_proxy: false,
          is_tor: false,
          is_hosting: false,
        },
        as: { asn: 64501, type: 'isp' },
        carrier: { is_mobile: true },
      });
    }) as unknown as typeof fetch;

    const result = await checkIpInfoUnlimited(
      '203.0.113.10',
      kv,
      'https://ipinfo.test',
      fetcher,
    );
    expect(result).toMatchObject({
      source: 'ipinfo',
      ok: true,
      detected: true,
      isVpn: true,
      isProxy: false,
      isTor: false,
      isHosting: false,
      isMobile: true,
      asn: 'AS64501',
    });
    expect(calls).toBe(1);
    expect(store.has('vpn:ipinfo:203.0.113.10')).toBe(true);

    // A throwing fetcher still yields the cached value.
    const failingFetcher = (async () => {
      throw new Error('should not be called');
    }) as unknown as typeof fetch;
    const cached = await checkIpInfoUnlimited(
      '203.0.113.10',
      kv,
      'https://ipinfo.test',
      failingFetcher,
    );
    expect(cached).toEqual(result);
    expect(calls).toBe(1);
  });

  it('treats ipinfo hosting ASNs and relays as detections', async () => {
    const { kv } = createTestKv();
    const fetcher = (async () =>
      jsonResponse({
        anonymous: { is_relay: true },
        as: { asn: 'AS16276', type: 'hosting' },
        company: { type: 'hosting' },
      })) as unknown as typeof fetch;

    const result = await checkIpInfoUnlimited(
      '203.0.113.11',
      kv,
      'https://ipinfo.test',
      fetcher,
    );
    expect(result.detected).toBe(true);
    expect(result.isProxy).toBe(true);
    expect(result.isHosting).toBe(true);
    expect(result.asn).toBe('AS16276');
  });

  it('blocks ipinfo anonymous.is_anonymous and top-level is_bogon flags', async () => {
    const { kv } = createTestKv();

    const anonymousFetcher = (async () =>
      jsonResponse({
        anonymous: { is_anonymous: true },
        as: { asn: 64502, type: 'isp' },
      })) as unknown as typeof fetch;
    const anonymous = await checkIpInfoUnlimited(
      '203.0.113.31',
      kv,
      'https://ipinfo.test',
      anonymousFetcher,
    );
    expect(anonymous.ok).toBe(true);
    expect(anonymous.detected).toBe(true);

    const bogonFetcher = (async () =>
      jsonResponse({ is_bogon: true })) as unknown as typeof fetch;
    const bogon = await checkIpInfoUnlimited(
      '203.0.113.32',
      kv,
      'https://ipinfo.test',
      bogonFetcher,
    );
    expect(bogon.ok).toBe(true);
    expect(bogon.detected).toBe(true);
  });

  it('runs sources in parallel and survives one timing out when VPNGATE_ENABLED is true', async () => {
    const env = makeEnv({ ...(await makeTestEnv()), VPNGATE_ENABLED: 'true' });
    const fetcher = createMockFetch({
      handler: (url) => {
        if (url.includes('vpngate')) {
          throw new DOMException('The operation was aborted.', 'TimeoutError');
        }
        if (url.includes('ipinfo')) {
          throw new DOMException('The operation was aborted.', 'TimeoutError');
        }
        if (url.includes('ipapi')) {
          return jsonResponse({
            status: 'success',
            as: 'AS64500 Example',
            proxy: true,
            hosting: false,
            mobile: false,
            query: '203.0.113.12',
          });
        }
        return undefined;
      },
    });

    const result = await runPhase3VpnCheck(env, '203.0.113.12', fetcher);

    expect(result.blocked).toBe(true);
    expect(result.reasons.some((reason) => reason.includes('ip-api detected proxy'))).toBe(
      true,
    );
    expect(result.sources).toHaveLength(3);
    const vpngate = result.sources.find((source) => source.source === 'vpngate');
    expect(vpngate?.ok).toBe(false);
    expect(vpngate?.error).toContain('aborted');
    const ipinfo = result.sources.find((source) => source.source === 'ipinfo');
    expect(ipinfo?.ok).toBe(false);
    expect(result.sources.filter((source) => source.ok)).toHaveLength(1);
    expect(result.asn).toBe('AS64500');
  });

  it('skips vpngate by default (VPNGATE_ENABLED !== true) and does not block when clean', async () => {
    const env = await makeTestEnv();
    const result = await runPhase3VpnCheck(env, '203.0.113.13', createMockFetch());

    expect(result.blocked).toBe(false);
    expect(result.reasons).toEqual([]);
    expect(result.asn).toBe('AS15169');
    expect(result.sources).toHaveLength(2);
    expect(result.sources.every((source) => source.ok)).toBe(true);
  });

  it('fails closed (blocked) when every VPN source errors', async () => {
    const env = await makeTestEnv();
    const failingFetcher = (async () =>
      new Response('upstream unavailable', { status: 503 })) as unknown as typeof fetch;

    const result = await runPhase3VpnCheck(env, '203.0.113.14', failingFetcher);

    expect(result.sources.every((source) => !source.ok)).toBe(true);
    expect(result.blocked).toBe(true);
    expect(result.reasons).toEqual([
      'All VPN/proxy verification sources failed (fail-closed).',
    ]);
  });
});
