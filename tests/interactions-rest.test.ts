import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';
import type { Hono } from 'hono';
import type { Env } from '../src/types/env';
import { createApp } from '../src/index';
import {
  DISCORD_COMMANDS,
  registerCommands,
  type DiscordSlashCommandDef,
} from '../src/services/discord/rest';
import {
  createMockFetch,
  createTestDatabase,
  makeEnv,
  seedFingerprint,
  seedUser,
  TEST_GUILD_ID,
  type MockFetch,
} from './helpers/mocks';

/* -------------------------------------------------------------------------- */
/* Harness                                                                    */
/* -------------------------------------------------------------------------- */

const keyPair = generateKeyPairSync('ed25519');
const privateKey = keyPair.privateKey;

const MODERATOR_ID = '999999999999999999';
const OTHER_GUILD_ID = '777777777777777777';

function publicKeyHex(publicKey: KeyObject): string {
  const jwk = publicKey.export({ format: 'jwk' });
  if (!jwk.x) throw new Error('missing Ed25519 public key material');
  return Buffer.from(jwk.x, 'base64url').toString('hex');
}

interface TestContext {
  env: Env;
  app: Hono<{ Bindings: Env }>;
  mock: MockFetch;
}

function createContext(overrides: Partial<Env> = {}): TestContext {
  const { db } = createTestDatabase();
  const env = makeEnv({
    DB: db,
    DISCORD_PUBLIC_KEY: publicKeyHex(keyPair.publicKey),
    ...overrides,
  });
  const mock = createMockFetch();
  const app = createApp(mock);
  return { env, app, mock };
}

function signedRequest(
  ctx: TestContext,
  body: unknown,
  options: { timestamp?: string } = {},
): Promise<Response> | Response {
  const raw = JSON.stringify(body);
  const timestamp = options.timestamp ?? String(Math.floor(Date.now() / 1000));
  const signature = signBytes(null, Buffer.from(`${timestamp}${raw}`), privateKey).toString('hex');

  return ctx.app.request(
    'https://verify.test/interactions',
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-signature-ed25519': signature,
        'x-signature-timestamp': timestamp,
      },
      body: raw,
    },
    ctx.env,
  );
}

type Option = { name: string; type: number; value?: string | number | boolean; options?: Option[] };

function command(
  name: string,
  options: Option[] = [],
  permissions = '8',
  overrides: { guildId?: string; userId?: string } = {},
): Record<string, unknown> {
  return {
    id: 'interaction-1',
    application_id: 'app-1',
    type: 2,
    guild_id: overrides.guildId ?? TEST_GUILD_ID,
    channel_id: '444444444444444444',
    member: {
      user: { id: overrides.userId ?? MODERATOR_ID, username: 'moderator' },
      permissions,
    },
    data: { id: 'command-1', name, options },
  };
}

function subcommand(name: string, options: Option[] = []): Option {
  return { name, type: 1, options };
}

interface InteractionBody {
  data: {
    content: string;
    flags?: number;
    embeds?: Array<{
      title?: string;
      description?: string;
      fields?: Array<{ name: string; value: string }>;
    }>;
  };
}

async function jsonBody(response: Response): Promise<InteractionBody> {
  return (await response.json()) as InteractionBody;
}

function fieldValue(body: InteractionBody, name: string): string | undefined {
  return body.data.embeds?.[0]?.fields?.find((field) => field.name === name)?.value;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

/* -------------------------------------------------------------------------- */
/* Global command authorization                                               */
/* -------------------------------------------------------------------------- */

describe('global command authorization', () => {
  it('rejects an ordinary guild admin when BOT_OWNER_IDS and ADMIN_GUILD_ID are unset', async () => {
    const ctx = createContext();

    const response = await signedRequest(
      ctx,
      command('blacklist-guild', [
        subcommand('add', [{ name: 'guild_id', type: 3, value: '888888888888888888' }]),
      ]),
    );
    const body = await jsonBody(response);

    expect(body.data.flags).toBe(64);
    expect(body.data.content).toContain('bot owner');
    const row = await ctx.env.DB.prepare(
      'SELECT 1 AS present FROM blacklisted_guilds WHERE guild_id = ?',
    )
      .bind('888888888888888888')
      .first<{ present: number }>();
    expect(row).toBeNull();
  });

  it('rejects when neither the owner list nor the admin guild matches', async () => {
    const ctx = createContext({
      BOT_OWNER_IDS: '111111111111111111, 222222222222222222',
      ADMIN_GUILD_ID: '333333333333333333',
    });

    const response = await signedRequest(
      ctx,
      command('whitelist-domain', [
        subcommand('add', [{ name: 'domain', type: 3, value: 'example.org' }]),
      ]),
    );
    expect((await jsonBody(response)).data.content).toContain('bot owner');

    const row = await ctx.env.DB.prepare(
      'SELECT 1 AS present FROM whitelisted_email_domains WHERE domain = ?',
    )
      .bind('example.org')
      .first<{ present: number }>();
    expect(row).toBeNull();
  });

  it('rejects a non-administrator in ADMIN_GUILD_ID', async () => {
    const ctx = createContext({ ADMIN_GUILD_ID: TEST_GUILD_ID });

    const response = await signedRequest(
      ctx,
      command(
        'blacklist-guild',
        [subcommand('add', [{ name: 'guild_id', type: 3, value: '888888888888888888' }])],
        '0',
      ),
    );
    expect((await jsonBody(response)).data.content).toContain('bot owner');
  });

  it('allows a bot owner even without guild administrative permissions', async () => {
    const ctx = createContext({ BOT_OWNER_IDS: MODERATOR_ID });

    const response = await signedRequest(
      ctx,
      command(
        'whitelist-domain',
        [subcommand('add', [{ name: 'domain', type: 3, value: 'Example.ORG' }])],
        '0',
      ),
    );
    expect((await jsonBody(response)).data.content).toBe(
      'Whitelisted email domain `example.org`.',
    );

    const row = await ctx.env.DB.prepare(
      'SELECT domain FROM whitelisted_email_domains WHERE domain = ?',
    )
      .bind('example.org')
      .first<{ domain: string }>();
    expect(row?.domain).toBe('example.org');
  });

  it('allows an administrator in ADMIN_GUILD_ID without being a bot owner', async () => {
    const ctx = createContext({ ADMIN_GUILD_ID: TEST_GUILD_ID });

    const response = await signedRequest(
      ctx,
      command('blacklist-guild', [
        subcommand('add', [
          { name: 'guild_id', type: 3, value: '888888888888888888' },
          { name: 'reason', type: 3, value: 'raid' },
        ]),
      ]),
    );
    expect((await jsonBody(response)).data.content).toBe(
      'Blacklisted guild `888888888888888888` — raid.',
    );

    const row = await ctx.env.DB.prepare(
      'SELECT reason FROM blacklisted_guilds WHERE guild_id = ?',
    )
      .bind('888888888888888888')
      .first<{ reason: string }>();
    expect(row?.reason).toBe('raid');
  });
});

/* -------------------------------------------------------------------------- */
/* /alt-check guild scoping                                                   */
/* -------------------------------------------------------------------------- */

describe('/alt-check guild scoping', () => {
  it('rejects inspecting a user verified only in another guild', async () => {
    const ctx = createContext();
    const targetId = '123123123123123123';
    const personId = await seedUser(ctx.env, {
      discordId: targetId,
      username: 'other-guild-user',
    });
    await seedFingerprint(ctx.env, {
      discordId: targetId,
      personId,
      guildId: OTHER_GUILD_ID,
    });

    const response = await signedRequest(
      ctx,
      command('alt-check', [{ name: 'user', type: 3, value: targetId }]),
    );
    const body = await jsonBody(response);

    expect(body.data.flags).toBe(64);
    expect(body.data.content).toBe(
      `No verification record found for <@${targetId}> in this server.`,
    );
  });

  it('scopes the latest fingerprint, linked accounts, and email to this guild', async () => {
    const ctx = createContext();
    const targetId = '111111111111111111';
    const otherClusterUserId = '222222222222222222';

    const personId = await seedUser(ctx.env, {
      discordId: targetId,
      username: 'target',
      normalizedEmail: 'shared@gmail.com',
    });
    await seedUser(ctx.env, {
      discordId: otherClusterUserId,
      personId,
      username: 'other-cluster-user',
    });

    await seedFingerprint(ctx.env, {
      discordId: targetId,
      personId,
      guildId: TEST_GUILD_ID,
      ipPrefix24: '198.51.100.0/24',
      createdAt: 1_000,
    });
    await seedFingerprint(ctx.env, {
      discordId: targetId,
      personId,
      guildId: OTHER_GUILD_ID,
      ipPrefix24: '192.0.2.0/24',
      createdAt: 3_000,
    });
    await seedFingerprint(ctx.env, {
      discordId: otherClusterUserId,
      personId,
      guildId: OTHER_GUILD_ID,
      ipPrefix24: '203.0.113.0/24',
      createdAt: 2_000,
    });

    const response = await signedRequest(
      ctx,
      command('alt-check', [{ name: 'user', type: 3, value: targetId }]),
    );
    const body = await jsonBody(response);

    expect(fieldValue(body, 'Normalized email')).toBe('restricted');
    expect(fieldValue(body, 'Latest fingerprint')).toContain('198.51.100.0/24');
    expect(fieldValue(body, 'Latest fingerprint')).not.toContain('192.0.2.0/24');
    expect(fieldValue(body, 'Linked accounts (1)')).toContain(targetId);
    expect(fieldValue(body, 'Linked accounts (1)')).not.toContain(otherClusterUserId);
  });

  it('lets a bot owner see global cluster data', async () => {
    const ctx = createContext({ BOT_OWNER_IDS: MODERATOR_ID });
    const targetId = '333333333333333333';
    const otherClusterUserId = '444444444444444444';

    const personId = await seedUser(ctx.env, {
      discordId: targetId,
      username: 'target',
      normalizedEmail: 'shared@gmail.com',
    });
    await seedUser(ctx.env, {
      discordId: otherClusterUserId,
      personId,
      username: 'other-cluster-user',
    });

    await seedFingerprint(ctx.env, {
      discordId: targetId,
      personId,
      guildId: TEST_GUILD_ID,
      ipPrefix24: '198.51.100.0/24',
      createdAt: 1_000,
    });
    await seedFingerprint(ctx.env, {
      discordId: targetId,
      personId,
      guildId: OTHER_GUILD_ID,
      ipPrefix24: '192.0.2.0/24',
      createdAt: 3_000,
    });

    const response = await signedRequest(
      ctx,
      command('alt-check', [{ name: 'user', type: 3, value: targetId }]),
    );
    const body = await jsonBody(response);

    expect(fieldValue(body, 'Normalized email')).toBe('shared@gmail.com');
    expect(fieldValue(body, 'Latest fingerprint')).toContain('192.0.2.0/24');
    expect(fieldValue(body, 'Linked accounts (2)')).toContain(otherClusterUserId);
  });

  it('rejects a non-administrator in ADMIN_GUILD_ID from /alt-check', async () => {
    const ctx = createContext({ ADMIN_GUILD_ID: TEST_GUILD_ID });
    const targetId = '666666666666666666';
    const personId = await seedUser(ctx.env, {
      discordId: targetId,
      username: 'target',
      normalizedEmail: 'shared@gmail.com',
    });
    await seedFingerprint(ctx.env, {
      discordId: targetId,
      personId,
      guildId: OTHER_GUILD_ID,
      ipPrefix24: '192.0.2.0/24',
    });

    const response = await signedRequest(
      ctx,
      command(
        'alt-check',
        [{ name: 'user', type: 3, value: targetId }],
        '0',
      ),
    );
    const body = await jsonBody(response);

    expect(body.data.flags).toBe(64);
    expect(body.data.content).toContain('Administrator');
    // No privileged data may leak from the admin guild bypass.
    expect(JSON.stringify(body)).not.toContain('shared@gmail.com');
    expect(JSON.stringify(body)).not.toContain('192.0.2.0/24');
  });
});

/* -------------------------------------------------------------------------- */
/* Long list embeds                                                           */
/* -------------------------------------------------------------------------- */

describe('list description truncation', () => {
  it('truncates /blacklist-guild list at 4000 characters instead of 1000', async () => {
    const ctx = createContext({ BOT_OWNER_IDS: MODERATOR_ID });
    const longReason = 'r'.repeat(120);

    for (let i = 0; i < 50; i++) {
      await ctx.env.DB.prepare(
        'INSERT INTO blacklisted_guilds (guild_id, reason, added_by, created_at) VALUES (?, ?, ?, ?)',
      )
        .bind(`90000000000000${String(i).padStart(4, '0')}`, longReason, 'seed', i)
        .run();
    }

    const response = await signedRequest(
      ctx,
      command('blacklist-guild', [subcommand('list')]),
    );
    const description = (await jsonBody(response)).data.embeds?.[0]?.description ?? '';

    expect(description.length).toBe(4000);
    expect(description.endsWith('…')).toBe(true);
  });

  it('truncates /whitelist-domain list at 4000 characters instead of 1000', async () => {
    const ctx = createContext({ BOT_OWNER_IDS: MODERATOR_ID });

    for (let i = 0; i < 120; i++) {
      const domain = `d${String(i).padStart(3, '0')}.${'a'.repeat(40)}.example.com`;
      await ctx.env.DB.prepare(
        'INSERT INTO whitelisted_email_domains (domain, added_by, created_at) VALUES (?, ?, ?)',
      )
        .bind(domain, 'seed', i)
        .run();
    }

    const response = await signedRequest(
      ctx,
      command('whitelist-domain', [subcommand('list')]),
    );
    const description = (await jsonBody(response)).data.embeds?.[0]?.description ?? '';

    expect(description.length).toBe(4000);
    expect(description.endsWith('…')).toBe(true);
  });
});

/* -------------------------------------------------------------------------- */
/* /manual-approve upsert                                                     */
/* -------------------------------------------------------------------------- */

describe('/manual-approve upsert', () => {
  it('updates username and has_default_avatar on conflict', async () => {
    const ctx = createContext();
    const targetId = '555555555555555555';
    const personId = await seedUser(ctx.env, {
      discordId: targetId,
      username: 'stale-username',
    });

    const mock = createMockFetch({
      discordUser: {
        id: targetId,
        username: 'fresh-username',
        global_name: 'Fresh',
        avatar: null,
      },
    });
    vi.stubGlobal('fetch', mock);

    const response = await signedRequest(
      ctx,
      command('manual-approve', [{ name: 'user', type: 3, value: targetId }]),
    );
    expect((await jsonBody(response)).data.content).toContain(
      `Manually approved <@${targetId}>`,
    );

    const row = await ctx.env.DB.prepare(
      'SELECT username, has_default_avatar, person_id FROM users WHERE discord_id = ?',
    )
      .bind(targetId)
      .first<{ username: string; has_default_avatar: number; person_id: string }>();

    expect(row).toMatchObject({
      username: 'fresh-username',
      has_default_avatar: 1,
      person_id: personId,
    });
  });
});

/* -------------------------------------------------------------------------- */
/* Command definitions and registration errors                                */
/* -------------------------------------------------------------------------- */

describe('DISCORD_COMMANDS', () => {
  it('gates every command behind Administrator or Manage Server and disables DMs', () => {
    for (const definition of DISCORD_COMMANDS as DiscordSlashCommandDef[]) {
      expect(definition.default_member_permissions).toBe('40');
      expect(definition.dm_permission).toBe(false);
    }
  });
});

describe('registerCommands', () => {
  it('includes JSON error details when Discord rejects the registration', async () => {
    const fetcher = (async () =>
      new Response(JSON.stringify({ message: 'Invalid Form Body', code: 50035 }), {
        status: 400,
        headers: { 'content-type': 'application/json' },
      })) as typeof fetch;

    await expect(
      registerCommands('app-id', 'bot-token', DISCORD_COMMANDS, undefined, fetcher),
    ).rejects.toThrow(/Invalid Form Body/);
    await expect(
      registerCommands('app-id', 'bot-token', DISCORD_COMMANDS, undefined, fetcher),
    ).rejects.toThrow(/50035/);
  });
});
