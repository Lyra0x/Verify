import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign as signBytes, type KeyObject } from 'node:crypto';
import type { Hono } from 'hono';
import type { Env } from '../src/types/env';
import type { ClientFingerprintPayload, VerifySubmitResponse } from '../src/types/domain';
import { createApp } from '../src/index';
import { banCluster, findRoot } from '../src/services/verify/cluster';
import {
  createMockFetch,
  createTestDatabase,
  makeEnv,
  makePayload,
  seedGuildConfig,
  seedFingerprint,
  seedUser,
  TEST_GUILD_ID,
  TEST_USER_ID,
  type MockFetch,
} from './helpers/mocks';

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

const keyPair = generateKeyPairSync('ed25519');
const privateKey = keyPair.privateKey;

function publicKeyHex(publicKey: KeyObject): string {
  const jwk = publicKey.export({ format: 'jwk' });
  if (!jwk.x) throw new Error('missing Ed25519 public key material');
  // Discord wants the raw 32-byte key; JWK exposes it base64url-encoded.
  return Buffer.from(jwk.x, 'base64url').toString('hex');
}

interface TestContext {
  env: Env;
  app: Hono<{ Bindings: Env }>;
  mock: MockFetch;
}

function createContext(options: Parameters<typeof createMockFetch>[0] = {}): TestContext {
  const { db } = createTestDatabase();
  const env = makeEnv({
    DB: db,
    DISCORD_PUBLIC_KEY: publicKeyHex(keyPair.publicKey),
  });
  const mock = createMockFetch(options);
  const app = createApp(mock);
  return { env, app, mock };
}

function signedRequest(
  app: Hono<{ Bindings: Env }>,
  env: Env,
  body: unknown,
  options: { timestamp?: string; signature?: string } = {},
): Promise<Response> | Response {
  const raw = JSON.stringify(body);
  const timestamp = options.timestamp ?? String(Math.floor(Date.now() / 1000));
  const signature =
    options.signature ??
    signBytes(null, Buffer.from(`${timestamp}${raw}`), privateKey).toString('hex');

  return app.request(
    `https://verify.test/interactions`,
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-signature-ed25519': signature,
        'x-signature-timestamp': timestamp,
      },
      body: raw,
    },
    env,
  );
}

type Option = { name: string; type: number; value?: string | number | boolean; options?: Option[] };

function command(
  name: string,
  options: Option[] = [],
  permissions = '8',
): Record<string, unknown> {
  return {
    id: 'interaction-1',
    application_id: 'app-1',
    type: 2,
    guild_id: TEST_GUILD_ID,
    channel_id: '444444444444444444',
    member: {
      user: { id: '999999999999999999', username: 'moderator' },
      permissions,
    },
    data: { id: 'command-1', name, options },
  };
}

function subcommand(name: string, options: Option[] = []): Option {
  return { name, type: 1, options };
}

async function jsonBody(response: Response): Promise<any> {
  return response.json();
}

async function loginAndCallback(
  ctx: TestContext,
  options: { code?: string; stateOverride?: string } = {},
): Promise<{ sessionId: string; cookie: string }> {
  const login = await ctx.app.request(
    `https://verify.test/auth/login?guild_id=${TEST_GUILD_ID}`,
    {},
    ctx.env,
  );
  expect(login.status).toBe(302);
  const location = login.headers.get('location') ?? '';
  const authorizeUrl = new URL(location);
  expect(authorizeUrl.origin + authorizeUrl.pathname).toBe(
    'https://discord.com/oauth2/authorize',
  );
  const state = options.stateOverride ?? authorizeUrl.searchParams.get('state') ?? '';
  expect(state).not.toBe('');

  // The login CSRF cookie must echo the state the browser started with.
  const loginCookie = login.headers.get('set-cookie') ?? '';
  const stateCookieMatch = /oauth_state=([^;]+)/.exec(loginCookie);
  const oauthStateCookie = `oauth_state=${stateCookieMatch?.[1] ?? ''}`;
  expect(stateCookieMatch?.[1]).toBeTruthy();

  const callback = await ctx.app.request(
    `https://verify.test/auth/callback?code=${options.code ?? 'oauth-code'}&state=${state}`,
    { headers: { cookie: oauthStateCookie } },
    ctx.env,
  );
  expect(callback.status).toBe(302);

  const redirect = new URL(callback.headers.get('location') ?? '', 'https://verify.test');
  expect(redirect.pathname).toBe('/verify');

  const cookie = callback.headers.get('set-cookie') ?? '';
  const match = /verify_session=([^;]+)/.exec(cookie);
  const sessionId = match?.[1] ? decodeURIComponent(match[1]) : '';
  expect(sessionId).not.toBe('');

  return { sessionId, cookie };
}

async function submit(
  ctx: TestContext,
  sessionId: string,
  options: {
    ip?: string;
    cookie?: string;
    omitSessionCookie?: boolean;
    payloadOverrides?: Parameters<typeof makePayload>[0];
  } = {},
): Promise<{ response: Response; body: VerifySubmitResponse }> {
  const payload = makePayload({ sessionId, ...options.payloadOverrides });
  const cookieParts: string[] = [];
  if (!options.omitSessionCookie) {
    cookieParts.push(`verify_session=${encodeURIComponent(sessionId)}`);
  }
  if (options.cookie) {
    cookieParts.push(options.cookie);
  }
  const response = await ctx.app.request(
    'https://verify.test/api/verify/submit',
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'cf-connecting-ip': options.ip ?? '203.0.113.60',
        ...(cookieParts.length > 0 ? { cookie: cookieParts.join('; ') } : {}),
      },
      body: JSON.stringify(payload),
    },
    ctx.env,
  );
  return { response, body: (await response.json()) as VerifySubmitResponse };
}

const OTHER_HARDWARE = {
  gpuVendor: 'Other Vendor',
  gpuRenderer: 'Other Renderer',
  timezone: 'UTC',
  platform: 'Linux',
  fontHash: 'other-font',
};

function deviceCookieFrom(response: Response): string | null {
  const header = response.headers.get('set-cookie');
  if (!header) return null;
  const match = /verify_device_token=([^;]+)/.exec(header);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

/* -------------------------------------------------------------------------- */
/* Discord interactions                                                       */
/* -------------------------------------------------------------------------- */

describe('POST /interactions', () => {
  it('serves health and the root banner', async () => {
    const ctx = createContext();
    const health = await ctx.app.request('https://verify.test/health', {}, ctx.env);
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({ ok: true, service: 'verify' });

    const root = await ctx.app.request('https://verify.test/', {}, ctx.env);
    expect(await root.text()).toContain('Verify bot is running');
  });

  it('rejects an invalid Ed25519 signature', async () => {
    const ctx = createContext();
    const response = await signedRequest(ctx.app, ctx.env, { type: 1 }, {
      signature: '00'.repeat(64),
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'invalid request signature' });
  });

  it('rejects a stale X-Signature-Timestamp to prevent replay attacks', async () => {
    const ctx = createContext();
    const staleTs = String(Math.floor(Date.now() / 1000) - 600);
    const response = await signedRequest(ctx.app, ctx.env, { type: 1 }, {
      timestamp: staleTs,
    });
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'stale or invalid request timestamp' });
  });

  it('answers a valid PING with PONG', async () => {
    const ctx = createContext();
    const response = await signedRequest(ctx.app, ctx.env, { type: 1 });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ type: 1 });
  });

  it('rejects commands from members without admin permissions', async () => {
    const ctx = createContext();
    const response = await signedRequest(
      ctx.app,
      ctx.env,
      command('setup-verify', [], '0'),
    );
    const body = await jsonBody(response);
    expect(body.data.content).toContain('You need the **Administrator**');
  });

  it('handles /setup-verify by saving config and posting the panel', async () => {
    const ctx = createContext();
    vi.stubGlobal('fetch', ctx.mock);

    const response = await signedRequest(
      ctx.app,
      ctx.env,
      command('setup-verify', [
        { name: 'channel', type: 3, value: '555555555555555555' },
        { name: 'role', type: 3, value: '666666666666666666' },
        { name: 'log_channel', type: 3, value: '777777777777777777' },
      ]),
    );
    const body = await jsonBody(response);
    expect(body.data.content).toContain('Verification configured.');
    expect(body.data.content).toContain('<#555555555555555555>');

    const config = await ctx.env.DB.prepare(
      'SELECT * FROM guild_configs WHERE guild_id = ?',
    )
      .bind(TEST_GUILD_ID)
      .first<Record<string, unknown>>();
    expect(config).toMatchObject({
      verified_role_id: '666666666666666666',
      log_channel_id: '777777777777777777',
      verify_channel_id: '555555555555555555',
    });
    expect(ctx.mock.findCalls('/channels/555555555555555555/messages')).toHaveLength(1);
  });

  it('handles /blacklist-guild add and list', async () => {
    const ctx = createContext();
    ctx.env.BOT_OWNER_IDS = '999999999999999999';

    const addResponse = await signedRequest(
      ctx.app,
      ctx.env,
      command('blacklist-guild', [
        subcommand('add', [
          { name: 'guild_id', type: 3, value: '888888888888888888' },
          { name: 'reason', type: 3, value: 'raid' },
        ]),
      ]),
    );
    expect((await jsonBody(addResponse)).data.content).toBe(
      'Blacklisted guild `888888888888888888` — raid.',
    );

    const row = await ctx.env.DB.prepare(
      'SELECT * FROM blacklisted_guilds WHERE guild_id = ?',
    )
      .bind('888888888888888888')
      .first<Record<string, unknown>>();
    expect(row).toMatchObject({ reason: 'raid', added_by: '999999999999999999' });

    const listResponse = await signedRequest(
      ctx.app,
      ctx.env,
      command('blacklist-guild', [subcommand('list')]),
    );
    const listBody = await jsonBody(listResponse);
    expect(listBody.data.embeds[0].title).toBe('Blacklisted guilds (1)');
  });

  it('validates and stores whitelisted email domains', async () => {
    const ctx = createContext();
    ctx.env.BOT_OWNER_IDS = '999999999999999999';

    const invalid = await signedRequest(
      ctx.app,
      ctx.env,
      command('whitelist-domain', [
        subcommand('add', [{ name: 'domain', type: 3, value: 'not a domain' }]),
      ]),
    );
    expect((await jsonBody(invalid)).data.content).toContain('bare domain');

    const valid = await signedRequest(
      ctx.app,
      ctx.env,
      command('whitelist-domain', [
        subcommand('add', [{ name: 'domain', type: 3, value: 'Example.ORG' }]),
      ]),
    );
    expect((await jsonBody(valid)).data.content).toBe(
      'Whitelisted email domain `example.org`.',
    );
    const row = await ctx.env.DB.prepare(
      'SELECT domain FROM whitelisted_email_domains WHERE domain = ?',
    )
      .bind('example.org')
      .first<{ domain: string }>();
    expect(row?.domain).toBe('example.org');
  });

  it('returns an alt-check embed for a known user', async () => {
    const ctx = createContext();
    const personId = await seedUser(ctx.env, {
      discordId: '123123123123123123',
      username: 'suspicious',
      normalizedEmail: 'shared@gmail.com',
    });
    await seedFingerprint(ctx.env, {
      discordId: '123123123123123123',
      personId,
      guildId: TEST_GUILD_ID,
    });

    const response = await signedRequest(
      ctx.app,
      ctx.env,
      command('alt-check', [{ name: 'user', type: 3, value: '123123123123123123' }]),
    );
    const body = await jsonBody(response);
    expect(body.data.embeds[0].title).toBe('Alt check: suspicious');
    const fields = body.data.embeds[0].fields as Array<{ name: string; value: string }>;
    expect(fields.find((field) => field.name === 'Person ID')?.value).toContain(personId);
    expect(body.data.flags).toBe(64);
  });

  it('manually approves, unbans, assigns the role, and writes a mod log', async () => {
    const ctx = createContext();
    vi.stubGlobal('fetch', ctx.mock);
    await seedGuildConfig(ctx.env, { verifiedRoleId: '777000000000000001' });

    const personId = await seedUser(ctx.env, {
      discordId: '321321321321321321',
      username: 'unverified',
    });
    await banCluster(ctx.env.DB, personId, 'raid');

    const response = await signedRequest(
      ctx.app,
      ctx.env,
      command('manual-approve', [
        { name: 'user', type: 3, value: '321321321321321321' },
        { name: 'unban', type: 5, value: true },
        { name: 'note', type: 3, value: 'appealed in #support' },
      ]),
    );
    const body = await jsonBody(response);
    expect(body.data.content).toContain('Manually approved <@321321321321321321>');
    expect(body.data.content).toContain('Cluster ban lifted.');
    expect(body.data.content).toContain('The verified role was assigned.');

    const root = await findRoot(ctx.env.DB, personId);
    expect(root?.is_banned).toBe(0);

    const user = await ctx.env.DB.prepare('SELECT * FROM users WHERE discord_id = ?')
      .bind('321321321321321321')
      .first<{ is_verified: number; is_manually_approved: number }>();
    expect(user).toMatchObject({ is_verified: 1, is_manually_approved: 1 });

    const log = await ctx.env.DB.prepare(
      'SELECT * FROM verification_logs WHERE discord_id = ?',
    )
      .bind('321321321321321321')
      .first<{ phase: string; decision: string }>();
    expect(log).toMatchObject({ phase: 'manual_approve', decision: 'approved' });

    expect(ctx.mock.findCalls('/roles/777000000000000001')).toHaveLength(1);
    expect(ctx.mock.findCalls('/channels/333333333333333333/messages')).toHaveLength(1);
  });
});

/* -------------------------------------------------------------------------- */
/* OAuth + verification end-to-end                                            */
/* -------------------------------------------------------------------------- */

describe('OAuth2 verification end-to-end', () => {
  it('rejects /auth/login without a valid guild id', async () => {
    const ctx = createContext();
    const response = await ctx.app.request('https://verify.test/auth/login', {}, ctx.env);
    expect(response.status).toBe(400);
    expect(await response.text()).toContain('認証を開始できません');
  });

  it('renders the verify page and approves a normal user', async () => {
    const ctx = createContext({
      discordConnections: [
        { id: 'connection-1', name: 'tester', type: 'steam', verified: true },
      ],
    });
    await seedGuildConfig(ctx.env, { verifiedRoleId: '777000000000000002' });

    const { sessionId, cookie } = await loginAndCallback(ctx);
    expect(cookie).toContain('verify_session=');
    expect(cookie).toContain('HttpOnly');
    expect(cookie).toContain('SameSite=Lax');
    expect(cookie).toContain('Secure');

    const page = await ctx.app.request(
      'https://verify.test/verify',
      { headers: { cookie: `verify_session=${encodeURIComponent(sessionId)}` } },
      ctx.env,
    );
    expect(page.status).toBe(200);
    expect(page.headers.get('cache-control')).toBe('no-store');
    expect(page.headers.get('x-content-type-options')).toBe('nosniff');
    const html = await page.text();
    expect(html).toContain('Tester');
    expect(html).toContain('test-site-key');

    const { response, body } = await submit(ctx, sessionId, { ip: '203.0.113.61' });
    expect(response.status).toBe(200);
    expect(body).toMatchObject({
      ok: true,
      decision: 'approved',
      phase: 'phase4_risk_scoring',
      score: 0,
      title: '認証完了',
    });
    expect(body.issuedDeviceToken).toBeTruthy();
    expect(deviceCookieFrom(response)).toBe(body.issuedDeviceToken);

    const deviceCookie = response.headers.get('set-cookie') ?? '';
    expect(deviceCookie).toContain('verify_device_token=');
    expect(deviceCookie).toContain('Max-Age=31536000');
    expect(deviceCookie).toContain('HttpOnly');

    const user = await ctx.env.DB.prepare('SELECT * FROM users WHERE discord_id = ?')
      .bind(TEST_USER_ID)
      .first<{ is_verified: number; person_id: string }>();
    expect(user?.is_verified).toBe(1);
    expect(ctx.mock.findCalls('/roles/777000000000000002')).toHaveLength(1);

    // Session is single-use after approval.
    const expired = await ctx.app.request(
      'https://verify.test/verify',
      { headers: { cookie: `verify_session=${encodeURIComponent(sessionId)}` } },
      ctx.env,
    );
    expect(expired.status).toBe(400);
  });

  it('prevents session fixation when verify_session cookie is missing or mismatched', async () => {
    const ctx = createContext();
    const { sessionId } = await loginAndCallback(ctx);

    const noCookiePage = await ctx.app.request(
      `https://verify.test/verify?session=${encodeURIComponent(sessionId)}`,
      {},
      ctx.env,
    );
    expect(noCookiePage.status).toBe(400);

    const noCookieSubmit = await submit(ctx, sessionId, { omitSessionCookie: true });
    expect(noCookieSubmit.response.status).toBe(401);
  });

  it('blocks a second account reusing the device token cookie', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env, { verifiedRoleId: '777000000000000003' });

    const first = await loginAndCallback(ctx);
    const approved = await submit(ctx, first.sessionId, { ip: '203.0.113.62' });
    expect(approved.body.decision).toBe('approved');
    const token = deviceCookieFrom(approved.response);
    expect(token).toBeTruthy();

    // Same Workers/DB env, new Discord account.
    const secondMock = createMockFetch({
      discordUser: {
        id: '200000000000000002',
        username: 'alt-account',
        global_name: 'Alt Account',
        avatar: null,
        email: 'alt-account@gmail.com',
        verified: true,
      },
      discordConnections: [],
    });
    const secondCtx: TestContext = { env: ctx.env, mock: secondMock, app: createApp(secondMock) };

    const second = await loginAndCallback(secondCtx);
    const blocked = await submit(secondCtx, second.sessionId, {
      ip: '203.0.113.63',
      cookie: `verify_device_token=${encodeURIComponent(token ?? '')}`,
    });

    expect(blocked.response.status).toBe(200);
    expect(blocked.body).toMatchObject({
      ok: false,
      decision: 'blocked',
      phase: 'phase2_deterministic_alt',
      score: 100,
      title: '認証ブロック (Alt検知)',
    });
    expect(blocked.body.issuedDeviceToken).toBeTruthy();

    const altUser = await ctx.env.DB.prepare('SELECT * FROM users WHERE discord_id = ?')
      .bind('200000000000000002')
      .first<{ is_verified: number; person_id: string }>();
    expect(altUser?.is_verified).toBe(0);
    const root = await findRoot(ctx.env.DB, altUser?.person_id ?? '');
    expect(root?.is_banned).toBe(1);
  });

  it('shows the Brave gray-zone retry guidance', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const grayMock = createMockFetch({
      discordUser: {
        id: String((BigInt(Date.now() - 10 * 86_400_000 - 1_420_070_400_000) << 22n)),
        username: 'brave-user',
        global_name: 'Brave User',
        avatar: null,
        email: 'brave-user@gmail.com',
        verified: true,
      },
      discordConnections: [],
    });
    const grayCtx: TestContext = { env: ctx.env, mock: grayMock, app: createApp(grayMock) };

    const { sessionId } = await loginAndCallback(grayCtx);
    const { body } = await submit(grayCtx, sessionId, {
      ip: '203.0.113.64',
      payloadOverrides: { antiFp: { isBrave: true } },
    });

    expect(body).toMatchObject({
      ok: false,
      decision: 'retry_standard_browser',
      phase: 'phase4_risk_scoring',
      score: 47,
      title: 'ブラウザを変更して再認証してください',
      guidanceMessage: '標準ブラウザ（Chrome / Safari 等）またはシールド OFF で再認証してください。',
    });
    expect(body.issuedDeviceToken).toBeTruthy();
  });

  it('blocks VPN / proxy users at phase 3', async () => {
    const ctx = createContext({
      ipApi: {
        status: 'success',
        as: 'AS64500 Example VPN',
        isp: 'Example VPN',
        proxy: true,
        hosting: false,
        mobile: false,
        query: '198.18.0.5',
      },
    });
    await seedGuildConfig(ctx.env);

    const { sessionId } = await loginAndCallback(ctx);
    const { body } = await submit(ctx, sessionId, {
      ip: '198.18.0.5',
      payloadOverrides: { stableHardware: OTHER_HARDWARE },
    });

    expect(body).toMatchObject({
      ok: false,
      decision: 'blocked',
      phase: 'phase3_vpn_proxy',
      score: 100,
      title: '認証ブロック (VPN/Proxy検知)',
    });

    const user = await ctx.env.DB.prepare('SELECT * FROM users WHERE discord_id = ?')
      .bind(TEST_USER_ID)
      .first<{ is_verified: number }>();
    expect(user?.is_verified).toBe(0);
  });

  it('returns 401 when the session has expired', async () => {
    const ctx = createContext();
    const { body, response } = await submit(ctx, 'missing-session-id');
    expect(response.status).toBe(401);
    expect(body).toMatchObject({
      ok: false,
      decision: 'blocked',
      phase: 'phase1_hard_gate',
      score: 100,
    });
  });

  it('rejects malformed tamperSignals in submission bodies with 400', async () => {
    const ctx = createContext();
    const { sessionId } = await loginAndCallback(ctx);
    const badPayload = makePayload({ sessionId });
    (badPayload.antiFp as unknown as Record<string, unknown>).tamperSignals = 'not-an-array';

    const response = await ctx.app.request(
      'https://verify.test/api/verify/submit',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          cookie: `verify_session=${encodeURIComponent(sessionId)}`,
        },
        body: JSON.stringify(badPayload),
      },
      ctx.env,
    );
    expect(response.status).toBe(400);
  });

  it('rejects malformed submission bodies', async () => {
    const ctx = createContext();
    const response = await ctx.app.request(
      'https://verify.test/api/verify/submit',
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ sessionId: 'x' }),
      },
      ctx.env,
    );
    expect(response.status).toBe(400);
    const body = (await response.json()) as VerifySubmitResponse;
    expect(body.decision).toBe('blocked');
    expect(body.message).toContain('認証データが不足');
  });

  it('renders a 400 page when the session query param is missing', async () => {
    const ctx = createContext();
    const response = await ctx.app.request('https://verify.test/verify', {}, ctx.env);
    expect(response.status).toBe(400);
    expect(await response.text()).toContain('認証セッションが見つかりません');
  });

  it('handles a cancelled OAuth callback', async () => {
    const ctx = createContext();
    const response = await ctx.app.request(
      'https://verify.test/auth/callback?error=access_denied',
      {},
      ctx.env,
    );
    expect(response.status).toBe(400);
    expect(await response.text()).toContain('認証がキャンセルされました');
  });
});

/* Keep the payload type import used for documentation clarity. */
export type { ClientFingerprintPayload };
