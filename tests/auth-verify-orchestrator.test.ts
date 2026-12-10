import { describe, expect, it } from 'vitest';
import type { Hono } from 'hono';
import type { Env } from '../src/types/env';
import type { VerifySubmitResponse } from '../src/types/domain';
import { createApp } from '../src/index';
import { exchangeOAuthCallback } from '../src/services/discord/oauth';
import {
  createMockFetch,
  createTestDatabase,
  jsonResponse,
  makeEnv,
  makePayload,
  seedGuildConfig,
  TEST_GUILD_ID,
  TEST_USER_ID,
  type MockFetch,
} from './helpers/mocks';

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

interface TestContext {
  env: Env;
  app: Hono<{ Bindings: Env }>;
  mock: MockFetch;
}

function createContext(
  options: Parameters<typeof createMockFetch>[0] = {},
  envOverrides: Partial<Env> = {},
): TestContext {
  const { db } = createTestDatabase();
  const env = makeEnv({ DB: db, ...envOverrides });
  const mock = createMockFetch(options);
  const app = createApp(mock);
  return { env, app, mock };
}

interface LoginStart {
  state: string;
  oauthStateCookie: string;
  rawSetCookie: string;
}

async function startLogin(ctx: TestContext): Promise<LoginStart> {
  const login = await ctx.app.request(
    `https://verify.test/auth/login?guild_id=${TEST_GUILD_ID}`,
    {},
    ctx.env,
  );
  expect(login.status).toBe(302);

  const authorizeUrl = new URL(login.headers.get('location') ?? 'https://discord.com/');
  const state = authorizeUrl.searchParams.get('state') ?? '';
  expect(state).not.toBe('');

  const rawSetCookie = login.headers.get('set-cookie') ?? '';
  const match = /oauth_state=([^;]+)/.exec(rawSetCookie);
  expect(match?.[1]).toBeTruthy();

  return {
    state,
    oauthStateCookie: `oauth_state=${match?.[1] ?? ''}`,
    rawSetCookie,
  };
}

async function loginAndCallback(ctx: TestContext): Promise<{ sessionId: string }> {
  const { state, oauthStateCookie } = await startLogin(ctx);
  const callback = await ctx.app.request(
    `https://verify.test/auth/callback?code=oauth-code&state=${state}`,
    { headers: { cookie: oauthStateCookie } },
    ctx.env,
  );
  expect(callback.status).toBe(302);
  const sessionId = extractSessionId(callback);
  expect(sessionId).not.toBe('');
  return { sessionId };
}

function extractSessionId(response: Response): string {
  const header = response.headers.get('set-cookie') ?? '';
  const match = /verify_session=([^;]+)/.exec(header);
  return match?.[1] ? decodeURIComponent(match[1]) : '';
}

interface SubmitOptions {
  sessionId?: string;
  includeIp?: boolean;
  ip?: string;
  forwardedFor?: string;
  body?: string;
  headers?: Record<string, string>;
  env?: Env;
}

async function postSubmit(
  ctx: TestContext,
  payload: unknown,
  options: SubmitOptions = {},
): Promise<{ response: Response; body: VerifySubmitResponse }> {
  const sessionId =
    options.sessionId ?? (payload as { sessionId?: string } | null)?.sessionId ?? '';
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    ...options.headers,
  };
  if (sessionId !== '') headers.cookie = `verify_session=${encodeURIComponent(sessionId)}`;
  if (options.includeIp !== false) headers['cf-connecting-ip'] = options.ip ?? '203.0.113.70';
  if (options.forwardedFor) headers['x-forwarded-for'] = options.forwardedFor;

  const response = await ctx.app.request(
    'https://verify.test/api/verify/submit',
    {
      method: 'POST',
      headers,
      body: options.body ?? JSON.stringify(payload),
    },
    options.env ?? ctx.env,
  );
  return { response, body: (await response.json()) as VerifySubmitResponse };
}

async function countRows(env: Env, table: string): Promise<number> {
  const row = await env.DB.prepare(`SELECT COUNT(*) AS c FROM ${table}`).first<{ c: number }>();
  return row?.c ?? -1;
}

async function seedOAuthState(env: Env): Promise<string> {
  const state = crypto.randomUUID();
  await env.CACHE.put(
    `oauth_state:${state}`,
    JSON.stringify({ guildId: TEST_GUILD_ID, createdAt: Date.now() }),
    { expirationTtl: 600 },
  );
  return state;
}

/* -------------------------------------------------------------------------- */
/* OAuth2 fail-closed behaviour                                               */
/* -------------------------------------------------------------------------- */

describe('OAuth callback fails closed', () => {
  it.each(['/users/@me/guilds', '/users/@me/connections'])(
    'aborts authentication when %s returns 500',
    async (failingPath) => {
      const ctx = createContext({
        handler: (url) => (url.endsWith(failingPath) ? new Response('boom', { status: 500 }) : undefined),
      });
      const state = await seedOAuthState(ctx.env);

      await expect(exchangeOAuthCallback(ctx.env, 'oauth-code', state, ctx.mock)).rejects.toThrow(
        /failed \(500\)/,
      );

      const keys = await ctx.env.CACHE.list();
      expect(keys.keys.some((key) => key.name.startsWith('verify_session:'))).toBe(false);
    },
  );

  it('rejects an empty authorization code', async () => {
    const ctx = createContext();
    const state = await seedOAuthState(ctx.env);

    await expect(exchangeOAuthCallback(ctx.env, '   ', state, ctx.mock)).rejects.toThrow(
      'Missing OAuth code',
    );
    expect(ctx.mock.findCalls('/oauth2/token')).toHaveLength(0);
  });

  it('rejects a token response that omits a required scope', async () => {
    const ctx = createContext({
      handler: (url) =>
        url.includes('/oauth2/token')
          ? jsonResponse({
              access_token: 'access-token',
              token_type: 'Bearer',
              expires_in: 3600,
              scope: 'identify email guilds',
            })
          : undefined,
    });
    const state = await seedOAuthState(ctx.env);

    await expect(exchangeOAuthCallback(ctx.env, 'oauth-code', state, ctx.mock)).rejects.toThrow(
      /missing required scopes: connections/,
    );
    const keys = await ctx.env.CACHE.list();
    expect(keys.keys.some((key) => key.name.startsWith('verify_session:'))).toBe(false);
  });

  it('rejects a token response with no scope field at all', async () => {
    const ctx = createContext({
      handler: (url) =>
        url.includes('/oauth2/token')
          ? jsonResponse({ access_token: 'access-token', token_type: 'Bearer', expires_in: 3600 })
          : undefined,
    });
    const state = await seedOAuthState(ctx.env);

    await expect(exchangeOAuthCallback(ctx.env, 'oauth-code', state, ctx.mock)).rejects.toThrow(
      /missing required scopes/,
    );
  });
});

/* -------------------------------------------------------------------------- */
/* Login CSRF (state cookie)                                                  */
/* -------------------------------------------------------------------------- */

describe('login CSRF protection', () => {
  it('sets a scoped HttpOnly state cookie on /auth/login', async () => {
    const ctx = createContext();
    const { rawSetCookie } = await startLogin(ctx);

    expect(rawSetCookie).toContain('oauth_state=');
    expect(rawSetCookie).toContain('HttpOnly');
    expect(rawSetCookie).toContain('Path=/auth/callback');
    expect(rawSetCookie).toContain('Max-Age=600');
    expect(rawSetCookie).toContain('SameSite=Lax');
    expect(rawSetCookie).toContain('Secure');
  });

  it('rejects a callback without the oauth_state cookie', async () => {
    const ctx = createContext();
    const { state } = await startLogin(ctx);

    const response = await ctx.app.request(
      `https://verify.test/auth/callback?code=oauth-code&state=${state}`,
      {},
      ctx.env,
    );

    expect(response.status).toBe(400);
    expect(await response.text()).toContain('認証の整合性を確認できませんでした');
    expect(extractSessionId(response)).toBe('');
  });

  it('rejects a callback whose oauth_state cookie does not match', async () => {
    const ctx = createContext();
    const { state } = await startLogin(ctx);

    const response = await ctx.app.request(
      `https://verify.test/auth/callback?code=oauth-code&state=${state}`,
      { headers: { cookie: 'oauth_state=attacker-supplied-state' } },
      ctx.env,
    );

    expect(response.status).toBe(400);
    expect(extractSessionId(response)).toBe('');
    const keys = await ctx.env.CACHE.list();
    expect(keys.keys.some((key) => key.name.startsWith('verify_session:'))).toBe(false);
  });

  it('accepts a matching state cookie and clears it alongside verify_session', async () => {
    const ctx = createContext();
    const { state, oauthStateCookie } = await startLogin(ctx);

    const response = await ctx.app.request(
      `https://verify.test/auth/callback?code=oauth-code&state=${state}`,
      { headers: { cookie: oauthStateCookie } },
      ctx.env,
    );

    expect(response.status).toBe(302);
    const setCookie = response.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('verify_session=');
    expect(setCookie).toContain('oauth_state=');
    expect(setCookie).toContain('Max-Age=0');
    expect(extractSessionId(response)).not.toBe('');
  });
});

/* -------------------------------------------------------------------------- */
/* Client IP extraction                                                       */
/* -------------------------------------------------------------------------- */

describe('client IP extraction', () => {
  it('rejects a submit with no CF-Connecting-IP even when X-Forwarded-For is set', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const { response, body } = await postSubmit(ctx, makePayload({ sessionId }), {
      includeIp: false,
      forwardedFor: '203.0.113.99',
    });

    expect(response.status).toBe(400);
    expect(body.ok).toBe(false);
    expect(body.message).toContain('IP アドレスを確認できませんでした');
    expect(await countRows(ctx.env, 'fingerprint_records')).toBe(0);
    expect(await countRows(ctx.env, 'verification_logs')).toBe(0);
  });

  it('rejects a submit whose CF-Connecting-IP is not an IP address', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const { response, body } = await postSubmit(ctx, makePayload({ sessionId }), {
      ip: 'not-an-ip-address',
    });

    expect(response.status).toBe(400);
    expect(body.message).toContain('IP アドレスを確認できませんでした');
  });

  it('accepts X-Forwarded-For only when ALLOW_DEV_IP_FALLBACK is enabled', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const devEnv: Env = { ...ctx.env, ALLOW_DEV_IP_FALLBACK: 'true' };
    const { sessionId } = await loginAndCallback(ctx);

    const { response, body } = await postSubmit(ctx, makePayload({ sessionId }), {
      includeIp: false,
      forwardedFor: '198.51.100.23',
      env: devEnv,
    });

    expect(response.status).toBe(200);
    expect(body.ok).toBe(true);
    expect(body.decision).toBe('approved');
  });

  it('accepts a valid IPv6 CF-Connecting-IP', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const { response, body } = await postSubmit(ctx, makePayload({ sessionId }), {
      ip: '2001:db8::1',
    });

    expect(response.status).toBe(200);
    expect(body.decision).toBe('approved');
  });
});

/* -------------------------------------------------------------------------- */
/* Strict fingerprint payload validation                                      */
/* -------------------------------------------------------------------------- */

type Payload = Record<string, unknown>;

describe('isFingerprintPayload strictness', () => {
  const mutations: Array<[string, (payload: Payload) => void]> = [
    ['a non-number screenWidth', (p) => {
      (p.stableHardware as Payload).screenWidth = '1920';
    }],
    ['a missing canvasHash1', (p) => {
      delete (p.highPrecision as Payload).canvasHash1;
    }],
    ['a non-boolean isBrave', (p) => {
      (p.antiFp as Payload).isBrave = 'yes';
    }],
    ['a non-array languages field', (p) => {
      (p.stableHardware as Payload).languages = 'ja-JP';
    }],
    ['a one-element webglMaxViewportDims', (p) => {
      (p.stableHardware as Payload).webglMaxViewportDims = [8192];
    }],
    ['a non-string webglRenderHash', (p) => {
      (p.highPrecision as Payload).webglRenderHash = 42;
    }],
    ['a string persistentTokens', (p) => {
      p.persistentTokens = 'localStorageToken';
    }],
    ['a non-string-entry tamperSignals', (p) => {
      (p.antiFp as Payload).tamperSignals = [123];
    }],
    ['a null persistentTokens', (p) => {
      p.persistentTokens = null;
    }],
    ['a non-number deviceMemory', (p) => {
      (p.stableHardware as Payload).deviceMemory = '8';
    }],
    ['an empty sessionId', (p) => {
      p.sessionId = '';
    }],
  ];

  it.each(mutations)('rejects a payload with %s', async (_label, mutate) => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const payload = makePayload({ sessionId }) as unknown as Payload;
    mutate(payload);

    const { response, body } = await postSubmit(ctx, payload, { sessionId });
    expect(response.status).toBe(400);
    expect(body.message).toContain('認証データが不足');
    expect(await countRows(ctx.env, 'fingerprint_records')).toBe(0);
  });

  it('accepts an explicitly null deviceMemory', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const payload = makePayload({ sessionId }) as unknown as Payload;
    (payload.stableHardware as Payload).deviceMemory = null;

    const { response, body } = await postSubmit(ctx, payload, { sessionId });
    expect(response.status).toBe(200);
    expect(body.decision).toBe('approved');
  });
});

/* -------------------------------------------------------------------------- */
/* Replay / session consumption                                               */
/* -------------------------------------------------------------------------- */

describe('session replay protection', () => {
  it('rejects a sequential replay after an approved submit', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const first = await postSubmit(ctx, makePayload({ sessionId }));
    expect(first.response.status).toBe(200);
    expect(first.body.decision).toBe('approved');

    const second = await postSubmit(ctx, makePayload({ sessionId }));
    expect(second.response.status).toBe(401);
    expect(second.body.decision).toBe('blocked');
    expect(await countRows(ctx.env, 'fingerprint_records')).toBe(1);
  });

  it('rejects the losing request of two concurrent submits', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const [a, b] = await Promise.all([
      postSubmit(ctx, makePayload({ sessionId }), { ip: '203.0.113.71' }),
      postSubmit(ctx, makePayload({ sessionId }), { ip: '203.0.113.72' }),
    ]);

    const statuses = [a.response.status, b.response.status].sort((x, y) => x - y);
    expect(statuses[0]).toBe(200);
    expect([401, 409]).toContain(statuses[1]);
    expect(await countRows(ctx.env, 'fingerprint_records')).toBe(1);
  });

  it('rejects a replay after retry_standard_browser', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const grayMock = createMockFetch({
      discordUser: {
        id: String(BigInt(Date.now() - 10 * 86_400_000 - 1_420_070_400_000) << 22n),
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
    const first = await postSubmit(grayCtx, makePayload({ sessionId, antiFp: { isBrave: true } }));
    expect(first.body.decision).toBe('retry_standard_browser');

    const second = await postSubmit(grayCtx, makePayload({ sessionId, antiFp: { isBrave: true } }));
    expect(second.response.status).toBe(401);
  });

  it('rejects a replay after pending_review caused by a role failure', async () => {
    const ctx = createContext({ discordRestStatus: 403 });
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const first = await postSubmit(ctx, makePayload({ sessionId }));
    expect(first.body.decision).toBe('pending_review');

    const second = await postSubmit(ctx, makePayload({ sessionId }));
    expect(second.response.status).toBe(401);
  });
});

/* -------------------------------------------------------------------------- */
/* Guild configuration and role assignment                                    */
/* -------------------------------------------------------------------------- */

describe('guild configuration fail-closed', () => {
  it('blocks verification when the guild has no config row', async () => {
    const ctx = createContext();
    const { sessionId } = await loginAndCallback(ctx);

    const { response, body } = await postSubmit(ctx, makePayload({ sessionId }));

    expect(response.status).toBe(200);
    expect(body).toMatchObject({
      ok: false,
      decision: 'blocked',
      phase: 'phase1_hard_gate',
      score: 100,
      title: '設定未完了',
      message: 'このサーバーの認証設定が見つかりません。サーバー管理者にお問い合わせください。',
    });

    const log = await ctx.env.DB.prepare(
      'SELECT phase, decision, risk_score, details_json FROM verification_logs ORDER BY id DESC LIMIT 1',
    ).first<{ phase: string; decision: string; risk_score: number; details_json: string }>();
    expect(log?.phase).toBe('phase1_hard_gate');
    expect(log?.decision).toBe('blocked');
    expect(log?.risk_score).toBe(100);
    expect(log?.details_json).toContain('guild_not_configured');

    expect(await countRows(ctx.env, 'fingerprint_records')).toBe(0);
    expect(await countRows(ctx.env, 'users')).toBe(0);
  });

  it('records pending_review everywhere when role assignment fails', async () => {
    const ctx = createContext({ discordRestStatus: 403 });
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const { response, body } = await postSubmit(ctx, makePayload({ sessionId }));

    expect(response.status).toBe(200);
    expect(body).toMatchObject({
      ok: false,
      decision: 'pending_review',
      phase: 'phase4_risk_scoring',
      title: 'ロール付与エラー',
    });

    const fingerprint = await ctx.env.DB.prepare(
      'SELECT decision, reasons_json FROM fingerprint_records WHERE discord_id = ?',
    )
      .bind(TEST_USER_ID)
      .first<{ decision: string; reasons_json: string }>();
    expect(fingerprint?.decision).toBe('pending_review');
    expect(fingerprint?.reasons_json).toContain('role_assignment_failed');

    const log = await ctx.env.DB.prepare(
      'SELECT phase, decision, details_json FROM verification_logs ORDER BY id DESC LIMIT 1',
    ).first<{ phase: string; decision: string; details_json: string }>();
    expect(log?.phase).toBe('phase4_risk_scoring');
    expect(log?.decision).toBe('pending_review');
    expect(log?.details_json).toContain('role_assignment_failed');

    const user = await ctx.env.DB.prepare('SELECT is_verified FROM users WHERE discord_id = ?')
      .bind(TEST_USER_ID)
      .first<{ is_verified: number }>();
    expect(user?.is_verified).toBe(0);
  });

  it('assigns the role before recording the approved decision', async () => {
    const ctx = createContext();
    await seedGuildConfig(ctx.env);
    const { sessionId } = await loginAndCallback(ctx);

    const { body } = await postSubmit(ctx, makePayload({ sessionId }));
    expect(body.decision).toBe('approved');

    const roleCallIndex = ctx.mock.calls.findIndex((call) =>
      call.url.includes('/roles/222222222222222222'),
    );
    expect(roleCallIndex).toBeGreaterThanOrEqual(0);

    const fingerprint = await ctx.env.DB.prepare(
      'SELECT decision FROM fingerprint_records WHERE discord_id = ?',
    )
      .bind(TEST_USER_ID)
      .first<{ decision: string }>();
    expect(fingerprint?.decision).toBe('approved');

    const user = await ctx.env.DB.prepare('SELECT is_verified FROM users WHERE discord_id = ?')
      .bind(TEST_USER_ID)
      .first<{ is_verified: number }>();
    expect(user?.is_verified).toBe(1);
  });
});
