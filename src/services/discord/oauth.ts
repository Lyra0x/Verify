/**
 * Discord OAuth2 (authorization code) helpers.
 *
 * The login URL pins a short-lived `state` in KV; the callback consumes it,
 * exchanges the code, and stores the resulting {@link VerificationSession}.
 */

import type {
  DiscordOAuthConnection,
  DiscordOAuthGuild,
  DiscordOAuthUser,
  VerificationSession,
} from '../../types/domain';
import type { Env } from '../../types/env';

const DISCORD_API_BASE = 'https://discord.com/api/v10';
const DISCORD_AUTHORIZE_URL = 'https://discord.com/oauth2/authorize';
const OAUTH_SCOPES = 'identify email guilds connections';
const REQUIRED_SCOPES = ['identify', 'email', 'guilds', 'connections'] as const;
const STATE_TTL_SECONDS = 600;
const SESSION_TTL_SECONDS = 900;

interface OAuthStateRecord {
  guildId: string;
  createdAt: number;
}

interface DiscordTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  scope?: string;
}

function baseUrl(env: Env): string {
  return env.APP_BASE_URL.replace(/\/+$/, '');
}

export function buildOAuthRedirectUri(env: Env): string {
  return `${baseUrl(env)}/auth/callback`;
}

/**
 * Create a Discord OAuth2 authorize URL and persist the `state` -> guild binding.
 *
 * The caller needs the raw `state` for the login CSRF cookie, so this returns
 * both the URL and the state instead of only the URL.
 */
export async function createOAuthLogin(
  env: Env,
  guildId: string,
): Promise<{ url: string; state: string }> {
  const state = crypto.randomUUID();
  const record: OAuthStateRecord = { guildId, createdAt: Date.now() };

  await env.CACHE.put(`oauth_state:${state}`, JSON.stringify(record), {
    expirationTtl: STATE_TTL_SECONDS,
  });

  const url = new URL(DISCORD_AUTHORIZE_URL);
  url.searchParams.set('client_id', env.DISCORD_CLIENT_ID);
  url.searchParams.set('redirect_uri', buildOAuthRedirectUri(env));
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', OAUTH_SCOPES);
  url.searchParams.set('state', state);
  // Intentionally no `prompt`: returning users are not asked to re-approve.

  return { url: url.toString(), state };
}

/** Create a Discord OAuth2 authorize URL and persist the `state` -> guild binding. */
export async function createOAuthLoginUrl(env: Env, guildId: string): Promise<string> {
  const { url } = await createOAuthLogin(env, guildId);
  return url;
}

async function fetchJson<T>(
  fetcher: typeof fetch,
  url: string,
  accessToken: string,
): Promise<T> {
  const res = await fetcher(url, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'User-Agent': 'DiscordBot (https://github.com/verify-bot, 1.0.0)',
    },
  });

  if (!res.ok) {
    let detail = '';
    try {
      detail = (await res.text()).slice(0, 300);
    } catch {
      detail = '';
    }
    throw new Error(`Discord API ${url} failed (${res.status})${detail ? `: ${detail}` : ''}`);
  }

  return (await res.json()) as T;
}

/**
 * Validate the OAuth state, exchange the code, fetch the Discord profile data,
 * and persist the resulting verification session in KV.
 */
export async function exchangeOAuthCallback(
  env: Env,
  code: string,
  state: string,
  fetcher: typeof fetch = fetch,
): Promise<VerificationSession> {
  const effectiveFetcher = fetcher ?? fetch;

  if (!code || !code.trim()) throw new Error('Missing OAuth code');
  if (!state) throw new Error('Missing OAuth state');

  const stateKey = `oauth_state:${state}`;
  const rawState = await env.CACHE.get(stateKey);
  if (!rawState) throw new Error('Invalid or expired OAuth state');

  await env.CACHE.delete(stateKey);

  let stateRecord: OAuthStateRecord;
  try {
    stateRecord = JSON.parse(rawState) as OAuthStateRecord;
  } catch {
    throw new Error('Malformed OAuth state');
  }
  if (!stateRecord.guildId) throw new Error('Malformed OAuth state');

  const tokenRes = await effectiveFetcher(`${DISCORD_API_BASE}/oauth2/token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': 'DiscordBot (https://github.com/verify-bot, 1.0.0)',
    },
    body: new URLSearchParams({
      client_id: env.DISCORD_CLIENT_ID,
      client_secret: env.DISCORD_CLIENT_SECRET,
      grant_type: 'authorization_code',
      code,
      redirect_uri: buildOAuthRedirectUri(env),
    }).toString(),
  });

  if (!tokenRes.ok) {
    let detail = '';
    try {
      detail = (await tokenRes.text()).slice(0, 300);
    } catch {
      detail = '';
    }
    throw new Error(
      `Discord token exchange failed (${tokenRes.status})${detail ? `: ${detail}` : ''}`,
    );
  }

  const token = (await tokenRes.json()) as DiscordTokenResponse;
  if (!token.access_token) throw new Error('Discord token exchange returned no access token');

  const grantedScopes = (token.scope ?? '')
    .split(/\s+/)
    .filter((scope) => scope.length > 0);
  const missingScopes = REQUIRED_SCOPES.filter((scope) => !grantedScopes.includes(scope));
  if (missingScopes.length > 0) {
    throw new Error(`Discord token exchange is missing required scopes: ${missingScopes.join(', ')}`);
  }

  // Fail closed: any Discord API error aborts authentication instead of
  // silently treating an incomplete profile as "no guilds / no connections".
  const [user, guilds, connections] = await Promise.all([
    fetchJson<DiscordOAuthUser>(effectiveFetcher, `${DISCORD_API_BASE}/users/@me`, token.access_token),
    fetchJson<DiscordOAuthGuild[]>(
      effectiveFetcher,
      `${DISCORD_API_BASE}/users/@me/guilds`,
      token.access_token,
    ),
    fetchJson<DiscordOAuthConnection[]>(
      effectiveFetcher,
      `${DISCORD_API_BASE}/users/@me/connections`,
      token.access_token,
    ),
  ]);

  const session: VerificationSession = {
    sessionId: crypto.randomUUID(),
    guildId: stateRecord.guildId,
    user,
    guilds,
    connections,
    createdAt: Date.now(),
  };

  await env.CACHE.put(`verify_session:${session.sessionId}`, JSON.stringify(session), {
    expirationTtl: SESSION_TTL_SECONDS,
  });

  return session;
}

/** Load a previously stored verification session, or null when missing/expired. */
export async function getVerificationSession(
  env: Env,
  sessionId: string,
): Promise<VerificationSession | null> {
  const raw = await env.CACHE.get(`verify_session:${sessionId}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as VerificationSession;
  } catch {
    return null;
  }
}
