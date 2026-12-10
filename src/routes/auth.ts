/**
 * OAuth2 browser routes.
 *
 * `GET /auth/login` starts the Discord authorization-code flow; the callback
 * stores the resulting verification session and pins its id in an HttpOnly
 * cookie before redirecting into the fingerprinting page.
 */

import { Hono } from 'hono';
import type { Env } from '../types/env';
import {
  createOAuthLogin,
  exchangeOAuthCallback,
} from '../services/discord/oauth';
import { getDefaultFetcher } from '../utils/fetcher';

export const SESSION_COOKIE_NAME = 'verify_session';
const SESSION_MAX_AGE_SECONDS = 900;

export const OAUTH_STATE_COOKIE_NAME = 'oauth_state';
const OAUTH_STATE_MAX_AGE_SECONDS = 600;
const OAUTH_STATE_COOKIE_PATH = '/auth/callback';

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function errorHtml(title: string, detail: string): string {
  return `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<title>${escapeHtml(title)}</title>
<style>
  *, *::before, *::after { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    background: #232428;
    color: #f2f3f5;
    font-family: "Hiragino Sans", "Noto Sans JP", -apple-system, BlinkMacSystemFont,
      "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  .card {
    width: 100%;
    max-width: 420px;
    background: #2b2d31;
    border: 1px solid #3f4147;
    border-radius: 12px;
    padding: 28px 24px;
    text-align: center;
  }
  h1 { margin: 0 0 12px; font-size: 20px; }
  p { margin: 0; color: #b5bac1; font-size: 14px; line-height: 1.7; }
</style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </div>
</body>
</html>`;
}

function secureSuffix(env: Env): string {
  return env.APP_BASE_URL.startsWith('https://') ? '; Secure' : '';
}

/** Parse a `Cookie` request header into a name -> value map. */
export function parseCookies(header: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;

  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator <= 0) continue;
    const name = part.slice(0, separator).trim();
    if (!name) continue;
    const rawValue = part.slice(separator + 1).trim();
    try {
      cookies[name] = decodeURIComponent(rawValue);
    } catch {
      cookies[name] = rawValue;
    }
  }

  return cookies;
}

export function sessionCookie(env: Env, sessionId: string): string {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(
    sessionId,
  )}; HttpOnly; Path=/; Max-Age=${SESSION_MAX_AGE_SECONDS}; SameSite=Lax${secureSuffix(env)}`;
}

/**
 * Login CSRF cookie binding the browser to the `state` it just started with.
 * Scoped to the callback path so it never ships with other requests.
 */
export function oauthStateCookie(env: Env, state: string): string {
  return `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(
    state,
  )}; HttpOnly; Path=${OAUTH_STATE_COOKIE_PATH}; Max-Age=${OAUTH_STATE_MAX_AGE_SECONDS}; SameSite=Lax${secureSuffix(
    env,
  )}`;
}

/** Expire the OAuth state cookie; the path must match the one used to set it. */
export function clearOAuthStateCookie(env: Env): string {
  return `${OAUTH_STATE_COOKIE_NAME}=; HttpOnly; Path=${OAUTH_STATE_COOKIE_PATH}; Max-Age=0; SameSite=Lax${secureSuffix(
    env,
  )}`;
}

export const authRoutes = new Hono<{ Bindings: Env }>();

authRoutes.get('/auth/login', async (c) => {
  const guildId = (c.req.query('guild_id') ?? '').trim();

  if (!/^\d{17,20}$/.test(guildId)) {
    return c.html(
      errorHtml(
        '認証を開始できません',
        'Discord サーバーから認証パネルのボタンを押して、もう一度お試しください。',
      ),
      400,
    );
  }

  try {
    const { url, state } = await createOAuthLogin(c.env, guildId);
    c.header('Set-Cookie', oauthStateCookie(c.env, state), { append: true });
    return c.redirect(url, 302);
  } catch (error) {
    console.error('Failed to create OAuth login URL', error);
    return c.html(
      errorHtml(
        '認証を開始できません',
        '一時的なエラーが発生しました。時間をおいてもう一度お試しください。',
      ),
      500,
    );
  }
});

authRoutes.get('/auth/callback', async (c) => {
  const oauthError = c.req.query('error');
  if (oauthError) {
    return c.html(
      errorHtml(
        '認証がキャンセルされました',
        'Discord の認証がキャンセルされました。もう一度認証をやり直してください。',
      ),
      400,
    );
  }

  const code = c.req.query('code');
  const state = c.req.query('state');

  if (!code || !state) {
    return c.html(
      errorHtml(
        '認証に失敗しました',
        '認証情報が不足しています。Discord から認証をやり直してください。',
      ),
      400,
    );
  }

  // Login CSRF check: the browser must echo the state this browser started
  // with. A missing or mismatched cookie means a forged callback URL.
  const cookies = parseCookies(c.req.header('Cookie'));
  const cookieState = (cookies[OAUTH_STATE_COOKIE_NAME] ?? '').trim();
  if (!cookieState || cookieState !== state) {
    return c.html(
      errorHtml(
        '認証に失敗しました',
        '認証の整合性を確認できませんでした。Discord から認証をやり直してください。',
      ),
      400,
    );
  }

  let session;
  try {
    session = await exchangeOAuthCallback(c.env, code, state, getDefaultFetcher());
  } catch (error) {
    console.error('OAuth callback failed', error);
    return c.html(
      errorHtml(
        '認証に失敗しました',
        'Discord との認証処理に失敗しました。時間をおいてもう一度お試しください。',
      ),
      400,
    );
  }

  c.header('Cache-Control', 'no-store');
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('Set-Cookie', sessionCookie(c.env, session.sessionId), { append: true });
  c.header('Set-Cookie', clearOAuthStateCookie(c.env), { append: true });
  return c.redirect('/verify', 302);
});
