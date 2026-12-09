/**
 * Verification page + submission API.
 *
 * `GET /verify` renders the self-contained fingerprint page for a live OAuth
 * session. `POST /api/verify/submit` runs the pipeline and always answers with
 * a structured {@link VerifySubmitResponse} plus (when one was minted) the
 * long-lived device-token cookie.
 */

import { Hono } from 'hono';
import type { Context } from 'hono';
import type { ClientFingerprintPayload, VerifySubmitResponse } from '../types/domain';
import type { Env } from '../types/env';
import { getVerificationSession } from '../services/discord/oauth';
import { runVerificationPipeline } from '../services/verify/orchestrator';
import { renderVerifyPage } from '../ui/verifyPage';
import { getDefaultFetcher } from '../utils/fetcher';
import { SESSION_COOKIE_NAME, errorHtml } from './auth';

export const DEVICE_COOKIE_NAME = 'verify_device_token';
const DEVICE_MAX_AGE_SECONDS = 31_536_000;

function parseCookies(header: string | undefined): Record<string, string> {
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

function clientIp(c: Context<{ Bindings: Env }>): string {
  const cfConnectingIp = c.req.header('CF-Connecting-IP')?.trim();
  if (cfConnectingIp) return cfConnectingIp;

  const forwarded = c.req.header('X-Forwarded-For');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first;
  }

  return '0.0.0.0';
}

function deviceCookie(env: Env, token: string): string {
  const secure = env.APP_BASE_URL.startsWith('https://') ? '; Secure' : '';
  return `${DEVICE_COOKIE_NAME}=${encodeURIComponent(
    token,
  )}; HttpOnly; Path=/; Max-Age=${DEVICE_MAX_AGE_SECONDS}; SameSite=Lax${secure}`;
}

function blockedResponse(message: string): VerifySubmitResponse {
  return {
    ok: false,
    decision: 'blocked',
    phase: 'phase1_hard_gate',
    score: 100,
    title: '認証ブロック',
    message,
  };
}

const MAX_PAYLOAD_BYTES = 65_536;

function isFingerprintPayload(value: unknown): value is ClientFingerprintPayload {
  if (value === null || typeof value !== 'object') return false;
  const record = value as Record<string, unknown>;
  if (
    typeof record['sessionId'] !== 'string' ||
    record['sessionId'].length === 0 ||
    record['sessionId'].length > 128 ||
    typeof record['turnstileToken'] !== 'string' ||
    record['turnstileToken'].length > 4096 ||
    record['stableHardware'] === null ||
    typeof record['stableHardware'] !== 'object' ||
    record['highPrecision'] === null ||
    typeof record['highPrecision'] !== 'object' ||
    record['antiFp'] === null ||
    typeof record['antiFp'] !== 'object'
  ) {
    return false;
  }

  const antiFp = record['antiFp'] as Record<string, unknown>;
  if (!Array.isArray(antiFp['tamperSignals'])) return false;
  if (!antiFp['tamperSignals'].every((item) => typeof item === 'string')) return false;

  return true;
}

export const verifyRoutes = new Hono<{ Bindings: Env }>();

verifyRoutes.get('/verify', async (c) => {
  c.header('Cache-Control', 'no-store');
  c.header('X-Content-Type-Options', 'nosniff');

  const cookies = parseCookies(c.req.header('Cookie'));
  const cookieSessionId = (cookies[SESSION_COOKIE_NAME] ?? '').trim();
  const querySessionId = (c.req.query('session') ?? '').trim();

  if (!cookieSessionId || (querySessionId && querySessionId !== cookieSessionId)) {
    return c.html(
      errorHtml(
        '認証セッションが見つかりません',
        'お手数ですが、Discord の認証ボタンからもう一度やり直してください。',
      ),
      400,
    );
  }

  const session = await getVerificationSession(c.env, cookieSessionId);
  if (!session) {
    return c.html(
      errorHtml(
        '認証セッションの有効期限が切れました',
        '認証の有効時間（15分）を過ぎました。Discord からもう一度やり直してください。',
      ),
      400,
    );
  }

  return c.html(
    renderVerifyPage({
      sessionId: session.sessionId,
      username: session.user.global_name || session.user.username,
      turnstileSiteKey: c.env.TURNSTILE_SITE_KEY,
      turnstileMode: c.env.TURNSTILE_MODE === 'managed' ? 'managed' : 'invisible',
    }),
  );
});

verifyRoutes.post('/api/verify/submit', async (c) => {
  c.header('Cache-Control', 'no-store');
  c.header('X-Content-Type-Options', 'nosniff');

  const contentLengthHeader = c.req.header('Content-Length');
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > MAX_PAYLOAD_BYTES) {
      return c.json(blockedResponse('リクエストサイズが大きすぎます。'), 413);
    }
  }

  let rawBody: string;
  try {
    rawBody = await c.req.text();
  } catch {
    return c.json(blockedResponse('リクエストの形式が正しくありません。'), 400);
  }

  if (rawBody.length > MAX_PAYLOAD_BYTES) {
    return c.json(blockedResponse('リクエストサイズが大きすぎます。'), 413);
  }

  let body: unknown;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return c.json(blockedResponse('リクエストの形式が正しくありません。'), 400);
  }

  if (!isFingerprintPayload(body)) {
    return c.json(blockedResponse('送信された認証データが不足しています。'), 400);
  }

  const payload = body;

  const cookies = parseCookies(c.req.header('Cookie'));
  const cookieSessionId = (cookies[SESSION_COOKIE_NAME] ?? '').trim();
  if (!cookieSessionId || cookieSessionId !== payload.sessionId) {
    return c.json(
      blockedResponse(
        '認証セッションの整合性が確認できませんでした。Discord からもう一度やり直してください。',
      ),
      401,
    );
  }

  const session = await getVerificationSession(c.env, payload.sessionId);
  if (!session) {
    return c.json(
      blockedResponse(
        '認証セッションの有効期限が切れました。Discord からもう一度やり直してください。',
      ),
      401,
    );
  }

  const cookieDeviceToken = cookies[DEVICE_COOKIE_NAME] ?? null;

  let result: VerifySubmitResponse;
  try {
    result = await runVerificationPipeline(c.env, {
      session,
      payload,
      ip: clientIp(c),
      cookieDeviceToken,
      fetcher: getDefaultFetcher(),
    });
  } catch (error) {
    console.error('Verification pipeline failed', error);
    return c.json(
      {
        ok: false,
        decision: 'blocked',
        phase: 'phase4_risk_scoring',
        score: 100,
        title: '認証エラー',
        message: '認証処理中にエラーが発生しました。時間をおいてもう一度お試しください。',
      } satisfies VerifySubmitResponse,
      500,
    );
  }

  if (result.issuedDeviceToken) {
    c.header('Set-Cookie', deviceCookie(c.env, result.issuedDeviceToken));
  }

  // Always 200 for a completed pipeline: the browser UI switches on `decision`
  // and reads `guidanceMessage`, so transport failures stay distinguishable.
  return c.json(result, 200);
});
