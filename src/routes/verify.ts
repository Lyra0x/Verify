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
import { SESSION_COOKIE_NAME, errorHtml, parseCookies } from './auth';

export const DEVICE_COOKIE_NAME = 'verify_device_token';
const DEVICE_MAX_AGE_SECONDS = 31_536_000;
const CONSUMED_SESSION_TTL_SECONDS = 900;

/**
 * Sessions currently inside the pipeline. The KV "consumed" marker already
 * stops sequential replays, but two concurrent requests can both read KV
 * before either write lands, so an in-process guard covers that window.
 */
const inFlightSessions = new Set<string>();

function consumedSessionKey(sessionId: string): string {
  return `verify_session_consumed:${sessionId}`;
}

const IPV4_PATTERN = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function isIpv6(value: string): boolean {
  if (!value.includes(':')) return false;
  if (!/^[0-9a-fA-F:.]+$/.test(value)) return false;

  const parts = value.split('::');
  if (parts.length > 2) return false;

  const hasCompression = parts.length === 2;
  const headGroups = parts[0] ? parts[0].split(':') : [];
  const tailGroups = hasCompression && parts[1] ? parts[1].split(':') : [];
  const groups = [...headGroups, ...tailGroups];

  // `::` stands in for one or more zero groups; without it all 8 must appear.
  if (hasCompression ? groups.length > 7 : groups.length !== 8) return false;

  return groups.every((group, index) => {
    if (IPV4_PATTERN.test(group)) return index === groups.length - 1;
    return /^[0-9a-fA-F]{1,4}$/.test(group);
  });
}

/** Accept canonical IPv4 and IPv6 literals (including IPv4-mapped forms). */
function isIpAddress(value: string): boolean {
  if (!value || value.length > 45) return false;
  return IPV4_PATTERN.test(value) || isIpv6(value);
}

/**
 * Resolve the client IP from Cloudflare's trusted header only.
 *
 * Falls back to `X-Forwarded-For`/`0.0.0.0` exclusively when the deployment
 * explicitly opts in via `ALLOW_DEV_IP_FALLBACK === 'true'` (local dev/tests).
 */
function clientIp(c: Context<{ Bindings: Env }>): string | null {
  const allowFallback = c.env.ALLOW_DEV_IP_FALLBACK === 'true';

  const cfConnectingIp = c.req.header('CF-Connecting-IP')?.trim();
  if (cfConnectingIp && isIpAddress(cfConnectingIp)) return cfConnectingIp;

  if (!allowFallback) return null;

  const forwarded = c.req.header('X-Forwarded-For');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first && isIpAddress(first)) return first;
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isBoundedString(value: unknown, maxLength: number): value is string {
  return typeof value === 'string' && value.length <= maxLength;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isOptionalToken(value: unknown): boolean {
  return value === undefined || value === null || isBoundedString(value, 512);
}

function isPersistentTokensValid(value: unknown): boolean {
  if (value === undefined) return true;
  if (!isPlainObject(value)) return false;
  return (
    isOptionalToken(value['localStorageToken']) &&
    isOptionalToken(value['indexedDbToken']) &&
    isOptionalToken(value['cacheApiToken'])
  );
}

function isStableHardwareValid(value: unknown): boolean {
  if (!isPlainObject(value)) return false;

  const stringFields = ['gpuVendor', 'gpuRenderer', 'timezone', 'language', 'platform', 'fontHash'];
  for (const field of stringFields) {
    if (!isBoundedString(value[field], 1024)) return false;
  }

  const numberFields = [
    'webglMaxTextureSize',
    'webglExtensionsCount',
    'screenWidth',
    'screenHeight',
    'colorDepth',
    'devicePixelRatio',
    'hardwareConcurrency',
  ];
  for (const field of numberFields) {
    if (!isFiniteNumber(value[field])) return false;
  }

  const deviceMemory = value['deviceMemory'];
  if (deviceMemory !== null && !isFiniteNumber(deviceMemory)) return false;

  const viewportDims = value['webglMaxViewportDims'];
  if (
    !Array.isArray(viewportDims) ||
    viewportDims.length !== 2 ||
    !viewportDims.every((dim) => isFiniteNumber(dim))
  ) {
    return false;
  }

  const languages = value['languages'];
  if (
    !Array.isArray(languages) ||
    languages.length > 20 ||
    !languages.every((language) => typeof language === 'string')
  ) {
    return false;
  }

  return true;
}

function isHighPrecisionValid(value: unknown): boolean {
  if (!isPlainObject(value)) return false;

  return ['canvasHash1', 'canvasHash2', 'audioHash1', 'audioHash2', 'webglRenderHash'].every(
    (field) => isBoundedString(value[field], 256),
  );
}

function isAntiFpValid(value: unknown): boolean {
  if (!isPlainObject(value)) return false;

  const booleanFields = [
    'isBrave',
    'canvasFarblingDiff',
    'audioFarblingDiff',
    'prototypeTampered',
    'storageRestricted',
    'localStorageAvailable',
    'indexedDbAvailable',
    'cacheApiAvailable',
  ];
  for (const field of booleanFields) {
    if (typeof value[field] !== 'boolean') return false;
  }

  const tamperSignals = value['tamperSignals'];
  if (
    !Array.isArray(tamperSignals) ||
    tamperSignals.length > 50 ||
    !tamperSignals.every((signal) => isBoundedString(signal, 256))
  ) {
    return false;
  }

  return true;
}

function isFingerprintPayload(value: unknown): value is ClientFingerprintPayload {
  if (!isPlainObject(value)) return false;

  if (!isBoundedString(value['sessionId'], 128) || value['sessionId'].length === 0) return false;
  if (!isBoundedString(value['turnstileToken'], 4096)) return false;
  if (!isPersistentTokensValid(value['persistentTokens'])) return false;
  if (!isStableHardwareValid(value['stableHardware'])) return false;
  if (!isHighPrecisionValid(value['highPrecision'])) return false;
  if (!isAntiFpValid(value['antiFp'])) return false;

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

  // Cloudflare is the only trusted source for the client IP. Without it the
  // whole phase 3 (VPN/proxy) and phase 2 (IP+FP) chain is meaningless, so
  // refuse rather than scoring against a forged or placeholder address.
  const ip = clientIp(c);
  if (!ip) {
    return c.json(blockedResponse('クライアント IP アドレスを確認できませんでした。'), 400);
  }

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

  // A session is single-use: concurrent submissions and any replay after
  // `pending_review` / `retry_standard_browser` are rejected. Claim the
  // in-flight slot synchronously so two racing requests cannot both pass the
  // check before either writes the KV marker.
  if (inFlightSessions.has(payload.sessionId)) {
    return c.json(
      blockedResponse('この認証はすでに処理中です。しばらくしてからもう一度お試しください。'),
      409,
    );
  }
  inFlightSessions.add(payload.sessionId);

  const cookieDeviceToken = cookies[DEVICE_COOKIE_NAME] ?? null;

  let result: VerifySubmitResponse;
  try {
    if (await c.env.CACHE.get(consumedSessionKey(payload.sessionId))) {
      return c.json(
        blockedResponse(
          'この認証セッションはすでに使用されています。Discord からもう一度やり直してください。',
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

    // Burn the session before the pipeline runs so a replay cannot race it. The
    // marker outlives the session so late replays still see "already used".
    await c.env.CACHE.put(consumedSessionKey(payload.sessionId), String(Date.now()), {
      expirationTtl: CONSUMED_SESSION_TTL_SECONDS,
    });
    await c.env.CACHE.delete(`verify_session:${payload.sessionId}`);

    result = await runVerificationPipeline(c.env, {
      session,
      payload,
      ip,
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
  } finally {
    inFlightSessions.delete(payload.sessionId);
  }

  if (result.issuedDeviceToken) {
    c.header('Set-Cookie', deviceCookie(c.env, result.issuedDeviceToken));
  }

  // Always 200 for a completed pipeline: the browser UI switches on `decision`
  // and reads `guidanceMessage`, so transport failures stay distinguishable.
  return c.json(result, 200);
});
