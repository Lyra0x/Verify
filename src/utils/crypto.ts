/**
 * Cryptographic helpers built on the Web Crypto API (Workers + Node 22 compatible).
 *
 * Everything here fails closed: malformed input yields `false` / `null` rather
 * than throwing, so callers can treat verification as a simple boolean.
 */

const encoder = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) out += byte.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> | null {
  if (typeof hex !== 'string') return null;
  const trimmed = hex.trim();
  if (trimmed.length === 0 || trimmed.length % 2 !== 0) return null;
  if (!/^[0-9a-fA-F]+$/.test(trimmed)) return null;
  const out = new Uint8Array(trimmed.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(value: string): Uint8Array<ArrayBuffer> | null {
  try {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] as number) ^ (b[i] as number);
  }
  return diff === 0;
}

/**
 * Verify a Discord HTTP interaction signature (Ed25519 over `${timestamp}${body}`).
 * Returns false for any malformed hex, wrong key length, or crypto error.
 */
export async function verifyDiscordSignature(
  publicKeyHex: string,
  signatureHex: string,
  timestamp: string,
  body: string,
): Promise<boolean> {
  try {
    const keyBytes = hexToBytes(publicKeyHex);
    const signatureBytes = hexToBytes(signatureHex);
    if (!keyBytes || !signatureBytes) return false;
    if (keyBytes.length !== 32 || signatureBytes.length !== 64) return false;

    const key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );

    return await crypto.subtle.verify(
      { name: 'Ed25519' },
      key,
      signatureBytes,
      encoder.encode(`${timestamp}${body}`),
    );
  } catch {
    return false;
  }
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

/** Sign a payload with HMAC-SHA256, returning `base64url(payload).base64url(sig)`. */
export async function signToken(payload: string, secret: string): Promise<string> {
  const key = await hmacKey(secret);
  const payloadBytes = encoder.encode(payload);
  const signature = await crypto.subtle.sign('HMAC', key, payloadBytes);
  return `${bytesToBase64Url(payloadBytes)}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

/** Verify a token produced by {@link signToken}; returns the payload or null. */
export async function verifySignedToken(token: string, secret: string): Promise<string | null> {
  try {
    if (typeof token !== 'string') return null;
    const dot = token.indexOf('.');
    if (dot <= 0 || dot === token.length - 1) return null;
    if (token.indexOf('.', dot + 1) !== -1) return null;

    const payloadBytes = base64UrlToBytes(token.slice(0, dot));
    const signatureBytes = base64UrlToBytes(token.slice(dot + 1));
    if (!payloadBytes || !signatureBytes) return null;

    const key = await hmacKey(secret);
    const expected = new Uint8Array(await crypto.subtle.sign('HMAC', key, payloadBytes));
    if (!timingSafeEqual(expected, signatureBytes)) return null;

    return new TextDecoder().decode(payloadBytes);
  } catch {
    return null;
  }
}

/** Issue a device token whose payload is `${tokenId}:${issuedAt}`. */
export async function issueDeviceToken(
  tokenId: string,
  secret: string,
  issuedAt?: number,
): Promise<string> {
  const timestamp = issuedAt ?? Date.now();
  return signToken(`${tokenId}:${timestamp}`, secret);
}

/** Verify a device token and split it back into its parts; null when invalid. */
export async function verifyDeviceToken(
  token: string,
  secret: string,
): Promise<{ tokenId: string; issuedAt: number } | null> {
  const payload = await verifySignedToken(token, secret);
  if (payload === null) return null;

  const separator = payload.lastIndexOf(':');
  if (separator <= 0 || separator === payload.length - 1) return null;

  const tokenId = payload.slice(0, separator);
  const issuedAt = Number(payload.slice(separator + 1));
  if (!tokenId || !Number.isFinite(issuedAt)) return null;

  return { tokenId, issuedAt };
}

/** Lowercase hex SHA-256 digest of a UTF-8 string. */
export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Normalize an email for alt-account matching.
 * - trims + lowercases
 * - strips `+alias` from the local part
 * - for Gmail/Googlemail: drops dots in the local part and unifies the domain
 */
export function normalizeEmail(email: string): string {
  const trimmed = (email ?? '').trim().toLowerCase();
  const at = trimmed.lastIndexOf('@');
  if (at <= 0 || at === trimmed.length - 1) return trimmed;

  const rawDomain = trimmed.slice(at + 1);
  let local = trimmed.slice(0, at);

  const plus = local.indexOf('+');
  if (plus >= 0) local = local.slice(0, plus);

  if (rawDomain === 'gmail.com' || rawDomain === 'googlemail.com') {
    local = local.replace(/\./g, '');
    return `${local}@gmail.com`;
  }

  return `${local}@${rawDomain}`;
}

/** Lowercased domain part of an email ('' when there is no valid `@domain`). */
export function extractEmailDomain(email: string): string {
  const trimmed = (email ?? '').trim().toLowerCase();
  const at = trimmed.lastIndexOf('@');
  if (at < 0 || at === trimmed.length - 1) return '';
  return trimmed.slice(at + 1);
}

/** Discord snowflake -> creation timestamp in milliseconds (falls back to now). */
export function getSnowflakeCreatedAt(snowflake: string): number {
  try {
    return Number((BigInt(snowflake) >> 22n) + 1420070400000n);
  } catch {
    return Date.now();
  }
}

/** Account age in (fractional) days derived from a Discord snowflake. */
export function getAccountAgeDays(snowflake: string, nowMs?: number): number {
  const now = nowMs ?? Date.now();
  return (now - getSnowflakeCreatedAt(snowflake)) / 86_400_000;
}

/**
 * Best-effort network prefix for an IP address.
 * IPv4 -> `a.b.c.0/24`; IPv6 -> first four groups + `::/64`.
 */
export function getIpPrefix24(ip: string): string {
  const value = (ip ?? '').trim();
  if (value === '') return '';

  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(value);
  if (ipv4) {
    const [, a, b, c] = ipv4;
    return `${a}.${b}.${c}.0/24`;
  }

  const withoutZone = value.split('%')[0] ?? value;
  const head: string[] = [];
  for (const part of withoutZone.split(':')) {
    if (part === '' || head.length === 4) break;
    head.push(part);
  }
  while (head.length < 4) head.push('0');
  return `${head.join(':')}::/64`;
}
