import type { Phase1Result, VerificationSession } from '../../types/domain';
import type { Env } from '../../types/env';
import { extractEmailDomain } from '../../utils/crypto';
import { findRoot } from './cluster';

/**
 * Phase 1 — Hard Gate.
 *
 * Cheap, non-negotiable checks that run before any fingerprinting work:
 * Turnstile, verified email on a whitelisted domain, blacklisted guilds, and
 * an existing banned cluster. Any failure short-circuits the verification.
 */

const TURNSTILE_VERIFY_URL =
  'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const TURNSTILE_TIMEOUT_MS = 5_000;
const IN_CHUNK_SIZE = 50;

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

/**
 * Validate a Cloudflare Turnstile token. Returns `false` for empty tokens,
 * network failures, non-2xx responses, or `success: false`.
 */
export async function verifyTurnstile(
  secretKey: string,
  token: string,
  remoteIp: string,
  fetcher: typeof fetch = fetch,
): Promise<boolean> {
  if (!token || !secretKey) return false;

  try {
    const body = new URLSearchParams();
    body.set('secret', secretKey);
    body.set('response', token);
    body.set('remoteip', remoteIp);

    const response = await fetcher(TURNSTILE_VERIFY_URL, {
      method: 'POST',
      body,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      signal: AbortSignal.timeout(TURNSTILE_TIMEOUT_MS),
    });

    if (!response.ok) return false;

    const data = (await response.json()) as { success?: boolean } | null;
    return Boolean(data?.success);
  } catch {
    return false;
  }
}

/** Run the full Phase 1 gate for a verification session. */
export async function runPhase1HardGate(
  env: Env,
  session: VerificationSession,
  turnstileToken: string,
  ip: string,
  fetcher: typeof fetch = fetch,
): Promise<Phase1Result> {
  // 1. Turnstile.
  const turnstileOk = await verifyTurnstile(
    env.TURNSTILE_SECRET_KEY,
    turnstileToken,
    ip,
    fetcher,
  );
  if (!turnstileOk) {
    return {
      passed: false,
      reasonCode: 'turnstile_failed',
      reasonMessage: 'Turnstile verification failed.',
    };
  }

  // 2. Verified Discord email.
  const email = session.user.email;
  if (!email || !session.user.verified) {
    return {
      passed: false,
      reasonCode: 'email_unverified',
      reasonMessage:
        'Your Discord account does not have a verified email address.',
    };
  }

  // 3. Whitelisted email domain.
  const domain = extractEmailDomain(email);
  const domainRow = await env.DB.prepare(
    'SELECT domain FROM whitelisted_email_domains WHERE domain = ?',
  )
    .bind(domain)
    .first<{ domain: string }>();

  if (!domainRow) {
    return {
      passed: false,
      reasonCode: 'email_domain_not_whitelisted',
      reasonMessage: `The email domain "${domain}" is not whitelisted.`,
    };
  }

  // 4. Blacklisted guilds.
  const guildIds = [
    ...new Set(
      session.guilds
        .map((guild) => guild.id)
        .filter((id): id is string => Boolean(id)),
    ),
  ];

  if (guildIds.length > 0) {
    const matched = new Set<string>();

    for (const chunk of chunkArray(guildIds, IN_CHUNK_SIZE)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await env.DB.prepare(
        `SELECT guild_id FROM blacklisted_guilds WHERE guild_id IN (${placeholders})`,
      )
        .bind(...chunk)
        .all<{ guild_id: string }>();

      for (const row of rows.results ?? []) {
        matched.add(row.guild_id);
      }
    }

    if (matched.size > 0) {
      return {
        passed: false,
        reasonCode: 'blacklisted_guild',
        reasonMessage:
          'Your account is a member of one or more blacklisted servers.',
        matchedBlacklistedGuildIds: [...matched],
      };
    }
  }

  // 5. Existing banned cluster.
  const existingUser = await env.DB.prepare(
    'SELECT person_id FROM users WHERE discord_id = ?',
  )
    .bind(session.user.id)
    .first<{ person_id: string }>();

  if (existingUser) {
    const root = await findRoot(env.DB, existingUser.person_id);
    if (root?.is_banned === 1) {
      return {
        passed: false,
        reasonCode: 'banned_cluster',
        reasonMessage: 'This identity has been banned.',
        personId: root.person_id,
      };
    }

    // 6. Passed.
    return {
      passed: true,
      personId: root?.person_id ?? existingUser.person_id,
    };
  }

  return { passed: true };
}
