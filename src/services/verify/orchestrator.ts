/**
 * Verification pipeline orchestration.
 *
 * The four phases are deliberately independent modules; this file is the only
 * place that knows the full order, which decisions are terminal, and what has
 * to be persisted before responding to the browser.
 *
 *   Phase 1  hard gates (Turnstile / email / blacklist / cluster ban)
 *   Phase 2  deterministic alt proof (device token / email / OAuth / IP+FP)
 *   Phase 3  VPN / proxy / Tor detection
 *   Phase 4  graded risk score
 *
 * Persistence rules that matter for D1 foreign keys:
 *   - `identity_clusters` rows must exist before `users.person_id` references
 *     them, so the user upsert happens *after* Phase 2's `ensureCluster`.
 *   - `fingerprint_records` / `device_tokens` reference both `users` and
 *     `identity_clusters`, so they are written last.
 */

import type {
  ClientFingerprintPayload,
  GuildConfigRow,
  ScoreBreakdownItem,
  VerificationDecision,
  VerificationSession,
  VerifySubmitResponse,
} from '../../types/domain';
import type { Env } from '../../types/env';
import {
  getIpPrefix24,
  getSnowflakeCreatedAt,
  issueDeviceToken,
  normalizeEmail,
  verifyDeviceToken,
} from '../../utils/crypto';
import {
  assignVerifiedRole,
  sendModLogEmbed,
  type DiscordEmbed,
} from '../discord/rest';
import { banCluster, ensureCluster, unionClusters } from './cluster';
import { runPhase1HardGate } from './phase1';
import { runPhase2AltCheck } from './phase2';
import { runPhase3VpnCheck } from './phase3';
import { computeStableHwHash, runPhase4Scoring } from './phase4';

const EMBED_COLOR_DANGER = 0xed4245;
const EMBED_COLOR_WARNING = 0xfee75c;

const HIGH_RISK_BAN_REASON = 'High risk score >= 100';

export interface RunVerificationParams {
  session: VerificationSession;
  payload: ClientFingerprintPayload;
  ip: string;
  cookieDeviceToken?: string | null;
  fetcher?: typeof fetch;
}

interface ModLogContent {
  title: string;
  description: string;
  color: number;
  fields: Array<{ name: string; value: string; inline?: boolean }>;
}

function truncate(value: string, max = 1000): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}

async function loadGuildConfig(env: Env, guildId: string): Promise<GuildConfigRow | null> {
  // A DB failure must surface as a 500, never as "no config". Swallowing it
  // used to make an unconfigured-looking guild approve every member.
  return await env.DB.prepare('SELECT * FROM guild_configs WHERE guild_id = ?')
    .bind(guildId)
    .first<GuildConfigRow>();
}

/** Best-effort moderation log; a Discord/DB failure must never break verification. */
async function sendModLog(
  env: Env,
  config: GuildConfigRow | null,
  content: ModLogContent,
  fetcher: typeof fetch,
): Promise<void> {
  if (!config?.log_channel_id) return;

  const embed: DiscordEmbed = {
    title: content.title,
    description: truncate(content.description),
    color: content.color,
    fields: content.fields.map((field) => ({
      ...field,
      value: truncate(field.value),
    })),
    footer: { text: 'Verify · verification log' },
    timestamp: new Date().toISOString(),
  };

  try {
    await sendModLogEmbed(env.DISCORD_BOT_TOKEN, config.log_channel_id, embed, fetcher);
  } catch (error) {
    console.error('Failed to send moderation log embed', error);
  }
}

async function writeVerificationLog(
  env: Env,
  params: {
    discordId: string;
    guildId: string;
    personId: string | null;
    phase: string;
    decision: VerificationDecision;
    riskScore: number;
    ip: string;
    details: unknown;
    now: number;
  },
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO verification_logs
       (discord_id, guild_id, person_id, phase, decision, risk_score, ip, details_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      params.discordId,
      params.guildId,
      params.personId,
      params.phase,
      params.decision,
      params.riskScore,
      params.ip,
      JSON.stringify(params.details ?? {}),
      params.now,
    )
    .run();
}

interface FingerprintInsertParams {
  session: VerificationSession;
  personId: string;
  ip: string;
  asn: string | null;
  isMobile: boolean;
  payload: ClientFingerprintPayload;
  stableHwHash: string;
  score: number;
  decision: VerificationDecision;
  antiFpDetected: boolean;
  reasons: unknown;
  now: number;
}

async function insertFingerprintRecord(
  env: Env,
  params: FingerprintInsertParams,
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO fingerprint_records
       (discord_id, person_id, guild_id, ip, ip_prefix24, asn, is_mobile,
        stable_hw_json, stable_hw_hash, canvas_hash, audio_hash, webgl_hash,
        anti_fp_json, anti_fp_detected, risk_score, decision, reasons_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      params.session.user.id,
      params.personId,
      params.session.guildId,
      params.ip,
      getIpPrefix24(params.ip),
      params.asn,
      params.isMobile ? 1 : 0,
      JSON.stringify(params.payload.stableHardware),
      params.stableHwHash,
      params.payload.highPrecision.canvasHash1 || null,
      params.payload.highPrecision.audioHash1 || null,
      params.payload.highPrecision.webglRenderHash || null,
      JSON.stringify(params.payload.antiFp),
      params.antiFpDetected ? 1 : 0,
      params.score,
      params.decision,
      JSON.stringify(params.reasons ?? []),
      params.now,
    )
    .run();
}

/**
 * Resolve or mint the persistent device token.
 *
 * A token that is signature-valid *and* already registered to this Discord
 * account or identity cluster is reused (its row is refreshed); anything else
 * yields a brand-new token row. Tokens registered to somebody else are left
 * untouched: Phase 2 already treats them as alt evidence.
 */
async function resolveDeviceToken(
  env: Env,
  params: {
    discordId: string;
    personId: string;
    payload: ClientFingerprintPayload;
    cookieDeviceToken?: string | null;
    now: number;
  },
): Promise<{ tokenId: string; issuedDeviceToken: string }> {
  const { discordId, personId, payload, cookieDeviceToken, now } = params;

  const persistent = payload.persistentTokens ?? null;
  const candidates = [
    cookieDeviceToken,
    persistent?.localStorageToken,
    persistent?.indexedDbToken,
    persistent?.cacheApiToken,
  ].filter((token): token is string => typeof token === 'string' && token.length > 0);

  for (const candidate of new Set(candidates)) {
    let verified: { tokenId: string; issuedAt: number } | null = null;
    try {
      verified = await verifyDeviceToken(candidate, env.HMAC_SECRET);
    } catch {
      verified = null;
    }
    if (!verified?.tokenId) continue;

    const existing = await env.DB.prepare(
      `SELECT token_id FROM device_tokens
        WHERE token_id = ? AND (discord_id = ? OR person_id = ?)`,
    )
      .bind(verified.tokenId, discordId, personId)
      .first<{ token_id: string }>();

    if (existing) {
      await env.DB.prepare('UPDATE device_tokens SET last_seen_at = ? WHERE token_id = ?')
        .bind(now, existing.token_id)
        .run();
      return {
        tokenId: existing.token_id,
        issuedDeviceToken: await issueDeviceToken(existing.token_id, env.HMAC_SECRET),
      };
    }
  }

  const tokenId = crypto.randomUUID();
  await env.DB.prepare(
    `INSERT INTO device_tokens (token_id, discord_id, person_id, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?)`,
  )
    .bind(tokenId, discordId, personId, now, now)
    .run();

  return {
    tokenId,
    issuedDeviceToken: await issueDeviceToken(tokenId, env.HMAC_SECRET),
  };
}

async function upsertUser(
  env: Env,
  session: VerificationSession,
  personId: string,
  now: number,
): Promise<void> {
  const email = session.user.email ?? null;
  const normalizedEmail = email ? normalizeEmail(email) : null;

  await env.DB.prepare(
    `INSERT INTO users
       (discord_id, person_id, username, email, normalized_email, email_verified,
        account_created_at, has_default_avatar, connections_count, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(discord_id) DO UPDATE SET
       person_id = excluded.person_id,
       username = excluded.username,
       email = excluded.email,
       normalized_email = excluded.normalized_email,
       email_verified = excluded.email_verified,
       account_created_at = excluded.account_created_at,
       has_default_avatar = excluded.has_default_avatar,
       connections_count = excluded.connections_count,
       updated_at = excluded.updated_at`,
  )
    .bind(
      session.user.id,
      personId,
      session.user.username,
      email,
      normalizedEmail,
      session.user.verified ? 1 : 0,
      getSnowflakeCreatedAt(session.user.id),
      session.user.avatar === null ? 1 : 0,
      session.connections.length,
      now,
      now,
    )
    .run();
}

async function upsertConnections(
  env: Env,
  session: VerificationSession,
  now: number,
): Promise<void> {
  const statements: D1PreparedStatement[] = [];
  for (const connection of session.connections) {
    if (!connection?.id || !connection?.type) continue;

    statements.push(
      env.DB.prepare(
        `INSERT INTO user_connections (discord_id, provider, connection_id, name, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(provider, connection_id, discord_id) DO UPDATE SET
           name = excluded.name`,
      ).bind(
        session.user.id,
        connection.type,
        connection.id,
        connection.name ?? null,
        now,
      ),
    );
  }

  if (statements.length > 0) {
    await env.DB.batch(statements);
  }
}

async function deleteSessionBestEffort(env: Env, sessionId: string): Promise<void> {
  try {
    await env.CACHE.delete(`verify_session:${sessionId}`);
  } catch {
    // KV cleanup is best-effort; the session TTL still expires it.
  }
}

function baseLogFields(
  session: VerificationSession,
  phase: string,
  score: number,
  reasons: string[],
): ModLogContent['fields'] {
  return [
    { name: 'User', value: `<@${session.user.id}> \`${session.user.id}\``, inline: true },
    { name: 'Phase', value: phase, inline: true },
    { name: 'Risk score', value: String(score), inline: true },
    {
      name: 'Reasons',
      value: reasons.length > 0 ? reasons.join('\n') : 'none',
    },
  ];
}

/**
 * Run the whole verification pipeline and produce the browser-facing response.
 *
 * Side effects (DB rows, Discord role, mod-log embeds, KV session deletion) are
 * applied before returning; the caller only has to forward `issuedDeviceToken`
 * as a cookie when present.
 */
export async function runVerificationPipeline(
  env: Env,
  params: RunVerificationParams,
): Promise<VerifySubmitResponse> {
  const { session, payload, ip } = params;
  const fetcher = params.fetcher ?? fetch;
  const now = Date.now();

  const guildConfig = await loadGuildConfig(env, session.guildId);

  /* ------------------------------------------------------------------ */
  /* Guild config — fail closed when the guild was never set up          */
  /* ------------------------------------------------------------------ */
  if (guildConfig === null) {
    await writeVerificationLog(env, {
      discordId: session.user.id,
      guildId: session.guildId,
      personId: null,
      phase: 'phase1_hard_gate',
      decision: 'blocked',
      riskScore: 100,
      ip,
      details: {
        reason: 'guild_not_configured',
        guildId: session.guildId,
        message: 'No guild_configs row exists for this guild.',
      },
      now,
    });

    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: false,
      decision: 'blocked',
      phase: 'phase1_hard_gate',
      score: 100,
      title: '設定未完了',
      message:
        'このサーバーの認証設定が見つかりません。サーバー管理者にお問い合わせください。',
    };
  }

  /* ------------------------------------------------------------------ */
  /* Phase 1 — hard gates                                               */
  /* ------------------------------------------------------------------ */
  const phase1 = await runPhase1HardGate(
    env,
    session,
    payload.turnstileToken,
    ip,
    fetcher,
  );

  if (!phase1.passed) {
    const reasons = [phase1.reasonMessage ?? phase1.reasonCode ?? 'blocked'];

    await writeVerificationLog(env, {
      discordId: session.user.id,
      guildId: session.guildId,
      personId: phase1.personId ?? null,
      phase: 'phase1_hard_gate',
      decision: 'blocked',
      riskScore: 100,
      ip,
      details: {
        reasonCode: phase1.reasonCode,
        reasonMessage: phase1.reasonMessage,
        matchedBlacklistedGuildIds: phase1.matchedBlacklistedGuildIds ?? [],
      },
      now,
    });

    // Only membership/national-level blocks are worth paging moderators about.
    if (phase1.reasonCode === 'blacklisted_guild' || phase1.reasonCode === 'banned_cluster') {
      await sendModLog(
        env,
        guildConfig,
        {
          title: '認証ブロック (Phase 1)',
          description: phase1.reasonMessage ?? 'Hard gate blocked verification.',
          color: EMBED_COLOR_DANGER,
          fields: [
            ...baseLogFields(session, 'phase1_hard_gate', 100, reasons),
            {
              name: 'Reason code',
              value: phase1.reasonCode ?? 'unknown',
              inline: true,
            },
          ],
        },
        fetcher,
      );
    }

    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: false,
      decision: 'blocked',
      phase: 'phase1_hard_gate',
      score: 100,
      title: '認証ブロック',
      message:
        '認証を続行できませんでした。Discord に戻り、サーバー管理者にお問い合わせください。',
    };
  }

  /* ------------------------------------------------------------------ */
  /* Phase 2 — deterministic alt detection (also creates the cluster)   */
  /* ------------------------------------------------------------------ */
  const phase2 = await runPhase2AltCheck(env, {
    session,
    ip,
    cookieDeviceToken: params.cookieDeviceToken ?? null,
    payload,
    existingPersonId: phase1.personId,
  });

  let personId = phase2.resolvedPersonId;

  // FK order: clusters (Phase 2) -> users -> user_connections -> tokens.
  await ensureCluster(env.DB, personId, now);
  await upsertUser(env, session, personId, now);
  await upsertConnections(env, session, now);

  const device = await resolveDeviceToken(env, {
    discordId: session.user.id,
    personId,
    payload,
    cookieDeviceToken: params.cookieDeviceToken ?? null,
    now,
  });
  const issuedDeviceToken = device.issuedDeviceToken;

  if (phase2.isDeterministicAlt) {
    const stableHwHash = await computeStableHwHash(payload.stableHardware);
    const reasons =
      phase2.evidenceDetails.length > 0
        ? phase2.evidenceDetails
        : [`deterministic alt match (${phase2.matchType ?? 'unknown'})`];

    await insertFingerprintRecord(env, {
      session,
      personId,
      ip,
      asn: null,
      isMobile: false,
      payload,
      stableHwHash,
      score: 100,
      decision: 'blocked',
      antiFpDetected: false,
      reasons,
      now,
    });

    await writeVerificationLog(env, {
      discordId: session.user.id,
      guildId: session.guildId,
      personId,
      phase: 'phase2_deterministic_alt',
      decision: 'blocked',
      riskScore: 100,
      ip,
      details: {
        matchType: phase2.matchType,
        matchedDiscordIds: phase2.matchedDiscordIds,
        matchedPersonIds: phase2.matchedPersonIds,
        evidenceDetails: phase2.evidenceDetails,
      },
      now,
    });

    await sendModLog(
      env,
      guildConfig,
      {
        title: '認証ブロック (Alt検知)',
        description: `Deterministic alt proof: ${phase2.matchType ?? 'unknown'}`,
        color: EMBED_COLOR_DANGER,
        fields: [
          ...baseLogFields(session, 'phase2_deterministic_alt', 100, reasons),
          {
            name: 'Matched accounts',
            value:
              phase2.matchedDiscordIds.length > 0
                ? phase2.matchedDiscordIds.map((id) => `<@${id}> \`${id}\``).join('\n')
                : 'unknown',
          },
        ],
      },
      fetcher,
    );

    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: false,
      decision: 'blocked',
      phase: 'phase2_deterministic_alt',
      score: 100,
      title: '認証ブロック (Alt検知)',
      message:
        'このアカウントは既存のアカウントと関連付けられているため、認証できません。',
      issuedDeviceToken,
    };
  }

  /* ------------------------------------------------------------------ */
  /* Phase 3 — VPN / proxy / Tor                                       */
  /* ------------------------------------------------------------------ */
  const phase3 = await runPhase3VpnCheck(env, ip, fetcher);

  if (phase3.blocked) {
    const stableHwHash = await computeStableHwHash(payload.stableHardware);

    await insertFingerprintRecord(env, {
      session,
      personId,
      ip,
      asn: phase3.asn,
      isMobile: phase3.isMobile,
      payload,
      stableHwHash,
      score: 100,
      decision: 'blocked',
      antiFpDetected: false,
      reasons: phase3.reasons,
      now,
    });

    await writeVerificationLog(env, {
      discordId: session.user.id,
      guildId: session.guildId,
      personId,
      phase: 'phase3_vpn_proxy',
      decision: 'blocked',
      riskScore: 100,
      ip,
      details: {
        reasons: phase3.reasons,
        asn: phase3.asn,
        isMobile: phase3.isMobile,
        sources: phase3.sources,
      },
      now,
    });

    await sendModLog(
      env,
      guildConfig,
      {
        title: '認証ブロック (VPN/Proxy検知)',
        description: phase3.reasons.join('\n'),
        color: EMBED_COLOR_DANGER,
        fields: baseLogFields(session, 'phase3_vpn_proxy', 100, phase3.reasons),
      },
      fetcher,
    );

    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: false,
      decision: 'blocked',
      phase: 'phase3_vpn_proxy',
      score: 100,
      title: '認証ブロック (VPN/Proxy検知)',
      message: 'セキュリティチェックにより認証がブロックされました。',
      issuedDeviceToken,
    };
  }

  /* ------------------------------------------------------------------ */
  /* Phase 4 — graded risk score                                        */
  /* ------------------------------------------------------------------ */
  const phase4 = await runPhase4Scoring(env, {
    session,
    ip,
    asn: phase3.asn,
    isMobile: phase3.isMobile,
    payload,
    nowMs: now,
  });

  if (phase4.shouldPermanentLink) {
    const targetPersonId = phase4.strongestPersonId ?? phase4.matchedPersonIds[0];
    if (targetPersonId) {
      const root = await unionClusters(
        env.DB,
        personId,
        targetPersonId,
        HIGH_RISK_BAN_REASON,
        now,
      );
      personId = root.person_id;
    } else {
      await banCluster(env.DB, personId, HIGH_RISK_BAN_REASON, now);
    }
  }

  // Role assignment happens before anything is persisted: the final decision
  // must describe what actually happened, and a user without the role was not
  // approved no matter what phase 4 scored.
  let finalDecision: VerificationDecision = phase4.decision;
  let roleFailure: { status: number; error: string } | null = null;

  if (phase4.decision === 'approved' && guildConfig.verified_role_id) {
    let roleAssignment: { ok: boolean; status: number; error?: string };
    try {
      const result = await assignVerifiedRole(
        env.DISCORD_BOT_TOKEN,
        session.guildId,
        session.user.id,
        guildConfig.verified_role_id,
        fetcher,
      );
      roleAssignment = { ok: result.ok, status: result.status, error: result.error };
    } catch (error) {
      roleAssignment = {
        ok: false,
        status: 0,
        error: error instanceof Error ? error.message : String(error),
      };
    }

    if (!roleAssignment.ok) {
      finalDecision = 'pending_review';
      roleFailure = {
        status: roleAssignment.status,
        error: roleAssignment.error ?? 'unknown error',
      };
      console.error(
        `Failed to assign verified role in guild ${session.guildId} to ${session.user.id}`,
        roleFailure,
      );
    }
  }

  const breakdownReasons = phase4.breakdown.map(
    (item) => `${item.signal}: +${item.points} (${item.detail})`,
  );

  const finalReasons: ScoreBreakdownItem[] = roleFailure
    ? [
        ...phase4.breakdown,
        {
          signal: 'role_assignment_failed',
          points: 0,
          detail: `Discord role assignment failed (${roleFailure.status}: ${roleFailure.error})`,
        },
      ]
    : phase4.breakdown;

  await insertFingerprintRecord(env, {
    session,
    personId,
    ip,
    asn: phase3.asn,
    isMobile: phase3.isMobile,
    payload,
    stableHwHash: phase4.stableHwHash,
    score: phase4.score,
    decision: finalDecision,
    antiFpDetected: phase4.antiFpDetected,
    reasons: finalReasons,
    now,
  });

  await writeVerificationLog(env, {
    discordId: session.user.id,
    guildId: session.guildId,
    personId,
    phase: 'phase4_risk_scoring',
    decision: finalDecision,
    riskScore: phase4.score,
    ip,
    details: {
      score: phase4.score,
      decision: finalDecision,
      phase4Decision: phase4.decision,
      antiFpDetected: phase4.antiFpDetected,
      breakdown: finalReasons,
      matchedPersonIds: phase4.matchedPersonIds,
      matchedDiscordIds: phase4.matchedDiscordIds,
      shouldPermanentLink: phase4.shouldPermanentLink,
      roleAssignmentFailed: roleFailure,
    },
    now,
  });

  /* ------------------------------------------------------------------ */
  /* Decision handling                                                  */
  /* ------------------------------------------------------------------ */
  if (finalDecision === 'approved') {
    await env.DB.prepare(
      'UPDATE users SET is_verified = 1, updated_at = ? WHERE discord_id = ?',
    )
      .bind(now, session.user.id)
      .run();

    // The session is single-use once verification succeeds.
    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: true,
      decision: 'approved',
      phase: 'phase4_risk_scoring',
      score: phase4.score,
      title: '認証完了',
      message: '認証が完了し、ロールを付与しました。Discord にお戻りください。',
      issuedDeviceToken,
    };
  }

  if (finalDecision === 'retry_standard_browser') {
    const guidance =
      phase4.guidanceMessage ??
      '標準ブラウザ（Chrome / Safari 等）またはシールド OFF で再認証してください。';

    await sendModLog(
      env,
      guildConfig,
      {
        title: '再認証が必要 (ブラウザ)',
        description: guidance,
        color: EMBED_COLOR_WARNING,
        fields: baseLogFields(session, 'phase4_risk_scoring', phase4.score, breakdownReasons),
      },
      fetcher,
    );

    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: false,
      decision: 'retry_standard_browser',
      phase: 'phase4_risk_scoring',
      score: phase4.score,
      title: 'ブラウザを変更して再認証してください',
      message: guidance,
      guidanceMessage: phase4.guidanceMessage,
      issuedDeviceToken,
    };
  }

  if (finalDecision === 'pending_review') {
    if (roleFailure) {
      await sendModLog(
        env,
        guildConfig,
        {
          title: 'ロール付与失敗 (承認済みユーザー)',
          description: `Role ${guildConfig.verified_role_id} could not be assigned (${roleFailure.status}: ${roleFailure.error}).`,
          color: EMBED_COLOR_WARNING,
          fields: baseLogFields(session, 'phase4_risk_scoring', phase4.score, breakdownReasons),
        },
        fetcher,
      );

      await deleteSessionBestEffort(env, session.sessionId);

      return {
        ok: false,
        decision: 'pending_review',
        phase: 'phase4_risk_scoring',
        score: phase4.score,
        title: 'ロール付与エラー',
        message:
          '認証チェックは通過しましたが、Discord ロールの付与に失敗しました。サーバー管理者にお問い合わせください。',
        issuedDeviceToken,
      };
    }

    const guidance = phase4.guidanceMessage ?? '追加確認が必要です。運営の承認をお待ちください。';

    await sendModLog(
      env,
      guildConfig,
      {
        title: '承認待ち',
        description: guidance,
        color: EMBED_COLOR_WARNING,
        fields: baseLogFields(session, 'phase4_risk_scoring', phase4.score, breakdownReasons),
      },
      fetcher,
    );

    await deleteSessionBestEffort(env, session.sessionId);

    return {
      ok: false,
      decision: 'pending_review',
      phase: 'phase4_risk_scoring',
      score: phase4.score,
      title: '承認待ち',
      message: guidance,
      guidanceMessage: phase4.guidanceMessage,
      issuedDeviceToken,
    };
  }

  // Remaining terminal state: blocked.
  await sendModLog(
    env,
    guildConfig,
    {
      title: '認証ブロック',
      description: 'Risk score blocked the verification.',
      color: EMBED_COLOR_DANGER,
      fields: baseLogFields(session, 'phase4_risk_scoring', phase4.score, breakdownReasons),
    },
    fetcher,
  );

  await deleteSessionBestEffort(env, session.sessionId);

  return {
    ok: false,
    decision: 'blocked',
    phase: 'phase4_risk_scoring',
    score: phase4.score,
    title: '認証ブロック',
    message: 'セキュリティチェックにより認証がブロックされました。',
    issuedDeviceToken,
  };
}
