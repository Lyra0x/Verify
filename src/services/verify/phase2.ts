import type {
  AltMatchType,
  ClientFingerprintPayload,
  Phase2Result,
  VerificationSession,
} from '../../types/domain';
import type { Env } from '../../types/env';
import { normalizeEmail, verifyDeviceToken } from '../../utils/crypto';
import { ensureCluster, findRoot, unionClusters } from './cluster';

/**
 * Phase 2 — deterministic alt detection.
 *
 * Four proofs cannot be spoofed by clearing storage or using a different
 * browser profile:
 *   1. persistent device token (HMAC-signed, stored server-side)
 *   2. normalized email address
 *   3. OAuth2 connection (provider + connection id)
 *   4. exact IP + high-precision fingerprint hash (canvas/audio/webgl)
 *
 * Every match against a *different* Discord account is a hard link: the
 * clusters are unioned permanently and the cluster is banned.
 */

const IN_CHUNK_SIZE = 50;

const MATCH_TYPE_PRIORITY: AltMatchType[] = [
  'device_token',
  'normalized_email',
  'oauth_connection',
  'ip_and_high_fp',
];

interface DiscordPersonRow {
  discord_id: string;
  person_id: string;
}

interface DeviceTokenMatchRow extends DiscordPersonRow {
  token_id: string;
  token_person_id: string;
  user_person_id: string | null;
}

interface FingerprintMatchRow extends DiscordPersonRow {
  canvas_hash: string | null;
  audio_hash: string | null;
  webgl_hash: string | null;
}

export interface Phase2Params {
  session: VerificationSession;
  ip: string;
  cookieDeviceToken?: string | null;
  payload: ClientFingerprintPayload;
  existingPersonId?: string;
}

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

export async function runPhase2AltCheck(
  env: Env,
  params: Phase2Params,
): Promise<Phase2Result> {
  const { session, ip, cookieDeviceToken, payload, existingPersonId } = params;
  const currentDiscordId = session.user.id;

  // Resolve the current identity's person id (DB is the source of truth).
  const currentUser = await env.DB.prepare(
    'SELECT person_id FROM users WHERE discord_id = ?',
  )
    .bind(currentDiscordId)
    .first<{ person_id: string }>();

  const seedPersonId =
    currentUser?.person_id ?? existingPersonId ?? crypto.randomUUID();
  const currentCluster = await ensureCluster(env.DB, seedPersonId);
  let resolvedPersonId = currentCluster.person_id;

  const matchTypes = new Set<AltMatchType>();
  const matchedByDiscord = new Map<string, string>();
  const evidenceDetails = new Set<string>();

  const addMatch = (
    matchType: AltMatchType,
    discordId: string,
    personId: string | null | undefined,
    detail: string,
  ): void => {
    if (!discordId || discordId === currentDiscordId) return;
    matchTypes.add(matchType);
    if (!matchedByDiscord.has(discordId)) {
      matchedByDiscord.set(discordId, personId ?? '');
    }
    evidenceDetails.add(detail);
  };

  // ---------------------------------------------------------------------------
  // 1. Persistent device tokens (cookie + localStorage + IndexedDB + Cache API)
  // ---------------------------------------------------------------------------
  const persistentTokens = payload.persistentTokens ?? null;
  const candidateTokens = [
    cookieDeviceToken,
    persistentTokens?.localStorageToken,
    persistentTokens?.indexedDbToken,
    persistentTokens?.cacheApiToken,
  ].filter((token): token is string => typeof token === 'string' && token.length > 0);

  const candidateTokenIds = new Set<string>();
  await Promise.all(
    [...new Set(candidateTokens)].map(async (token) => {
      try {
        const verified = await verifyDeviceToken(token, env.HMAC_SECRET);
        if (verified?.tokenId) candidateTokenIds.add(verified.tokenId);
      } catch {
        // Malformed / forged tokens are simply not evidence.
      }
    }),
  );

  if (candidateTokenIds.size > 0) {
    for (const chunk of chunkArray([...candidateTokenIds], IN_CHUNK_SIZE)) {
      const placeholders = chunk.map(() => '?').join(', ');
      const rows = await env.DB.prepare(
        `SELECT dt.token_id AS token_id,
                dt.discord_id AS discord_id,
                dt.person_id AS token_person_id,
                u.person_id AS user_person_id
           FROM device_tokens dt
           LEFT JOIN users u ON u.discord_id = dt.discord_id
          WHERE dt.token_id IN (${placeholders})
            AND dt.discord_id != ?`,
      )
        .bind(...chunk, currentDiscordId)
        .all<DeviceTokenMatchRow>();

      for (const row of rows.results ?? []) {
        addMatch(
          'device_token',
          row.discord_id,
          row.user_person_id ?? row.token_person_id,
          `Device token ${row.token_id.slice(0, 8)}… is already registered to Discord user ${row.discord_id}.`,
        );
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 2. Normalized email
  // ---------------------------------------------------------------------------
  if (session.user.email) {
    const normalizedEmail = normalizeEmail(session.user.email);

    if (normalizedEmail) {
      const rows = await env.DB.prepare(
        'SELECT discord_id, person_id FROM users WHERE normalized_email = ? AND discord_id != ?',
      )
        .bind(normalizedEmail, currentDiscordId)
        .all<DiscordPersonRow>();

      for (const row of rows.results ?? []) {
        addMatch(
          'normalized_email',
          row.discord_id,
          row.person_id,
          `Normalized email ${normalizedEmail} is already used by Discord user ${row.discord_id}.`,
        );
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 3. OAuth2 connections (provider + connection id)
  // ---------------------------------------------------------------------------
  const validConnections = session.connections.filter(
    (connection) => Boolean(connection?.id && connection?.type),
  );
  for (const chunk of chunkArray(validConnections, 25)) {
    const pairClauses = chunk.map(() => '(uc.provider = ? AND uc.connection_id = ?)').join(' OR ');
    const binds: unknown[] = [currentDiscordId];
    for (const connection of chunk) {
      binds.push(connection.type, connection.id);
    }

    const rows = await env.DB.prepare(
      `SELECT uc.discord_id AS discord_id, u.person_id AS person_id, uc.provider AS provider, uc.connection_id AS connection_id
         FROM user_connections uc
         JOIN users u ON u.discord_id = uc.discord_id
        WHERE uc.discord_id != ?
          AND (${pairClauses})`,
    )
      .bind(...binds)
      .all<DiscordPersonRow & { provider: string; connection_id: string }>();

    for (const row of rows.results ?? []) {
      addMatch(
        'oauth_connection',
        row.discord_id,
        row.person_id,
        `OAuth connection ${row.provider}:${row.connection_id} is already linked to Discord user ${row.discord_id}.`,
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 4. Exact IP + high-precision fingerprint match
  // ---------------------------------------------------------------------------
  // A single high-precision layer (e.g. WebGL) can collide across devices on
  // shared Wi-Fi / CGNAT, so one layer is only weak evidence left to Phase 4.
  // A Phase 2 hard link (and permanent ban) requires at least two distinct
  // layers to agree on the same IP.
  const MIN_IP_HIGH_FP_LAYERS = 2;
  const highPrecision = payload.highPrecision;
  const canvasHash = highPrecision?.canvasHash1 ?? '';
  const audioHash = highPrecision?.audioHash1 ?? '';
  const webglHash = highPrecision?.webglRenderHash ?? '';

  if (ip && (canvasHash || audioHash || webglHash)) {
    const conditions: string[] = [];
    const hashBinds: string[] = [];

    if (canvasHash) {
      conditions.push("(canvas_hash = ? AND canvas_hash != '')");
      hashBinds.push(canvasHash);
    }
    if (audioHash) {
      conditions.push("(audio_hash = ? AND audio_hash != '')");
      hashBinds.push(audioHash);
    }
    if (webglHash) {
      conditions.push("(webgl_hash = ? AND webgl_hash != '')");
      hashBinds.push(webglHash);
    }

    const rows = await env.DB.prepare(
      `SELECT discord_id, person_id, canvas_hash, audio_hash, webgl_hash
         FROM fingerprint_records
        WHERE ip = ?
          AND discord_id != ?
          AND (${conditions.join(' OR ')})`,
    )
      .bind(ip, currentDiscordId, ...hashBinds)
      .all<FingerprintMatchRow>();

    for (const row of rows.results ?? []) {
      const matchedLayers: string[] = [];
      if (canvasHash && row.canvas_hash === canvasHash) {
        matchedLayers.push('canvas');
      }
      if (audioHash && row.audio_hash === audioHash) {
        matchedLayers.push('audio');
      }
      if (webglHash && row.webgl_hash === webglHash) {
        matchedLayers.push('webgl');
      }

      if (matchedLayers.length < MIN_IP_HIGH_FP_LAYERS) continue;

      addMatch(
        'ip_and_high_fp',
        row.discord_id,
        row.person_id,
        `Exact IP ${ip} plus ${matchedLayers.length > 0 ? matchedLayers.join('/') : 'fingerprint'} hash matched Discord user ${row.discord_id}.`,
      );
    }
  }

  // ---------------------------------------------------------------------------
  // Resolve matches and union clusters
  // ---------------------------------------------------------------------------
  const matchedDiscordIds = [...matchedByDiscord.keys()];

  const matchedRootPersonIds = new Set<string>();
  for (const rawPersonId of new Set(matchedByDiscord.values())) {
    if (!rawPersonId) continue;
    const root = await findRoot(env.DB, rawPersonId);
    matchedRootPersonIds.add(root?.person_id ?? rawPersonId);
  }

  const primaryMatchType = MATCH_TYPE_PRIORITY.find((type) =>
    matchTypes.has(type),
  );

  if (matchedDiscordIds.length === 0 || !primaryMatchType || matchedRootPersonIds.size === 0) {
    return {
      isDeterministicAlt: false,
      matchedDiscordIds: [],
      matchedPersonIds: [],
      resolvedPersonId,
      evidenceDetails: [],
    };
  }

  const banReason = `Deterministic alt detection: ${primaryMatchType}`;
  for (const matchedPersonId of matchedRootPersonIds) {
    const unioned = await unionClusters(
      env.DB,
      resolvedPersonId,
      matchedPersonId,
      banReason,
    );
    resolvedPersonId = unioned.person_id;
  }

  return {
    isDeterministicAlt: true,
    matchType: primaryMatchType,
    matchedDiscordIds,
    matchedPersonIds: [...matchedRootPersonIds],
    resolvedPersonId,
    evidenceDetails: [...evidenceDetails],
  };
}
