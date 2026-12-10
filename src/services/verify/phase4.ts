import type {
  AntiFpDetectionLayer,
  ClientFingerprintPayload,
  FingerprintRecordRow,
  HighPrecisionFpLayer,
  Phase4Result,
  ScoreBreakdownItem,
  StableHardwareLayer,
  VerificationSession,
} from '../../types/domain';
import type { Env } from '../../types/env';
import { getAccountAgeDays, getIpPrefix24, sha256Hex } from '../../utils/crypto';

/**
 * Phase 4: score-based Alt detection.
 *
 * The score is intentionally *not* a verdict on its own: Phase 2 already handles
 * deterministic alts (device token / email / connection). Phase 4 adds a graded
 * risk score so that CGNAT mobile users are not punished for sharing an IP with
 * strangers, while still catching clusters that reuse hardware / fingerprints.
 *
 * Anti-fingerprinting browsers (Brave, farbling extensions, tampered prototypes)
 * shift the weighting: network evidence keeps its weight (IP is independent of
 * the browser), while canvas/audio evidence is down-weighted because those
 * surfaces are intentionally randomized.
 */

const STABLE_HW_HASH_VERSION = 'v1';

/** Candidate rows fetched from D1 (most recent first). */
const CANDIDATE_LIMIT = 50;

/* -------------------------------------------------------------------------- */
/* Stable hardware hash                                                       */
/* -------------------------------------------------------------------------- */

function normalizeHashValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (Array.isArray(value)) return value.map((item) => normalizeHashValue(item)).join(',');
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return '';
    // Round to avoid noise from tiny floating point differences (e.g. DPR 1.0000001).
    return String(Number(value.toFixed(4)));
  }
  if (typeof value === 'boolean') return value ? '1' : '0';
  return String(value).trim().toLowerCase().replace(/\s+/g, ' ');
}

/**
 * Deterministic hash over the properties that should not change between two
 * visits from the same physical device (same browser profile or not).
 *
 * Deliberately excludes volatile/derived fields such as `languages`,
 * `deviceMemory`, and the high-precision hashes.
 */
export async function computeStableHwHash(hw: StableHardwareLayer): Promise<string> {
  // Refuse to hash an incomplete profile: an empty/zeroed hardware layer is not
  // evidence, and hashing it would make every such session look identical.
  const hasValidScreen =
    Number.isFinite(hw.screenWidth) &&
    hw.screenWidth > 0 &&
    Number.isFinite(hw.screenHeight) &&
    hw.screenHeight > 0;
  if (!hasValidScreen || normalizeHashValue(hw.gpuRenderer) === '') {
    return '';
  }

  const fields: Array<[string, unknown]> = [
    ['gpuVendor', hw.gpuVendor],
    ['gpuRenderer', hw.gpuRenderer],
    ['webglMaxTextureSize', hw.webglMaxTextureSize],
    ['webglMaxViewportDims', hw.webglMaxViewportDims],
    ['webglExtensionsCount', hw.webglExtensionsCount],
    ['screenWidth', hw.screenWidth],
    ['screenHeight', hw.screenHeight],
    ['colorDepth', hw.colorDepth],
    ['devicePixelRatio', hw.devicePixelRatio],
    ['hardwareConcurrency', hw.hardwareConcurrency],
    ['timezone', hw.timezone],
    ['platform', hw.platform],
    ['fontHash', hw.fontHash],
  ];

  const canonical = fields
    .map(([key, value]) => `${key}=${normalizeHashValue(value)}`)
    .join('|');

  return sha256Hex(`${STABLE_HW_HASH_VERSION}|${canonical}`);
}

/* -------------------------------------------------------------------------- */
/* Anti-FP detection                                                          */
/* -------------------------------------------------------------------------- */

/**
 * Detects anti-fingerprinting browsers / tampering.
 *
 * Any of the signals below marks the session as anti-FP. This is not a
 * "blocked" signal by itself: it only changes the weighting and (in the
 * 40..69 band) asks the user to retry with a standard browser.
 */
export function detectAntiFpBrowser(
  antiFp: AntiFpDetectionLayer,
  highPrecision: HighPrecisionFpLayer,
): { detected: boolean; signals: string[] } {
  const signals: string[] = [];

  if (antiFp.isBrave) {
    signals.push('brave_browser');
  }

  const canvasFarbling =
    antiFp.canvasFarblingDiff ||
    (highPrecision.canvasHash1 !== '' &&
      highPrecision.canvasHash2 !== '' &&
      highPrecision.canvasHash1 !== highPrecision.canvasHash2);
  if (canvasFarbling) {
    signals.push('canvas_farbling');
  }

  const audioFarbling =
    antiFp.audioFarblingDiff ||
    (highPrecision.audioHash1 !== '' &&
      highPrecision.audioHash2 !== '' &&
      highPrecision.audioHash1 !== highPrecision.audioHash2);
  if (audioFarbling) {
    signals.push('audio_farbling');
  }

  if (antiFp.prototypeTampered) {
    signals.push('prototype_tampered');
  }

  // Missing high-precision surfaces are an anti-FP signal by themselves: a
  // standard browser always produces them, so their absence (often paired with
  // `antiFp: false`) means the payload was stripped or spoofed.
  if (highPrecision.canvasHash1 === '') {
    signals.push('missing_canvas_fp');
  }
  if (highPrecision.audioHash1 === '') {
    signals.push('missing_audio_fp');
  }
  if (highPrecision.webglRenderHash === '') {
    signals.push('missing_webgl_fp');
  }

  for (const rawSignal of antiFp.tamperSignals) {
    const signal = rawSignal.trim();
    if (signal === '') continue;
    const tagged = `tamper:${signal}`;
    if (!signals.includes(tagged)) {
      signals.push(tagged);
    }
  }

  if (antiFp.storageRestricted) {
    signals.push('storage_restricted');
  }

  return { detected: signals.length > 0, signals };
}

/* -------------------------------------------------------------------------- */
/* Stable hardware similarity                                                 */
/* -------------------------------------------------------------------------- */

function normalizeText(value: string | null | undefined): string {
  return typeof value === 'string' ? value.trim().toLowerCase().replace(/\s+/g, ' ') : '';
}

function primaryLanguage(language: string): string {
  const normalized = normalizeText(language).replace(/_/g, '-');
  const separator = normalized.indexOf('-');
  return separator === -1 ? normalized : normalized.slice(0, separator);
}

/** Ratio of the smaller value to the larger one, in [0, 1]. */
export function numericRatio(a: number, b: number): number {
  // A missing/zero dimension is unknown, not identical: 0/0 must not score 1.
  if (!Number.isFinite(a) || !Number.isFinite(b) || a <= 0 || b <= 0) {
    return 0;
  }
  return Math.min(a, b) / Math.max(a, b);
}

function exact(a: string, b: string): number {
  return a !== '' && a === b ? 1 : 0;
}

function screenSimilarity(a: StableHardwareLayer, b: StableHardwareLayer): number {
  const widthScore = numericRatio(a.screenWidth, b.screenWidth);
  const heightScore = numericRatio(a.screenHeight, b.screenHeight);
  return Math.sqrt(widthScore * heightScore);
}

function gpuVendorSimilarity(a: StableHardwareLayer, b: StableHardwareLayer): number {
  const left = normalizeText(a.gpuVendor);
  const right = normalizeText(b.gpuVendor);
  if (left === '' || right === '') return 0;
  return left === right ? 1 : 0;
}

function gpuRendererSimilarity(a: StableHardwareLayer, b: StableHardwareLayer): number {
  const left = normalizeText(a.gpuRenderer);
  const right = normalizeText(b.gpuRenderer);
  if (left === '' || right === '') return 0;
  if (left === right) return 1;
  // Same vendor with a different renderer string (driver/ANGLE revision or a
  // different browser on the same machine) still carries some evidence.
  const vendorScore = gpuVendorSimilarity(a, b);
  return vendorScore > 0 ? 0.5 : 0;
}

function viewportSimilarity(a: StableHardwareLayer, b: StableHardwareLayer): number {
  const left = a.webglMaxViewportDims;
  const right = b.webglMaxViewportDims;
  const widthScore = numericRatio(left[0], right[0]);
  const heightScore = numericRatio(left[1], right[1]);
  return (widthScore + heightScore) / 2;
}

/**
 * Weighted (0.0 - 1.0) similarity of two stable hardware layers.
 *
 * Weights sum to 1.0; a component that is unknown on either side contributes 0
 * rather than inflating the score for missing data.
 */
export function computeStableHwSimilarity(a: StableHardwareLayer, b: StableHardwareLayer): number {
  const components: Array<[weight: number, score: number]> = [
    // GPU: renderer is the most device-specific stable property.
    [0.1, gpuVendorSimilarity(a, b)],
    [0.2, gpuRendererSimilarity(a, b)],

    // WebGL capabilities.
    [0.05, numericRatio(a.webglMaxTextureSize, b.webglMaxTextureSize)],
    [0.05, viewportSimilarity(a, b)],
    [0.05, numericRatio(a.webglExtensionsCount, b.webglExtensionsCount)],

    // Display.
    [0.1, screenSimilarity(a, b)],
    [
      0.05,
      Number.isFinite(a.devicePixelRatio) &&
      a.devicePixelRatio > 0 &&
      a.devicePixelRatio === b.devicePixelRatio
        ? 1
        : 0,
    ],
    [
      0.05,
      Number.isFinite(a.colorDepth) && a.colorDepth > 0 && a.colorDepth === b.colorDepth
        ? 1
        : 0,
    ],

    [0.1, exact(normalizeText(a.timezone), normalizeText(b.timezone))],

    [0.05, numericRatio(a.hardwareConcurrency, b.hardwareConcurrency)],
    [0.05, a.deviceMemory !== null && b.deviceMemory !== null && a.deviceMemory === b.deviceMemory ? 1 : 0],

    [0.025, exact(primaryLanguage(a.language), primaryLanguage(b.language))],
    [0.025, exact(normalizeText(a.platform), normalizeText(b.platform))],

    [0.1, exact(normalizeText(a.fontHash), normalizeText(b.fontHash))],
  ];

  const total = components.reduce((sum, [weight, score]) => sum + weight * score, 0);
  return Math.min(1, Math.max(0, total));
}

/* -------------------------------------------------------------------------- */
/* Historical fingerprint parsing                                             */
/* -------------------------------------------------------------------------- */

function toStringValue(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

function toFiniteNumber(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0;
}

function toViewportDims(value: unknown): [number, number] {
  if (Array.isArray(value)) {
    return [toFiniteNumber(value[0]), toFiniteNumber(value[1])];
  }
  return [0, 0];
}

function toDeviceMemory(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function parseStableHardwareJson(json: string): StableHardwareLayer | null {
  if (typeof json !== 'string' || json.trim() === '') return null;
  try {
    const parsed: unknown = JSON.parse(json);
    if (parsed === null || typeof parsed !== 'object') return null;
    const raw = parsed as Record<string, unknown>;
    const languages = Array.isArray(raw['languages'])
      ? raw['languages'].filter((entry): entry is string => typeof entry === 'string')
      : [];

    return {
      gpuVendor: toStringValue(raw['gpuVendor']),
      gpuRenderer: toStringValue(raw['gpuRenderer']),
      webglMaxTextureSize: toFiniteNumber(raw['webglMaxTextureSize']),
      webglMaxViewportDims: toViewportDims(raw['webglMaxViewportDims']),
      webglExtensionsCount: toFiniteNumber(raw['webglExtensionsCount']),
      screenWidth: toFiniteNumber(raw['screenWidth']),
      screenHeight: toFiniteNumber(raw['screenHeight']),
      colorDepth: toFiniteNumber(raw['colorDepth']),
      devicePixelRatio: toFiniteNumber(raw['devicePixelRatio']),
      hardwareConcurrency: toFiniteNumber(raw['hardwareConcurrency']),
      deviceMemory: toDeviceMemory(raw['deviceMemory']),
      timezone: toStringValue(raw['timezone']),
      language: toStringValue(raw['language']),
      languages,
      platform: toStringValue(raw['platform']),
      fontHash: toStringValue(raw['fontHash']),
    };
  } catch {
    return null;
  }
}

/* -------------------------------------------------------------------------- */
/* Scoring                                                                    */
/* -------------------------------------------------------------------------- */

interface PersonEvidence {
  personId: string;
  discordIds: Set<string>;
  exactIp: boolean;
  prefixAsn: boolean;
  hwExact: boolean;
  hwBestSimilarity: number;
  canvasMatch: boolean;
  audioMatch: boolean;
  webglMatch: boolean;
}

function getOrCreateEvidence(
  evidence: Map<string, PersonEvidence>,
  personId: string,
): PersonEvidence {
  const existing = evidence.get(personId);
  if (existing) return existing;

  const created: PersonEvidence = {
    personId,
    discordIds: new Set<string>(),
    exactIp: false,
    prefixAsn: false,
    hwExact: false,
    hwBestSimilarity: 0,
    canvasMatch: false,
    audioMatch: false,
    webglMatch: false,
  };
  evidence.set(personId, created);
  return created;
}

function addMatchItems(
  person: PersonEvidence,
  isMobile: boolean,
  antiFpDetected: boolean,
): ScoreBreakdownItem[] {
  const items: ScoreBreakdownItem[] = [];

  if (person.exactIp) {
    const points = isMobile
      ? antiFpDetected
        ? 12
        : 8
      : antiFpDetected
        ? 35
        : 25;
    items.push({
      signal: 'exact_ip_match',
      points,
      detail: isMobile
        ? 'same IP as a past account (attenuated: mobile / CGNAT)'
        : 'same IP as a past account',
    });
  } else if (person.prefixAsn) {
    // Only scored when there is no exact IP match, so the same historical
    // account is not counted twice for one request.
    const points = isMobile
      ? antiFpDetected
        ? 8
        : 5
      : antiFpDetected
        ? 25
        : 12;
    items.push({
      signal: 'subnet_asn_match',
      points,
      detail: isMobile
        ? 'same /24 subnet + ASN (attenuated: mobile / CGNAT)'
        : 'same /24 subnet + ASN as a past account',
    });
  }

  if (person.hwExact) {
    items.push({
      signal: 'stable_hw_match',
      points: antiFpDetected ? 40 : 28,
      detail: 'exact stable hardware hash match',
    });
  } else if (person.hwBestSimilarity >= 0.85) {
    items.push({
      signal: 'stable_hw_match',
      points: antiFpDetected ? 30 : 20,
      detail: `stable hardware similarity ${person.hwBestSimilarity.toFixed(3)} (>= 0.85)`,
    });
  }

  if (antiFpDetected) {
    // Brave / anti-FP browsers farble canvas and audio, so those surfaces are
    // weak evidence: +5 per match, capped at +10.
    const hits: string[] = [];
    if (person.canvasMatch) hits.push('canvas');
    if (person.audioMatch) hits.push('audio');
    if (person.webglMatch) hits.push('webgl');
    if (hits.length > 0) {
      items.push({
        signal: 'high_precision_fp_match',
        points: Math.min(10, hits.length * 5),
        detail: `high-precision fingerprint match (anti-FP weighting): ${hits.join(', ')}`,
      });
    }
  } else {
    const rawPoints =
      (person.canvasMatch ? 20 : 0) +
      (person.audioMatch ? 10 : 0) +
      (person.webglMatch ? 10 : 0);
    if (rawPoints > 0) {
      const hits: string[] = [];
      if (person.canvasMatch) hits.push('canvas');
      if (person.audioMatch) hits.push('audio');
      if (person.webglMatch) hits.push('webgl');
      items.push({
        signal: 'high_precision_fp_match',
        points: Math.min(35, rawPoints),
        detail: `high-precision fingerprint match: ${hits.join(', ')}`,
      });
    }
  }

  return items;
}

function agePoints(ageDays: number, antiFpDetected: boolean): number {
  if (ageDays < 7) return antiFpDetected ? 20 : 15;
  if (ageDays <= 30) return antiFpDetected ? 12 : 8;
  return 0;
}

const RETRY_STANDARD_BROWSER_GUIDANCE =
  '標準ブラウザ（Chrome / Safari 等）またはシールド OFF で再認証してください。';
const PENDING_REVIEW_GUIDANCE = '追加確認が必要です。運営の承認をお待ちください。';

/* -------------------------------------------------------------------------- */
/* Phase 4 entry point                                                        */
/* -------------------------------------------------------------------------- */

export async function runPhase4Scoring(
  env: Env,
  params: {
    session: VerificationSession;
    ip: string;
    asn: string | null;
    isMobile: boolean;
    payload: ClientFingerprintPayload;
    nowMs?: number;
  },
): Promise<Phase4Result & { stableHwHash: string }> {
  const { session, ip, asn, isMobile, payload } = params;
  const nowMs = params.nowMs ?? Date.now();

  const { detected: antiFpDetected, signals: antiFpSignals } = detectAntiFpBrowser(
    payload.antiFp,
    payload.highPrecision,
  );

  const ipPrefix24 = getIpPrefix24(ip);
  const stableHwHash = await computeStableHwHash(payload.stableHardware);

  const canvasHashes = new Set(
    [payload.highPrecision.canvasHash1, payload.highPrecision.canvasHash2].filter(
      (hash) => hash !== '',
    ),
  );
  const audioHashes = new Set(
    [payload.highPrecision.audioHash1, payload.highPrecision.audioHash2].filter(
      (hash) => hash !== '',
    ),
  );
  const webglHash = payload.highPrecision.webglRenderHash;

  // Two independent candidate queries, merged afterwards:
  //
  // 1. High-specificity evidence (IP / hardware hash / high-precision FP).
  // 2. Subnet + ASN neighbours.
  //
  // Running them separately prevents a busy `/24 + asn` (mobile CGNAT) from
  // filling `CANDIDATE_LIMIT` with neighbours and evicting an exact IP / FP
  // match before it is ever scored.
  const specificConditions: string[] = ['ip = ?'];
  const specificBinds: unknown[] = [ip];

  if (stableHwHash !== '') {
    specificConditions.push('stable_hw_hash = ?');
    specificBinds.push(stableHwHash);
  }
  if (canvasHashes.size > 0) {
    const hashes = [...canvasHashes];
    specificConditions.push(
      `canvas_hash IN (${hashes.map(() => '?').join(', ')})`,
    );
    specificBinds.push(...hashes);
  }
  if (audioHashes.size > 0) {
    const hashes = [...audioHashes];
    specificConditions.push(
      `audio_hash IN (${hashes.map(() => '?').join(', ')})`,
    );
    specificBinds.push(...hashes);
  }
  if (webglHash !== '') {
    specificConditions.push('webgl_hash = ?');
    specificBinds.push(webglHash);
  }

  const candidateQueries: Array<
    Promise<{ results?: FingerprintRecordRow[] }>
  > = [
    env.DB.prepare(
      `SELECT *
         FROM fingerprint_records
        WHERE discord_id != ?
          AND (${specificConditions.join(' OR ')})
        ORDER BY created_at DESC
        LIMIT ?`,
    )
      .bind(session.user.id, ...specificBinds, CANDIDATE_LIMIT)
      .all<FingerprintRecordRow>(),
  ];

  if (ipPrefix24 !== '' && asn !== null) {
    candidateQueries.push(
      env.DB.prepare(
        `SELECT *
           FROM fingerprint_records
          WHERE discord_id != ?
            AND ip_prefix24 = ?
            AND asn IS NOT NULL
            AND asn = ?
          ORDER BY created_at DESC
          LIMIT ?`,
      )
        .bind(session.user.id, ipPrefix24, asn, CANDIDATE_LIMIT)
        .all<FingerprintRecordRow>(),
    );
  }

  const candidateResults = await Promise.all(candidateQueries);

  const seenRowIds = new Set<number>();
  const rows: FingerprintRecordRow[] = [];
  for (const result of candidateResults) {
    for (const row of result.results ?? []) {
      if (seenRowIds.has(row.id)) continue;
      seenRowIds.add(row.id);
      rows.push(row);
    }
  }

  const evidenceByPerson = new Map<string, PersonEvidence>();

  for (const row of rows) {
    if (row.discord_id === session.user.id) continue;

    const person = getOrCreateEvidence(evidenceByPerson, row.person_id);
    person.discordIds.add(row.discord_id);

    if (row.ip === ip) person.exactIp = true;
    if (asn !== null && row.asn === asn && row.ip_prefix24 === ipPrefix24) {
      person.prefixAsn = true;
    }

    if (stableHwHash !== '' && row.stable_hw_hash === stableHwHash) {
      person.hwExact = true;
    } else {
      const historicalHw = parseStableHardwareJson(row.stable_hw_json);
      if (historicalHw !== null) {
        const similarity = computeStableHwSimilarity(payload.stableHardware, historicalHw);
        if (similarity > person.hwBestSimilarity) {
          person.hwBestSimilarity = similarity;
        }
      }
    }

    if (row.canvas_hash !== null && canvasHashes.has(row.canvas_hash)) {
      person.canvasMatch = true;
    }
    if (row.audio_hash !== null && audioHashes.has(row.audio_hash)) {
      person.audioMatch = true;
    }
    if (webglHash !== '' && row.webgl_hash === webglHash) {
      person.webglMatch = true;
    }
  }

  const breakdown: ScoreBreakdownItem[] = [];

  if (antiFpDetected) {
    breakdown.push({
      signal: 'anti_fp_base_risk',
      points: 20,
      detail: `anti-fingerprinting browser detected: ${antiFpSignals.join(', ')}`,
    });
  }

  if (
    payload.highPrecision.canvasHash1 === '' &&
    payload.highPrecision.audioHash1 === '' &&
    payload.highPrecision.webglRenderHash === ''
  ) {
    // Sending an entirely empty high-precision payload with `antiFp: false` is a
    // spoofing attempt, not a clean browser: stack a second penalty so it lands
    // in the retry band instead of being approved.
    breakdown.push({
      signal: 'empty_fp_payload',
      points: 20,
      detail: 'all high-precision fingerprint hashes are empty',
    });
  }

  const ageDays = getAccountAgeDays(session.user.id, nowMs);
  const accountAgePoints = agePoints(ageDays, antiFpDetected);
  if (accountAgePoints > 0) {
    breakdown.push({
      signal: 'account_age',
      points: accountAgePoints,
      detail: `Discord account is ${ageDays} day(s) old (< ${ageDays < 7 ? 7 : 30} days)`,
    });
  }

  if (session.user.avatar === null) {
    breakdown.push({
      signal: 'default_avatar',
      points: antiFpDetected ? 8 : 5,
      detail: 'default Discord avatar',
    });
  }

  if (session.connections.length === 0) {
    breakdown.push({
      signal: 'no_connections',
      points: antiFpDetected ? 7 : 5,
      detail: 'no external Discord connections',
    });
  }

  // Take the single strongest historical person/cluster instead of summing the
  // evidence of every matching record (which would double-count the same alt).
  let strongestPerson: PersonEvidence | null = null;
  let strongestItems: ScoreBreakdownItem[] = [];
  let strongestPoints = -1;

  for (const person of evidenceByPerson.values()) {
    const items = addMatchItems(person, isMobile, antiFpDetected);
    const points = items.reduce((sum, item) => sum + item.points, 0);
    if (points > strongestPoints) {
      strongestPerson = person;
      strongestItems = items;
      strongestPoints = points;
    }
  }

  if (strongestPerson !== null) {
    breakdown.push(...strongestItems);
  }

  const score = breakdown.reduce((sum, item) => sum + item.points, 0);

  let decision: Phase4Result['decision'];
  let shouldPermanentLink = false;
  let guidanceMessage: string | undefined;

  if (score >= 100) {
    decision = 'blocked';
    shouldPermanentLink = true;
  } else if (score >= 70) {
    decision = 'blocked';
  } else if (score >= 40) {
    if (antiFpDetected) {
      decision = 'retry_standard_browser';
      guidanceMessage = RETRY_STANDARD_BROWSER_GUIDANCE;
    } else {
      decision = 'pending_review';
      guidanceMessage = PENDING_REVIEW_GUIDANCE;
    }
  } else {
    decision = 'approved';
  }

  const matchedPersonIds = Array.from(evidenceByPerson.keys()).sort();
  const matchedDiscordIds = new Set<string>();
  for (const person of evidenceByPerson.values()) {
    for (const discordId of person.discordIds) {
      matchedDiscordIds.add(discordId);
    }
  }

  return {
    score,
    decision,
    antiFpDetected,
    isMobile,
    breakdown,
    matchedPersonIds,
    strongestPersonId: strongestPerson?.personId,
    matchedDiscordIds: Array.from(matchedDiscordIds).sort(),
    shouldPermanentLink,
    guidanceMessage,
    stableHwHash,
  };
}
