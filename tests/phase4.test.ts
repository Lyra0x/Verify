import { describe, expect, it } from 'vitest';
import type { Env } from '../src/types/env';
import type { StableHardwareLayer } from '../src/types/domain';
import { computeStableHwHash, runPhase4Scoring } from '../src/services/verify/phase4';
import {
  createTestDatabase,
  makeEnv,
  makePayload,
  makeSession,
  makeStableHardware,
  seedFingerprint,
  seedUser,
  snowflakeFor,
} from './helpers/mocks';

const DAY_MS = 24 * 60 * 60 * 1000;

async function makeTestEnv(): Promise<Env> {
  const { db } = createTestDatabase();
  return makeEnv({ DB: db });
}

/** A hardware profile that is clearly *different* from the default payload. */
const OTHER_HARDWARE: Partial<StableHardwareLayer> = {
  gpuVendor: 'Other Vendor',
  gpuRenderer: 'Other Renderer',
  webglMaxTextureSize: 1024,
  webglMaxViewportDims: [1024, 1024],
  webglExtensionsCount: 4,
  screenWidth: 800,
  screenHeight: 600,
  colorDepth: 32,
  devicePixelRatio: 2,
  hardwareConcurrency: 2,
  deviceMemory: 2,
  timezone: 'UTC',
  language: 'en-US',
  languages: ['en-US'],
  platform: 'Linux',
  fontHash: 'other-font-hash',
};

function signals(breakdown: Array<{ signal: string }>): string[] {
  return breakdown.map((item) => item.signal);
}

describe('phase 4 risk scoring', () => {
  it('approves a clean returning user with score 0', async () => {
    const env = await makeTestEnv();
    const session = makeSession();
    const payload = makePayload();
    const result = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.200',
      asn: null,
      isMobile: false,
      payload,
    });

    expect(result.score).toBe(0);
    expect(result.decision).toBe('approved');
    expect(result.antiFpDetected).toBe(false);
    expect(result.shouldPermanentLink).toBe(false);
    expect(result.breakdown).toEqual([]);
    expect(result.matchedPersonIds).toEqual([]);
    expect(result.stableHwHash).toBe(await computeStableHwHash(payload.stableHardware));
    expect(result.stableHwHash).toHaveLength(64);
  });

  it('detects Brave and applies the anti-FP weighting to account health', async () => {
    const env = await makeTestEnv();
    const session = makeSession({
      user: {
        id: snowflakeFor(Date.now() - 3 * DAY_MS),
        avatar: null,
      },
      connections: [],
    });
    const payload = makePayload({ antiFp: { isBrave: true } });

    const result = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.201',
      asn: null,
      isMobile: false,
      payload,
    });

    expect(result.antiFpDetected).toBe(true);
    expect(result.breakdown.find((item) => item.signal === 'anti_fp_base_risk')?.points).toBe(20);
    expect(result.breakdown.find((item) => item.signal === 'account_age')?.points).toBe(20);
    expect(result.breakdown.find((item) => item.signal === 'default_avatar')?.points).toBe(8);
    expect(result.breakdown.find((item) => item.signal === 'no_connections')?.points).toBe(7);
    // 20 + 20 + 8 + 7 = 55 -> lands in 40-69 retry_standard_browser guidance band.
    expect(result.score).toBe(55);
    expect(result.decision).toBe('retry_standard_browser');
    expect(result.shouldPermanentLink).toBe(false);
  });

  it('detects canvas farbling from divergent canvas hashes', async () => {
    const env = await makeTestEnv();
    const session = makeSession();
    const payload = makePayload({
      highPrecision: { canvasHash1: 'farbled-a', canvasHash2: 'farbled-b' },
    });

    const result = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.202',
      asn: null,
      isMobile: false,
      payload,
    });

    expect(result.antiFpDetected).toBe(true);
    expect(signals(result.breakdown)).toContain('anti_fp_base_risk');
    expect(result.score).toBe(20);
    expect(result.decision).toBe('approved');
  });

  it('detects audio farbling and prototype tampering signals', async () => {
    const env = await makeTestEnv();
    const session = makeSession();
    const payload = makePayload({
      antiFp: {
        prototypeTampered: true,
        tamperSignals: ['navigator.webdriver', 'Function.prototype.toString'],
      },
      highPrecision: { audioHash1: 'audio-a', audioHash2: 'audio-b' },
    });

    const result = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.203',
      asn: null,
      isMobile: false,
      payload,
    });

    expect(result.antiFpDetected).toBe(true);
    expect(result.breakdown[0]?.detail).toContain('prototype_tampered');
    expect(result.breakdown[0]?.detail).toContain('tamper:navigator.webdriver');
    expect(result.breakdown[0]?.detail).toContain('audio_farbling');
    expect(result.score).toBe(20);
  });

  it('down-weights high-precision fingerprint hits for anti-FP browsers', async () => {
    const env = await makeTestEnv();
    await seedUser(env, { discordId: 'prior-fp', personId: 'person-fp' });
    await seedFingerprint(env, {
      discordId: 'prior-fp',
      personId: 'person-fp',
      ip: '192.0.2.55',
      stableHardware: OTHER_HARDWARE,
      canvasHash: 'canvas-hash-1',
      audioHash: 'audio-hash-1',
      webglHash: 'webgl-hash-1',
    });

    const session = makeSession({ connections: [] });
    const standard = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.204',
      asn: null,
      isMobile: false,
      payload: makePayload(),
    });

    const brave = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.204',
      asn: null,
      isMobile: false,
      payload: makePayload({ antiFp: { isBrave: true } }),
    });

    const standardFp = standard.breakdown.find(
      (item) => item.signal === 'high_precision_fp_match',
    );
    const braveFp = brave.breakdown.find((item) => item.signal === 'high_precision_fp_match');

    expect(standardFp?.detail).toContain('canvas, audio, webgl');
    expect(standardFp?.points).toBe(35); // 20 + 10 + 10, capped at 35
    expect(braveFp?.points).toBe(10); // anti-FP cap: 3 hits * 5, capped at 10
    // Anti-FP adds +20 base risk and boosts no_connections 5 -> 7, while the
    // fingerprint evidence drops 35 -> 10, so the total lands at 37 vs 40.
    expect(standard.score).toBe(40);
    expect(brave.score).toBe(37);
  });

  it('asks anti-FP users in the gray zone to retry in a standard browser', async () => {
    const env = await makeTestEnv();
    const session = makeSession({
      user: { id: snowflakeFor(Date.now() - 10 * DAY_MS), avatar: null },
      connections: [],
    });
    const result = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.205',
      asn: null,
      isMobile: false,
      payload: makePayload({ antiFp: { isBrave: true } }),
    });

    expect(result.score).toBe(47); // 20 base + 12 age(7-30d) + 8 avatar + 7 no connections
    expect(result.decision).toBe('retry_standard_browser');
    expect(result.guidanceMessage).toBe(
      '標準ブラウザ（Chrome / Safari 等）またはシールド OFF で再認証してください。',
    );
    expect(result.shouldPermanentLink).toBe(false);
  });

  it('sends non-anti-FP users in the gray zone to manual review with exact guidance', async () => {
    const env = await makeTestEnv();
    await seedUser(env, { discordId: 'prior-ip', personId: 'person-ip' });
    await seedFingerprint(env, {
      discordId: 'prior-ip',
      personId: 'person-ip',
      ip: '198.51.100.77',
      stableHardware: OTHER_HARDWARE,
    });

    const session = makeSession({ user: { avatar: null }, connections: [] });
    const result = await runPhase4Scoring(env, {
      session,
      ip: '198.51.100.77',
      asn: null,
      isMobile: false,
      payload: makePayload(),
    });

    // 5 default avatar + 5 no connections + 25 exact IP = 35 -> still below 40.
    expect(result.score).toBe(35);
    expect(result.decision).toBe('approved');

    const olderAccount = makeSession({
      user: { id: snowflakeFor(Date.now() - 10 * DAY_MS), avatar: null },
      connections: [],
    });
    const older = await runPhase4Scoring(env, {
      session: olderAccount,
      ip: '198.51.100.77',
      asn: null,
      isMobile: false,
      payload: makePayload(),
    });

    // 8 account age + 5 default avatar + 5 no connections + 25 exact IP = 43.
    expect(older.score).toBe(43);
    expect(older.decision).toBe('pending_review');
    expect(older.guidanceMessage).toBe('追加確認が必要です。運営の承認をお待ちください。');
  });

  it('suppresses the standalone IP penalty for mobile CGNAT users', async () => {
    const env = await makeTestEnv();
    await seedUser(env, { discordId: 'prior-cgnat', personId: 'person-cgnat' });
    await seedFingerprint(env, {
      discordId: 'prior-cgnat',
      personId: 'person-cgnat',
      ip: '203.0.113.90',
      ipPrefix24: '203.0.113.0/24',
      asn: 'AS64500',
      stableHardware: OTHER_HARDWARE,
    });

    const session = makeSession();
    const payload = makePayload({ antiFp: { isBrave: true } });

    const mobile = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.90',
      asn: 'AS64500',
      isMobile: true,
      payload,
    });
    const desktop = await runPhase4Scoring(env, {
      session,
      ip: '203.0.113.90',
      asn: 'AS64500',
      isMobile: false,
      payload,
    });

    expect(mobile.breakdown.find((item) => item.signal === 'exact_ip_match')?.points).toBe(12);
    expect(desktop.breakdown.find((item) => item.signal === 'exact_ip_match')?.points).toBe(35);
    // 20 anti-FP base + 12 mobile IP = 32 -> approved (not retried).
    expect(mobile.score).toBe(32);
    expect(mobile.decision).toBe('approved');
    // 20 base + 35 IP = 55 -> retry screen.
    expect(desktop.score).toBe(55);
    expect(desktop.decision).toBe('retry_standard_browser');
  });

  it('flags permanent linking at score >= 100 with all signals stacked', async () => {
    const env = await makeTestEnv();
    const stableHwHash = await computeStableHwHash(makeStableHardware());
    await seedUser(env, { discordId: 'prior-heavy', personId: 'person-heavy' });
    await seedFingerprint(env, {
      discordId: 'prior-heavy',
      personId: 'person-heavy',
      ip: '198.51.100.50',
      ipPrefix24: '198.51.100.0/24',
      asn: 'AS64500',
      stableHwHash,
      stableHardware: makeStableHardware(),
    });

    const session = makeSession({
      user: {
        id: snowflakeFor(Date.now() - DAY_MS),
        avatar: null,
      },
      connections: [],
    });
    const result = await runPhase4Scoring(env, {
      session,
      ip: '198.51.100.50',
      asn: 'AS64500',
      isMobile: false,
      payload: makePayload({ antiFp: { isBrave: true } }),
    });

    // 20 base + 20 new account + 8 avatar + 7 connections + 35 exact IP + 40 hw = 130
    expect(result.score).toBe(130);
    expect(result.decision).toBe('blocked');
    expect(result.shouldPermanentLink).toBe(true);
    expect(result.matchedPersonIds).toEqual(['person-heavy']);
    expect(result.strongestPersonId).toBe('person-heavy');
    expect(result.matchedDiscordIds).toEqual(['prior-heavy']);
    expect(result.breakdown.find((item) => item.signal === 'stable_hw_match')?.points).toBe(40);
  });
});
