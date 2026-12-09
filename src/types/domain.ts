export type VerificationDecision =
  | 'approved'
  | 'retry_standard_browser'
  | 'pending_review'
  | 'blocked';

export type VerificationPhase =
  | 'phase1_hard_gate'
  | 'phase2_deterministic_alt'
  | 'phase3_vpn_proxy'
  | 'phase4_risk_scoring'
  | 'manual_approve';

export interface DiscordOAuthUser {
  id: string;
  username: string;
  global_name?: string | null;
  discriminator?: string;
  avatar: string | null;
  email?: string | null;
  verified?: boolean;
}

export interface DiscordOAuthGuild {
  id: string;
  name: string;
  icon?: string | null;
  owner?: boolean;
  permissions?: string;
}

export interface DiscordOAuthConnection {
  id: string;
  name: string;
  type: string;
  verified?: boolean;
  visibility?: number;
}

export interface VerificationSession {
  sessionId: string;
  guildId: string;
  user: DiscordOAuthUser;
  guilds: DiscordOAuthGuild[];
  connections: DiscordOAuthConnection[];
  createdAt: number;
}

export interface StableHardwareLayer {
  gpuVendor: string;
  gpuRenderer: string;
  webglMaxTextureSize: number;
  webglMaxViewportDims: [number, number];
  webglExtensionsCount: number;
  screenWidth: number;
  screenHeight: number;
  colorDepth: number;
  devicePixelRatio: number;
  hardwareConcurrency: number;
  deviceMemory: number | null;
  timezone: string;
  language: string;
  languages: string[];
  platform: string;
  fontHash: string;
}

export interface HighPrecisionFpLayer {
  canvasHash1: string;
  canvasHash2: string;
  audioHash1: string;
  audioHash2: string;
  webglRenderHash: string;
}

export interface AntiFpDetectionLayer {
  isBrave: boolean;
  canvasFarblingDiff: boolean;
  audioFarblingDiff: boolean;
  prototypeTampered: boolean;
  tamperSignals: string[];
  storageRestricted: boolean;
  localStorageAvailable: boolean;
  indexedDbAvailable: boolean;
  cacheApiAvailable: boolean;
}

export interface ClientFingerprintPayload {
  sessionId: string;
  turnstileToken: string;
  persistentTokens: {
    localStorageToken?: string | null;
    indexedDbToken?: string | null;
    cacheApiToken?: string | null;
  };
  stableHardware: StableHardwareLayer;
  highPrecision: HighPrecisionFpLayer;
  antiFp: AntiFpDetectionLayer;
}

export interface Phase1Result {
  passed: boolean;
  reasonCode?:
    | 'turnstile_failed'
    | 'email_unverified'
    | 'email_domain_not_whitelisted'
    | 'blacklisted_guild'
    | 'banned_cluster';
  reasonMessage?: string;
  matchedBlacklistedGuildIds?: string[];
  personId?: string;
}

export type AltMatchType =
  | 'device_token'
  | 'normalized_email'
  | 'oauth_connection'
  | 'ip_and_high_fp'
  | 'high_risk_score';

export interface Phase2Result {
  isDeterministicAlt: boolean;
  matchType?: AltMatchType;
  matchedDiscordIds: string[];
  matchedPersonIds: string[];
  resolvedPersonId: string;
  evidenceDetails: string[];
}

export interface VpnSourceResult {
  source: 'vpngate' | 'ip-api' | 'ipinfo';
  ok: boolean;
  detected: boolean;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  isHosting: boolean;
  isMobile: boolean;
  asn: string | null;
  error?: string;
}

export interface Phase3Result {
  blocked: boolean;
  reasons: string[];
  isMobile: boolean;
  asn: string | null;
  sources: VpnSourceResult[];
}

export interface ScoreBreakdownItem {
  signal: string;
  points: number;
  detail: string;
}

export interface Phase4Result {
  score: number;
  decision: VerificationDecision;
  antiFpDetected: boolean;
  isMobile: boolean;
  breakdown: ScoreBreakdownItem[];
  matchedPersonIds: string[];
  strongestPersonId?: string;
  matchedDiscordIds: string[];
  shouldPermanentLink: boolean;
  guidanceMessage?: string;
}

export interface VerifySubmitResponse {
  ok: boolean;
  decision: VerificationDecision;
  phase: VerificationPhase;
  score: number;
  title: string;
  message: string;
  guidanceMessage?: string;
  issuedDeviceToken?: string;
}

export interface GuildConfigRow {
  guild_id: string;
  verified_role_id: string;
  log_channel_id: string;
  verify_channel_id: string | null;
  created_at: number;
  updated_at: number;
}

export interface IdentityClusterRow {
  person_id: string;
  parent_id: string;
  is_banned: number;
  ban_reason: string | null;
  created_at: number;
  updated_at: number;
}

export interface UserRow {
  discord_id: string;
  person_id: string;
  username: string;
  email: string | null;
  normalized_email: string | null;
  email_verified: number;
  is_verified: number;
  is_manually_approved: number;
  account_created_at: number;
  has_default_avatar: number;
  connections_count: number;
  created_at: number;
  updated_at: number;
}

export interface FingerprintRecordRow {
  id: number;
  discord_id: string;
  person_id: string;
  guild_id: string;
  ip: string;
  ip_prefix24: string;
  asn: string | null;
  is_mobile: number;
  stable_hw_json: string;
  stable_hw_hash: string;
  canvas_hash: string | null;
  audio_hash: string | null;
  webgl_hash: string | null;
  anti_fp_json: string;
  anti_fp_detected: number;
  risk_score: number;
  decision: string;
  reasons_json: string;
  created_at: number;
}
