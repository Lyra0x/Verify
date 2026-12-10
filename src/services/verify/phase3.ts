import type { Phase3Result, VpnSourceResult } from '../../types/domain';
import type { Env } from '../../types/env';

/**
 * Phase 3 — VPN / proxy / Tor detection for the free tier.
 *
 * Three independent sources run in parallel:
 *   - vpngate.net public relay list (streamed, never cached, exact IP match)
 *   - ip-api.com free JSON API (KV cached 12h)
 *   - ipinfo-unlimited (KV cached 12h)
 *
 * The vpngate CSV contains a huge Base64 OpenVPN config column, so it is read
 * as a byte stream and parsed just far enough to compare column 1 (the IP).
 * Streams are cancelled as soon as a match is found.
 */

const DEFAULT_VPNGATE_CSV_URL = 'https://www.vpngate.net/api/iphone/';
const DEFAULT_IPAPI_BASE_URL = 'http://ip-api.com/json';
const DEFAULT_IPINFO_BASE_URL = 'https://ipinfo-unlimited.5seg.workers.dev';
const CACHE_TTL_SECONDS = 43_200; // 12 hours
const DEFAULT_TIMEOUT_MS = 2_500;

const IPAPI_FIELDS =
  'status,message,countryCode,isp,org,as,mobile,proxy,hosting,query';

const BYTE_LF = 0x0a;
const BYTE_CR = 0x0d;
const BYTE_COMMA = 0x2c;
const BYTE_ASTERISK = 0x2a;
const BYTE_HASH = 0x23;

interface IpApiResponse {
  status?: string;
  message?: string;
  countryCode?: string;
  isp?: string;
  org?: string;
  as?: string;
  mobile?: boolean;
  proxy?: boolean;
  hosting?: boolean;
  query?: string;
}

interface IpInfoAnonymous {
  is_vpn?: boolean;
  is_proxy?: boolean;
  is_tor?: boolean;
  is_hosting?: boolean;
  is_anonymous?: boolean;
  is_relay?: boolean;
  is_res_proxy?: boolean;
}

interface IpInfoPrivacy {
  vpn?: boolean;
  proxy?: boolean;
  tor?: boolean;
  hosting?: boolean;
  relay?: boolean;
  service?: string;
}

interface IpInfoResponse {
  anonymous?: IpInfoAnonymous | null;
  privacy?: IpInfoPrivacy | null;
  as?: { asn?: string | number; type?: string } | null;
  company?: { type?: string } | null;
  carrier?: { is_mobile?: boolean } | null;
  error?: unknown;
  bogon?: boolean;
  is_bogon?: boolean;
}

function emptySource(source: VpnSourceResult['source']): VpnSourceResult {
  return {
    source,
    ok: false,
    detected: false,
    isVpn: false,
    isProxy: false,
    isTor: false,
    isHosting: false,
    isMobile: false,
    asn: null,
  };
}

function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return String(error);
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, '')}/${path}`;
}

function extractAsn(value: string | null | undefined): string | null {
  if (!value) return null;

  const prefixed = value.match(/\bAS(\d+)\b/i);
  if (prefixed?.[1]) return `AS${prefixed[1]}`;

  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) return `AS${trimmed}`;

  return null;
}

function normalizeAsn(value: string | number | null | undefined): string | null {
  if (typeof value === 'number' && Number.isFinite(value)) {
    return `AS${Math.trunc(value)}`;
  }
  if (typeof value !== 'string') return null;

  const trimmed = value.trim();
  if (!trimmed) return null;

  const prefixed = trimmed.match(/^AS(\d+)$/i);
  if (prefixed?.[1]) return `AS${prefixed[1]}`;
  if (/^\d+$/.test(trimmed)) return `AS${trimmed}`;

  return extractAsn(trimmed);
}

async function readCachedSource(
  kv: KVNamespace,
  key: string,
): Promise<VpnSourceResult | null> {
  try {
    const cached = await kv.get(key);
    if (!cached) return null;

    const parsed = JSON.parse(cached) as Partial<VpnSourceResult> | null;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      typeof parsed.source !== 'string' ||
      typeof parsed.detected !== 'boolean'
    ) {
      return null;
    }

    return parsed as VpnSourceResult;
  } catch {
    return null;
  }
}

async function writeCachedSource(
  kv: KVNamespace,
  key: string,
  result: VpnSourceResult,
): Promise<void> {
  try {
    await kv.put(key, JSON.stringify(result), {
      expirationTtl: CACHE_TTL_SECONDS,
    });
  } catch {
    // Cache is an optimisation only.
  }
}

/**
 * Stream the public VPN Gate relay list and test whether `ip` appears in the
 * CSV. Column 0 (hostname) is skipped; column 1 (IP) is compared byte-by-byte;
 * column 2+ (notably the Base64 OpenVPN config) is skipped until the newline.
 */
export async function checkVpnGateStream(
  ip: string,
  csvUrl: string = DEFAULT_VPNGATE_CSV_URL,
  fetcher: typeof fetch = fetch,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<VpnSourceResult> {
  const base = emptySource('vpngate');
  const target = ip.trim();
  if (!target) return { ...base, error: 'Empty IP address.' };

  let response: Response;
  try {
    response = await fetcher(csvUrl, {
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    return { ...base, error: errorMessage(error) };
  }

  const body = response.body;
  if (!response.ok || !body) {
    return { ...base, error: `HTTP ${response.status}` };
  }

  const reader = body.getReader();
  const targetBytes = new TextEncoder().encode(target);
  const targetLength = targetBytes.length;

  let cancelled = false;

  try {
    let atLineStart = true;
    let isComment = false;
    let column = 0; // 0 = hostname, 1 = ip, >= 2 = skipped columns
    let ipLength = 0;
    let ipMatches = false;

    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      for (const byte of value) {
        if (byte === BYTE_LF) {
          if (!isComment && column === 1 && ipMatches && ipLength === targetLength) {
            cancelled = true;
            try {
              await reader.cancel();
            } catch {
              // Stream already closed / aborted.
            }
            return {
              ...base,
              ok: true,
              detected: true,
              isVpn: true,
            };
          }

          atLineStart = true;
          isComment = false;
          column = 0;
          ipLength = 0;
          ipMatches = false;
          continue;
        }

        // Tolerate CRLF; a lone CR never terminates a line.
        if (byte === BYTE_CR) continue;

        if (atLineStart) {
          atLineStart = false;
          if (byte === BYTE_ASTERISK || byte === BYTE_HASH) {
            isComment = true;
            continue;
          }
        }

        if (isComment) continue;

        if (byte === BYTE_COMMA) {
          if (column === 0) {
            column = 1;
            ipLength = 0;
            ipMatches = true;
          } else if (column === 1) {
            if (ipMatches && ipLength === targetLength) {
              cancelled = true;
              try {
                await reader.cancel();
              } catch {
                // Stream already closed / aborted.
              }
              return {
                ...base,
                ok: true,
                detected: true,
                isVpn: true,
              };
            }
            column = 2;
          }
          continue;
        }

        if (column === 1) {
          if (ipMatches) {
            const expected = targetBytes[ipLength];
            if (expected === undefined || byte !== expected) ipMatches = false;
          }
          ipLength++;
        }
        // column 0 and column >= 2 are discarded without allocation.
      }
    }

    return { ...base, ok: true, detected: false };
  } catch (error) {
    return { ...base, error: errorMessage(error) };
  } finally {
    if (!cancelled) {
      try {
        reader.releaseLock();
      } catch {
        // Reader may already be released.
      }
    }
  }
}

/** `ip-api.com` free JSON API lookup, cached in KV for 12 hours. */
export async function checkIpApi(
  ip: string,
  kv: KVNamespace,
  baseUrl: string = DEFAULT_IPAPI_BASE_URL,
  fetcher: typeof fetch = fetch,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<VpnSourceResult> {
  const base = emptySource('ip-api');
  const target = ip.trim();
  if (!target) return { ...base, error: 'Empty IP address.' };

  const cacheKey = `vpn:ipapi:${target}`;
  const cached = await readCachedSource(kv, cacheKey);
  if (cached) return cached;

  const url = `${joinUrl(baseUrl, encodeURIComponent(target))}?fields=${IPAPI_FIELDS}`;

  try {
    const response = await fetcher(url, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      return { ...base, error: `HTTP ${response.status}` };
    }

    const data = (await response.json()) as IpApiResponse | null;
    if (!data || data.status !== 'success') {
      return {
        ...base,
        error: data?.message ?? 'ip-api lookup did not succeed.',
      };
    }

    const isProxy = data.proxy === true;
    const isHosting = data.hosting === true;
    const isMobile = data.mobile === true;
    const asn =
      extractAsn(data.as) ?? extractAsn(data.org) ?? extractAsn(data.isp);

    const result: VpnSourceResult = {
      source: 'ip-api',
      ok: true,
      detected: isProxy || isHosting,
      isVpn: false,
      isProxy,
      isTor: false,
      isHosting,
      isMobile,
      asn,
    };

    await writeCachedSource(kv, cacheKey, result);
    return result;
  } catch (error) {
    return { ...base, error: errorMessage(error) };
  }
}

/** `ipinfo-unlimited` lookup (VPN/proxy/Tor/hosting flags), cached 12 hours. */
export async function checkIpInfoUnlimited(
  ip: string,
  kv: KVNamespace,
  baseUrl: string = DEFAULT_IPINFO_BASE_URL,
  fetcher: typeof fetch = fetch,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<VpnSourceResult> {
  const base = emptySource('ipinfo');
  const target = ip.trim();
  if (!target) return { ...base, error: 'Empty IP address.' };

  const cacheKey = `vpn:ipinfo:${target}`;
  const cached = await readCachedSource(kv, cacheKey);
  if (cached) return cached;

  const url = joinUrl(baseUrl, encodeURIComponent(target));

  try {
    const response = await fetcher(url, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      return { ...base, error: `HTTP ${response.status}` };
    }

    const data = (await response.json()) as IpInfoResponse | null;
    if (!data || typeof data !== 'object') {
      return { ...base, error: 'ipinfo returned an empty response.' };
    }
    if (data.error) {
      return {
        ...base,
        error:
          typeof data.error === 'string'
            ? data.error
            : 'ipinfo lookup failed.',
      };
    }

    const anonymous = data.anonymous ?? null;
    const privacy = data.privacy ?? null;

    const isVpn = anonymous?.is_vpn === true || privacy?.vpn === true;
    const isTor = anonymous?.is_tor === true || privacy?.tor === true;
    // Relay and residential-proxy flags are proxy-like for gating purposes.
    const isProxy =
      anonymous?.is_proxy === true ||
      privacy?.proxy === true ||
      anonymous?.is_relay === true ||
      privacy?.relay === true ||
      anonymous?.is_res_proxy === true;
    const isHosting =
      anonymous?.is_hosting === true ||
      privacy?.hosting === true ||
      data.as?.type === 'hosting' ||
      data.company?.type === 'hosting';
    const isMobile = data.carrier?.is_mobile === true;
    // ipinfo-unlimited exposes both an explicit anonymity flag and a bogon
    // flag (reserved / non-routable address). Either one must block.
    const isAnonymous = anonymous?.is_anonymous === true;
    const isBogon = data.is_bogon === true || data.bogon === true;
    const asn = normalizeAsn(data.as?.asn);

    const result: VpnSourceResult = {
      source: 'ipinfo',
      ok: true,
      detected: isVpn || isProxy || isTor || isHosting || isAnonymous || isBogon,
      isVpn,
      isProxy,
      isTor,
      isHosting,
      isMobile,
      asn,
    };

    await writeCachedSource(kv, cacheKey, result);
    return result;
  } catch (error) {
    return { ...base, error: errorMessage(error) };
  }
}

/**
 * Run all three sources in parallel. Blocks when any source confirms a
 * VPN/proxy/Tor/hosting exit node.
 */
export async function runPhase3VpnCheck(
  env: Env,
  ip: string,
  fetcher: typeof fetch = fetch,
): Promise<Phase3Result> {
  const includeVpnGate = env.VPNGATE_ENABLED === 'true';
  const tasks: Array<Promise<VpnSourceResult>> = [];
  const sourceNames: VpnSourceResult['source'][] = [];

  if (includeVpnGate) {
    tasks.push(checkVpnGateStream(ip, env.VPNGATE_CSV_URL, fetcher));
    sourceNames.push('vpngate');
  }
  tasks.push(checkIpApi(ip, env.CACHE, env.IPAPI_BASE_URL, fetcher));
  sourceNames.push('ip-api');
  tasks.push(checkIpInfoUnlimited(ip, env.CACHE, env.IPINFO_BASE_URL, fetcher));
  sourceNames.push('ipinfo');

  const settled = await Promise.allSettled(tasks);

  const sources: VpnSourceResult[] = settled.map((outcome, index) => {
    if (outcome.status === 'fulfilled') return outcome.value;

    return {
      ...emptySource(sourceNames[index] ?? 'ipinfo'),
      error: errorMessage(outcome.reason),
    };
  });

  // Fail closed: if every source errored (timeout / 429 / 5xx), "no detection"
  // is not evidence of a clean exit node. Refuse to approve an unverified IP.
  if (sources.length === 0 || sources.every((source) => !source.ok)) {
    return {
      blocked: true,
      reasons: ['All VPN/proxy verification sources failed (fail-closed).'],
      isMobile: false,
      asn: null,
      sources,
    };
  }

  const reasons: string[] = [];

  for (const source of sources) {
    if (!source.ok) continue;

    const detected =
      source.detected ||
      source.isVpn ||
      source.isProxy ||
      source.isTor ||
      source.isHosting;
    if (!detected) continue;

    const flags: string[] = [];
    if (source.isVpn) flags.push('vpn');
    if (source.isProxy) flags.push('proxy');
    if (source.isTor) flags.push('tor');
    if (source.isHosting) flags.push('hosting');

    const label = source.source === 'vpngate' ? 'vpn gate' : source.source;
    reasons.push(
      `${label} detected ${flags.length > 0 ? flags.join('/') : 'anonymizer'} for ${ip.trim()}`,
    );
  }

  const asn =
    sources.find((source) => source.source === 'ipinfo' && source.asn)?.asn ??
    sources.find((source) => source.source === 'ip-api' && source.asn)?.asn ??
    sources.find((source) => source.asn)?.asn ??
    null;

  return {
    blocked: reasons.length > 0,
    reasons,
    isMobile: sources.some((source) => source.isMobile),
    asn,
    sources,
  };
}
