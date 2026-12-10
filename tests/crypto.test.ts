import { describe, expect, it } from 'vitest';
import {
  bytesToHex,
  extractEmailDomain,
  getAccountAgeDays,
  getIpPrefix24,
  getSnowflakeCreatedAt,
  hexToBytes,
  issueDeviceToken,
  normalizeEmail,
  sha256Hex,
  signToken,
  verifyDeviceToken,
  verifyDiscordSignature,
  verifySignedToken,
} from '../src/utils/crypto';
import { snowflakeFor } from './helpers/mocks';

const encoder = new TextEncoder();

async function generateDiscordKeyPair(): Promise<{
  publicKeyHex: string;
  sign: (message: string) => Promise<string>;
}> {
  const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;

  const rawPublic = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));

  return {
    publicKeyHex: bytesToHex(rawPublic),
    sign: async (message: string) => {
      const signature = await crypto.subtle.sign(
        { name: 'Ed25519' },
        pair.privateKey,
        encoder.encode(message),
      );
      return bytesToHex(new Uint8Array(signature));
    },
  };
}

describe('hex helpers', () => {
  it('round-trips bytes through hex', () => {
    const bytes = new Uint8Array([0x00, 0x01, 0x7f, 0x80, 0xff]);
    const hex = bytesToHex(bytes);
    expect(hex).toBe('00017f80ff');
    expect(hexToBytes(hex)).toEqual(bytes);
  });

  it('rejects malformed hex', () => {
    expect(hexToBytes('zz')).toBeNull();
    expect(hexToBytes('abc')).toBeNull();
    expect(hexToBytes('0x12')).toBeNull();
  });
});

describe('verifyDiscordSignature', () => {
  it('accepts a valid Ed25519 signature over timestamp + body', async () => {
    const { publicKeyHex, sign } = await generateDiscordKeyPair();
    const timestamp = '1700000000';
    const body = JSON.stringify({ type: 1 });
    const signature = await sign(`${timestamp}${body}`);

    await expect(
      verifyDiscordSignature(publicKeyHex, signature, timestamp, body),
    ).resolves.toBe(true);
  });

  it('rejects a signature over a different body or timestamp', async () => {
    const { publicKeyHex, sign } = await generateDiscordKeyPair();
    const timestamp = '1700000000';
    const body = JSON.stringify({ type: 1 });
    const signature = await sign(`${timestamp}${body}`);

    await expect(
      verifyDiscordSignature(publicKeyHex, signature, timestamp, `${body} `),
    ).resolves.toBe(false);
    await expect(
      verifyDiscordSignature(publicKeyHex, signature, '1700000001', body),
    ).resolves.toBe(false);
  });

  it('rejects malformed or wrong-length keys and signatures', async () => {
    const { publicKeyHex, sign } = await generateDiscordKeyPair();
    const signature = await sign('12345');

    await expect(verifyDiscordSignature('zz', signature, '12345', '')).resolves.toBe(
      false,
    );
    await expect(verifyDiscordSignature(publicKeyHex, 'abcd', '1', '')).resolves.toBe(
      false,
    );
    await expect(
      verifyDiscordSignature('11'.repeat(31), signature, '1', ''),
    ).resolves.toBe(false);
    await expect(verifyDiscordSignature(publicKeyHex, signature, '1', '')).resolves.toBe(
      false,
    );
  });
});

describe('HMAC tokens', () => {
  it('round-trips a signed payload', async () => {
    const token = await signToken('user:1234', 'secret-a');
    await expect(verifySignedToken(token, 'secret-a')).resolves.toBe('user:1234');
  });

  it('produces HMAC-SHA256 signatures accepted by crypto.subtle.verify', async () => {
    const token = await signToken('user:1234', 'secret-a');
    const [payloadPart = '', signaturePart = ''] = token.split('.');
    const decode = (value: string): Uint8Array<ArrayBuffer> => {
      const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      const binary = atob(padded);
      const out = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
      return out;
    };
    const payload = decode(payloadPart);
    const signature = decode(signaturePart);
    const key = await crypto.subtle.importKey(
      'raw',
      encoder.encode('secret-a'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify'],
    );

    await expect(crypto.subtle.verify('HMAC', key, signature, payload)).resolves.toBe(true);
    await expect(
      crypto.subtle.verify('HMAC', key, signature, encoder.encode('user:9999')),
    ).resolves.toBe(false);
  });

  it('verifies a valid token, rejects a tampered signature, and a wrong secret', async () => {
    const token = await signToken('user:1234', 'secret-a');
    await expect(verifySignedToken(token, 'secret-a')).resolves.toBe('user:1234');

    const [payload, signature] = token.split('.');
    const flipped = `${signature?.[0] === 'A' ? 'B' : 'A'}${signature?.slice(1)}`;
    await expect(verifySignedToken(`${payload}.${flipped}`, 'secret-a')).resolves.toBeNull();
    await expect(verifySignedToken(token, 'secret-b')).resolves.toBeNull();
  });

  it('rejects a wrong secret and tampered tokens', async () => {
    const token = await signToken('user:1234', 'secret-a');
    await expect(verifySignedToken(token, 'secret-b')).resolves.toBeNull();

    const [payload, signature] = token.split('.');
    const tamperedPayload = `${payload?.startsWith('d') ? 'e' : 'd'}${payload?.slice(1)}`;
    await expect(
      verifySignedToken(`${tamperedPayload}.${signature}`, 'secret-a'),
    ).resolves.toBeNull();

    await expect(verifySignedToken('no-dot', 'secret-a')).resolves.toBeNull();
    await expect(verifySignedToken('', 'secret-a')).resolves.toBeNull();
    await expect(verifySignedToken('a.b.c', 'secret-a')).resolves.toBeNull();
  });
});

describe('device tokens', () => {
  it('issues and verifies a token with its id and timestamp', async () => {
    const issuedAt = 1_700_000_000_000;
    const token = await issueDeviceToken('token-abc', 'hmac-secret', issuedAt);

    await expect(verifyDeviceToken(token, 'hmac-secret')).resolves.toEqual({
      tokenId: 'token-abc',
      issuedAt,
    });
    await expect(verifyDeviceToken(token, 'other-secret')).resolves.toBeNull();
  });

  it('supports UUID-shaped ids and rejects malformed payloads', async () => {
    const tokenId = crypto.randomUUID();
    const token = await issueDeviceToken(tokenId, 'secret');
    const verified = await verifyDeviceToken(token, 'secret');
    expect(verified?.tokenId).toBe(tokenId);

    const noColon = await signToken('tokenonly', 'secret');
    await expect(verifyDeviceToken(noColon, 'secret')).resolves.toBeNull();

    const emptyId = await signToken(':1234', 'secret');
    await expect(verifyDeviceToken(emptyId, 'secret')).resolves.toBeNull();

    const brokenTimestamp = await signToken('token:not-a-number', 'secret');
    await expect(verifyDeviceToken(brokenTimestamp, 'secret')).resolves.toBeNull();
  });
});

describe('sha256Hex', () => {
  it('matches the known SHA-256 vector for "abc"', async () => {
    await expect(sha256Hex('abc')).resolves.toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});

describe('normalizeEmail', () => {
  it('strips Gmail dots and +aliases and unifies googlemail', () => {
    expect(normalizeEmail('John.Doe+spam@Gmail.com')).toBe('johndoe@gmail.com');
    expect(normalizeEmail('john.doe@gmail.com')).toBe('johndoe@gmail.com');
    expect(normalizeEmail('john.doe+tag@googlemail.com')).toBe('johndoe@gmail.com');
    expect(normalizeEmail('  John.Doe@GOOGLEMAIL.com ')).toBe('johndoe@gmail.com');
  });

  it('strips +alias for general domains but keeps dots', () => {
    expect(normalizeEmail('First.Last+promo@Outlook.com')).toBe('first.last@outlook.com');
    expect(normalizeEmail('user+alias@example.org')).toBe('user@example.org');
  });

  it('keeps a leading +tag local part instead of collapsing it', () => {
    expect(normalizeEmail('+tag@example.com')).toBe('+tag@example.com');
  });

  it('is tolerant of invalid input', () => {
    expect(normalizeEmail('no-at-sign')).toBe('no-at-sign');
    expect(normalizeEmail('@example.com')).toBe('@example.com');
    expect(normalizeEmail('user@')).toBe('user@');
    expect(normalizeEmail('')).toBe('');
  });
});

describe('extractEmailDomain', () => {
  it('returns the lowercased domain', () => {
    expect(extractEmailDomain('User@Example.COM')).toBe('example.com');
    expect(extractEmailDomain('user+tag@sub.example.org')).toBe('sub.example.org');
  });

  it('returns an empty string when no domain is present', () => {
    expect(extractEmailDomain('no-at-sign')).toBe('');
    expect(extractEmailDomain('user@')).toBe('');
    expect(extractEmailDomain('')).toBe('');
  });
});

describe('snowflake helpers', () => {
  it('derives the account creation timestamp', () => {
    const createdAt = Date.UTC(2019, 0, 1);
    const snowflake = snowflakeFor(createdAt);
    expect(getSnowflakeCreatedAt(snowflake)).toBe(createdAt);
  });

  it('computes account age in days', () => {
    const now = Date.UTC(2024, 5, 1);
    const tenDaysAgo = now - 10 * 86_400_000;
    const snowflake = snowflakeFor(tenDaysAgo);

    expect(getAccountAgeDays(snowflake, now)).toBeCloseTo(10, 6);
    expect(getSnowflakeCreatedAt('not-a-snowflake')).toBeGreaterThan(0);
  });
});

describe('getIpPrefix24', () => {
  it('masks IPv4 addresses to /24', () => {
    expect(getIpPrefix24('203.0.113.55')).toBe('203.0.113.0/24');
    expect(getIpPrefix24(' 198.51.100.7 ')).toBe('198.51.100.0/24');
  });

  it('masks IPv6 addresses to /64', () => {
    expect(getIpPrefix24('2001:db8:abcd:1234:5678:9abc:def0:1234')).toBe(
      '2001:db8:abcd:1234::/64',
    );
    expect(getIpPrefix24('2001:db8:abcd:1234::1')).toBe('2001:db8:abcd:1234::/64');
    expect(getIpPrefix24('fe80::1%eth0')).toBe('fe80:0:0:0::/64');
  });

  it('expands `::` and normalizes hextets before masking', () => {
    expect(getIpPrefix24('2001::1:2:3:4')).toBe('2001:0:0:0::/64');
    expect(getIpPrefix24('::1')).toBe('0:0:0:0::/64');
    expect(getIpPrefix24('2001:0DB8:0000:0001::5')).toBe('2001:db8:0:1::/64');
  });

  it('maps IPv4-mapped IPv6 addresses back to the IPv4 /24', () => {
    expect(getIpPrefix24('::ffff:203.0.113.55')).toBe('203.0.113.0/24');
    expect(getIpPrefix24('0:0:0:0:0:ffff:203.0.113.55')).toBe('203.0.113.0/24');
  });

  it('returns an empty string for empty input', () => {
    expect(getIpPrefix24('')).toBe('');
  });
});
