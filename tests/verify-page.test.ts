/**
 * Client-page tests for `renderVerifyPage`.
 *
 * These pin the client behaviour that has regressed before:
 * - Turnstile invisible mode must not require a `turnstile.execute()` call that
 *   the page never performs (that hangs submission forever).
 * - Audio farbling must hash the raw Float32 samples instead of coarsening them
 *   to 8 bits, which erased the differences farbling exists to expose.
 * - Storage probes/reads/writes must be real and time-boxed so a blocked
 *   storage backend cannot stall collection.
 * - The WebGL render hash must exercise interpolation/blending rather than a
 *   single flat-coloured triangle.
 *
 * The page is one HTML document with an embedded script, so most assertions
 * inspect the extracted script; the last two tests parse and execute it.
 */

import { describe, expect, it } from 'vitest';
import type { RenderVerifyPageParams } from '../src/ui/verifyPage';
import { renderVerifyPage } from '../src/ui/verifyPage';

const BASE_PARAMS: RenderVerifyPageParams = {
  sessionId: 'session-abc',
  username: 'test-user',
  turnstileSiteKey: 'site-key',
  turnstileMode: 'invisible',
};

function render(overrides: Partial<RenderVerifyPageParams> = {}): string {
  return renderVerifyPage({ ...BASE_PARAMS, ...overrides });
}

function extractInlineScript(html: string): string {
  const match = /<script>\n([\s\S]*?)\n<\/script>/.exec(html);
  const script = match?.[1];
  if (typeof script !== 'string') throw new Error('inline script not found');
  return script;
}

function extractFunctionBody(script: string, signature: string): string {
  const start = script.indexOf(signature);
  if (start === -1) throw new Error(`missing function: ${signature}`);
  const end = script.indexOf('\n  }', start);
  if (end === -1) throw new Error(`unterminated function: ${signature}`);
  return script.slice(start, end);
}

function extractConfig(html: string): unknown {
  const match = /var CONFIG = (.*);/.exec(html);
  const literal = match?.[1];
  if (typeof literal !== 'string') throw new Error('config literal not found');
  return JSON.parse(literal);
}

describe('renderVerifyPage', () => {
  it('renders a self-contained verification document', () => {
    const html = render();

    expect(html.startsWith('<!doctype html>')).toBe(true);
    expect(html).toContain('https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit');
    expect(html).toContain('id="status-card"');
    expect(html).toContain('id="turnstile-container"');
    expect(html).toContain('@test-user');
    expect(extractConfig(html)).toEqual({
      sessionId: 'session-abc',
      turnstileSiteKey: 'site-key',
      turnstileMode: 'invisible',
    });
  });

  it('escapes the config JSON so it cannot break out of the script element', () => {
    const sessionId = 'sess"</script><script>alert(1)</script>';
    const username = '<b>"x"&\'y\'</b>';

    const html = render({ sessionId, username });

    expect(html).not.toContain('</script><script>alert(1)');
    expect(html).toContain('\\u003c/script\\u003e');
    expect(html).toContain('&lt;b&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/b&gt;');
    expect(extractConfig(html)).toMatchObject({ sessionId });
  });

  describe('Turnstile', () => {
    it('lets an invisible widget execute without an unperformed execute() call', () => {
      const html = render({ turnstileMode: 'invisible' });

      expect(html).toContain("options.size = 'invisible';");
      expect(html).not.toMatch(/options\.execution\s*=/);
      expect(html).not.toContain('turnstile.execute');
    });

    it('keeps managed mode free of invisible-widget options', () => {
      const html = render({ turnstileMode: 'managed' });
      const script = extractInlineScript(html);

      // The branch stays in the bundle; the embedded config decides which path runs.
      expect(extractConfig(html)).toMatchObject({ turnstileMode: 'managed' });
      expect(script).not.toMatch(/options\.execution\s*=/);
    });
  });

  describe('high-precision layer', () => {
    it('hashes raw Float32 audio samples instead of 8-bit quantization', () => {
      const script = extractInlineScript(render());

      expect(script).toContain('var data = buffer.getChannelData(0);');
      expect(script).toContain(
        'var rawBytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);',
      );
      expect(script).toContain('return await sha256HexBytes(rawBytes);');
      expect(script).not.toContain('127.5');
      expect(script).not.toContain('quantized');
    });

    it('renders a blended, interpolated WebGL scene instead of one flat triangle', () => {
      const script = extractInlineScript(render());

      expect(script).toContain("'varying vec4 vColor;'");
      expect(script).toContain("'varying vec2 vPosition;'");
      expect(script).toContain('triangleSeeds');
      expect(script).toContain('triangleTints');
      expect(script).toContain('gl.enable(gl.BLEND);');
      expect(script).toContain('gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);');
      expect(script).toMatch(/gl\.drawArrays\(gl\.TRIANGLES, 0, vertexCount\)/);
    });
  });

  describe('storage restriction detection', () => {
    it('time-boxes the IndexedDB and Cache API token reads', () => {
      const script = extractInlineScript(render());

      expect(script).toContain('withTimeout(readIndexedDbToken(), 1500, null)');
      expect(script).toContain('withTimeout(readCacheApiToken(), 1500, null)');
    });

    it('writes all token stores concurrently behind 1500ms timeouts', () => {
      const script = extractInlineScript(render());
      const body = extractFunctionBody(script, 'async function persistDeviceToken(token) {');

      expect(body).toContain("window.localStorage.setItem('verify_device_token', token)");
      expect(body).toContain('Promise.all([localStorageWrite, indexedDbWrite, cacheWrite])');
      expect(body).toContain("window.caches.open('verify-device-cache')");

      const writes = body.match(/withTimeout\(\s*[\s\S]*?1500,\s*null\s*\)/g) ?? [];
      expect(writes).toHaveLength(2);
    });

    it('reads localStorage back and probes IndexedDB / Cache API asynchronously', () => {
      const script = extractInlineScript(render());
      const body = extractFunctionBody(script, 'async function collectAntiFp(highPrecision) {');

      expect(body).toContain("window.localStorage.setItem('__verify_probe__', '1')");
      expect(body).toContain("window.localStorage.getItem('__verify_probe__')");
      expect(body).toContain("window.localStorage.removeItem('__verify_probe__')");
      expect(body).toContain("localStorageAvailable = localStorageReadBack === '1'");

      expect(body).toContain("window.indexedDB.open('verify_db', 1)");
      expect(body).toContain('.open(\'verify-device-cache\')');
      expect(body).toContain(
        'storageRestricted = !localStorageAvailable || !indexedDbAvailable || !cacheApiAvailable',
      );

      const probes = body.match(/withTimeout\(\s*[\s\S]*?1500,\s*false\s*\)/g) ?? [];
      expect(probes).toHaveLength(2);
    });
  });

  describe('embedded client script', () => {
    it('parses as valid JavaScript for every Turnstile mode', () => {
      const modes: RenderVerifyPageParams['turnstileMode'][] = ['invisible', 'managed'];

      for (const mode of modes) {
        const script = extractInlineScript(render({ turnstileMode: mode }));
        expect(() => new Function(script)).not.toThrow();
      }
    });

    it('executes its top level against a minimal DOM', () => {
      const script = extractInlineScript(render());

      const makeElement = () => ({
        hidden: false,
        className: '',
        innerHTML: '',
        textContent: '',
        addEventListener() {},
        setAttribute() {},
      });
      type ElementStub = ReturnType<typeof makeElement>;

      const elements = new Map<string, ElementStub>();
      const documentMock = {
        readyState: 'loading',
        getElementById(id: string): ElementStub {
          let element = elements.get(id);
          if (!element) {
            element = makeElement();
            elements.set(id, element);
          }
          return element;
        },
        addEventListener() {},
      };
      const windowMock = {
        document: documentMock,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        location: { reload() {} },
      };
      const navigatorMock = { languages: ['ja'], language: 'ja' };

      const run = new Function('window', 'document', 'navigator', script);
      expect(() => run(windowMock, documentMock, navigatorMock)).not.toThrow();
    });
  });
});
