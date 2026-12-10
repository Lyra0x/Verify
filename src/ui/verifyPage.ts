/**
 * Client verification page (`GET /verify`).
 *
 * The page is fully self-contained: no external CSS/JS except Cloudflare
 * Turnstile. It collects three fingerprint layers on the client and submits
 * them to `POST /api/verify/submit`, which runs the server-side scoring.
 *
 * Layers:
 *   1. stable hardware  (GPU, WebGL caps, screen, fonts, timezone, ...)
 *   2. high-precision FP (canvas / audio / webgl rendered twice to expose farbling)
 *   3. anti-FP detection (Brave, farbling diff, prototype tampering, storage blocks)
 */

export interface RenderVerifyPageParams {
  sessionId: string;
  username: string;
  turnstileSiteKey: string;
  turnstileMode: 'invisible' | 'managed';
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toSafeJsLiteral(value: unknown): string {
  // Valid inside a JS/JSON string literal; `<` is escaped so an embedded
  // `</script>` can never terminate the script element.
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function renderVerifyPage(params: RenderVerifyPageParams): string {
  const username = escapeHtml(params.username);
  const turnstileMode = params.turnstileMode === 'invisible' ? 'invisible' : 'managed';

  const configJson = toSafeJsLiteral({
    sessionId: params.sessionId,
    turnstileSiteKey: params.turnstileSiteKey,
    turnstileMode,
  });

  const html = `<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="robots" content="noindex, nofollow" />
<meta name="color-scheme" content="dark" />
<meta name="referrer" content="no-referrer" />
<title>Discord 認証</title>
<style>
  *, *::before, *::after { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  [hidden] { display: none !important; }
  body {
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    background: radial-gradient(900px 520px at 50% -12%, #3a3d44 0%, #232428 46%, #17181b 100%);
    color: #f2f3f5;
    font-family: "Hiragino Sans", "Hiragino Kaku Gothic ProN", "Yu Gothic UI", "Noto Sans JP",
      -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: optimizeLegibility;
  }
  .card {
    width: 100%;
    max-width: 440px;
    background: #2b2d31;
    border: 1px solid rgba(255, 255, 255, 0.06);
    border-radius: 18px;
    padding: 28px 24px 22px;
    box-shadow: 0 24px 70px rgba(0, 0, 0, 0.55), inset 0 1px 0 rgba(255, 255, 255, 0.03);
  }
  .brand { display: flex; align-items: center; gap: 14px; margin-bottom: 22px; }
  .brand-icon {
    flex: none;
    width: 46px;
    height: 46px;
    border-radius: 13px;
    display: grid;
    place-items: center;
    background: linear-gradient(145deg, #5865f2, #4752c4);
    box-shadow: 0 6px 18px rgba(88, 101, 242, 0.35);
    color: #ffffff;
  }
  .brand-icon svg { width: 26px; height: 26px; }
  .brand-text { min-width: 0; }
  .brand-text h1 { margin: 0; font-size: 18px; font-weight: 700; letter-spacing: 0.01em; }
  .brand-text .account {
    margin: 4px 0 0;
    font-size: 13px;
    color: #b5bac1;
    overflow-wrap: anywhere;
    font-variant-numeric: tabular-nums;
  }
  .status-card {
    display: flex;
    gap: 14px;
    align-items: flex-start;
    padding: 18px;
    border-radius: 14px;
    background: #313338;
    border: 1px solid rgba(255, 255, 255, 0.06);
    transition: border-color 0.2s ease, background-color 0.2s ease;
  }
  .status-card[data-state="approved"] {
    border-color: rgba(35, 165, 90, 0.55);
    background: rgba(35, 165, 90, 0.09);
  }
  .status-card[data-state="warning"] {
    border-color: rgba(240, 178, 50, 0.55);
    background: rgba(240, 178, 50, 0.09);
  }
  .status-card[data-state="pending"] {
    border-color: rgba(88, 101, 242, 0.55);
    background: rgba(88, 101, 242, 0.09);
  }
  .status-card[data-state="blocked"],
  .status-card[data-state="error"] {
    border-color: rgba(242, 63, 67, 0.55);
    background: rgba(242, 63, 67, 0.09);
  }
  .status-icon {
    flex: none;
    width: 42px;
    height: 42px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    background: rgba(255, 255, 255, 0.06);
    color: #5865f2;
  }
  .status-icon svg {
    width: 22px;
    height: 22px;
    fill: none;
    stroke: currentColor;
    stroke-width: 2.2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .status-icon.approved { color: #23a55a; background: rgba(35, 165, 90, 0.16); }
  .status-icon.warning { color: #f0b232; background: rgba(240, 178, 50, 0.16); }
  .status-icon.pending { color: #7983f5; background: rgba(88, 101, 242, 0.18); }
  .status-icon.blocked, .status-icon.error { color: #f23f43; background: rgba(242, 63, 67, 0.16); }
  .status-body { min-width: 0; }
  .status-body h2 { margin: 2px 0 0; font-size: 15px; font-weight: 700; line-height: 1.45; }
  .status-body p { margin: 7px 0 0; font-size: 13px; line-height: 1.6; color: #b5bac1; }
  .guidance {
    margin-top: 12px;
    padding: 11px 13px;
    border-radius: 10px;
    background: rgba(240, 178, 50, 0.13);
    border: 1px solid rgba(240, 178, 50, 0.35);
    color: #f7d488;
    font-size: 13px;
    line-height: 1.6;
    font-weight: 600;
  }
  .spinner {
    width: 21px;
    height: 21px;
    border-radius: 50%;
    border: 2.5px solid rgba(88, 101, 242, 0.25);
    border-top-color: #5865f2;
    animation: verify-spin 0.8s linear infinite;
  }
  @keyframes verify-spin { to { transform: rotate(360deg); } }
  .turnstile-wrap {
    display: flex;
    justify-content: center;
    margin-top: 18px;
    min-height: 0;
  }
  .retry-row { margin-top: 16px; display: flex; justify-content: center; }
  .button {
    appearance: none;
    border: 0;
    cursor: pointer;
    padding: 10px 20px;
    border-radius: 9px;
    background: #5865f2;
    color: #ffffff;
    font-size: 13.5px;
    font-weight: 700;
    font-family: inherit;
    transition: background-color 0.15s ease, transform 0.05s ease;
  }
  .button:hover { background: #4752c4; }
  .button:active { transform: translateY(1px); }
  .button:focus-visible { outline: 2px solid #a5adff; outline-offset: 2px; }
  .footnote { margin-top: 20px; border-top: 1px solid rgba(255, 255, 255, 0.06); padding-top: 14px; }
  .footnote p { margin: 0; font-size: 11px; line-height: 1.65; color: #80848e; }
  .noscript {
    max-width: 440px;
    margin: 16px auto 0;
    padding: 14px 16px;
    border-radius: 12px;
    background: rgba(242, 63, 67, 0.12);
    border: 1px solid rgba(242, 63, 67, 0.4);
    color: #f2b8ba;
    font-size: 13px;
    line-height: 1.6;
    text-align: center;
  }
  @media (max-width: 420px) {
    body { padding: 16px 12px; }
    .card { padding: 22px 18px 18px; border-radius: 16px; }
    .brand-text h1 { font-size: 16.5px; }
  }
  @media (prefers-reduced-motion: reduce) {
    .spinner { animation-duration: 1.8s; }
    .status-card, .button { transition: none; }
  }
</style>
</head>
<body>
<main class="card" role="main">
  <div class="brand">
    <div class="brand-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 3 4.5 6v5.5c0 4.4 3 8.1 7.5 9.5 4.5-1.4 7.5-5.1 7.5-9.5V6L12 3Z" />
        <path d="m8.8 12 2.2 2.2 4.2-4.4" />
      </svg>
    </div>
    <div class="brand-text">
      <h1>Discord サーバー認証</h1>
      <p class="account">@${username}</p>
    </div>
  </div>

  <section class="status-card" id="status-card" data-state="loading" aria-live="polite">
    <div class="status-icon loading" id="status-icon" aria-hidden="true"><div class="spinner"></div></div>
    <div class="status-body">
      <h2 id="status-title">認証を準備しています…</h2>
      <p id="status-message">デバイス情報を安全に確認しています。</p>
      <div class="guidance" id="status-guidance" role="alert" hidden></div>
    </div>
  </section>

  <div class="turnstile-wrap" id="turnstile-container"></div>

  <div class="retry-row" id="retry-row" hidden>
    <button type="button" class="button" id="retry-button">再読み込み</button>
  </div>

  <footer class="footnote">
    <p>認証の安全性を確認するため、デバイス情報（画面・GPU・フォント等）を収集します。収集した情報は不正な複数アカウントの検出にのみ使用されます。</p>
  </footer>
</main>

<noscript>
  <div class="noscript">この認証ページを利用するには JavaScript を有効にしてください。</div>
</noscript>

<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer></script>
<script>
(function () {
  'use strict';

  var CONFIG = __VERIFY_CONFIG_JSON__;

  var els = {
    statusCard: document.getElementById('status-card'),
    statusIcon: document.getElementById('status-icon'),
    statusTitle: document.getElementById('status-title'),
    statusMessage: document.getElementById('status-message'),
    statusGuidance: document.getElementById('status-guidance'),
    turnstile: document.getElementById('turnstile-container'),
    retryRow: document.getElementById('retry-row'),
    retryButton: document.getElementById('retry-button')
  };

  var ICONS = {
    loading: '<div class="spinner" aria-hidden="true"></div>',
    approved: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>',
    warning: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2.8 20h18.4L12 3Z"/><path d="M12 9.5v4.5"/><path d="M12 17.2h.01"/></svg>',
    pending: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/></svg>',
    blocked: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m9 9 6 6"/><path d="m15 9-6 6"/></svg>',
    error: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m9 9 6 6"/><path d="m15 9-6 6"/></svg>'
  };

  var state = {
    tokens: { localStorageToken: null, indexedDbToken: null, cacheApiToken: null },
    stableHardware: null,
    highPrecision: null,
    antiFp: null,
    turnstileToken: null,
    widgetId: null,
    submitted: false,
    finished: false
  };

  function setState(kind, title, message, guidance) {
    els.statusCard.setAttribute('data-state', kind);
    els.statusIcon.className = 'status-icon ' + kind;
    els.statusIcon.innerHTML = ICONS[kind] || ICONS.loading;
    els.statusTitle.textContent = title;
    els.statusMessage.textContent = message || '';
    if (guidance) {
      els.statusGuidance.textContent = guidance;
      els.statusGuidance.hidden = false;
    } else {
      els.statusGuidance.textContent = '';
      els.statusGuidance.hidden = true;
    }
  }

  function showError(message) {
    if (state.finished) return;
    setState('error', '認証を続行できませんでした', message);
    els.retryRow.hidden = false;
  }

  els.retryButton.addEventListener('click', function () {
    window.location.reload();
  });

  /* --------------------------------------------------------------------- */
  /* Hashing helpers                                                       */
  /* --------------------------------------------------------------------- */

  function toHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      var part = bytes[i].toString(16);
      out += part.length === 1 ? '0' + part : part;
    }
    return out;
  }

  function fallbackHashString(input) {
    var h1 = 0x811c9dc5;
    var h2 = 0x01000193;
    for (var i = 0; i < input.length; i++) {
      var code = input.charCodeAt(i);
      h1 ^= code;
      h1 = Math.imul(h1, 16777619) >>> 0;
      h2 = Math.imul(h2 ^ code, 2246822519) >>> 0;
    }
    return ('00000000' + h1.toString(16)).slice(-8) + ('00000000' + h2.toString(16)).slice(-8);
  }

  async function sha256HexString(input) {
    try {
      if (window.crypto && window.crypto.subtle && window.TextEncoder) {
        var encoded = new TextEncoder().encode(input);
        var digest = await window.crypto.subtle.digest('SHA-256', encoded);
        return toHex(new Uint8Array(digest));
      }
    } catch (error) {
      /* fall back below */
    }
    return fallbackHashString(input);
  }

  async function sha256HexBytes(bytes) {
    try {
      if (window.crypto && window.crypto.subtle) {
        var digest = await window.crypto.subtle.digest('SHA-256', bytes);
        return toHex(new Uint8Array(digest));
      }
    } catch (error) {
      /* fall back below */
    }
    var text = '';
    for (var i = 0; i < bytes.length; i++) {
      text += String.fromCharCode(bytes[i]);
    }
    return fallbackHashString(text);
  }

  function withTimeout(promise, ms, fallback) {
    return new Promise(function (resolve) {
      var settled = false;
      var timer = window.setTimeout(function () {
        if (settled) return;
        settled = true;
        resolve(fallback);
      }, ms);
      promise.then(function (value) {
        if (settled) return;
        settled = true;
        window.clearTimeout(timer);
        resolve(value);
      }).catch(function () {
        if (settled) return;
        settled = true;
        window.clearTimeout(timer);
        resolve(fallback);
      });
    });
  }

  /* --------------------------------------------------------------------- */
  /* Persistent device tokens                                              */
  /* --------------------------------------------------------------------- */

  function readLocalStorageToken() {
    try {
      return Promise.resolve(window.localStorage.getItem('verify_device_token'));
    } catch (error) {
      return Promise.resolve(null);
    }
  }

  function readIndexedDbToken() {
    return new Promise(function (resolve) {
      try {
        if (!window.indexedDB) {
          resolve(null);
          return;
        }
        var request = window.indexedDB.open('verify_db', 1);
        request.onupgradeneeded = function () {
          var db = request.result;
          if (!db.objectStoreNames.contains('tokens')) {
            db.createObjectStore('tokens');
          }
        };
        request.onerror = function () {
          resolve(null);
        };
        request.onsuccess = function () {
          var db = request.result;
          try {
            if (!db.objectStoreNames.contains('tokens')) {
              db.close();
              resolve(null);
              return;
            }
            var tx = db.transaction('tokens', 'readonly');
            var getRequest = tx.objectStore('tokens').get('device_token');
            getRequest.onsuccess = function () {
              var value = getRequest.result;
              try { db.close(); } catch (closeError) {}
              resolve(typeof value === 'string' ? value : null);
            };
            getRequest.onerror = function () {
              try { db.close(); } catch (closeError) {}
              resolve(null);
            };
          } catch (error) {
            try { db.close(); } catch (closeError) {}
            resolve(null);
          }
        };
      } catch (error) {
        resolve(null);
      }
    });
  }

  async function readCacheApiToken() {
    try {
      if (typeof window.caches === 'undefined') return null;
      var cache = await window.caches.open('verify-device-cache');
      var response = await cache.match('/device-token');
      if (!response) return null;
      var text = await response.text();
      text = text.trim();
      return text === '' ? null : text;
    } catch (error) {
      return null;
    }
  }

  async function persistDeviceToken(token) {
    var localStorageWrite = Promise.resolve().then(function () {
      try {
        window.localStorage.setItem('verify_device_token', token);
      } catch (error) {
        /* storage may be blocked */
      }
      return null;
    });

    var indexedDbWrite = withTimeout(
      new Promise(function (resolve) {
        try {
          if (!window.indexedDB) {
            resolve(false);
            return;
          }
          var request = window.indexedDB.open('verify_db', 1);
          request.onupgradeneeded = function () {
            var db = request.result;
            if (!db.objectStoreNames.contains('tokens')) {
              db.createObjectStore('tokens');
            }
          };
          request.onerror = function () {
            resolve(false);
          };
          request.onsuccess = function () {
            var db = request.result;
            try {
              var tx = db.transaction('tokens', 'readwrite');
              tx.objectStore('tokens').put(token, 'device_token');
              tx.oncomplete = function () {
                try { db.close(); } catch (closeError) {}
                resolve(true);
              };
              tx.onerror = function () {
                try { db.close(); } catch (closeError) {}
                resolve(false);
              };
              tx.onabort = function () {
                try { db.close(); } catch (closeError) {}
                resolve(false);
              };
            } catch (error) {
              try { db.close(); } catch (closeError) {}
              resolve(false);
            }
          };
        } catch (error) {
          resolve(false);
        }
      }),
      1500,
      null
    );

    var cacheWrite = withTimeout(
      (async function () {
        try {
          if (typeof window.caches !== 'undefined') {
            var cache = await window.caches.open('verify-device-cache');
            await cache.put(
              '/device-token',
              new Response(token, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } })
            );
            return true;
          }
        } catch (error) {
          /* cache API may be blocked */
        }
        return null;
      })(),
      1500,
      null
    );

    await Promise.all([localStorageWrite, indexedDbWrite, cacheWrite]);
  }

  /* --------------------------------------------------------------------- */
  /* Stable hardware layer                                                 */
  /* --------------------------------------------------------------------- */

  var BASE_FONTS = ['monospace', 'sans-serif', 'serif'];
  var PROBE_FONTS = [
    'Arial',
    'Arial Black',
    'Verdana',
    'Tahoma',
    'Trebuchet MS',
    'Times New Roman',
    'Georgia',
    'Garamond',
    'Courier New',
    'Brush Script MT',
    'Comic Sans MS',
    'Impact',
    'Lucida Console',
    'Palatino Linotype',
    'Segoe UI',
    'Hiragino Sans',
    'Yu Gothic',
    'Meiryo',
    'MS Gothic',
    'Noto Sans JP'
  ];

  async function fontProbeHash() {
    try {
      var canvas = document.createElement('canvas');
      var ctx = canvas.getContext('2d');
      if (!ctx) return '';
      var text = 'mmmmmmmmmmlli1|WwQ@#日本語';
      var baseWidths = {};
      var index;
      for (index = 0; index < BASE_FONTS.length; index++) {
        ctx.font = '72px ' + BASE_FONTS[index];
        baseWidths[BASE_FONTS[index]] = ctx.measureText(text).width;
      }
      var signature = [];
      for (index = 0; index < PROBE_FONTS.length; index++) {
        var font = PROBE_FONTS[index];
        var detected = false;
        for (var baseIndex = 0; baseIndex < BASE_FONTS.length; baseIndex++) {
          var base = BASE_FONTS[baseIndex];
          ctx.font = '72px "' + font + '", ' + base;
          var width = ctx.measureText(text).width;
          if (Math.abs(width - baseWidths[base]) > 0.01) {
            detected = true;
            break;
          }
        }
        signature.push(font + ':' + (detected ? '1' : '0'));
      }
      return await sha256HexString(signature.join('|'));
    } catch (error) {
      return '';
    }
  }

  function readWebglCapabilities() {
    var capabilities = {
      vendor: '',
      renderer: '',
      maxTextureSize: 0,
      maxViewportDims: [0, 0],
      extensionsCount: 0
    };
    try {
      var canvas = document.createElement('canvas');
      var gl =
        canvas.getContext('webgl2') ||
        canvas.getContext('webgl') ||
        canvas.getContext('experimental-webgl');
      if (!gl) return capabilities;

      var debugInfo = gl.getExtension('WEBGL_debug_renderer_info');
      if (debugInfo) {
        var vendor = gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL);
        var renderer = gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL);
        if (typeof vendor === 'string') capabilities.vendor = vendor;
        if (typeof renderer === 'string') capabilities.renderer = renderer;
      }
      if (!capabilities.vendor) {
        capabilities.vendor = String(gl.getParameter(gl.VENDOR) || '');
      }
      if (!capabilities.renderer) {
        capabilities.renderer = String(gl.getParameter(gl.RENDERER) || '');
      }

      var maxTexture = gl.getParameter(gl.MAX_TEXTURE_SIZE);
      capabilities.maxTextureSize = typeof maxTexture === 'number' ? maxTexture : 0;

      var dims = gl.getParameter(gl.MAX_VIEWPORT_DIMS);
      if (dims && typeof dims.length === 'number' && dims.length >= 2) {
        capabilities.maxViewportDims = [Number(dims[0]) || 0, Number(dims[1]) || 0];
      }

      var extensions = gl.getSupportedExtensions();
      capabilities.extensionsCount = extensions ? extensions.length : 0;
    } catch (error) {
      /* leave defaults */
    }
    return capabilities;
  }

  async function collectStableHardware() {
    try {
      if (document.fonts && document.fonts.ready) {
        await withTimeout(document.fonts.ready, 1200, null);
      }
    } catch (error) {
      /* font loading API unavailable */
    }

    var webgl = readWebglCapabilities();

    var languages = [];
    try {
      if (navigator.languages && navigator.languages.length) {
        for (var i = 0; i < navigator.languages.length && i < 10; i++) {
          languages.push(String(navigator.languages[i]));
        }
      } else if (navigator.language) {
        languages.push(String(navigator.language));
      }
    } catch (error) {
      /* ignore */
    }

    var timezone = '';
    try {
      timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    } catch (error) {
      timezone = '';
    }

    var deviceMemory = null;
    try {
      if (typeof navigator.deviceMemory === 'number') {
        deviceMemory = navigator.deviceMemory;
      }
    } catch (error) {
      deviceMemory = null;
    }

    var dpr = 1;
    try {
      dpr = window.devicePixelRatio || 1;
    } catch (error) {
      dpr = 1;
    }

    var screenWidth = 0;
    var screenHeight = 0;
    var colorDepth = 0;
    try {
      if (window.screen) {
        screenWidth = window.screen.width || 0;
        screenHeight = window.screen.height || 0;
        colorDepth = window.screen.colorDepth || 0;
      }
    } catch (error) {
      /* ignore */
    }

    var hardwareConcurrency = 0;
    try {
      hardwareConcurrency = navigator.hardwareConcurrency || 0;
    } catch (error) {
      hardwareConcurrency = 0;
    }

    var platform = '';
    try {
      platform = navigator.platform || '';
    } catch (error) {
      platform = '';
    }

    return {
      gpuVendor: webgl.vendor,
      gpuRenderer: webgl.renderer,
      webglMaxTextureSize: webgl.maxTextureSize,
      webglMaxViewportDims: webgl.maxViewportDims,
      webglExtensionsCount: webgl.extensionsCount,
      screenWidth: screenWidth,
      screenHeight: screenHeight,
      colorDepth: colorDepth,
      devicePixelRatio: dpr,
      hardwareConcurrency: hardwareConcurrency,
      deviceMemory: deviceMemory,
      timezone: timezone,
      language: navigator.language || '',
      languages: languages,
      platform: platform,
      fontHash: await fontProbeHash()
    };
  }

  /* --------------------------------------------------------------------- */
  /* High-precision fingerprint layer                                      */
  /* --------------------------------------------------------------------- */

  function renderCanvasScene() {
    try {
      var canvas = document.createElement('canvas');
      canvas.width = 320;
      canvas.height = 140;
      var ctx = canvas.getContext('2d');
      if (!ctx) return '';

      ctx.textBaseline = 'top';
      ctx.fillStyle = '#f4f6fb';
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      var gradient = ctx.createLinearGradient(0, 0, canvas.width, canvas.height);
      gradient.addColorStop(0, 'rgba(88, 101, 242, 0.85)');
      gradient.addColorStop(0.55, 'rgba(35, 165, 90, 0.55)');
      gradient.addColorStop(1, 'rgba(242, 63, 67, 0.65)');
      ctx.fillStyle = gradient;
      ctx.beginPath();
      ctx.arc(236, 74, 54, 0, Math.PI * 2, true);
      ctx.closePath();
      ctx.fill();

      ctx.fillStyle = '#1e1f22';
      ctx.font = '700 22px "Arial", sans-serif';
      ctx.fillText('Verify 認証 🛡️', 12, 12);

      ctx.fillStyle = 'rgba(30, 31, 34, 0.82)';
      ctx.font = 'italic 15px "Times New Roman", serif';
      ctx.fillText('fingerprint ✓ ⚡ 0.123456789', 12, 44);

      ctx.fillStyle = 'rgba(88, 101, 242, 0.9)';
      ctx.font = '14px "Courier New", monospace';
      ctx.fillText('canvas-fp-2f8a1c', 12, 70);

      ctx.strokeStyle = 'rgba(35, 165, 90, 0.9)';
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.moveTo(16, 112);
      ctx.bezierCurveTo(72, 84, 132, 138, 200, 104);
      ctx.stroke();

      return canvas.toDataURL('image/png');
    } catch (error) {
      return '';
    }
  }

  async function renderAudioHash() {
    try {
      var OfflineCtor = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!OfflineCtor) return '';

      var render = async function () {
        var ctx = new OfflineCtor(1, 44100, 44100);
        var oscillator = ctx.createOscillator();
        var compressor = ctx.createDynamicsCompressor();
        oscillator.type = 'triangle';
        oscillator.frequency.value = 10000;
        compressor.threshold.value = -50;
        compressor.knee.value = 40;
        compressor.ratio.value = 12;
        compressor.attack.value = 0;
        compressor.release.value = 0.25;
        oscillator.connect(compressor);
        compressor.connect(ctx.destination);
        oscillator.start(0);
        oscillator.stop(0.1);

        var buffer = await ctx.startRendering();
        var data = buffer.getChannelData(0);
        var rawBytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        return await sha256HexBytes(rawBytes);
      };

      return await withTimeout(render(), 2500, '');
    } catch (error) {
      return '';
    }
  }

  function renderWebglHash() {
    try {
      var canvas = document.createElement('canvas');
      canvas.width = 128;
      canvas.height = 128;
      var gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (!gl) return Promise.resolve('');

      var vertexSource = [
        'attribute vec2 position;',
        'attribute vec4 color;',
        'varying vec4 vColor;',
        'varying vec2 vPosition;',
        'void main() {',
        '  vColor = color;',
        '  vPosition = position;',
        '  gl_Position = vec4(position, 0.0, 1.0);',
        '}'
      ].join('\\n');

      var fragmentSource = [
        'precision mediump float;',
        'varying vec4 vColor;',
        'varying vec2 vPosition;',
        'void main() {',
        '  float wave = sin(vPosition.x * 12.9898 + vPosition.y * 78.233) * 0.5 + 0.5;',
        '  float rings = fract(length(vPosition) * 23.140692);',
        '  vec3 base = vColor.rgb * (0.55 + 0.45 * wave);',
        '  vec3 accent = vec3(rings, wave, 1.0 - rings);',
        '  gl_FragColor = vec4(mix(base, accent, 0.28), vColor.a);',
        '}'
      ].join('\\n');

      function compileShader(type, source) {
        var shader = gl.createShader(type);
        if (!shader) throw new Error('shader creation failed');
        gl.shaderSource(shader, source);
        gl.compileShader(shader);
        if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
          throw new Error('shader compile failed');
        }
        return shader;
      }

      var vertexShader = compileShader(gl.VERTEX_SHADER, vertexSource);
      var fragmentShader = compileShader(gl.FRAGMENT_SHADER, fragmentSource);

      var program = gl.createProgram();
      if (!program) throw new Error('program creation failed');
      gl.attachShader(program, vertexShader);
      gl.attachShader(program, fragmentShader);
      gl.linkProgram(program);
      if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
        throw new Error('program link failed');
      }
      gl.useProgram(program);

      var triangleSeeds = [
        [-0.92, -0.88, 0.94, -0.71, -0.12, 0.97],
        [0.21, -0.95, 0.88, 0.34, -0.44, 0.62],
        [-0.85, 0.12, -0.18, -0.52, 0.47, 0.05],
        [-0.6, 0.77, 0.71, 0.91, 0.02, -0.15],
        [-0.35, -0.42, 0.58, -0.11, 0.12, 0.44],
        [0.06, 0.31, 0.93, -0.86, -0.66, -0.14]
      ];
      var triangleTints = [
        [0.94, 0.29, 0.35, 0.62],
        [0.22, 0.72, 0.51, 0.58],
        [0.29, 0.42, 0.95, 0.66],
        [0.85, 0.68, 0.16, 0.55],
        [0.55, 0.25, 0.88, 0.61],
        [0.13, 0.81, 0.87, 0.57]
      ];

      var positions = [];
      var colors = [];
      for (var triangleIndex = 0; triangleIndex < triangleSeeds.length; triangleIndex++) {
        var seed = triangleSeeds[triangleIndex];
        var tint = triangleTints[triangleIndex];
        positions.push(seed[0], seed[1], seed[2], seed[3], seed[4], seed[5]);
        for (var vertexIndex = 0; vertexIndex < 3; vertexIndex++) {
          var shift = 0.14 * (vertexIndex + 1);
          colors.push(
            Math.min(1, tint[0] + shift),
            Math.min(1, tint[1] + shift * 0.6),
            Math.min(1, tint[2] + shift * 0.3),
            tint[3]
          );
        }
      }
      var vertexCount = positions.length / 2;

      var positionBuffer = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, positionBuffer);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(positions), gl.STATIC_DRAW);

      var positionLocation = gl.getAttribLocation(program, 'position');
      gl.enableVertexAttribArray(positionLocation);
      gl.vertexAttribPointer(positionLocation, 2, gl.FLOAT, false, 0, 0);

      var colorBuffer = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, colorBuffer);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(colors), gl.STATIC_DRAW);

      var colorLocation = gl.getAttribLocation(program, 'color');
      gl.enableVertexAttribArray(colorLocation);
      gl.vertexAttribPointer(colorLocation, 4, gl.FLOAT, false, 0, 0);

      gl.viewport(0, 0, 128, 128);
      gl.clearColor(0.06, 0.07, 0.09, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
      gl.drawArrays(gl.TRIANGLES, 0, vertexCount);

      var pixels = new Uint8Array(128 * 128 * 4);
      gl.readPixels(0, 0, 128, 128, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
      return sha256HexBytes(pixels);
    } catch (error) {
      return Promise.resolve('');
    }
  }

  async function collectHighPrecision() {
    var canvasScene1 = renderCanvasScene();
    var canvasScene2 = renderCanvasScene();
    var canvasHash1 = canvasScene1 ? await sha256HexString(canvasScene1) : '';
    var canvasHash2 = canvasScene2 ? await sha256HexString(canvasScene2) : '';

    var audioHash1 = await renderAudioHash();
    var audioHash2 = await renderAudioHash();

    var webglRenderHash = await withTimeout(renderWebglHash(), 2000, '');

    return {
      canvasHash1: canvasHash1,
      canvasHash2: canvasHash2,
      audioHash1: audioHash1,
      audioHash2: audioHash2,
      webglRenderHash: typeof webglRenderHash === 'string' ? webglRenderHash : ''
    };
  }

  /* --------------------------------------------------------------------- */
  /* Anti-FP / tampering detection layer                                   */
  /* --------------------------------------------------------------------- */

  async function collectAntiFp(highPrecision) {
    var isBrave = false;
    try {
      if (navigator.brave && typeof navigator.brave.isBrave === 'function') {
        isBrave = Boolean(await navigator.brave.isBrave());
      }
    } catch (error) {
      isBrave = false;
    }

    var tamperSignals = [];
    var checks = [
      [
        'HTMLCanvasElement.prototype.toDataURL',
        function () { return window.HTMLCanvasElement ? HTMLCanvasElement.prototype.toDataURL : null; }
      ],
      [
        'CanvasRenderingContext2D.prototype.getImageData',
        function () { return window.CanvasRenderingContext2D ? CanvasRenderingContext2D.prototype.getImageData : null; }
      ],
      [
        'AudioBuffer.prototype.getChannelData',
        function () { return window.AudioBuffer ? AudioBuffer.prototype.getChannelData : null; }
      ]
    ];

    for (var i = 0; i < checks.length; i++) {
      var name = checks[i][0];
      try {
        var fn = checks[i][1]();
        if (typeof fn !== 'function') {
          tamperSignals.push(name + ':missing');
          continue;
        }
        var source = Function.prototype.toString.call(fn);
        if (!/\\{\\s*\\[native code\\]\\s*\\}/.test(source)) {
          tamperSignals.push(name + ':non-native');
        }
      } catch (error) {
        tamperSignals.push(name + ':threw');
      }
    }

    var localStorageAvailable = false;
    try {
      window.localStorage.setItem('__verify_probe__', '1');
      var localStorageReadBack = window.localStorage.getItem('__verify_probe__');
      window.localStorage.removeItem('__verify_probe__');
      localStorageAvailable = localStorageReadBack === '1';
    } catch (error) {
      localStorageAvailable = false;
    }

    var indexedDbAvailable = await withTimeout(
      new Promise(function (resolve) {
        try {
          if (!window.indexedDB) {
            resolve(false);
            return;
          }
          var request = window.indexedDB.open('verify_db', 1);
          request.onupgradeneeded = function () {
            var db = request.result;
            if (!db.objectStoreNames.contains('tokens')) {
              db.createObjectStore('tokens');
            }
          };
          request.onerror = function () {
            resolve(false);
          };
          request.onsuccess = function () {
            var db = request.result;
            try {
              var tx = db.transaction('tokens', 'readwrite');
              var store = tx.objectStore('tokens');
              store.put('1', '__verify_probe__');
              var getRequest = store.get('__verify_probe__');
              getRequest.onsuccess = function () {
                var value = getRequest.result;
                try { store.delete('__verify_probe__'); } catch (deleteError) {}
                try { db.close(); } catch (closeError) {}
                resolve(value === '1');
              };
              getRequest.onerror = function () {
                try { db.close(); } catch (closeError) {}
                resolve(false);
              };
              tx.onabort = function () {
                try { db.close(); } catch (closeError) {}
                resolve(false);
              };
            } catch (error) {
              try { db.close(); } catch (closeError) {}
              resolve(false);
            }
          };
        } catch (error) {
          resolve(false);
        }
      }),
      1500,
      false
    );

    var cacheApiAvailable = await withTimeout(
      new Promise(function (resolve) {
        try {
          if (
            typeof window.caches === 'undefined' ||
            !window.caches ||
            typeof window.caches.open !== 'function'
          ) {
            resolve(false);
            return;
          }
          window.caches
            .open('verify-device-cache')
            .then(function (cache) {
              return cache.match('/__verify_probe__');
            })
            .then(function () {
              resolve(true);
            })
            .catch(function () {
              resolve(false);
            });
        } catch (error) {
          resolve(false);
        }
      }),
      1500,
      false
    );

    var storageRestricted = !localStorageAvailable || !indexedDbAvailable || !cacheApiAvailable;

    return {
      isBrave: isBrave,
      canvasFarblingDiff:
        highPrecision.canvasHash1 !== '' &&
        highPrecision.canvasHash2 !== '' &&
        highPrecision.canvasHash1 !== highPrecision.canvasHash2,
      audioFarblingDiff:
        highPrecision.audioHash1 !== '' &&
        highPrecision.audioHash2 !== '' &&
        highPrecision.audioHash1 !== highPrecision.audioHash2,
      prototypeTampered: tamperSignals.length > 0,
      tamperSignals: tamperSignals,
      storageRestricted: storageRestricted,
      localStorageAvailable: localStorageAvailable,
      indexedDbAvailable: indexedDbAvailable,
      cacheApiAvailable: cacheApiAvailable
    };
  }

  /* --------------------------------------------------------------------- */
  /* Turnstile                                                             */
  /* --------------------------------------------------------------------- */

  function initTurnstile() {
    var attempts = 0;
    var timer = window.setInterval(function () {
      attempts += 1;
      if (window.turnstile && typeof window.turnstile.render === 'function') {
        window.clearInterval(timer);
        try {
          var options = {
            sitekey: CONFIG.turnstileSiteKey,
            theme: 'dark',
            language: 'ja',
            callback: function (token) {
              state.turnstileToken = token;
              maybeSubmit();
            },
            'expired-callback': function () {
              state.turnstileToken = null;
            },
            'error-callback': function () {
              state.turnstileToken = null;
              showError('認証チャレンジに失敗しました。ネットワークを確認して再読み込みしてください。');
            }
          };
          if (CONFIG.turnstileMode === 'invisible') {
            options.size = 'invisible';
          }
          state.widgetId = window.turnstile.render(els.turnstile, options);
        } catch (error) {
          showError('認証ウィジェットを初期化できませんでした。ページを再読み込みしてください。');
        }
      } else if (attempts > 100) {
        window.clearInterval(timer);
        showError('認証ウィジェットの読み込みに失敗しました。ネットワークを確認して再読み込みしてください。');
      }
    }, 100);
  }

  /* --------------------------------------------------------------------- */
  /* Submission                                                            */
  /* --------------------------------------------------------------------- */

  function maybeSubmit() {
    if (state.submitted || state.finished) return;
    if (!state.stableHardware || !state.highPrecision || !state.antiFp) return;
    if (!state.turnstileToken) return;
    submitVerification();
  }

  async function submitVerification() {
    state.submitted = true;
    setState('loading', '認証を確認しています…', 'サーバーでリスク評価を実行しています。');

    var payload = {
      sessionId: CONFIG.sessionId,
      turnstileToken: state.turnstileToken,
      persistentTokens: {
        localStorageToken: state.tokens.localStorageToken || null,
        indexedDbToken: state.tokens.indexedDbToken || null,
        cacheApiToken: state.tokens.cacheApiToken || null
      },
      stableHardware: state.stableHardware,
      highPrecision: state.highPrecision,
      antiFp: state.antiFp
    };

    var response;
    try {
      response = await fetch('/api/verify/submit', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
    } catch (error) {
      state.submitted = false;
      showError('サーバーに接続できませんでした。通信環境を確認して再読み込みしてください。');
      return;
    }

    var data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }

    if (!data || typeof data.decision !== 'string') {
      state.submitted = false;
      showError('サーバーから予期しない応答が返されました。時間をおいて再読み込みしてください。');
      return;
    }

    state.finished = true;
    els.turnstile.hidden = true;

    if (typeof data.issuedDeviceToken === 'string' && data.issuedDeviceToken !== '') {
      await persistDeviceToken(data.issuedDeviceToken);
    }

    renderDecision(data);
  }

  function renderDecision(data) {
    var title = typeof data.title === 'string' && data.title ? data.title : '';
    var message = typeof data.message === 'string' ? data.message : '';
    var guidance = typeof data.guidanceMessage === 'string' ? data.guidanceMessage : '';

    if (data.decision === 'approved') {
      setState(
        'approved',
        title || '認証が完了しました',
        message || 'Discord に戻って、付与されたロールを確認してください。'
      );
      return;
    }

    if (data.decision === 'retry_standard_browser') {
      setState(
        'warning',
        title || '標準ブラウザで再認証してください',
        message || 'このブラウザでは認証を完了できません。',
        guidance || '標準ブラウザ（Chrome / Safari 等）またはシールド OFF で再認証してください。'
      );
      return;
    }

    if (data.decision === 'pending_review') {
      setState(
        'pending',
        title || '運営の確認待ちです',
        message || '追加確認が必要です。運営の承認をお待ちください。',
        guidance
      );
      return;
    }

    setState(
      'blocked',
      title || '認証がブロックされました',
      message || 'このアカウントでは認証を完了できません。',
      guidance
    );
  }

  /* --------------------------------------------------------------------- */
  /* Boot                                                                  */
  /* --------------------------------------------------------------------- */

  async function start() {
    setState('loading', '認証を準備しています…', 'デバイス情報を安全に確認しています。');
    initTurnstile();

    try {
      var collected = await Promise.all([
        readLocalStorageToken(),
        withTimeout(readIndexedDbToken(), 1500, null),
        withTimeout(readCacheApiToken(), 1500, null),
        collectStableHardware(),
        collectHighPrecision()
      ]);

      state.tokens.localStorageToken = collected[0];
      state.tokens.indexedDbToken = collected[1];
      state.tokens.cacheApiToken = collected[2];
      state.stableHardware = collected[3];
      state.highPrecision = collected[4];
      state.antiFp = await collectAntiFp(state.highPrecision);

      if (!state.finished) {
        setState('loading', '認証を確認しています…', 'セキュリティチェックを完了しています。');
      }
      maybeSubmit();
    } catch (error) {
      showError('デバイス情報の収集に失敗しました。ページを再読み込みしてください。');
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
</script>
</body>
</html>`;

  return html.replace('__VERIFY_CONFIG_JSON__', () => configJson);
}
