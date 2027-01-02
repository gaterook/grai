/**
 * GRAI shared dual-transport, WebCrypto envelope encryption, theme controller,
 * and ActionInspector Unicode segment renderer.
 *
 * Designed for single-file CSP-strict MCP Apps widgets AND authenticated
 * 127.0.0.1 loopback HTTP pages. Zero external dependencies, zero innerHTML.
 */

export const PROTOCOL_VERSION = '2026-01-26';
export const REQUEST_TIMEOUT_MS = 10_000;
// GRAI gives a connector 30 s for a test and needs a moment to start it.
export const TEST_TIMEOUT_MS = 55_000;
export const POLL_INTERVAL_MS = 5_000;

export const WIDGET_SECRET_ALG = 'ECDH-P256-HKDF-AES256GCM';
export const WIDGET_SECRET_SALT = 'grai-widget-secret-v1';

export const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const isNonEmptyString = (value, max = 4096) =>
  typeof value === 'string' && value.length > 0 && value.length <= max;

const UTF8_ENCODER = new TextEncoder();

export function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  const b64 = typeof btoa === 'function'
    ? btoa(binary)
    : Buffer.from(bytes).toString('base64');
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlDecode(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) {
    throw new Error('Invalid base64url encoding');
  }
  const padded = text.replace(/-/g, '+').replace(/_/g, '/')
    + '='.repeat((4 - (text.length % 4)) % 4);
  if (typeof atob === 'function') {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

function validatePublicJwk(jwk) {
  if (!isRecord(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256'
      || !isNonEmptyString(jwk.x, 128) || !isNonEmptyString(jwk.y, 128)
      || Object.hasOwn(jwk, 'd')) {
    throw new Error('Invalid daemon ephemeral ECDH P-256 public JWK');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/**
 * Encrypt a single secret field value in-browser for Go's
 * `internal/vault.DecryptWidgetEnvelope`.
 *
 * Contract:
 *   - ECDH P-256 ephemeral client keypair -> 32-byte raw shared secret X
 *   - HKDF-SHA256:
 *       salt = UTF-8("grai-widget-secret-v1")
 *       info = UTF-8("ticket:<ticketId>:field:<fieldName>")
 *       output = 256-bit AES-GCM key
 *   - AES-256-GCM:
 *       iv = 12 random bytes
 *       aad = UTF-8("grai-v1:<ticketId>:<fieldName>")
 *       tagLength = 128 bits (16-byte tag appended to ciphertext)
 *   - Envelope:
 *       { alg: "ECDH-P256-HKDF-AES256GCM", epk, iv, ct, ticket, field }
 */
export async function encryptSecretEnvelope({
  plaintext,
  daemonPublicKeyJwk,
  ticketId,
  fieldName,
  cryptoImpl = globalThis.crypto,
}) {
  if (typeof plaintext !== 'string') {
    throw new Error('Secret plaintext must be a string');
  }
  if (!isNonEmptyString(ticketId, 256)) {
    throw new Error('Missing one-time form ticket ID');
  }
  if (!isNonEmptyString(fieldName, 256)) {
    throw new Error('Missing secret field name');
  }
  if (!cryptoImpl?.subtle || typeof cryptoImpl.getRandomValues !== 'function') {
    throw new Error('WebCrypto subtle API is unavailable in this environment');
  }

  const peerJwk = validatePublicJwk(daemonPublicKeyJwk);
  const daemonPublicKey = await cryptoImpl.subtle.importKey(
    'jwk',
    peerJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const clientKeyPair = await cryptoImpl.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );

  const exported = await cryptoImpl.subtle.exportKey('jwk', clientKeyPair.publicKey);
  const epk = {
    kty: 'EC',
    crv: 'P-256',
    x: exported.x,
    y: exported.y,
  };

  const sharedBits = await cryptoImpl.subtle.deriveBits(
    { name: 'ECDH', public: daemonPublicKey },
    clientKeyPair.privateKey,
    256,
  );
  const sharedBytes = new Uint8Array(sharedBits);
  const plaintextBytes = UTF8_ENCODER.encode(plaintext);
  const iv = new Uint8Array(12);
  cryptoImpl.getRandomValues(iv);

  try {
    const hkdfKey = await cryptoImpl.subtle.importKey(
      'raw',
      sharedBytes,
      'HKDF',
      false,
      ['deriveKey'],
    );
    const salt = UTF8_ENCODER.encode(WIDGET_SECRET_SALT);
    const info = UTF8_ENCODER.encode(`ticket:${ticketId}:field:${fieldName}`);
    const aesKey = await cryptoImpl.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    const additionalData = UTF8_ENCODER.encode(`grai-v1:${ticketId}:${fieldName}`);
    const cipherBuf = await cryptoImpl.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData, tagLength: 128 },
      aesKey,
      plaintextBytes,
    );
    return {
      alg: WIDGET_SECRET_ALG,
      epk,
      iv: base64UrlEncode(iv),
      ct: base64UrlEncode(new Uint8Array(cipherBuf)),
      ticket: ticketId,
      field: fieldName,
    };
  } finally {
    sharedBytes.fill(0);
    plaintextBytes.fill(0);
  }
}

export function readBootstrap(doc) {
  const el = doc?.getElementById?.('grai-bootstrap');
  if (!el || typeof el.textContent !== 'string' || !el.textContent.trim()) {
    return null;
  }
  try {
    const parsed = JSON.parse(el.textContent);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Apply GateRook 4-theme attributes (`light` | `dark` x `normal` | `more`).
 * Rejects arbitrary or hostile host-supplied values and never evaluates CSS.
 */
export function applyTheme(doc, context) {
  if (!doc?.documentElement || !isRecord(context)) return;
  const root = doc.documentElement;
  if (context.theme === 'light' || context.theme === 'dark') {
    root.setAttribute('data-theme', context.theme);
  } else if (context.theme === 'system') {
    root.removeAttribute('data-theme');
  }
  if (context.contrast === 'more' || context.highContrast === true) {
    root.setAttribute('data-contrast', 'more');
  } else if (context.contrast === 'normal' || context.highContrast === false) {
    root.setAttribute('data-contrast', 'normal');
  } else if (context.contrast === 'system') {
    root.removeAttribute('data-contrast');
  }
}

export function initTheme(win, initial = null) {
  const doc = win.document;
  const darkQuery = typeof win.matchMedia === 'function' ? win.matchMedia('(prefers-color-scheme: dark)') : null;
  const moreQuery = typeof win.matchMedia === 'function' ? win.matchMedia('(prefers-contrast: more)') : null;
  const state = {
    theme: initial?.theme === 'light' || initial?.theme === 'dark' ? initial.theme : 'system',
    contrast: initial?.contrast === 'more' || initial?.contrast === 'normal' ? initial.contrast : 'system',
  };

  function resolve() {
    return {
      theme: state.theme === 'system' ? (darkQuery?.matches ? 'dark' : 'light') : state.theme,
      contrast: state.contrast === 'system' ? (moreQuery?.matches ? 'more' : 'normal') : state.contrast,
    };
  }

  function apply() {
    const r = resolve();
    applyTheme(doc, { theme: r.theme, contrast: state.contrast === 'system' ? (r.contrast === 'more' ? 'more' : 'system') : r.contrast });
    return r;
  }

  const onMediaChange = () => {
    if (state.theme === 'system' || state.contrast === 'system') apply();
  };
  darkQuery?.addEventListener?.('change', onMediaChange);
  moreQuery?.addEventListener?.('change', onMediaChange);
  apply();

  return {
    get: () => ({ theme: state.theme, contrast: state.contrast, resolved: resolve() }),
    set(next) {
      if (isRecord(next)) {
        if (next.theme === 'light' || next.theme === 'dark' || next.theme === 'system') state.theme = next.theme;
        if (next.contrast === 'normal' || next.contrast === 'more' || next.contrast === 'system') state.contrast = next.contrast;
      }
      return apply();
    },
    destroy() {
      darkQuery?.removeEventListener?.('change', onMediaChange);
      moreQuery?.removeEventListener?.('change', onMediaChange);
    },
  };
}

// A standalone editor keeps its draft when the user refreshes the header.
function mountPageLinks(doc, transport) {
  const get = id => doc.getElementById(id);
  const dark = get('theme-toggle-nav');
  const contrast = get('contrast-toggle-nav');
  const refresh = get('refresh-all-button');
  const badge = get('daemon-status-badge');
  const sync = () => {
    const r = transport.theme.get().resolved;
    dark.setAttribute('aria-pressed', String(r.theme === 'dark'));
    dark.title = r.theme === 'dark' ? 'Light mode' : 'Dark mode';
    contrast.setAttribute('aria-pressed', String(r.contrast === 'more'));
  };
  dark.addEventListener('click', () => {
    transport.theme.set({ theme: transport.theme.get().resolved.theme === 'dark' ? 'light' : 'dark' });
    sync();
  });
  contrast.addEventListener('click', () => {
    transport.theme.set({ contrast: transport.theme.get().resolved.contrast === 'more' ? 'normal' : 'more' });
    sync();
  });
  const update = async () => {
    refresh.disabled = true;
    try {
      const status = await transport.requestHttp('GET', '/api/status');
      get('count-connections').textContent = String(status.connectionCount);
      get('count-approvals').textContent = String(status.pendingApprovals);
      get('count-clients').textContent = String(status.clientCount);
      get('count-activity').textContent = String(status.activityCount);
      const running = status.running !== false;
      badge.textContent = running ? 'Daemon running' : 'Daemon stopped';
      badge.className = 'gw-badge gw-badge--' + (running ? 'success' : 'danger');
    } catch {
      badge.textContent = 'Status unknown';
      badge.className = 'gw-badge gw-badge--neutral';
    } finally {
      refresh.disabled = false;
    }
  };
  refresh.addEventListener('click', update);
  sync();
  void update();
}

/**
 * Dual-transport abstraction:
 *  - `mcp-app`: JSON-RPC 2.0 over `window.parent.postMessage` (protocol 2026-01-26)
 *  - `loopback`: Same-origin authenticated HTTP fetch against ephemeral 127.0.0.1 server
 */
export function createTransport(win, options = {}) {
  const doc = win.document;
  const bootstrap = options.bootstrap ?? readBootstrap(doc);
  const mode = options.mode
    ?? (bootstrap?.mode === 'loopback' || (bootstrap && win.parent === win) ? 'loopback' : 'mcp-app');
  const appInfo = options.appInfo ?? { name: 'GRAI', version: '0.7.7' };
  const displayModes = options.displayModes ?? ['inline'];
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;

  // Keep browser preferences on this local origin. A hosted widget follows its host.
  let appearance = null;
  if (mode === 'loopback') {
    try { appearance = JSON.parse(win.localStorage?.getItem('grai.appearance') || 'null'); } catch { /* Storage blocked. */ }
  }
  const themeController = initTheme(win, { ...appearance, ...bootstrap });
  let destroyed = false;

  if (mode === 'loopback') {
    let ticket = typeof bootstrap?.ticket === 'string' ? bootstrap.ticket : '';
    const csrfToken = typeof bootstrap?.csrfToken === 'string' ? bootstrap.csrfToken : '';
    const apiBase = typeof bootstrap?.apiBase === 'string' ? bootstrap.apiBase.replace(/\/+$/, '') : '';
    let ephemeralPublicKey = isRecord(bootstrap?.ephemeralPublicKey) ? bootstrap.ephemeralPublicKey : null;
    const controllers = new Set();

    // GRAI's sign-in page keeps the session's CSRF token in this origin's storage, which
    // is bound to GRAI's port; pages never carry it. Read it at each request, so a sign-in
    // in another tab applies here too.
    const storedCsrfToken = () => {
      for (const area of ['localStorage', 'sessionStorage']) {
        try {
          const value = win[area]?.getItem('grai.csrf');
          if (typeof value === 'string' && value) return value;
        } catch {
          // Storage is unavailable in this browser context.
        }
      }
      return '';
    };

    const sanitizePath = path => {
      if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || path.includes('://')) {
        throw new Error('Loopback API path must be a same-origin relative path');
      }
      return `${apiBase}${path}`;
    };

    const requestHttp = async (method, path, body, extraHeaders = {}, reqTimeoutMs = timeoutMs) => {
      if (destroyed) throw new Error('The page has closed.');
      const url = sanitizePath(path);
      const headers = { Accept: 'application/json', ...extraHeaders };
      const csrf = csrfToken || storedCsrfToken();
      if (csrf) headers['X-GRAI-CSRF'] = csrf;
      if (ticket) headers['X-GRAI-Ticket'] = ticket;
      const init = { method, credentials: 'same-origin', headers };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const AbortCtrl = win.AbortController ?? globalThis.AbortController;
      const controller = typeof AbortCtrl === 'function' ? new AbortCtrl() : null;
      if (controller) {
        init.signal = controller.signal;
        controllers.add(controller);
      }
      const effectiveTimeout = Number.isFinite(reqTimeoutMs) && reqTimeoutMs > 0 ? reqTimeoutMs : timeoutMs;
      const timer = win.setTimeout(() => controller?.abort(), effectiveTimeout);
      try {
        const fetchFn = win.fetch ?? globalThis.fetch;
        if (typeof fetchFn !== 'function') throw new Error('HTTP transport is unavailable.');
        const response = await fetchFn(url, init);
        const text = await response.text();
        let data = null;
        if (text) {
          try { data = JSON.parse(text); } catch { data = { message: text }; }
        }
        if (isRecord(data)) {
          if (typeof data.nextTicket === 'string' && data.nextTicket) ticket = data.nextTicket;
          if (isRecord(data.ephemeralPublicKey)) ephemeralPublicKey = data.ephemeralPublicKey;
        }
        if (!response.ok) {
          const message = (isRecord(data) && (data.detail || data.error || data.message))
            || `Request failed (${response.status}).`;
          const failure = new Error(String(message));
          failure.status = response.status;
          throw failure;
        }
        return data;
      } catch (err) {
        if (err?.name === 'AbortError') {
          throw new Error('GRAI daemon did not respond in time.');
        }
        throw err;
      } finally {
        win.clearTimeout(timer);
        if (controller) controllers.delete(controller);
      }
    };

    const transport = {
      mode: 'loopback',
      isReady: () => !destroyed,
      hasServerTools: () => !destroyed,
      getBootstrap: () => bootstrap,
      getTicket: () => ticket,
      setTicket(next) { if (typeof next === 'string') ticket = next; },
      getEphemeralPublicKey: () => ephemeralPublicKey,
      setEphemeralPublicKey(jwk) { ephemeralPublicKey = isRecord(jwk) ? jwk : null; },
      theme: {
        ...themeController,
        set(next) {
          const result = themeController.set(next);
          const { theme, contrast } = themeController.get();
          try { win.localStorage?.setItem('grai.appearance', JSON.stringify({ theme, contrast })); } catch { /* Session only. */ }
          return result;
        },
      },
      requestHttp,
      callTool() {
        return Promise.reject(new Error('MCP Apps tool bridge is not active in loopback mode.'));
      },
      observeSize() {},
      reportSize() {},
      destroy() {
        if (destroyed) return;
        destroyed = true;
        for (const c of controllers) c.abort();
        controllers.clear();
        themeController.destroy();
      },
    };

    Promise.resolve().then(() => {
      if (destroyed) return;
      if (doc.getElementById('page-links')) mountPageLinks(doc, transport);
      options.onReady?.({ mode: 'loopback', serverTools: true, bootstrap });
      if (bootstrap?.initialData !== undefined) {
        options.onInitialData?.(bootstrap.initialData);
      }
    });
    return transport;
  }

  // ── MCP Apps JSON-RPC 2.0 over postMessage transport ──
  const parent = win.parent;
  const pending = new Map();
  let sequence = 0;
  let origin;
  let ready = false;
  let serverTools = false;
  let resizeTimer;
  let lastSize = '';
  let observer;
  let ticket = '';
  let ephemeralPublicKey = null;

  const send = message => {
    if (!destroyed && parent && typeof parent.postMessage === 'function') {
      parent.postMessage(message, origin && origin !== 'null' ? origin : '*');
    }
  };
  const notify = (method, params = {}) => send({ jsonrpc: '2.0', method, params });

  const rpcRequest = (method, params, initializing = false, reqTimeoutMs = timeoutMs) => new Promise((resolve, reject) => {
    if (destroyed || (!ready && !initializing)) {
      reject(new Error('The chat connection is unavailable. Reopen the card or use GRAI.'));
      return;
    }
    const effectiveTimeout = Number.isFinite(reqTimeoutMs) && reqTimeoutMs > 0 ? reqTimeoutMs : timeoutMs;
    const id = ++sequence;
    const timer = win.setTimeout(() => {
      pending.delete(id);
      reject(new Error('The chat host did not respond in time. Refresh or try again.'));
    }, effectiveTimeout);
    pending.set(id, { resolve, reject, timer, initializing });
    send({ jsonrpc: '2.0', id, method, params });
  });

  const onMessage = event => {
    if (destroyed || event.source !== parent || (origin !== undefined && event.origin !== origin)) return;
    const message = event.data;
    if (!isRecord(message) || message.jsonrpc !== '2.0') return;

    if (Object.hasOwn(message, 'id') && !Object.hasOwn(message, 'method')) {
      const call = pending.get(message.id);
      if (!call || (!Object.hasOwn(message, 'result') && !Object.hasOwn(message, 'error'))) return;
      if (call.initializing) {
        if (message.result?.protocolVersion !== PROTOCOL_VERSION || !isRecord(message.result?.hostCapabilities)) {
          return;
        }
        origin = event.origin;
      }
      pending.delete(message.id);
      win.clearTimeout(call.timer);
      if (message.error) {
        call.reject(new Error('The chat host could not complete this action. Refresh or try again.'));
      } else {
        call.resolve(message.result);
      }
      return;
    }

    if (!ready || typeof message.method !== 'string') return;

    if (Object.hasOwn(message, 'id')) {
      if (typeof message.id !== 'string' && !Number.isSafeInteger(message.id)) return;
      if (message.method === 'ping' || message.method === 'ui/resource-teardown') {
        send({ jsonrpc: '2.0', id: message.id, result: {} });
        if (message.method === 'ui/resource-teardown') destroy();
      } else {
        send({ jsonrpc: '2.0', id: message.id, error: { code: -32601, message: 'Method not found' } });
      }
      return;
    }

    if (message.method === 'ui/notifications/host-context-changed') {
      if (isRecord(message.params)) {
        applyTheme(doc, message.params);
        options.onHostContextChanged?.(message.params);
      }
    } else if (message.method === 'ui/notifications/tool-input') {
      options.onToolInput?.(message.params);
    } else if (message.method === 'ui/notifications/tool-result') {
      options.onToolResult?.(message.params);
    } else if (message.method === 'ui/notifications/tool-cancelled') {
      options.onToolCancelled?.(message.params);
    }
  };

  let observedElement = null;

  function emitSizeNow(element) {
    const target = element || observedElement;
    if (!target || destroyed || !ready) return;
    const rect = typeof target.getBoundingClientRect === 'function'
      ? target.getBoundingClientRect()
      : { width: 0, height: 0 };
    const width = Math.ceil(Math.max(rect.width || 0, target.scrollWidth || 0));
    const height = Math.ceil(Math.max(rect.height || 0, target.scrollHeight || 0));
    if (width <= 0 && height <= 0) return;
    const key = `${width}:${height}`;
    if (key !== lastSize) {
      lastSize = key;
      notify('ui/notifications/size-changed', { width, height });
    }
  }

  function reportSize(element) {
    if (element) observedElement = element;
    win.clearTimeout(resizeTimer);
    resizeTimer = undefined;
    emitSizeNow(element);
  }

  function observeSize(element) {
    if (!element) return;
    observedElement = element;
    reportSize(element);
    if (typeof win.ResizeObserver !== 'function') return;
    observer?.disconnect();
    observer = new win.ResizeObserver(() => {
      win.clearTimeout(resizeTimer);
      resizeTimer = win.setTimeout(() => emitSizeNow(element), 50);
    });
    observer.observe(element);
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    win.clearTimeout(resizeTimer);
    observer?.disconnect();
    for (const call of pending.values()) {
      win.clearTimeout(call.timer);
      call.reject(new Error('The widget was closed.'));
    }
    pending.clear();
    win.removeEventListener('message', onMessage);
    win.removeEventListener('pagehide', destroy);
    themeController.destroy();
    options.onDestroy?.();
  }

  win.addEventListener('message', onMessage);
  win.addEventListener('pagehide', destroy);

  void rpcRequest('ui/initialize', {
    appInfo,
    appCapabilities: { availableDisplayModes: displayModes },
    protocolVersion: PROTOCOL_VERSION,
  }, true).then(result => {
    if (destroyed) return;
    ready = true;
    serverTools = isRecord(result.hostCapabilities.serverTools) || result.hostCapabilities.serverTools === true;
    if (isRecord(result.hostContext)) applyTheme(doc, result.hostContext);
    notify('ui/notifications/initialized');
    options.onReady?.({ mode: 'mcp-app', serverTools, hostContext: result.hostContext });
  }).catch(failure => {
    if (destroyed) return;
    options.onError?.(failure);
  });

  return {
    mode: 'mcp-app',
    isReady: () => ready && !destroyed,
    hasServerTools: () => ready && serverTools && !destroyed,
    getBootstrap: () => bootstrap,
    getTicket: () => ticket,
    setTicket(next) { if (typeof next === 'string') ticket = next; },
    getEphemeralPublicKey: () => ephemeralPublicKey,
    setEphemeralPublicKey(jwk) { ephemeralPublicKey = isRecord(jwk) ? jwk : null; },
    theme: themeController,
    notify,
    callTool: (name, args = {}, reqTimeoutMs = timeoutMs) => rpcRequest('tools/call', { name, arguments: args }, false, reqTimeoutMs),
    requestHttp() {
      return Promise.reject(new Error('Loopback HTTP is disabled in MCP Apps widget mode.'));
    },
    observeSize,
    reportSize,
    destroy,
  };
}

// ── ActionInspector Unicode Inspection & Safe DOM Rendering ──

const INVISIBLE_NAMES = {
  0x0009: 'tab',
  0x000d: 'carriage return',
  0x0020: 'trailing space',
  0x00a0: 'no-break space',
  0x00ad: 'soft hyphen',
  0x034f: 'combining grapheme joiner',
  0x061c: 'Arabic letter mark',
  0x115f: 'Hangul choseong filler',
  0x1160: 'Hangul jungseong filler',
  0x1680: 'Ogham space mark',
  0x180e: 'Mongolian vowel separator',
  0x2000: 'en quad',
  0x2001: 'em quad',
  0x2002: 'en space',
  0x2003: 'em space',
  0x2004: 'three-per-em space',
  0x2005: 'four-per-em space',
  0x2006: 'six-per-em space',
  0x2007: 'figure space',
  0x2008: 'punctuation space',
  0x2009: 'thin space',
  0x200a: 'hair space',
  0x200b: 'zero width space',
  0x200c: 'zero width non-joiner',
  0x200d: 'zero width joiner',
  0x200e: 'left-to-right mark',
  0x200f: 'right-to-left mark',
  0x2028: 'line separator',
  0x2029: 'paragraph separator',
  0x202a: 'left-to-right embedding',
  0x202b: 'right-to-left embedding',
  0x202c: 'pop directional formatting',
  0x202d: 'left-to-right override',
  0x202e: 'right-to-left override',
  0x202f: 'narrow no-break space',
  0x205f: 'medium mathematical space',
  0x2060: 'word joiner',
  0x2061: 'function application',
  0x2062: 'invisible times',
  0x2063: 'invisible separator',
  0x2064: 'invisible plus',
  0x2066: 'left-to-right isolate',
  0x2067: 'right-to-left isolate',
  0x2068: 'first strong isolate',
  0x2069: 'pop directional isolate',
  0x2800: 'braille pattern blank',
  0x3000: 'ideographic space',
  0x3164: 'Hangul filler',
  0xfeff: 'zero width no-break space',
  0xffa0: 'halfwidth Hangul filler',
  0xe0001: 'language tag',
  0xe007f: 'cancel tag',
};

const CONFUSABLE_SCRIPTS = [
  [0x0370, 0x03ff, 'Greek'],
  [0x0400, 0x04ff, 'Cyrillic'],
  [0x0500, 0x052f, 'Cyrillic'],
  [0x0530, 0x058f, 'Armenian'],
  [0xff00, 0xffef, 'Fullwidth'],
];

const LATIN_LOOKALIKE = {
  0x0430: 'a', 0x0435: 'ie', 0x043e: 'o', 0x0440: 'er', 0x0441: 'es', 0x0443: 'u', 0x0445: 'ha', 0x0456: 'i',
  0x0410: 'A', 0x0412: 'VE', 0x0415: 'IE', 0x041a: 'KA', 0x041c: 'EM', 0x041d: 'EN', 0x041e: 'O', 0x0420: 'ER',
  0x0421: 'ES', 0x0422: 'TE', 0x0425: 'HA', 0x03bf: 'omicron', 0x039f: 'OMICRON', 0x03b1: 'alpha', 0x0391: 'ALPHA',
};

const INVISIBLE_CATEGORY = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cn}\p{Co}\p{Cs}]/u;
const SPACE_SEPARATOR = /\p{Zs}/u;
const LETTER = /\p{L}/u;
const LETTER_OR_DIGIT = /[\p{L}\p{Nd}]/u;
const MARK = /\p{M}/u;
const OTHER_SYMBOL = /\p{So}/u;

export function writtenEscape(text) {
  if (typeof text !== 'string') return null;
  const pair = /^\\u([Dd][89ABab][0-9A-Fa-f]{2})\\u([Dd][C-Fc-f][0-9A-Fa-f]{2})$/.exec(text);
  if (pair) {
    return (parseInt(pair[1], 16) - 0xd800) * 0x400 + (parseInt(pair[2], 16) - 0xdc00) + 0x10000;
  }
  const one = /^\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|x([0-9A-Fa-f]{2}))$/.exec(text);
  if (!one) return null;
  const cp = parseInt(one[1] ?? one[2] ?? one[3], 16);
  return cp <= 0x10ffff ? cp : null;
}

function invisibleName(cp) {
  if (Object.hasOwn(INVISIBLE_NAMES, cp)) return INVISIBLE_NAMES[cp];
  if (cp >= 0xe0020 && cp <= 0xe007e) {
    return `tag character ${cp === 0xe0020 ? 'space' : String.fromCodePoint(cp - 0xe0000)}`;
  }
  if (cp >= 0xfe00 && cp <= 0xfe0f) return `variation selector-${cp - 0xfe00 + 1}`;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return `variation selector-${cp - 0xe0100 + 17}`;
  const ch = String.fromCodePoint(cp);
  if (/\p{Cc}/u.test(ch)) return 'control character';
  if (/\p{Zs}/u.test(ch)) return 'space';
  if (/\p{Cf}/u.test(ch)) return 'format character';
  if (MARK.test(ch)) return 'combining mark';
  if (/\p{Co}/u.test(ch)) return 'private-use character';
  if (/\p{Cs}/u.test(ch)) return 'unpaired surrogate';
  if (/\p{Cn}/u.test(ch)) return 'unassigned code point';
  return 'invisible character';
}

export function invisibleTitle(escape) {
  const written = writtenEscape(escape);
  if (written !== null) {
    return `U+${written.toString(16).toUpperCase().padStart(4, '0')} ${invisibleName(written)}`;
  }
  const m = /U\+([0-9A-Fa-f]{4,6})/.exec(String(escape));
  if (!m) return String(escape);
  const cp = parseInt(m[1], 16);
  return `U+${m[1].toUpperCase()} ${invisibleName(cp)}`;
}

export function confusableTitle(ch) {
  const written = writtenEscape(ch);
  const actual = written !== null ? String.fromCodePoint(written) : String(ch);
  const cp = actual.codePointAt(0) ?? 0;
  const hex = cp.toString(16).toUpperCase().padStart(4, '0');
  const script = CONFUSABLE_SCRIPTS.find(([from, to]) => cp >= from && cp <= to)?.[2] ?? 'Non-ASCII';
  const lower = actual.toLowerCase() === actual && actual.toUpperCase() !== actual;
  const latin = Object.hasOwn(LATIN_LOOKALIKE, cp) ? LATIN_LOOKALIKE[cp] : '';
  return `U+${hex} ${script} ${lower ? 'small' : 'capital'} letter${latin ? ` ${latin}` : ''}`.trim();
}

function defaultIgnorable(cp) {
  return (
    cp === 0x00ad || cp === 0x034f || cp === 0x061c
    || (cp >= 0x115f && cp <= 0x1160)
    || (cp >= 0x17b4 && cp <= 0x17b5)
    || (cp >= 0x180b && cp <= 0x180f)
    || (cp >= 0x200b && cp <= 0x200f)
    || (cp >= 0x202a && cp <= 0x202e)
    || (cp >= 0x2060 && cp <= 0x206f)
    || cp === 0x3164
    || (cp >= 0xfe00 && cp <= 0xfe0f)
    || cp === 0xfeff || cp === 0xffa0
    || (cp >= 0xfff0 && cp <= 0xfff8)
    || (cp >= 0x1bca0 && cp <= 0x1bca3)
    || (cp >= 0x1d173 && cp <= 0x1d17a)
    || (cp >= 0xe0000 && cp <= 0xe0fff)
  );
}

function isHidden(cp, base) {
  if (cp === 0x0a) return false;
  if (cp === 0xfe0e || cp === 0xfe0f) return base < 0 || !OTHER_SYMBOL.test(String.fromCodePoint(base));
  const ch = String.fromCodePoint(cp);
  const inv = INVISIBLE_CATEGORY.test(ch) || (SPACE_SEPARATOR.test(ch) && cp !== 0x20)
    || defaultIgnorable(cp) || cp === 0x2800;
  return inv || (MARK.test(ch) && (base < 0 || !LETTER_OR_DIGIT.test(String.fromCodePoint(base))));
}

function escapeOf(cp) {
  return `\u2039U+${cp.toString(16).toUpperCase().padStart(4, '0')}\u203a`;
}

export function inspectPlainText(text) {
  if (typeof text !== 'string' || !text.length) return [];
  const out = [];
  let run = 0;
  const flush = end => { if (end > run) out.push({ t: 'text', v: text.slice(run, end) }); };
  let base = -1;
  let i = 0;
  while (i < text.length) {
    const cp = text.codePointAt(i) ?? 0;
    const next = i + (cp > 0xffff ? 2 : 1);
    if (cp > 0x20 && cp < 0x7f) {
      base = cp;
      i = next;
      continue;
    }
    if (cp === 0x20) {
      let end = i;
      while (end < text.length && text.charCodeAt(end) === 0x20) end++;
      const after = end < text.length ? text.charCodeAt(end) : null;
      if (after === null || after === 0x0a || after === 0x0d) {
        flush(i);
        for (let k = i; k < end; k++) out.push({ t: 'invisible', v: escapeOf(cp) });
        run = end;
      }
      base = cp;
      i = end;
      continue;
    }
    const lineBreak = cp === 0x0a || (cp === 0x0d && text.charCodeAt(next) === 0x0a);
    if (!lineBreak && isHidden(cp, base)) {
      flush(i);
      out.push({ t: 'invisible', v: escapeOf(cp) });
      run = next;
    } else if (!lineBreak && cp > 0x7f && LETTER.test(String.fromCodePoint(cp))) {
      flush(i);
      out.push({ t: 'confusable', v: text.slice(i, next) });
      run = next;
    }
    if (!MARK.test(String.fromCodePoint(cp))) base = cp;
    i = next;
  }
  flush(text.length);
  return out;
}

// Blank space long enough to push part of an action out of view: three or more blank
// lines, or 64 spaces or tabs in a row. GRAI counts the same runs (blankRunPattern).
const BLANK_RUN_RE = /(?:[ \t\r]*\n){4,}|[ \t]{64,}/g;

function blankRunLabel(run) {
  const lines = (run.match(/\n/g) || []).length;
  if (lines > 0) return `\u2039${lines - 1} blank lines\u203a`;
  return `\u2039${run.length} ${run.includes('\t') ? 'blank characters' : 'spaces'}\u203a`;
}

// Text with each long blank run replaced by a marker, so nothing hides below or beside it.
function pushTextWithBlankRuns(doc, nodes, text) {
  let runs = 0;
  let last = 0;
  for (const match of text.matchAll(BLANK_RUN_RE)) {
    if (match.index > last) nodes.push(doc.createTextNode(text.slice(last, match.index)));
    const vertical = match[0].includes('\n');
    if (vertical) nodes.push(doc.createTextNode('\n'));
    const span = doc.createElement('span');
    span.className = 'gw-tok-invisible';
    span.setAttribute('title', 'Blank space that could push the rest of the action out of view');
    span.textContent = blankRunLabel(match[0]);
    nodes.push(span);
    if (vertical) nodes.push(doc.createTextNode('\n'));
    runs++;
    last = match.index + match[0].length;
  }
  if (last < text.length) nodes.push(doc.createTextNode(text.slice(last)));
  return runs;
}

/**
 * Safely render `ActionInspector` segments (or plain text inspected client-side)
 * into `container` using DOM nodes only (zero innerHTML). Long runs of blank space are
 * shown as markers such as ‹80 blank lines›.
 */
export function renderInspectedText(doc, container, text, segments = null) {
  const list = Array.isArray(segments) && segments.length > 0
    ? segments
    : inspectPlainText(typeof text === 'string' ? text : '');
  const nodes = [];
  let hiddenChars = 0;
  let confusables = 0;
  let blankRuns = 0;
  for (const seg of list) {
    if (!isRecord(seg) || typeof seg.v !== 'string') continue;
    if (seg.t === 'invisible') {
      hiddenChars++;
      const span = doc.createElement('span');
      span.className = 'gw-tok-invisible';
      span.setAttribute('title', invisibleTitle(seg.v));
      span.textContent = seg.v;
      nodes.push(span);
    } else if (seg.t === 'confusable') {
      confusables++;
      const span = doc.createElement('span');
      span.className = 'gw-tok-confusable';
      span.setAttribute('title', confusableTitle(seg.v));
      span.textContent = seg.v;
      nodes.push(span);
    } else {
      blankRuns += pushTextWithBlankRuns(doc, nodes, seg.v);
    }
  }
  if (typeof container.replaceChildren === 'function') {
    container.replaceChildren(...nodes);
  } else {
    container.textContent = '';
    for (const n of nodes) container.appendChild(n);
  }
  return { hiddenChars, confusables, blankRuns };
}

export function inspectionWarning(hiddenChars, confusables, blankRuns = 0) {
  const parts = [];
  if (hiddenChars > 0) parts.push(`${hiddenChars} hidden character${hiddenChars === 1 ? '' : 's'}`);
  if (confusables > 0) {
    parts.push(`${confusables} letter${confusables === 1 ? ' that looks like another' : 's that look like others'}`);
  }
  if (blankRuns > 0) parts.push(`${blankRuns} long run${blankRuns === 1 ? '' : 's'} of blank space`);
  if (!parts.length) return '';
  const list = parts.length > 2 ? `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}` : parts.join(' and ');
  return `Contains ${list}. They are shown as codes and highlighted: check the exact action before approving.`;
}

// What the person needs to know about an approval's text before deciding, or ''.
// `loopback` is GRAI's own page, where the person approves.
export function requestTextNotice(request, loopback) {
  if (!request) return '';
  if (request.reviewable === false) {
    return 'This request is too long to review in full, so it cannot be approved. Decline it and ask for a smaller one.';
  }
  if (!request.truncated && request.shownInFull !== false) return '';
  const what = request.truncated
    ? 'Only the beginning is shown here.'
    : 'Parts that look like secrets are masked here.';
  return loopback
    ? `${what} Open the request to see all of it before approving.`
    : `${what} Approve in GRAI shows all of it.`;
}

export function maskedNotice(masked) {
  if (!Number.isInteger(masked) || masked <= 0) return '';
  return `${masked} part${masked === 1 ? ' is a secret' : 's are secrets'} GRAI holds, shown as \u2039masked\u203a.`;
}

export function formatCountdown(milliseconds) {
  if (!Number.isFinite(milliseconds) || milliseconds <= 0) return '0:00';
  const seconds = Math.ceil(milliseconds / 1000);
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
}

const SAFE_INTEGRATION_URL_RE = /^\/assets\/integrations\/[a-z0-9._-]+\.(?:svg|png)$/i;
const SAFE_DATA_IMG_URI_RE = /^data:image\/(?:svg\+xml|png);base64,[A-Za-z0-9+/=]+$/;

export const TYPE_ICON_FILES = Object.freeze({
  postgres: 'postgresql.svg',
  postgresql: 'postgresql.svg',
  mysql: 'mysql.svg',
  sqlite: 'sqlite.svg',
  oracle: 'oracle.svg',
  sqlserver: 'sqlserver.svg',
  mssql: 'sqlserver.svg',
  clickhouse: 'clickhouse.svg',
  duckdb: 'duckdb.svg',
  h2: 'database.svg',
  msaccess: 'database.svg',
  athena: 'athena.svg',
  bigquery: 'bigquery.svg',
  databricks: 'databricks.svg',
  redshift: 'redshift.svg',
  snowflake: 'snowflake.svg',
  spanner: 'spanner.svg',
  trino: 'trino.svg',
  mongodb: 'mongodb.svg',
  mongo: 'mongodb.svg',
  redis: 'redis.svg',
  cassandra: 'cassandra.svg',
  neo4j: 'neo4j.svg',
  cosmosdb: 'cosmosdb.svg',
  dynamodb: 'dynamodb.svg',
  firestore: 'firestore.svg',
  'firebase-rtdb': 'firebase-realtime-database.svg',
  influxdb: 'influxdb.svg',
  prometheus: 'prometheus.svg',
  alertmanager: 'prometheus.svg',
  opensearch: 'opensearch.svg',
  elasticsearch: 'elasticsearch.svg',
  pinecone: 'pinecone.svg',
  qdrant: 'qdrant.svg',
  milvus: 'milvus.svg',
  weaviate: 'weaviate.svg',
  chroma: 'chroma.svg',
  algolia: 'algolia.svg',
  meilisearch: 'meilisearch.svg',
  typesense: 'typesense.png',
  'azure-ai-search': 'azure-ai-search.svg',
  aws: 'aws.svg',
  gcp: 'google-cloud.png',
  azure: 'azure.svg',
  cloudflare: 'cloudflare.png',
  s3: 's3.svg',
  kubernetes: 'kubernetes.svg',
  k8s: 'kubernetes.svg',
  logs: 'logs.svg',
  'gcp-logging': 'cloud-logging.svg',
  loki: 'loki.svg',
  cloudwatch: 'cloudwatch.svg',
  'azure-monitor': 'azure-monitor.svg',
  'ssh-logs': 'logs.svg',
  ssh: 'ssh.svg',
  http: 'http.svg',
  'mcp-server': 'mcp.svg',
});

export function fallbackIconUrlForType(type, mark = '') {
  const m = typeof mark === 'string' ? mark.trim().toLowerCase() : '';
  if (m && /^[a-z0-9._-]+\.(?:svg|png)$/i.test(m)) {
    return `/assets/integrations/${m}`;
  }
  const t = typeof type === 'string' ? type.trim().toLowerCase() : '';
  const file = TYPE_ICON_FILES[t];
  return file ? `/assets/integrations/${file}` : null;
}

export function safeIconSrc(value) {
  if (typeof value !== 'string' || !value.length || value.length > 512_000) return null;
  if (SAFE_INTEGRATION_URL_RE.test(value) || SAFE_DATA_IMG_URI_RE.test(value)) return value;
  return null;
}

export function pickIconSrc(mode, iconUrl, iconDataUri) {
  const safeUrl = safeIconSrc(iconUrl);
  const safeData = safeIconSrc(iconDataUri);
  return mode === 'loopback' ? (safeUrl || safeData) : (safeData || safeUrl);
}

const CLIENT_APPS = {
  gaterook: ['GateRook', 'logo-mark.svg'],
  codex: ['Codex', 'codex.png'],
  'claude-desktop': ['Claude Desktop', 'claude-desktop.png'],
  'claude-code': ['Claude Code', 'claude-desktop.png'],
  antigravity: ['Antigravity', 'antigravity.png'],
  // Cursor calls itself Grok Build now. Its command, its files and its icon are the same.
  cursor: ['Grok Build', 'cursor.png'],
  'grok-build': ['Grok Build', 'cursor.png'],
};

/** The name of an AI app and its logo, for the names that GRAI gives when it connects one. */
export function clientApp(name) {
  const id = String(name ?? '').trim().toLowerCase().replace(/ /g, '-');
  if (!Object.hasOwn(CLIENT_APPS, id)) return null;
  const [title, file] = CLIENT_APPS[id];
  return { title, iconUrl: '/assets/integrations/' + file };
}

export function createLogoBadge(doc, src, sizeClass = '') {
  const safe = safeIconSrc(src);
  if (!safe) return null;
  const wrap = doc.createElement('span');
  wrap.className = sizeClass ? `grai-logo-badge ${sizeClass}` : 'grai-logo-badge';
  wrap.setAttribute('aria-hidden', 'true');
  const img = doc.createElement('img');
  img.setAttribute('src', safe);
  img.setAttribute('alt', '');
  img.setAttribute('decoding', 'async');
  wrap.appendChild(img);
  return wrap;
}
