import {
  createLogoBadge,
  createTransport,
  fallbackIconUrlForType,
  isNonEmptyString,
  isRecord,
  pickIconSrc,
} from './transport.js';
import {
  applyEnvDefaultsToMap,
  appendPathInput,
  renderSshFields,
  revealSshErrors,
  clearMysqlConflict,
  compileFormSchemaFields,
  createDatabasePicker,
  createFileBrowser,
  createProjectPicker,
  createSuggestionController,
  getDiscoveryOwnedPointers,
  parseConnectionString,
  connectionUrlPlaceholder,
  supportsConnectionUrlPaste,
  pointerOfPath,
  validateConnectionName,
  validateSchemaFields,
} from './form-helpers.js';

const EDIT_OPTIONAL_HOST_SECTIONS = new Set(['sshTunnel', 'jump']);
const EDIT_TEST_TIMEOUT_MS = 25_000;
const EDIT_HEALTH_TIMEOUT_MS = 20_000;

const MODE_META = Object.freeze({
  OFF: { label: 'Off', cls: 'gw-mode--off' },
  READ_ONLY: { label: 'Read only', cls: 'gw-mode--read' },
  APPROVAL: { label: 'Approval', cls: 'gw-mode--approval' },
  BYPASS: { label: 'Bypass', cls: 'gw-mode--bypass' },
});

const editPointerOf = pointerOfPath;

function editClearNode(node) {
  if (!node) return;
  if (typeof node.replaceChildren === 'function') node.replaceChildren();
  else node.textContent = '';
}

function editSetByPath(obj, path, value) {
  let cur = obj;
  for (let i = 0; i < path.length - 1; i++) {
    const k = path[i];
    if (!isRecord(cur[k])) cur[k] = {};
    cur = cur[k];
  }
  cur[path[path.length - 1]] = value;
}

function editDeepMerge(target, patch) {
  const out = isRecord(target) ? { ...target } : {};
  if (!isRecord(patch)) return out;
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) {
      delete out[k];
    } else if (isRecord(v)) {
      out[k] = editDeepMerge(isRecord(out[k]) ? out[k] : {}, v);
    } else if (Array.isArray(v)) {
      out[k] = [...v];
    } else {
      out[k] = v;
    }
  }
  return out;
}

function editFlattenConfigToMap(valuesMap, obj, prefix = []) {
  if (!isRecord(obj)) return;
  for (const [k, v] of Object.entries(obj)) {
    const nextPath = [...prefix, k];
    if (isRecord(v)) {
      editFlattenConfigToMap(valuesMap, v, nextPath);
    } else {
      valuesMap.set(editPointerOf(nextPath), Array.isArray(v) ? [...v] : v);
    }
  }
}

function editIsEmptyVal(val) {
  if (val === undefined || val === null || val === '') return true;
  if (Array.isArray(val) && val.length === 0) return true;
  return false;
}

function editFallbackSchema(type) {
  const t = String(type || '').toLowerCase();
  const sql = (port, user) => ({
    type: 'object',
    properties: {
      connection: {
        type: 'object',
        title: 'Connection',
        required: ['host', 'port', 'database'],
        properties: {
          host: { type: 'string', title: 'Host', default: '127.0.0.1' },
          port: { type: 'integer', title: 'Port', default: port },
          database: { type: 'string', title: 'Database' },
          sslMode: { type: 'string', title: 'TLS mode', enum: ['disable', 'require', 'verify-ca', 'verify-full'], default: 'require' },
        },
      },
      credentials: {
        type: 'object',
        title: 'Credentials',
        properties: {
          user: { type: 'string', title: 'Username', default: user },
          password: { type: 'string', title: 'Password', format: 'password', 'x-secret': true },
        },
      },
    },
  });
  if (t === 'postgres') return sql(5432, 'postgres');
  if (t === 'mysql') return sql(3306, 'root');
  if (t === 'sqlserver') return sql(1433, 'sa');
  if (t === 'oracle') return sql(1521, 'system');
  if (t === 'sqlite' || t === 'duckdb' || t === 'h2' || t === 'msaccess') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'Database file',
          required: ['file'],
          properties: {
            file: { type: 'string', title: 'Database file path' },
            readOnly: { type: 'boolean', title: 'Open read-only', default: false },
          },
        },
      },
    };
  }
  if (t === 'redis') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'Connection',
          required: ['host', 'port'],
          properties: {
            host: { type: 'string', title: 'Host', default: '127.0.0.1' },
            port: { type: 'integer', title: 'Port', default: 6379 },
            db: { type: 'integer', title: 'Database index', default: 0 },
            tls: { type: 'boolean', title: 'Use TLS', default: false },
          },
        },
        credentials: {
          type: 'object',
          title: 'Credentials',
          properties: {
            user: { type: 'string', title: 'ACL Username' },
            password: { type: 'string', title: 'Password / AUTH token', format: 'password', 'x-secret': true },
          },
        },
      },
    };
  }
  if (t === 'mongodb') {
    return {
      type: 'object',
      properties: {
        connection: {
          type: 'object',
          title: 'Connection',
          properties: {
            mode: { type: 'string', title: 'Mode', enum: ['host', 'uri'], default: 'host' },
            host: { type: 'string', title: 'Host', default: '127.0.0.1' },
            port: { type: 'integer', title: 'Port', default: 27017 },
            database: { type: 'string', title: 'Database' },
            tls: { type: 'boolean', title: 'Use TLS', default: false },
          },
        },
        credentials: {
          type: 'object',
          title: 'Credentials',
          properties: {
            user: { type: 'string', title: 'Username' },
            password: { type: 'string', title: 'Password', format: 'password', 'x-secret': true },
          },
        },
      },
    };
  }
  return {
    type: 'object',
    properties: {
      connection: {
        type: 'object',
        title: 'Connection',
        properties: {
          host: { type: 'string', title: 'Host / Endpoint' },
          port: { type: 'integer', title: 'Port' },
          tls: { type: 'boolean', title: 'Use TLS', default: false },
        },
      },
      credentials: {
        type: 'object',
        title: 'Credentials',
        properties: {
          user: { type: 'string', title: 'Username' },
          password: { type: 'string', title: 'Password / Token', format: 'password', 'x-secret': true },
        },
      },
    },
  };
}

export function compileEditSchemaFields(schema, env = 'dev', secretFields = [], currentValues = null) {
  return compileFormSchemaFields(schema, env, secretFields, currentValues);
}

function relativeTimeText(isoStr, nowMs = Date.now()) {
  if (!isoStr) return '';
  const ts = Date.parse(isoStr);
  if (!Number.isFinite(ts)) return isoStr;
  const diffSec = Math.max(0, Math.round((nowMs - ts) / 1000));
  if (diffSec < 45) return 'just now';
  if (diffSec < 3600) return `${Math.round(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.round(diffSec / 3600)}h ago`;
  return `${Math.round(diffSec / 86400)}d ago`;
}

function normalizeHealthState(rawState, enabled) {
  if (enabled === false) return 'disabled';
  const s = String(rawState || 'unknown').trim().toLowerCase();
  if (s === 'healthy' || s === 'ok') return 'healthy';
  if (s === 'degraded' || s === 'slow') return 'degraded';
  if (s === 'unhealthy' || s === 'unreachable' || s === 'error' || s === 'failed') return 'unhealthy';
  if (s === 'disabled') return 'disabled';
  return 'unknown';
}

function makeLockSvg(doc) {
  const mk = tag => (typeof doc.createElementNS === 'function'
    ? doc.createElementNS('http://www.w3.org/2000/svg', tag)
    : doc.createElement(tag));
  const svg = mk('svg');
  svg.setAttribute('class', 'gw-icon');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('aria-hidden', 'true');
  const rect = mk('rect');
  rect.setAttribute('width', '18');
  rect.setAttribute('height', '11');
  rect.setAttribute('x', '3');
  rect.setAttribute('y', '11');
  rect.setAttribute('rx', '2');
  const path = mk('path');
  path.setAttribute('d', 'M7 11V7a5 5 0 0 1 10 0v4');
  svg.appendChild(rect);
  svg.appendChild(path);
  return svg;
}

function openDialog(dlg) {
  if (!dlg) return;
  if (typeof dlg.showModal === 'function') {
    try { dlg.showModal(); } catch { dlg.setAttribute('open', ''); }
  } else {
    dlg.setAttribute('open', '');
  }
}

function closeDialog(dlg) {
  if (!dlg) return;
  if (typeof dlg.close === 'function') {
    try { dlg.close(); } catch { dlg.removeAttribute('open'); }
  } else {
    dlg.removeAttribute('open');
  }
}

export function mountConnectionEdit(win, options = {}) {
  const doc = win.document;
  const byId = id => doc.getElementById(id);

  let detail = null;
  let activeTab = 'settings';
  let currentName = '';
  let currentEnv = 'dev';
  let compiledFields = [];
  let ownedDiscoveryPointers = new Set();
  const fieldValues = new Map();
  const dirtyFields = new Set();
  const storedSecrets = new Map(); // pointer -> { field, version, source, updatedAt }
  const secretUiState = new Map(); // pointer -> { state: 'stored'|'editing'|'empty', value, source, path, selector, key, ref, revealed, saving }
  let validationErrors = {};
  let suggestionCtrl = null;
  let activePickers = [];
  let configPatchOverlay = {};
  let pendingConfirmation = null;
  let pendingTrustRetry = null;
  let sshTunnelExpanded = false;
  let advancedExpanded = false;
  let dirty = false;
  let busy = false;
  let testing = false;
  let checkingHealth = false;
  let destroyed = false;
  const toastTimers = new Set();

  // Wire navigation links dynamically (keeps static HTML free of inline href attributes)
  byId('breadcrumb-connections')?.setAttribute('href', '/console');
  byId('not-found-back-link')?.setAttribute('href', '/console');
  byId('view-activity-link')?.setAttribute('href', '/console#activity');

  const showError = (msg, title = 'Could not update connection') => {
    byId('edit-error-title').textContent = title;
    byId('edit-error-message').textContent = msg;
    byId('edit-error').hidden = !msg;
  };

  const showToast = (tone, title, body = '') => {
    const region = byId('toast-region');
    if (!region || destroyed) return;
    const toast = doc.createElement('div');
    toast.className = `gw-toast gw-toast--${tone || 'neutral'}`;
    toast.setAttribute('data-toast-tone', tone || 'neutral');

    const content = doc.createElement('div');
    content.className = 'gw-toast__content';
    const titleEl = doc.createElement('p');
    titleEl.className = 'gw-toast__title';
    titleEl.textContent = title;
    content.appendChild(titleEl);
    if (body) {
      const bodyEl = doc.createElement('p');
      bodyEl.className = 'gw-toast__body';
      bodyEl.textContent = body;
      content.appendChild(bodyEl);
    }
    toast.appendChild(content);

    const dismiss = () => {
      if (typeof toast.remove === 'function') {
        toast.remove();
      } else if (toast.parentNode && typeof toast.parentNode.removeChild === 'function') {
        toast.parentNode.removeChild(toast);
      } else if (toast.parentNode && Array.isArray(toast.parentNode.childNodes)) {
        const idx = toast.parentNode.childNodes.indexOf(toast);
        if (idx >= 0) toast.parentNode.childNodes.splice(idx, 1);
      }
    };
    const closeBtn = doc.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'gw-btn gw-btn--ghost gw-btn--icon gw-btn--sm gw-toast__close';
    closeBtn.setAttribute('aria-label', 'Dismiss notification');
    closeBtn.textContent = '×';
    closeBtn.addEventListener('click', dismiss);
    toast.appendChild(closeBtn);

    region.appendChild(toast);
    const tid = win.setTimeout(() => {
      toastTimers.delete(tid);
      dismiss();
    }, 5500);
    toastTimers.add(tid);
  };

  const updateDirtyNote = () => {
    const note = byId('edit-dirty-note');
    if (note) {
      note.textContent = dirty
        ? 'Unsaved changes · apply from the next call'
        : 'Connection settings apply from the next call';
    }
    const discardBtn = byId('discard-button');
    if (discardBtn) discardBtn.disabled = busy || !dirty;
  };

  const markDirty = (isDirty = true) => {
    dirty = Boolean(isDirty);
    updateDirtyNote();
  };

  const selectTab = name => {
    activeTab = name === 'tools' ? 'tools' : 'settings';
    const isSettings = activeTab === 'settings';
    byId('tab-settings')?.setAttribute('aria-selected', String(isSettings));
    byId('tab-settings')?.setAttribute('tabindex', isSettings ? '0' : '-1');
    byId('tab-tools')?.setAttribute('aria-selected', String(!isSettings));
    byId('tab-tools')?.setAttribute('tabindex', isSettings ? '-1' : '0');
    if (byId('panel-settings')) byId('panel-settings').hidden = !isSettings;
    if (byId('panel-tools')) byId('panel-tools').hidden = isSettings;
  };

  const syncThemeButtons = () => {
    const { resolved } = transport.theme.get();
    const darkBtn = byId('theme-toggle-button');
    const contrastBtn = byId('contrast-toggle-button');
    if (darkBtn) {
      darkBtn.setAttribute('aria-pressed', String(resolved.theme === 'dark'));
      darkBtn.textContent = resolved.theme === 'dark' ? 'Light mode' : 'Dark mode';
    }
    if (contrastBtn) {
      contrastBtn.setAttribute('aria-pressed', String(resolved.contrast === 'more'));
    }
  };

  const syncHeaderAndStats = () => {
    if (!detail) return;
    const enabled = detail.enabled !== false;
    const env = (currentEnv || detail.env || 'dev').toLowerCase();
    const safeEnv = ['dev', 'stage', 'prod'].includes(env) ? env : 'dev';

    byId('breadcrumb-name').textContent = detail.name || '';
    byId('edit-name-heading').textContent = detail.name || '';

    const logoSlot = byId('edit-connector-logo');
    if (logoSlot) {
      const iconSrc = pickIconSrc(
        transport.mode,
        detail.iconUrl || fallbackIconUrlForType(detail.type),
        detail.iconDataUri,
      );
      const badge = createLogoBadge(doc, iconSrc, 'grai-logo-badge--lg');
      editClearNode(logoSlot);
      if (badge) logoSlot.appendChild(badge);
      logoSlot.hidden = !badge;
    }

    const typeLabel = detail.typeName || detail.type || 'Connector';
    const targetStr = detail.target || detail.host || '';
    byId('edit-subtitle').textContent = targetStr
      ? `${typeLabel} at ${targetStr}. Saved changes apply from the next call; calls in flight finish with old settings.`
      : `${typeLabel}. Saved changes apply from the next call; calls in flight finish with old settings.`;

    const swInput = byId('access-switch-input');
    const swLabel = byId('access-switch-label');
    if (swInput) swInput.checked = enabled;
    if (swLabel) swLabel.textContent = enabled ? 'On' : 'Off';
    byId('disabled-alert').hidden = enabled;

    const envBadge = byId('edit-env-badge');
    if (envBadge) {
      envBadge.className = `gw-env gw-env--${safeEnv}`;
      envBadge.textContent = safeEnv.toUpperCase();
    }

    // Live health pill & KPI card
    const h = detail.health || { state: 'unknown' };
    const hState = normalizeHealthState(h.state, enabled);
    const pill = byId('edit-health-pill');
    const pillLabel = byId('edit-health-label');
    const pillDot = byId('edit-health-dot');
    const pillSpin = byId('edit-health-spinner');
    const checkedEl = byId('edit-checked-at');

    if (checkingHealth) {
      if (pill) {
        pill.className = 'gw-status gw-status--checking grai-status-btn';
        pill.disabled = true;
      }
      if (pillLabel) pillLabel.textContent = `Checking ${detail.name}…`;
      if (pillDot) pillDot.hidden = true;
      if (pillSpin) pillSpin.hidden = false;
    } else {
      const tone = hState === 'healthy' ? 'success'
        : hState === 'degraded' ? 'warning'
          : hState === 'unhealthy' ? 'danger'
            : 'neutral';
      const labelText = hState === 'healthy' ? 'Healthy'
        : hState === 'degraded' ? 'Degraded'
          : hState === 'unhealthy' ? 'Unhealthy'
            : hState === 'disabled' ? 'Disabled'
              : 'Unknown';
      if (pill) {
        pill.className = `gw-status gw-status--${tone} grai-status-btn`;
        pill.disabled = !enabled;
      }
      if (pillLabel) pillLabel.textContent = (hState === 'healthy' || hState === 'degraded') && typeof h.latencyMs === 'number'
        ? `${labelText} · ${h.latencyMs} ms`
        : labelText;
      if (pillDot) pillDot.hidden = false;
      if (pillSpin) pillSpin.hidden = true;
    }

    if (checkedEl) {
      if (enabled && h.checkedAt) {
        checkedEl.hidden = false;
        checkedEl.textContent = `Checked ${relativeTimeText(h.checkedAt)}`;
        checkedEl.setAttribute('title', h.checkedAt);
      } else {
        checkedEl.hidden = true;
      }
    }

    // Stat 1: Health
    const statHealthVal = byId('stat-health-value');
    const statHealthMeta = byId('stat-health-meta');
    if (statHealthVal) {
      if (hState === 'healthy' || hState === 'degraded') {
        statHealthVal.textContent = typeof h.latencyMs === 'number' ? `${h.latencyMs} ms` : (hState === 'healthy' ? 'Healthy' : 'Degraded');
      } else if (hState === 'disabled') {
        statHealthVal.textContent = 'Disabled';
      } else if (hState === 'unhealthy') {
        statHealthVal.textContent = 'Unhealthy';
      } else {
        statHealthVal.textContent = 'Unknown';
      }
    }
    if (statHealthMeta) {
      const metaParts = [];
      if (h.serverVersion) metaParts.push(h.serverVersion);
      if (h.message) metaParts.push(h.message);
      if (h.checkedAt) metaParts.push(`Checked ${relativeTimeText(h.checkedAt)}`);
      statHealthMeta.textContent = metaParts.length ? metaParts.join(' · ') : 'Click status badge above to check';
    }

    // Stat 2: Tools
    const tools = Array.isArray(detail.tools) ? detail.tools : [];
    let roCount = 0;
    let apCount = 0;
    let offCount = 0;
    let bypassCount = 0;
    for (const t of tools) {
      const m = String(t.mode || '').toUpperCase();
      if (m === 'READ_ONLY') roCount++;
      else if (m === 'APPROVAL') apCount++;
      else if (m === 'BYPASS') bypassCount++;
      else offCount++;
    }
    byId('stat-tools-value').textContent = String(tools.length);
    const toolSummaryParts = [`${roCount} read-only`, `${apCount} approval`, `${offCount} off`];
    if (bypassCount > 0) toolSummaryParts.push(`${bypassCount} bypass`);
    byId('stat-tools-meta').textContent = toolSummaryParts.join(' · ');
    byId('tools-tab-count').textContent = String(tools.length);

    // Stat 3: Credentials
    const storedCount = storedSecrets.size;
    byId('stat-creds-value').textContent = storedCount > 0 ? `${storedCount} encrypted` : 'None';
    byId('stat-creds-meta').textContent = storedCount > 0
      ? `Stored in local vault · never shown`
      : 'No secrets stored';
  };

  const syncEnvCards = () => {
    for (const envVal of ['dev', 'stage', 'prod']) {
      const r = byId(`env-radio-${envVal}`);
      if (r) r.checked = currentEnv === envVal;
    }
    const prodAlert = byId('prod-defaults-alert');
    if (prodAlert) prodAlert.hidden = currentEnv !== 'prod';
  };

  const syncDisclosures = () => {
    const sshBtn = byId('ssh-tunnel-toggle');
    const sshBody = byId('ssh-tunnel-body');
    const sshLbl = byId('ssh-tunnel-toggle-label');
    if (sshBtn && sshBody) {
      sshBtn.setAttribute('aria-expanded', String(sshTunnelExpanded));
      sshBody.hidden = !sshTunnelExpanded;
      if (sshLbl) {
        const hostVal = fieldValues.get('/sshTunnel/host') || fieldValues.get('/jump/host') || '';
        sshLbl.textContent = sshTunnelExpanded
          ? 'Hide SSH tunnel settings'
          : (isNonEmptyString(hostVal, 255) ? `SSH tunnel (${hostVal})` : 'Configure SSH tunnel');
      }
    }
    const advBtn = byId('advanced-toggle');
    const advBody = byId('advanced-body');
    if (advBtn && advBody) {
      advBtn.setAttribute('aria-expanded', String(advancedExpanded));
      advBody.hidden = !advancedExpanded;
    }
  };

  const effectiveSchema = () => {
    if (isRecord(detail?.schema) && isRecord(detail.schema.properties) && Object.keys(detail.schema.properties).length > 0) {
      return detail.schema;
    }
    return editFallbackSchema(detail?.type);
  };

  const syncEditQuickPastePlaceholder = () => {
    const qpBar = byId('edit-quick-paste-bar');
    const qpIn = byId('edit-quick-paste-input');
    if (!detail) return;
    const type = detail.type || '';
    const schema = effectiveSchema();
    const variant = detail.variant || null;
    const canPaste = supportsConnectionUrlPaste(type, schema, variant);
    if (qpBar) qpBar.hidden = !canPaste;
    if (qpIn) qpIn.placeholder = connectionUrlPlaceholder(type, schema, variant);
  };

  const buildEditConfigPayload = () => {
    let config = {};
    const inactiveOptional = new Set();
    for (const rootKey of EDIT_OPTIONAL_HOST_SECTIONS) {
      const hv = fieldValues.get(`/${rootKey}/host`);
      if (typeof hv !== 'string' || hv.trim() === '') inactiveOptional.add(rootKey);
    }

    for (const field of compiledFields) {
      if (field.secret) continue;
      if (field.optionalSectionRoot && inactiveOptional.has(field.optionalSectionRoot)) continue;
      const val = fieldValues.get(field.pointer);
      if (editIsEmptyVal(val)) continue;
      editSetByPath(config, field.path, val);
    }

    if (isRecord(configPatchOverlay) && Object.keys(configPatchOverlay).length > 0) {
      config = editDeepMerge(config, configPatchOverlay);
    }
    for (const rootKey of inactiveOptional) {
      delete config[rootKey];
    }
    return config;
  };

  const collectOverriddenSecrets = () => {
    const secrets = {};
    const secretSources = {};
    for (const field of compiledFields) {
      if (!field.secret) continue;
      const ptr = field.pointer;
      const st = secretUiState.get(ptr);
      if (!st || st.state === 'stored') continue; // Untouched stored secrets MUST stay intact!
      const src = st.source || 'direct';
      if (src === 'direct') {
        if (typeof st.value === 'string' && st.value.length > 0) {
          secrets[ptr] = st.value;
        }
      } else if (src === 'file') {
        if (typeof st.path === 'string' && st.path.trim()) {
          secretSources[ptr] = {
            source: 'file',
            path: st.path.trim(),
            selector: st.selector || 'raw',
            ...(st.key ? { key: st.key.trim() } : {}),
          };
        }
      } else if (src === 'env' || src === 'store') {
        if (typeof st.ref === 'string' && st.ref.trim()) {
          secretSources[ptr] = { source: src, ref: st.ref.trim() };
        }
      }
    }
    return { secrets, secretSources };
  };

  const collectHelperSecrets = () => {
    const { secrets, secretSources } = collectOverriddenSecrets();
    return { ...secrets, ...secretSources };
  };

  const setEditNameError = errMsg => {
    const nameEl = byId('edit-name');
    const errEl = byId('edit-name-error');
    if (errEl) {
      errEl.textContent = errMsg || '';
      errEl.hidden = !errMsg;
    }
    if (nameEl) {
      if (errMsg) nameEl.setAttribute('aria-invalid', 'true');
      else nameEl.removeAttribute('aria-invalid');
    }
  };

  const clearEditFieldError = pointer => {
    if (!Object.hasOwn(validationErrors, pointer)) return;
    delete validationErrors[pointer];
    const scope = byId('panel-settings') || doc;
    const errEl = scope.querySelector(`[data-field-error-for="${pointer}"]`);
    if (errEl) {
      errEl.textContent = '';
      errEl.hidden = true;
    }
    const ctrlEl = scope.querySelector(`[data-field-pointer="${pointer}"]`);
    ctrlEl?.removeAttribute?.('aria-invalid');
    for (const p of activePickers) {
      if (p.kind === 'database' && p.picker.path === pointer) p.picker.setError('');
      else if (p.kind === 'project' && p.picker.path === pointer) p.picker.setError('');
      else if (p.kind === 'file' && (p.picker.rootPath === pointer || p.picker.path === pointer)) p.picker.setError(pointer, '');
    }
  };

  const syncEditInlineErrorsDom = () => {
    const scope = byId('panel-settings') || doc;
    const allErrEls = scope.querySelectorAll('[data-field-error-for]');
    for (const el of allErrEls) {
      const ptr = el.getAttribute('data-field-error-for');
      const msg = ptr && Object.hasOwn(validationErrors, ptr) ? validationErrors[ptr] : '';
      el.textContent = msg;
      el.hidden = !msg;
    }
    const allCtrls = scope.querySelectorAll('[data-field-pointer]');
    for (const el of allCtrls) {
      const ptr = el.getAttribute('data-field-pointer');
      if (ptr && Object.hasOwn(validationErrors, ptr)) el.setAttribute('aria-invalid', 'true');
      else el.removeAttribute('aria-invalid');
    }
    for (const p of activePickers) {
      if (p.kind === 'database') p.picker.setError(validationErrors[p.picker.path] || '');
      else if (p.kind === 'project') p.picker.setError(validationErrors[p.picker.path] || '');
      else if (p.kind === 'file') {
        p.picker.setError(p.picker.rootPath, validationErrors[p.picker.rootPath] || '');
        p.picker.setError(p.picker.path, validationErrors[p.picker.path] || '');
      }
    }
  };

  const applyEditValidationFeedback = (valRes, nameErr) => {
    validationErrors = { ...(valRes?.errorsByPointer || {}) };
    setEditNameError(nameErr || null);

    // Always switch back to Settings tab if submitted from Tools tab!
    selectTab('settings');

    // Auto-expand any collapsed sections containing errors!
    const toExpand = Array.isArray(valRes?.collapsedSectionsToExpand) ? valRes.collapsedSectionsToExpand : [];
    for (const secKey of toExpand) {
      if (secKey === 'sshTunnel' || secKey === 'jump') sshTunnelExpanded = true;
      else if (secKey === 'advanced') advancedExpanded = true;
    }
    syncDisclosures();
    syncEditInlineErrorsDom();
    revealSshErrors(byId('ssh-tunnel-body'), validationErrors);

    const firstMsg = nameErr || valRes?.firstError || 'Fix the highlighted fields before saving.';
    const extraCount = Object.keys(validationErrors).length + (nameErr ? 1 : 0) - 1;
    const summaryText = extraCount > 0 ? `${firstMsg} (+${extraCount} more)` : firstMsg;
    showError(summaryText, 'Check the connection settings');

    if (nameErr) {
      byId('edit-name')?.focus?.();
    } else if (valRes?.firstInvalidPointer) {
      const target = (byId('panel-settings') || doc).querySelector(`[data-field-pointer="${valRes.firstInvalidPointer}"]`);
      target?.focus?.();
    }
  };

  const resetDatabaseDiscovery = () => {
    if (detail?.type !== 'mysql') return;
    for (const p of activePickers) if (p.kind === 'database') p.picker.invalidate();
  };

  const notifyEditFieldMutated = pointer => {
    dirtyFields.add(pointer);
    suggestionCtrl?.clearAutoFilled(pointer);
    clearMysqlConflict(pointer, validationErrors, clearEditFieldError, showError);
    clearEditFieldError(pointer);
    markDirty(true);
    resetDatabaseDiscovery();
    suggestionCtrl?.schedule('both');
  };

  const updateEditSuggestionsInPlace = snapshot => {
    if (destroyed || !suggestionCtrl) return;
    const scope = byId('panel-settings') || doc;

    const notesSlot = byId('edit-helper-notes');
    if (notesSlot) {
      const alertEl = suggestionCtrl.renderHelperNotes(snapshot.notes, snapshot.loadingService);
      editClearNode(notesSlot);
      notesSlot.appendChild(alertEl);
    }

    if (Array.isArray(snapshot.newlyFilled) && snapshot.newlyFilled.length > 0) {
      for (const ptr of snapshot.newlyFilled) {
        const val = fieldValues.get(ptr);
        const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
        if (ctrl && typeof ctrl.value !== 'undefined') {
          if (ctrl.type === 'checkbox') ctrl.checked = Boolean(val);
          else ctrl.value = Array.isArray(val) ? val.join(', ') : (val !== undefined && val !== null ? String(val) : '');
        }
      }
      syncReactiveFields();
    }

    const slots = scope.querySelectorAll('[data-suggestion-slot]');
    for (const slot of slots) {
      const ptr = slot.getAttribute('data-suggestion-slot');
      if (!ptr) continue;
      const field = compiledFields.find(f => f.pointer === ptr);
      if (!field || field.secret) continue;
      const isTags = field.type === 'array';
      const curVal = fieldValues.get(ptr);
      editClearNode(slot);
      const suggEl = suggestionCtrl.renderFieldSuggestions(ptr, curVal, isTags, pickedVal => {
        if (isTags) {
          const prev = Array.isArray(fieldValues.get(ptr)) ? fieldValues.get(ptr) : [];
          const next = [...new Set([...prev, pickedVal])];
          fieldValues.set(ptr, next);
          const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
          if (ctrl) ctrl.value = next.join(', ');
        } else {
          const nextVal = (field.type === 'integer' || field.type === 'number') ? Number(pickedVal) : pickedVal;
          fieldValues.set(ptr, nextVal);
          const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
          if (ctrl) ctrl.value = String(nextVal);
        }
        notifyEditFieldMutated(ptr);
        syncReactiveFields(ptr);
        updateEditSuggestionsInPlace(suggestionCtrl.getState());
      });
      const ctrl = scope.querySelector(`[data-field-pointer="${ptr}"]`);
      if (suggEl) {
        slot.appendChild(suggEl);
        if (ctrl && suggEl.datalistId && ctrl.tagName === 'INPUT') {
          ctrl.setAttribute('list', suggEl.datalistId);
        }
      } else if (ctrl && ctrl.tagName === 'INPUT') {
        ctrl.removeAttribute('list');
      }
    }

    const hints = scope.querySelectorAll('[data-autofill-hint]');
    for (const hEl of hints) {
      const ptr = hEl.getAttribute('data-autofill-hint');
      const meta = ptr ? snapshot.autoFilledMeta?.[ptr] : null;
      if (meta?.source) {
        hEl.textContent = `Filled in from ${meta.source}.`;
        hEl.hidden = false;
      } else {
        hEl.textContent = '';
        hEl.hidden = true;
      }
    }
  };

  const destroyEditPickers = () => {
    for (const p of activePickers) p.picker.destroy?.();
    activePickers = [];
    const slot = byId('edit-discovery-fields');
    if (slot) editClearNode(slot);
    if (byId('section-discovery')) byId('section-discovery').hidden = true;
  };

  const mountEditDiscoveryPickers = () => {
    destroyEditPickers();
    const schema = effectiveSchema();
    const slot = byId('edit-discovery-fields');
    const sec = byId('section-discovery');
    if (!isRecord(schema) || !slot || !sec) return;

    const existingGetter = () => detail?.id || detail?.name || '';
    const typeGetter = () => detail?.type || '';
    const envGetter = () => currentEnv;
    const onTofuPatch = patch => {
      configPatchOverlay = editDeepMerge(configPatchOverlay, patch);
      editFlattenConfigToMap(fieldValues, patch);
      markDirty(true);
      renderAllFieldSections();
    };

    const titles = [];
    if (isRecord(schema['x-database-selection'])) {
      const spec = schema['x-database-selection'];
      const picker = createDatabasePicker({
        onValidationError: applyEditValidationFeedback,
        win,
        doc,
        mode: 'edit',
        spec,
        transport,
        getType: typeGetter,
        getEnv: envGetter,
        getConfig: buildEditConfigPayload,
        getSecrets: collectHelperSecrets,
        getExisting: existingGetter,
        getSelected: () => fieldValues.get(spec.path),
        getLegacyValue: lp => fieldValues.get(lp),
        onChange: (nextList, info) => {
          fieldValues.set(spec.path, nextList);
          if (spec.legacyPath) fieldValues.delete(spec.legacyPath);
          if (!info?.migratedFromLegacy) {
            dirtyFields.add(spec.path);
            clearEditFieldError(spec.path);
            markDirty(true);
          }
        },
        onConfigPatch: onTofuPatch,
        onNeedsConfirmation: (conf, retryFn) => openTrustDialog(conf, retryFn),
        onDismissConfirmation: conf => {
          if (pendingConfirmation === conf) onTrustClose();
        },
      });
      slot.appendChild(picker.element);
      activePickers.push({ kind: 'database', picker });
      titles.push(spec.title || 'Databases');
    }

    if (isRecord(schema['x-project-selection'])) {
      const spec = schema['x-project-selection'];
      const targetField = compiledFields.find(f => f.pointer === spec.path);
      const picker = createProjectPicker({
        win,
        doc,
        spec,
        fieldTitle: targetField?.title || 'Projects',
        transport,
        getType: typeGetter,
        getEnv: envGetter,
        getConfig: buildEditConfigPayload,
        getSecrets: collectHelperSecrets,
        getExisting: existingGetter,
        getTags: () => fieldValues.get(spec.path),
        onChange: nextList => {
          fieldValues.set(spec.path, nextList);
          dirtyFields.add(spec.path);
          clearEditFieldError(spec.path);
          markDirty(true);
        },
      });
      slot.appendChild(picker.element);
      activePickers.push({ kind: 'project', picker });
      titles.push(spec.title || targetField?.title || 'Projects');
    }

    if (isRecord(schema['x-file-selection'])) {
      const spec = schema['x-file-selection'];
      const picker = createFileBrowser({
        win,
        doc,
        spec,
        transport,
        getType: typeGetter,
        getEnv: envGetter,
        getConfig: buildEditConfigPayload,
        getSecrets: collectHelperSecrets,
        getExisting: existingGetter,
        getRootPath: () => fieldValues.get(spec.rootPath),
        getAllowedFiles: () => fieldValues.get(spec.path),
        onRootChange: nextRoot => {
          fieldValues.set(spec.rootPath, nextRoot);
          dirtyFields.add(spec.rootPath);
          clearEditFieldError(spec.rootPath);
          markDirty(true);
        },
        onFilesChange: nextFiles => {
          fieldValues.set(spec.path, nextFiles);
          dirtyFields.add(spec.path);
          clearEditFieldError(spec.path);
          markDirty(true);
        },
        onConfigPatch: onTofuPatch,
        onNeedsConfirmation: (conf, retryFn) => openTrustDialog(conf, retryFn),
      });
      slot.appendChild(picker.element);
      activePickers.push({ kind: 'file', picker });
      titles.push(spec.title || 'Remote log files');
    }

    if (titles.length > 0 && byId('section-discovery-title')) {
      byId('section-discovery-title').textContent = titles[0];
    }
    sec.hidden = activePickers.length === 0;
  };

  const applyEditQuickPaste = rawText => {
    const qpIn = byId('edit-quick-paste-input');
    const qpSt = byId('edit-quick-paste-status');
    const text = String(rawText ?? qpIn?.value ?? '').trim();
    if (!text || !detail) return;
    const parsed = parseConnectionString(text, detail.type || '');
    if (!parsed.matched) {
      if (qpSt) {
        const example = connectionUrlPlaceholder(detail.type || '', effectiveSchema(), detail.variant);
        qpSt.textContent = example && example.includes('://')
          ? `Not a recognized connection URL (for example: ${example}).`
          : 'Not a recognized connection URL (supports postgres://, mysql://, mongodb+srv://, redis://, clickhouse://, sqlserver://, oracle://, neo4j+s://, ssh://, jdbc:, and https://).';
        qpSt.className = 'gw-field__error';
        qpSt.hidden = false;
      }
      return;
    }

    if (qpIn) qpIn.value = '';
    const schema = effectiveSchema();
    const dbSel = schema?.['x-database-selection'];
    const hasDbPicker = isRecord(dbSel) && typeof dbSel.path === 'string';

    const applyMatching = () => {
      const knownPtrs = new Set(compiledFields.filter(f => !f.secret).map(f => f.pointer));
      for (const op of ownedDiscoveryPointers) knownPtrs.add(op);
      for (const [ptr, val] of Object.entries(parsed.configPatch || {})) {
        if (!knownPtrs.has(ptr)) continue;
        if (hasDbPicker && dbSel.legacyPath && ptr === dbSel.legacyPath && Object.hasOwn(parsed.configPatch, dbSel.path)) {
          fieldValues.delete(dbSel.legacyPath);
          continue;
        }
        const field = compiledFields.find(f => f.pointer === ptr);
        let adapted = Array.isArray(val) ? [...val] : val;
        if (field?.type === 'array' && typeof adapted === 'string') adapted = [adapted];
        else if (field && field.type !== 'array' && Array.isArray(adapted)) adapted = adapted[0] || '';
        fieldValues.set(ptr, adapted);
        dirtyFields.add(ptr);
        suggestionCtrl?.clearAutoFilled(ptr);
        clearEditFieldError(ptr);
      }
    };

    applyMatching();
    syncReactiveFields();
    applyMatching();

    // CRITICAL: NEVER overwrite stored encrypted secrets unless the pasted URL actually contains a password!
    if (parsed.hadPassword) {
      const secretPtrSet = new Set(compiledFields.filter(f => f.secret).map(f => f.pointer));
      for (const [ptr, secVal] of Object.entries(parsed.secretPatch || {})) {
        if (!secretPtrSet.has(ptr) || typeof secVal !== 'string' || !secVal) continue;
        const prev = secretUiState.get(ptr) || {
          state: storedSecrets.has(ptr) ? 'stored' : 'empty',
          value: '',
          source: 'direct',
          path: '',
          selector: 'raw',
          key: '',
          ref: '',
          revealed: false,
          saving: false,
        };
        prev.state = storedSecrets.has(ptr) ? 'editing' : 'empty';
        prev.source = 'direct';
        prev.value = secVal;
        secretUiState.set(ptr, prev);
        dirtyFields.add(ptr);
        clearEditFieldError(ptr);
      }
    }

    markDirty(true);
    renderAllFieldSections();
    for (const p of activePickers) p.picker.sync?.();
    suggestionCtrl?.schedule('both');

    if (qpSt) {
      qpSt.textContent = `Applied ${parsed.label}: ${parsed.summary}.${parsed.hadPassword ? '' : ' Stored credentials were kept untouched.'}`;
      qpSt.className = 'gw-field__hint grai-autofill-hint';
      qpSt.hidden = false;
    }
  };

  const saveSingleSecret = async (field, st) => {
    if (!detail || st.saving || destroyed) return;
    showError('');
    const src = st.source || 'direct';
    const payload = { field: field.pointer };
    if (src === 'direct') {
      if (!st.value) {
        showError(`Enter a new ${field.title.toLowerCase()} before saving.`);
        return;
      }
      payload.value = st.value;
      payload.source = 'loopback';
    } else if (src === 'file') {
      if (!st.path?.trim()) {
        showError(`Enter a file path for ${field.title}.`);
        return;
      }
      payload.source = 'file';
      payload.path = st.path.trim();
      payload.selector = st.selector || 'raw';
      if (st.key?.trim()) payload.key = st.key.trim();
    } else if (src === 'env' || src === 'store') {
      if (!st.ref?.trim()) {
        showError(`Enter a reference for ${field.title}.`);
        return;
      }
      payload.source = src;
      payload.ref = st.ref.trim();
    }

    st.saving = true;
    renderAllFieldSections();
    try {
      const updatedMeta = await transport.requestHttp(
        'POST',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}/secrets`,
        payload,
      );
      if (destroyed) return;
      const meta = isRecord(updatedMeta) ? updatedMeta : {
        field: field.pointer,
        version: (storedSecrets.get(field.pointer)?.version || 0) + 1,
        source: payload.source,
        updatedAt: new Date().toISOString(),
      };
      storedSecrets.set(field.pointer, meta);
      st.state = 'stored';
      st.value = '';
      st.path = '';
      st.key = '';
      st.ref = '';
      st.saving = false;
      renderAllFieldSections();
      syncHeaderAndStats();
      showToast('success', `${field.title} saved`, `Encrypted as version ${meta.version}. Unsaved settings were kept.`);
    } catch (err) {
      st.saving = false;
      renderAllFieldSections();
      showError(err?.message || `Could not save ${field.title}.`);
    }
  };

  const renderSecretControl = field => {
    const wrap = doc.createElement('div');
    wrap.className = 'gw-field';

    const labelId = `lbl-${field.pointer.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    const inputId = `in-${field.pointer.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    const label = doc.createElement('label');
    label.className = 'gw-field__label';
    label.id = labelId;
    label.setAttribute('for', inputId);
    label.textContent = field.title;
    wrap.appendChild(label);

    const stored = storedSecrets.get(field.pointer) || null;
    let st = secretUiState.get(field.pointer);
    if (!st) {
      st = {
        state: stored ? 'stored' : 'empty',
        value: '',
        source: 'direct',
        path: '',
        selector: 'raw',
        key: '',
        ref: '',
        revealed: false,
        saving: false,
      };
      secretUiState.set(field.pointer, st);
    }

    const secretEl = doc.createElement('div');
    secretEl.className = 'gw-secret';
    secretEl.setAttribute('data-state', st.state);
    secretEl.setAttribute('data-secret-pointer', field.pointer);

    if (st.state === 'stored' && stored) {
      secretEl.setAttribute('role', 'group');
      secretEl.setAttribute('aria-labelledby', labelId);

      const statusSpan = doc.createElement('span');
      statusSpan.className = 'gw-secret__status';
      statusSpan.appendChild(makeLockSvg(doc));
      const statusTxt = doc.createElement('span');
      statusTxt.textContent = 'Encrypted';
      statusSpan.appendChild(statusTxt);
      secretEl.appendChild(statusSpan);

      const metaSpan = doc.createElement('span');
      metaSpan.className = 'gw-secret__meta';
      const rel = stored.updatedAt ? ` · updated ${relativeTimeText(stored.updatedAt)}` : '';
      metaSpan.textContent = `version ${stored.version ?? 1}${rel}`;
      if (stored.updatedAt) metaSpan.setAttribute('title', stored.updatedAt);
      secretEl.appendChild(metaSpan);

      const actionsSpan = doc.createElement('span');
      actionsSpan.className = 'gw-secret__actions';
      const replaceBtn = doc.createElement('button');
      replaceBtn.type = 'button';
      replaceBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
      replaceBtn.setAttribute('data-secret-action', 'replace');
      replaceBtn.setAttribute('aria-label', `Replace ${field.title.toLowerCase()} for ${detail?.name || ''}`);
      replaceBtn.textContent = 'Replace';
      replaceBtn.addEventListener('click', () => {
        st.state = 'editing';
        st.value = '';
        st.source = 'direct';
        renderAllFieldSections();
      });
      actionsSpan.appendChild(replaceBtn);
      secretEl.appendChild(actionsSpan);
      wrap.appendChild(secretEl);
    } else if (st.state === 'editing') {
      const renderDirectInput = () => {
        if (field.multiline) {
          const area = doc.createElement('textarea');
          area.className = 'gw-textarea gw-textarea--code grai-secret-textarea';
          area.id = inputId;
          area.rows = 3;
          area.placeholder = field.placeholder || `Paste new ${field.title.toLowerCase()}…`;
          area.value = st.value;
          area.setAttribute('data-field-pointer', field.pointer);
          area.addEventListener('input', () => { st.value = area.value; resetDatabaseDiscovery(); });
          return area;
        }
        const input = doc.createElement('input');
        input.className = 'gw-input gw-input--mono';
        input.id = inputId;
        input.type = 'password';
        input.setAttribute('autocomplete', 'new-password');
        input.placeholder = field.placeholder || `Enter new ${field.title.toLowerCase()}…`;
        input.value = st.value;
        input.setAttribute('data-field-pointer', field.pointer);
        input.addEventListener('input', () => { st.value = input.value; resetDatabaseDiscovery(); });
        return input;
      };

      if (st.source === 'direct') {
        secretEl.appendChild(renderDirectInput());
      } else if (st.source === 'file') {
        const pathIn = doc.createElement('input');
        pathIn.className = 'gw-input gw-input--mono';
        pathIn.id = inputId;
        pathIn.type = 'text';
        pathIn.placeholder = '/abs/path/to/.env or secret file';
        pathIn.value = st.path;
        pathIn.addEventListener('input', () => { st.path = pathIn.value; resetDatabaseDiscovery(); });
        secretEl.appendChild(pathIn);
      } else {
        const refIn = doc.createElement('input');
        refIn.className = 'gw-input gw-input--mono';
        refIn.id = inputId;
        refIn.type = 'text';
        refIn.placeholder = st.source === 'env' ? 'ENV_VAR_NAME' : 'vault://secret/data/db#password';
        refIn.value = st.ref;
        refIn.addEventListener('input', () => { st.ref = refIn.value; resetDatabaseDiscovery(); });
        secretEl.appendChild(refIn);
      }

      const actionsSpan = doc.createElement('span');
      actionsSpan.className = 'gw-secret__actions';
      const cancelBtn = doc.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'gw-btn gw-btn--ghost';
      cancelBtn.setAttribute('data-secret-action', 'cancel');
      cancelBtn.textContent = 'Cancel';
      cancelBtn.disabled = st.saving;
      cancelBtn.addEventListener('click', () => {
        st.state = 'stored';
        st.value = '';
        st.path = '';
        st.ref = '';
        resetDatabaseDiscovery();
        renderAllFieldSections();
      });
      const saveBtn = doc.createElement('button');
      saveBtn.type = 'button';
      saveBtn.className = 'gw-btn';
      saveBtn.setAttribute('data-secret-action', 'save');
      saveBtn.disabled = st.saving;
      saveBtn.textContent = st.saving ? 'Saving…' : `Save ${field.title.toLowerCase()}`;
      saveBtn.addEventListener('click', () => void saveSingleSecret(field, st));
      actionsSpan.appendChild(cancelBtn);
      actionsSpan.appendChild(saveBtn);
      secretEl.appendChild(actionsSpan);
      wrap.appendChild(secretEl);

      // Optional file/env import toggle bar beneath editing control
      const srcRow = doc.createElement('div');
      srcRow.className = 'grai-secret-import-row';
      const srcSelect = doc.createElement('select');
      srcSelect.className = 'gw-select gw-select--sm';
      srcSelect.setAttribute('aria-label', `${field.title} import source`);
      for (const [val, txt] of [
        ['direct', 'Direct value'],
        ['file', 'Import from file'],
        ['env', 'Import from env var'],
        ['store', 'External secret store URI'],
      ]) {
        const opt = doc.createElement('option');
        opt.value = val;
        opt.textContent = txt;
        if (val === st.source) opt.selected = true;
        srcSelect.appendChild(opt);
      }
      srcSelect.addEventListener('change', () => {
        st.source = srcSelect.value;
        resetDatabaseDiscovery();
        renderAllFieldSections();
      });
      srcRow.appendChild(srcSelect);

      if (st.source === 'file') {
        const selSel = doc.createElement('select');
        selSel.className = 'gw-select gw-select--sm';
        for (const s of ['raw', 'dotenv', 'properties', 'yaml', 'json_pointer', 'pgpass']) {
          const opt = doc.createElement('option');
          opt.value = s;
          opt.textContent = s;
          if (s === st.selector) opt.selected = true;
          selSel.appendChild(opt);
        }
        selSel.addEventListener('change', () => { st.selector = selSel.value; resetDatabaseDiscovery(); });
        const keyIn = doc.createElement('input');
        keyIn.className = 'gw-input gw-input--sm gw-input--mono';
        keyIn.type = 'text';
        keyIn.placeholder = 'Optional key (e.g. DB_PASSWORD)';
        keyIn.value = st.key;
        keyIn.addEventListener('input', () => { st.key = keyIn.value; resetDatabaseDiscovery(); });
        srcRow.appendChild(selSel);
        srcRow.appendChild(keyIn);
      }
      wrap.appendChild(srcRow);
    } else {
      // data-state="empty": new secret input with eye reveal toggle
      if (field.multiline) {
        const area = doc.createElement('textarea');
        area.className = 'gw-textarea gw-textarea--code grai-secret-textarea';
        area.id = inputId;
        area.rows = 3;
        area.placeholder = field.placeholder || `Paste ${field.title.toLowerCase()}…`;
        area.value = st.value;
        area.setAttribute('data-field-pointer', field.pointer);
        area.addEventListener('input', () => {
          st.value = area.value;
          notifyEditFieldMutated(field.pointer);
        });
        secretEl.appendChild(area);
      } else {
        const group = doc.createElement('div');
        group.className = 'gw-input-group';
        const input = doc.createElement('input');
        input.className = 'gw-input gw-input--mono';
        input.id = inputId;
        input.type = st.revealed ? 'text' : 'password';
        input.setAttribute('autocomplete', 'new-password');
        input.setAttribute('spellcheck', 'false');
        input.placeholder = field.placeholder || `Enter ${field.title.toLowerCase()}…`;
        input.value = st.value;
        input.setAttribute('data-field-pointer', field.pointer);
        input.addEventListener('input', () => {
          st.value = input.value;
          notifyEditFieldMutated(field.pointer);
        });

        const revealBtn = doc.createElement('button');
        revealBtn.type = 'button';
        revealBtn.className = 'gw-input-group__addon grai-reveal-btn';
        revealBtn.setAttribute('data-secret-action', 'reveal');
        revealBtn.setAttribute('aria-controls', inputId);
        revealBtn.setAttribute('aria-pressed', String(Boolean(st.revealed)));
        revealBtn.setAttribute('aria-label', `${st.revealed ? 'Hide' : 'Show'} ${field.title.toLowerCase()}`);
        revealBtn.textContent = st.revealed ? 'Hide' : 'Show';
        revealBtn.addEventListener('click', () => {
          st.revealed = !st.revealed;
          input.type = st.revealed ? 'text' : 'password';
          revealBtn.setAttribute('aria-pressed', String(st.revealed));
          revealBtn.setAttribute('aria-label', `${st.revealed ? 'Hide' : 'Show'} ${field.title.toLowerCase()}`);
          revealBtn.textContent = st.revealed ? 'Hide' : 'Show';
        });

        group.appendChild(input);
        group.appendChild(revealBtn);
        secretEl.appendChild(group);
      }
      wrap.appendChild(secretEl);
    }

    const secErrEl = doc.createElement('p');
    secErrEl.className = 'gw-field__error';
    secErrEl.setAttribute('data-field-error-for', field.pointer);
    secErrEl.setAttribute('role', 'alert');
    const secErrMsg = validationErrors[field.pointer] || '';
    secErrEl.textContent = secErrMsg;
    secErrEl.hidden = !secErrMsg;
    wrap.appendChild(secErrEl);

    if (field.description) {
      const hint = doc.createElement('p');
      hint.className = 'gw-field__hint';
      hint.textContent = field.description;
      wrap.appendChild(hint);
    }
    return wrap;
  };

  const fieldsSignature = list => list.map(f => `${f.pointer}|${f.required ? 1 : 0}|${f.secret ? 1 : 0}|${f.readOnly ? 1 : 0}|${f.sectionKey}|${f.options.map(o => `${o.value}:${o.forbidden ? 1 : 0}`).join(',')}`).join(';');

  const syncReactiveFields = (focusedPointer = null, selStart = null, selEnd = null) => {
    if (!detail) return;
    const schema = effectiveSchema();
    const secretList = Array.isArray(detail.secretFields) ? detail.secretFields : [];
    const nextFields = compileEditSchemaFields(schema, currentEnv, secretList, fieldValues);
    if (fieldsSignature(nextFields) === fieldsSignature(compiledFields)) return;

    for (const f of nextFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }
    compiledFields = compileEditSchemaFields(schema, currentEnv, secretList, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }

    if (focusedPointer && (focusedPointer.startsWith('/sshTunnel/') || focusedPointer.startsWith('/jump/'))) {
      sshTunnelExpanded = true;
    }

    renderAllFieldSections();

    if (focusedPointer) {
      const nextEl = doc.querySelector(`[data-field-pointer="${focusedPointer}"]`);
      if (nextEl && typeof nextEl.focus === 'function') {
        nextEl.focus();
        if (typeof nextEl.setSelectionRange === 'function' && typeof selStart === 'number') {
          try { nextEl.setSelectionRange(selStart, selEnd ?? selStart); } catch { /* ignore */ }
        }
      }
    }
  };

  const renderStandardControl = field => {
    const wrap = doc.createElement('div');
    wrap.className = 'gw-field';
    const current = fieldValues.get(field.pointer);
    const inputId = `ed-${field.pointer.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
    const hasErr = Object.hasOwn(validationErrors, field.pointer);

    if (field.type === 'boolean' && field.options.length === 0) {
      const label = doc.createElement('label');
      label.className = 'gw-checkbox';
      const input = doc.createElement('input');
      input.className = 'gw-checkbox__input';
      input.type = 'checkbox';
      input.id = inputId;
      input.checked = Boolean(current);
      input.disabled = field.readOnly;
      input.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('change', () => {
        fieldValues.set(field.pointer, input.checked);
        notifyEditFieldMutated(field.pointer);
        syncReactiveFields(field.pointer);
      });
      const ctrl = doc.createElement('span');
      ctrl.className = 'gw-checkbox__control';
      ctrl.setAttribute('aria-hidden', 'true');
      const txt = doc.createElement('span');
      txt.className = 'gw-checkbox__label';
      txt.textContent = field.title;
      label.appendChild(input);
      label.appendChild(ctrl);
      label.appendChild(txt);
      if (field.forbiddenEnv) {
        const lockHint = doc.createElement('p');
        lockHint.className = 'gw-checkbox__hint';
        lockHint.textContent = `${field.title} isn't allowed on ${currentEnv}.`;
        label.appendChild(lockHint);
      } else if (field.description) {
        const hint = doc.createElement('p');
        hint.className = 'gw-checkbox__hint';
        hint.textContent = field.description;
        label.appendChild(hint);
      }
      wrap.appendChild(label);

      const errEl = doc.createElement('p');
      errEl.className = 'gw-field__error';
      errEl.setAttribute('data-field-error-for', field.pointer);
      errEl.setAttribute('role', 'alert');
      errEl.textContent = validationErrors[field.pointer] || '';
      errEl.hidden = !hasErr;
      wrap.appendChild(errEl);
      return wrap;
    }

    const label = doc.createElement('label');
    label.className = 'gw-field__label';
    label.setAttribute('for', inputId);
    label.textContent = field.unit ? `${field.title} (${field.unit})` : field.title;
    if (field.required) {
      const req = doc.createElement('span');
      req.className = 'gw-field__required';
      req.textContent = ' Required';
      label.appendChild(req);
    }
    wrap.appendChild(label);

    let controlEl = null;
    if (field.options.length > 0) {
      const select = doc.createElement('select');
      select.className = 'gw-select';
      select.id = inputId;
      select.disabled = field.readOnly;
      select.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) select.setAttribute('aria-invalid', 'true');
      for (const optDef of field.options) {
        const opt = doc.createElement('option');
        opt.value = String(optDef.value);
        opt.textContent = optDef.forbidden ? `${optDef.label} (not allowed on ${currentEnv})` : optDef.label;
        if (optDef.forbidden) opt.disabled = true;
        if (String(optDef.value) === String(current ?? field.defaultValue ?? '')) opt.selected = true;
        select.appendChild(opt);
      }
      select.addEventListener('change', () => {
        const matched = field.options.find(o => String(o.value) === select.value);
        fieldValues.set(field.pointer, matched ? matched.value : select.value);
        notifyEditFieldMutated(field.pointer);
        syncReactiveFields(field.pointer);
      });
      controlEl = select;
      wrap.appendChild(select);
    } else if (field.type === 'array') {
      const input = doc.createElement('input');
      input.className = 'gw-input gw-input--mono';
      input.id = inputId;
      input.type = 'text';
      input.disabled = field.readOnly;
      input.placeholder = field.placeholder || 'Comma-separated values';
      input.value = Array.isArray(current) ? current.join(', ') : '';
      input.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('input', () => {
        const parsed = input.value.split(',').map(s => s.trim()).filter(Boolean);
        fieldValues.set(field.pointer, parsed);
        notifyEditFieldMutated(field.pointer);
        syncReactiveFields(field.pointer, input.selectionStart, input.selectionEnd);
      });
      controlEl = input;
      wrap.appendChild(input);
    } else if (field.multiline) {
      const area = doc.createElement('textarea');
      area.className = 'gw-textarea gw-textarea--code';
      area.id = inputId;
      area.rows = 3;
      area.disabled = field.readOnly;
      area.placeholder = field.placeholder;
      area.value = current !== undefined && current !== null ? String(current) : '';
      area.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) area.setAttribute('aria-invalid', 'true');
      area.addEventListener('input', () => {
        fieldValues.set(field.pointer, area.value);
        notifyEditFieldMutated(field.pointer);
        syncReactiveFields(field.pointer, area.selectionStart, area.selectionEnd);
      });
      controlEl = area;
      wrap.appendChild(area);
    } else {
      const input = doc.createElement('input');
      input.className = (field.type === 'integer' || field.type === 'number' || field.key === 'host' || field.key === 'url' || field.key === 'baseUrl')
        ? 'gw-input gw-input--mono'
        : 'gw-input';
      input.id = inputId;
      input.type = (field.type === 'integer' || field.type === 'number') ? 'number' : 'text';
      input.disabled = field.readOnly;
      input.placeholder = field.placeholder;
      input.value = current !== undefined && current !== null ? String(current) : '';
      input.setAttribute('data-field-pointer', field.pointer);
      if (hasErr) input.setAttribute('aria-invalid', 'true');
      input.addEventListener('input', () => {
        if (field.type === 'integer' || field.type === 'number') {
          const trimmed = input.value.trim();
          const n = Number(trimmed);
          fieldValues.set(field.pointer, trimmed === '' ? '' : (Number.isFinite(n) ? n : trimmed));
        } else {
          fieldValues.set(field.pointer, input.value);
        }
        notifyEditFieldMutated(field.pointer);
        syncReactiveFields(field.pointer, input.selectionStart, input.selectionEnd);
      });
      input.addEventListener('blur', () => {
        suggestionCtrl?.applySchemeCompletionOnBlur(field.pointer);
      });
      controlEl = input;
      appendPathInput(wrap, input, field, transport);
    }

    const errEl = doc.createElement('p');
    errEl.className = 'gw-field__error';
    errEl.setAttribute('data-field-error-for', field.pointer);
    errEl.setAttribute('role', 'alert');
    errEl.textContent = validationErrors[field.pointer] || '';
    errEl.hidden = !hasErr;
    wrap.appendChild(errEl);

    const autoHint = doc.createElement('p');
    autoHint.className = 'gw-field__hint grai-autofill-hint';
    autoHint.setAttribute('data-autofill-hint', field.pointer);
    const autoMeta = suggestionCtrl?.getAutoFilled(field.pointer);
    autoHint.textContent = autoMeta?.source ? `Filled in from ${autoMeta.source}.` : '';
    autoHint.hidden = !autoMeta?.source;
    wrap.appendChild(autoHint);

    if (field.options.length === 0) {
      const suggSlot = doc.createElement('div');
      suggSlot.setAttribute('data-suggestion-slot', field.pointer);
      if (suggestionCtrl) {
        const suggEl = suggestionCtrl.renderFieldSuggestions(field.pointer, current, field.type === 'array', pickedVal => {
          if (field.type === 'array') {
            const prev = Array.isArray(fieldValues.get(field.pointer)) ? fieldValues.get(field.pointer) : [];
            const next = [...new Set([...prev, pickedVal])];
            fieldValues.set(field.pointer, next);
            if (controlEl) controlEl.value = next.join(', ');
          } else {
            const nextVal = (field.type === 'integer' || field.type === 'number') ? Number(pickedVal) : pickedVal;
            fieldValues.set(field.pointer, nextVal);
            if (controlEl) controlEl.value = String(nextVal);
          }
          notifyEditFieldMutated(field.pointer);
          syncReactiveFields(field.pointer);
          updateEditSuggestionsInPlace(suggestionCtrl.getState());
        });
        if (suggEl) {
          suggSlot.appendChild(suggEl);
          if (controlEl && suggEl.datalistId && controlEl.tagName === 'INPUT') {
            controlEl.setAttribute('list', suggEl.datalistId);
          }
        }
      }
      wrap.appendChild(suggSlot);
    }

    if (field.description) {
      const hint = doc.createElement('p');
      hint.className = 'gw-field__hint';
      hint.textContent = field.description;
      wrap.appendChild(hint);
    }
    return wrap;
  };

  const isCompactScalar = f => !f.secret && !f.multiline && f.type !== 'boolean' && f.type !== 'array';

  const appendPackedFields = (container, list) => {
    editClearNode(container);
    let pair = [];
    const flushPair = () => {
      if (pair.length === 0) return;
      if (pair.length === 1) {
        container.appendChild(renderStandardControl(pair[0]));
      } else {
        const row = doc.createElement('div');
        row.className = 'gw-form__row';
        for (const pf of pair) row.appendChild(renderStandardControl(pf));
        container.appendChild(row);
      }
      pair = [];
    };

    for (const f of list) {
      if (isCompactScalar(f) || f.pairWithPrevious) {
        pair.push(f);
        if (pair.length === 2) flushPair();
      } else {
        flushPair();
        container.appendChild(f.secret ? renderSecretControl(f) : renderStandardControl(f));
      }
    }
    flushPair();
  };

  const renderAllFieldSections = () => {
    const connList = [];
    const credList = [];
    const sshList = [];
    const advList = [];

    for (const field of compiledFields) {
      if (ownedDiscoveryPointers.has(field.pointer)) continue;
      if (field.optionalSectionRoot && EDIT_OPTIONAL_HOST_SECTIONS.has(field.optionalSectionRoot)) {
        sshList.push(field);
      } else if (field.advanced) {
        advList.push(field);
      } else if (field.secret || field.sectionKey === 'credentials' || field.sectionKey === 'auth') {
        credList.push(field);
      } else {
        connList.push(field);
      }
    }

    appendPackedFields(byId('connection-dynamic-fields'), connList);
    appendPackedFields(byId('credentials-fields'), credList);
    byId('section-credentials').hidden = credList.length === 0;

    renderSshFields(byId('ssh-tunnel-body'), sshList,
      f => f.secret ? renderSecretControl(f) : renderStandardControl(f), validationErrors);
    byId('section-ssh-tunnel').hidden = sshList.length === 0;

    appendPackedFields(byId('advanced-body'), advList);
    byId('section-advanced').hidden = advList.length === 0;

    syncDisclosures();
  };

  const renderToolsTab = () => {
    const tools = Array.isArray(detail?.tools) ? detail.tools : [];
    const tbody = byId('tools-tbody');
    const wrap = byId('tools-table-wrap');
    const empty = byId('tools-empty');
    const summary = byId('tools-toolbar-summary');
    editClearNode(tbody);

    if (summary) {
      summary.textContent = `${tools.length} ${tools.length === 1 ? 'tool' : 'tools'} on default endpoint`;
    }
    if (wrap) wrap.hidden = tools.length === 0;
    if (empty) empty.hidden = tools.length > 0;

    for (const t of tools) {
      const tr = doc.createElement('tr');
      tr.setAttribute('data-tool-row', t.toolName || '');

      const nameTh = doc.createElement('th');
      nameTh.setAttribute('scope', 'row');
      nameTh.className = 'gw-table__cell--wrap';
      const code = doc.createElement('code');
      code.className = 'gw-code';
      code.textContent = t.toolName || '';
      nameTh.appendChild(code);
      if (t.description) {
        const desc = doc.createElement('p');
        desc.className = 'gw-text-caption gw-fg-muted grai-tool-desc';
        desc.textContent = t.description;
        nameTh.appendChild(desc);
      }
      tr.appendChild(nameTh);

      const modeTd = doc.createElement('td');
      const modeKey = String(t.mode || 'APPROVAL').toUpperCase();
      const mm = MODE_META[modeKey] || MODE_META.APPROVAL;
      const pill = doc.createElement('span');
      pill.className = `gw-mode ${mm.cls}`;
      pill.setAttribute('data-tool-mode-pill', modeKey);
      pill.textContent = mm.label;
      modeTd.appendChild(pill);
      tr.appendChild(modeTd);

      const actTd = doc.createElement('td');
      actTd.className = 'gw-table__cell--actions';
      const sel = doc.createElement('select');
      sel.className = 'gw-select gw-select--sm';
      sel.setAttribute('data-tool-mode-select', t.toolName || '');
      sel.setAttribute('aria-label', `Mode for ${t.toolName}`);
      for (const [val, txt] of [
        ['OFF', 'Off'],
        ['READ_ONLY', 'Read only'],
        ['APPROVAL', 'Approval'],
        ['BYPASS', 'Bypass'],
      ]) {
        const opt = doc.createElement('option');
        opt.value = val;
        opt.textContent = txt;
        if (val === 'READ_ONLY' && t.readOnlyAllowed === false) opt.disabled = true;
        if (val === 'BYPASS' && t.requiresHumanApproval === true) opt.disabled = true;
        if (val === modeKey) opt.selected = true;
        sel.appendChild(opt);
      }
      sel.addEventListener('change', () => void updateToolMode(t.toolName, sel.value, sel));
      actTd.appendChild(sel);
      tr.appendChild(actTd);

      tbody.appendChild(tr);
    }
  };

  const resetFormFromDetail = (nextDetail) => {
    detail = nextDetail;
    fieldValues.clear();
    dirtyFields.clear();
    storedSecrets.clear();
    secretUiState.clear();
    validationErrors = {};
    configPatchOverlay = {};
    pendingConfirmation = null;
    pendingTrustRetry = null;

    currentName = detail.name || '';
    currentEnv = (detail.env || 'dev').toLowerCase();
    if (!['dev', 'stage', 'prod'].includes(currentEnv)) currentEnv = 'dev';

    const nameIn = byId('edit-name');
    if (nameIn) nameIn.value = currentName;
    setEditNameError(null);
    const qpIn = byId('edit-quick-paste-input');
    const qpSt = byId('edit-quick-paste-status');
    if (qpIn) qpIn.value = '';
    if (qpSt) { qpSt.textContent = ''; qpSt.hidden = true; }

    if (Array.isArray(detail.secrets)) {
      for (const s of detail.secrets) {
        if (isRecord(s) && s.field) storedSecrets.set(s.field, s);
      }
    }

    if (isRecord(detail.config)) {
      editFlattenConfigToMap(fieldValues, detail.config);
    }

    const schema = effectiveSchema();
    ownedDiscoveryPointers = getDiscoveryOwnedPointers(schema);
    const secretList = Array.isArray(detail.secretFields) ? detail.secretFields : [];

    // Two-pass compile so initial schema values & defaults reveal conditional branches (like SSH tunnel auth).
    compiledFields = compileEditSchemaFields(schema, currentEnv, secretList, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }
    compiledFields = compileEditSchemaFields(schema, currentEnv, secretList, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }

    // Auto-expand SSH tunnel when sshTunnel.host (or jump.host) is already configured!
    const sshHost = fieldValues.get('/sshTunnel/host') || fieldValues.get('/jump/host') || '';
    sshTunnelExpanded = isNonEmptyString(sshHost, 255);
    advancedExpanded = compiledFields.some(f => f.advanced && !f.secret && !editIsEmptyVal(fieldValues.get(f.pointer)) && fieldValues.get(f.pointer) !== f.defaultValue);

    suggestionCtrl?.destroy();
    suggestionCtrl = createSuggestionController({
      win,
      doc,
      mode: 'edit',
      transport,
      getType: () => detail?.type || '',
      getEnv: () => currentEnv,
      getConfig: buildEditConfigPayload,
      getSecrets: collectHelperSecrets,
      getExisting: () => detail?.id || detail?.name || '',
      isDirty: () => dirty,
      isFieldDirty: ptr => dirtyFields.has(ptr),
      getFieldValue: ptr => fieldValues.get(ptr),
      getFieldDefault: ptr => compiledFields.find(f => f.pointer === ptr)?.defaultValue,
      setFieldValue: (ptr, val) => {
        fieldValues.set(ptr, val);
      },
      onUpdate: updateEditSuggestionsInPlace,
    });
    const notesSlot = byId('edit-helper-notes');
    if (notesSlot) editClearNode(notesSlot);

    syncHeaderAndStats();
    syncEnvCards();
    renderAllFieldSections();
    mountEditDiscoveryPickers();
    renderToolsTab();
    markDirty(false);
    syncEditQuickPastePlaceholder();
    // In edit mode, only schedule LOCAL suggestions on open; SERVICE never fires until dirty === true!
    suggestionCtrl?.schedule('local');
  };

  const applyInitialData = data => {
    if (!isRecord(data)) return;
    if (data.integrityWarning) {
      byId('edit-ready-body').hidden = true;
      byId('edit-connection-actions').hidden = true;
      byId('edit-header-meta').hidden = true;
      showError(data.integrityWarning, 'Review this connection in the GRAI console');
      return;
    }
    if (data.notFound) {
      byId('edit-ready-body').hidden = true;
      byId('edit-connection-actions').hidden = true;
      byId('edit-header-meta').hidden = true;
      byId('not-found-card').hidden = false;
      const reqId = data.requestedId || '';
      byId('not-found-title').textContent = reqId ? `No connection named ${reqId}` : 'Connection not found';
      byId('breadcrumb-name').textContent = reqId || 'Not found';
      byId('edit-name-heading').textContent = reqId;
      return;
    }
    byId('not-found-card').hidden = true;
    byId('edit-ready-body').hidden = false;
    byId('edit-connection-actions').hidden = false;
    byId('edit-header-meta').hidden = false;
    resetFormFromDetail(data);
  };

  const setBusy = nextBusy => {
    busy = nextBusy;
    byId('save-changes-button').disabled = busy || testing;
    byId('test-edit-button').disabled = busy || testing;
    byId('save-changes-button').setAttribute('aria-busy', String(busy));
    updateDirtyNote();
  };

  const onAccessToggle = async () => {
    if (!detail || destroyed) return;
    const swInput = byId('access-switch-input');
    const wantEnable = Boolean(swInput?.checked);
    showError('');
    try {
      await transport.requestHttp(
        'POST',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}/${wantEnable ? 'enable' : 'disable'}`,
        {},
      );
      if (destroyed) return;
      detail.enabled = wantEnable;
      detail.health = wantEnable ? { state: 'unknown' } : { state: 'disabled', checkedAt: new Date().toISOString() };
      syncHeaderAndStats();
      showToast(
        wantEnable ? 'success' : 'neutral',
        wantEnable ? `Enabled ${detail.name}` : `Disabled ${detail.name}`,
        wantEnable ? 'Agents can reach this connection from the next call.' : 'Tool modes and credentials are preserved.',
      );
    } catch (err) {
      if (swInput) swInput.checked = detail.enabled !== false;
      showError(err?.message || 'Could not toggle connection access.');
    }
  };

  const onHealthClick = async () => {
    if (!detail || detail.enabled === false || checkingHealth || destroyed) return;
    checkingHealth = true;
    showError('');
    syncHeaderAndStats();
    try {
      const res = await transport.requestHttp(
        'POST',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}/health`,
        {},
        {},
        EDIT_HEALTH_TIMEOUT_MS,
      );
      if (destroyed) return;
      if (isRecord(res?.health)) detail.health = res.health;
      const st = normalizeHealthState(detail.health?.state, detail.enabled);
      showToast(
        st === 'healthy' ? 'success' : (st === 'degraded' ? 'warning' : 'danger'),
        st === 'healthy' ? `${detail.name} is healthy` : `${detail.name} is ${st}`,
        detail.health?.message || (typeof detail.health?.latencyMs === 'number' ? `Responded in ${detail.health.latencyMs} ms` : ''),
      );
    } catch (err) {
      if (!destroyed) showToast('danger', 'Health check failed', err?.message || 'Could not check health.');
    } finally {
      checkingHealth = false;
      if (!destroyed) syncHeaderAndStats();
    }
  };

  const openTrustDialog = (conf, retryFn = null) => {
    pendingConfirmation = conf;
    pendingTrustRetry = retryFn;
    const dlg = byId('dlg-trust');
    byId('dlg-trust-t').textContent = conf.kind === 'host-key' ? 'Confirm SSH host key' : 'Confirmation required';
    byId('dlg-trust-d').textContent = conf.text || 'Compare the fingerprint shown by the server before trusting it.';
    const kv = byId('dlg-trust-kv');
    editClearNode(kv);
    const data = isRecord(conf.data) ? conf.data : {};
    const rows = [];
    if (data.host) rows.push(['Host', data.port ? `${data.host}:${data.port}` : String(data.host)]);
    if (data.keyType) rows.push(['Key type', String(data.keyType)]);
    if (data.fingerprint) rows.push(['SHA-256 fingerprint', String(data.fingerprint)]);
    for (const [k, v] of rows) {
      const row = doc.createElement('div');
      row.className = 'gw-kv__row';
      const dt = doc.createElement('dt');
      dt.className = 'gw-kv__key';
      dt.textContent = k;
      const dd = doc.createElement('dd');
      dd.className = 'gw-kv__value gw-mono';
      dd.textContent = v;
      row.appendChild(dt);
      row.appendChild(dd);
      kv.appendChild(row);
    }
    openDialog(dlg);
  };

  const runTestEdit = async (trustHostKey = false) => {
    if (!detail || testing || busy || destroyed) return;
    showError('');

    const valRes = validateSchemaFields({
      schema: effectiveSchema(),
      fields: compiledFields,
      values: fieldValues,
      secretState: secretUiState,
      storedSecrets,
      env: currentEnv,
      mode: 'edit',
    });
    if (!valRes.valid) {
      applyEditValidationFeedback(valRes, null);
      return;
    }
    validationErrors = {};
    syncEditInlineErrorsDom();

    testing = true;
    const testBtn = byId('test-edit-button');
    if (testBtn) {
      testBtn.disabled = true;
      testBtn.setAttribute('aria-busy', 'true');
      testBtn.textContent = 'Testing…';
    }
    byId('save-changes-button').disabled = true;

    try {
      const config = buildEditConfigPayload();
      const { secrets, secretSources } = collectOverriddenSecrets();
      const res = await transport.requestHttp(
        'POST',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}/test-edit`,
        {
          env: currentEnv,
          config,
          secrets,
          secretSources,
          trustHostKey,
        },
        {},
        EDIT_TEST_TIMEOUT_MS,
      );
      if (destroyed) return;

      // Merge any TOFU auto-trusted SSH host key into unsaved form state so Save pins it!
      if (isRecord(res?.autoTrustedConfigPatch)) {
        configPatchOverlay = editDeepMerge(configPatchOverlay, res.autoTrustedConfigPatch);
        editFlattenConfigToMap(fieldValues, res.autoTrustedConfigPatch);
        markDirty(true);
        renderAllFieldSections();
      }

      if (res?.ok === true) {
        const lat = typeof res.latencyMs === 'number' ? ` in ${res.latencyMs} ms` : '';
        const ver = res.serverVersion ? ` · ${res.serverVersion}` : '';
        const tofuNote = Array.isArray(res.autoTrustedHostKeys) && res.autoTrustedHostKeys.length > 0
          ? ' SSH host key auto-trusted — click Save changes to pin it.'
          : '';
        showToast('success', `Connection test passed${lat}`, `${detail.name}${ver}.${tofuNote}`);
      } else if (isRecord(res?.needsConfirmation)) {
        openTrustDialog(res.needsConfirmation);
      } else {
        const errMsg = res?.error?.message || res?.message || 'Connection test failed.';
        showToast('danger', 'Connection test failed', errMsg);
      }
    } catch (err) {
      if (!destroyed) showToast('danger', 'Connection test failed', err?.message || 'Could not test connection.');
    } finally {
      testing = false;
      if (!destroyed) {
        if (testBtn) {
          testBtn.disabled = busy;
          testBtn.setAttribute('aria-busy', 'false');
          testBtn.textContent = 'Test connection';
        }
        byId('save-changes-button').disabled = busy;
      }
    }
  };

  const onSaveChanges = async ev => {
    ev?.preventDefault?.();
    if (!detail || busy || testing || destroyed) return;
    showError('');

    const rawNameVal = (byId('edit-name')?.value || '').trim();
    const nameErr = validateConnectionName(rawNameVal);
    const valRes = validateSchemaFields({
      schema: effectiveSchema(),
      fields: compiledFields,
      values: fieldValues,
      secretState: secretUiState,
      storedSecrets,
      env: currentEnv,
      mode: 'edit',
    });
    if (nameErr || !valRes.valid) {
      applyEditValidationFeedback(valRes, nameErr);
      return;
    }
    validationErrors = {};
    setEditNameError(null);
    syncEditInlineErrorsDom();
    const nameVal = rawNameVal;

    setBusy(true);
    try {
      const config = buildEditConfigPayload();
      const { secrets, secretSources } = collectOverriddenSecrets();
      const updated = await transport.requestHttp(
        'PUT',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}`,
        {
          name: nameVal,
          env: currentEnv,
          config,
          secrets,
          secretSources,
        },
      );
      if (destroyed) return;
      resetFormFromDetail(updated);
      try {
        win.history?.replaceState?.(null, '', `/connections/${encodeURIComponent(updated.id || updated.name)}`);
      } catch { /* ignore restricted history */ }
      showToast('success', `Saved ${updated.name}`, 'Settings apply from the next call.');
    } catch (err) {
      if (!destroyed) showError(err?.message || 'Could not save connection changes.');
    } finally {
      if (!destroyed) setBusy(false);
    }
  };

  const updateToolMode = async (toolName, mode, selectEl = null) => {
    if (!detail || !toolName || !mode || destroyed) return;
    showError('');
    if (selectEl) selectEl.disabled = true;
    try {
      const res = await transport.requestHttp(
        'POST',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}/tools/mode`,
        { tool: toolName, mode },
      );
      if (destroyed) return;
      if (Array.isArray(res?.tools)) {
        detail.tools = res.tools;
      } else if (isRecord(res?.tool) && Array.isArray(detail.tools)) {
        detail.tools = detail.tools.map(t => (t.toolName === res.tool.toolName ? res.tool : t));
      }
      renderToolsTab();
      syncHeaderAndStats();
      const mm = MODE_META[String(mode).toUpperCase()] || { label: mode };
      showToast('success', `${toolName} set to ${mm.label}`, 'Applies from the next call.');
    } catch (err) {
      if (!destroyed) {
        showError(err?.message || `Could not update mode for ${toolName}.`);
        renderToolsTab();
      }
    }
  };

  const onBulkModeChange = async () => {
    const bulkSel = byId('tools-bulk-select');
    const mode = bulkSel?.value || '';
    if (!detail || !mode || destroyed) return;
    showError('');
    bulkSel.disabled = true;
    try {
      const res = await transport.requestHttp(
        'POST',
        `/api/connections/${encodeURIComponent(detail.id || detail.name)}/tools/mode`,
        { tool: '*', mode },
      );
      if (destroyed) return;
      if (Array.isArray(res?.tools)) detail.tools = res.tools;
      renderToolsTab();
      syncHeaderAndStats();
      showToast('success', 'Updated tool modes', mode === 'DEFAULT' ? 'Restored default tool modes.' : `Applied ${MODE_META[mode]?.label || mode} to eligible tools.`);
    } catch (err) {
      if (!destroyed) showError(err?.message || 'Could not update tool modes.');
    } finally {
      if (bulkSel) {
        bulkSel.value = '';
        bulkSel.disabled = false;
      }
    }
  };

  const openDeleteDialog = () => {
    if (!detail) return;
    const dlg = byId('dlg-delete-connection');
    byId('dlg-del-title').textContent = `Delete connection ${detail.name}?`;
    byId('dlg-del-desc').textContent = `Agents lose ${detail.name} on their next call. This cannot be undone.`;
    const secCount = storedSecrets.size;
    byId('dlg-del-secrets-note').textContent = secCount > 0
      ? `${secCount} encrypted secret${secCount === 1 ? '' : 's'} will be permanently erased from your local vault.`
      : 'No encrypted secrets are stored for this connection.';
    const pendCount = Number(detail.pendingApprovalsCount || 0);
    const pendAlert = byId('dlg-del-pending-alert');
    if (pendAlert) {
      pendAlert.hidden = pendCount <= 0;
      if (pendCount > 0) {
        byId('dlg-del-pending-title').textContent = `${pendCount} pending approval${pendCount === 1 ? ' is' : 's are'} denied`;
      }
    }
    const delErr = byId('dlg-del-error');
    if (delErr) delErr.hidden = true;
    const confirmBtn = byId('confirm-delete-button');
    if (confirmBtn) {
      confirmBtn.textContent = `Delete connection ${detail.name}`;
      confirmBtn.disabled = false;
    }
    openDialog(dlg);
  };

  const onConfirmDelete = async () => {
    if (!detail || destroyed) return;
    const confirmBtn = byId('confirm-delete-button');
    const delErr = byId('dlg-del-error');
    if (confirmBtn) confirmBtn.disabled = true;
    if (delErr) delErr.hidden = true;
    try {
      await transport.requestHttp('DELETE', `/api/connections/${encodeURIComponent(detail.id || detail.name)}`);
      if (destroyed) return;
      closeDialog(byId('dlg-delete-connection'));
      showToast('success', `Deleted ${detail.name}`, 'Redirecting to Connections…');
      if (win.location && typeof win.location.assign === 'function') {
        win.location.assign('/console');
      }
    } catch (err) {
      if (confirmBtn) confirmBtn.disabled = false;
      if (delErr) {
        delErr.textContent = err?.message || 'Could not delete connection.';
        delErr.hidden = false;
      }
    }
  };

  // GRAI's page carries no connection: it reads the one its address names through GRAI's
  // API, which needs the session's token from this origin's storage.
  const loadDetail = async connectionId => {
    const requestedId = isNonEmptyString(connectionId, 128) ? connectionId : '';
    if (!requestedId) {
      applyInitialData({ notFound: true, requestedId: '' });
      return;
    }
    byId('edit-ready-body').hidden = true;
    byId('edit-connection-actions').hidden = true;
    byId('edit-header-meta').hidden = true;
    try {
      const data = await transport.requestHttp('GET', `/api/connections/${encodeURIComponent(requestedId)}`);
      if (destroyed || detail) return;
      applyInitialData(data);
      // A CLI request opens the dialog for this connection only. The
      // separate confirm button is the only action that sends DELETE.
      if (detail?.id === requestedId && new URLSearchParams(win.location?.search).get('delete') === '1') {
        openDeleteDialog();
      }
    } catch (err) {
      if (destroyed || detail) return;
      if (err?.status === 404) {
        applyInitialData({ notFound: true, requestedId });
      } else {
        showError(err?.message || 'GRAI did not answer.', 'Could not load the connection');
      }
    }
  };

  const transport = createTransport(win, {
    ...options,
    appInfo: { name: 'GRAI connection edit', version: '0.7.1' },
    displayModes: ['fullscreen', 'inline'],
    onReady({ mode, bootstrap }) {
      syncThemeButtons();
      if (mode === 'loopback' && bootstrap?.initialData === undefined) {
        void loadDetail(bootstrap?.connectionId);
      }
    },
    onInitialData(data) {
      applyInitialData(data);
    },
    onHostContextChanged() {
      syncThemeButtons();
    },
    onError(err) {
      showError(err?.message || 'Unable to connect to GRAI.');
    },
    onDestroy() {
      destroy();
    },
  });

  // Event listeners
  const onNameInput = () => {
    currentName = byId('edit-name').value;
    setEditNameError(validateConnectionName(currentName));
    markDirty(true);
  };
  const onEditQuickPasteApply = () => applyEditQuickPaste();
  const onEditQuickPasteKeyDown = ev => {
    if (ev?.key === 'Enter') {
      ev.preventDefault?.();
      applyEditQuickPaste();
    }
  };
  const onEditQuickPasteEvent = ev => {
    const pasted = ev?.clipboardData?.getData?.('text') || '';
    if (pasted && parseConnectionString(pasted, detail?.type || '').matched) {
      ev.preventDefault?.();
      applyEditQuickPaste(pasted);
    }
  };
  const onEnvRadio = envVal => () => {
    currentEnv = envVal;
    syncEnvCards();
    const envBadge = byId('edit-env-badge');
    if (envBadge) {
      envBadge.className = `gw-env gw-env--${envVal}`;
      envBadge.textContent = envVal.toUpperCase();
    }
    const schema = effectiveSchema();
    applyEnvDefaultsToMap(schema, fieldValues, envVal, dirtyFields);
    const secretList = Array.isArray(detail?.secretFields) ? detail.secretFields : [];
    compiledFields = compileEditSchemaFields(schema, currentEnv, secretList, fieldValues);
    for (const f of compiledFields) {
      if (f.secret || fieldValues.has(f.pointer)) continue;
      if (f.defaultValue !== undefined) fieldValues.set(f.pointer, f.defaultValue);
    }
    markDirty(true);
    renderAllFieldSections();
    for (const p of activePickers) p.picker.sync?.();
    suggestionCtrl?.schedule('both');
  };
  const onSshToggle = () => { sshTunnelExpanded = !sshTunnelExpanded; syncDisclosures(); };
  const onAdvToggle = () => { advancedExpanded = !advancedExpanded; syncDisclosures(); };
  const onTabSettings = () => selectTab('settings');
  const onTabTools = () => selectTab('tools');
  const onDiscard = () => {
    if (!detail) return;
    showError('');
    resetFormFromDetail(detail);
    showToast('neutral', 'Changes discarded', `Restored saved settings for ${detail.name}.`);
  };
  const onTestClick = () => void runTestEdit(false);
  const onTrustConfirm = () => {
    if (!pendingConfirmation) return;
    const retryFn = pendingTrustRetry;
    if (pendingConfirmation && isRecord(pendingConfirmation.configPatch)) {
      configPatchOverlay = editDeepMerge(configPatchOverlay, pendingConfirmation.configPatch);
      editFlattenConfigToMap(fieldValues, pendingConfirmation.configPatch);
      markDirty(true);
      renderAllFieldSections();
    }
    closeDialog(byId('dlg-trust'));
    pendingConfirmation = null;
    pendingTrustRetry = null;
    if (typeof retryFn === 'function') retryFn();
    else void runTestEdit(true);
  };
  const onTrustClose = () => { closeDialog(byId('dlg-trust')); pendingConfirmation = null; pendingTrustRetry = null; };
  const onDelClose = () => closeDialog(byId('dlg-delete-connection'));
  const onThemeToggle = () => {
    const { resolved } = transport.theme.get();
    transport.theme.set({ theme: resolved.theme === 'dark' ? 'light' : 'dark' });
    syncThemeButtons();
  };
  const onContrastToggle = () => {
    const { resolved } = transport.theme.get();
    transport.theme.set({ contrast: resolved.contrast === 'more' ? 'normal' : 'more' });
    syncThemeButtons();
  };

  byId('edit-name')?.addEventListener('input', onNameInput);
  byId('edit-quick-paste-apply-btn')?.addEventListener('click', onEditQuickPasteApply);
  byId('edit-quick-paste-input')?.addEventListener('keydown', onEditQuickPasteKeyDown);
  byId('edit-quick-paste-input')?.addEventListener('paste', onEditQuickPasteEvent);
  const envHandlers = ['dev', 'stage', 'prod'].map(v => {
    const el = byId(`env-radio-${v}`);
    const fn = onEnvRadio(v);
    el?.addEventListener('change', fn);
    return [el, fn];
  });
  byId('access-switch-input')?.addEventListener('change', onAccessToggle);
  byId('edit-health-pill')?.addEventListener('click', onHealthClick);
  byId('ssh-tunnel-toggle')?.addEventListener('click', onSshToggle);
  byId('advanced-toggle')?.addEventListener('click', onAdvToggle);
  byId('tab-settings')?.addEventListener('click', onTabSettings);
  byId('tab-tools')?.addEventListener('click', onTabTools);
  byId('edit-settings-form')?.addEventListener('submit', onSaveChanges);
  byId('save-changes-button')?.addEventListener('click', onSaveChanges);
  byId('discard-button')?.addEventListener('click', onDiscard);
  byId('test-edit-button')?.addEventListener('click', onTestClick);
  byId('tools-bulk-select')?.addEventListener('change', onBulkModeChange);
  byId('open-delete-dialog-btn')?.addEventListener('click', openDeleteDialog);
  byId('confirm-delete-button')?.addEventListener('click', onConfirmDelete);
  byId('dlg-del-close')?.addEventListener('click', onDelClose);
  byId('dlg-del-cancel')?.addEventListener('click', onDelClose);
  byId('dlg-trust-close')?.addEventListener('click', onTrustClose);
  byId('dlg-trust-cancel')?.addEventListener('click', onTrustClose);
  byId('dlg-trust-confirm')?.addEventListener('click', onTrustConfirm);
  byId('theme-toggle-button')?.addEventListener('click', onThemeToggle);
  byId('contrast-toggle-button')?.addEventListener('click', onContrastToggle);

  syncThemeButtons();
  selectTab(win.location?.hash === '#tools' ? 'tools' : 'settings');
  updateDirtyNote();

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    for (const tid of toastTimers) win.clearTimeout(tid);
    toastTimers.clear();
    suggestionCtrl?.destroy();
    suggestionCtrl = null;
    destroyEditPickers();
    transport.destroy();
    byId('edit-name')?.removeEventListener('input', onNameInput);
    byId('edit-quick-paste-apply-btn')?.removeEventListener('click', onEditQuickPasteApply);
    byId('edit-quick-paste-input')?.removeEventListener('keydown', onEditQuickPasteKeyDown);
    byId('edit-quick-paste-input')?.removeEventListener('paste', onEditQuickPasteEvent);
    for (const [el, fn] of envHandlers) el?.removeEventListener('change', fn);
    byId('access-switch-input')?.removeEventListener('change', onAccessToggle);
    byId('edit-health-pill')?.removeEventListener('click', onHealthClick);
    byId('ssh-tunnel-toggle')?.removeEventListener('click', onSshToggle);
    byId('advanced-toggle')?.removeEventListener('click', onAdvToggle);
    byId('tab-settings')?.removeEventListener('click', onTabSettings);
    byId('tab-tools')?.removeEventListener('click', onTabTools);
    byId('edit-settings-form')?.removeEventListener('submit', onSaveChanges);
    byId('save-changes-button')?.removeEventListener('click', onSaveChanges);
    byId('discard-button')?.removeEventListener('click', onDiscard);
    byId('test-edit-button')?.removeEventListener('click', onTestClick);
    byId('tools-bulk-select')?.removeEventListener('change', onBulkModeChange);
    byId('open-delete-dialog-btn')?.removeEventListener('click', openDeleteDialog);
    byId('confirm-delete-button')?.removeEventListener('click', onConfirmDelete);
    byId('dlg-del-close')?.removeEventListener('click', onDelClose);
    byId('dlg-del-cancel')?.removeEventListener('click', onDelClose);
    byId('dlg-trust-close')?.removeEventListener('click', onTrustClose);
    byId('dlg-trust-cancel')?.removeEventListener('click', onTrustClose);
    byId('dlg-trust-confirm')?.removeEventListener('click', onTrustConfirm);
    byId('theme-toggle-button')?.removeEventListener('click', onThemeToggle);
    byId('contrast-toggle-button')?.removeEventListener('click', onContrastToggle);
  }

  return { destroy, transport, selectTab, applyInitialData, runTestEdit };
}

if (typeof window !== 'undefined' && window.document?.getElementById?.('connection-edit-page')) {
  mountConnectionEdit(window);
}
