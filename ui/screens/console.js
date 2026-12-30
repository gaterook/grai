import {
  clientApp,
  createLogoBadge,
  createTransport,
  fallbackIconUrlForType,
  inspectionWarning,
  isRecord,
  maskedNotice,
  pickIconSrc,
  renderInspectedText,
  requestTextNotice,
} from './transport.js';

import { mountActivity } from './activity.js';
import { mountOverview } from './overview.js';
import { renderInsights } from './insights.js';

const TABS = ['overview', 'connections', 'clients', 'approvals', 'activity', 'setup'];
const HEALTH_CHECK_ALL_TIMEOUT_MS = 35_000;
const HEALTH_CHECK_ONE_TIMEOUT_MS = 20_000;
const CONSOLE_AI_PROMPTS = Object.freeze([
  'Analyze this repo and connect missing services in GRAI',
  'Check GRAI connection health and fix unreachable services',
  'Connect a private database through an SSH tunnel',
]);

function isPrivateOrInternalTarget(target) {
  const raw = String(target || '').split(' via ')[0].trim().toLowerCase();
  if (!raw) return false;
  const host = raw.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split(/[/?#]/)[0].split('@').pop().replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  if (!host) return false;
  if (/^10\./.test(host) || /^192\.168\./.test(host) || /^172\.(?:1[6-9]|2\d|3[01])\./.test(host)) return true;
  return ['.internal', '.local', '.corp', '.lan', '.private', '.home.arpa', '.svc.cluster.local'].some(s => host.endsWith(s));
}

function clearNode(node) {
  if (typeof node.replaceChildren === 'function') node.replaceChildren();
  else node.textContent = '';
}

function makeCell(doc, text, className = '') {
  const td = doc.createElement('td');
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function normalizeUiHealthState(rawState, enabled) {
  if (enabled === false) return 'disabled';
  const s = String(rawState || 'unknown').trim().toLowerCase();
  if (s === 'ok' || s === 'healthy') return 'healthy';
  if (s === 'degraded' || s === 'slow') return 'degraded';
  if (s === 'unhealthy' || s === 'unreachable' || s === 'error' || s === 'failed') return 'unhealthy';
  if (s === 'disabled') return 'disabled';
  if (s === 'idle') return 'idle';
  return 'unknown';
}

function toolErrorText(response) {
  if (!isRecord(response) || !Array.isArray(response.content)) return '';
  return response.content
    .filter(b => isRecord(b) && typeof b.text === 'string' && b.text.trim())
    .map(b => b.text.trim())
    .join('\n')
    .slice(0, 1000);
}

export function mountConsole(win, options = {}) {
  const doc = win.document;
  const byId = id => doc.getElementById(id);

  let activeTab = 'overview';
  let generation = 0;
  let connections = [];
  let approvals = [];
  let activity = [];
  let auditChain = null;
  let clients = [];
  let statusInfo = null;
  let checkingAll = false;
  const checkingIds = new Set();
  const changingConnections = new Set();
  const expandedActivity = new Set();
  const activityDetails = new Map();
  let autoHealthTriggered = false;
  let destroyed = false;

  const showNotice = msg => {
    const el = byId('console-notice');
    if (!el) return;
    el.textContent = msg;
    el.hidden = !msg;
  };
  const showError = msg => {
    byId('console-error-message').textContent = msg;
    byId('console-error').hidden = !msg;
  };

  const revealTab = () => {
    const list = byId('console-tabs');
    const tab = byId('tab-' + activeTab);
    if (list.scrollWidth > list.clientWidth) {
      const box = list.getBoundingClientRect();
      const item = tab.getBoundingClientRect();
      list.scrollLeft += Math.min(0, item.left - box.left) + Math.max(0, item.right - box.right);
    }
  };

  const selectTab = (name, navigate = true) => {
    if (!TABS.includes(name)) return;
    if (navigate && name !== activeTab && transport.mode === 'loopback') {
      win.history?.pushState(null, '', '#' + name);
      win.scrollTo?.(0, 0);
    }
    activeTab = name;
    explorer.activate(name === 'activity');
    if (name === 'overview') overview.redraw();
    for (const t of TABS) {
      const tabBtn = byId(`tab-${t}`);
      const panel = byId(`panel-${t}`);
      const selected = t === name;
      tabBtn?.setAttribute('aria-selected', String(selected));
      tabBtn?.setAttribute('tabindex', selected ? '0' : '-1');
      if (panel) panel.hidden = !selected;
    }
    revealTab();
  };

  const syncThemeButtons = () => {
    const { theme, contrast, resolved } = transport.theme.get();
    byId('theme-choice').value = theme;
    byId('contrast-choice').value = contrast;
    const darkBtn = byId('theme-toggle-button');
    const contrastBtn = byId('contrast-toggle-button');
    darkBtn.setAttribute('aria-pressed', String(resolved.theme === 'dark'));
    darkBtn.title = resolved.theme === 'dark' ? 'Light mode' : 'Dark mode';
    contrastBtn.setAttribute('aria-pressed', String(resolved.contrast === 'more'));
  };

  const copyPromptToClipboard = async (promptText, chipBtn) => {
    try {
      const clip = win.navigator?.clipboard;
      await clip.writeText(promptText);
    } catch {
      showError('Clipboard unavailable. Select the prompt and copy it manually.');
      return;
    }
    if (!chipBtn || destroyed) return;
    chipBtn.setAttribute('data-copied', 'true');
    const orig = chipBtn.getAttribute('data-prompt-text') || promptText;
    chipBtn.textContent = `Copied: ${orig}`;
    win.setTimeout(() => {
      if (destroyed) return;
      chipBtn.removeAttribute('data-copied');
      chipBtn.textContent = orig;
    }, 1800);
  };

  const renderPromptChips = container => {
    if (!container) return;
    clearNode(container);
    for (const promptText of CONSOLE_AI_PROMPTS) {
      const chip = doc.createElement('button');
      chip.type = 'button';
      chip.className = 'grai-prompt-chip';
      chip.setAttribute('data-prompt-text', promptText);
      chip.setAttribute('title', 'Click to copy prompt for your AI assistant');
      chip.textContent = promptText;
      chip.addEventListener('click', () => void copyPromptToClipboard(promptText, chip));
      container.appendChild(chip);
    }
  };

  const renderQuickActions = () => {
    const pendingList = approvals.filter(a => a.status === 'pending');
    const unhealthyList = connections.filter(c => c.enabled !== false && normalizeUiHealthState(c.health?.state, c.enabled) === 'unhealthy');
    const privateUnhealthy = unhealthyList.filter(c => !String(c.target || '').includes(' via ') && isPrivateOrInternalTarget(c.target || c.host));

    const buildButtons = (container, includeVerify) => {
      if (!container) return;
      clearNode(container);

      if (pendingList.length > 0) {
        const revBtn = doc.createElement('button');
        revBtn.type = 'button';
        revBtn.className = 'gw-btn gw-btn--approve gw-btn--sm';
        revBtn.setAttribute('data-quick-action', 'review-approvals');
        revBtn.textContent = `Review ${pendingList.length} pending approval${pendingList.length === 1 ? '' : 's'}`;
        revBtn.addEventListener('click', () => selectTab('approvals'));
        container.appendChild(revBtn);
      }

      if (connections.length > 0) {
        const healthBtn = doc.createElement('button');
        healthBtn.type = 'button';
        healthBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
        healthBtn.setAttribute('data-quick-action', 'check-all-health');
        healthBtn.disabled = checkingAll;
        healthBtn.textContent = checkingAll ? 'Checking health…' : 'Check all health';
        healthBtn.addEventListener('click', () => void checkAllHealth());
        container.appendChild(healthBtn);
      }

      const addBtn = doc.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
      addBtn.setAttribute('data-quick-action', 'add-connection');
      addBtn.textContent = 'Add connection (supports SSH tunnel)';
      addBtn.addEventListener('click', () => onAddConnection());
      container.appendChild(addBtn);

      if (includeVerify) {
        const verBtn = doc.createElement('button');
        verBtn.type = 'button';
        verBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
        verBtn.setAttribute('data-quick-action', 'verify-chain');
        verBtn.textContent = 'Verify audit chain';
        verBtn.addEventListener('click', () => {
          selectTab('activity');
          void verifyAuditChain();
        });
        container.appendChild(verBtn);
      }
    };

    buildButtons(byId('connections-quick-actions'), false);
    buildButtons(byId('setup-quick-actions'), true);

    const callout = byId('connections-unhealthy-callout');
    if (callout) {
      callout.hidden = unhealthyList.length === 0;
      if (unhealthyList.length > 0) {
        const names = unhealthyList.map(c => c.name || c.id).filter(Boolean).join(', ');
        byId('connections-unhealthy-title').textContent = `${unhealthyList.length} unhealthy connection${unhealthyList.length === 1 ? '' : 's'}: ${names}`;
        byId('connections-unhealthy-body').textContent = privateUnhealthy.length > 0
          ? `Private host unreachable directly (${privateUnhealthy.map(c => c.target || c.host).join(', ')}). Configure an SSH tunnel in Add connection (SSH host keys auto-trust on first use) or check your VPN.`
          : 'Re-check health or inspect credentials/network settings in Add connection.';
        const actWrap = byId('connections-unhealthy-actions');
        if (actWrap) {
          clearNode(actWrap);
          const recheckBtn = doc.createElement('button');
          recheckBtn.type = 'button';
          recheckBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
          recheckBtn.setAttribute('data-quick-action', 'recheck-unhealthy');
          recheckBtn.textContent = 'Re-check unhealthy';
          recheckBtn.addEventListener('click', () => {
            for (const c of unhealthyList) void checkSingleHealth(c);
          });
          actWrap.appendChild(recheckBtn);

          if (privateUnhealthy.length > 0) {
            const tunBtn = doc.createElement('button');
            tunBtn.type = 'button';
            tunBtn.className = 'gw-btn gw-btn--primary gw-btn--sm';
            tunBtn.setAttribute('data-quick-action', 'add-ssh-tunnel');
            tunBtn.textContent = 'Add SSH tunnel';
            tunBtn.addEventListener('click', () => onAddConnection());
            actWrap.appendChild(tunBtn);
          }
        }
      }
    }

    byId('connections-quick-actions').hidden = !connections.length;
    renderPromptChips(byId('setup-prompt-chips'));
  };

  const renderConnections = () => {
    byId('count-connections').textContent = String(connections.length);
    const checkAllBtn = byId('check-health-button');
    if (checkAllBtn) {
      checkAllBtn.disabled = checkingAll || connections.length === 0;
      checkAllBtn.textContent = checkingAll ? 'Checking health…' : 'Check health';
      checkAllBtn.setAttribute('aria-busy', String(checkingAll));
    }
    const wrap = byId('connections-table-wrap');
    const empty = byId('connections-empty');
    const tbody = byId('connections-tbody');
    clearNode(tbody);
    byId('add-connection-button').hidden = byId('check-health-button').hidden = !connections.length;
    wrap.hidden = connections.length === 0;
    empty.hidden = connections.length > 0;

    for (const conn of connections) {
      const tr = doc.createElement('tr');
      const connKey = conn.id || conn.name || '';
      const editHref = connKey ? `/connections/${encodeURIComponent(connKey)}` : '';
      const enabled = conn.enabled !== false;
      const isChecking = enabled && (checkingAll || checkingIds.has(connKey) || (conn.name && checkingIds.has(conn.name)));
      const targetText = conn.target || conn.host || '—';

      const nameTd = doc.createElement('td');
      nameTd.className = 'gw-table__cell--mono grai-col-name';
      const nameStack = doc.createElement('div');
      nameStack.className = 'grai-conn-cell';
      const nameWrap = editHref ? doc.createElement('a') : doc.createElement('span');
      nameWrap.className = editHref ? 'grai-conn-name grai-conn-link' : 'grai-conn-name';
      if (editHref) {
        nameWrap.setAttribute('href', editHref);
        nameWrap.setAttribute('data-action', 'edit-connection');
      }
      const iconSrc = pickIconSrc(
        transport.mode,
        conn.iconUrl || fallbackIconUrlForType(conn.type, conn.mark),
        conn.iconDataUri,
      );
      const logo = createLogoBadge(doc, iconSrc);
      if (logo) nameWrap.appendChild(logo);
      const nameSpan = doc.createElement('span');
      nameSpan.className = 'grai-conn-name__text';
      nameSpan.textContent = conn.name || '—';
      nameWrap.appendChild(nameSpan);
      nameStack.appendChild(nameWrap);
      if (targetText && targetText !== '—') {
        const subTarget = doc.createElement('span');
        subTarget.className = 'grai-conn-subtarget';
        subTarget.textContent = targetText;
        subTarget.setAttribute('title', targetText);
        nameStack.appendChild(subTarget);
      }
      nameTd.appendChild(nameStack);
      tr.appendChild(nameTd);
      const access = makeCell(doc, '', 'grai-col-access');
      access.appendChild(accessSwitch(conn, 'list'));
      tr.appendChild(access);

      tr.appendChild(makeCell(doc, conn.typeName || conn.type || '—', 'grai-col-type'));

      const envTd = doc.createElement('td');
      envTd.className = 'grai-col-env';
      const env = (conn.env || 'dev').toLowerCase();
      const envBadge = doc.createElement('span');
      envBadge.className = `gw-env gw-env--${['dev', 'stage', 'prod'].includes(env) ? env : 'dev'}`;
      envBadge.textContent = env.toUpperCase();
      envTd.appendChild(envBadge);
      tr.appendChild(envTd);

      const targetTd = doc.createElement('td');
      targetTd.className = 'gw-table__cell--mono grai-col-target';
      const targetSpan = doc.createElement('span');
      targetSpan.className = 'grai-target-text';
      targetSpan.textContent = targetText;
      if (targetText && targetText !== '—') {
        targetSpan.setAttribute('title', targetText);
      }
      targetTd.appendChild(targetSpan);
      tr.appendChild(targetTd);

      const healthTd = doc.createElement('td');
      healthTd.className = 'grai-col-health';
      const healthWrap = doc.createElement('div');
      healthWrap.className = 'grai-health-cell';
      const healthBadge = doc.createElement('span');
      if (isChecking) {
        healthBadge.className = 'gw-badge gw-badge--neutral grai-health-checking';
        healthBadge.textContent = 'checking…';
        healthWrap.appendChild(healthBadge);
      } else {
        const healthState = normalizeUiHealthState(conn.health?.state, conn.enabled);
        const healthTone = healthState === 'healthy' ? 'success'
          : healthState === 'degraded' ? 'warning'
            : healthState === 'unhealthy' ? 'danger'
              : 'neutral';
        healthBadge.className = `gw-badge gw-badge--${healthTone}`;
        const rawLat = conn.health?.latencyMs ?? conn.healthLatencyMs;
        const hasLat = typeof rawLat === 'number' && Number.isFinite(rawLat) && (healthState === 'healthy' || healthState === 'degraded');
        healthBadge.textContent = hasLat ? `${healthState} · ${rawLat} ms` : healthState;

        const message = String(conn.health?.message || conn.healthMessage || '').trim();
        const serverVer = String(conn.health?.serverVersion || '').trim();
        const checkedAt = String(conn.health?.checkedAt || conn.healthCheckedAt || '').trim();
        const tooltipParts = [];
        if (serverVer) tooltipParts.push(`Version: ${serverVer}`);
        if (message) tooltipParts.push(message);
        if (checkedAt) tooltipParts.push(`Checked: ${checkedAt}`);
        if (tooltipParts.length > 0) {
          healthBadge.setAttribute('title', tooltipParts.join('\n'));
        }
        healthWrap.appendChild(healthBadge);

        if (message && (healthState === 'unhealthy' || healthState === 'degraded')) {
          const detail = doc.createElement('span');
          detail.className = `grai-health-detail grai-health-detail--${healthState === 'unhealthy' ? 'danger' : 'warning'}`;
          detail.textContent = message;
          detail.setAttribute('title', message);
          healthWrap.appendChild(detail);
        }
      }
      healthTd.appendChild(healthWrap);
      tr.appendChild(healthTd);

      const credTd = doc.createElement('td');
      credTd.className = 'grai-col-creds';
      credTd.textContent = conn.credentialsStatus || (conn.hasCredentials ? 'stored' : 'none');
      tr.appendChild(credTd);

      const actTd = doc.createElement('td');
      actTd.className = 'gw-table__cell--actions grai-col-actions';
      const actRow = doc.createElement('div');
      actRow.className = 'grai-row-actions';

      if (editHref) {
        const editBtn = doc.createElement('a');
        editBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
        editBtn.setAttribute('href', editHref);
        editBtn.setAttribute('data-action', 'edit');
        editBtn.textContent = 'Edit';
        actRow.appendChild(editBtn);
      }

      const checkBtn = doc.createElement('button');
      checkBtn.type = 'button';
      checkBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
      checkBtn.setAttribute('data-action', 'check-health');
      checkBtn.textContent = isChecking ? 'Checking…' : 'Check';
      checkBtn.disabled = !enabled || isChecking;
      checkBtn.addEventListener('click', () => void checkSingleHealth(conn));
      actRow.appendChild(checkBtn);

      actTd.appendChild(actRow);
      tr.appendChild(actTd);

      tbody.appendChild(tr);
    }
    renderQuickActions();
  };

  const renderApprovals = () => {
    const pendingList = approvals.filter(a => a.status === 'pending');
    byId('count-approvals').textContent = String(statusInfo?.pendingApprovals ?? pendingList.length);
    const listEl = byId('approvals-list');
    const empty = byId('approvals-empty');
    clearNode(listEl);
    empty.hidden = approvals.length > 0;

    for (const entry of approvals) {
      const item = entry.tampered === true ? {
        handle: entry.handle, status: entry.status, canDecline: entry.canDecline === true,
        tampered: true, actionText: "This request changed outside GRAI. GRAI won't run it.",
      } : entry;
      const card = doc.createElement('article');
      card.className = 'gw-card';
      card.setAttribute('data-approval-handle', item.handle || '');

      const header = doc.createElement('header');
      header.className = 'gw-card__header';
      const heading = doc.createElement('div');
      heading.className = 'gw-card__heading';
      const titleRow = doc.createElement('div');
      titleRow.className = 'grai-row';
      const itemIconSrc = pickIconSrc(
        transport.mode,
        item.iconUrl || fallbackIconUrlForType(item.connectorType),
        item.iconDataUri,
      );
      const itemLogo = createLogoBadge(doc, itemIconSrc);
      if (itemLogo) titleRow.appendChild(itemLogo);
      const title = doc.createElement('h3');
      title.className = 'gw-card__title';
      title.textContent = item.tampered ? 'Request blocked' : `${item.tool || 'Action'} · ${item.connection || ''}`;
      titleRow.appendChild(title);
      const desc = doc.createElement('p');
      desc.className = 'gw-card__description gw-mono';
      desc.textContent = `${item.handle || ''}${item.digest ? ` · ${item.digest}` : ''}`;
      heading.appendChild(titleRow);
      heading.appendChild(desc);

      const badges = doc.createElement('div');
      badges.className = 'grai-row';
      const env = (item.environment || 'dev').toLowerCase();
      const envBadge = doc.createElement('span');
      envBadge.className = `gw-env gw-env--${['dev', 'stage', 'prod'].includes(env) ? env : 'dev'}`;
      envBadge.textContent = env.toUpperCase();
      const statusBadge = doc.createElement('span');
      const tone = item.status === 'pending' ? 'warning'
        : item.status === 'approved' || item.status === 'completed' ? 'success'
          : item.status === 'rejected' || item.status === 'failed' ? 'danger'
            : 'neutral';
      statusBadge.className = `gw-badge gw-badge--${tone}`;
      statusBadge.textContent = item.status || 'pending';
      if (!item.tampered) badges.appendChild(envBadge);
      badges.appendChild(statusBadge);
      header.appendChild(heading);
      header.appendChild(badges);
      card.appendChild(header);

      const body = doc.createElement('div');
      body.className = 'gw-card__body gw-stack gw-stack--sm';
      const preWrap = doc.createElement('div');
      preWrap.className = 'gw-code-block gw-code-block--wrap';
      const codeBody = doc.createElement('div');
      codeBody.className = 'gw-code-block__body';
      const pre = doc.createElement('pre');
      pre.className = 'gw-code-block__pre';
      const code = doc.createElement('code');
      const inspected = renderInspectedText(
        doc,
        code,
        item.request?.text || item.actionText || '',
        item.request?.segments || null,
      );
      pre.appendChild(code);
      codeBody.appendChild(pre);
      preWrap.appendChild(codeBody);

      const warnText = inspectionWarning(
        Math.max(item.request?.hiddenChars ?? 0, inspected.hiddenChars),
        Math.max(item.request?.confusables ?? 0, inspected.confusables),
        Math.max(item.request?.blankRuns ?? 0, inspected.blankRuns),
      );
      if (warnText) {
        const warn = doc.createElement('div');
        warn.className = 'gw-alert gw-alert--warning gw-alert--compact';
        const content = doc.createElement('div');
        content.className = 'gw-alert__content';
        const p = doc.createElement('p');
        p.className = 'gw-alert__body';
        p.textContent = warnText;
        content.appendChild(p);
        warn.appendChild(content);
        body.appendChild(warn);
      }
      body.appendChild(preWrap);
      for (const note of [requestTextNotice(item.request, transport.mode === 'loopback'), maskedNotice(item.request?.masked)]) {
        if (!note) continue;
        const p = doc.createElement('p');
        p.className = 'gw-text-small grai-muted';
        p.textContent = note;
        body.appendChild(p);
      }
      // GRAI approves only what the person saw in full: an item shortened or masked for
      // the list opens the request instead.
      const reviewInFull = transport.mode === 'loopback'
        && (item.request?.truncated === true || item.request?.shownInFull === false || item.canApprove === false);

      if (item.status === 'pending') {
        const commentInput = doc.createElement('input');
        commentInput.className = 'gw-input gw-input--sm';
        commentInput.type = 'text';
        commentInput.placeholder = 'Optional reviewer comment…';
        body.appendChild(commentInput);

        const footer = doc.createElement('footer');
        footer.className = 'gw-card__footer gw-card__actions';
        const declineBtn = doc.createElement('button');
        declineBtn.type = 'button';
        declineBtn.className = 'gw-btn gw-btn--danger gw-btn--sm';
        declineBtn.textContent = 'Decline';
        declineBtn.addEventListener('click', () => void decideApproval(item, 'decline', commentInput.value.trim()));

        const approveBtn = doc.createElement('button');
        approveBtn.type = 'button';
        approveBtn.className = 'gw-btn gw-btn--approve gw-btn--sm';
        // Inside an AI host the console shares the model's MCP connection, so it opens
        // the request in GRAI, where only the person approves.
        approveBtn.textContent = transport.mode === 'loopback' ? 'Approve' : 'Approve in GRAI';
        if (reviewInFull) {
          approveBtn.textContent = 'Review all of it';
          approveBtn.disabled = item.request?.reviewable === false;
          approveBtn.addEventListener('click', () => {
            win.location?.assign(`/approvals?id=${encodeURIComponent(item.handle || '')}`);
          });
        } else {
          approveBtn.addEventListener('click', () => void decideApproval(item, 'approve', commentInput.value.trim()));
        }

        if (item.canDecline !== false) footer.appendChild(declineBtn);
        if (!item.tampered) footer.appendChild(approveBtn);
        card.appendChild(body);
        card.appendChild(footer);
      } else {
        card.appendChild(body);
      }

      listEl.appendChild(card);
    }
    renderQuickActions();
  };

  const renderAuditChainBadge = () => {
    const badge = byId('audit-chain-badge');
    if (!auditChain) {
      badge.textContent = 'Chain not verified';
      badge.className = 'gw-badge gw-badge--neutral';
      return;
    }
    if (auditChain.valid === true) {
      const head = auditChain.headHash ? ` · ${String(auditChain.headHash).slice(0, 12)}` : '';
      badge.textContent = `Chain verified · ${auditChain.entries ?? activity.length} entries${head}`;
      badge.className = 'gw-badge gw-badge--success';
    } else {
      badge.textContent = `Chain mismatch${auditChain.brokenAt !== undefined ? ` at #${auditChain.brokenAt}` : ''}`;
      badge.className = 'gw-badge gw-badge--danger';
    }
  };

  const activityKeyFor = (entry, idx) => {
    const kind = entry.kind || 'tool_call';
    if (entry.id !== undefined && entry.id !== null && String(entry.id) !== '') {
      return `${kind}:${entry.id}`;
    }
    return `${kind}:idx:${idx}:${entry.hash || entry.timestamp || ''}`;
  };

  const fallbackDetailFromEntry = entry => ({
    id: entry.id ?? 0,
    kind: entry.kind || 'tool_call',
    callId: entry.callId || '',
    timestamp: entry.timestamp || '',
    client: entry.client || '',
    connection: entry.connection || '',
    connectionType: entry.connectionType || '',
    connectionEnv: entry.connectionEnv || entry.env || '',
    iconUrl: entry.iconUrl || '',
    iconDataUri: entry.iconDataUri || '',
    tool: entry.tool || '',
    event: entry.event || '',
    decision: entry.decision || '',
    outcome: entry.outcome || '',
    ruleId: entry.ruleId || '',
    approvalId: entry.approvalId || '',
    durationMs: entry.durationMs,
    policyReason: ['denied', 'blocked'].includes(String(entry.outcome || '').toLowerCase())
      ? (entry.summaryReason || entry.detail || '')
      : '',
    errorDetail: ['error', 'failed', 'rejected'].includes(String(entry.outcome || '').toLowerCase())
      ? (entry.detail || entry.summaryReason || '')
      : '',
    rowSha256: entry.hash || '',
  });

  const loadActivityDetail = async (entry, rowKey, force = false) => {
    const existing = activityDetails.get(rowKey);
    if (!force && existing && (existing.loading || existing.data)) return;

    if (isRecord(entry.detailData)) {
      activityDetails.set(rowKey, { loading: false, data: entry.detailData, error: '' });
      renderActivity();
      return;
    }

    const numericId = Number(entry.id);
    if (!Number.isInteger(numericId) || numericId <= 0 || !transport.hasServerTools() || !canFetchLoopback()) {
      activityDetails.set(rowKey, { loading: false, data: fallbackDetailFromEntry(entry), error: '' });
      renderActivity();
      return;
    }

    activityDetails.set(rowKey, { loading: true, data: null, error: '' });
    renderActivity();
    try {
      const kind = entry.kind || 'tool_call';
      const data = transport.mode === 'loopback'
        ? await transport.requestHttp('GET', `/api/activity/${encodeURIComponent(numericId)}?kind=${encodeURIComponent(kind)}`)
        : unwrap(await transport.callTool('activity_detail', { id: numericId, kind }));
      if (destroyed) return;
      activityDetails.set(rowKey, { loading: false, data: isRecord(data) ? data : fallbackDetailFromEntry(entry), error: '' });
    } catch (err) {
      if (destroyed) return;
      activityDetails.set(rowKey, { loading: false, data: null, error: err?.message || 'Could not load activity details.' });
    }
    renderActivity();
    transport.reportSize?.(byId('grai-console'));
  };

  const toggleActivityRow = (entry, rowKey) => {
    if (expandedActivity.has(rowKey)) {
      expandedActivity.delete(rowKey);
      renderActivity();
      transport.reportSize?.(byId('grai-console'));
      return;
    }
    expandedActivity.add(rowKey);
    if (activityDetails.get(rowKey)?.data || activityDetails.get(rowKey)?.loading) renderActivity();
    else void loadActivityDetail(entry, rowKey);
  };

  const buildActivityDetailDrawer = (entry, rowKey) => {
    const detailTr = doc.createElement('tr');
    detailTr.className = 'grai-activity-detail-row';
    detailTr.setAttribute('data-activity-detail-for', rowKey);
    const td = doc.createElement('td');
    td.setAttribute('colspan', '6');

    const drawer = doc.createElement('div');
    drawer.className = 'grai-activity-drawer gw-stack gw-stack--sm';

    const state = activityDetails.get(rowKey);
    if (!state || state.loading) {
      const loadingP = doc.createElement('p');
      loadingP.className = 'grai-muted';
      loadingP.textContent = 'Loading audit details…';
      drawer.appendChild(loadingP);
      td.appendChild(drawer);
      detailTr.appendChild(td);
      return detailTr;
    }

    if (state.error) {
      const errWrap = doc.createElement('div');
      errWrap.className = 'grai-detail-banner grai-detail-banner--danger';
      const errTop = doc.createElement('div');
      errTop.className = 'grai-row grai-row--between';
      const errTitle = doc.createElement('strong');
      errTitle.textContent = 'Could not load details';
      const retryBtn = doc.createElement('button');
      retryBtn.type = 'button';
      retryBtn.className = 'gw-btn gw-btn--secondary gw-btn--sm';
      retryBtn.textContent = 'Retry';
      retryBtn.addEventListener('click', () => void loadActivityDetail(entry, rowKey, true));
      errTop.appendChild(errTitle);
      errTop.appendChild(retryBtn);
      const errBody = doc.createElement('p');
      errBody.className = 'grai-detail-banner__body';
      errBody.textContent = state.error;
      errWrap.appendChild(errTop);
      errWrap.appendChild(errBody);
      drawer.appendChild(errWrap);
      td.appendChild(drawer);
      detailTr.appendChild(td);
      return detailTr;
    }

    const d = state.data || fallbackDetailFromEntry(entry);
    if (entry.notByGrai || d.notByGrai) {
      const warning = doc.createElement('p');
      warning.className = 'gw-alert gw-alert--danger';
      warning.textContent = 'GRAI could not verify this entry. Its contents may have changed.';
      drawer.appendChild(warning);
    }
    const kind = d.kind || entry.kind || 'tool_call';
    const outcome = String(d.outcome || entry.outcome || 'ok').toLowerCase();
    const isBlocked = outcome === 'denied' || outcome === 'blocked';
    const isRejected = outcome === 'rejected';
    const isError = outcome === 'error' || outcome === 'failed' || (!isBlocked && !isRejected && Boolean(d.errorDetail));
    const isPending = outcome === 'pending';

    // 1. Outcome / Block / Error Banner
    if (isBlocked || isRejected || isError) {
      const banner = doc.createElement('div');
      banner.className = `grai-detail-banner ${isRejected ? 'grai-detail-banner--warning' : 'grai-detail-banner--danger'}`;
      banner.setAttribute('data-detail-banner', isBlocked ? 'blocked' : (isRejected ? 'rejected' : 'error'));

      const top = doc.createElement('div');
      top.className = 'grai-row';
      const title = doc.createElement('strong');
      title.className = 'grai-detail-banner__title';
      title.textContent = isBlocked
        ? 'Blocked by policy'
        : (isRejected ? 'Declined by reviewer' : 'Execution error');
      top.appendChild(title);

      if (d.ruleId) {
        const ruleBadge = doc.createElement('code');
        ruleBadge.className = 'gw-code';
        ruleBadge.textContent = d.ruleId;
        top.appendChild(ruleBadge);
      }
      if (d.errorKind && !isBlocked) {
        const kindBadge = doc.createElement('span');
        kindBadge.className = 'gw-badge gw-badge--danger';
        kindBadge.textContent = d.errorKind;
        top.appendChild(kindBadge);
      }
      banner.appendChild(top);

      const reasonText = isBlocked
        ? (d.policyReason || d.errorDetail || 'Blocked by GRAI policy.')
        : (d.errorDetail || d.policyReason || 'Action did not complete.');
      const body = doc.createElement('p');
      body.className = 'grai-detail-banner__body';
      body.textContent = reasonText;
      banner.appendChild(body);
      drawer.appendChild(banner);
    } else if (isPending) {
      const banner = doc.createElement('div');
      banner.className = 'grai-detail-banner grai-detail-banner--warning';
      banner.setAttribute('data-detail-banner', 'pending');
      const title = doc.createElement('strong');
      title.className = 'grai-detail-banner__title';
      title.textContent = 'Waiting for human approval';
      banner.appendChild(title);
      if (d.policyReason || d.approvalId) {
        const body = doc.createElement('p');
        body.className = 'grai-detail-banner__body';
        body.textContent = [d.policyReason, d.approvalId ? `Approval handle: ${d.approvalId}` : ''].filter(Boolean).join(' · ');
        banner.appendChild(body);
      }
      drawer.appendChild(banner);
    } else if (['ok', 'allowed', 'approved', 'completed'].includes(outcome)) {
      const banner = doc.createElement('div');
      banner.className = 'grai-detail-banner grai-detail-banner--success';
      banner.setAttribute('data-detail-banner', 'success');
      const top = doc.createElement('div');
      top.className = 'grai-row';
      const pill = doc.createElement('span');
      pill.className = 'gw-badge gw-badge--success';
      pill.textContent = kind === 'setup_change' ? (d.outcome || 'applied') : outcome;
      top.appendChild(pill);
      if (typeof d.durationMs === 'number' && Number.isFinite(d.durationMs)) {
        const dur = doc.createElement('span');
        dur.className = 'grai-muted gw-mono';
        dur.textContent = `${d.durationMs} ms`;
        top.appendChild(dur);
      }
      if (typeof d.maskedCount === 'number' && d.maskedCount > 0) {
        const masked = doc.createElement('span');
        masked.className = 'gw-badge gw-badge--neutral';
        masked.textContent = `${d.maskedCount} masked`;
        top.appendChild(masked);
      }
      if (d.resultSha256) {
        const sha = doc.createElement('code');
        sha.className = 'grai-digest';
        sha.setAttribute('title', `result_sha256: ${d.resultSha256}`);
        sha.textContent = `result sha256:${String(d.resultSha256).slice(0, 16)}`;
        top.appendChild(sha);
      }
      banner.appendChild(top);
      drawer.appendChild(banner);
    }

    // 2. Main Detail Body (tool_call vs setup_change)
    if (kind === 'setup_change') {
      const setup = isRecord(d.setupDetail) ? d.setupDetail : {};
      const kv = doc.createElement('dl');
      kv.className = 'gw-kv gw-kv--dense';
      const addKV = (label, valNodeOrText, mono = false) => {
        if (!valNodeOrText) return;
        const row = doc.createElement('div');
        row.className = 'gw-kv__row';
        const dt = doc.createElement('dt');
        dt.className = 'gw-kv__key';
        dt.textContent = label;
        const dd = doc.createElement('dd');
        dd.className = mono ? 'gw-kv__value gw-mono' : 'gw-kv__value';
        if (typeof valNodeOrText === 'string') dd.textContent = valNodeOrText;
        else dd.appendChild(valNodeOrText);
        row.appendChild(dt);
        row.appendChild(dd);
        kv.appendChild(row);
      };
      addKV('Action', setup.what || d.event || '—', true);
      addKV('Subject', setup.subject || '—', true);
      addKV('Actor', setup.byActor || d.client || '—');
      if (setup.endpointSlug) addKV('Endpoint', setup.endpointSlug, true);
      if (setup.changeFrom || setup.changeTo) {
        const diffWrap = doc.createElement('span');
        if (setup.changeFrom) {
          const fromEl = doc.createElement('span');
          fromEl.className = 'grai-change-item__from';
          fromEl.textContent = setup.changeFrom;
          diffWrap.appendChild(fromEl);
        }
        if (setup.changeTo) {
          const toEl = doc.createElement('span');
          toEl.className = 'grai-change-item__to';
          toEl.textContent = setup.changeTo;
          diffWrap.appendChild(toEl);
        }
        addKV('Change', diffWrap);
      }
      if (setup.reason) addKV('Reason', setup.reason);
      drawer.appendChild(kv);

      if (setup.detailsJson) {
        const sec = doc.createElement('div');
        sec.className = 'gw-stack gw-stack--sm';
        const lbl = doc.createElement('h3');
        lbl.className = 'grai-section-title';
        lbl.textContent = 'Change details (masked)';
        sec.appendChild(lbl);
        const block = doc.createElement('div');
        block.className = 'gw-code-block gw-code-block--wrap gw-code-block--scroll';
        const body = doc.createElement('div');
        body.className = 'gw-code-block__body';
        const pre = doc.createElement('pre');
        pre.className = 'gw-code-block__pre';
        const code = doc.createElement('code');
        code.textContent = setup.detailsJson;
        pre.appendChild(code);
        body.appendChild(pre);
        block.appendChild(body);
        sec.appendChild(block);
        drawer.appendChild(sec);
      }
    } else {
      const grid = doc.createElement('div');
      grid.className = 'grai-detail-grid';

      // Left / Top: Executed Request / Query
      const reqSec = doc.createElement('section');
      reqSec.className = 'gw-stack gw-stack--sm';
      const reqHdr = doc.createElement('div');
      reqHdr.className = 'grai-row grai-row--between';
      const reqTitle = doc.createElement('h3');
      reqTitle.className = 'grai-section-title';
      reqTitle.textContent = 'Executed Request / Query';
      reqHdr.appendChild(reqTitle);
      if (d.actionLanguage) {
        const langBadge = doc.createElement('span');
        langBadge.className = 'gw-badge gw-badge--neutral';
        langBadge.textContent = String(d.actionLanguage).toUpperCase();
        reqHdr.appendChild(langBadge);
      }
      reqSec.appendChild(reqHdr);

      const reqText = String(d.actionText || d.arguments || '').trim();
      if (reqText) {
        const reqBlock = doc.createElement('div');
        reqBlock.className = 'gw-code-block gw-code-block--wrap gw-code-block--scroll';
        const reqBody = doc.createElement('div');
        reqBody.className = 'gw-code-block__body';
        const reqPre = doc.createElement('pre');
        reqPre.className = 'gw-code-block__pre';
        const reqCode = doc.createElement('code');
        reqCode.setAttribute('data-detail-field', 'action');
        renderInspectedText(doc, reqCode, reqText);
        reqPre.appendChild(reqCode);
        reqBody.appendChild(reqPre);
        reqBlock.appendChild(reqBody);
        reqSec.appendChild(reqBlock);
      } else {
        const emptyReq = doc.createElement('p');
        emptyReq.className = 'grai-detail-empty';
        emptyReq.textContent = 'No request payload recorded for this entry.';
        reqSec.appendChild(emptyReq);
      }

      const argsText = String(d.arguments || '').trim();
      if (argsText && argsText !== reqText) {
        const argsDetails = doc.createElement('details');
        argsDetails.className = 'grai-details';
        const summary = doc.createElement('summary');
        summary.textContent = 'Arguments (masked JSON)';
        argsDetails.appendChild(summary);
        const argsPre = doc.createElement('pre');
        argsPre.className = 'gw-code-block__pre';
        const argsCode = doc.createElement('code');
        argsCode.setAttribute('data-detail-field', 'arguments');
        argsCode.textContent = argsText;
        argsPre.appendChild(argsCode);
        argsDetails.appendChild(argsPre);
        reqSec.appendChild(argsDetails);
      }
      grid.appendChild(reqSec);

      // Right / Bottom: Result Preview
      const resSec = doc.createElement('section');
      resSec.className = 'gw-stack gw-stack--sm';
      const resHdr = doc.createElement('div');
      resHdr.className = 'grai-row grai-row--between';
      const resTitle = doc.createElement('h3');
      resTitle.className = 'grai-section-title';
      resTitle.textContent = 'Result Preview';
      resHdr.appendChild(resTitle);
      const resMeta = doc.createElement('div');
      resMeta.className = 'grai-row';
      if (typeof d.resultBytes === 'number' && d.resultBytes > 0) {
        const sz = doc.createElement('span');
        sz.className = 'grai-muted gw-mono';
        sz.textContent = `${d.resultBytes} B`;
        resMeta.appendChild(sz);
      }
      if (d.truncated === true) {
        const trBadge = doc.createElement('span');
        trBadge.className = 'gw-badge gw-badge--warning';
        trBadge.textContent = 'Truncated';
        resMeta.appendChild(trBadge);
      }
      resHdr.appendChild(resMeta);
      resSec.appendChild(resHdr);

      const resultText = String(d.resultPreview || '').trim();
      if (resultText) {
        const resBlock = doc.createElement('div');
        resBlock.className = 'gw-code-block gw-code-block--wrap gw-code-block--scroll';
        const resBody = doc.createElement('div');
        resBody.className = 'gw-code-block__body';
        const resPre = doc.createElement('pre');
        resPre.className = 'gw-code-block__pre';
        const resCode = doc.createElement('code');
        resCode.setAttribute('data-detail-field', 'result');
        resCode.textContent = resultText;
        resPre.appendChild(resCode);
        resBody.appendChild(resPre);
        resBlock.appendChild(resBody);
        resSec.appendChild(resBlock);
      } else {
        const emptyRes = doc.createElement('p');
        emptyRes.className = 'grai-detail-empty';
        emptyRes.setAttribute('data-detail-field', 'result-empty');
        emptyRes.textContent = isBlocked
          ? 'Not executed (blocked by policy)'
          : (isRejected
            ? 'Not executed (declined by reviewer)'
            : (isPending
              ? 'Awaiting human approval — not executed yet'
              : (isError ? 'No output returned (execution failed)' : 'No output returned')));
        resSec.appendChild(emptyRes);
      }
      grid.appendChild(resSec);
      drawer.appendChild(grid);
    }

    // 3. Metadata Footer
    const footer = doc.createElement('div');
    footer.className = 'grai-detail-meta';
    const addMetaItem = (label, nodeOrText) => {
      if (!nodeOrText) return;
      const item = doc.createElement('span');
      item.className = 'grai-detail-meta__item';
      const k = doc.createElement('span');
      k.className = 'grai-muted';
      k.textContent = `${label}: `;
      item.appendChild(k);
      if (typeof nodeOrText === 'string') {
        const v = doc.createElement('code');
        v.className = 'gw-code';
        v.textContent = nodeOrText;
        item.appendChild(v);
      } else {
        item.appendChild(nodeOrText);
      }
      footer.appendChild(item);
    };

    if (d.connection) {
      const connWrap = doc.createElement('span');
      connWrap.className = 'grai-conn-name';
      const iconSrc = pickIconSrc(
        transport.mode,
        d.iconUrl || fallbackIconUrlForType(d.connectionType),
        d.iconDataUri,
      );
      const logo = createLogoBadge(doc, iconSrc, 'grai-logo-badge--sm');
      if (logo) connWrap.appendChild(logo);
      const cname = doc.createElement('code');
      cname.className = 'gw-code';
      cname.textContent = d.connection;
      connWrap.appendChild(cname);
      const envVal = String(d.connectionEnv || entry.env || '').toLowerCase();
      if (['dev', 'stage', 'prod'].includes(envVal)) {
        const envBadge = doc.createElement('span');
        envBadge.className = `gw-env gw-env--${envVal}`;
        envBadge.textContent = envVal.toUpperCase();
        connWrap.appendChild(envBadge);
      }
      addMetaItem('Connection', connWrap);
    }
    if (d.tool || d.event) addMetaItem(kind === 'setup_change' ? 'Event' : 'Tool', d.tool || d.event);
    if (d.client) addMetaItem('Client', d.client);
    if (d.approvalId) {
      addMetaItem('Approval', d.approvalStatus ? `${d.approvalId} (${d.approvalStatus})` : d.approvalId);
    }
    if (d.rowSha256) {
      const hashEl = doc.createElement('code');
      hashEl.className = 'grai-digest';
      hashEl.setAttribute('title', d.rowSha256);
      hashEl.textContent = String(d.rowSha256).slice(0, 20);
      addMetaItem('Audit hash', hashEl);
    }
    drawer.appendChild(footer);

    td.appendChild(drawer);
    detailTr.appendChild(td);
    return detailTr;
  };

  const renderActivity = () => {
    renderAuditChainBadge();
    explorer.render();
  };

  const renderClients = () => {
    byId('count-clients').textContent = String(clients.length);
    const wrap = byId('clients-table-wrap');
    const empty = byId('clients-empty');
    const tbody = byId('clients-tbody');
    clearNode(tbody);
    wrap.hidden = clients.length === 0;
    empty.hidden = clients.length > 0;

    for (const client of clients) {
      const tr = doc.createElement('tr');
      const name = client.name || client.client || '—';
      const app = clientApp(name);
      const nameTd = makeCell(doc, app ? '' : name, app ? '' : 'gw-table__cell--mono');
      if (app) {
        const line = doc.createElement('span');
        line.className = 'grai-log-app';
        line.title = name;
        line.appendChild(createLogoBadge(doc, app.iconUrl, 'grai-logo-badge--sm'));
        const title = doc.createElement('span');
        title.textContent = app.title;
        line.appendChild(title);
        nameTd.appendChild(line);
      }
      tr.appendChild(nameTd);
      tr.appendChild(makeCell(doc, client.endpoint || 'default', 'gw-table__cell--mono'));

      const statusTd = doc.createElement('td');
      const active = client.status !== 'revoked' && client.revoked !== true;
      const badge = doc.createElement('span');
      badge.className = `gw-badge ${active ? 'gw-badge--success' : 'gw-badge--neutral'}`;
      badge.textContent = active ? 'Active' : 'Revoked';
      statusTd.appendChild(badge);
      tr.appendChild(statusTd);

      tr.appendChild(makeCell(doc, client.lastSeenAt || client.grantedAt || '—', 'gw-table__cell--mono'));

      const actTd = doc.createElement('td');
      actTd.className = 'gw-table__cell--actions';
      const id = client.grantId || client.id;
      const action = transport.mode === 'loopback'
        ? (active ? 'revoke' : 'restore')
        : (active && client.own === true ? 'revoke' : 'open');
      const button = doc.createElement('button');
      button.type = 'button';
      button.className = `gw-btn gw-btn--${action === 'revoke' ? 'danger-ghost' : 'secondary'} gw-btn--sm`;
      button.textContent = { revoke: 'Revoke grant', restore: 'Restore grant', open: 'Open in GRAI' }[action];
      button.disabled = action !== 'open' && !id;
      button.addEventListener('click', () => void changeGrant(action, id, button));
      actTd.appendChild(button);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  };

  const reviewDialog = byId('integrity-dialog');
  const acceptReview = byId('integrity-accept');
  const reloadReview = byId('integrity-reload');
  const cancelReview = byId('integrity-cancel');
  let reviewGeneration = 0;
  let reviewToken = '';
  let accepting = false;

  const integrityBanner = status => {
    const visible = transport.mode === 'loopback' && status && (!status.ok || status.recordProblem);
    byId('integrity-banner').hidden = !visible;
    byId('integrity-check').hidden = transport.mode !== 'loopback';
    if (!visible) return;
    const issue = status.hold?.text || status.alarms?.[0]?.text || status.recordProblem || 'Check the local records.';
    const effect = status.hold ? 'Automatic calls need approval and saved connection tests are paused.' : '';
    renderInspectedText(doc, byId('integrity-summary'), [issue, effect].filter(Boolean).join(' '));
  };

  const reviewError = message => {
    reviewToken = '';
    acceptReview.disabled = true;
    byId('integrity-effect').hidden = true;
    byId('integrity-error').textContent = message;
    byId('integrity-error').hidden = false;
    reloadReview.hidden = false;
  };

  const renderReview = review => {
    const { status, rows, token, localized } = review;
    const list = byId('integrity-rows');
    const append = (tag, text, className = '') => {
      const element = doc.createElement(tag);
      element.className = className;
      renderInspectedText(doc, element, text);
      list.appendChild(element);
    };
    const effects = {
      sign: 'Trust the settings shown below.',
      keep: 'Keep these settings.',
      ask_first: 'Remove bypasses and require approval. Disabled tools stay off.',
      review_again: 'Check the definition with the external server. Require approval or turn the tool off if the check fails.',
      delete: 'Delete this record. Recreate the draft or enter the secret again if needed.',
      forget: 'Keep this record removed.',
      recreate_off: 'Recreate the default endpoint disabled and read-only.',
    };
    const alarms = status.alarms || [];
    const problems = new Set([status.hold?.text, ...alarms.map(a => a.text), status.recordProblem].filter(Boolean));
    for (const problem of problems) append('p', problem);
    if (status.alarmsDropped) append('p', `${status.alarmsDropped} earlier alerts were not retained.`);
    if (localized === false) {
      append('p', 'GRAI cannot tell which records changed. Check every endpoint and connection. Bypasses and automatic external reads will require approval.', 'gw-alert gw-alert--warning');
    }
    for (const row of rows) {
      if (!Object.hasOwn(effects, row.accept)) throw new Error('Update GRAI to review this change.');
      append('h3', `${row.table} · ${row.state}`, 'grai-section-title');
      append('p', effects[row.accept]);
      append('pre', JSON.stringify({ id: row.id, name: row.name, ...row.values }, null, 2), 'grai-integrity-values');
    }
    const pending = !status.ok || rows.length > 0;
    byId('integrity-progress').textContent = pending
      ? `${rows.length} record${rows.length === 1 ? '' : 's'} to review` : 'No changes to accept.';
    if (!pending) return;
    if (alarms.some(a => a.kind === 'vault_changed')) return reviewError('These records belong to a different vault. Restore the matching vault and database.');
    if (status.hold?.kind === 'record_unavailable') return reviewError('GRAI cannot read the outside record. Try again when it is available.');
    if (!token || typeof token !== 'string' || status.notProtected) return reviewError('GRAI cannot verify the records yet.');
    reviewToken = token;
    byId('integrity-effect').hidden = false;
    acceptReview.disabled = false;
  };

  const openReview = async () => {
    if (transport.mode !== 'loopback' || destroyed || accepting) return;
    const generation = ++reviewGeneration;
    reviewToken = '';
    acceptReview.disabled = true;
    reloadReview.hidden = true;
    byId('integrity-effect').hidden = true;
    byId('integrity-error').hidden = true;
    clearNode(byId('integrity-rows'));
    byId('integrity-progress').textContent = 'Checking records…';
    if (!reviewDialog.open) {
      if (reviewDialog.showModal) reviewDialog.showModal();
      else reviewDialog.setAttribute('open', '');
    }
    byId('integrity-body').scrollTop = 0;
    try {
      const review = await transport.requestHttp('GET', '/api/integrity');
      if (destroyed || generation !== reviewGeneration) return;
      integrityBanner(review.status);
      renderReview(review);
    } catch (err) {
      if (destroyed || generation !== reviewGeneration) return;
      byId('integrity-progress').textContent = '';
      reviewError(err?.message || 'GRAI could not check the records.');
    }
  };

  const closeReview = () => {
    if (accepting) return;
    reviewGeneration++;
    reviewToken = '';
    if (reviewDialog.close) reviewDialog.close();
    else reviewDialog.removeAttribute('open');
    clearNode(byId('integrity-rows'));
  };

  const cancelDialog = event => {
    event.preventDefault();
    closeReview();
  };

  const submitReview = async () => {
    if (!reviewToken || transport.mode !== 'loopback' || destroyed || accepting) return;
    accepting = true;
    acceptReview.disabled = cancelReview.disabled = true;
    const token = reviewToken;
    reviewToken = '';
    try {
      const result = await transport.requestHttp('POST', '/api/integrity/accept', { token }, {}, 60000);
      if (destroyed) return;
      accepting = false;
      closeReview();
      showNotice([result.text, result.warning].filter(Boolean).join(' '));
      await loadAll();
    } catch (err) {
      // Never retry against a new token without showing the person the new review.
      reviewError(err?.status === 409 ? 'Records changed. Review them again before accepting.' : err?.message || 'Could not confirm the changes. Review the records again.');
    } finally {
      accepting = false;
      cancelReview.disabled = false;
    }
  };

  const renderStatus = () => {
    integrityBanner(statusInfo?.integrity);
    renderUpdates();
    const badge = byId('daemon-status-badge');
    if (!statusInfo) {
      badge.textContent = 'Status unknown';
      badge.className = 'gw-badge gw-badge--neutral';
      return;
    }
    const running = statusInfo.running !== false;
    badge.textContent = running ? 'Daemon running' : 'Daemon stopped';
    badge.className = `gw-badge ${running ? 'gw-badge--success' : 'gw-badge--danger'}`;
    byId('status-state').textContent = running
      ? `Running${statusInfo.pid ? ` (PID ${statusInfo.pid})` : ''}`
      : 'Stopped';
    byId('status-version').textContent = statusInfo.version || '0.7.6';
    byId('status-socket').textContent = statusInfo.socketPath || '~/.grai/run/daemon.sock';
    byId('status-vault').textContent = statusInfo.vaultStatus || 'Vault active (no unlock prompt)';
    byId('status-jvm').textContent = statusInfo.jvmHostStatus || 'Idle (starts on first connector call)';
  };

  // Only the signed-in page shows and changes how GRAI updates itself.
  let changingUpdates = false;
  const renderUpdates = () => {
    const automatic = transport.mode === 'loopback' ? statusInfo?.automaticUpdates : null;
    byId('setup-updates').hidden = !automatic;
    if (!automatic) return;
    const input = byId('update-automatic');
    input.checked = automatic.on === true;
    input.disabled = changingUpdates;
    // The switch would change nothing for a GRAI that cannot update itself.
    byId('update-automatic-switch').hidden = !!automatic.off;
    const { update, version } = statusInfo;
    const parts = [`GRAI ${version}.`, automatic.text];
    // The last result can already name the release that waits.
    if (update?.updateAvailable && !automatic.text?.includes(update.latestVersion)) parts.push(`${update.latestVersion} is available.`);
    if (automatic.off) parts.push('GRAI does not update itself. ' + automatic.off);
    const text = parts.filter(Boolean).join(' ');
    // It is announced, so touch it only for something new.
    if (byId('update-state').textContent !== text) renderInspectedText(doc, byId('update-state'), text);
  };
  const changeUpdates = async () => {
    const input = byId('update-automatic');
    const on = input.checked;
    changingUpdates = input.disabled = true;
    showError('');
    try {
      const automaticUpdates = await transport.requestHttp('POST', '/api/updates/automatic', { on });
      if (destroyed) return;
      if (automaticUpdates?.on !== on) throw new Error('Could not confirm the change. Refresh to check it.');
      statusInfo = { ...statusInfo, automaticUpdates };
    } catch (err) {
      showError(err?.message || 'Could not change automatic updates.');
    } finally {
      changingUpdates = false;
      if (!destroyed) {
        renderUpdates();
        if (activeTab === 'setup' && doc.activeElement === doc.body) input.focus({ preventScroll: true });
      }
    }
  };

  const canFetchLoopback = () => transport.mode !== 'loopback' || typeof (win.fetch ?? globalThis.fetch) === 'function';

  const checkAllHealth = async (automatic = false) => {
    if (destroyed || checkingAll || !transport.hasServerTools() || !canFetchLoopback()) return;
    if (connections.length === 0) return;
    const started = generation;
    checkingAll = true;
    showError('');
    renderConnections();
    try {
      const res = transport.mode === 'loopback'
        ? await transport.requestHttp('POST', '/api/connections/health', automatic ? { automatic: true } : {}, {}, HEALTH_CHECK_ALL_TIMEOUT_MS)
        : unwrap(await transport.callTool('check_connections_health', {}));
      if (destroyed || started !== generation) return;
      if (Array.isArray(res?.connections)) {
        connections = res.connections;
      } else if (isRecord(res?.health)) {
        connections = connections.map(c => (c.id && isRecord(res.health[c.id]) ? { ...c, health: res.health[c.id] } : c));
      }
    } catch (err) {
      if (!destroyed) showError(err?.message || 'Could not check connection health.');
    } finally {
      checkingAll = false;
      if (!destroyed) {
        renderConnections();
        overview.update({ connections });
      }
    }
  };

  const checkSingleHealth = async conn => {
    const key = conn?.id || conn?.name;
    if (!key || destroyed || !transport.hasServerTools() || !canFetchLoopback()) return;
    if (checkingAll || checkingIds.has(key)) return;
    const started = generation;
    checkingIds.add(key);
    showError('');
    renderConnections();
    try {
      const res = transport.mode === 'loopback'
        ? await transport.requestHttp('POST', `/api/connections/${encodeURIComponent(key)}/health`, {}, {}, HEALTH_CHECK_ONE_TIMEOUT_MS)
        : unwrap(await transport.callTool('check_connections_health', { connection: key }));
      if (destroyed || started !== generation) return;
      if (isRecord(res?.connection)) {
        connections = connections.map(c => ((c.id && c.id === res.connection.id) || c.name === res.connection.name ? res.connection : c));
      } else if (isRecord(res?.health)) {
        connections = connections.map(c => ((c.id === key || c.name === key) ? { ...c, health: res.health } : c));
      }
    } catch (err) {
      if (!destroyed) showError(err?.message || `Could not check health for ${conn?.name || key}.`);
    } finally {
      checkingIds.delete(key);
      if (!destroyed) {
        renderConnections();
        overview.update({ connections });
      }
    }
  };

  const maybeAutoCheckHealth = () => {
    // The widget tool is an explicit request that can download a connector.
    if (transport.mode !== 'loopback') return;
    if (autoHealthTriggered || checkingAll || destroyed || !transport.hasServerTools() || !canFetchLoopback()) return;
    const hasUnknownEnabled = connections.some(c =>
      c.enabled !== false && normalizeUiHealthState(c.health?.state, c.enabled) === 'unknown');
    if (hasUnknownEnabled) {
      autoHealthTriggered = true;
      void checkAllHealth(true);
    }
  };

  const applySnapshot = data => {
    if (!isRecord(data)) return;
    if (Array.isArray(data.connections)) connections = data.connections;
    if (Array.isArray(data.approvals)) approvals = data.approvals;
    if (Array.isArray(data.activity)) activity = data.activity;
    if (isRecord(data.auditChain)) auditChain = data.auditChain;
    if (Array.isArray(data.clients)) clients = data.clients;
    if (isRecord(data.status)) statusInfo = data.status;
    renderConnections();
    renderApprovals();
    byId('count-activity').textContent = String(statusInfo?.activityCount ?? activity.length);
    renderAuditChainBadge();
    explorer.seed(activity);
    renderClients();
    renderStatus();
    revealTab();
    overview.update({ connections, clients, endpoint: data.endpoint || null });
    byId('insights').hidden = transport.mode !== 'loopback';
    if (transport.mode === 'loopback') renderInsights(doc, data.insights);
    maybeAutoCheckHealth();
  };

  const unwrap = res => (isRecord(res?.structuredContent) ? res.structuredContent : res);

  const loadAll = async () => {
    if (destroyed || !transport.hasServerTools()) return;
    const current = ++generation;
    activityDetails.clear();
    expandedActivity.clear();
    showError('');
    try {
      if (transport.mode === 'loopback') {
        const failures = [];
        const [st, conns, apps, act, cls, endpoint, insights] = await Promise.all(
          ['status', 'connections', 'approvals', 'activity', 'clients', 'endpoint', 'insights'].map(resource =>
            transport.requestHttp('GET', '/api/' + resource).catch(error => {
              if (resource !== 'insights') failures.push({ resource, error });
              return null;
            })));
        if (current !== generation || destroyed) return;
        if (failures.length) {
          const expired = failures.some(f => [401, 403].includes(f.error.status));
          showError(expired ? 'Sign in again using grai ui in your terminal.'
            : 'Could not refresh ' + failures.map(f => f.resource).join(', ') + '. Some data may be out of date.');
        }
        applySnapshot({
          status: st, endpoint, insights,
          connections: Array.isArray(conns?.items) ? conns.items : (Array.isArray(conns) ? conns : connections),
          approvals: Array.isArray(apps?.items) ? apps.items : (Array.isArray(apps) ? apps : approvals),
          activity: Array.isArray(act?.items) ? act.items : (Array.isArray(act) ? act : activity),
          auditChain: isRecord(act?.chain) ? act.chain : auditChain,
          clients: Array.isArray(cls?.items) ? cls.items : (Array.isArray(cls) ? cls : clients),
        });
      } else {
        const res = await transport.callTool('grai_console_snapshot', {});
        if (current === generation && !destroyed) applySnapshot(unwrap(res));
      }
    } catch (err) {
      showError(err?.message || 'Could not load console state.');
    }
  };

  // Both surfaces share one pending state per connection. A slow write must
  // not block other services or allow a second write from the other tab.
  const accessSwitch = (conn, surface) => {
    const key = conn.id || conn.name;
    const enabled = conn.enabled !== false;
    const label = doc.createElement('label');
    label.className = surface === 'map' ? 'gw-setup-map__network-toggle' : 'grai-row';
    const track = doc.createElement('span');
    track.className = 'gw-switch';
    const input = doc.createElement('input');
    input.type = 'checkbox';
    input.className = 'gw-switch__input';
    input.setAttribute('role', 'switch');
    input.setAttribute('aria-label', 'Enable ' + conn.name);
    input.dataset.service = key;
    if (surface === 'list') input.dataset.action = 'toggle-enabled';
    input.checked = enabled;
    input.disabled = changingConnections.has(key);
    const control = doc.createElement('span');
    control.className = 'gw-switch__control';
    track.appendChild(input);
    track.appendChild(control);
    label.appendChild(track);
    const state = doc.createElement('span');
    state.className = 'gw-text-caption gw-fg-muted';
    state.textContent = enabled ? 'On' : 'Off';
    label.appendChild(state);
    input.addEventListener('change', () => {
      input.checked = enabled;
      if (!changingConnections.has(key)) void toggleConnection(conn, !enabled, surface);
    });
    return label;
  };

  const toggleConnection = async (conn, enable, surface) => {
    const { name } = conn;
    const key = conn.id || name;
    if (!key || destroyed) return;
    const switches = () => [...byId('grai-console').querySelectorAll('[data-service]')].filter(el => el.dataset.service === key);
    changingConnections.add(key);
    for (const input of switches()) input.disabled = true;
    showError('');
    try {
      if (transport.mode === 'loopback') {
        const result = await transport.requestHttp('POST', `/api/connections/${encodeURIComponent(key)}/${enable ? 'enable' : 'disable'}`, {});
        if (destroyed) return;
        if (result?.id !== key || result.enabled !== enable) throw new Error('Could not confirm the change. Refresh connections.');
        connections = connections.map(c => (c.id || c.name) === key
          ? { ...c, enabled: enable, health: { state: enable ? 'unknown' : 'disabled' } } : c);
        renderConnections();
        overview.update({ connections });
      } else {
        const res = await transport.callTool(enable ? 'enable_connection' : 'disable_connection', { name });
        if (res?.isError) throw new Error(toolErrorText(res) || 'Could not change connection access.');
        if (enable) {
          showNotice(`GRAI opened "${name}" in your browser. Turn it on there.`);
          return;
        }
      }
      await loadAll();
    } catch (err) {
      showError(err?.message || 'Could not update connection state.');
    } finally {
      changingConnections.delete(key);
      if (!destroyed) {
        for (const input of switches()) input.disabled = false;
        if (activeTab === (surface === 'map' ? 'overview' : 'connections') && doc.activeElement === doc.body) {
          switches().find(el => (el.dataset.action === 'toggle-enabled') === (surface === 'list'))?.focus({ preventScroll: true });
        }
      }
    }
  };

  const decideApproval = async (item, decision, comment) => {
    if (!item?.handle || destroyed) return;
    showError('');
    try {
      if (transport.mode === 'loopback') {
        const payload = { decision, comment };
        if (decision === 'approve' && item.digest) payload.digest = item.digest;
        await transport.requestHttp('POST', `/api/approvals/${encodeURIComponent(item.handle)}/decide`, payload);
      } else if (decision === 'approve') {
        const res = await transport.callTool('approval_card_action', { handle: item.handle, action: 'open' });
        if (res?.isError === true) throw new Error(toolErrorText(res) || 'GRAI could not open this request.');
        showNotice('GRAI opened this request in your browser. Approve it there.');
        return;
      } else {
        const args = { handle: item.handle, action: decision };
        if (comment) args.comment = comment;
        await transport.callTool('approval_card_action', args);
      }
      await loadAll();
    } catch (err) {
      showError(err?.message || 'Could not submit approval decision.');
    }
  };

  const verifyAuditChain = async () => {
    if (destroyed || !transport.hasServerTools()) return;
    showError('');
    try {
      const res = transport.mode === 'loopback'
        ? await transport.requestHttp('GET', '/api/audit/verify')
        : unwrap(await transport.callTool('verify_audit_chain', {}));
      if (isRecord(res)) {
        auditChain = res;
        renderAuditChainBadge();
      }
    } catch (err) {
      showError(err?.message || 'Hash-chain verification failed.');
    }
  };

  const changeGrant = async (action, grantId, button = {}) => {
    if (button.disabled || destroyed) return;
    button.disabled = true;
    showError('');
    showNotice('');
    try {
      if (transport.mode === 'loopback') {
        const res = await transport.requestHttp('POST', `/api/clients/${encodeURIComponent(grantId)}/${action}`, {});
        await loadAll();
        if (res?.warning) showNotice(res.warning);
      } else if (action === 'revoke') {
        const res = await transport.callTool('revoke_grant', { grantId });
        if (res?.isError) throw new Error(toolErrorText(res) || 'Could not revoke access.');
        // The app cannot fetch another snapshot after revoking itself.
        for (const grant of clients) {
          if (grant.own) grant.status = 'revoked';
        }
        renderClients();
        overview.update({ clients });
        showNotice('Access revoked. To restore it, open the Clients tab in GRAI.');
      } else {
        const res = await transport.callTool('open_in_grai', { screen: 'console' });
        if (res?.isError) throw new Error(toolErrorText(res) || 'Could not open GRAI.');
        showNotice('Choose Clients in the GRAI console to manage access.');
      }
    } catch (err) {
      showError(err?.message || 'Could not manage client access.');
    } finally {
      button.disabled = false;
    }
  };

  const transport = createTransport(win, {
    ...options,
    appInfo: { name: 'GRAI console', version: '0.7.6' },
    displayModes: ['fullscreen', 'inline'],
    onReady() {
      syncThemeButtons();
      renderStatus();
      transport.observeSize(byId('grai-console'));
      if (!transport.getBootstrap()?.initialData) {
        void loadAll();
      }
    },
    onInitialData(data) {
      applySnapshot(data);
    },
    onToolResult(res) {
      applySnapshot(unwrap(res));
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

  const tabHandlers = TABS.map(name => {
    const btn = byId(`tab-${name}`);
    const fn = () => selectTab(name);
    btn?.addEventListener('click', fn);
    return [btn, fn];
  });
  const onHome = event => {
    if (transport.mode === 'loopback' && (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey)) return;
    event.preventDefault();
    selectTab('overview');
    win.scrollTo?.(0, 0);
  };
  byId('grai-home').addEventListener('click', onHome);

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
  const onRefresh = () => {
    void loadAll();
    if (activeTab === 'activity' && browser) void explorer.refresh();
  };
  const onPageShow = event => { if (event.persisted) onRefresh(); };
  const onCheckHealth = () => void checkAllHealth();
  const onVerify = () => void verifyAuditChain();
  const onAddConnection = () => {
    if (transport.mode === 'loopback' && win.location) {
      win.location.assign('/connect');
    } else if (transport.hasServerTools()) {
      void transport.callTool('open_connection_form', {});
    }
  };

  const browser = transport.mode === 'loopback';
  const liveBrowser = browser && !transport.getBootstrap()?.initialData;
  if (browser) {
    byId('overview-sharing').setAttribute('href', '/sharing');
    byId('setup-sharing-link').setAttribute('href', '/sharing');
    byId('overview-sharing').hidden = byId('setup-sharing').hidden = false;
  }
  const explorer = mountActivity(win, {
    key: activityKeyFor, expanded: key => expandedActivity.has(key),
    toggle: toggleActivityRow, detail: buildActivityDetailDrawer,
    refresh: loadAll, download: browser,
    insights: browser ? () => {
      selectTab('overview');
      byId('insights').scrollIntoView?.({ block: 'start' });
    } : null,
    fetchLogs: liveBrowser ? () => transport.requestHttp('GET', '/api/connection-logs') : null,
    fetchPage: liveBrowser
      ? (from, to, cursor) => transport.requestHttp('GET', '/api/activity?limit=1000&from=' + from +
        '&to=' + to + (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''))
      : null,
  });
  const overview = mountOverview(win, {
    transport, showNotice, showError, selectTab, reload: loadAll, add: onAddConnection,
    grant: changeGrant, health: normalizeUiHealthState, accessSwitch, filterActivity: explorer.filter,
  });
  const onTabKey = event => {
    const i = TABS.indexOf(activeTab);
    const target = { Home: 0, End: TABS.length - 1, ArrowLeft: (i + TABS.length - 1) % TABS.length, ArrowRight: (i + 1) % TABS.length }[event.key];
    if (!Number.isInteger(target)) return;
    event.preventDefault();
    selectTab(TABS[target]);
    byId('tab-' + activeTab).focus();
  };
  const onAppearance = () => {
    transport.theme.set({ theme: byId('theme-choice').value, contrast: byId('contrast-choice').value });
    syncThemeButtons();
  };
  const tabFromHash = () => {
    const raw = String(win.location?.hash || '').replace(/^#/, '').trim().toLowerCase();
    return TABS.includes(raw) ? raw : null;
  };
  const onHashChange = () => {
    selectTab(tabFromHash() || 'overview', false);
  };

  byId('integrity-check').addEventListener('click', openReview);
  byId('integrity-review').addEventListener('click', openReview);
  byId('integrity-cancel').addEventListener('click', closeReview);
  byId('integrity-reload').addEventListener('click', openReview);
  byId('integrity-accept').addEventListener('click', submitReview);
  byId('integrity-dialog').addEventListener('cancel', cancelDialog);
  byId('theme-toggle-button').addEventListener('click', onThemeToggle);
  byId('contrast-toggle-button').addEventListener('click', onContrastToggle);
  byId('refresh-all-button').addEventListener('click', onRefresh);
  byId('check-health-button')?.addEventListener('click', onCheckHealth);
  byId('verify-chain-button').addEventListener('click', onVerify);
  byId('empty-connection-add').addEventListener('click', onAddConnection);
  byId('add-connection-button').addEventListener('click', onAddConnection);
  byId('console-tabs').addEventListener('keydown', onTabKey);
  byId('theme-choice').addEventListener('change', onAppearance);
  byId('contrast-choice').addEventListener('change', onAppearance);
  byId('update-automatic').addEventListener('change', changeUpdates);
  win.addEventListener?.('resize', revealTab);
  win.addEventListener?.('hashchange', onHashChange);
  win.addEventListener?.('pageshow', onPageShow);

  syncThemeButtons();
  renderQuickActions();
  onHashChange();

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    overview.destroy();
    byId('console-tabs').removeEventListener('keydown', onTabKey);
    byId('theme-choice').removeEventListener('change', onAppearance);
    byId('contrast-choice').removeEventListener('change', onAppearance);
    byId('update-automatic').removeEventListener('change', changeUpdates);
    transport.destroy();
    for (const [btn, fn] of tabHandlers) btn?.removeEventListener('click', fn);
    byId('grai-home').removeEventListener('click', onHome);
    byId('integrity-check').removeEventListener('click', openReview);
    byId('integrity-review').removeEventListener('click', openReview);
    byId('integrity-cancel').removeEventListener('click', closeReview);
    byId('integrity-reload').removeEventListener('click', openReview);
    byId('integrity-accept').removeEventListener('click', submitReview);
    byId('integrity-dialog').removeEventListener('cancel', cancelDialog);
    byId('theme-toggle-button').removeEventListener('click', onThemeToggle);
    byId('contrast-toggle-button').removeEventListener('click', onContrastToggle);
    byId('refresh-all-button').removeEventListener('click', onRefresh);
    byId('check-health-button')?.removeEventListener('click', onCheckHealth);
    byId('verify-chain-button').removeEventListener('click', onVerify);
    explorer.destroy();
    byId('empty-connection-add').removeEventListener('click', onAddConnection);
    byId('add-connection-button').removeEventListener('click', onAddConnection);
    win.removeEventListener?.('resize', revealTab);
    win.removeEventListener?.('hashchange', onHashChange);
    win.removeEventListener?.('pageshow', onPageShow);
  }

  return { destroy, transport, selectTab, applySnapshot, checkAllHealth, checkSingleHealth };
}

if (typeof window !== 'undefined' && window.document?.getElementById?.('grai-console')) {
  mountConsole(window);
}
