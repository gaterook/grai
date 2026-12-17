import {
  createTransport,
  inspectionWarning,
  isRecord,
  renderInspectedText,
} from './transport.js';

const TABS = ['connections', 'approvals', 'activity', 'clients', 'setup'];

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

export function mountConsole(win, options = {}) {
  const doc = win.document;
  const byId = id => doc.getElementById(id);

  let activeTab = 'connections';
  let connections = [];
  let approvals = [];
  let activity = [];
  let auditChain = null;
  let clients = [];
  let statusInfo = null;
  let destroyed = false;

  const showError = msg => {
    byId('console-error-message').textContent = msg;
    byId('console-error').hidden = !msg;
  };

  const selectTab = name => {
    if (!TABS.includes(name)) return;
    activeTab = name;
    for (const t of TABS) {
      const tabBtn = byId(`tab-${t}`);
      const panel = byId(`panel-${t}`);
      const selected = t === name;
      tabBtn?.setAttribute('aria-selected', String(selected));
      if (panel) panel.hidden = !selected;
    }
  };

  const syncThemeButtons = () => {
    const { resolved } = transport.theme.get();
    const darkBtn = byId('theme-toggle-button');
    const contrastBtn = byId('contrast-toggle-button');
    darkBtn.setAttribute('aria-pressed', String(resolved.theme === 'dark'));
    darkBtn.textContent = resolved.theme === 'dark' ? 'Light mode' : 'Dark mode';
    contrastBtn.setAttribute('aria-pressed', String(resolved.contrast === 'more'));
  };

  const renderConnections = () => {
    byId('count-connections').textContent = String(connections.length);
    const wrap = byId('connections-table-wrap');
    const empty = byId('connections-empty');
    const tbody = byId('connections-tbody');
    clearNode(tbody);
    wrap.hidden = connections.length === 0;
    empty.hidden = connections.length > 0;

    for (const conn of connections) {
      const tr = doc.createElement('tr');
      tr.appendChild(makeCell(doc, conn.name || '—', 'gw-table__cell--mono'));
      tr.appendChild(makeCell(doc, conn.typeName || conn.type || '—'));

      const envTd = doc.createElement('td');
      const env = (conn.env || 'dev').toLowerCase();
      const envBadge = doc.createElement('span');
      envBadge.className = `gw-env gw-env--${['dev', 'stage', 'prod'].includes(env) ? env : 'dev'}`;
      envBadge.textContent = env.toUpperCase();
      envTd.appendChild(envBadge);
      tr.appendChild(envTd);

      tr.appendChild(makeCell(doc, conn.host || conn.target || '—', 'gw-table__cell--mono'));

      const healthTd = doc.createElement('td');
      const healthState = conn.health?.state || (conn.enabled === false ? 'disabled' : 'unknown');
      const healthTone = healthState === 'healthy' || healthState === 'ok' ? 'success'
        : healthState === 'degraded' ? 'warning'
          : healthState === 'unhealthy' || healthState === 'error' ? 'danger'
            : 'neutral';
      const healthBadge = doc.createElement('span');
      healthBadge.className = `gw-badge gw-badge--${healthTone}`;
      healthBadge.textContent = conn.health?.latencyMs !== undefined
        ? `${healthState} (${conn.health.latencyMs}ms)`
        : healthState;
      healthTd.appendChild(healthBadge);
      tr.appendChild(healthTd);

      const credTd = doc.createElement('td');
      credTd.textContent = conn.credentialsStatus || (conn.hasCredentials ? 'stored' : 'none');
      tr.appendChild(credTd);

      const actTd = doc.createElement('td');
      actTd.className = 'gw-table__cell--actions';
      const toggleBtn = doc.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.className = 'gw-btn gw-btn--ghost gw-btn--sm';
      const enabled = conn.enabled !== false;
      toggleBtn.textContent = enabled ? 'Disable' : 'Enable';
      toggleBtn.addEventListener('click', () => void toggleConnection(conn.name, !enabled));
      actTd.appendChild(toggleBtn);
      tr.appendChild(actTd);

      tbody.appendChild(tr);
    }
  };

  const renderApprovals = () => {
    const pendingList = approvals.filter(a => a.status === 'pending');
    byId('count-approvals').textContent = String(pendingList.length);
    const listEl = byId('approvals-list');
    const empty = byId('approvals-empty');
    clearNode(listEl);
    empty.hidden = approvals.length > 0;

    for (const item of approvals) {
      const card = doc.createElement('article');
      card.className = 'gw-card';
      card.setAttribute('data-approval-handle', item.handle || '');

      const header = doc.createElement('header');
      header.className = 'gw-card__header';
      const heading = doc.createElement('div');
      heading.className = 'gw-card__heading';
      const title = doc.createElement('h3');
      title.className = 'gw-card__title';
      title.textContent = `${item.tool || 'Action'} · ${item.connection || ''}`;
      const desc = doc.createElement('p');
      desc.className = 'gw-card__description gw-mono';
      desc.textContent = `${item.handle || ''}${item.digest ? ` · ${item.digest}` : ''}`;
      heading.appendChild(title);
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
      badges.appendChild(envBadge);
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

      const warnText = inspectionWarning(inspected.hiddenChars, inspected.confusables);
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
        approveBtn.textContent = 'Approve';
        approveBtn.addEventListener('click', () => void decideApproval(item, 'approve', commentInput.value.trim()));

        footer.appendChild(declineBtn);
        footer.appendChild(approveBtn);
        card.appendChild(body);
        card.appendChild(footer);
      } else {
        card.appendChild(body);
      }

      listEl.appendChild(card);
    }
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

  const renderActivity = () => {
    renderAuditChainBadge();
    const q = (byId('audit-filter').value || '').trim().toLowerCase();
    const visible = !q
      ? activity
      : activity.filter(e =>
        [e.tool, e.event, e.connection, e.client, e.outcome, e.hash]
          .filter(Boolean)
          .some(v => String(v).toLowerCase().includes(q)));

    byId('count-activity').textContent = String(activity.length);
    const wrap = byId('activity-table-wrap');
    const empty = byId('activity-empty');
    const tbody = byId('activity-tbody');
    clearNode(tbody);
    wrap.hidden = visible.length === 0;
    empty.hidden = visible.length > 0;

    for (const entry of visible) {
      const tr = doc.createElement('tr');
      tr.appendChild(makeCell(doc, entry.timestamp || '—', 'gw-table__cell--mono'));
      tr.appendChild(makeCell(doc, entry.tool || entry.event || '—', 'gw-table__cell--mono'));
      tr.appendChild(makeCell(doc, entry.connection ? `${entry.connection}${entry.env ? ` (${entry.env})` : ''}` : '—'));
      tr.appendChild(makeCell(doc, entry.client || '—'));

      const outTd = doc.createElement('td');
      const outcome = String(entry.outcome || 'ok').toLowerCase();
      const tone = ['ok', 'approved', 'allowed', 'completed'].includes(outcome) ? 'success'
        : ['pending', 'masked'].includes(outcome) ? 'warning'
          : ['denied', 'rejected', 'error', 'failed', 'blocked'].includes(outcome) ? 'danger'
            : 'neutral';
      const badge = doc.createElement('span');
      badge.className = `gw-badge gw-badge--${tone}`;
      badge.textContent = outcome;
      outTd.appendChild(badge);
      tr.appendChild(outTd);

      const hashShort = entry.hash ? String(entry.hash).slice(0, 14) : '—';
      tr.appendChild(makeCell(doc, hashShort, 'gw-table__cell--mono'));
      tbody.appendChild(tr);
    }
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
      tr.appendChild(makeCell(doc, client.name || client.client || '—', 'gw-table__cell--mono'));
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
      if (active) {
        const revokeBtn = doc.createElement('button');
        revokeBtn.type = 'button';
        revokeBtn.className = 'gw-btn gw-btn--danger-ghost gw-btn--sm';
        revokeBtn.textContent = 'Revoke grant';
        revokeBtn.addEventListener('click', () => void revokeClient(client.grantId || client.id || client.name));
        actTd.appendChild(revokeBtn);
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  };

  const renderStatus = () => {
    const badge = byId('daemon-status-badge');
    if (!statusInfo) {
      badge.textContent = 'Connected';
      badge.className = 'gw-badge gw-badge--success';
      return;
    }
    const running = statusInfo.running !== false;
    badge.textContent = running ? 'Daemon running' : 'Daemon stopped';
    badge.className = `gw-badge ${running ? 'gw-badge--success' : 'gw-badge--danger'}`;
    byId('status-state').textContent = running
      ? `Running${statusInfo.pid ? ` (PID ${statusInfo.pid})` : ''}`
      : 'Stopped';
    byId('status-version').textContent = statusInfo.version || '0.6.0';
    byId('status-socket').textContent = statusInfo.socketPath || '~/.grai/run/daemon.sock';
    byId('status-vault').textContent = statusInfo.vaultStatus || 'Local key file active (no unlock prompt)';
    byId('status-jvm').textContent = statusInfo.jvmHostStatus || 'Idle (starts on first connector call)';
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
    renderActivity();
    renderClients();
    renderStatus();
  };

  const unwrap = res => (isRecord(res?.structuredContent) ? res.structuredContent : res);

  const loadAll = async () => {
    if (destroyed || !transport.hasServerTools()) return;
    showError('');
    try {
      if (transport.mode === 'loopback') {
        const [st, conns, apps, act, cls] = await Promise.all([
          transport.requestHttp('GET', '/api/status').catch(() => null),
          transport.requestHttp('GET', '/api/connections').catch(() => null),
          transport.requestHttp('GET', '/api/approvals').catch(() => null),
          transport.requestHttp('GET', '/api/audit').catch(() => null),
          transport.requestHttp('GET', '/api/clients').catch(() => null),
        ]);
        applySnapshot({
          status: st,
          connections: Array.isArray(conns?.items) ? conns.items : (Array.isArray(conns) ? conns : connections),
          approvals: Array.isArray(apps?.items) ? apps.items : (Array.isArray(apps) ? apps : approvals),
          activity: Array.isArray(act?.items) ? act.items : (Array.isArray(act) ? act : activity),
          auditChain: isRecord(act?.chain) ? act.chain : auditChain,
          clients: Array.isArray(cls?.items) ? cls.items : (Array.isArray(cls) ? cls : clients),
        });
      } else {
        const res = await transport.callTool('grai_console_snapshot', {});
        applySnapshot(unwrap(res));
      }
    } catch (err) {
      showError(err?.message || 'Could not load console state.');
    }
  };

  const toggleConnection = async (name, enable) => {
    if (!name || destroyed) return;
    showError('');
    try {
      if (transport.mode === 'loopback') {
        await transport.requestHttp('POST', `/api/connections/${encodeURIComponent(name)}/${enable ? 'enable' : 'disable'}`, {});
      } else {
        await transport.callTool(enable ? 'enable_connection' : 'disable_connection', { name });
      }
      await loadAll();
    } catch (err) {
      showError(err?.message || 'Could not update connection state.');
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
      } else {
        const args = { handle: item.handle, action: decision };
        if (decision === 'approve' && item.digest) args.digest = item.digest;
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

  const revokeClient = async grantId => {
    if (!grantId || destroyed) return;
    showError('');
    try {
      if (transport.mode === 'loopback') {
        await transport.requestHttp('POST', `/api/clients/${encodeURIComponent(grantId)}/revoke`, {});
      } else {
        await transport.callTool('revoke_grant', { grantId });
      }
      await loadAll();
    } catch (err) {
      showError(err?.message || 'Could not revoke grant.');
    }
  };

  const transport = createTransport(win, {
    ...options,
    appInfo: { name: 'GRAI console', version: '0.6.0' },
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
  const onRefresh = () => void loadAll();
  const onVerify = () => void verifyAuditChain();
  const onFilter = () => renderActivity();
  const onAddConnection = () => {
    if (transport.mode === 'loopback' && win.location) {
      win.location.assign('/connect');
    } else if (transport.hasServerTools()) {
      void transport.callTool('open_connection_form', {});
    }
  };

  byId('theme-toggle-button').addEventListener('click', onThemeToggle);
  byId('contrast-toggle-button').addEventListener('click', onContrastToggle);
  byId('refresh-all-button').addEventListener('click', onRefresh);
  byId('verify-chain-button').addEventListener('click', onVerify);
  byId('audit-filter').addEventListener('input', onFilter);
  byId('add-connection-button').addEventListener('click', onAddConnection);

  syncThemeButtons();
  selectTab('connections');

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    transport.destroy();
    for (const [btn, fn] of tabHandlers) btn?.removeEventListener('click', fn);
    byId('theme-toggle-button').removeEventListener('click', onThemeToggle);
    byId('contrast-toggle-button').removeEventListener('click', onContrastToggle);
    byId('refresh-all-button').removeEventListener('click', onRefresh);
    byId('verify-chain-button').removeEventListener('click', onVerify);
    byId('audit-filter').removeEventListener('input', onFilter);
    byId('add-connection-button').removeEventListener('click', onAddConnection);
  }

  return { destroy, transport, selectTab, applySnapshot };
}

if (typeof window !== 'undefined' && window.document?.getElementById?.('grai-console')) {
  mountConsole(window);
}
