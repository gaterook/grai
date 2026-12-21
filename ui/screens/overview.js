import { createLogoBadge, fallbackIconUrlForType, pickIconSrc } from './transport.js';

const GRAI_APPS = [
  { id: 'codex', name: 'Codex', mark: 'Cx', tone: 'codex', review: 'Stage the local GRAI plugin and register it using the Codex CLI.' },
  { id: 'claude-desktop', name: 'Claude Desktop', mark: 'CD', tone: 'claude', review: 'Build the GRAI extension on this computer. Open the bundle in Claude Desktop to finish installing it.' },
  { id: 'cursor', name: 'Cursor', mark: 'Cu', tone: 'cursor', review: 'Add the GRAI MCP server to your Cursor configuration.' },
  { id: 'claude-code', name: 'Claude Code', mark: 'CC', tone: 'claude', review: 'Stage the local GRAI plugin and register it using the Claude CLI.' },
];
const STARTERS = [
  ['postgres', 'PostgreSQL', 'SQL database'], ['redis', 'Redis', 'Key-value store'],
  ['mongodb', 'MongoDB', 'Document database'], ['ssh', 'SSH', 'Remote host'],
  ['http', 'HTTP API', 'Web service'], ['mcp-server', 'MCP server', 'External tools'],
];

function mapElement(doc, tag, className, text) {
  const el = doc.createElement(tag);
  if (className) el.className = className;
  if (text != null) el.textContent = text;
  return el;
}

function mountWires(win, map, hub, wires) {
  const doc = win.document;
  let frame;
  const draw = () => {
    frame = null;
    wires.replaceChildren();
    const bounds = wires.getBoundingClientRect();
    if (!bounds.width || !doc.createElementNS) return;
    const center = hub.getBoundingClientRect();
    const endX = center.left - bounds.left + center.width / 2;
    const selected = map.querySelector('[data-selected="true"]');
    for (const node of map.querySelectorAll('[data-wire]')) {
      const rect = node.getBoundingClientRect();
      const above = rect.top < center.top;
      const startX = rect.left - bounds.left + rect.width / 2;
      const startY = (above ? rect.bottom : rect.top) - bounds.top;
      const endY = (above ? center.top : center.bottom) - bounds.top;
      const bend = (startY + endY) / 2;
      const path = doc.createElementNS('http://www.w3.org/2000/svg', 'path');
      path.setAttribute('class', 'gw-setup-map__network-path');
      path.setAttribute('d', `M${startX},${startY} C${startX},${bend} ${endX},${bend} ${endX},${endY}`);
      if (node.dataset.wire === 'paused') {
        path.setAttribute('data-muted', 'true');
        path.setAttribute('data-pending', 'true');
      } else if (selected && (selected === node || selected.dataset.side !== node.dataset.side && selected.dataset.wire === 'active')) {
        path.setAttribute('data-active', 'true');
      }
      wires.appendChild(path);
    }
  };
  const schedule = () => {
    if (!frame && win.requestAnimationFrame) frame = win.requestAnimationFrame(draw);
  };
  const observer = win.ResizeObserver && new win.ResizeObserver(schedule);
  observer?.observe(map);
  observer?.observe(hub);
  win.addEventListener?.('resize', schedule);
  return {
    schedule,
    destroy() {
      observer?.disconnect();
      win.removeEventListener?.('resize', schedule);
      if (frame) win.cancelAnimationFrame(frame);
    },
  };
}

export function mountOverview(win, actions) {
  const doc = win.document;
  const get = id => doc.getElementById(id);
  const el = (tag, cls, text) => mapElement(doc, tag, cls, text);
  const network = part => 'gw-setup-map__network-' + part;
  const { transport, selectTab, showError, showNotice, reload } = actions;
  const browser = transport.mode === 'loopback';
  const map = get('connection-map');
  const wires = mountWires(win, map, get('map-hub'), get('map-wires'));
  const dialog = get('overview-dialog');
  const body = get('overview-dialog-body');
  const confirm = get('overview-confirm');
  const close = get('overview-close');
  const search = get('map-search');
  const filter = get('map-filter');
  const controls = { enabled: get('endpoint-enabled'), readOnly: get('endpoint-readonly') };
  const subscriptions = [];
  let connections = [];
  let clients = [];
  let endpoint = null;
  let selection = null;
  let expanded = false;
  let saving = false;
  let confirmAction;
  let destroyed = false;

  function on(target, event, fn) {
    target.addEventListener(event, fn);
    subscriptions.push(() => target.removeEventListener(event, fn));
  }
  function button(text, fn, cls = 'gw-btn gw-btn--sm') {
    const b = el('button', cls, text);
    b.type = 'button';
    b.addEventListener('click', fn);
    return b;
  }
  const count = (n, word) => n + ' ' + word + (n === 1 ? '' : 's');
  const granted = app => app.status !== 'revoked' && !app.revoked;
  const keyOf = conn => conn.id || conn.name;
  // Match display names as well as the labels written by grai clients connect.
  // Authorization and grant changes always use the original grant ID.
  const presetFor = client => GRAI_APPS.find(app => app.id === client.name?.toLowerCase().replace(/ /g, '-'));
  const titleFor = client => presetFor(client)?.name || client.name || client.client || 'Unknown app';
  function status(text, tone = 'neutral') {
    const line = el('span', 'gw-status gw-status--' + tone);
    line.appendChild(el('span', 'gw-status__dot'));
    line.appendChild(el('span', 'gw-status__label', text));
    return line;
  }
  function mark(conn) {
    const src = pickIconSrc(transport.mode, conn.iconUrl || fallbackIconUrlForType(conn.type, conn.mark), conn.iconDataUri);
    const tile = createLogoBadge(doc, src) || el('span', '', (conn.typeName || conn.type || 'DB').slice(0, 2).toUpperCase());
    tile.className = 'gw-icon-tile gw-icon-tile--lg ' + (src ? 'gw-icon-tile--mark' : 'gw-icon-tile--neutral');
    return tile;
  }
  function iconButton(text, source, fn) {
    const b = button('', fn, 'gw-btn gw-btn--icon gw-btn--ghost gw-btn--sm ' + network('settings'));
    b.setAttribute('aria-label', text);
    b.title = text;
    const icon = get(source).querySelector('svg');
    if (icon?.cloneNode) b.appendChild(icon.cloneNode(true));
    else b.textContent = text;
    return b;
  }
  async function copy(text, target) {
    try {
      await win.navigator.clipboard.writeText(text);
      target.textContent = 'Copied';
    } catch {
      target.textContent = 'Select and copy manually';
    }
  }
  function command(text) {
    const row = el('div', 'grai-row grai-row--between');
    row.appendChild(el('code', 'gw-mono', text));
    const b = button('Copy', () => void copy(text, b));
    b.setAttribute('aria-label', 'Copy ' + text);
    row.appendChild(b);
    return row;
  }
  function openDialog(title, label, fn) {
    body.replaceChildren();
    get('overview-dialog-title').textContent = title;
    confirm.hidden = !fn;
    confirm.textContent = label || '';
    confirmAction = fn;
    close.textContent = fn ? 'Cancel' : 'Close';
    if (!dialog.open) dialog.showModal();
    close.focus();
  }
  on(close, 'click', () => dialog.close());
  on(dialog, 'cancel', event => { if (saving) event.preventDefault(); });
  on(confirm, 'click', async () => {
    if (saving || !confirmAction) return;
    saving = confirm.disabled = close.disabled = true;
    body.querySelector('[role="alert"]')?.remove();
    try {
      await confirmAction();
    } catch (error) {
      const alert = el('p', 'gw-alert gw-alert--danger', error.message || 'Could not apply the change.');
      alert.setAttribute('role', 'alert');
      body.appendChild(alert);
      if (error.status === 409) {
        confirmAction = null;
        confirm.hidden = true;
        close.textContent = 'Close';
        await reload();
      }
    } finally {
      saving = confirm.disabled = close.disabled = false;
    }
  });

  async function openBrowser() {
    try {
      const result = await transport.callTool('open_in_grai', { screen: 'ui' });
      if (result?.isError) throw new Error('Open GRAI from a terminal with grai ui.');
      showNotice('GRAI opened settings in your browser.');
    } catch (error) { showError(error.message); }
  }
  function edit(conn, tools = false) {
    if (!browser) return openBrowser();
    win.location.assign('/connections/' + encodeURIComponent(keyOf(conn)) + (tools ? '#tools' : ''));
  }
  function showTools() {
    if (!browser) return openBrowser();
    openDialog('Tools and rules');
    body.appendChild(el('p', 'gw-fg-secondary', 'Choose a service to review each tool’s mode or set a mode for all of its tools.'));
    if (endpoint?.readOnly) body.appendChild(el('p', 'gw-alert gw-alert--info', 'Read only is on for the entire endpoint. Saved tool modes remain in place.'));
    for (const conn of connections) {
      const b = button('', () => edit(conn, true), 'gw-btn grai-tool-link');
      b.appendChild(mark(conn));
      b.appendChild(el('span', 'gw-truncate', conn.name));
      b.appendChild(el('span', 'gw-fg-muted', count(conn.toolCount ?? 0, 'tool')));
      body.appendChild(b);
    }
    if (!connections.length) body.appendChild(button('Add service', actions.add));
  }
  function setupApp(app) {
    if (!browser) return openBrowser();
    if (!app) {
      openDialog('Connect an AI app');
      body.appendChild(el('p', 'gw-fg-secondary', 'Choose an app to review the changes to its local setup.'));
      for (const a of GRAI_APPS) body.appendChild(button(a.name, () => setupApp(a), 'gw-btn'));
      return;
    }
    let target = app.id;
    openDialog('Connect ' + app.name, app.id === 'claude-desktop' ? 'Build extension' : 'Connect', async () => {
      const result = await transport.requestHttp('POST', '/api/clients/connect', { target }, {}, 90000);
      openDialog(app.name + ' setup');
      body.appendChild(el('p', 'gw-text-body', result.message));
      body.appendChild(el('p', 'gw-fg-muted', 'After your app starts GRAI, refresh the map to see its grant.'));
      await reload();
    });
    const review = el('p', 'gw-text-body', app.review);
    const alternative = el('div', 'gw-stack gw-stack--sm');
    const update = () => {
      const toml = target === 'codex-toml';
      review.textContent = toml ? 'Add the GRAI MCP server to Codex config.toml. Custom GRAI entries are preserved.' : app.review;
      alternative.replaceChildren(el('span', 'gw-text-small gw-fg-muted', 'Or run in your terminal'), command('grai clients connect ' + app.id + (toml ? ' --mode toml' : '')));
    };
    if (app.id === 'codex') {
      const method = el('select', 'gw-select');
      method.setAttribute('aria-label', 'Codex setup method');
      for (const [id, title] of [['codex', 'Plugin with skills'], ['codex-toml', 'MCP only · config.toml']]) {
        const option = el('option', '', title);
        option.value = id;
        method.appendChild(option);
      }
      method.addEventListener('change', () => { target = method.value; update(); });
      body.appendChild(method);
    }
    update();
    body.appendChild(review);
    body.appendChild(el('p', 'gw-text-small gw-fg-secondary', 'This app will use the default endpoint and its enabled services. You can revoke its grant in AI apps.'));
    body.appendChild(alternative);
  }
  function requestEndpointChange(key) {
    const value = controls[key].checked;
    controls[key].checked = !!endpoint?.[key];
    if (!endpoint || !browser || value === endpoint[key]) return;
    const revision = endpoint.revision;
    const [title, text, label] = key === 'enabled'
      ? (value ? ['Resume access?', 'Apps with active grants can call enabled services again under your saved rules.', 'Resume access']
        : ['Pause access?', 'Block new calls on default for every app. Calls already running can finish. Use grai ui to resume access.', 'Pause access'])
      : (value ? ['Make default read only?', 'Block changes and bypass across all services. GRAI keeps the saved tool modes.', 'Turn on read only']
        : ['Turn off read only?', 'Saved tool modes apply again, including any bypass permissions. This affects every service on default.', 'Turn off read only']);
    openDialog(title, label, async () => {
      const result = await transport.requestHttp('POST', '/api/endpoint', { revision, [key]: value });
      dialog.close();
      update({ endpoint: result });
      await reload();
      if (result.warning) showNotice(result.warning);
    });
    body.appendChild(el('p', 'gw-text-body', text));
  }

  function choose(card, side, item) {
    const selected = selection?.card === card;
    if (selection) {
      selection.card.dataset.selected = 'false';
      selection.card.querySelector('button').setAttribute('aria-pressed', 'false');
    }
    selection = null;
    if (card && !selected) {
      selection = { card, side, item };
      card.dataset.selected = 'true';
      card.querySelector('button').setAttribute('aria-pressed', 'true');
    }
    inspect();
    wires.schedule();
  }
  function inspect() {
    const active = clients.filter(granted).length;
    const enabled = connections.filter(c => c.enabled !== false).length;
    const counts = count(enabled, 'enabled service') + ' · ' + count(active, 'active grant');
    get('endpoint-counts').textContent = counts;
    get('inspect-description').textContent = counts;
    const { item, side } = selection || {};
    const service = side === 'service';
    get('inspect-title').textContent = item ? (service ? item.name : titleFor(item)) + ' through default' : 'Access through default';
    get('inspect-manage').textContent = item ? (service ? 'Edit connection' : 'Manage app') : 'Manage access';
    get('inspect-reset').hidden = !item;
    let detail = endpoint?.enabled === false ? 'Access is paused. Your settings will apply when you resume.'
      : !endpoint ? 'Open settings in GRAI to review the endpoint.'
      : endpoint.readOnly ? 'Read only is on for every service.' : 'Tool modes and approval rules apply to each service.';
    if (!item && !connections.length && endpoint?.enabled) detail = 'Add your first service to choose which tools your apps can use.';
    if (service) detail += ' ' + (item.enabled === false ? 'This service is disabled.' : count(item.toolCount || 0, 'tool') + ' configured for ' + item.name + '.');
    if (side === 'app') detail += ' ' + (granted(item) ? 'Last seen ' + (item.lastSeenAt || item.grantedAt || 'unknown') + '.' : 'This grant is revoked.');
    get('inspect-detail').textContent = detail;
  }
  function cardNode(side, item, active, mark, name, starter = false) {
    const card = el('div', 'gw-card ' + network(side));
    card.dataset.side = side;
    const node = starter ? el('div', network('node')) : button('', () => choose(card, side, item), network('node'));
    if (!starter) {
      card.dataset.wire = endpoint?.enabled && active ? 'active' : 'paused';
      node.setAttribute('aria-pressed', 'false');
    }
    node.appendChild(mark);
    const label = el('span', network('label'));
    const heading = el('span', network('name'));
    const text = el('strong', 'gw-truncate', name);
    text.title = name;
    heading.appendChild(text);
    label.appendChild(heading);
    node.appendChild(label);
    card.appendChild(node);
    return { card, label, heading };
  }
  function renderService(conn) {
    const enabled = conn.enabled !== false;
    const { card, heading, label } = cardNode('service', conn, enabled, mark(conn), conn.name);
    if (['dev', 'stage', 'prod'].includes(conn.env)) heading.appendChild(el('span', 'gw-env gw-env--' + conn.env, conn.env.toUpperCase()));
    label.appendChild(el('span', 'gw-text-caption gw-fg-muted', (conn.typeName || conn.type) + ' · ' + count(conn.toolCount || 0, 'tool')));
    const health = actions.health(conn.health?.state, enabled);
    const state = !enabled ? 'Disabled' : !endpoint ? 'Access unknown' : !endpoint.enabled ? 'Endpoint paused'
      : health === 'unhealthy' ? 'Unreachable' : health === 'degraded' ? 'Degraded' : health === 'healthy' ? 'Healthy' : 'Enabled';
    label.appendChild(status(state, state === 'Unreachable' ? 'danger' : state === 'Degraded' ? 'warning' : state === 'Healthy' ? 'success' : 'neutral'));
    const row = el('div', network('actions'));
    row.appendChild(iconButton('Edit ' + conn.name, 'tab-setup', () => edit(conn)));
    const toggle = el('label', network('toggle'));
    const track = el('span', 'gw-switch');
    const input = el('input', 'gw-switch__input');
    input.type = 'checkbox';
    input.setAttribute('role', 'switch');
    input.setAttribute('aria-label', 'Enable ' + conn.name);
    input.checked = enabled;
    input.dataset.service = keyOf(conn);
    input.addEventListener('change', async () => {
      input.disabled = true;
      input.checked = enabled;
      await actions.toggle(browser ? keyOf(conn) : conn.name, !enabled);
      input.disabled = false;
      if (!destroyed) {
        const replacement = [...get('map-services').querySelectorAll('[data-service]')].find(b => b.dataset.service === keyOf(conn));
        replacement?.focus({ preventScroll: true });
      }
    });
    track.appendChild(input);
    track.appendChild(el('span', 'gw-switch__control'));
    toggle.appendChild(track);
    toggle.appendChild(el('span', 'gw-text-caption gw-fg-muted', enabled ? 'On' : 'Off'));
    row.appendChild(toggle);
    card.appendChild(row);
    return card;
  }
  function renderServices() {
    const list = get('map-services');
    if (selection?.side === 'service') choose(null);
    list.replaceChildren();
    get('service-scope').hidden = !connections.length;
    get('service-start').hidden = !!connections.length;
    if (!connections.length) {
      for (const [type, name, hint] of STARTERS) {
        const li = el('li');
        const b = button('', () => browser ? win.location.assign('/connect?type=' + type) : actions.add(), 'gw-card ' + network('node'));
        b.appendChild(mark({ type }));
        const text = el('span', network('label'));
        text.appendChild(el('strong', '', name));
        text.appendChild(el('span', 'gw-text-small gw-fg-muted', hint));
        b.appendChild(text);
        const plus = get('map-add').querySelector('svg')?.cloneNode?.(true);
        if (plus) b.appendChild(plus);
        li.appendChild(b);
        list.appendChild(li);
      }
    } else {
      const q = search.value.trim().toLowerCase();
      const f = filter.value;
      const matches = connections.filter(c => {
        const health = actions.health(c.health?.state, c.enabled);
        if (f === 'issues' ? !['unhealthy', 'degraded'].includes(health)
          : f === 'enabled' ? c.enabled === false : f === 'disabled' ? c.enabled !== false : f && f !== c.env) return false;
        return [c.name, c.typeName, c.type, c.env, c.target].some(v => String(v || '').toLowerCase().includes(q));
      });
      get('service-count').textContent = count(matches.length, 'service');
      get('map-expand').hidden = matches.length <= 6;
      get('map-expand').textContent = expanded ? 'Show fewer' : 'Show all';
      get('map-expand').setAttribute('aria-expanded', String(expanded));
      for (const conn of matches.slice(0, expanded ? matches.length : 6)) {
        const li = el('li');
        li.appendChild(renderService(conn));
        list.appendChild(li);
      }
      if (!matches.length) {
        const empty = el('li', network('empty') + ' grai-row', 'No matching services');
        empty.appendChild(button('Clear filters', () => { search.value = filter.value = ''; renderServices(); search.focus(); }));
        list.appendChild(empty);
      }
    }
    wires.schedule();
  }

  function renderApps() {
    const apps = get('map-apps');
    apps.replaceChildren();
    const rows = el('ul', network('grid'));
    rows.setAttribute('aria-label', 'AI apps');
    const missing = GRAI_APPS.filter(app => !clients.some(c => presetFor(c) === app));
    for (const item of [...clients, ...missing]) {
      const unconfigured = missing.includes(item);
      const preset = unconfigured ? item : presetFor(item);
      const name = unconfigured ? preset.name : titleFor(item);
      const logo = el('span', 'gw-client-mark gw-client-mark--' + (preset?.tone || 'generic'), preset?.mark || name.slice(0, 2).toUpperCase());
      const li = el('li');
      const active = !unconfigured && granted(item);
      const { card, label } = cardNode('app', item, active, logo, name, unconfigured);
      label.appendChild(status(unconfigured ? 'Not connected' : !active ? 'Revoked' : endpoint?.enabled === false ? 'Endpoint paused' : 'Grant active', active && endpoint?.enabled ? 'success' : 'neutral'));
      card.appendChild(button(unconfigured ? 'Connect' : 'Manage', () => unconfigured ? setupApp(preset) : manageApp(item)));
      li.appendChild(card);
      rows.appendChild(li);
    }
    apps.appendChild(rows);
  }
  function manageApp(item) {
    if (!browser) return openBrowser();
    const active = granted(item);
    const action = active ? 'revoke' : 'restore';
    openDialog(titleFor(item), active ? 'Revoke grant' : 'Restore grant', async () => {
      dialog.close();
      await actions.grant(action, item.grantId || item.id);
    });
    body.appendChild(el('p', 'gw-text-body', (active ? 'Revoke access for ' : 'Restore access for ') + item.name + ' on default? Apps choose their own names and can reconnect under another name.'));
    const app = presetFor(item);
    if (app) body.appendChild(button('Review setup', () => setupApp(app)));
  }

  function update(state) {
    if (destroyed) return;
    if (state.connections) connections = state.connections;
    if (state.clients) clients = state.clients.filter(c => !c.endpoint || c.endpoint === 'default');
    if ('endpoint' in state) endpoint = state.endpoint;
    map.setAttribute('aria-busy', 'false');
    get('endpoint-controls').hidden = !browser;
    get('endpoint-open').hidden = browser;
    for (const [key, input] of Object.entries(controls)) {
      input.checked = !!endpoint?.[key];
      input.disabled = !browser || !endpoint?.revision;
    }
    const badge = get('endpoint-status');
    badge.className = 'gw-badge gw-badge--' + (!endpoint || !endpoint.enabled ? 'neutral' : endpoint.readOnly ? 'info' : 'success');
    badge.textContent = !endpoint ? (browser ? 'Unavailable' : 'Local MCP') : !endpoint.enabled ? 'Paused' : endpoint.readOnly ? 'Read only' : 'Access on';
    get('pause-banner').hidden = endpoint?.enabled !== false;
    selection = null;
    renderServices();
    renderApps();
    inspect();
  }
  function activity(query) {
    get('audit-filter').value = query || '';
    actions.filterActivity();
    selectTab('activity');
  }
  on(get('overview-add'), 'click', actions.add);
  on(get('map-add'), 'click', actions.add);
  on(get('map-list'), 'click', () => selectTab('connections'));
  on(get('map-connect'), 'click', () => setupApp());
  on(get('clients-connect'), 'click', () => setupApp());
  on(get('map-tools'), 'click', showTools);
  on(get('endpoint-open'), 'click', openBrowser);
  on(controls.enabled, 'change', () => requestEndpointChange('enabled'));
  on(controls.readOnly, 'change', () => requestEndpointChange('readOnly'));
  on(get('inspect-reset'), 'click', () => choose(null));
  on(get('inspect-activity'), 'click', () => activity(selection?.item.name));
  on(get('insights-activity'), 'click', () => activity());
  on(get('inspect-manage'), 'click', () => {
    if (selection?.side === 'service') edit(selection.item);
    else if (selection) manageApp(selection.item);
    else if (browser) controls.enabled.focus();
    else void openBrowser();
  });
  on(get('overview-help'), 'click', () => {
    openDialog('How GRAI works');
    for (const [title, text] of [
      ['1. Add a service', 'Pick a connector and enter credentials locally. Apps call tools without receiving stored credentials.'],
      ['2. Set access', 'Use the default endpoint to pause access or require read-only operations. Choose individual tool modes in Tools and rules.'],
      ['3. Connect your AI app', 'Review setup and restart the app. The map shows its grant after its first MCP connection. Review requests in Approvals and calls in Activity.'],
    ]) {
      const step = el('section', 'gw-stack gw-stack--sm');
      step.appendChild(el('h3', 'gw-text-ui', title));
      step.appendChild(el('p', 'gw-fg-secondary', text));
      body.appendChild(step);
    }
  });
  on(get('copy-mcp'), 'click', async () => {
    try {
      await win.navigator.clipboard.writeText('grai mcp');
      showNotice('Copied grai mcp.');
    } catch { showError('Select grai mcp and copy it manually.'); }
  });
  on(search, 'input', renderServices);
  on(filter, 'change', renderServices);
  on(get('map-expand'), 'click', () => { expanded = !expanded; renderServices(); });
  on(doc, 'keydown', event => {
    if (event.key !== '/' || get('panel-overview').hidden || dialog.open || search.closest?.('[hidden]') ||
        event.ctrlKey || event.metaKey || event.altKey || event.target?.matches?.('input,textarea,select,[contenteditable]')) return;
    event.preventDefault();
    search.focus();
  });
  for (const app of GRAI_APPS) get('setup-commands').appendChild(command('grai clients connect ' + app.id));
  return {
    update, redraw: wires.schedule,
    destroy() {
      destroyed = true;
      wires.destroy();
      subscriptions.forEach(remove => remove());
    },
  };
}
