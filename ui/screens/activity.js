import { clientApp, createLogoBadge } from './transport.js';
import { activityTime, activityMatches, activityOutcome, activityBuckets, activityTraces, activityExport } from './activity-data.js';

// The host owns the transport and the masked detail drawer. Only summary rows
// enter search, charts, saved filters and downloads.
export function mountActivity(win, actions) {
  const doc = win.document;
  const get = id => doc.getElementById(id);
  const ac = id => get('ac-' + id);
  const search = get('audit-filter');
  const cleanups = [];
  function on(node, event, fn) {
    node.addEventListener(event, fn);
    cleanups.push(() => node.removeEventListener(event, fn));
  }
  function add(parent, tag, cls, text) {
    const node = doc.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = String(text);
    return parent.appendChild(node);
  }
  function icon(parent, id) {
    const svg = ac(id).querySelector('svg')?.cloneNode?.(true);
    if (svg) parent.appendChild(svg);
  }
  function button(parent, cls, text, click) {
    const btn = add(parent, 'button', cls, text);
    btn.type = 'button';
    btn.addEventListener('click', click);
    return btn;
  }
  function notice(message) {
    ac('error').hidden = !message;
    ac('error').textContent = message;
  }
  const hour = 3600000;
  const pageSize = 100;
  const isChange = row => row.kind === 'setup_change';
  const decisions = {
    allowed: ['success', 'Allowed'], approved: ['success', 'Approved'],
    denied: ['danger', 'Denied'], rejected: ['danger', 'Rejected'], error: ['danger', 'Error'],
    pending: ['warning', 'Waiting for approval'], expired: ['neutral', 'Expired'], unknown: ['neutral', 'Unknown'],
  };
  const series = [
    ['allowed', 'success', 'Allowed or approved'], ['pending', 'warning', 'Waiting for approval'],
    ['denied', 'danger', 'Denied, rejected or failed'], ['expired', 'neutral', 'Expired'],
  ];
  const shortDate = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric' });
  const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
  const number = n => n.toLocaleString('en-US');
  const query = () => search.value.trim();
  let rows = [], exported = [], zoom = null, facets = {}, shown = pageSize;
  let setup = false, traces = false, sort = 'time', direction = -1;
  let active = false, loaded = false, live = false, fetching = false;
  let generation = 0, timer, limit = 10000, high = Date.now() + 1, low = 0;
  const expandedTraces = new Set();
  ac('interval').value = '30';
  ac('range').value = actions.fetchPage ? '168' : '0';
  ac('interval-wrap').hidden = ac('live').hidden = !actions.fetchPage;
  ac('insights').hidden = !actions.insights;
  ac('export-wrap').hidden = !actions.download;
  ac('views').hidden = !actions.download;

  // Local diagnostics never enter the audit rows, filters or downloads.
  const logDialog = ac('logs-dialog');
  const logRows = ac('logs-rows');
  const logTone = code => code === 'OK' ? 'success' : code === 'NEEDS_CONFIRMATION' ? 'warning' : 'danger';
  let logRequest = 0;
  function logRow(item) {
    const row = add(logRows, 'tr');
    const stamp = Date.parse(item.time);
    const when = add(row, 'td');
    if (Number.isFinite(stamp)) {
      const time = add(when, 'time', 'grai-log-time', new Date(stamp).toLocaleTimeString('en-GB'));
      time.setAttribute('datetime', item.time);
      add(when, 'div', 'gw-fg-muted', shortDate.format(stamp));
    } else when.textContent = '—';
    const check = add(row, 'td');
    add(check, 'strong', '', item.operation === 'discover' ? 'Load databases' : 'Test connection');
    add(check, 'div', 'gw-fg-muted', item.type);
    const target = add(row, 'td', 'gw-mono');
    if (item.database) add(target, 'div', '', item.database);
    if (item.ssh) add(target, 'div', 'gw-fg-muted', 'SSH · ' + item.ssh);
    if (!item.database && !item.ssh) target.textContent = '—';
    const settings = add(row, 'td');
    if (item.sslMode) add(settings, 'div', '', 'SSL · ' + (item.sslMode === 'disable' ? 'Off' : item.sslMode));
    if (typeof item.allowPublicKeyRetrieval === 'boolean') {
      add(settings, 'div', 'gw-fg-muted', 'Key retrieval · ' + (item.allowPublicKeyRetrieval ? 'On' : 'Off'));
    }
    if (!settings.textContent) settings.textContent = '—';
    const result = add(row, 'td');
    add(result, 'span', 'gw-badge gw-badge--wrap gw-badge--' + logTone(item.code), item.code || 'Unknown');
    if (Number.isFinite(item.durationMs)) add(result, 'span', 'gw-fg-muted', ' ' + number(item.durationMs) + ' ms');
    if (item.message) add(result, 'div', '', item.message);
  }
  function clearLogs() {
    logRequest++;
    logRows.replaceChildren();
    ac('logs-table').hidden = true;
    ac('logs-summary').textContent = '';
    ac('logs-state').hidden = false;
    ac('logs-refresh').disabled = false;
  }
  async function refreshLogs() {
    const request = ++logRequest;
    const status = ac('logs-state');
    ac('logs-refresh').disabled = true;
    if (status.hidden) ac('logs-summary').textContent = 'Refreshing…';
    else status.textContent = 'Loading connection checks…';
    try {
      const data = await actions.fetchLogs();
      if (request !== logRequest || !logDialog.open) return;
      const items = data.items.slice().sort((a, b) => Date.parse(b.time) - Date.parse(a.time)).slice(0, 100);
      logRows.replaceChildren();
      items.forEach(logRow);
      ac('logs-table').hidden = !items.length;
      status.hidden = !!items.length;
      status.textContent = items.length ? '' : 'No checks yet. Test a connection or load databases to see results here.';
      ac('logs-summary').textContent = items.length + (items.length === 1 ? ' check' : ' checks') +
        ' · ' + items.filter(item => logTone(item.code) === 'danger').length + ' failed';
      ac('logs-body').scrollTop = 0;
    } catch (error) {
      if (request !== logRequest || !logDialog.open) return;
      clearLogs();
      status.textContent = [401, 403].includes(error.status) ? 'Session expired. Run grai ui to open a new session.'
        : 'Could not load connection checks. Try Refresh.';
    } finally {
      if (request === logRequest) ac('logs-refresh').disabled = false;
    }
  }
  if (actions.fetchLogs) {
    ac('logs').hidden = false;
    icon(ac('logs-icon'), 'logs');
    icon(ac('logs-refresh'), 'refresh');
    on(ac('logs'), 'click', () => {
      logDialog.showModal();
      void refreshLogs();
    });
    on(ac('logs-refresh'), 'click', refreshLogs);
    on(ac('logs-close'), 'click', () => logDialog.close());
    on(logDialog, 'close', clearLogs);
    on(win, 'pagehide', () => { if (logDialog.open) logDialog.close(); });
  }

  function age(time) {
    if (!Number.isFinite(time)) return '—';
    const seconds = Math.floor((Date.now() - time) / 1000);
    for (const [unit, size] of [['day', 86400], ['hour', 3600], ['min', 60], ['sec', 1]]) {
      if (seconds >= size) {
        const n = Math.floor(seconds / size);
        return n + ' ' + unit + (n > 1 && size >= 3600 ? 's' : '') + ' ago';
      }
    }
    return 'Just now';
  }
  function bytes(n) {
    if (!Number.isFinite(n)) return '—';
    const unit = Math.min(4, Math.floor(Math.log2(Math.max(1, n)) / 10));
    return Number((n / 1024 ** unit).toFixed(1)) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][unit];
  }
  function graph(data) {
    ac('histogram').hidden = setup || !data.length;
    if (ac('histogram').hidden) return;
    const root = ac('plot'), legend = ac('legend');
    root.replaceChildren();
    legend.replaceChildren();
    const end = zoom?.end ?? high;
    const start = zoom?.start ?? (low || data.reduce((t, row) => Math.min(t, activityTime(row) || t), end - hour));
    const bins = activityBuckets(data, start, end, end - start > 24 * hour ? 42 : 24);
    const peak = Math.max(0, ...bins.map(b => b.total));
    if (!peak) { ac('histogram').hidden = true; return; }
    const step = 10 ** Math.floor(Math.log10(peak));
    const scale = Math.ceil(peak / step) * step;
    const divisions = [4, 3, 2, 1].find(n => scale % n === 0);
    function position(node, fraction) {
      node.style?.setProperty('--v', String(fraction));
      return node;
    }
    const plot = add(root, 'div', 'gw-chart__plot');
    for (let i = 1; i <= divisions; i++) {
      const line = position(add(plot, 'span', 'gw-chart__gridline'), i / divisions);
      add(line, 'span', 'gw-chart__label', number(scale * i / divisions));
    }
    const canZoom = end - start > 60000;
    ac('zoom-hint').hidden = !canZoom;
    const bars = [];
    for (const bin of bins) {
      const bar = button(plot, 'gw-chart__bar', '', () => {
        zoom = bin;
        shown = pageSize;
        render();
        ac('reset').focus();
      });
      bar.disabled = !bin.total || !canZoom;
      bar.title = new Date(bin.start).toLocaleString() + ' – ' + new Date(bin.end).toLocaleString() +
        ' · ' + bin.total + ' calls · ' + bin.denied + ' denied, rejected or failed';
      bar.setAttribute('aria-label', bar.title);
      for (const [key, color] of series) {
        if (bin[key]) position(add(bar, 'span', 'gw-chart__segment gw-chart__segment--' + color), bin[key] / scale);
      }
      if (!bar.disabled) {
        bar.tabIndex = bars.length ? -1 : 0;
        bars.push(bar);
        bar.addEventListener('keydown', e => {
          const i = bars.indexOf(bar);
          const next = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: bars.length - 1 }[e.key];
          if (!bars[next]) return;
          e.preventDefault();
          bar.tabIndex = -1;
          bars[next].tabIndex = 0;
          bars[next].focus();
        });
      }
    }
    const axis = add(root, 'div', 'gw-chart__axis');
    const format = end - start > 48 * hour ? shortDate : clock;
    for (const f of [0, .25, .5, .75, 1]) {
      const label = f === 1 && !zoom ? 'Now' : format.format(start + f * (end - start));
      position(add(axis, 'span', 'gw-chart__label', label), f);
    }
    for (const [key, color, label] of series) {
      const li = add(legend, 'li', 'gw-legend__item');
      add(li, 'span', 'gw-legend__swatch gw-legend__swatch--' + color);
      add(li, 'span', '', label);
      add(li, 'span', 'gw-legend__value', number(bins.reduce((n, bin) => n + bin[key], 0)));
    }
  }

  function heading() {
    const head = ac('head');
    head.replaceChildren();
    const titles = setup ? ['Time', 'Change', 'Subject', 'Changed by', 'Before', 'After']
      : ['Time', 'Decision', 'Tool · connection', 'AI app · endpoint', 'Duration', 'Traffic'];
    titles.forEach((title, i) => {
      const th = add(head, 'th', !setup && i > 3 ? 'gw-table__cell--num' : '');
      th.setAttribute('scope', 'col');
      const key = title.toLowerCase();
      if (!['time', 'duration'].includes(key)) { th.textContent = title; return; }
      const asc = direction === 1;
      th.setAttribute('aria-sort', sort !== key ? 'none' : asc ? 'ascending' : 'descending');
      const btn = button(th, 'gw-table__sort', title, () => {
        direction = sort === key ? -direction : -1;
        sort = key;
        render();
        ac('head').querySelectorAll('button')[key === 'time' ? 0 : 1]?.focus();
      });
      icon(btn, sort !== key ? 'sort' : asc ? 'asc' : 'desc');
    });
  }
  function timeCell(tr, row) {
    const stamp = activityTime(row);
    const time = add(add(tr, 'td'), 'time', 'grai-log-time', age(stamp));
    if (Number.isFinite(stamp)) {
      time.title = new Date(stamp).toLocaleString();
      time.setAttribute('datetime', new Date(stamp).toISOString());
    }
  }
  function rowButton(parent, open, toggle) {
    const tr = add(parent, 'tr', 'grai-activity-row' + (open ? ' grai-activity-row--expanded' : ''));
    tr.setAttribute('role', 'button');
    tr.setAttribute('tabindex', '0');
    tr.setAttribute('aria-expanded', String(open));
    tr.addEventListener('click', toggle);
    tr.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        toggle();
      }
    });
    return tr;
  }
  function eventRow(body, row, index) {
    const key = actions.key(row, index);
    const open = actions.expanded(key);
    const tr = rowButton(body, open, () => actions.toggle(row, key));
    tr.setAttribute('data-activity-key', key);
    if (row.id != null) tr.setAttribute('data-activity-id', String(row.id));
    tr.setAttribute('data-activity-kind', row.kind || 'tool_call');
    timeCell(tr, row);
    if (isChange(row)) {
      const cell = add(tr, 'td', 'gw-text-code-sm', row.event || 'Setup change');
      if (row.notByGrai) add(cell, 'span', 'gw-badge gw-badge--danger gw-badge--sm', 'Unverified');
      for (const value of [row.subject || row.connection, row.actor || row.client, row.changeFrom, row.changeTo]) {
        add(tr, 'td', 'grai-log-value', value || '—').title = value || '';
      }
    } else {
      const [tone, name] = decisions[activityOutcome(row)];
      const decision = add(tr, 'td');
      const badge = add(decision, 'span', 'gw-badge gw-badge--sm gw-badge--' + tone);
      if (row.notByGrai) add(decision, 'span', 'gw-badge gw-badge--danger gw-badge--sm', 'Unverified');
      icon(badge, tone);
      add(badge, 'span', '', name);
      const tool = add(tr, 'td');
      add(tool, 'div', 'gw-text-code-sm grai-log-value', row.tool || '—').title = row.tool || '';
      const connection = add(tool, 'div', 'gw-text-caption gw-mono grai-log-value', row.connection || '—');
      connection.title = row.connection || '';
      const env = String(row.env || row.connectionEnv || '').toLowerCase();
      if (['prod', 'stage', 'dev'].includes(env)) add(connection, 'span', 'gw-env gw-env--' + env, env.toUpperCase());
      const app = add(tr, 'td');
      const client = String(row.client || 'Unknown');
      const known = clientApp(client);
      const line = add(app, 'div', 'grai-log-app');
      const logo = createLogoBadge(doc, known?.iconUrl, 'grai-logo-badge--sm');
      if (logo) line.appendChild(logo);
      else add(line, 'span', 'gw-client-mark gw-client-mark--sm', client.charAt(0).toUpperCase());
      add(line, 'span', 'grai-log-value', known?.title || client).title = client;
      const endpoint = add(app, 'div', 'grai-log-app gw-text-caption gw-mono');
      icon(endpoint, 'route');
      add(endpoint, 'span', '', row.endpoint || 'default');
      const ms = row.durationMs;
      add(tr, 'td', 'gw-table__cell--num', !Number.isFinite(ms) ? '—' : ms >= 1000 ? (ms / 1000).toFixed(1) + ' s' : ms + ' ms');
      const traffic = add(tr, 'td', 'gw-table__cell--num');
      add(traffic, 'div', '', bytes(row.requestBytes) + ' in');
      add(traffic, 'div', 'gw-text-caption', bytes(row.resultBytes) + ' out');
    }
    if (open) body.appendChild(actions.detail(row, key));
  }

  function traceRow(body, group) {
    const row = group[0];
    const key = row.traceId || row.approvalId || row.callId;
    const open = expandedTraces.has(key);
    const tr = rowButton(body, open, () => {
      if (open) expandedTraces.delete(key);
      else expandedTraces.add(key);
      render();
    });
    const td = add(tr, 'td', 'gw-text-code-sm');
    td.setAttribute('colspan', '6');
    icon(td, open ? 'asc' : 'desc');
    add(td, 'strong', '', ' ' + (row.tool || 'Trace') + ' · ' + group.length + ' events · ');
    add(td, 'span', 'gw-fg-muted', String(key) + ' · ' + age(activityTime(row)));
    if (open) group.forEach((item, i) => eventRow(body, item, i));
  }

  const fields = {
    decision: ['Decision', activityOutcome], tool: ['Tool', r => r.tool],
    connection: ['Connection', r => r.connection], env: ['Environment', r => r.env || r.connectionEnv],
    client: ['AI app', r => r.client], event: ['Change', r => r.event], actor: ['Changed by', r => r.actor || r.client],
  };
  const keys = () => setup ? ['event', 'actor'] : ['decision', 'tool', 'connection', 'env', 'client'];
  function facetControls() {
    const container = ac('facets');
    container.replaceChildren();
    const subset = rows.filter(r => isChange(r) === setup);
    for (const key of keys()) {
      const [label, read] = fields[key];
      const select = add(container, 'select', 'gw-select');
      select.setAttribute('aria-label', label);
      add(select, 'option', '', label).value = '';
      const options = new Set(subset.map(read).filter(Boolean));
      if (facets[key]) options.add(facets[key]);
      for (const value of [...options].sort()) add(select, 'option', '', value).value = value;
      select.value = facets[key] || '';
      select.addEventListener('change', () => {
        facets[key] = select.value;
        shown = pageSize;
        render();
      });
    }
  }
  function select(id, selected) {
    ac(id).setAttribute('aria-selected', String(selected));
    ac(id).tabIndex = selected ? 0 : -1;
  }
  function render() {
    const text = query();
    const matches = rows.filter(row => {
      const time = activityTime(row);
      return (!low || time >= low && time < high) && activityMatches(row, text);
    });
    const changes = matches.filter(isChange).length;
    ac('calls-count').textContent = number(matches.length - changes);
    ac('changes-count').textContent = number(changes);
    select('calls', !setup);
    select('changes', setup);
    select('events', !traces);
    select('traces', traces);
    ac('results').setAttribute('aria-labelledby', setup ? 'ac-changes' : 'ac-calls');
    ac('modes').hidden = ac('privacy').hidden = setup;
    ac('mask-info').hidden = setup || ac('mask').getAttribute('aria-expanded') !== 'true';
    search.placeholder = setup ? 'Filter changes by event, actor or subject' : 'Filter: decision:denied tool:sql_* env:prod client:codex';
    const selected = keys().filter(key => facets[key]);
    const filtered = matches.filter(row => {
      if (isChange(row) !== setup || selected.some(k => fields[k][1](row) !== facets[k])) return false;
      return !zoom || activityTime(row) >= zoom.start && activityTime(row) < zoom.end;
    });
    const filters = [text, ...selected.map(k => k + ':' + facets[k])].filter(Boolean);
    ac('summary').textContent = filters.join(' · ') || (setup ? 'All changes in the range.' : 'All calls in the range.');
    ac('clear').hidden = !filters.length;
    ac('reset').hidden = !zoom;
    const count = filtered.length;
    ac('total').textContent = number(count) + (setup ? ' change' : ' call') + (count === 1 ? '' : 's');
    graph(filtered);
    const groups = setup ? [] : activityTraces(filtered);
    ac('events-count').textContent = number(count);
    ac('traces-count').textContent = number(groups.length);
    const body = get('activity-tbody');
    const focused = doc.activeElement?.getAttribute?.('data-activity-key');
    body.replaceChildren();
    heading();
    ac('head').hidden = traces;
    const results = traces ? groups : filtered;
    const byDuration = sort === 'duration' && !setup;
    if (!traces) results.sort((a, b) => {
      const x = byDuration ? a.durationMs : activityTime(a);
      const y = byDuration ? b.durationMs : activityTime(b);
      if (!Number.isFinite(x) || !Number.isFinite(y)) return Number(Number.isFinite(y)) - Number(Number.isFinite(x));
      return direction * (x - y);
    });
    exported = traces ? groups.flat() : results;
    ac('export').disabled = !exported.length;
    get('activity-table-wrap').hidden = !results.length;
    get('activity-empty').hidden = !!results.length;
    ac('more').hidden = results.length <= shown;
    if (!results.length) {
      get('activity-empty-title').textContent = traces ? 'No linked events' : filters.length ? 'No matching activity'
        : setup ? 'No setup changes' : 'No agent calls';
      ac('hint').textContent = traces ? 'Traces group two or more events with a shared trace, approval or call ID.'
        : filters.length ? 'Try a wider time range or clear your filters.'
        : setup ? 'Changes to connections and access appear here.' : 'When an AI app calls a tool through GRAI, the call will appear here.';
      return;
    }
    results.slice(0, shown).forEach((entry, index) => traces ? traceRow(body, entry) : eventRow(body, entry, index));
    if (focused) Array.from(body.children).find(tr => tr.getAttribute('data-activity-key') === focused)?.focus({ preventScroll: true });
  }

  function schedule() {
    win.clearTimeout(timer);
    const seconds = live ? 3 : Number(ac('interval').value);
    if (actions.fetchPage && active && !doc.hidden && seconds && !fetching) {
      timer = win.setTimeout(() => { void refresh(); }, seconds * 1000);
    }
  }
  async function refresh() {
    if (!actions.fetchPage) { actions.refresh?.(); return; }
    const ticket = ++generation;
    const to = Date.now() + 1;
    const hours = Number(ac('range').value);
    const from = hours ? to - hours * hour : 0;
    ac('refresh').disabled = ac('fetch').disabled = fetching = true;
    win.clearTimeout(timer);
    try {
      let cursor = '';
      const next = [];
      do {
        const page = await actions.fetchPage(from, to, cursor);
        if (generation !== ticket) return;
        if (!Array.isArray(page.items) || (page.nextCursor && (!page.items.length || cursor === page.nextCursor))) {
          throw new Error('Invalid activity response');
        }
        next.push(...page.items);
        cursor = page.nextCursor;
      } while (cursor && next.length < limit);
      loaded = true;
      rows = next;
      low = from;
      high = to;
      notice('');
      ac('partial').hidden = !cursor;
      if (!ac('facets').contains?.(doc.activeElement)) facetControls();
      render();
    } catch (err) {
      if (generation !== ticket) return;
      notice([401, 403].includes(err.status) ? 'Session expired. Run grai ui to open a new session.'
        : 'Could not refresh activity. Displayed events may be out of date. Try Refresh.');
    } finally {
      if (generation === ticket) {
        ac('refresh').disabled = ac('fetch').disabled = fetching = false;
        schedule();
      }
    }
  }
  function reset(clearQuery = false) {
    if (clearQuery) search.value = '';
    zoom = null;
    traces = false;
    shown = pageSize;
    facets = {};
    facetControls();
    render();
  }
  function setRange() {
    zoom = null;
    shown = pageSize;
    limit = 10000;
    high = Date.now() + 1;
    const hours = Number(ac('range').value);
    low = hours ? high - hours * hour : 0;
    render();
    if (actions.fetchPage) void refresh();
  }
  function tabs(first, second, change) {
    for (const id of [first, second]) {
      on(ac(id), 'click', () => change(id === second));
      on(ac(id), 'keydown', event => {
        if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const next = event.key === 'Home' ? first : event.key === 'End' ? second : id === first ? second : first;
        change(next === second);
        ac(next).focus();
      });
    }
  }
  tabs('calls', 'changes', next => {
    if (setup === next) return;
    setup = next;
    sort = 'time';
    direction = -1;
    reset(true);
  });
  tabs('events', 'traces', next => { traces = next; shown = pageSize; render(); });
  for (const id of ['filters', 'help', 'mask', 'views']) {
    const trigger = ac(id);
    const panel = get(trigger.getAttribute('aria-controls'));
    on(trigger, 'click', () => {
      panel.hidden = !panel.hidden;
      trigger.setAttribute('aria-expanded', String(!panel.hidden));
      if (id === 'filters') facetControls();
      if (id === 'views') savedViews();
    });
  }
  on(ac('clear'), 'click', () => reset(true));
  on(ac('reset'), 'click', () => { zoom = null; shown = pageSize; render(); });
  on(ac('refresh'), 'click', refresh);
  on(ac('more'), 'click', () => { shown += pageSize; render(); });
  on(ac('fetch'), 'click', () => { limit += 10000; void refresh(); });
  on(ac('insights'), 'click', () => actions.insights?.());
  on(ac('range'), 'change', setRange);
  on(ac('interval'), 'change', schedule);
  on(ac('live'), 'click', () => {
    live = !live;
    ac('live').setAttribute('aria-pressed', String(live));
    ac('interval').disabled = live;
    if (live) void refresh();
    else schedule();
  });
  on(search, 'input', () => { shown = pageSize; render(); });
  on(doc, 'keydown', event => {
    if (!active || logDialog.open || event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey ||
        ['INPUT', 'SELECT', 'TEXTAREA'].includes(event.target?.tagName)) return;
    event.preventDefault();
    search.focus();
  });
  on(doc, 'visibilitychange', () => {
    if (active && !doc.hidden && actions.fetchPage && (live || Number(ac('interval').value))) void refresh();
    else schedule();
  });
  on(ac('export'), 'change', () => {
    const format = ac('export').value;
    ac('export').value = '';
    if (!['csv', 'json'].includes(format) || !exported.length) return;
    const blob = new win.Blob([activityExport(exported, format)], { type: format === 'json' ? 'application/json' : 'text/csv;charset=utf-8' });
    const url = win.URL.createObjectURL(blob);
    const link = doc.createElement('a');
    link.href = url;
    link.download = 'grai-activity-' + new Date().toISOString().slice(0, 10) + '.' + format;
    link.click();
    win.setTimeout(() => win.URL.revokeObjectURL(url), 1000);
  });

  const storageKey = 'grai.activity.views';
  function readViews() {
    try {
      const values = JSON.parse(win.localStorage.getItem(storageKey) || '[]');
      return values.filter(v => typeof v?.name === 'string' && typeof v.query === 'string' &&
        ['0', '1', '24', '168', '720'].includes(v.range));
    } catch { return []; }
  }
  function store(views) {
    try {
      win.localStorage.setItem(storageKey, JSON.stringify(views));
      ac('save-note').textContent = 'Saved in this browser.';
      ac('name').value = '';
      savedViews();
    } catch { ac('save-note').textContent = 'Storage unavailable. Allow local storage to save views.'; }
  }
  function savedViews() {
    const list = ac('view-list');
    list.replaceChildren();
    const views = readViews();
    for (const view of views) {
      const group = add(list, 'div', 'grai-row');
      button(group, 'gw-btn gw-btn--sm', view.name, () => {
        setup = view.setup === true;
        traces = !setup && view.traces === true;
        search.value = view.query;
        ac('range').value = view.range;
        facets = {};
        for (const key of keys()) if (typeof view.facets?.[key] === 'string') facets[key] = view.facets[key];
        facetControls();
        ac('views').click();
        setRange();
      });
      const remove = button(group, 'gw-btn gw-btn--sm gw-btn--icon gw-btn--ghost', '×', () => store(views.filter(v => v !== view)));
      remove.setAttribute('aria-label', 'Remove ' + view.name);
    }
  }
  on(ac('save'), 'click', () => {
    const name = ac('name').value.trim();
    if (!name) { ac('name').focus(); return; }
    const view = { name, query: query(), range: ac('range').value, setup, traces, facets };
    store([...readViews().filter(v => v.name !== name), view]);
  });

  return {
    render, refresh,
    seed(items) {
      if (loaded) { render(); return; }
      rows = items;
      if (!actions.fetchPage && rows.length && rows.every(isChange)) setup = true;
      render();
    },
    filter() { setup = false; reset(); },
    activate(next) {
      if (next === active) return;
      active = next;
      if (!next && logDialog.open) logDialog.close();
      if (active && actions.fetchPage) void refresh();
      else schedule();
    },
    destroy() {
      if (logDialog.open) logDialog.close();
      clearLogs();
      generation++;
      active = false;
      win.clearTimeout(timer);
      cleanups.forEach(fn => fn());
    },
  };
}
