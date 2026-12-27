const sharePermissions = [
  ['OFF', 'Off'], ['APPROVAL', 'Approval'], ['READ_ONLY', 'Read only'], ['BYPASS', 'Bypass'],
];
const shareModeLabel = mode => sharePermissions.find(([key]) => key === mode)?.[1] || mode;
const shareSessionLimit = 'Access ends sooner if either device signs out or its session expires.';

function allowedPermissions(tool, env) {
  const ceiling = sharePermissions.findIndex(([mode]) => mode === tool.mode);
  return sharePermissions.filter(([mode], rank) =>
    rank <= ceiling && (mode !== 'READ_ONLY' || tool.readOnlyAllowed) && (mode !== 'BYPASS' || env !== 'prod'));
}

function toolSummary(ui, tools) {
  return tools.map(tool => ui.split(ui.el('code', '', tool.connection + ' / ' + tool.tool),
    ui.badge(shareModeLabel(tool.ceiling), tool.ceiling === 'BYPASS' ? 'warning' : 'neutral')));
}

// Each recipient gets an independent grant per connection. Keep the environment
// and the reviewed tool references together even when two hosts use the same name.
function connectionChoice(ui, endpoint, tools, update) {
  const { el, row, split, stack, note, check, badge, select } = ui;
  const shortcut = (title, mode) => {
    const button = el('button', 'gw-btn gw-btn--ghost gw-btn--sm', title);
    button.type = 'button';
    button.addEventListener('click', () => setAll(mode));
    return button;
  };
  const { connection } = tools[0];
  const toggle = el('input');
  const summary = note('');
  const choices = tools.map(tool => {
    const modes = allowedPermissions(tool, endpoint.env);
    const mode = select(modes);
    mode.setAttribute('aria-label', connection + ' / ' + tool.tool);
    return { tool, modes, mode };
  }).filter(item => item.modes.length > 1);
  const selected = () => choices.filter(item => item.mode.value !== 'OFF').map(({ mode, tool }) =>
    ({ connection, tool: tool.tool, ceiling: mode.value }));
  const sync = (notify = true) => {
    const picks = selected();
    toggle.checked = picks.length > 0;
    toggle.indeterminate = toggle.checked && picks.length < choices.length;
    const limits = new Set(picks.map(item => item.ceiling));
    summary.textContent = picks.length ? picks.length + ' of ' + choices.length + ' · ' +
      (limits.size === 1 ? shareModeLabel(picks[0].ceiling) : 'Custom') :
      choices.length + (choices.length === 1 ? ' tool' : ' tools');
    if (notify) update();
  };
  const setAll = value => {
    for (const { mode, modes } of choices) mode.value = modes.some(([key]) => key === value) ? value : 'OFF';
    sync();
  };
  toggle.addEventListener('change', () => setAll(toggle.checked ? 'APPROVAL' : 'OFF'));
  const items = choices.map(({ tool, mode }) => {
    mode.addEventListener('change', sync);
    return split(stack(row(el('code', '', tool.tool), tool.mutating && badge('Can write', 'warning')),
      tool.description && note(tool.description)), mode);
  });
  const permissions = stack(row(el('strong', 'gw-text-ui', connection), badge(endpoint.env, endpoint.env)),
    row(shortcut('Ask for all', 'APPROVAL'),
      choices.some(item => item.modes.some(([key]) => key === 'READ_ONLY')) &&
        shortcut('Select read-only tools', 'READ_ONLY'), shortcut('Clear', 'OFF')),
    el('div', 'grai-sharing-tools', ...items));
  const node = split(row(check(connection, toggle), badge(endpoint.env, endpoint.env)), summary);
  sync(false);
  return { node, permissions, toggle, selected, connection, endpoint: endpoint.slug, available: choices.length > 0 };
}

export async function renderNewShare(ui) {
  const { state, get, post, el, input, select, field, note, alert, stack, details,
    check, ask, navigate, when } = ui;
  const group = state.group;
  if (!['admin', 'host'].includes(group.role)) return;
  const recipients = (group.members || []).filter(m => !m.pending && m.email !== state.status.email)
    .map(member => ({ member, toggle: el('input') }));
  if (!recipients.length) return;
  const endpoints = (await get('endpoints')).items || [];
  const choices = [];
  const count = note('');
  const update = () => {
    const n = choices.filter(c => c.toggle.checked).length;
    const m = recipients.filter(r => r.toggle.checked).length;
    count.textContent = n + (n === 1 ? ' connection' : ' connections') + ' · ' + m + (m === 1 ? ' member' : ' members');
  };
  const people = recipients.map(({ member, toggle }) => {
    toggle.addEventListener('change', update);
    return check(member.email, toggle);
  });
  for (const endpoint of endpoints) {
    const byConnection = new Map();
    for (const tool of endpoint.tools || []) {
      if (!byConnection.has(tool.connection)) byConnection.set(tool.connection, []);
      byConnection.get(tool.connection).push(tool);
    }
    for (const tools of byConnection.values()) {
      const choice = connectionChoice(ui, endpoint, tools, update);
      if (choice.available) choices.push(choice);
    }
  }
  update();
  if (!choices.length) {
    const link = el('a', 'gw-link', 'Manage connections');
    link.setAttribute('href', '/console#connections');
    return ask('No connections available', stack(note('Enable a connection and its tools to share it.'), link), null);
  }
  const lifetime = select([['15', '15 minutes'], ['60', '1 hour'], ['480', '8 hours'], ['1440', '1 day'],
    ['10080', '7 days'], ['43200', '30 days'], ['custom', 'Custom date and time']], '10080');
  const date = input('', 'datetime-local');
  const dateHint = 'Choose a time between one minute and 30 days from now.';
  const dateField = field('End date (local time)', date, dateHint);
  dateField.hidden = true;
  lifetime.addEventListener('change', () => { dateField.hidden = lifetime.value !== 'custom'; });

  const divider = () => el('hr', 'gw-divider');
  const section = title => el('h3', 'gw-text-h3', title);
  const editor = stack(section('From this device'), ...choices.map(c => c.node),
    details('Tool permissions', note('Read only allows reads. Bypass skips host approval. Local restrictions still apply.'),
      el('div', 'grai-sharing-list', ...choices.map(c => c.permissions))),
    divider(), section('Share with'), ...people, divider(), field('Maximum duration', lifetime), dateField,
    count, note('You’ll approve each call by default. Review the tools and recipients before sharing.'));
  count.setAttribute('aria-live', 'polite');
  // Review and send the same list. Retrying a partially completed selection
  // must not create another offer for an already shared connection.
  const existing = (state.status.shares || []).filter(s => s.company === group.id && s.device === state.status.device &&
    s.state !== 'revoked' && s.state !== 'expired');
  let offers, expiresAt, skipped;
  const validate = () => {
    const members = recipients.filter(r => r.toggle.checked).map(r => r.member);
    if (!members.length) throw new Error('Choose at least one member.');
    const picks = choices.map(c => ({ title: c.connection, endpoint: c.endpoint, tools: c.selected() })).filter(c => c.tools.length);
    if (!picks.length) throw new Error('Choose at least one connection.');
    if (picks.some(c => c.tools.length > 256)) throw new Error('Choose up to 256 tools per connection.');
    offers = members.map(member => ({ member, picks: picks.filter(pick => !existing.some(s =>
      s.recipient === member.email && s.endpoint === pick.endpoint && s.title === pick.title)) }));
    skipped = offers.some(offer => offer.picks.length !== picks.length);
    offers = offers.filter(offer => offer.picks.length);
    if (!offers.length) throw new Error('These connections are already shared. Open Details to review existing access.');
    const now = Date.now();
    const expires = lifetime.value === 'custom' ? Date.parse(date.value) : now + Number(lifetime.value) * 60000;
    if (!Number.isFinite(expires) || expires < now + 60000 || expires > now + 30 * 86400000) {
      throw new Error(dateHint);
    }
    expiresAt = new Date(expires).toISOString();
  };
  for (;;) {
    await ask('Share connections', editor, 'Review access', choices[0].toggle,
      { icon: 'share-2', subtitle: group.name, validate });
    const next = await ask('Review access', stack(note('Access ends by ' + when(expiresAt) + '. ' + shareSessionLimit),
      skipped && note('Existing access stays unchanged. Only new offers are listed.'),
      offers.some(({ member }) => member.device) && note('Compare each device fingerprint with its owner before sharing.'),
      offers.some(({ picks }) => picks.some(c => c.tools.some(t => t.ceiling === 'BYPASS'))) &&
        alert('Bypass allows calls without your approval, including writes.'),
      ...offers.map(({ member, picks }) => stack(divider(), el('strong', '', member.email),
        member.device ? el('code', 'grai-digest', member.device) : note('You’ll approve their device when they request access.'),
        ...picks.map(c => stack(el('strong', '', c.title + ' · ' + c.endpoint.replace(/^grai-/, '')), ...toolSummary(ui, c.tools)))))),
    'Share', null, { extra: 'Back', subtitle: group.name });
    if (next !== 'extra') break;
  }
  let saved = 0;
  for (const { member, picks } of offers) {
    for (const pick of picks) {
      try {
        await post('action', { kind: 'offer', company: group.id, recipient: member.email,
          peer: member.device, ...pick, expiresAt });
        saved++;
      } catch {
        // The response could have been lost after saving. Reload before any retry.
        await navigate();
        throw new Error('Sharing stopped at ' + pick.title + ' for ' + member.email + '. ' + saved +
          ' confirmed. Check the group before trying again.');
      }
    }
  }
  await navigate();
  return 'Access offered. Each person can accept in Connection sharing.';
}

async function connectionDetails(ui, share, summary, fingerprint, incoming) {
  const { get, post, select, ask, navigate, note, row, split, stack, el, action, when, alert } = ui;
  const editable = incoming && share.state === 'active';
  const local = editable ? (await get('received-tools')).items || [] : [];
  const choices = [];
  const permissions = editable ? (share.tools || []).map(tool => {
    const item = local.find(t => t.endpoint === share.id && t.connection === tool.connection && t.tool === tool.tool);
    const name = tool.connection + ' / ' + tool.tool;
    const label = stack(el('code', '', name), note('Host permission · ' + shareModeLabel(tool.ceiling)));
    if (!item) return split(label, note('Unavailable'));
    const mode = select([['OFF', 'Off'], ['APPROVAL', 'Approval'], ['FORWARD', 'Forward']], item.mode);
    mode.setAttribute('aria-label', name);
    choices.push({ name, item, mode });
    return split(label, mode);
  }) : toolSummary(ui, share.tools || []);
  const extra = incoming ? (share.state === 'offered' ? 'Decline' : 'Give up access') : 'Revoke';
  const body = stack(ui.heading(share.title, summary + ' · ' + share.env),
    note('Ends by ' + when(share.expiresAt) + '. ' + shareSessionLimit),
    el('h3', 'gw-text-h3', 'Tool permissions'),
    editable && note('Off blocks calls. Approval asks you first. Forward sends calls directly to the host, who still sets the limits.'),
    editable && note('If your local endpoint is read-only, your app can only see read-only tools set to Forward.'),
    ...permissions, fingerprint && note('Device fingerprint'), fingerprint && el('code', 'grai-digest', fingerprint));
  const result = await ask('Connection details', body, choices.length ? 'Save' : null, null, { extra });
  if (result === 'extra') {
    const title = extra === 'Give up access' ? 'Give up access?' : extra + ' access?';
    return action({ kind: incoming ? 'decline-share' : 'revoke', share: share.id }, title,
      stack(ui.heading(share.title, summary), note('To restore access, the host must share this connection again.')));
  }
  const changes = choices.filter(c => c.item.mode !== c.mode.value);
  if (!changes.length) return;
  await ask('Change local permissions?', stack(note(share.title + ' · ' + share.host),
    ...changes.map(({ name, mode }) => row(el('code', '', name), ui.badge(mode.value))),
    changes.some(({ item, mode }) => item.mutating && mode.value === 'FORWARD') &&
      alert('This allows write requests without your local approval.')));
  try {
    for (const { item, mode } of changes) {
      await post('received-tools', { endpoint: share.id, connection: item.connection, tool: item.tool, mode: mode.value });
    }
  } finally {
    await navigate();
  }
  return 'Local permissions saved.';
}

function shareRow(ui, share, primary) {
  const { state, badge, row, stack, note, alert, el, action, when, logo, accountRow } = ui;
  const { email, device } = state.status;
  const hosting = share.device === device;
  const incoming = share.recipient === email && (!share.peer || share.peer === device);
  const tools = share.tools || [];
  const peer = incoming ? share.host : share.recipient;
  const fingerprint = incoming ? share.device : hosting ? share.peer : null;
  const summary = incoming ? 'From ' + peer : hosting ? 'To ' + peer : share.host + ' → ' + share.recipient;
  const expires = 'Ends by ' + when(share.expiresAt);
  const review = (kind, title, verify = false) => {
    if (verify && !/^[a-f0-9]{64}$/i.test(fingerprint)) throw new Error('Device fingerprint unavailable. Refresh before continuing.');
    const receiving = kind === 'request' || kind === 'accept';
    const change = { kind, share: share.id };
    if (receiving) {
      change.device = share.device;
      change.review = share.review;
      if (kind === 'request') change.localApproval = true;
    }
    if (kind === 'approve') change.peer = share.peer;
    return action(change, title, stack(
      ui.heading(share.title, summary + ' · ' + state.group.name + ' · ' + share.env), note(expires),
      receiving && note(shareSessionLimit),
      verify && alert('Compare this device fingerprint with ' + peer + ' through a trusted channel before continuing.'),
      verify && el('code', 'grai-digest', fingerprint),
      receiving && note('You’ll approve each call before it goes to the host. You can change this later under Details.'),
      ...toolSummary(ui, tools)));
  };
  const active = share.state === 'active';
  const actions = [];
  const control = (label, handler, tone = '', glyph = '') =>
    ui.dialogButton(label, handler, tone, glyph, share.title + ' · ' + summary);
  const hint = incoming && share.state === 'requested' ? 'Waiting for the host to approve this device' :
    incoming && active ? (share.online ? 'Host online' : 'Host offline') : '';
  if (incoming && share.state === 'offered') {
    actions.push(share.peer ? control('Accept', () => review('accept', 'Accept connection?', true), primary, 'check') :
      control('Request access', () => review('request', 'Request access?', true), primary));
  }
  if (hosting && share.state === 'requested') actions.push(control('Approve access', () => review('approve', 'Approve this device?', true)));
  if (hosting && active) actions.push(control('Pause', () => review('pause', 'Pause access?'), 'ghost'));
  if (hosting && share.state === 'paused') actions.push(control('Resume', () => review('resume', 'Resume access?'), 'ghost'));
  actions.push(control('Details', () => connectionDetails(ui, share, summary, fingerprint, incoming)));
  const labels = { offered: 'Offered', requested: 'Requested', paused: 'Paused', active: 'Active' };
  const routes = { direct: 'P2P', turn: 'GateRook TURN', http: 'HTTPS' };
  const route = active && routes[share.route] && 'Last call via ' + routes[share.route];
  return el('div', 'gw-toolbar',
    accountRow(logo(tools[0]?.type), el('div', 'gw-card__heading',
      row(el('strong', 'gw-text-ui', share.title), badge(share.env, share.env),
        badge(labels[share.state] || share.state, active ? 'success' : 'warning')),
      el('p', 'gw-card__description', [summary, hint, route, expires].filter(Boolean).join(' · ')))),
    el('div', 'gw-toolbar__end', ...actions));
}

export function renderShares(ui, recipients) {
  const { state, content, panel, row, note, details, el, accountRow, icon } = ui;
  const { email, device, shares } = state.status;
  const group = state.group;
  const canShare = ['admin', 'host'].includes(group.role);
  const all = (shares || []).filter(s => s.company === group.id &&
    (s.device === device || (s.recipient === email && (!s.peer || s.peer === device)) || group.role === 'admin'));
  const ended = s => s.state === 'revoked' || s.state === 'expired';
  const live = all.filter(s => !ended(s));
  const history = all.filter(ended);
  const firstOffer = !canShare && live.find(s => s.state === 'offered');
  const invited = (group.members || []).filter(m => m.pending);
  const empty = el('span', '', !canShare ? 'Connections shared with you will appear here.' : recipients.length ?
    'Choose connections and the people who can use them. Keep GRAI running on the host device.' : invited.length ?
    'Waiting for ' + (invited.length === 1 ? invited[0].email : 'an invited member') + ' to join. ' +
      'They need to open Connection sharing in GRAI, sign in with the invited address and select Join group.' :
    'Once another member joins, you can share a connection with them.');
  const share = canShare && ui.dialogButton('Share connections', ui.share, 'primary', 'share-2');
  if (share && !recipients.length) {
    empty.id = 'sharing-unavailable';
    share.setAttribute('aria-disabled', 'true');
    share.setAttribute('aria-describedby', empty.id);
  }
  const footer = accountRow(icon('shield-check'), el('span', 'gw-text-caption gw-fg-muted',
    'Credentials stay on the host. GRAI connects directly or uses GateRook TURN automatically.'));
  content.appendChild(panel(canShare ? 'Connections' : 'Shared with you',
    live.map(s => shareRow(ui, s, s === firstOffer ? 'primary' : '')), share, empty, footer));
  if (history.length) content.appendChild(details('Past access (' + history.length + ')', ...history.map(s =>
    row(el('strong', '', s.title), note(s.host + ' → ' + s.recipient + ' · ' + s.state)))));
}
