const sharePermissions = [
  ['OFF', 'Off'], ['APPROVAL', 'Approval'], ['READ_ONLY', 'Read only'], ['BYPASS', 'Bypass'],
];
const shareModeLabel = mode => sharePermissions.find(([key]) => key === mode)?.[1] || mode;

function allowedPermissions(tool, env) {
  const ceiling = sharePermissions.findIndex(([mode]) => mode === tool.mode);
  return sharePermissions.filter(([mode], rank) =>
    rank <= ceiling && (mode !== 'READ_ONLY' || tool.readOnlyAllowed) && (mode !== 'BYPASS' || env !== 'prod'));
}

function toolSummary(ui, tools) {
  return tools.map(tool => ui.split(ui.el('code', '', tool.connection + ' / ' + tool.tool),
    ui.badge(shareModeLabel(tool.ceiling), tool.ceiling === 'BYPASS' ? 'warning' : 'neutral')));
}

// Reset all selections when changing endpoint. The submitted tool references
// contain no other fields from the host's local tool definitions.
function permissionPicker(ui, endpoint, parent, count) {
  const { el, select, button, stack, note, row, split, badge } = ui;
  const connections = new Map();
  const choices = [];
  for (const tool of endpoint.tools || []) {
    const modes = allowedPermissions(tool, endpoint.env);
    if (modes.length < 2) continue;
    const mode = select(modes);
    mode.setAttribute('aria-label', tool.connection + ' / ' + tool.tool);
    const item = { tool, mode, modes };
    if (!connections.has(tool.connection)) connections.set(tool.connection, []);
    connections.get(tool.connection).push(item);
    choices.push(item);
  }
  const selected = () => choices.filter(item => item.mode.value !== 'OFF').map(({ mode, tool }) =>
    ({ connection: tool.connection, tool: tool.tool, ceiling: mode.value }));
  const update = () => { count.textContent = selected().length + ' of ' + choices.length + ' tools selected'; };
  parent.replaceChildren();
  for (const [name, items] of connections) {
    const setAll = value => {
      for (const { mode, modes } of items) mode.value = modes.some(([key]) => key === value) ? value : 'OFF';
      update();
    };
    const rows = items.map(({ tool, mode }) => {
      mode.addEventListener('change', update);
      return split(stack(row(el('code', '', tool.tool), tool.mutating && badge('Can write', 'warning')),
        tool.description && note(tool.description)), mode);
    });
    parent.appendChild(el('div', 'gw-stack gw-stack--sm grai-sharing-tools',
      split(row(el('strong', '', name), badge(items[0].tool.type)),
        row(items.some(item => item.modes.some(([key]) => key === 'READ_ONLY')) &&
          button('Select read-only tools', () => setAll('READ_ONLY'), 'ghost'),
        button('Clear', () => setAll('OFF'), 'ghost'))), ...rows));
  }
  if (!choices.length) parent.appendChild(note('This endpoint has no tools that can be shared.'));
  update();
  return selected;
}

export async function renderNewShare(ui) {
  const { content, state, get, input, select, field, card, note, alert, grid, stack, row, button, action, navigate, when } = ui;
  const { email, companies } = state.status;
  const hosts = (companies || []).filter(c => ['admin', 'host'].includes(c.role));
  if (!hosts.length) {
    content.appendChild(card('Company access needed',
      note('Create a company or ask an admin to make you a host in your existing company.'),
      row(button('Manage companies', () => navigate('companies')))));
    return;
  }
  const endpoints = (await get('endpoints')).items || [];
  if (!endpoints.length) {
    const link = ui.el('a', 'gw-link', 'Manage connections');
    link.setAttribute('href', '/console#connections');
    content.appendChild(card('No tools available', note('Enable a connection and its tools before sharing an endpoint.'), row(link)));
    return;
  }
  const company = select(hosts.map(c => [c.id, c.name]));
  const recipientField = stack();
  let recipient;
  const updateRecipients = () => {
    const members = hosts.find(c => c.id === company.value).members || [];
    const recipients = members.filter(m => !m.pending && m.email !== email);
    recipient = select([['', 'Choose a member'], ...recipients.map(m => [m.email, m.email])]);
    recipientField.replaceChildren(recipients.length ? field('Recipient', recipient) :
      stack(note('No other members have joined yet.'), row(button('Manage members', () => navigate('companies')))));
  };
  company.addEventListener('change', updateRecipients);
  updateRecipients();

  const title = input('Share title');
  const endpoint = select(endpoints.map(e => [e.slug, e.slug + ' · ' + e.env]));
  const tools = stack();
  const count = note('');
  let selectedTools;
  const updateTools = () => {
    const source = endpoints.find(e => e.slug === endpoint.value);
    title.value = source.slug;
    selectedTools = permissionPicker(ui, source, tools, count);
  };
  endpoint.addEventListener('change', updateTools);
  updateTools();

  const lifetime = select([['15', '15 minutes'], ['60', '1 hour'], ['480', '8 hours'], ['1440', '1 day'],
    ['10080', '7 days'], ['43200', '30 days'], ['129600', '90 days'], ['custom', 'Custom date and time']], '10080');
  const date = input('', 'datetime-local');
  const dateField = field('Expires at (local time)', date, 'Choose a time between one minute and 90 days from now.');
  dateField.hidden = true;
  lifetime.addEventListener('change', () => { dateField.hidden = lifetime.value !== 'custom'; });
  const review = async () => {
    if (!recipient.value) throw new Error('Choose a company member.');
    if (!title.value.trim()) throw new Error('Enter a title.');
    const chosen = selectedTools();
    if (!chosen.length) throw new Error('Select at least one tool to share.');
    if (chosen.length > 256) throw new Error('Choose up to 256 tools per share.');
    const now = Date.now();
    const expires = lifetime.value === 'custom' ? Date.parse(date.value) : now + Number(lifetime.value) * 60000;
    if (!Number.isFinite(expires) || expires < now + 60000 || expires > now + 90 * 86400000) {
      throw new Error('Choose an expiration between one minute and 90 days from now.');
    }
    const request = { kind: 'offer', company: company.value, recipient: recipient.value, title: title.value.trim(),
      endpoint: endpoint.value, tools: chosen, expiresAt: new Date(expires).toISOString() };
    const name = hosts.find(c => c.id === request.company).name;
    return action(request, 'Share ' + request.title + '?', stack(
      note('Offer ' + request.endpoint + ' to ' + request.recipient + ' in ' + name + ' until ' + when(request.expiresAt) + '.'),
      note('You will approve their device before it can use these tools.'),
      chosen.some(t => t.ceiling === 'BYPASS') && alert('Bypass allows calls without your approval, including writes.'),
      ...toolSummary(ui, chosen)), 'shared');
  };
  content.appendChild(card('Share endpoint', grid(field('Company', company), recipientField),
    grid(field('Endpoint', endpoint), field('Share title', title)), field('Expires in', lifetime), dateField));
  content.appendChild(card('Tool permissions',
    note('Approval asks you before each call. Read only allows reads. Bypass skips approval. Local restrictions still apply.'),
    tools, ui.split(count, button('Review share', review, 'primary'))));
}

function receivedControls(ui, share, local) {
  const { note, el, select, split, row, stack, button, ask, post, navigate, alert } = ui;
  const controls = (share.tools || []).map(tool => {
    const item = local.find(t => t.endpoint === share.id && t.connection === tool.connection && t.tool === tool.tool);
    const name = tool.connection + ' / ' + tool.tool;
    const label = stack(el('code', '', name), note('Host permission · ' + shareModeLabel(tool.ceiling)));
    if (!item) return split(label, note('Unavailable'));
    const mode = select([['OFF', 'Off'], ['APPROVAL', 'Approval'], ['FORWARD', 'Forward']], item.mode);
    mode.setAttribute('aria-label', name);
    const save = async () => {
      if (item.mode === mode.value) return 'This permission is already set.';
      await ask('Change local permission?', stack(note(name + ' on ' + share.host + ' · ' + mode.value),
        item.mutating && mode.value === 'FORWARD' && alert('This allows write requests without your local approval.')));
      await post('received-tools', { endpoint: share.id, connection: tool.connection, tool: tool.tool, mode: mode.value });
      await navigate();
      return 'Local permission saved.';
    };
    return split(label, row(mode, button('Save', save)));
  });
  return stack(note('Off blocks calls. Approval asks you first. Forward sends calls directly to the host, who still sets the limits.'),
    ...controls);
}

export async function renderShares(ui) {
  const { state, get, content, card, heading, badge, row, split, stack, note, alert, details, el, button, action, navigate, when } = ui;
  const { email, device, companies, shares } = state.status;
  const incoming = state.page === 'received';
  const list = (shares || []).filter(s => incoming ? s.recipient === email && (!s.peer || s.peer === device) : s.device === device);
  if (!list.length) {
    content.appendChild(incoming ? card('No shared endpoints', note('When a company member shares tools with you, the offer will appear here.')) :
      card('No outgoing shares', note('Choose a company member, the tools they can use and when their access expires.'),
        row(button('Share endpoint', () => navigate('create'), 'primary'))));
    return;
  }
  const local = incoming && list.some(s => s.state === 'active') ? (await get('received-tools')).items || [] : [];
  for (const share of list) {
    const company = companies?.find(c => c.id === share.company)?.name || share.company;
    const tools = share.tools || [];
    const peer = incoming ? share.host : share.recipient;
    const fingerprint = incoming ? share.device : share.peer;
    const summary = peer + ' · ' + company + ' · ' + share.endpoint;
    const expires = 'Expires ' + when(share.expiresAt);
    const review = (kind, title, verify = false) => {
      if (verify && !/^[a-f0-9]{64}$/i.test(fingerprint)) throw new Error('Device fingerprint unavailable. Refresh before continuing.');
      const identity = kind === 'approve' ? { peer: share.peer } : kind === 'request' ? { device: share.device } : {};
      return action({ kind, share: share.id, ...identity }, title, stack(
        heading(share.title, summary), note(expires),
        verify && alert('Compare this device fingerprint with ' + peer + ' through a trusted channel before continuing.'),
        verify && el('code', 'grai-digest', fingerprint),
        ...toolSummary(ui, tools)));
    };
    const active = share.state === 'active';
    const ended = ['revoked', 'expired'].includes(share.state);
    const actions = [];
    if (incoming && share.state === 'offered') {
      actions.push(button('Request access', () => review('request', 'Request access?', true), 'primary'),
        button('Decline', () => review('decline-share', 'Decline offer?')));
    }
    if (incoming && !ended && share.state !== 'offered') {
      actions.push(button('Give up access', () => review('decline-share', 'Permanently give up access?'), 'danger-ghost'));
    }
    if (!incoming && !ended) {
      if (share.state === 'requested') actions.push(button('Approve access', () => review('approve', 'Approve this device?', true), 'primary'));
      if (active) actions.push(button('Pause', () => review('pause', 'Pause access?')));
      if (share.state === 'paused') actions.push(button('Resume', () => review('resume', 'Resume access?')));
      actions.push(button('Revoke', () => review('revoke', 'Permanently revoke access?'), 'danger-ghost'));
    }
    content.appendChild(card(null,
      split(heading(share.title, summary), row(badge(share.env, share.env),
        badge(share.state, active ? 'success' : ended ? 'neutral' : 'warning'),
        incoming && active && badge(share.online ? 'Host online' : 'Host offline', share.online ? 'success' : 'neutral'))),
      note(expires),
      share.state === 'requested' && incoming && note('Waiting for the host to approve this device. Refresh to check for access.'),
      share.state === 'offered' && !incoming && note('Waiting for the recipient to request access.'),
      fingerprint && details(incoming ? 'Host device fingerprint' : 'Recipient device fingerprint', el('code', 'grai-digest', fingerprint)),
      incoming && active ? receivedControls(ui, share, local) :
        details('Tool permissions (' + tools.length + ')', ...toolSummary(ui, tools)),
      actions.length > 0 && row(...actions)));
  }
}
