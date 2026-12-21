import { createTransport, readBootstrap } from './transport.js';
import { renderCompanies } from './sharing-orgs.js';
import { renderShares, renderNewShare } from './sharing-access.js';

const hostedSharingServer = 'https://teams.gaterook.com/grai';

function sharingServerAddress(value) {
  if (value === hostedSharingServer || value === hostedSharingServer + '/') return hostedSharingServer;
  // Check the original spelling before URL normalizes paths such as /../.
  if (!/^https?:\/\/[^/\\?#@\s]+\/?$/i.test(value)) return '';
  try {
    const url = new URL(value);
    const loopback = /^127(?:\.\d+){3}$/.test(url.hostname) || url.hostname === '[::1]';
    if (url.protocol === 'https:' || loopback) return url.origin;
  } catch { /* Invalid server address. */ }
  return '';
}

// Only the signed-in local page has sharing controls. There is no widget transport.
export function mountSharing(win) {
  const doc = win.document;
  if (win.parent !== win || readBootstrap(doc)?.mode !== 'loopback') return;
  const transport = createTransport(win, { timeoutMs: 90_000 });
  const byId = id => doc.getElementById(id);
  const controls = byId('sharing-controls');
  const account = byId('sharing-account');
  const sections = byId('sharing-sections');
  const content = byId('sharing-content');
  const progress = byId('sharing-progress');
  const error = byId('sharing-error');
  const dialog = byId('sharing-dialog');
  const state = { page: '', status: null };
  const get = path => transport.requestHttp('GET', '/api/sharing/' + path);
  const post = (path, body = {}) => transport.requestHttp('POST', '/api/sharing/' + path, body);
  let busy = false;
  let closed = false;
  const cancelled = Symbol('cancelled');
  byId('sharing-back').setAttribute('href', '/console#setup');

  // Strings from company members, offers and tool descriptions are text only.
  function el(tag, cls, ...children) {
    const node = doc.createElement(tag);
    if (cls) node.className = cls;
    for (const item of children.flat()) {
      if (item == null || item === false) continue;
      node.appendChild(typeof item === 'object' ? item : doc.createTextNode(String(item)));
    }
    return node;
  }
  const note = text => el('p', 'gw-text-small gw-fg-secondary', text);
  const alert = text => el('p', 'gw-alert gw-alert--warning gw-alert--compact', text);
  const row = (...items) => el('div', 'grai-row', ...items);
  const split = (...items) => el('div', 'grai-row grai-row--between', ...items);
  const stack = (...items) => el('div', 'gw-stack gw-stack--sm', ...items);
  const grid = (...items) => el('div', 'gw-grid gw-grid--2', ...items);
  const heading = (name, description) => el('div', 'gw-card__heading', el('h2', 'gw-card__title', name), description && note(description));
  const card = (name, ...items) => el('section', 'gw-card', el('div', 'gw-card__body gw-stack', name && heading(name), ...items));
  const badge = (name, tone = 'neutral') => el('span', 'gw-badge gw-badge--' + tone, name);
  const details = (title, ...items) => el('details', 'grai-sharing-details', el('summary', 'gw-link', title), stack(...items));
  const when = date => date && Number.isFinite(Date.parse(date)) ? new Date(date).toLocaleString() : '';
  const field = (text, input, hint) => {
    input.setAttribute('aria-label', text);
    return el('label', 'gw-field', el('span', 'gw-field__label', text), input, hint && note(hint));
  };
  const input = (placeholder = '', type = 'text', max = 80) => {
    const item = el('input', 'gw-input');
    item.type = type;
    item.placeholder = placeholder;
    item.maxLength = max;
    item.autocomplete = 'off';
    return item;
  };
  const select = (choices, value) => {
    const box = el('select', 'gw-select');
    for (const [id, text] of choices) {
      const option = el('option', '', text);
      option.value = id;
      box.appendChild(option);
    }
    box.value = value ?? choices[0]?.[0] ?? '';
    return box;
  };
  const button = (label, handler, tone = '') => {
    const node = el('button', 'gw-btn gw-btn--sm' + (tone ? ' gw-btn--' + tone : ''), label);
    node.type = 'button';
    node.addEventListener('click', () => work(handler));
    return node;
  };
  function notify(message) {
    progress.hidden = !message;
    progress.textContent = message || '';
  }
  async function work(task) {
    if (busy || closed) return;
    busy = true;
    controls.disabled = true;
    controls.setAttribute('aria-busy', 'true');
    error.hidden = true;
    notify('Working…');
    try {
      const message = await task();
      notify(typeof message === 'string' ? message : '');
    } catch (failure) {
      notify('');
      if (failure === cancelled) return;
      error.textContent = failure?.message || 'Unable to update sharing. Refresh to check the current status.';
      error.hidden = false;
      error.focus();
    } finally {
      busy = false;
      controls.disabled = false;
      controls.removeAttribute('aria-busy');
    }
  }

  function ask(title, body, label = 'Confirm') {
    const description = byId('sharing-description');
    const yes = byId('sharing-confirm');
    const no = byId('sharing-cancel');
    yes.textContent = label;
    byId('sharing-question').textContent = title;
    description.replaceChildren(typeof body === 'string' ? el('p', '', body) : body);
    return new Promise((resolve, reject) => {
      const finish = accepted => {
        dialog.removeEventListener('cancel', cancel);
        yes.removeEventListener('click', confirm);
        no.removeEventListener('click', cancel);
        dialog.close();
        description.replaceChildren();
        if (accepted) resolve();
        else reject(cancelled);
      };
      const confirm = () => finish(true);
      const cancel = () => finish(false);
      dialog.addEventListener('cancel', cancel);
      yes.addEventListener('click', confirm);
      no.addEventListener('click', cancel);
      dialog.showModal();
      description.scrollTop = 0;
    });
  }

  async function action(request, title, description, page = state.page) {
    if (title) await ask(title, description);
    await post('action', request);
    await navigate(page);
    return 'Changes saved.';
  }

  function signIn(defaults = {}) {
    const server = input(hostedSharingServer, 'url', 512);
    const email = input('you@example.com', 'email', 320);
    server.value = defaults.server || hostedSharingServer;
    email.value = defaults.email || '';
    email.autocomplete = 'email';
    const send = async () => {
      const credentials = { server: server.value.trim(), email: email.value.trim() };
      if (!credentials.server || !credentials.email || email.validity?.typeMismatch) {
        throw new Error('Enter your company server URL and email address.');
      }
      credentials.server = sharingServerAddress(credentials.server);
      if (!credentials.server) {
        throw new Error('Use the default GRAI Teams address or an HTTPS server address without a path, credentials, query or fragment.');
      }
      await post('code', credentials);
      verifyCode(credentials);
    };
    email.addEventListener('keydown', e => { if (e.key === 'Enter') void work(send); });
    account.replaceChildren(card('Sign in to GRAI Teams',
      note('Use the default server or enter the address provided by your company. Only enter a code on a device you want to connect.'),
      grid(field('Server URL', server), field('Email address', email)), row(button('Send code', send, 'primary'))));
  }

  function verifyCode(credentials) {
    const code = input('8-digit code', 'text', 8);
    code.autocomplete = 'one-time-code';
    code.inputMode = 'numeric';
    const submit = async () => {
      const value = code.value.trim();
      if (!/^\d{8}$/.test(value)) throw new Error('Enter the 8-digit code from your email.');
      code.value = '';
      await post('login', { ...credentials, code: value });
      await navigate('');
    };
    code.addEventListener('keydown', e => { if (e.key === 'Enter') void work(submit); });
    account.replaceChildren(card('Check your email',
      note('Use the code sent to ' + credentials.email + ' by ' + credentials.server + ' within 10 minutes.'),
      field('Sign-in code', code, 'Wait at least one minute before requesting another code.'),
      row(button('Verify code', submit, 'primary'), button('Resend code', async () => {
        code.value = '';
        await post('code', credentials);
        return 'A new code has been sent.';
      }), button('Cancel', () => signIn(credentials), 'ghost'))));
  }

  async function signOut() {
    await ask('Sign out?', 'Signing out revokes this device and its shares. Signing in again creates a new device.', 'Sign out');
    try {
      await post('logout');
    } catch (failure) {
      if (failure.status === 503) showStatusFailure(state.page, failure);
      throw failure;
    }
    await navigate('');
  }

  async function disconnect() {
    await ask('Disconnect this device?',
      "Stop serving and remove this device's local keys. The server is offline, so its records may remain until the session expires.",
      'Disconnect');
    await post('forget');
    await navigate('');
  }

  const ui = { state, content, get, post, el, note, alert, row, split, stack, grid, heading, card, badge, details,
    when, field, input, select, button, ask, action, navigate };

  function showStatusFailure(page, failure) {
    // Do not leave stale grants or a second submit button after a write if
    // the separate request to refresh the company directory failed.
    state.status = null;
    sections.hidden = true;
    content.replaceChildren();
    account.replaceChildren(row(button('Retry', () => navigate(page), 'primary'),
      failure.status === 503 && button('Disconnect this device', disconnect, 'danger-ghost')));
  }

  async function navigate(page = state.page) {
    let status;
    try {
      status = await get('status');
    } catch (failure) {
      showStatusFailure(page, failure);
      throw failure;
    }
    state.status = status;
    content.replaceChildren();
    sections.hidden = true;
    if (!status.email) {
      signIn(status);
      return;
    }
    const companies = status.companies || [];
    const invitations = status.invitations || [];
    const shares = status.shares || [];
    const offers = shares.filter(s => s.recipient === status.email && s.state === 'offered').length;
    const requests = shares.filter(s => s.device === status.device && s.state === 'requested').length;
    const approvals = el('a', 'gw-link', 'Approvals');
    approvals.setAttribute('href', '/console#approvals');
    account.replaceChildren(split(stack(el('strong', '', status.email), note(status.server)),
      row(approvals, button('Refresh', () => navigate()), button('Sign out', signOut, 'ghost'))),
      details('Your device fingerprint', el('code', 'grai-digest', status.device)));
    const panels = {
      shared: ['Shared by you', requests, renderShares],
      received: ['Shared with you', offers, renderShares],
      companies: ['Companies', invitations.length, renderCompanies],
      create: ['Share endpoint', 0, renderNewShare],
    };
    state.page = page || (requests ? 'shared' : offers ? 'received' :
      !companies.length || invitations.length ? 'companies' :
      companies.some(c => c.role !== 'client') ? 'shared' : 'received');
    sections.replaceChildren(...Object.entries(panels).map(([id, [title, count]]) => {
      const tab = button(title, () => navigate(id));
      tab.className = 'gw-tabs__tab';
      tab.id = 'sharing-tab-' + id;
      if (state.page === id) tab.setAttribute('aria-current', 'page');
      if (count) tab.appendChild(el('span', 'gw-tabs__count', count));
      return tab;
    }));
    sections.hidden = false;
    await panels[state.page][2](ui);
  }

  byId('refresh-all-button')?.addEventListener('click', () => work(() => navigate()));
  win.addEventListener('pagehide', () => {
    closed = true;
    byId('sharing-description').replaceChildren();
    transport.destroy();
  });
  win.addEventListener('pageshow', event => { if (event.persisted) win.location.reload(); });
  void work(() => navigate());
}
if (typeof window !== 'undefined') mountSharing(window);
