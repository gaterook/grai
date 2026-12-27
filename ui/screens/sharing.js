import { createTransport, readBootstrap, createLogoBadge, fallbackIconUrlForType } from './transport.js';
import { renderGroups, renderMembers } from './sharing-orgs.js';
import { renderShares, renderNewShare } from './sharing-access.js';

// Only the signed-in local page has sharing controls. There is no widget transport.
export function mountSharing(win) {
  const doc = win.document;
  if (win.parent !== win || readBootstrap(doc)?.mode !== 'loopback') return;
  const transport = createTransport(win, { timeoutMs: 90_000 });
  const byId = id => doc.getElementById(id);
  const controls = byId('sharing-controls');
  const account = byId('sharing-account');
  const groups = byId('sharing-groups');
  const content = byId('sharing-content');
  const progress = byId('sharing-progress');
  const error = byId('sharing-error');
  const dialog = byId('sharing-dialog');
  const state = { group: null, status: null };
  const get = path => transport.requestHttp('GET', '/api/sharing/' + path);
  const post = (path, body = {}) => transport.requestHttp('POST', '/api/sharing/' + path, body);
  let resendTimer;
  let busy = false;
  let closed = false;
  const cancelled = Symbol('cancelled');
  byId('sharing-back').setAttribute('href', '/console#setup');

  // Strings from group members, offers and tool descriptions are text only.
  function el(tag, cls, ...children) {
    const node = doc.createElement(tag);
    if (cls) node.className = cls;
    for (const item of children.flat()) {
      if (item == null || item === false) continue;
      node.appendChild(typeof item === 'object' ? item : doc.createTextNode(String(item)));
    }
    return node;
  }
  const note = text => el('p', 'gw-text-small gw-fg-muted', text);
  const icon = name => {
    const svg = byId('sharing-icon-' + name)?.cloneNode?.(true);
    svg?.removeAttribute('id');
    return svg;
  };
  const accountRow = (...items) => el('div', 'grai-sharing-account', ...items);
  const alert = text => el('p', 'gw-alert gw-alert--warning gw-alert--compact', text);
  const row = (...items) => el('div', 'grai-row', ...items);
  const split = (...items) => el('div', 'grai-row grai-row--between', ...items);
  const stack = (...items) => el('div', 'gw-stack gw-stack--sm', ...items);
  const logo = type => el('span', 'gw-icon-tile gw-icon-tile--info gw-icon-tile--sm',
    createLogoBadge(doc, fallbackIconUrlForType(type), 'grai-logo-badge--sm'));
  const avatar = email => {
    const icon = el('span', 'gw-avatar gw-avatar--sm', email.charAt(0).toUpperCase());
    icon.setAttribute('aria-hidden', 'true');
    return icon;
  };
  const check = (label, control) => {
    control.className = 'gw-checkbox__input';
    control.type = 'checkbox';
    control.setAttribute('aria-label', label);
    return el('label', 'gw-checkbox', control, el('span', 'gw-checkbox__control'), el('span', 'gw-checkbox__label', label));
  };
  const heading = (name, description) => el('div', 'gw-card__heading', el('h2', 'gw-card__title', name), description && note(description));
  const card = (name, ...items) => el('section', 'gw-card', el('div', 'gw-card__body gw-stack', name && heading(name), ...items));
  const panel = (title, rows, action, empty, footer) => el('section', 'gw-card',
    el('header', 'gw-card__header', el('h2', 'gw-card__title', title, el('span', 'gw-counter', rows.length)),
      action && el('div', 'gw-card__actions', action)),
    el('div', 'gw-card__body gw-stack gw-stack--sm',
      rows.length ? rows.flatMap((item, i) => i ? [el('hr', 'gw-divider'), item] : [item]) : note(empty)),
    footer && el('footer', 'gw-card__footer gw-card__footer--split', footer));
  const badge = (name, tone = 'neutral') => el('span', 'gw-badge gw-badge--sm gw-badge--' + tone, name);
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
  const button = (label, handler, tone = '', glyph = '', context) => {
    const node = el('button', 'gw-btn gw-btn--sm' + (tone ? ' gw-btn--' + tone : ''), glyph && icon(glyph), label);
    node.type = 'button';
    if (context) node.setAttribute('aria-label', label + ' · ' + context);
    // An unavailable action stays focusable so that its reason can be read, but it never runs.
    node.addEventListener('click', () => {
      if (node.getAttribute('aria-disabled') !== 'true') void work(handler);
    });
    return node;
  };
  const dialogButton = (label, handler, tone, glyph, context) => {
    const node = button(label, handler, tone, glyph, context);
    node.setAttribute('aria-haspopup', 'dialog');
    return node;
  };
  function notify(message) {
    const status = byId('sharing-login-status') || progress;
    status.hidden = !message;
    status.textContent = message || '';
  }
  async function work(task, validationField) {
    if (busy || closed) return;
    const previous = doc.activeElement;
    const login = byId('sharing-login');
    const feedback = byId('sharing-feedback');
    if (feedback) feedback.hidden = true;
    busy = true;
    controls.disabled = true;
    controls.setAttribute('aria-busy', 'true');
    error.hidden = true;
    notify('');
    const timer = win.setTimeout(() => { if (!dialog.open) notify('Working…'); }, 450);
    try {
      const message = await task();
      notify(typeof message === 'string' ? message : '');
    } catch (failure) {
      notify('');
      if (failure === cancelled) return;
      const message = byId('sharing-feedback') || error;
      message.textContent = failure?.message || 'Unable to update sharing. Refresh to check the current status.';
      message.hidden = false;
      if (message === error) error.focus();
      else if (validationField) validationField.setAttribute('aria-invalid', 'true');
    } finally {
      win.clearTimeout(timer);
      busy = false;
      controls.disabled = false;
      controls.removeAttribute('aria-busy');
      if (login && byId('sharing-login')) account.querySelector('input').focus();
      else if (doc.activeElement === doc.body && previous?.isConnected) previous.focus();
    }
  }

  // A dialog has one decision. Back and destructive actions are explicit
  // alternatives, so canceling never submits the current selection.
  function ask(title, body, label = 'Confirm', focus = null, options = {}) {
    const description = byId('sharing-description');
    const validation = byId('sharing-validation');
    const yes = byId('sharing-confirm');
    const no = byId('sharing-cancel');
    const extra = byId('sharing-extra');
    const close = el('button', 'gw-btn gw-btn--ghost gw-btn--icon gw-dialog__close', icon('x'));
    close.type = 'button';
    close.setAttribute('aria-label', 'Close');
    const question = byId('sharing-question');
    question.textContent = title;
    const header = [question, close];
    if (options.icon) header.unshift(el('span', 'gw-icon-tile gw-icon-tile--brand', icon(options.icon)));
    if (options.subtitle) header.push(el('p', 'gw-dialog__description', options.subtitle));
    byId('sharing-head').replaceChildren(...header);
    dialog.className = 'gw-dialog gw-dialog--md' + (options.danger ? ' gw-dialog--danger' : '');
    no.textContent = label ? 'Cancel' : 'Close';
    extra.hidden = !options.extra;
    extra.className = 'gw-btn ' + (options.extra === 'Back' ? 'gw-btn--ghost' : 'gw-btn--danger-ghost');
    extra.textContent = options.extra || '';
    yes.textContent = label || '';
    yes.hidden = !label;
    validation.hidden = true;
    description.replaceChildren(typeof body === 'string' ? el('p', '', body) : body);
    return new Promise((resolve, reject) => {
      const finish = outcome => {
        focus?.removeEventListener('keydown', submit);
        dialog.removeEventListener('cancel', cancel);
        yes.removeEventListener('click', confirm);
        no.removeEventListener('click', cancel);
        extra.removeEventListener('click', alternative);
        dialog.close();
        description.replaceChildren();
        if (outcome === cancelled) reject(cancelled);
        else resolve(outcome);
      };
      const confirm = () => {
        if (focus?.reportValidity && !focus.reportValidity()) return;
        try {
          options.validate?.();
        } catch (failure) {
          validation.textContent = failure.message;
          validation.hidden = false;
          validation.focus();
          return;
        }
        finish();
      };
      const alternative = () => finish('extra');
      const cancel = e => {
        e.preventDefault?.();
        finish(cancelled);
      };
      const submit = e => {
        if (e.key !== 'Enter' || e.isComposing || focus.tagName === 'SELECT') return;
        e.preventDefault?.();
        confirm();
      };
      dialog.addEventListener('cancel', cancel);
      yes.addEventListener('click', confirm);
      no.addEventListener('click', cancel);
      close.addEventListener('click', cancel);
      extra.addEventListener('click', alternative);
      dialog.showModal();
      if (focus) {
        if (focus.type !== 'checkbox') focus.required = true;
        focus.addEventListener('keydown', submit);
        focus.focus();
      }
      description.parentNode.scrollTop = 0;
    });
  }

  async function action(request, title, description) {
    if (title) await ask(title, description);
    try {
      await post('action', request);
    } catch (failure) {
      // Delivery can fail after the invitation is saved. Keep the original error even if refresh fails.
      if (request.kind === 'invite' || request.kind === 'resend-invitation') await navigate().catch(() => {});
      throw failure;
    }
    const selected = request.kind === 'join' ? request.company : state.group?.id;
    await navigate(selected, request.kind === 'create-company');
    if (request.kind === 'resend-invitation') return 'Invitation email sent to ' + request.email + '.';
    if (request.kind === 'invite') return 'Invitation created for ' + request.email + '. They can join in Connection sharing.';
  }

  // One native form per step. Only the JSON requests below carry the credentials.
  function loginForm(control, address, submit, footer) {
    const verify = address != null;
    const mark = verify
      ? el('span', 'gw-icon-tile gw-icon-tile--lg gw-icon-tile--brand', icon('mail-check'))
      : el('span', 'gw-logo gw-logo--xl', byId('grai-home')?.querySelector('.gw-logo__mark')?.cloneNode(true));
    const artwork = el('div', '', el('span', 'gw-stage gw-stage--flush'), icon('wires'), mark);
    artwork.id = 'sharing-mark';
    artwork.setAttribute('aria-hidden', 'true');
    const title = el('h2', 'gw-text-stat', verify ? 'Check your email' : 'Sign in to GRAI');
    title.id = 'sharing-title';
    const instructions = el('p', 'gw-text-body-read', verify
      ? ['We sent an 8-digit code to', el('br'), el('strong', 'gw-fg-primary', address)]
      : 'Share connections and join groups.');
    instructions.id = 'sharing-instructions';
    const label = el('label', 'gw-field__label', verify ? 'One-time code' : 'Email address');
    label.setAttribute('for', control.id);
    const expiry = el('span', 'gw-toolbar__end gw-text-caption gw-fg-muted', 'Valid for 10 minutes');
    expiry.id = 'sharing-expiry';
    const feedback = el('p', 'gw-field__error');
    feedback.id = 'sharing-feedback';
    feedback.setAttribute('role', 'alert');
    feedback.hidden = true;
    control.required = true;
    control.setAttribute('aria-describedby', verify
      ? 'sharing-instructions sharing-expiry sharing-feedback' : 'sharing-hint sharing-feedback');
    control.addEventListener('input', () => {
      feedback.hidden = true;
      control.removeAttribute('aria-invalid');
    });
    const action = el('button', 'gw-btn gw-btn--primary gw-btn--lg gw-btn--block',
      verify ? 'Sign in' : 'Send code', icon('arrow-right'));
    action.type = 'submit';
    const status = el('p', 'gw-status-screen__meta gw-text-small gw-fg-muted');
    status.id = 'sharing-login-status';
    status.setAttribute('role', 'status');
    status.hidden = true;
    const form = el('form', 'gw-status-screen__body',
      el('header', 'gw-status-screen__meta gw-stack', artwork, stack(title, instructions)),
      el('div', 'gw-stack', el('div', 'gw-field',
        verify ? el('div', 'gw-toolbar', label, expiry) : label,
        verify ? control : el('div', 'gw-input-group', icon('mail'), control), feedback), action),
      footer, status);
    form.id = 'sharing-login';
    form.noValidate = true;
    form.setAttribute('aria-labelledby', title.id);
    form.addEventListener('submit', event => {
      event.preventDefault();
      void work(submit, control);
    });
    const screen = el('div', 'gw-status-screen gw-status-screen--contained',
      el('div', 'gw-status-screen__column', form));
    screen.id = 'sharing-auth';
    account.replaceChildren(screen);
  }

  function signIn(defaults = {}) {
    win.clearTimeout(resendTimer);
    const email = input('you@example.com', 'email', 254);
    email.id = 'sharing-address';
    email.value = defaults.email || '';
    email.autocomplete = 'email';
    const hint = el('p', 'gw-toolbar gw-text-small gw-fg-muted', icon('lock-keyhole'), 'We’ll send a one-time code.');
    hint.id = 'sharing-hint';
    loginForm(email, null, async () => {
      const credentials = { email: email.value.trim() };
      if (!credentials.email || email.validity?.typeMismatch) throw new Error('Enter a valid email address.');
      await post('code', credentials);
      verifyCode(credentials);
    }, hint);
  }

  function verifyCode(credentials) {
    const code = input('00000000', 'text', 16);
    code.id = 'sharing-code';
    code.autocomplete = 'one-time-code';
    code.inputMode = 'numeric';
    code.addEventListener('input', () => {
      const digits = code.value.replace(/[\s-]/g, '');
      if (code.value !== digits) code.value = digits;
    });
    const resend = button('Resend code', async () => {
      await post('code', credentials);
      code.value = '';
      code.removeAttribute('aria-invalid');
      startCountdown();
      return 'A new code has been sent.';
    }, 'link');
    resend.id = 'sharing-resend';
    resend.className += ' gw-tabular';
    function startCountdown() {
      const until = win.performance.now() + 60_000;
      function tick() {
        if (closed) return;
        const seconds = Math.max(0, Math.ceil((until - win.performance.now()) / 1000));
        resend.disabled = seconds > 0;
        resend.textContent = seconds ? 'Resend in ' + seconds + 's' : 'Resend code';
        if (seconds) resendTimer = win.setTimeout(tick, 1000);
      }
      tick();
    }
    const footer = el('div', 'gw-toolbar', button('Change email', () => signIn(credentials), 'link'),
      el('div', 'gw-toolbar__end', resend));
    loginForm(code, credentials.email, async () => {
      const value = code.value.trim();
      if (!/^\d{8}$/.test(value)) throw new Error('Enter the 8-digit code from your email.');
      code.value = '';
      await post('login', { ...credentials, code: value });
      win.clearTimeout(resendTimer);
      await navigate();
    }, footer);
    startCountdown();
  }

  async function signOut() {
    await ask('Sign out?', 'Signing out revokes this device and its shares. Signing in again creates a new device.', 'Sign out');
    try {
      await post('logout');
    } catch (failure) {
      if (failure.status === 503) showStatusFailure(failure);
      throw failure;
    }
    await navigate();
  }

  async function disconnect() {
    await ask('Disconnect this device?',
      "Stop serving and remove this device's local keys. The server is offline, so its records may remain until the session expires.",
      'Disconnect');
    await post('forget');
    await navigate();
  }

  const ui = { state, content, groups, get, post, el, note, alert, row, split, stack, logo, avatar, check, heading, card,
    accountRow, panel, icon, dialogButton,
    badge, details, when, field, input, select, button, ask, action, navigate, work, share: () => renderNewShare(ui) };

  function showStatusFailure(failure) {
    // Never leave stale actions available after an uncertain write.
    state.status = null;
    state.group = null;
    groups.hidden = true;
    groups.replaceChildren();
    content.replaceChildren();
    account.replaceChildren(row(button('Retry', () => navigate(), 'primary'),
      failure.status === 503 && button('Disconnect this device', disconnect, 'danger-ghost')));
  }

  async function navigate(selected = state.group?.id, created = false, snapshot = null) {
    try {
      const status = snapshot || await get('status');
      const companies = status.companies || [];
      const old = state.status?.companies || [];
      const waiting = (status.shares || []).find(s => (s.state === 'offered' && s.recipient === status.email &&
        (!s.peer || s.peer === status.device)) || (s.state === 'requested' && s.device === status.device));
      state.group = (created && companies.find(c => !old.some(prev => prev.id === c.id))) ||
        companies.find(c => c.id === (selected || waiting?.company)) || companies[0];
      state.status = status;
      content.replaceChildren();
      groups.replaceChildren();
      groups.hidden = !status.email;
      if (!status.email) {
        signIn();
        return;
      }
      account.replaceChildren(split(accountRow(avatar(status.email), el('strong', 'gw-text-ui', status.email)),
        row(button('Device details', () => ask('This device', stack(
          note('Compare this fingerprint with the person sharing a connection before accepting access.'),
          el('code', 'grai-digest', status.device)), null, null, { icon: 'shield-check' }), 'ghost'),
        button('Sign out', signOut, 'ghost'))));
      renderGroups(ui);
      if (state.group) {
        const recipients = (state.group.members || []).filter(m => !m.pending && m.email !== status.email);
        const inviteFirst = state.group.role === 'admin' && !recipients.length;
        if (inviteFirst) renderMembers(ui);
        renderShares(ui, recipients);
        if (!inviteFirst && state.group.role !== 'client') renderMembers(ui);
      }
    } catch (failure) {
      showStatusFailure(failure);
      throw failure;
    }
  }

  // Refresh invitations and online status without interrupting an edit or a decision.
  let checking = false;
  const paused = 'Updates paused. Refresh to check your connection.';
  const canRefresh = () => !closed && !busy && state.status?.email && !doc.hidden &&
    !controls.querySelector('details[open]') && !doc.activeElement?.matches?.('input, select, textarea');
  const refresh = win.setInterval(async () => {
    if (!canRefresh() || checking) return;
    const current = state.status;
    checking = true;
    try {
      const status = await get('status');
      if (current !== state.status || !canRefresh()) return;
      if (progress.textContent === paused) notify('');
      if (JSON.stringify(status) !== JSON.stringify(current)) {
        await work(() => navigate(state.group?.id, false, status));
      }
    } catch {
      // Leave the last view intact on a transient network failure.
      if (current === state.status && canRefresh()) notify(paused);
    } finally {
      checking = false;
    }
  }, 15000);
  byId('refresh-all-button')?.addEventListener('click', () => {
    if (state.status?.email) void work(() => navigate());
  });
  win.addEventListener('pagehide', () => {
    closed = true;
    win.clearInterval(refresh);
    win.clearTimeout(resendTimer);
    byId('sharing-description').replaceChildren();
    transport.destroy();
  });
  win.addEventListener('pageshow', event => { if (event.persisted) win.location.reload(); });
  void work(() => navigate());
}
if (typeof window !== 'undefined') mountSharing(window);
