import {
  POLL_INTERVAL_MS,
  createLogoBadge,
  createTransport,
  fallbackIconUrlForType,
  formatCountdown,
  inspectionWarning,
  maskedNotice,
  isNonEmptyString,
  isRecord,
  pickIconSrc,
  renderInspectedText,
  requestTextNotice,
  safeIconSrc,
} from './transport.js';

const STATES = Object.freeze({
  pending: ['Waiting for approval', 'Not executed. Review the exact action and click Approve to confirm.', 'warning'],
  running: ['Running', 'Approved. Execution is in progress.', 'info'],
  approved: ['Approved', 'Approved and recorded in the audit log.', 'success'],
  completed: ['Completed', 'Approved and executed. Recorded in the audit log.', 'success'],
  rejected: ['Declined', 'The request was declined. Nothing ran.', 'danger'],
  expired: ['Expired', 'The approval deadline passed. Nothing ran.', 'neutral'],
  failed: ['Failed', 'Execution failed after approval. Check activity logs for details.', 'danger'],
  cancelled: ['Cancelled', 'The request was cancelled. Nothing ran.', 'neutral'],
});

const CHANGE_TYPE_LABELS = Object.freeze({
  new_connection: 'New connection',
  shared_tool_call: 'Shared tool call',
  mode_weakening: 'Mode weakening',
  bypass: 'Temporary bypass',
  policy_change: 'Policy change',
  external_mcp_server: 'External MCP server',
  trust_host_key: 'Trust host key / certificate',
  secret_import: 'Secret import',
  unsigned_module: 'Unsigned connector module',
});

const VALID_KINDS = new Set(['grai.approval-card', 'gaterook.approval-card']);
const VALID_REQUEST_KINDS = new Set(['tool_approval', 'tool_call', 'approval', 'change_request']);
const VALID_LANGUAGES = new Set(['json', 'arguments', 'sql', 'redis', 'http', 'sh', 'yaml', 'diff', 'text', 'cql', 'cypher', 'promql']);
const VALID_ENVS = new Set(['dev', 'stage', 'prod']);
const HANDLE_RE = /^(?:ap|cr)_[a-zA-Z0-9_-]{6,64}$/;
const APPROVAL_HANDLE_RE = /^ah_[a-zA-Z0-9_-]{6,128}$/;
const DIGEST_RE = /^(?:sha256:)?[a-f0-9]{64}$/i;
const LOOPBACK_URL_RE = /^http:\/\/(?:127\.0\.0\.1|localhost):\d{1,5}\/[^\s<>"']*$/;
// GRAI's page shows the whole action, up to 1 MiB (approvalReviewBytes).
const MAX_PREVIEW_CHARS = 1_048_576;
const MAX_SEGMENTS = 12_000;
const MAX_CHANGES = 50;

const isLive = status => status === 'pending' || status === 'running';

function clearNode(node) {
  if (!node) return;
  if (typeof node.replaceChildren === 'function') node.replaceChildren();
  else node.textContent = '';
}

function validateSegments(raw) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw) || raw.length > MAX_SEGMENTS) return undefined;
  const out = [];
  for (const seg of raw) {
    if (!isRecord(seg) || !['text', 'invisible', 'confusable'].includes(seg.t)
        || typeof seg.v !== 'string' || seg.v.length > MAX_PREVIEW_CHARS) {
      return undefined;
    }
    out.push({ t: seg.t, v: seg.v });
  }
  return out;
}

function validateChanges(raw) {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > MAX_CHANGES) return undefined;
  const out = [];
  for (const item of raw) {
    if (!isRecord(item) || !isNonEmptyString(item.field, 256)) return undefined;
    out.push({
      field: item.field,
      from: item.from !== undefined && item.from !== null ? String(item.from).slice(0, 512) : '',
      to: item.to !== undefined && item.to !== null ? String(item.to).slice(0, 512) : '',
    });
  }
  return out;
}

function safeLoopbackUrl(value) {
  return isNonEmptyString(value, 2048) && LOOPBACK_URL_RE.test(value) ? value : null;
}

function extractCardCandidate(result) {
  if (!isRecord(result)) return null;
  if (result.isError === true) return null;
  if (isRecord(result.structuredContent)) return result.structuredContent;
  if (isRecord(result.result)) {
    if (result.result.isError === true) return null;
    if (isRecord(result.result.structuredContent)) return result.result.structuredContent;
    if (VALID_KINDS.has(result.result.kind)) return result.result;
  }
  if (VALID_KINDS.has(result.kind)) return result;
  if (Array.isArray(result.content)) {
    for (const block of result.content) {
      if (isRecord(block) && block.type === 'text' && typeof block.text === 'string') {
        const trimmed = block.text.trim();
        if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
          try {
            const parsed = JSON.parse(trimmed);
            if (isRecord(parsed) && VALID_KINDS.has(parsed.kind)) return parsed;
          } catch {
            // Not JSON card payload; keep searching.
          }
        }
      }
    }
  }
  return null;
}

function extractInputHandle(params) {
  if (!isRecord(params)) return undefined;
  let args = params.arguments;
  if (typeof args === 'string') {
    try { args = JSON.parse(args); } catch { args = null; }
  }
  const candidate = (isRecord(args) ? (args.handle ?? args.id) : undefined)
    ?? params.handle
    ?? params.id;
  if (typeof candidate !== 'string') return undefined;
  const trimmed = candidate.trim();
  return trimmed.length > 0 && trimmed.length <= 128 ? trimmed : undefined;
}

/**
 * Strictly validate an approval or change-request projection received from either
 * MCP Apps `structuredContent` or the loopback HTTP JSON API.
 */
export function readApprovalCard(result) {
  const value = extractCardCandidate(result);
  if (!isRecord(value)
      || !VALID_KINDS.has(value.kind)
      || value.version !== 1
      || !HANDLE_RE.test(value.handle ?? '')
      || !Object.hasOwn(STATES, value.status)) {
    throw new Error('This approval card is unavailable. Refresh or open GRAI.');
  }
  // An unverified request contains no trusted action, target, result or deadline.
  // Keep the handle so the person can clear it from the queue.
  if (value.tampered === true) {
    return {
      kind: value.kind, version: 1, tampered: true, handle: value.handle, status: value.status,
      canApprove: false, canDecline: value.status === 'pending' && value.canDecline === true,
      whatToConfirm: "This request changed outside GRAI. GRAI won't run it.",
      tool: 'Changed request', connection: '', environment: '', changes: [],
      request: { language: 'text', text: '' },
    };
  }
  if (!isNonEmptyString(value.tool, 512)
      || !isNonEmptyString(value.connection, 512)
      || !VALID_ENVS.has(value.environment)
      || !isNonEmptyString(value.expiresAt, 64) || !Number.isFinite(Date.parse(value.expiresAt))
      || !isNonEmptyString(value.serverTime, 64) || !Number.isFinite(Date.parse(value.serverTime))
      || !isRecord(value.request)
      || !VALID_LANGUAGES.has(value.request.language)
      || typeof value.request.text !== 'string'
      || value.request.text.length > MAX_PREVIEW_CHARS
      || (value.request.truncated !== undefined && typeof value.request.truncated !== 'boolean')
      || typeof value.commentRequired !== 'boolean') {
    throw new Error('This approval card is unavailable. Refresh or open GRAI.');
  }

  const requestKind = value.requestKind ?? (value.handle.startsWith('cr_') ? 'change_request' : 'tool_approval');
  if (!VALID_REQUEST_KINDS.has(requestKind)) {
    throw new Error('This approval card is unavailable. Refresh or open GRAI.');
  }

  const digest = typeof value.digest === 'string' && value.digest.length > 0 ? value.digest : null;
  if (digest !== null && !DIGEST_RE.test(digest)) {
    throw new Error('This approval card has an invalid SHA-256 digest.');
  }

  const segments = validateSegments(value.request.segments);
  if (segments === undefined) {
    throw new Error('This approval card contains invalid action segments.');
  }

  const changes = validateChanges(value.changes);
  if (changes === undefined) {
    throw new Error('This approval card contains invalid change details.');
  }

  const approvalHandle = isNonEmptyString(value.approvalHandle, 128) && APPROVAL_HANDLE_RE.test(value.approvalHandle)
    ? value.approvalHandle
    : null;

  const canApprove = typeof value.canApprove === 'boolean' ? value.canApprove : value.status === 'pending';
  const canDecline = typeof value.canDecline === 'boolean'
    ? value.canDecline
    : (typeof value.canDeny === 'boolean' ? value.canDeny : value.status === 'pending');

  return {
    kind: value.kind,
    version: 1,
    requestKind,
    changeType: isNonEmptyString(value.changeType, 128) ? value.changeType : null,
    summary: isNonEmptyString(value.summary, 1024) ? value.summary : null,
    whatToConfirm: isNonEmptyString(value.whatToConfirm, 1024) ? value.whatToConfirm : null,
    actionRequired: typeof value.actionRequired === 'boolean' ? value.actionRequired : value.status === 'pending',
    handle: value.handle,
    approvalHandle,
    tool: value.tool,
    connection: value.connection,
    connectorType: isNonEmptyString(value.connectorType, 64) ? value.connectorType : null,
    iconUrl: safeIconSrc(value.iconUrl),
    iconDataUri: safeIconSrc(value.iconDataUri),
    environment: value.environment,
    endpoint: isNonEmptyString(value.endpoint, 128) ? value.endpoint : null,
    client: isNonEmptyString(value.client, 128) ? value.client : null,
    status: value.status,
    digest,
    expiresAt: value.expiresAt,
    serverTime: value.serverTime,
    request: {
      language: value.request.language,
      text: value.request.text,
      truncated: Boolean(value.request.truncated),
      reviewable: value.request.reviewable !== false,
      shownInFull: value.request.shownInFull !== false,
      masked: Number.isInteger(value.request.masked) && value.request.masked >= 0 ? value.request.masked : 0,
      blankRuns: Number.isInteger(value.request.blankRuns) && value.request.blankRuns >= 0
        ? value.request.blankRuns : 0,
      segments,
      hiddenChars: Number.isInteger(value.request.hiddenChars) && value.request.hiddenChars >= 0
        ? value.request.hiddenChars : null,
      confusables: Number.isInteger(value.request.confusables) && value.request.confusables >= 0
        ? value.request.confusables : null,
    },
    changes,
    commentRequired: value.commentRequired,
    canApprove,
    canDecline,
    reviewUrl: safeLoopbackUrl(value.reviewUrl),
    fallbackReviewUrl: safeLoopbackUrl(value.fallbackReviewUrl) || safeLoopbackUrl(value.reviewUrl),
    approvalsUrl: safeLoopbackUrl(value.approvalsUrl),
    pendingCount: Number.isInteger(value.pendingCount) && value.pendingCount >= 0 ? value.pendingCount : null,
    result: value.result ?? null,
    errorText: typeof value.errorText === 'string' && value.errorText.trim().length > 0
      ? value.errorText.trim().slice(0, 4000)
      : null,
  };
}

function summarizeExecutionResult(result) {
  if (result === null || result === undefined) return '';
  if (typeof result === 'string') return result.trim().slice(0, 4000);
  if (isRecord(result)) {
    if (Array.isArray(result.content)) {
      const texts = result.content
        .filter(b => isRecord(b) && typeof b.text === 'string' && b.text.trim())
        .map(b => b.text.trim());
      if (texts.length > 0) return texts.join('\n').slice(0, 4000);
    }
    if (isRecord(result.connection) && typeof result.connection.name === 'string') {
      const count = typeof result.toolCount === 'number' ? ` (${result.toolCount} tools)` : '';
      return `Connection "${result.connection.name}" activated${count}.`;
    }
    try {
      return JSON.stringify(result, null, 2).slice(0, 4000);
    } catch {
      return '';
    }
  }
  return String(result).slice(0, 4000);
}

function extractToolErrorText(response) {
  if (!isRecord(response)) return '';
  if (Array.isArray(response.content)) {
    const texts = response.content
      .filter(b => isRecord(b) && typeof b.text === 'string' && b.text.trim())
      .map(b => b.text.trim());
    if (texts.length > 0) return texts.join('\n').slice(0, 1000);
  }
  if (typeof response.errorText === 'string' && response.errorText.trim()) {
    return response.errorText.trim().slice(0, 1000);
  }
  return '';
}

function defaultWhatToConfirm(c) {
  if (c.whatToConfirm) return c.whatToConfirm;
  if (c.summary) return c.summary;
  const env = c.environment.toUpperCase();
  if (c.requestKind === 'change_request') {
    if (c.changeType === 'new_connection') {
      return `Add connection "${c.connection}" (${env})`;
    }
    const label = CHANGE_TYPE_LABELS[c.changeType] ?? 'Policy change';
    return `${label} on ${c.connection} (${env})`;
  }
  return `Execute ${c.tool} on ${c.connection} (${env})`;
}

function ctaHintForCard(c, approveInGrai = false) {
  if (c.requestKind === 'change_request' && c.changeType === 'shared_tool_call') {
    return approveInGrai
      ? 'Open the request in GRAI to review the host and arguments before sending this call.'
      : 'Approving sends these arguments to the host for one tool call. The host may also need to approve it.';
  }
  if (approveInGrai) {
    if (c.requestKind === 'change_request' && c.changeType === 'new_connection') {
      return 'Press Approve in GRAI to activate this connection: GRAI opens the request in your browser, where you approve it.';
    }
    return 'Press Approve in GRAI: GRAI opens this request in your browser, where you approve it.';
  }
  if (c.requestKind === 'change_request') {
    if (c.changeType === 'new_connection') {
      return 'Click Approve below to activate this connection in GRAI.';
    }
    return 'Click Approve below to apply this configuration change.';
  }
  return 'Click Approve below to run this action.';
}

function bannerMetaForCard(c) {
  if (c.status === 'pending') {
    if (c.environment === 'prod') {
      return {
        toneClass: 'grai-action-banner--prod',
        title: 'Production confirmation required — review carefully and click Approve',
      };
    }
    return {
      toneClass: '',
      title: 'Confirmation required — review and click Approve',
    };
  }
  if (c.status === 'completed' || c.status === 'approved') {
    return {
      toneClass: 'grai-action-banner--success',
      title: c.changeType === 'shared_tool_call' ? 'Shared tool call approved' :
        c.requestKind === 'change_request' ? 'Approved and applied' : 'Approved & executed',
    };
  }
  if (c.status === 'running') {
    return { toneClass: 'grai-action-banner--info', title: 'Approved — executing now' };
  }
  if (c.status === 'rejected') {
    return { toneClass: 'grai-action-banner--danger', title: 'Declined — nothing ran' };
  }
  if (c.status === 'failed') {
    return { toneClass: 'grai-action-banner--danger', title: 'Execution failed after approval' };
  }
  if (c.status === 'expired') {
    return { toneClass: 'grai-action-banner--neutral', title: 'Expired — nothing ran' };
  }
  return { toneClass: 'grai-action-banner--neutral', title: 'Cancelled — nothing ran' };
}

export function mountApprovalCard(win, options = {}) {
  const doc = win.document;
  const byId = id => doc.getElementById(id);
  const refreshBtn = byId('refresh-button');
  const declineBtn = byId('decline-button');
  const approveBtn = byId('approve-button');
  const commentInput = byId('reviewer-comment');
  const argumentsToggle = byId('arguments-toggle');
  const queueRefreshBtn = byId('queue-refresh-button');
  const queueConsoleBtn = byId('queue-console-button');
  const queueEmptyRefreshBtn = byId('queue-empty-refresh');
  const queueEmptyConsoleBtn = byId('queue-empty-console');
  const nextPendingBtn = byId('next-pending-button');
  const actionButtons = [refreshBtn, declineBtn, approveBtn];

  let card = null;
  let invocationHandle;
  let receivedAt = 0;
  let generation = 0;
  let operation = null;
  let pollTimer;
  let clockTimer;
  let expiredRefresh = false;
  let destroyed = false;

  // Loopback multi-approval queue state (only active when bootstrap provides queueMode or pendingQueue).
  let queueEnabled = false;
  let queueMode = false;
  let consoleUrl = null;
  const queueByHandle = new Map(); // handle -> ApprovalCard
  let queueOrder = []; // ordered handles (pending + recently decided in this session)

  const setArgumentsExpanded = expanded => {
    argumentsToggle.setAttribute('aria-expanded', String(expanded));
    argumentsToggle.textContent = expanded ? 'Hide action' : 'Show action';
    byId('request-arguments').hidden = !expanded;
    transport?.reportSize?.(byId('approval-card'));
  };
  const onToggleArguments = () => setArgumentsExpanded(argumentsToggle.getAttribute('aria-expanded') !== 'true');
  argumentsToggle.addEventListener('click', onToggleArguments);

  const showNotice = message => {
    const el = byId('card-notice');
    if (!el) return;
    el.textContent = message;
    el.hidden = !message;
  };

  const showError = message => {
    byId('error-message').textContent = message;
    byId('card-error').hidden = !message;
    if (message) showNotice('');
  };

  const showCommentError = message => {
    const errEl = byId('comment-error');
    errEl.textContent = message;
    errEl.hidden = !message;
    commentInput.setAttribute('aria-invalid', message ? 'true' : 'false');
  };

  const remainingMs = () => (card
    ? Date.parse(card.expiresAt) - Date.parse(card.serverTime) - (win.performance.now() - receivedAt)
    : 0);
  const expiredLocally = () => !card?.tampered && card?.status === 'pending' && remainingMs() <= 0;

  const pendingQueueItems = () => queueOrder
    .map(h => queueByHandle.get(h))
    .filter(item => item && item.status === 'pending');

  const nextPendingItem = () => {
    const items = pendingQueueItems();
    if (!items.length) return null;
    if (!card) return items[0];
    return items.find(item => item.handle !== card.handle) ?? null;
  };

  const renderQueueBar = () => {
    const bar = byId('queue-bar');
    const titleEl = byId('queue-title');
    const pillsEl = byId('queue-pills');
    const nextBar = byId('next-pending-bar');
    const nextNote = byId('next-pending-note');
    if (!bar || !pillsEl) return;

    if (!queueEnabled) {
      bar.hidden = true;
      if (nextBar) nextBar.hidden = true;
      return;
    }

    const pending = pendingQueueItems();
    const visibleItems = queueOrder.map(h => queueByHandle.get(h)).filter(Boolean);
    const shouldShowBar = queueMode ? visibleItems.length > 0 : visibleItems.length > 1;
    bar.hidden = !shouldShowBar;

    if (titleEl) {
      titleEl.textContent = pending.length === 1
        ? 'Pending confirmations (1 remaining)'
        : `Pending confirmations (${pending.length})`;
    }

    if (queueConsoleBtn) queueConsoleBtn.hidden = !consoleUrl;
    if (queueEmptyConsoleBtn) queueEmptyConsoleBtn.hidden = !consoleUrl;

    clearNode(pillsEl);
    for (const item of visibleItems) {
      const btn = doc.createElement('button');
      btn.type = 'button';
      const tone = item.status === 'completed' || item.status === 'approved'
        ? ' grai-queue-pill--approved'
        : (item.status === 'rejected' || item.status === 'failed' ? ' grai-queue-pill--rejected' : '');
      btn.className = `grai-queue-pill${tone}`;
      btn.setAttribute('data-queue-handle', item.handle);
      if (card && item.handle === card.handle) {
        btn.setAttribute('aria-current', 'true');
      }

      const icon = doc.createElement('span');
      icon.className = 'grai-queue-pill__status';
      icon.textContent = item.status === 'completed' || item.status === 'approved'
        ? '✓'
        : (item.status === 'rejected' || item.status === 'failed' ? '✕' : '•');

      const envSpan = doc.createElement('span');
      envSpan.className = `gw-env gw-env--${item.environment}`;
      envSpan.textContent = item.environment.toUpperCase();

      const pillIconSrc = pickIconSrc(
        transport.mode,
        item.iconUrl || fallbackIconUrlForType(item.connectorType),
        item.iconDataUri,
      );
      const pillLogo = createLogoBadge(doc, pillIconSrc, 'grai-logo-badge--sm');

      const labelSpan = doc.createElement('span');
      labelSpan.textContent = item.connection || item.tool;

      btn.appendChild(icon);
      if (pillLogo) btn.appendChild(pillLogo);
      btn.appendChild(labelSpan);
      if (!item.tampered) btn.appendChild(envSpan);
      btn.addEventListener('click', () => void selectQueueItem(item.handle));
      pillsEl.appendChild(btn);
    }

    // Show "Next pending confirmation" bar inside banner when active card was decided and more are waiting!
    if (nextBar && nextPendingBtn) {
      const next = nextPendingItem();
      const showNext = Boolean(card && card.status !== 'pending' && next);
      nextBar.hidden = !showNext;
      if (showNext) {
        const rem = pending.length;
        nextPendingBtn.textContent = `Next pending confirmation (${rem} remaining) →`;
        if (nextNote) {
          nextNote.textContent = `Up next: ${next.connection} (${next.environment.toUpperCase()})`;
        }
      }
    }
  };

  const setLogoSlot = (id, src, sizeClass) => {
    const slot = byId(id);
    if (!slot) return;
    clearNode(slot);
    const badge = createLogoBadge(doc, src, sizeClass);
    if (badge) {
      slot.appendChild(badge);
      slot.hidden = false;
    } else {
      slot.hidden = true;
    }
  };

  const renderEmptyQueueState = () => {
    const emptyEl = byId('queue-empty');
    if (!emptyEl) return;
    card = null;
    clearTimers();
    byId('request-content').hidden = true;
    emptyEl.hidden = false;
    setLogoSlot('card-connector-logo', null, 'grai-logo-badge--md');
    setLogoSlot('action-banner-logo', null, '');
    byId('card-title').textContent = 'GRAI approvals';
    byId('request-kind-badge').hidden = true;
    byId('status-description').textContent = 'No pending confirmations require your attention.';
    byId('status-badge').textContent = 'All caught up';
    byId('status-badge').className = 'gw-badge gw-badge--success';
    showError('');
    renderQueueBar();
    updateButtons();
  };

  const updateQueueFromList = rawList => {
    if (!Array.isArray(rawList)) return;
    const freshPendingHandles = new Set();
    for (const raw of rawList) {
      try {
        const parsed = readApprovalCard(raw);
        queueByHandle.set(parsed.handle, parsed);
        if (parsed.status === 'pending') freshPendingHandles.add(parsed.handle);
        if (!queueOrder.includes(parsed.handle)) {
          queueOrder.push(parsed.handle);
        }
      } catch {
        // Ignore malformed queue entries.
      }
    }
    // Keep any items still pending, plus items already decided in this browser session (or currently viewed).
    queueOrder = queueOrder.filter(h => {
      const item = queueByHandle.get(h);
      if (!item) return false;
      if (freshPendingHandles.has(h)) return true;
      if (card && card.handle === h) return true;
      return item.status !== 'pending';
    });
    renderQueueBar();
  };

  const refreshQueue = async () => {
    if (!queueEnabled || transport.mode !== 'loopback' || destroyed) return;
    try {
      const data = await transport.requestHttp('GET', '/api/approvals?status=PENDING');
      const items = Array.isArray(data?.items) ? data.items : (Array.isArray(data) ? data : []);
      updateQueueFromList(items);
      if (queueMode && !card) {
        const pending = pendingQueueItems();
        if (pending.length > 0) {
          void selectQueueItem(pending[0].handle);
        } else {
          renderEmptyQueueState();
        }
      }
    } catch {
      // Non-fatal: active card still works independently.
    }
  };

  // GRAI's approvals page carries no requests: it reads the pending ones, then the request
  // its address names (`focus`) or else the first pending one, through GRAI's API, which
  // needs the session's token from this origin's storage.
  const loadQueuePage = async focus => {
    let items;
    try {
      const data = await transport.requestHttp('GET', '/api/approvals?status=PENDING');
      items = Array.isArray(data?.items) ? data.items : (Array.isArray(data) ? data : []);
    } catch (failure) {
      if (!destroyed) resetUnavailable('Could not load the requests.', failure?.message || 'GRAI did not answer.');
      return;
    }
    if (destroyed) return;
    updateQueueFromList(items);
    if (card) return;
    const first = pendingQueueItems()[0]?.handle || '';
    let handle = focus || first;
    let missing = '';
    while (handle) {
      try {
        const fresh = await transport.requestHttp('GET', `/api/approvals/${encodeURIComponent(handle)}`);
        if (!destroyed && !card) accept(fresh, handle);
        break;
      } catch (failure) {
        if (destroyed || card) return;
        if (handle !== focus || failure?.status !== 404) {
          resetUnavailable('Could not load this request.', failure?.message || 'GRAI did not answer.');
          return;
        }
        // The address names a request GRAI does not have: show the first pending one.
        missing = focus;
        handle = first !== focus ? first : '';
      }
    }
    if (destroyed) return;
    if (!handle) renderEmptyQueueState();
    if (missing) showError(`GRAI has no request ${missing}.`);
  };

  const selectQueueItem = async handle => {
    if (!handle || destroyed || operation) return;
    const cached = queueByHandle.get(handle);
    if (cached) {
      invocationHandle = cached.handle;
      accept(cached, cached.handle);
    }
    if (transport.mode === 'loopback') {
      try {
        const fresh = await transport.requestHttp('GET', `/api/approvals/${encodeURIComponent(handle)}`);
        if (!destroyed) accept(fresh, handle);
      } catch (err) {
        if (!cached && !destroyed) showError(err?.message || 'Could not load approval request.');
      }
    }
  };

  const updateButtons = () => {
    const canRefresh = transport.hasServerTools() && (Boolean(card) || Boolean(invocationHandle)) && !operation && !destroyed;
    const canAct = transport.hasServerTools() && Boolean(card) && !operation && !destroyed;
    const pendingLive = Boolean(card && card.status === 'pending' && !expiredLocally());
    refreshBtn.disabled = !canRefresh;
    declineBtn.disabled = !canAct || !pendingLive || !card?.canDecline;
    // A card inside an AI host shares the model's MCP connection, so it cannot approve:
    // it opens the request in GRAI, where only the person approves, on the whole action.
    const approveInGrai = transport.mode !== 'loopback';
    approveBtn.disabled = !canAct || !pendingLive || card.tampered || (!approveInGrai && !card?.canApprove);
    if (operation?.button === 'approve-button') {
      approveBtn.textContent = approveInGrai ? 'Opening GRAI…' : 'Approving…';
    } else {
      approveBtn.textContent = approveInGrai ? 'Approve in GRAI' : 'Approve';
    }
    declineBtn.textContent = operation?.button === 'decline-button' ? 'Declining…' : 'Decline';
    const hideDecision = !card || card.status !== 'pending';
    declineBtn.hidden = hideDecision;
    approveBtn.hidden = hideDecision || card.tampered === true;
    byId('comment-field').hidden = hideDecision;
    commentInput.disabled = !canAct || hideDecision;

    const ctaHint = byId('action-cta-hint');
    if (ctaHint) {
      ctaHint.hidden = hideDecision || card.tampered === true;
      if (!hideDecision && card) {
        ctaHint.textContent = ctaHintForCard(card, approveInGrai);
      }
    }
    for (const btn of actionButtons) {
      btn.setAttribute('aria-busy', String(Boolean(operation && operation.button === btn.id)));
    }
  };

  const clearTimers = () => {
    win.clearTimeout(pollTimer);
    win.clearInterval(clockTimer);
    pollTimer = undefined;
    clockTimer = undefined;
  };

  const schedulePoll = () => {
    win.clearTimeout(pollTimer);
    pollTimer = undefined;
    if (transport.hasServerTools() && !destroyed && !operation && card && isLive(card.status) && !doc.hidden) {
      pollTimer = win.setTimeout(() => void perform('status'), POLL_INTERVAL_MS);
    }
  };

  const updateClock = () => {
    if (!card) return;
    const isPending = !card.tampered && card.status === 'pending';
    byId('expiry-row').hidden = !isPending;
    const countdownPill = byId('action-banner-countdown');
    const ms = remainingMs();
    if (ms > 0) {
      const formatted = formatCountdown(ms);
      byId('request-expiry').textContent = formatted;
      if (countdownPill) {
        countdownPill.hidden = !isPending;
        countdownPill.textContent = `Expires in ${formatted}`;
      }
    } else {
      byId('request-expiry').textContent = 'Checking deadline with GRAI…';
      if (countdownPill) {
        countdownPill.hidden = !isPending;
        countdownPill.textContent = 'Checking deadline…';
      }
    }
    updateButtons();
    if (expiredLocally() && !expiredRefresh && !operation && !doc.hidden && transport.hasServerTools()) {
      expiredRefresh = true;
      void perform('status');
    }
  };

  const renderChanges = next => {
    const section = byId('change-summary-section');
    const summaryEl = byId('change-summary-text');
    const listEl = byId('change-items');
    clearNode(listEl);

    const hasSummary = Boolean(next.summary);
    const hasItems = next.changes.length > 0;
    section.hidden = !hasSummary && !hasItems;
    summaryEl.hidden = !hasSummary;
    if (hasSummary) {
      renderInspectedText(doc, summaryEl, next.summary);
    }
    for (const item of next.changes) {
      const li = doc.createElement('li');
      li.className = 'grai-change-item';
      const fieldEl = doc.createElement('span');
      fieldEl.className = 'gw-mono';
      fieldEl.textContent = item.field;
      const valEl = doc.createElement('span');
      if (item.from) {
        const fromSpan = doc.createElement('span');
        fromSpan.className = 'grai-change-item__from';
        renderInspectedText(doc, fromSpan, item.from);
        valEl.appendChild(fromSpan);
      }
      if (item.to) {
        const toSpan = doc.createElement('span');
        toSpan.className = 'grai-change-item__to';
        renderInspectedText(doc, toSpan, item.to);
        valEl.appendChild(toSpan);
      }
      li.appendChild(fieldEl);
      li.appendChild(valEl);
      listEl.appendChild(li);
    }
  };

  const renderExternalLinks = next => {
    const bar = byId('external-links-bar');
    const actions = byId('external-links-actions');
    const label = byId('external-links-label');
    if (!bar || !actions) return;

    clearNode(actions);
    // GRAI's page addresses open only in a browser GRAI has signed in, so the card asks
    // GRAI to open the queue instead of linking to it. Approve in GRAI opens this request.
    const pending = next.pendingCount ?? 0;
    if (transport.mode !== 'mcp-app' || next.status !== 'pending' || pending <= 1) {
      bar.hidden = true;
      return;
    }
    if (label) label.textContent = `${pending} pending confirmations in GRAI:`;
    const button = doc.createElement('button');
    button.className = 'gw-btn gw-btn--secondary gw-btn--sm';
    button.type = 'button';
    button.id = 'open-queue-button';
    button.textContent = `Open all ${pending} in GRAI`;
    button.addEventListener('click', () => { openQueueInGrai(button); });
    actions.appendChild(button);
    bar.hidden = false;
  };

  const openQueueInGrai = async button => {
    button.disabled = true;
    try {
      const response = await transport.callTool('open_in_grai', { screen: 'approvals' });
      if (destroyed) return;
      if (response?.isError === true) {
        showError(extractToolErrorText(response) || 'GRAI could not open the queue. Run `grai open approvals` in a terminal.');
        return;
      }
      showNotice('GRAI opened your pending requests in your browser. Approve them there; this card updates on its own.');
    } catch (error) {
      if (!destroyed) showError(error?.message || 'GRAI could not open the queue. Run `grai open approvals` in a terminal.');
    } finally {
      button.disabled = false;
    }
  };

  const renderExecutionResult = next => {
    const section = byId('execution-result-section');
    const labelEl = byId('execution-result-label');
    const textEl = byId('execution-result-text');
    if (!section || !labelEl || !textEl) return;

    if (next.status === 'failed' && next.errorText) {
      labelEl.textContent = 'Execution error';
      textEl.textContent = next.errorText;
      section.hidden = false;
      return;
    }
    if (next.status === 'completed' && next.result !== null && next.result !== undefined) {
      const summary = summarizeExecutionResult(next.result);
      if (summary) {
        labelEl.textContent = 'Result (masked)';
        textEl.textContent = summary;
        section.hidden = false;
        return;
      }
    }
    textEl.textContent = '';
    section.hidden = true;
  };

  const accept = (rawResult, expectedHandle) => {
    const next = readApprovalCard(rawResult);
    const matchesExpected = !expectedHandle
      || next.handle === expectedHandle
      || (next.approvalHandle !== null && next.approvalHandle === expectedHandle);
    if (!matchesExpected) {
      throw new Error('GRAI returned a different request. Refresh to verify.');
    }
    if (card?.handle === next.handle) {
      if (card.tampered && !next.tampered) return;
      if (Date.parse(next.serverTime) < Date.parse(card.serverTime)) return;
      if (!isLive(card.status) && isLive(next.status)) return;
      if (card.status === 'running' && next.status === 'pending') return;
    } else {
      generation++;
      operation = null;
      expiredRefresh = false;
      commentInput.value = '';
      showCommentError('');
      showNotice('');
      setArgumentsExpanded(true);
    }

    card = next;
    invocationHandle = next.handle;
    receivedAt = win.performance.now();

    if (queueEnabled) {
      queueByHandle.set(next.handle, next);
      if (!queueOrder.includes(next.handle)) {
        queueOrder.unshift(next.handle);
      }
    }

    const emptyEl = byId('queue-empty');
    if (emptyEl) emptyEl.hidden = true;

    const isChangeRequest = card.requestKind === 'change_request';
    const [label, description, tone] = card.tampered
      ? ['Unverified', card.canDecline ? 'Decline this request to remove it from the queue.' : 'This request is blocked.', 'danger']
      : STATES[card.status];
    byId('exact-action').hidden = Boolean(card.tampered);
    byId('request-details').hidden = Boolean(card.tampered);

    const cardLogoSrc = pickIconSrc(
      transport.mode,
      card.iconUrl || fallbackIconUrlForType(card.connectorType),
      card.iconDataUri,
    );
    setLogoSlot('card-connector-logo', cardLogoSrc, 'grai-logo-badge--md');
    setLogoSlot('action-banner-logo', cardLogoSrc, '');

    const sharedCall = isChangeRequest && card.changeType === 'shared_tool_call';
    byId('card-title').textContent = card.tampered ? 'Changed request' : sharedCall ? 'Approve shared tool call' :
      isChangeRequest ? 'Approve change request' : 'Approve tool action';
    const kindBadge = byId('request-kind-badge');
    kindBadge.hidden = !isChangeRequest;
    if (isChangeRequest) {
      kindBadge.textContent = CHANGE_TYPE_LABELS[card.changeType] ?? 'Change request';
    }
    byId('status-description').textContent = description;
    byId('status-badge').textContent = label;
    byId('status-badge').className = `gw-badge gw-badge--${tone}`;

    // Render high-visibility Action Required / Confirmation banner.
    const banner = byId('action-banner');
    const bannerTitle = byId('action-banner-title');
    const bannerSummary = byId('action-banner-summary');
    const bannerEnv = byId('action-banner-env');
    if (banner && bannerTitle && bannerSummary && bannerEnv) {
      const meta = card.tampered
        ? { toneClass: 'grai-action-banner--danger', title: 'Request blocked' }
        : bannerMetaForCard(card);
      bannerEnv.hidden = Boolean(card.tampered);
      banner.className = `grai-action-banner${meta.toneClass ? ` ${meta.toneClass}` : ''}`;
      bannerTitle.textContent = meta.title;
      renderInspectedText(doc, bannerSummary, defaultWhatToConfirm(card));
      bannerEnv.textContent = card.environment.toUpperCase();
      bannerEnv.className = `gw-env gw-env--${card.environment}`;
    }

    const changeTypeRow = byId('change-type-row');
    changeTypeRow.hidden = !isChangeRequest || !card.changeType;
    if (!changeTypeRow.hidden) {
      byId('request-change-type').textContent = CHANGE_TYPE_LABELS[card.changeType] ?? card.changeType;
    }
    byId('tool-key-label').textContent = isChangeRequest && !sharedCall ? 'Operation' : 'Tool';
    byId('request-tool').textContent = card.tool;
    byId('request-connection').textContent = card.connection;
    byId('request-environment').textContent = card.environment.toUpperCase();
    byId('request-environment').className = `gw-env gw-env--${card.environment}`;

    const endpointRow = byId('endpoint-row');
    endpointRow.hidden = !card.endpoint;
    if (card.endpoint) byId('request-endpoint').textContent = card.endpoint;

    const clientRow = byId('client-row');
    clientRow.hidden = !card.client;
    if (card.client) byId('request-client').textContent = card.client;

    byId('request-handle').textContent = card.handle;
    const digestRow = byId('digest-row');
    digestRow.hidden = !card.digest;
    if (card.digest) {
      byId('request-digest').textContent = card.digest.startsWith('sha256:') ? card.digest : `sha256:${card.digest}`;
    }

    byId('request-language').textContent = card.request.language === 'arguments'
      ? 'JSON'
      : card.request.language.toUpperCase();

    const inspected = renderInspectedText(doc, byId('request-text'), card.request.text, card.request.segments);
    const hiddenCount = Math.max(card.request.hiddenChars ?? 0, inspected.hiddenChars);
    const confusableCount = Math.max(card.request.confusables ?? 0, inspected.confusables);
    const blankCount = Math.max(card.request.blankRuns ?? 0, inspected.blankRuns);
    const warnMsg = inspectionWarning(hiddenCount, confusableCount, blankCount);
    byId('inspection-warning').hidden = !warnMsg;
    byId('inspection-warning-text').textContent = warnMsg;

    const textNotice = requestTextNotice(card.request, transport.mode === 'loopback');
    byId('request-truncated').hidden = !textNotice;
    byId('request-truncated').textContent = textNotice;
    const masked = maskedNotice(card.request.masked);
    byId('request-masked').hidden = !masked;
    byId('request-masked').textContent = masked;
    renderChanges(card);
    renderExecutionResult(card);
    renderExternalLinks(card);
    renderQueueBar();

    const reqLabel = byId('comment-requirement-label');
    if (transport.mode === 'loopback') {
      reqLabel.textContent = card.commentRequired ? 'Required' : 'Optional';
      reqLabel.className = card.commentRequired ? 'gw-field__required' : 'gw-field__optional';
    } else {
      // The card cannot approve, so its comment goes with Decline only; GRAI asks for the
      // approval comment on its own page.
      reqLabel.textContent = 'Sent with Decline';
      reqLabel.className = 'gw-field__optional';
      commentInput.placeholder = card.commentRequired
        ? 'Optional reason for declining. GRAI asks for the approval comment when you approve there.'
        : 'Optional reason for declining. Approve in GRAI to add an approval note.';
    }

    byId('request-content').hidden = false;
    showError(transport.hasServerTools() ? '' : 'This host cannot run card actions. Open the GRAI loopback page to decide.');
    if (card.tampered) commentInput.placeholder = 'Optional reason for declining.';
    if (card.tampered || card.status !== 'pending') showNotice('');
    clearTimers();
    if (isLive(card.status) && !doc.hidden) clockTimer = win.setInterval(updateClock, 1000);
    updateClock();
    schedulePoll();
    transport.reportSize?.(byId('approval-card'));
  };

  async function perform(action, buttonId) {
    if (!transport.hasServerTools() || operation || destroyed) return;
    const targetHandle = card?.handle || (action === 'status' ? invocationHandle : undefined);
    if (!targetHandle) return;
    if (action === 'approve' && (!card || card.tampered || card.status !== 'pending' || expiredLocally()
        || (transport.mode === 'loopback' && !card.canApprove))) return;
    if (action === 'decline' && (!card || !card.canDecline || card.status !== 'pending' || expiredLocally())) return;

    const comment = commentInput.value.trim();
    const openInGrai = action === 'approve' && transport.mode !== 'loopback';
    if (action === 'approve' && !openInGrai && card.commentRequired && !comment) {
      showCommentError('A reviewer comment is required before approving this request.');
      return;
    }
    showCommentError('');

    const own = { generation, handle: targetHandle, button: buttonId };
    operation = own;
    win.clearTimeout(pollTimer);
    updateButtons();
    showError('');

    try {
      let response;
      if (transport.mode === 'loopback') {
        if (action === 'status') {
          response = await transport.requestHttp('GET', `/api/approvals/${encodeURIComponent(own.handle)}`);
        } else {
          const payload = { decision: action, comment };
          if (action === 'approve' && card.digest) payload.digest = card.digest;
          // A second person at the host may need to approve before this call returns.
          const waitForHost = action === 'approve' && card.changeType === 'shared_tool_call';
          response = await transport.requestHttp('POST', `/api/approvals/${encodeURIComponent(own.handle)}/decide`,
            payload, {}, waitForHost ? 240_000 : undefined);
        }
      } else if (openInGrai) {
        response = await transport.callTool('approval_card_action', { handle: own.handle, action: 'open' });
        if (response?.isError === true) {
          const detail = extractToolErrorText(response);
          throw new Error(detail || 'GRAI could not open this request. Run `grai open approvals` in a terminal.');
        }
        if (destroyed || generation !== own.generation || operation !== own) return;
        const alreadyOpen = isRecord(response?.structuredContent) && response.structuredContent.alreadyOpen === true;
        showNotice(alreadyOpen
          ? 'GRAI opened this request a moment ago: look for the browser tab. Approve it there; this card updates on its own.'
          : 'GRAI opened this request in your browser. Approve it there; this card updates on its own.');
        return;
      } else {
        const args = { handle: own.handle, action };
        if (action !== 'status' && comment) args.comment = comment;
        response = await transport.callTool('approval_card_action', args);
        if (response?.isError === true) {
          const detail = extractToolErrorText(response);
          throw new Error(detail || 'GRAI could not complete this action. Refresh and try again.');
        }
      }
      if (destroyed || generation !== own.generation || operation !== own) return;
      accept(response, own.handle);
      if (action !== 'status' && queueEnabled && transport.mode === 'loopback') {
        void refreshQueue();
      }
    } catch (failure) {
      if (!destroyed && generation === own.generation && operation === own) {
        showError(failure?.message || 'GRAI could not complete this action.');
      }
    } finally {
      if (!destroyed && operation === own) {
        operation = null;
        updateButtons();
        schedulePoll();
      }
    }
  }

  const onVisibility = () => {
    clearTimers();
    if (!doc.hidden && card && isLive(card.status)) {
      clockTimer = win.setInterval(updateClock, 1000);
      updateClock();
      if (!operation) void perform('status');
    }
  };

  const resetUnavailable = (statusText, errText) => {
    generation++;
    operation = null;
    card = null;
    clearTimers();
    byId('request-content').hidden = true;
    const emptyEl = byId('queue-empty');
    if (emptyEl) emptyEl.hidden = true;
    setLogoSlot('card-connector-logo', null, 'grai-logo-badge--md');
    setLogoSlot('action-banner-logo', null, '');
    byId('status-description').textContent = statusText;
    byId('status-badge').textContent = 'Unavailable';
    byId('status-badge').className = 'gw-badge gw-badge--neutral';
    showError(errText);
    updateButtons();
  };

  const transport = createTransport(win, {
    ...options,
    appInfo: { name: 'GRAI approval', version: '0.7.2' },
    displayModes: ['inline'],
    onReady({ mode, serverTools, bootstrap }) {
      const shell = byId('approval-shell');
      if (shell && mode === 'mcp-app') {
        shell.className = 'grai-shell grai-shell--widget';
      }
      queueMode = Boolean(bootstrap?.queueMode);
      queueEnabled = queueMode || Array.isArray(bootstrap?.pendingQueue);
      consoleUrl = typeof bootstrap?.consoleUrl === 'string' && bootstrap.consoleUrl.startsWith('/')
        ? bootstrap.consoleUrl
        : null;
      if (Array.isArray(bootstrap?.pendingQueue)) {
        updateQueueFromList(bootstrap.pendingQueue);
      }

      if (queueMode && mode === 'loopback' && bootstrap?.initialData === undefined
          && !Array.isArray(bootstrap?.pendingQueue)) {
        byId('status-description').textContent = 'Loading requests…';
        byId('status-badge').textContent = 'Loading';
        void loadQueuePage(isNonEmptyString(bootstrap?.focus, 128) ? bootstrap.focus : '');
      } else if (queueMode && bootstrap?.initialData === undefined) {
        const pending = pendingQueueItems();
        if (pending.length > 0) {
          void selectQueueItem(pending[0].handle);
        } else {
          renderEmptyQueueState();
        }
      } else {
        byId('status-description').textContent = 'Waiting for request details…';
        byId('status-badge').textContent = 'Loading';
      }

      if (!serverTools) {
        showError('This host cannot run card actions. Open the GRAI loopback page to decide.');
      }
      transport.observeSize(byId('approval-card'));
      updateButtons();
    },
    onInitialData(data) {
      try {
        accept(data, invocationHandle);
      } catch (failure) {
        resetUnavailable('Could not load this request.', failure.message);
      }
    },
    onToolInput(params) {
      generation++;
      operation = null;
      card = null;
      invocationHandle = extractInputHandle(params);
      clearTimers();
      byId('request-content').hidden = true;
      const emptyEl = byId('queue-empty');
      if (emptyEl) emptyEl.hidden = true;
      byId('status-description').textContent = 'Loading request…';
      byId('status-badge').textContent = 'Loading';
      byId('status-badge').className = 'gw-badge gw-badge--neutral';
      showError('');
      updateButtons();
    },
    onToolResult(params) {
      try {
        accept(params, invocationHandle);
      } catch (failure) {
        resetUnavailable('Open GRAI to check this request.', failure.message);
      }
    },
    onToolCancelled() {
      resetUnavailable('This request was cancelled. Check GRAI for current status.', '');
    },
    onError(failure) {
      resetUnavailable('The host connection is unavailable.', failure?.message || 'Unable to connect.');
    },
    onDestroy() {
      destroy();
    },
  });

  const onRefresh = () => { if (!refreshBtn.disabled) void perform('status', refreshBtn.id); };
  const onDecline = () => { if (!declineBtn.disabled) void perform('decline', declineBtn.id); };
  const onApprove = () => { if (!approveBtn.disabled) void perform('approve', approveBtn.id); };
  const onQueueRefresh = () => { void refreshQueue(); };
  const onOpenConsole = () => {
    if (consoleUrl && win.location && typeof win.location.assign === 'function') {
      win.location.assign(consoleUrl);
    }
  };
  const onNextPending = () => {
    const next = nextPendingItem();
    if (next) void selectQueueItem(next.handle);
  };

  refreshBtn.addEventListener('click', onRefresh);
  declineBtn.addEventListener('click', onDecline);
  approveBtn.addEventListener('click', onApprove);
  queueRefreshBtn?.addEventListener('click', onQueueRefresh);
  queueConsoleBtn?.addEventListener('click', onOpenConsole);
  queueEmptyRefreshBtn?.addEventListener('click', onQueueRefresh);
  queueEmptyConsoleBtn?.addEventListener('click', onOpenConsole);
  nextPendingBtn?.addEventListener('click', onNextPending);
  doc.addEventListener('visibilitychange', onVisibility);

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    generation++;
    clearTimers();
    transport.destroy();
    doc.removeEventListener('visibilitychange', onVisibility);
    argumentsToggle.removeEventListener('click', onToggleArguments);
    refreshBtn.removeEventListener('click', onRefresh);
    declineBtn.removeEventListener('click', onDecline);
    approveBtn.removeEventListener('click', onApprove);
    queueRefreshBtn?.removeEventListener('click', onQueueRefresh);
    queueConsoleBtn?.removeEventListener('click', onOpenConsole);
    queueEmptyRefreshBtn?.removeEventListener('click', onQueueRefresh);
    queueEmptyConsoleBtn?.removeEventListener('click', onOpenConsole);
    nextPendingBtn?.removeEventListener('click', onNextPending);
    updateButtons();
  }

  return { destroy, transport };
}

if (typeof window !== 'undefined' && window.document?.getElementById?.('approval-card')) {
  mountApprovalCard(window);
}
