import {
  POLL_INTERVAL_MS,
  createTransport,
  formatCountdown,
  inspectionWarning,
  isNonEmptyString,
  isRecord,
  renderInspectedText,
} from './transport.js';

const STATES = Object.freeze({
  pending: ['Waiting for approval', 'Not executed. Review the exact action and SHA-256 digest before approving.', 'warning'],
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
  mode_weakening: 'Mode weakening',
  bypass: 'Temporary bypass',
  policy_change: 'Policy change',
  external_mcp_server: 'External MCP server',
  trust_host_key: 'Trust host key / certificate',
  secret_import: 'Secret import',
  grant_prod: 'Production endpoint grant',
  unsigned_module: 'Unsigned connector module',
});

const VALID_KINDS = new Set(['grai.approval-card', 'gaterook.approval-card']);
const VALID_REQUEST_KINDS = new Set(['tool_approval', 'approval', 'change_request']);
const VALID_LANGUAGES = new Set(['json', 'arguments', 'sql', 'http', 'sh', 'yaml', 'diff', 'text', 'cql', 'cypher', 'promql']);
const VALID_ENVS = new Set(['dev', 'stage', 'prod']);
const HANDLE_RE = /^(?:ap|cr)_[a-zA-Z0-9_-]{6,64}$/;
const DIGEST_RE = /^(?:sha256:)?[a-f0-9]{64}$/i;
const MAX_PREVIEW_CHARS = 24_000;
const MAX_SEGMENTS = 12_000;
const MAX_CHANGES = 50;

const isLive = status => status === 'pending' || status === 'running';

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

/**
 * Strictly validate an approval or change-request projection received from either
 * MCP Apps `structuredContent` or the loopback HTTP JSON API.
 */
export function readApprovalCard(result) {
  if (!isRecord(result) || result.isError === true) {
    throw new Error('This approval card is unavailable. Refresh or open GRAI.');
  }
  const value = isRecord(result.structuredContent) ? result.structuredContent : result;
  if (!isRecord(value)
      || !VALID_KINDS.has(value.kind)
      || value.version !== 1
      || !HANDLE_RE.test(value.handle ?? '')
      || !isNonEmptyString(value.tool, 512)
      || !isNonEmptyString(value.connection, 512)
      || !VALID_ENVS.has(value.environment)
      || !Object.hasOwn(STATES, value.status)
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
    handle: value.handle,
    tool: value.tool,
    connection: value.connection,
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
  };
}

export function mountApprovalCard(win, options = {}) {
  const doc = win.document;
  const byId = id => doc.getElementById(id);
  const refreshBtn = byId('refresh-button');
  const declineBtn = byId('decline-button');
  const approveBtn = byId('approve-button');
  const commentInput = byId('reviewer-comment');
  const argumentsToggle = byId('arguments-toggle');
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

  const setArgumentsExpanded = expanded => {
    argumentsToggle.setAttribute('aria-expanded', String(expanded));
    argumentsToggle.textContent = expanded ? 'Hide action' : 'Show action';
    byId('request-arguments').hidden = !expanded;
  };
  const onToggleArguments = () => setArgumentsExpanded(argumentsToggle.getAttribute('aria-expanded') !== 'true');
  argumentsToggle.addEventListener('click', onToggleArguments);

  const showError = message => {
    byId('error-message').textContent = message;
    byId('card-error').hidden = !message;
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
  const expiredLocally = () => card?.status === 'pending' && remainingMs() <= 0;

  const updateButtons = () => {
    const canAct = transport.hasServerTools() && Boolean(card) && !operation && !destroyed;
    const pendingLive = Boolean(card && card.status === 'pending' && !expiredLocally());
    refreshBtn.disabled = !canAct;
    declineBtn.disabled = !canAct || !pendingLive || !card?.canDecline;
    approveBtn.disabled = !canAct || !pendingLive || !card?.canApprove;
    const hideDecision = Boolean(card && card.status !== 'pending');
    declineBtn.hidden = hideDecision;
    approveBtn.hidden = hideDecision;
    byId('comment-field').hidden = hideDecision;
    commentInput.disabled = !canAct || hideDecision;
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
    byId('expiry-row').hidden = card.status !== 'pending';
    const ms = remainingMs();
    if (ms > 0) {
      byId('request-expiry').textContent = formatCountdown(ms);
    } else {
      byId('request-expiry').textContent = 'Checking deadline with GRAI…';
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
    if (typeof listEl.replaceChildren === 'function') listEl.replaceChildren();
    else listEl.textContent = '';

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

  const accept = (rawResult, expectedHandle) => {
    const next = readApprovalCard(rawResult);
    if (expectedHandle && next.handle !== expectedHandle) {
      throw new Error('GRAI returned a different request. Refresh to verify.');
    }
    if (card?.handle === next.handle) {
      if (Date.parse(next.serverTime) < Date.parse(card.serverTime)) return;
      if (!isLive(card.status) && isLive(next.status)) return;
      if (card.status === 'running' && next.status === 'pending') return;
    } else {
      generation++;
      operation = null;
      expiredRefresh = false;
      commentInput.value = '';
      showCommentError('');
      setArgumentsExpanded(true);
    }

    card = next;
    receivedAt = win.performance.now();
    const isChangeRequest = card.requestKind === 'change_request';
    const [label, description, tone] = STATES[card.status];

    byId('card-title').textContent = isChangeRequest ? 'Approve change request' : 'Approve tool action';
    const kindBadge = byId('request-kind-badge');
    kindBadge.hidden = !isChangeRequest;
    if (isChangeRequest) {
      kindBadge.textContent = CHANGE_TYPE_LABELS[card.changeType] ?? 'Change request';
    }
    byId('status-description').textContent = description;
    byId('status-badge').textContent = label;
    byId('status-badge').className = `gw-badge gw-badge--${tone}`;

    const changeTypeRow = byId('change-type-row');
    changeTypeRow.hidden = !isChangeRequest || !card.changeType;
    if (!changeTypeRow.hidden) {
      byId('request-change-type').textContent = CHANGE_TYPE_LABELS[card.changeType] ?? card.changeType;
    }
    byId('tool-key-label').textContent = isChangeRequest ? 'Operation' : 'Tool';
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
    const warnMsg = inspectionWarning(hiddenCount, confusableCount);
    byId('inspection-warning').hidden = !warnMsg;
    byId('inspection-warning-text').textContent = warnMsg;

    byId('request-truncated').hidden = !card.request.truncated;
    renderChanges(card);

    const reqLabel = byId('comment-requirement-label');
    reqLabel.textContent = card.commentRequired ? 'Required' : 'Optional';
    reqLabel.className = card.commentRequired ? 'gw-field__required' : 'gw-field__optional';

    byId('request-content').hidden = false;
    showError(transport.hasServerTools() ? '' : 'This host cannot run card actions. Open the GRAI loopback page to decide.');
    clearTimers();
    if (isLive(card.status) && !doc.hidden) clockTimer = win.setInterval(updateClock, 1000);
    updateClock();
    schedulePoll();
  };

  async function perform(action, buttonId) {
    if (!transport.hasServerTools() || !card || operation || destroyed) return;
    if (action === 'approve' && (!card.canApprove || card.status !== 'pending' || expiredLocally())) return;
    if (action === 'decline' && (!card.canDecline || card.status !== 'pending' || expiredLocally())) return;

    const comment = commentInput.value.trim();
    if (action === 'approve' && card.commentRequired && !comment) {
      showCommentError('A reviewer comment is required before approving this request.');
      return;
    }
    showCommentError('');

    const own = { generation, handle: card.handle, button: buttonId };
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
          response = await transport.requestHttp('POST', `/api/approvals/${encodeURIComponent(own.handle)}/decide`, payload);
        }
      } else {
        const args = { handle: own.handle, action };
        if (action === 'approve' && card.digest) args.digest = card.digest;
        if (action !== 'status' && comment) args.comment = comment;
        response = await transport.callTool('approval_card_action', args);
        if (response?.isError === true) {
          throw new Error('GRAI could not complete this action. Refresh and try again.');
        }
      }
      if (destroyed || generation !== own.generation || operation !== own) return;
      accept(response, own.handle);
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
    byId('status-description').textContent = statusText;
    byId('status-badge').textContent = 'Unavailable';
    byId('status-badge').className = 'gw-badge gw-badge--neutral';
    showError(errText);
    updateButtons();
  };

  const transport = createTransport(win, {
    ...options,
    appInfo: { name: 'GRAI approval', version: '1.0.0' },
    displayModes: ['inline'],
    onReady({ serverTools }) {
      byId('status-description').textContent = 'Waiting for request details…';
      byId('status-badge').textContent = 'Loading';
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
      invocationHandle = typeof params?.arguments?.handle === 'string' ? params.arguments.handle : undefined;
      clearTimers();
      byId('request-content').hidden = true;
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

  refreshBtn.addEventListener('click', onRefresh);
  declineBtn.addEventListener('click', onDecline);
  approveBtn.addEventListener('click', onApprove);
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
    updateButtons();
  }

  return { destroy, transport };
}

if (typeof window !== 'undefined' && window.document?.getElementById?.('approval-card')) {
  mountApprovalCard(window);
}
