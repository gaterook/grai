// Activity works on the current audit summaries only. No filter needs a detail request.
export function activityTime(row) {
  const raw = row.createdAt;
  const ms = typeof raw === 'string' && raw.trim() ? Number(raw) : raw;
  return Number.isFinite(ms) ? ms : Date.parse(row.timestamp);
}

export function activityOutcome(row) {
  // Setup rows use outcome for the new setting, which may be arbitrary text.
  if (row.kind === 'setup_change') return 'unknown';
  const decision = String(row.decision || '').trim().toLowerCase();
  const outcome = String(row.outcome || '').trim().toLowerCase();
  for (const value of [decision, outcome]) {
    if (value === 'denied' || value === 'blocked') return 'denied';
    if (['rejected', 'declined', 'cancelled', 'canceled'].includes(value)) return 'rejected';
    if (value === 'expired') return 'expired';
  }
  // A call may have passed policy and then failed during execution.
  if (row.errorKind || row.outcomeUnknown || ['error', 'failed'].includes(outcome)) return 'error';
  switch (decision || outcome || row.phase) {
    case 'error': case 'failed': return 'error';
    case 'allowed': case 'ok': case 'completed': return 'allowed';
    case 'approved': return 'approved';
    case 'pending': return 'pending';
    default: return 'unknown';
  }
}

function activityTraceID(row) {
  return row.traceId || row.approvalId || row.callId || '';
}

function activityWords(query) {
  const words = [];
  let word = '', quote = '';
  for (let i = 0; i < query.length; i++) {
    const ch = query[i];
    if (quote) {
      if (ch === quote) quote = '';
      else if (ch === '\\' && [quote, '\\'].includes(query[i + 1])) word += query[++i];
      else word += ch;
    } else if ((ch === '"' || ch === "'") && (!word || word === '-' || word.endsWith(':'))) {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (word) words.push(word);
      word = '';
    } else word += ch;
  }
  if (word) words.push(word);
  return words;
}

// Only * is special. Never turn a search string into a regular expression.
function activityGlob(text, pattern) {
  if (!text) return false;
  if (!pattern.includes('*')) return text === pattern;
  const parts = pattern.split('*');
  const first = parts.shift(), last = parts.pop();
  if (!text.startsWith(first) || !text.endsWith(last)) return false;
  let offset = first.length;
  for (const part of parts) {
    const at = text.indexOf(part, offset);
    if (at < 0) return false;
    offset = at + part.length;
  }
  return offset <= text.length - last.length;
}

function activityDuration(ms, filter) {
  if (!Number.isFinite(ms)) return false;
  const match = /^(<=|>=|<|>|=)?(\d+(?:\.\d+)?)(ms|s)?$/.exec(filter);
  if (!match) return false;
  const limit = Number(match[2]) * (match[3] === 's' ? 1000 : 1);
  switch (match[1]) {
    case '<': return ms < limit;
    case '<=': return ms <= limit;
    case '>': return ms > limit;
    case '>=': return ms >= limit;
    default: return ms === limit;
  }
}

export function activityMatches(row, query) {
  if (!query?.trim()) return true;
  const fields = {
    decision: activityOutcome(row), tool: row.tool, env: row.env || row.connectionEnv,
    client: row.client, connection: row.connection, rule: row.ruleId, endpoint: row.endpoint || row.endpointSlug,
    event: row.event, actor: row.actor || row.byActor || row.client, trace: activityTraceID(row),
    phase: row.phase, subject: row.subject, duration: row.durationMs,
  };
  let searchable;
  const matched = new Map();
  for (let word of activityWords(query.toLowerCase())) {
    const exclude = word.startsWith('-') && word.length > 1;
    if (exclude) word = word.slice(1);
    const colon = word.indexOf(':');
    const field = word.slice(0, colon);
    if (colon <= 0 || !Object.hasOwn(fields, field)) {
      searchable ??= [...Object.values(fields), row.connectionType, row.hash, row.summaryReason, row.detail,
        row.callId, row.approvalId, row.errorKind, row.changeFrom, row.changeTo, row.outcome, row.decision]
        .filter(value => value != null).map(value => String(value).toLowerCase());
      if (searchable.some(value => value.includes(word)) === exclude) return false;
      continue;
    }
    const pattern = word.slice(colon + 1);
    const value = String(fields[field] ?? '').toLowerCase();
    const hit = field === 'duration' ? activityDuration(row.durationMs, pattern)
      : activityGlob(value, field === 'trace' ? pattern + '*' : pattern);
    if (exclude && hit) return false;
    // Alternatives within a field, intersection across fields.
    if (!exclude) matched.set(field, matched.get(field) || hit);
  }
  return [...matched.values()].every(Boolean);
}

export function activityTraces(rows) {
  const groups = new Map();
  for (const row of rows) {
    const key = activityTraceID(row);
    if (!key) continue;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  const newest = (a, b) => (activityTime(b) || 0) - (activityTime(a) || 0) || b.id - a.id;
  const traces = [...groups.values()].filter(group => group.length > 1);
  for (const group of traces) group.sort(newest);
  return traces.sort((a, b) => newest(a[0], b[0]));
}

export function activityBuckets(rows, start, end, n) {
  if (!Number.isFinite(start) || !Number.isFinite(end) || start >= end || !Number.isSafeInteger(n) || n < 1) return [];
  const span = end - start;
  const bins = Array.from({ length: n }, (_, i) => ({
    start: start + span * i / n, end: start + span * (i + 1) / n,
    allowed: 0, pending: 0, denied: 0, expired: 0, total: 0,
  }));
  for (const row of rows) {
    const time = activityTime(row);
    if (!(time >= start && time < end)) continue;
    const bin = bins[Math.floor((time - start) * n / span)];
    switch (activityOutcome(row)) {
      case 'allowed': case 'approved': bin.allowed++; break;
      case 'pending': bin.pending++; break;
      case 'denied': case 'rejected': case 'error': bin.denied++; break;
      case 'expired': bin.expired++; break;
      default: continue;
    }
    bin.total++;
  }
  return bins;
}

// Summary text can quote SQL, results, diagnostic messages or changed settings.
// Export only specific metadata, even if the caller supplied expanded rows.
const ACTIVITY_COLUMNS = [
  'id', 'kind', 'timestamp', 'createdAt', 'traceId', 'callId', 'approvalId', 'phase', 'client',
  'endpoint', 'connection', 'connectionType', 'env', 'tool', 'event', 'actor', 'decision', 'outcome',
  'ruleId', 'errorKind', 'durationMs', 'requestBytes', 'resultBytes', 'notByGrai',
];

function activityCSVCell(value) {
  let text = String(value ?? '');
  // Quoting CSV alone does not stop spreadsheets from evaluating formulas.
  if (/^[\t\r\n]|^[\s\p{Cc}\p{Cf}]*[=+@\-＝＋＠－]/u.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}

export function activityExport(rows, format) {
  const summaries = rows.map(row => {
    const summary = {};
    for (const key of ACTIVITY_COLUMNS) {
      const value = row[key];
      if (typeof value === 'string' || typeof value === 'boolean' || Number.isFinite(value)) summary[key] = value;
    }
    if (row.kind === 'setup_change') {
      // The setup chain uses both of these slots for the raw change target.
      delete summary.decision;
      delete summary.outcome;
    } else summary.outcome = activityOutcome(row);
    return summary;
  });
  if (format === 'json') return JSON.stringify(summaries, null, 2);
  if (format !== 'csv') throw new RangeError('Choose CSV or JSON.');
  return [ACTIVITY_COLUMNS.join(','), ...summaries.map(row =>
    ACTIVITY_COLUMNS.map(key => activityCSVCell(row[key])).join(','))].join('\r\n');
}
