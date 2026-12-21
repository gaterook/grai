import assert from 'node:assert/strict';
import test from 'node:test';

import {
  activityBuckets, activityExport, activityMatches, activityOutcome, activityTime, activityTraces,
} from '../screens/activity-data.js';

test('time prefers precise epoch milliseconds and falls back to the timestamp', () => {
  const timestamp = '2026-12-21T13:20:15.135+02:00';
  assert.equal(activityTime({ createdAt: 0, timestamp }), 0);
  assert.equal(activityTime({ createdAt: '123' }), 123);
  for (const createdAt of [undefined, '', null, 'invalid']) {
    assert.equal(activityTime({ createdAt, timestamp }), Date.UTC(2026, 11, 21, 11, 20, 15, 135));
  }
  assert.ok(Number.isNaN(activityTime({})));
});

test('execution failures do not overwrite policy denials, rejections or expiry', () => {
  const errorKind = 'execution_error';
  for (const decision of ['allowed', 'approved', 'pending', 'denied', 'rejected', 'expired']) {
    assert.equal(activityOutcome({ decision }), decision);
  }
  assert.equal(activityOutcome({ decision: 'ALLOWED', errorKind }), 'error');
  assert.equal(activityOutcome({ decision: 'approved', outcome: 'failed' }), 'error');
  assert.equal(activityOutcome({ decision: ' blocked ', errorKind }), 'denied');
  assert.equal(activityOutcome({ outcome: 'rejected', errorKind }), 'rejected');
  assert.equal(activityOutcome({ decision: 'expired', errorKind }), 'expired');
  assert.equal(activityOutcome({ outcome: 'ok' }), 'allowed');
  assert.equal(activityOutcome({ kind: 'setup_change', outcome: 'allowed' }), 'unknown');
  assert.equal(activityOutcome({ outcome: 'something else' }), 'unknown');
});

const call = Object.freeze({
  kind: 'tool_call', client: 'Codex', connection: 'Local DB', connectionEnv: 'prod', tool: 'sql_query',
  ruleId: 'read-01', endpoint: 'default', traceId: 'abc-01', durationMs: 1500, decision: 'denied',
  summaryReason: 'Denied for "other users" on db:5432',
});

test('search combines quoted text, repeated fields, exclusions and unit-aware durations', () => {
  assert.ok(activityMatches(call, '   '));
  assert.ok(activityMatches(call, 'decision:denied tool:sql_* env:PROD client:codex connection:"local db"'));
  assert.ok(activityMatches(call, 'trace:ABC rule:read-01 endpoint:default duration:>1s'));
  assert.ok(activityMatches(call, 'tool:missing tool:s*l_*ry -env:dev "denied for" users'));
  assert.ok(activityMatches(call, 'db:5432 "for \\"other users\\""'));
  assert.ok(activityMatches(call, "connection:'local db' duration:<=1.5s"));
  assert.ok(!activityMatches(call, 'duration:<1500ms'));
  assert.ok(!activityMatches(call, 'tool:sql_* -client:codex'));
  assert.ok(!activityMatches(call, 'decision:allowed client:codex'));
  assert.ok(!activityMatches(call, 'local -"other users"'));
  assert.ok(!activityMatches(call, 'connection:local'));
  assert.ok(activityMatches({ kind: 'setup_change', event: 'rule-change', client: 'web' }, 'event:rule-* actor:web'));
  assert.ok(activityMatches({ decision: 'allowed', errorKind: 'timeout' }, 'decision:error'));
});

test('field search treats regex syntax as literal text and only * as a wildcard', () => {
  assert.ok(activityMatches({ tool: 'sql_(a)[1].+' }, 'tool:sql_(a)[1].+'));
  for (const query of ['tool:.*', 'tool:sql_(query|exec)', 'tool:[', 'tool:(a+)+$', 'constructor:foo']) {
    assert.equal(activityMatches(call, query), false, query);
  }
  assert.ok(!activityMatches({ tool: 'abc' }, 'tool:ab*bc'));
  assert.ok(!activityMatches({}, 'tool:*'));
});

test('traces retain row identity, prioritize trace then approval then call, and sort newest first', () => {
  const rows = Object.freeze([
    { createdAt: 1, traceId: 't1', approvalId: 'a' }, { createdAt: 3, approvalId: 'a', callId: 'c' },
    { createdAt: 6, traceId: 't1' }, { createdAt: 5, callId: 'c' }, { createdAt: 2, approvalId: 'a' },
    { createdAt: 4, callId: 'c' }, { createdAt: 9, traceId: 'single' }, {}, {},
  ].map(Object.freeze));
  const traces = activityTraces(rows);
  assert.deepEqual(traces, [[rows[2], rows[0]], [rows[3], rows[5]], [rows[1], rows[4]]]);
  assert.equal(traces[0][0], rows[2]);
});

test('buckets include the left edge, preserve empty intervals and count known call outcomes only', () => {
  const rows = ['allowed', 'approved', 'pending', 'expired', 'denied', 'error', 'rejected', 'unknown']
    .map((decision, i) => ({ decision, createdAt: i + 10 }));
  rows.push({ createdAt: 9, decision: 'allowed' }, { createdAt: 22, decision: 'denied' },
    { kind: 'setup_change', createdAt: 20, outcome: 'approved' }, { decision: 'pending' });
  assert.deepEqual(activityBuckets(rows, 10, 22, 3), [
    { start: 10, end: 14, allowed: 2, pending: 1, denied: 0, expired: 1, total: 4 },
    { start: 14, end: 18, allowed: 0, pending: 0, denied: 3, expired: 0, total: 3 },
    { start: 18, end: 22, allowed: 0, pending: 0, denied: 0, expired: 0, total: 0 },
  ]);
  assert.deepEqual(activityBuckets(rows, 0, 0, 1), []);
  assert.deepEqual(activityBuckets(rows, 0, 1, 0), []);
});

test('exports omit payloads, hashes, nested values and setup changes in decision and outcome', () => {
  const rows = [
    { id: 7, kind: 'tool_call', decision: 'allowed', errorKind: 'timeout', requestBytes: 0, resultBytes: null,
      summaryReason: 'private SQL', args: 'private args', detail: 'private result', hash: 'private hash',
      tool: { nested: 'private tool' } },
    { id: 8, kind: 'setup_change', event: 'change', decision: 'private', outcome: 'private',
      subject: 'private', changeFrom: 'private', changeTo: 'private', detailsJson: 'private' },
  ];
  assert.deepEqual(JSON.parse(activityExport(rows, 'json')), [
    { id: 7, kind: 'tool_call', decision: 'allowed', outcome: 'error', errorKind: 'timeout', requestBytes: 0 },
    { id: 8, kind: 'setup_change', event: 'change' },
  ]);
  assert.ok(!activityExport(rows, 'csv').includes('private'));
  assert.equal(activityExport([], 'json'), '[]');
  assert.equal(activityExport([], 'csv').split('\r\n').length, 1);
  assert.throws(() => activityExport([], 'xml'), RangeError);
});

test('CSV quotes delimiters and neutralizes spreadsheet formulas without modifying JSON', () => {
  const labels = ['=1+2', ' +1', '\uFEFF-2', '@SUM(1)', '\tcmd', '\r1', '\n1', '＝1', '＠cmd'];
  const rows = labels.map(client => ({ client, tool: 'x,"quoted"' }));
  const csv = activityExport(rows, 'csv');
  for (const label of labels) assert.ok(csv.includes("\"'" + label + '"'));
  assert.ok(csv.includes('"x,""quoted"""'));
  assert.deepEqual(JSON.parse(activityExport(rows, 'json')).map(row => row.client), labels);
});
