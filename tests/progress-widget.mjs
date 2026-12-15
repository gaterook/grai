// Exercise the embedded application without a browser, a live project or a server.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {test} from 'node:test';
import vm from 'node:vm';

const html = readFileSync(new URL('../src/progress.html', import.meta.url), 'utf8');
const script = new vm.Script(html.match(/<script>([\s\S]+?)<\/script>/)[1]);
const checkout = 'abc123de'.repeat(4);
const origin = 'https://host.invalid';
const interval = 12_000;
const snapshot = (completed, changes = {}) => ({
  indexed: true, project_id: checkout, files: 4, skipped: 0,
  enrichment: {eligible: 10, completed, pending: 10 - completed, links: completed},
  ...changes
});

function widget(capabilities = {serverTools: {}}) {
  let now = 0, serial = 0, intersect;
  const timers = new Map(), listeners = {}, messages = [], calls = [];
  const elements = Object.fromEntries([...html.matchAll(/<[^>]*\bid="(\w+)"[^>]*>/g)].map(([tag, id]) => [id, {
    hidden: /\shidden(?=[\s=>])/.test(tag),
    classList: {toggle() {}}, removeAttribute() {}, setAttribute() {},
    replaceChildren(n, suffix) { this.textContent = n + suffix.textContent; }
  }]));
  const listen = (event, fn) => { listeners[event] = fn; };
  const document = {hidden: false, body: {}, addEventListener: listen,
    getElementById: id => elements[id], createElement: () => ({})};
  const parent = {postMessage(message, receiver) {
    messages.push(message);
    if (message.method === 'tools/call') {
      assert.equal(receiver, origin);
      assert.deepEqual(structuredClone(message.params), {name:'index_status', arguments:{project_id:checkout}});
      calls.push(message.id);
    }
  }};
  const send = (message, from = origin, source = parent) =>
    listeners.message({source, origin: from, data: {jsonrpc:'2.0', ...message}});
  function tick(ms) {
    const end = now + ms;
    for (;;) {
      const next = [...timers.values()].sort((a,b) => a.when - b.when)[0];
      if (!next || next.when > end) break;
      now = next.when;
      timers.delete(next.id);
      next.fn();
    }
    now = end;
  }
  class Observer { observe() {} disconnect() {} }
  script.runInNewContext({
    window: {parent, addEventListener:listen}, parent, document,
    ResizeObserver:Observer,
    IntersectionObserver:class extends Observer { constructor(fn) { super(); intersect = fn; } },
    Date:class extends Date { static now() { return now; } },
    setTimeout(fn, ms) {
      const id = ++serial;
      timers.set(id, {id, when:now + ms, fn});
      return id;
    },
    clearTimeout:id => timers.delete(id)
  });
  assert.equal(messages[0].method, 'ui/initialize');
  send({id:1, result:{protocolVersion:'2026-01-26', hostCapabilities:capabilities}});
  assert.equal(messages[1].method, 'ui/notifications/initialized');
  const visible = isIntersecting => intersect([{isIntersecting}]);
  visible(true);
  return {
    tick, timers, calls, messages, send, elements, visible, listeners,
    hide(value) { document.hidden = value; listeners.visibilitychange(); },
    start() { send({method:'ui/notifications/tool-input', params:{arguments:{path:'/example', confirm:true}}}); },
    update(data) { send({method:'ui/notifications/tool-result', params:{structuredContent:data}}); },
    reply(data, id = calls.at(-1)) { send({id, result:{structuredContent:data}}); }
  };
}

function expectSpinner(app, active = null) {
  assert.equal(app.elements.codeSpinner.hidden, active !== 'code', 'Code analysis spinner visibility');
  assert.equal(app.elements.aiSpinner.hidden, active !== 'ai', 'AI descriptions spinner visibility');
}

test('analysis spinner ends with the result, cancellation, error or checkout selection', () => {
  for (const end of [
    app => app.update(snapshot(0, {watching:true})),
    app => app.update({selection_required:true, indexed:false}),
    app => app.send({method:'ui/notifications/tool-cancelled'}),
    app => app.send({method:'ui/notifications/tool-result', params:{isError:true}}),
    app => app.send({method:'ui/resource-teardown', id:44})
  ]) {
    const app = widget();
    expectSpinner(app);
    app.start();
    expectSpinner(app, 'code');
    end(app);
    expectSpinner(app);
  }
});

test('only healthy, live description activity enables the AI spinner', () => {
  for (const changes of [
    {watching:true}, {batch:true, accepted:1},
    ...[{indexed:false}, {policy_changed:true}, {watch_error:true}, {failed:true},
        {error:'Interrupted'}, {stale:true}].map(flag => ({...flag, ai_active_ms:90_000})),
    ...[0, -1, 5.5, '5000', 90_001].map(ai_active_ms => ({ai_active_ms}))
  ]) {
    const app = widget();
    app.update(snapshot(2, {ai_active_ms:90_000}));
    expectSpinner(app, 'ai');
    app.update(snapshot(3, changes));
    expectSpinner(app);
  }
  const app = widget();
  app.update(snapshot(9, {ai_active_ms:60_000}));
  expectSpinner(app, 'ai');
  app.tick(interval);
  app.reply(snapshot(10, {ai_active_ms:48_000}));
  expectSpinner(app);
  assert.equal(app.timers.size, 0);
});

test('a new analysis replaces AI activity and ignores the previous status request', () => {
  const app = widget();
  app.update(snapshot(3, {ai_active_ms:20_000}));
  app.tick(interval);
  expectSpinner(app, 'ai');
  app.start();
  expectSpinner(app, 'code');
  app.reply(snapshot(4, {ai_active_ms:20_000}));
  app.tick(9_000);
  expectSpinner(app, 'code');
  app.update(snapshot(4));
  expectSpinner(app);
});

test('a renewed AI deadline replaces the prior one and expires even without another reply', () => {
  const app = widget();
  app.update(snapshot(2));
  app.tick(interval);
  app.reply(snapshot(2, {ai_active_ms:15_000}));
  expectSpinner(app, 'ai');
  app.tick(interval);
  app.reply(snapshot(2, {ai_active_ms:16_000}));
  app.tick(15_999);
  expectSpinner(app, 'ai');
  app.tick(1);
  expectSpinner(app);
  assert.equal(app.elements.saved.textContent, '2 of 10 saved');
});

test('poll only while pending, serialize automatic and manual refreshes', () => {
  const app = widget();
  app.update(snapshot(1));
  expectSpinner(app);
  assert.equal(app.elements.refresh.hidden, false);
  app.tick(interval - 1);
  assert.equal(app.calls.length, 0);
  app.tick(1);
  assert.equal(app.calls.length, 1);
  assert.equal(app.elements.refresh.disabled, true);
  expectSpinner(app);
  app.elements.refresh.onclick();
  app.tick(interval * 2);
  assert.equal(app.calls.length, 1);
  app.reply(snapshot(6));
  assert.equal(app.elements.saved.textContent, '6 of 10 saved');
  assert.equal(app.elements.refresh.disabled, false);
  app.elements.refresh.onclick();
  assert.equal(app.calls.length, 2);
  expectSpinner(app);
  app.reply(snapshot(10));
  app.tick(60_000);
  assert.equal(app.calls.length, 2);
  assert.equal(app.elements.message.textContent, 'Queue complete');
});

test('unsupported hosts, fixed roots, stale indexes and checkout prompts never poll', () => {
  for (const [app, data] of [
    [widget({}), snapshot(1)], [widget(), snapshot(1, {project_id:undefined})],
    [widget(), snapshot(1, {stale:true})], [widget(), snapshot(1, {watch_error:true})],
    [widget(), {selection_required:true, indexed:false}]
  ]) {
    app.update(data);
    app.tick(60_000);
    assert.equal(app.calls.length, 0);
    if (data.selection_required) {
      assert.equal(app.elements.state.textContent, 'Choose checkout in chat');
      assert.equal(app.elements.refresh.hidden, true);
    }
  }
});

test('pause in hidden tabs and offscreen frames, resume on visibility', () => {
  const app = widget();
  app.update(snapshot(2));
  app.hide(true);
  app.tick(60_000);
  app.visible(false);
  app.hide(false);
  app.tick(60_000);
  assert.equal(app.calls.length, 0);
  app.visible(true);
  app.tick(interval);
  assert.equal(app.calls.length, 1);
  app.hide(true);
  app.reply(snapshot(3));
  app.tick(60_000);
  assert.equal(app.calls.length, 1);
  app.hide(false);
  app.tick(interval);
  assert.equal(app.calls.length, 2);
});

test('ignore forged replies and obsolete reads, stop on mismatched project', () => {
  const app = widget();
  app.update(snapshot(1));
  app.tick(interval);
  const id = app.calls[0];
  const forged = {id, result:{structuredContent:snapshot(10)}};
  app.send(forged, 'https://other.invalid');
  app.send(forged, origin, {});
  app.reply(snapshot(10), id + 1);
  assert.equal(app.elements.ratio.textContent, '10%');
  app.update(snapshot(7));
  app.reply(snapshot(2), id);
  assert.equal(app.elements.ratio.textContent, '70%');
  app.tick(interval);
  app.reply(snapshot(2), id);
  assert.equal(app.elements.ratio.textContent, '70%');
  app.reply(snapshot(8, {project_id:'0'.repeat(32), ai_active_ms:90_000}));
  assert.equal(app.elements.state.textContent, 'Stopped');
  expectSpinner(app);
  assert.equal(app.elements.ratio.textContent, '70%');
  assert.equal(app.timers.size, 0);
});

test('teardown, cancellation, timeout, page exit and RPC errors stop all reads', () => {
  for (const end of [
    app => { app.send({id:44, method:'ui/resource-teardown'}); assert.equal(app.messages.at(-1).id, 44); },
    app => app.send({method:'ui/notifications/tool-cancelled'}),
    app => app.tick(45_000),
    app => app.listeners.pagehide(),
    app => app.send({id:app.calls[0], error:{code:-32000, message:'Disconnected'}})
  ]) {
    const app = widget();
    app.update(snapshot(2, {ai_active_ms:90_000}));
    app.tick(interval);
    expectSpinner(app, 'ai');
    end(app);
    expectSpinner(app);
    app.reply(snapshot(10));
    app.hide(false);
    app.tick(60_000);
    assert.equal(app.calls.length, 1);
    assert.equal(app.timers.size, 0);
    assert.equal(app.elements.ratio.textContent, '20%');
    assert.equal(app.elements.refresh.hidden, true);
  }
});

test('30 idle minutes pause polling even with successful replies, manual refresh resumes', () => {
  const app = widget();
  app.update(snapshot(1));
  for (let n = 0; n < 149; ++n) {
    app.tick(interval);
    app.reply(snapshot(1));
  }
  assert.equal(app.calls.length, 149);
  app.tick(60_000);
  assert.equal(app.calls.length, 149);
  assert.match(app.elements.message.textContent, /paused/);
  app.elements.refresh.onclick();
  app.reply(snapshot(3));
  app.tick(interval);
  assert.equal(app.calls.length, 151);
});

test('opted-out declarations show apart from pending work and never block completion', () => {
  const app = widget();
  const counts = (completed, pending, opted_out) =>
    snapshot(completed, {enrichment: {eligible: completed + pending, completed, pending, opted_out, links: 2}});
  app.update(counts(4, 4, 3));
  assert.equal(app.elements.notes.textContent, '4 pending · 3 opted out · 2 call explanations');
  assert.equal(app.elements.ratio.textContent, '50%');
  assert.equal(app.elements.saved.textContent, '4 of 8 saved');
  app.update(counts(8, 0, 3));
  assert.equal(app.elements.notes.textContent, '0 pending · 3 opted out · 2 call explanations');
  assert.equal(app.elements.ratio.textContent, '100%');
  assert.equal(app.elements.message.textContent, 'Queue complete');
  app.update(counts(8, 0, 0));
  assert.equal(app.elements.notes.textContent, '0 pending · 2 call explanations');
});
