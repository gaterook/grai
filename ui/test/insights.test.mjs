import assert from 'node:assert/strict';
import test from 'node:test';

import { renderInsights } from '../screens/insights.js';

function fixture() {
  class Element extends EventTarget {
    children = [];
    style = { setProperty(key, value) { this[key] = value; } };
    attrs = new Map();
    textContent = '';
    setAttribute(name, value) { this.attrs.set(name, value); }
    appendChild(child) { this.children.push(child); return child; }
    replaceChildren() { this.children = []; this.textContent = ''; }
    focus() { this.dispatchEvent(new Event('focus')); }
    find(name) {
      return this.children.flatMap(node => [
        ...(node.className.split(' ').includes(name) ? [node] : []), ...node.find(name),
      ]);
    }
  }
  const stats = new Element(), state = new Element(), charts = new Element();
  const doc = {
    getElementById: id => ({ 'insights-state': state, 'insights-stats': stats, 'insights-charts': charts })[id],
    createElement: () => new Element(),
  };
  const days = Array.from({ length: 30 }, (_, i) => ({
    date: new Date(Date.UTC(2026, 10, 22 + i)).toISOString().slice(0, 10),
    calls: 0, allowed: 0, denied: 0, rejected: 0, pending: 0, expired: 0, failed: 0,
    requestBytes: 0, resultBytes: 0, requestSamples: 0, resultSamples: 0,
  }));
  return { stats, charts, state, days, render: (data = { days }) => renderInsights(doc, data) };
}

test('insights distinguish idle days, absent sizes, actual zero bytes and an unavailable report', () => {
  const { stats, charts, state, days, render } = fixture();
  render();
  assert.equal(stats.hidden, true);
  assert.equal(charts.hidden, true);
  assert.match(state.find('gw-empty__title')[0].textContent, /No tool calls/);
  Object.assign(days[0], { calls: 1, allowed: 1 });
  render();
  assert.equal(state.hidden, true);
  assert.deepEqual(stats.find('gw-stat__value').map(n => n.textContent), ['1', '0', '—', '—']);
  assert.equal(charts.find('gw-chart__bar').length, 30);
  days[0].resultSamples = 1;
  render();
  assert.equal(stats.find('gw-stat__value')[3].textContent, '0');
  assert.match(charts.find('gw-chart__bar')[30].attrs.get('aria-label'), /0 B.*unavailable/);
  render(null);
  assert.match(state.textContent, /unavailable/);
  assert.equal(state.hidden, false);
  assert.equal(charts.children.length + stats.children.length, 0);
});

test('insights group outcomes, stack measured traffic and support keyboard day selection', () => {
  const { stats, charts, days, render } = fixture();
  Object.assign(days[0], { calls: 4, allowed: 1, pending: 1, denied: 1, rejected: 1,
    requestSamples: 1, resultSamples: 1, requestBytes: 1024, resultBytes: 3072 });
  Object.assign(days[29], { calls: 2, failed: 1, expired: 1 });
  render();

  assert.deepEqual(stats.find('gw-stat__value').map(n => n.textContent), ['6', '1', '1', '3']);
  assert.deepEqual(stats.find('gw-stat__unit').map(n => n.textContent), ['KB', 'KB']);
  const bars = charts.find('gw-chart__bar');
  assert.equal(bars.length, 60);
  assert.deepEqual(bars[0].children.map(n => n.style['--v']), ['0.25', '0.25', '0.5']);
  assert.deepEqual(bars[30].children.map(n => n.style['--v']), ['0.75', '0.25']);
  assert.equal(bars.filter(n => n.tabIndex === 0).length, 2);
  const description = charts.find('gw-card__description')[0];
  const key = (node, key) => node.dispatchEvent(Object.assign(new Event('keydown'), { key }));
  key(bars[29], 'Home');
  assert.equal(bars[0].tabIndex, 0);
  assert.match(description.textContent, /Nov 22.*4 calls/);
  key(bars[0], 'ArrowRight');
  assert.equal(bars[1].tabIndex, 0);
  assert.match(description.textContent, /Nov 23.*0 calls/);
  bars[1].dispatchEvent(new Event('click'));
  bars[1].dispatchEvent(new Event('blur'));
  assert.equal(bars[1].attrs.get('aria-pressed'), 'true');
  assert.match(description.textContent, /Nov 23/);
  key(bars[1], 'Escape');
  assert.equal(bars[1].attrs.get('aria-pressed'), 'false');
  assert.match(description.textContent, /Busiest day/);
});
