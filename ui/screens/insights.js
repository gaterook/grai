// The daemon supplies calendar dates. Never reinterpret midnight in the browser's time zone.
export function renderInsights(doc, data) {
  const state = doc.getElementById('insights-state');
  const stats = doc.getElementById('insights-stats');
  const charts = doc.getElementById('insights-charts');

  function add(parent, tag, className, text) {
    const node = doc.createElement(tag);
    node.className = className;
    if (text != null) node.textContent = text;
    return parent.appendChild(node);
  }
  function position(node, fraction) {
    node.style?.setProperty('--v', String(fraction));
    return node;
  }
  for (const section of [stats, charts, state]) section.replaceChildren();
  stats.hidden = charts.hidden = true;
  state.hidden = false;

  const days = data?.days;
  const keys = ['calls', 'allowed', 'denied', 'rejected', 'failed', 'expired', 'pending',
    'requestBytes', 'resultBytes', 'requestSamples', 'resultSamples'];
  if (!Array.isArray(days) || days.length !== 30 || days.some(day =>
    !day || !Number.isFinite(Date.parse(day.date)) || keys.some(key => !Number.isSafeInteger(day[key]) || day[key] < 0))) {
    state.className = 'gw-alert gw-alert--warning gw-alert--compact';
    state.textContent = 'Activity totals are unavailable. Refresh the console to try again.';
    return;
  }
  const total = {};
  for (const key of keys) total[key] = days.reduce((sum, day) => sum + day[key], 0);
  if (!total.calls) {
    state.className = 'gw-card gw-empty gw-empty--compact';
    add(state, 'span', 'gw-empty__title', 'No tool calls in the last 30 days');
    add(state, 'span', 'gw-empty__text', 'When an AI app uses a service through GRAI, its calls and traffic will appear here.');
    return;
  }
  state.hidden = true;
  stats.hidden = charts.hidden = false;

  const calendar = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
  const date = day => day === days.at(-1) ? 'Today' : calendar.format(new Date(day.date));
  const count = n => n.toLocaleString('en-US');
  const calls = n => count(n) + (n === 1 ? ' call' : ' calls');
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  function unitOf(n) {
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { i++; n /= 1024; }
    return i;
  }
  function bytes(n) {
    const i = unitOf(n);
    return (n / (1024 ** i)).toLocaleString('en-US', { maximumFractionDigits: 1 }) + ' ' + units[i];
  }
  // Older rows have no byte measurements. A missing size is distinct from an empty response.
  function traffic(row, key) {
    return row.calls && !row[key + 'Samples'] ? '—' : bytes(row[key + 'Bytes']);
  }
  function stat(label, value, meta) {
    const tile = add(stats, 'div', 'gw-stat');
    add(tile, 'dt', 'gw-stat__label', label);
    const [amount, unit] = value.split(' ');
    const figure = add(tile, 'dd', 'gw-stat__value', amount);
    if (unit) add(figure, 'span', 'gw-stat__unit', unit);
    add(tile, 'dd', 'gw-stat__meta', meta);
  }
  const active = days.filter(day => day.calls).length;
  const percent = Math.round(100 * total.denied / total.calls);
  stat('Calls', count(total.calls), total.calls < days.length
    ? 'On ' + active + ' of 30 days' : 'About ' + count(Math.round(total.calls / days.length)) + ' a day');
  stat('Denied by policy', count(total.denied), (percent === 0 && total.denied ? '<1' : percent) + '% of calls' +
    (total.rejected ? ' · ' + count(total.rejected) + ' declined' : ''));
  for (const [key, label, what] of [['request', 'Traffic in', 'Tool arguments'], ['result', 'Traffic out', 'Tool results']]) {
    const measured = total[key + 'Samples'];
    stat(label, traffic(total, key), measured ? what + ' · ' + calls(measured) + ' measured' : 'No sizes recorded');
  }

  function chart(title, summary, series, measure, isTraffic = false) {
    const card = add(charts, 'section', 'gw-card');
    const head = add(add(card, 'header', 'gw-card__header'), 'div', 'gw-card__heading');
    add(head, 'h3', 'gw-card__title', title);
    const description = add(head, 'p', 'gw-card__description', summary);
    const body = add(card, 'div', 'gw-card__body gw-stack');
    if (isTraffic && !total.resultSamples && !total.requestSamples) {
      add(body, 'p', 'gw-empty gw-empty--compact', 'No payload sizes were recorded for these calls.');
      return;
    }

    const root = add(body, 'div', 'gw-chart');
    root.setAttribute('role', 'group');
    root.setAttribute('aria-label', title + '. Use the left and right arrow keys to inspect each day.');
    const peak = Math.max(1, ...days.map(measure));
    const unit = isTraffic ? 1024 ** unitOf(peak) : 1;
    const magnitude = 10 ** Math.floor(Math.log10(peak / unit));
    const scale = [1, 2, 3, 4, 5, 6, 8, 10].find(n => n * magnitude * unit >= peak) * magnitude * unit;
    const divisions = [4, 3, 2, 1].find(n => scale % n === 0);
    const plot = add(root, 'div', 'gw-chart__plot');
    const format = isTraffic ? bytes : count;
    const labels = Array.from({ length: divisions }, (_, i) => format(scale * (i + 1) / divisions));
    root.style?.setProperty('--gw-chart-gutter', Math.max(...labels.map(label => label.length)) + 2 + 'ch');
    labels.forEach((label, i) => {
      const line = position(add(plot, 'span', 'gw-chart__gridline'), (i + 1) / divisions);
      line.setAttribute('aria-hidden', 'true');
      add(line, 'span', 'gw-chart__label', label);
    });

    const axis = add(root, 'div', 'gw-chart__axis');
    axis.setAttribute('aria-hidden', 'true');
    for (const v of [0, 0.25, 0.5, 0.75, 1]) {
      position(add(axis, 'span', 'gw-chart__label', date(days[Math.round(v * (days.length - 1))])), v);
    }
    const legend = add(body, 'ul', 'gw-legend');
    const display = (item, row) => isTraffic ? traffic(row, item.key) : count(item.value(row));
    const values = series.map(item => {
      const li = add(legend, 'li', 'gw-legend__item');
      add(li, 'span', 'gw-legend__swatch gw-legend__swatch--' + item.color);
      add(li, 'span', '', item.label);
      return add(li, 'span', 'gw-legend__value', display(item, total));
    });

    // One tab stop per histogram. Focus/hover previews a day, click or press Enter to keep it selected.
    let pinned = null;
    const details = day => date(day) + ' · ' + calls(day.calls);
    function preview(day) {
      const selected = pinned ?? day;
      description.textContent = selected ? details(selected) : summary;
      values.forEach((value, i) => { value.textContent = display(series[i], selected ?? total); });
    }
    function pin(day) {
      pinned = day;
      bars.forEach((bar, i) => bar.setAttribute('aria-pressed', String(days[i] === pinned)));
      preview(null);
    }
    const bars = days.map((day, i) => {
      const bar = add(plot, 'button', 'gw-chart__bar');
      bar.type = 'button';
      bar.tabIndex = i === days.length - 1 ? 0 : -1;
      bar.setAttribute('aria-pressed', 'false');
      const breakdown = series.map(item => {
        const value = display(item, day);
        return item.label + ' ' + (value === '—' ? 'unavailable' : value);
      });
      bar.setAttribute('aria-label', [details(day), ...breakdown].join('. '));
      if (!isTraffic && (day.denied || day.rejected || day.failed)) {
        bar.title = count(day.denied) + ' denied, ' + count(day.rejected) + ' declined, ' + count(day.failed) + ' failed';
        bar.setAttribute('aria-description', bar.title);
      }
      for (const item of series) {
        const n = item.value(day);
        if (n) position(add(bar, 'span', 'gw-chart__segment gw-chart__segment--' + item.color), n / scale);
      }
      bar.addEventListener('mouseenter', () => preview(day));
      bar.addEventListener('mouseleave', () => preview(null));
      bar.addEventListener('focus', () => {
        bars.forEach(other => { other.tabIndex = other === bar ? 0 : -1; });
        preview(day);
      });
      bar.addEventListener('blur', () => preview(null));
      bar.addEventListener('click', () => pin(pinned === day ? null : day));
      bar.addEventListener('keydown', event => {
        if (event.key === 'Escape') { pin(null); return; }
        const target = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: days.length - 1 }[event.key];
        if (target == null) return;
        event.preventDefault();
        if (!bars[target]) return;
        pin(null);
        bars[target].focus();
      });
      return bar;
    });
  }

  const peak = days.reduce((best, day) => day.calls > best.calls ? day : best);
  chart('Calls per day', 'Busiest day · ' + date(peak) + ' · ' + calls(peak.calls), [
    { color: 'success', label: 'Allowed or approved', value: d => d.allowed },
    { color: 'warning', label: 'Pending', value: d => d.pending },
    { color: 'danger', label: 'Denied, declined or failed', value: d => d.denied + d.rejected + d.failed },
    { color: 'neutral', label: 'Expired', value: d => d.expired },
  ].filter(item => item.color === 'success' || item.value(total)), day => day.calls);
  chart('Traffic per day', 'Recorded tool arguments and results', [
    { color: 'series-1', key: 'result', label: 'Out, to AI apps', value: d => d.resultBytes },
    { color: 'series-2', key: 'request', label: 'In, from AI apps', value: d => d.requestBytes },
  ], day => day.requestBytes + day.resultBytes, true);
}
