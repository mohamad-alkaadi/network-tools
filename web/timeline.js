import { el } from '/common.js';

const NS = 'http://www.w3.org/2000/svg';
const W = 1000;
const H = 36;

function svg(tag, attrs = {}, ...children) {
  const node = document.createElementNS(NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  node.append(...children);
  return node;
}

const stamp = (v) => new Date(v).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const ended = (o) => (o.end.startsWith('0001') ? null : o.end);

// events lists outages and spikes with exact times, newest first.
function events(t) {
  return [
    ...t.outages.map((o) => ({ kind: 'out', start: o.start, end: ended(o),
      text: `Outage, ${o.hop} (${o.target}): ${stamp(o.start)} to ${ended(o) ? stamp(o.end) : 'now (ongoing)'}` })),
    ...t.spikes.map((p) => ({ kind: 'spike', start: p.start, end: p.end,
      text: `Latency spike, ${p.hop}, peak ${p.peak_ms.toFixed(0)} ms: ${stamp(p.start)} to ${stamp(p.end)}` })),
  ].sort((a, b) => new Date(b.start) - new Date(a.start));
}

// timelineView draws the last 24 hours. Grey means nothing was monitoring.
export function timelineView(t) {
  if (!t || !(t.watched.length || t.outages.length || t.spikes.length)) return null;
  const from = Date.parse(t.from);
  const span = Date.parse(t.to) - from;
  const x = (v) => Math.min(W, Math.max(0, ((Date.parse(v) - from) / span) * W));
  const picked = el('p', { class: 'muted small', role: 'status' }, 'Tap a mark to see its time.');
  const rect = (cls, start, end, least, text) => {
    const width = Math.max(x(end) - x(start), least);
    const r = svg('rect', { class: cls, x: Math.min(x(start), W - width), y: 0, width, height: H });
    if (text) {
      r.append(svg('title', {}, text));
      r.addEventListener('click', () => { picked.textContent = text; });
    }
    return r;
  };
  const list = events(t);
  const bar = svg('svg', { class: 'timeline', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img',
    'aria-label': `Last 24 hours: ${t.outages.length} outages, ${t.spikes.length} latency spikes` },
  rect('tl-none', t.from, t.to, W),
  ...t.watched.map((p) => rect('tl-ok', p.start, p.end, 2, `Monitored ${stamp(p.start)} to ${stamp(p.end)}`)),
  ...[...list].reverse().sort((a, b) => (a.kind === 'out') - (b.kind === 'out'))
    .map((e) => rect(`tl-${e.kind}`, e.start, e.end || t.to, e.kind === 'out' ? 6 : 4, e.text)));
  const hour = (i) => new Date(from + (i * span) / 4).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const row = (e) => el('li', { class: e.kind === 'out' ? 'bad' : 'fair' }, e.text);
  return el('div', { class: 'timeline-wrap' },
    bar,
    el('div', { class: 'ticks muted small' }, [0, 2, 4].map((i) => el('span', {}, hour(i)))),
    el('p', { class: 'muted small' }, 'Green: stable. Amber: latency spike. Red: outage. Grey: not monitored.'),
    picked,
    list.length ? el('ul', { class: 'small' }, list.slice(0, 5).map(row)) : el('p', { class: 'small' }, 'No outages or spikes while monitoring.'),
    list.length > 5 ? el('details', {}, el('summary', {}, `${list.length - 5} more`), el('ul', { class: 'small' }, list.slice(5).map(row))) : null);
}
