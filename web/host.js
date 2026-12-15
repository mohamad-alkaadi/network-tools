// The "My Laptop Security & App Traffic" card: a live list of programs, their
// ports and connections, and the drawer that explains each one.
import { $, el } from '/common.js';

const LEVELS = { suspicious: ['SUSPICIOUS', 'bad', 2], review: ['REVIEW', 'fair', 1], normal: ['NORMAL', 'good', 0] };
const FIRST = 25; // rows shown before "Show all"
const EVERY = 5000;

let rules = {};
let live = null; // the latest /api/host answer
let scanned = null; // what the last saved check found
let query = '';
let sort = 'verdict';
let all = false;
let paused = false;
let visible = false;
let timer = 0;
let loading = false;
let problem = '';

const report = () => (live && (!scanned || new Date(live.time) > new Date(scanned.time)) ? live : scanned);

const speed = (kbs, measured) => {
  if (!measured) return '-';
  return kbs >= 125 ? `${((kbs * 8) / 1000).toFixed(1)} Mbps` : `${kbs.toFixed(1)} KB/s`;
};

const pill = (level) => el('span', { class: `pill ${LEVELS[level][1]}` }, LEVELS[level][0]);

const LEVEL_METRIC = { suspicious: 'host.suspicious', review: 'host.review', normal: 'host.review' };

const chip = (text, level, label, fn) =>
  el('button', { class: `chip ${LEVELS[level][1]}`, 'data-metric-id': LEVEL_METRIC[level], 'aria-label': label, onclick: fn }, text);

const isPublic = (ip) => !/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|0\.|::1?$|f[cd]|fe[89ab])/i.test(ip);

const join = (host, port) => (host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`);

// --- drawer ---

// copy also works on paired phones, where the clipboard API is not offered.
async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const box = el('textarea', { class: 'offscreen', readonly: true });
    box.value = text;
    $('host-inspector').append(box);
    box.select();
    const ok = document.execCommand('copy');
    box.remove();
    if (!ok) return;
  }
  button.textContent = 'Copied';
  setTimeout(() => { button.textContent = 'Copy'; }, 1500);
}

function fact(label, value) {
  if (!value) return null;
  return el('div', { class: 'fact' },
    el('dt', {}, label),
    el('dd', {}, el('span', {}, value),
      el('button', { class: 'copy', 'aria-label': `Copy ${label}`, onclick: (e) => copy(String(value), e.currentTarget) }, 'Copy')));
}

const lookup = (label, url) => el('a', { class: 'button', href: url, target: '_blank', rel: 'noopener noreferrer' }, label);

const searchName = (name) => lookup('Search Process Name', `https://duckduckgo.com/?q=${encodeURIComponent(`"${name}" process`)}`);
const searchPort = (port) => lookup('Lookup Port Number', `https://www.speedguide.net/port.php?port=${Number(port)}`);
const searchIP = (ip) => lookup('Check IP Reputation', `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`);

function reasons(codes = []) {
  if (!codes.length) return [el('p', {}, 'No rule flagged this.')];
  return codes.map((c) => {
    const r = rules[c];
    if (!r) return null;
    return el('div', {}, el('h4', {}, r.label), el('p', {}, r.what), el('ol', {}, r.improve.map((s) => el('li', {}, s))));
  });
}

function drawer(title, level, facts, codes, links, extra = []) {
  const d = $('host-inspector');
  $('hi-title').textContent = title;
  $('hi-body').replaceChildren(...[pill(level), el('dl', { class: 'facts' }, facts), ...reasons(codes),
    el('div', { class: 'actions' }, links), links.length ? el('p', { class: 'muted small' }, 'Lookups open an outside website and send it only the name, address or port.') : null,
    ...extra].flat().filter(Boolean));
  if (!d.open) d.showModal();
  d.scrollTop = 0;
}

function showProcess(p) {
  const named = p.pid > 0;
  drawer(p.name, p.level, [
    fact('Program', named ? p.name : ''), fact('Process ID', named ? String(p.pid) : ''), fact('Location', p.path), fact('Run by', p.user),
    fact('Downloading', report()?.rates ? speed(p.down_kbs, true) : ''), fact('Uploading', report()?.rates ? speed(p.up_kbs, true) : ''),
  ], p.reasons, named ? [searchName(p.name)] : [], [
    p.self ? el('p', { class: 'muted' }, 'This is NetPulse itself.') : null,
    p.ports.length ? el('h4', {}, 'Listening ports') : null,
    el('div', { class: 'chips' }, p.ports.map((s) => portChip(p, s))),
    p.conns.length ? el('h4', {}, 'Talking to') : null,
    el('div', { class: 'chips' }, p.conns.map((s) => connChip(p, s))),
  ]);
}

function showPort(p, s) {
  drawer(`Port ${s.local_port} (${s.proto.toUpperCase()})`, s.level, [
    fact('Port', String(s.local_port)), fact('Listening address', s.local_ip),
    fact('Reachable from', s.exposed ? 'Other devices on the network' : /^(2(2[4-9]|3\d)\.|ff)/i.test(s.local_ip) ? 'A local multicast group' : 'This computer only'),
    fact('Program', p.name), fact('Location', p.path),
  ], s.reasons, [searchPort(s.local_port), p.pid > 0 ? searchName(p.name) : null].filter(Boolean));
}

function showConn(p, s) {
  drawer(s.remote_ip, s.level, [
    fact('Remote address', s.remote_ip), fact('Remote port', String(s.remote_port)), fact('Owner', s.owner && `${s.owner} (AS${s.asn})`),
    fact('DNS name', s.name), fact('Program', p.name), fact('Location', p.path),
  ], s.reasons, [isPublic(s.remote_ip) ? searchIP(s.remote_ip) : null, searchPort(s.remote_port), p.pid > 0 ? searchName(p.name) : null].filter(Boolean));
}

const portChip = (p, s) => chip(`${s.local_port}${s.proto === 'udp' ? '/udp' : ''}${s.exposed ? '' : ' (local)'}`, s.level,
  `Port ${s.local_port} of ${p.name}`, () => showPort(p, s));

const connChip = (p, s) => chip(s.name || s.owner || join(s.remote_ip, s.remote_port), s.level,
  `Connection from ${p.name} to ${s.remote_ip}`, () => showConn(p, s));

// --- list ---

const ORDER = {
  name: (a, b) => a.name.localeCompare(b.name),
  verdict: (a, b) => LEVELS[b.level][2] - LEVELS[a.level][2],
  down: (a, b) => b.down_kbs - a.down_kbs,
  up: (a, b) => b.up_kbs - a.up_kbs,
};

function haystack(p) {
  return [p.name, p.pid, p.path, p.user, p.level,
    ...p.ports.map((s) => `:${s.local_port} ${s.local_port}/${s.proto}`),
    ...p.conns.flatMap((s) => [join(s.remote_ip, s.remote_port), s.name, s.owner])].join(' ').toLowerCase();
}

function some(list, make, p) {
  const shown = list.slice(0, 4).map((s) => make(p, s));
  if (list.length > 4) shown.push(el('button', { class: 'chip', onclick: () => showProcess(p) }, `+${list.length - 4} more`));
  return shown.length ? shown : '-';
}

function draw() {
  const rows = $('host-rows');
  if (!rows) return;
  const h = report();
  const note = h && !scanned ? h.rate_note || '' : ''; // a saved check already shows it
  $('host-state').textContent = problem || (h ? `Updated ${new Date(h.time).toLocaleTimeString()}${paused ? ' (paused)' : ''}. ${note}` : 'Looking at this computer...');
  if (!h) { rows.replaceChildren(); return; }
  const found = h.processes.filter((p) => haystack(p).includes(query.toLowerCase())).sort(ORDER[sort]);
  const shown = all || query ? found : found.slice(0, FIRST);
  rows.replaceChildren(...shown.map((p) => el('tr', {},
    el('td', {}, el('button', { class: 'link', 'data-metric-id': LEVEL_METRIC[p.level], onclick: () => showProcess(p) }, p.name), p.pid ? el('span', { class: 'muted small' }, ` ${p.pid}`) : null),
    el('td', {}, el('button', { class: 'cell', 'data-metric-id': LEVEL_METRIC[p.level], 'aria-label': `Explain the verdict on ${p.name}`, onclick: () => showProcess(p) }, pill(p.level))),
    ...[['host.download', p.down_kbs], ['host.upload', p.up_kbs]].map(([id, kbs]) => el('td', { class: 'num' },
      el('button', { class: 'cell', 'data-metric-id': id, onclick: () => showProcess(p) }, speed(kbs, h.rates)))),
    el('td', {}, el('div', { class: 'chips' }, some(p.ports, portChip, p))),
    el('td', {}, el('div', { class: 'chips' }, some(p.conns, connChip, p))))));
  if (!found.length) rows.replaceChildren(el('tr', {}, el('td', { colspan: 6 }, query ? 'Nothing matches the search.' : 'No program is using the network.')));
  $('host-more').hidden = shown.length === found.length;
  $('host-more').textContent = `Show all ${found.length} programs`;
}

// --- live updates ---

async function refresh() {
  clearTimeout(timer);
  if (paused || !visible || document.hidden || loading) return;
  loading = true;
  try {
    const res = await fetch('/api/host');
    if (!res.ok) throw new Error((await res.text()).trim());
    live = await res.json();
    problem = '';
  } catch (err) {
    problem = `Live view failed: ${err.message}`;
  } finally {
    loading = false;
  }
  draw();
  timer = setTimeout(refresh, EVERY);
}

// The list only updates while it can be seen.
const watcher = new IntersectionObserver((entries) => {
  visible = entries.at(-1).isIntersecting;
  if (visible) refresh();
});
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });

// hostView builds the card body; section is the saved scan's, if there is one.
export function hostView(section, hostRules) {
  rules = hostRules || {};
  scanned = section?.host || null;
  const th = (label, key) => el('th', { scope: 'col' }, key
    ? el('button', { class: `link sort${sort === key ? ' on' : ''}`, onclick: (e) => {
      sort = key;
      for (const b of e.currentTarget.closest('tr').querySelectorAll('.sort')) b.classList.toggle('on', b === e.currentTarget);
      draw();
    } }, label)
    : label);
  const search = el('input', { id: 'host-search', type: 'search', placeholder: 'Search app, port or address', 'aria-label': 'Search programs, ports and addresses',
    oninput: (e) => { query = e.target.value; draw(); } });
  search.value = query;
  const table = el('table', { class: 'apps' },
    el('thead', {}, el('tr', {}, th('App', 'name'), th('Verdict', 'verdict'), th('Down', 'down'), th('Up', 'up'), th('Open ports'), th('Talking to'))),
    el('tbody', { id: 'host-rows' }));
  const nodes = [
    el('div', { class: 'actions' }, search,
      el('button', { onclick: (e) => {
        paused = !paused;
        e.currentTarget.textContent = paused ? 'Resume live view' : 'Pause live view';
        draw();
        refresh();
      } }, paused ? 'Resume live view' : 'Pause live view'),
      el('a', { class: 'button quiet', href: '/api/report/pdf?sections=host_security&redact=true', download: true }, 'PDF without usernames')),
    el('p', { id: 'host-state', class: 'muted small' }),
    el('div', { class: 'scroll' }, table),
    el('button', { id: 'host-more', class: 'quiet small', hidden: true, onclick: () => { all = true; draw(); } }),
  ];
  // The nodes are not in the page yet; fill and watch them once they are.
  queueMicrotask(() => {
    draw();
    watcher.disconnect();
    const body = $('host-rows');
    if (body) watcher.observe(body.closest('.card'));
  });
  return nodes;
}
