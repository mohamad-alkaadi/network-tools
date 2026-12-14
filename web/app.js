import { $, el, post, roomTest } from '/common.js';
import { hostView } from '/host.js';
import { timelineView } from '/timeline.js';

const SECTIONS = ['speed', 'multihop', 'wan', 'wifi', 'cable', 'devices', 'printers', 'call_dns', 'transit_interception', 'security', 'host_security', 'watchdog'];
const WORDS = { good: 'GOOD', fair: 'FAIR', bad: 'BAD', info: 'INFO' };
const VERDICTS = { HEALTHY: ['Healthy', 'good'], 'NEEDS ATTENTION': ['Needs Attention', 'fair'], 'PROBLEM FOUND': ['Problem Found', 'bad'] };
const MEDIUMS = { fiber: 'Fiber', coax: 'Coax Cable', dsl: 'DSL/Landline', wireless: '5G / Satellite' };

let bench = { metrics: {}, features: {} };
let state = {};
let running = false;
const open = new Set(); // details the user expanded, kept across re-renders

const say = (text) => { $('status').textContent = text; };
const fail = (err) => say(err.message || String(err));

function metricButton(m, big = false) {
  return el('button', { class: `${big ? 'stat' : 'metric'} ${m.status}`, 'data-metric-id': m.id, onclick: () => inspect(m) },
    el('span', { class: 'name' }, m.label || m.id),
    el('span', { class: 'value' }, m.display),
    big ? null : el('span', { class: `pill ${m.status}` }, WORDS[m.status] || ''));
}

function inspect(m) {
  const def = bench.metrics[m.id];
  $('i-title').textContent = m.label || m.id;
  $('i-pill').textContent = WORDS[m.status] || 'INFO';
  $('i-pill').className = `pill ${m.status}`;
  $('i-value').textContent = m.display;
  $('i-normal').textContent = m.normal || 'No fixed target';
  $('i-what').textContent = def ? def.what : 'Context for your report; it is not graded.';
  $('i-why').textContent = def ? def.why : '';
  $('i-fix-title').textContent = def ? def.fix_title : '';
  $('i-fix').replaceChildren(...(def ? def.improve.map((s) => el('li', {}, s)) : []));
  $('inspector').showModal();
}

function help(key) {
  const f = bench.features[key];
  $('h-title').textContent = f.title;
  $('h-what').textContent = f.what;
  $('h-why').textContent = f.why;
  $('h-improve').textContent = f.improve;
  $('help').showModal();
}

function table(t, id) {
  const body = el('table', {},
    el('thead', {}, el('tr', {}, t.columns.map((c) => el('th', { scope: 'col' }, c)))),
    el('tbody', {}, t.rows.map((r) => el('tr', {}, r.map((c) => el('td', { class: c === 'UNSAFE' ? 'bad' : false }, c))))));
  const d = el('details', { open: open.has(id), ontoggle: () => (d.open ? open.add(id) : open.delete(id)) },
    el('summary', {}, `${t.title} (${t.rows.length})`), el('div', { class: 'scroll' }, body));
  return d;
}

function action(label, fn, cls = '') {
  const b = el('button', { class: cls, onclick: async () => {
    b.disabled = true;
    try { await fn(); } catch (err) { fail(err); alert(err.message); } finally { b.disabled = false; }
  } }, label);
  return b;
}

const results = {}; // latest one-off results shown inside cards

const extras = {
  wifi: () => {
    const name = el('input', { id: 'room-name', maxlength: 40, placeholder: 'Room name, e.g. Office', 'aria-label': 'Room name' });
    const rows = state.rooms.map((r) => el('tr', {}, [r.room, r.rssi ? `${r.rssi.toFixed(0)} dBm` : '-', `${r.ping_ms.toFixed(0)} ms`,
      `${r.loss_pct.toFixed(0)}%`, r.down_mbps ? `${r.down_mbps.toFixed(0)} Mbps` : '-'].map((c) => el('td', {}, c))));
    return [
      el('div', { class: 'actions' }, name, action('Test This Room', async () => {
        if (!name.value.trim()) { name.focus(); return; }
        say(`Testing ${name.value}...`);
        await roomTest(name.value.trim(), state.loopback);
        say('Room saved.');
      })),
      rows.length ? el('div', { class: 'scroll' }, el('table', {},
        el('thead', {}, el('tr', {}, ['Room', 'Signal', 'Ping', 'Loss', 'Speed'].map((c) => el('th', { scope: 'col' }, c)))),
        el('tbody', {}, rows))) : null,
      rows.length ? action('Clear rooms', async () => { await post('/api/rooms/clear'); await load(); }, 'quiet') : null,
    ];
  },
  cable: () => {
    const p = state.peer;
    const pin = el('input', { id: 'peer-pin', inputmode: 'numeric', maxlength: 4, autocomplete: 'off', placeholder: 'PIN from the other laptop', 'aria-label': 'PIN shown on the listening laptop' });
    return [
      el('p', { class: 'muted' }, 'Plug the second laptop into the far wall port, run NetPulse on it and press Listen. Then type the PIN it shows here and test.'),
      el('div', { class: 'actions' },
        action(state.listening ? 'Stop listening' : 'Listen as Wall Receiver', async () => { await post('/api/lan/listen', { on: !state.listening }); await load(); }),
        state.listening ? null : pin,
        state.listening ? null : action('Test Wall Port', async () => {
          if (!/^\d{4}$/.test(pin.value)) { pin.focus(); return; }
          say('Looking for the other laptop (about 15 seconds)...');
          await post('/api/lan/test', { pin: pin.value });
          say('Wall port test finished.');
          await load();
        })),
      state.listening ? el('p', {}, 'Listening. Type this PIN on the other laptop: ', el('strong', { class: 'pin' }, state.listen_pin)) : null,
      state.listening ? el('p', { class: 'muted small' }, 'It stops by itself after 10 minutes.') : null,
      state.listen_locked ? el('p', { class: 'bad' }, 'Listening stopped after too many wrong PINs. Press Listen for a new one.') : null,
      p && p.error ? el('p', { class: 'bad' }, p.error) : null,
    ];
  },
  devices: () => [
    el('div', { class: 'actions' },
      action('Find bandwidth hog', async () => { say('Measuring traffic for 6 seconds...'); results.hog = (await post('/api/hog')).Verdict; say(''); render(); }),
      el('a', { class: 'button', href: '/speed' }, 'Test this device'),
      state.pair_url ? action('Speed link for others', () => showPair('speed'), 'quiet') : null),
    results.hog ? el('p', {}, results.hog) : null,
    state.speeds.length ? el('div', { class: 'scroll' }, el('table', {},
      el('thead', {}, el('tr', {}, ['Device', 'IP', 'Wi-Fi/LAN down', 'up', 'Internet down', 'up'].map((c) => el('th', { scope: 'col' }, c)))),
      el('tbody', {}, state.speeds.map((d) => el('tr', {}, [d.name || '-', d.ip, ...[d.lan_down, d.lan_up, d.net_down, d.net_up]
        .map((v) => (v ? `${v.toFixed(0)} Mbps` : '-'))].map((c) => el('td', {}, c))))))) : null,
  ],
  host_security: (sec) => hostView(sec, bench.host_rules),
  watchdog: () => [
    el('div', { class: 'actions' }, action(state.watchdog ? 'Stop watchdog' : 'Start watchdog', async () => {
      await post('/api/watchdog', { on: !state.watchdog });
      await load();
    })),
    state.watchdog ? el('p', {}, 'Watching every 30 seconds. Keep NetPulse running.') : null,
    timelineView(state.timeline),
  ],
};

function card(key) {
  const sec = state.scan?.sections.find((s) => s.key === key);
  const f = bench.features[key];
  const host = key === 'host_security'; // it has its own searchable list
  return el('section', { class: host ? 'card wide' : 'card', id: `card-${key}` },
    el('div', { class: 'card-head' },
      el('span', { class: `dot ${sec?.status || 'info'}`, title: WORDS[sec?.status] || 'Not run' }),
      el('h3', {}, f.title),
      el('button', { class: 'icon', 'aria-label': 'Explain this feature', onclick: () => help(key) }, '?'),
      el('a', { class: 'icon', 'aria-label': `Download ${f.title} PDF`, href: `/api/report/pdf?sections=${key}`, download: true }, 'PDF')),
    sec ? el('div', { class: 'metrics' }, sec.metrics.map((m) => metricButton(m))) : el('p', { class: 'muted' }, 'Not checked yet.'),
    (sec?.notes || []).map((n) => el('p', { class: host ? 'muted small' : false }, n)),
    (sec?.skipped || []).map((n) => el('p', { class: 'muted small' }, `Not checked: ${n}`)),
    extras[key]?.(sec),
    (host || key === 'watchdog' ? [] : sec?.tables || []).filter((t) => t.rows?.length).map((t) => table(t, `${key}/${t.title}`)),
    el('button', { class: 'quiet small', disabled: running, onclick: () => run([key]) }, 'Check again'));
}

function render() {
  // Keep what was typed, and the cursor, across rebuilds.
  const typed = ['room-name', 'peer-pin', 'host-search'].map((id) => [id, $(id)?.value, document.activeElement?.id === id]);
  const scan = state.scan;
  const [word, cls] = VERDICTS[scan?.verdict] || ['Not checked yet', 'info'];
  $('verdict').textContent = word;
  $('verdict').className = cls;
  $('badge').hidden = !scan?.env.medium;
  $('badge').textContent = MEDIUMS[scan?.env.medium] || '';
  $('when').textContent = scan ? `Last check ${new Date(scan.time).toLocaleString()}${scan.env.isp ? ` · ${scan.env.isp}` : ''}` : 'Run a full check to see how your network is doing. It takes about a minute.';
  const speed = scan?.sections.find((s) => s.key === 'speed');
  $('big').replaceChildren(...['speed.download', 'speed.upload', 'speed.idle_ping']
    .map((id) => speed?.metrics.find((m) => m.id === id)).filter(Boolean).map((m) => metricButton(m, true)));

  const issues = scan?.issues || [];
  $('fixes-wrap').hidden = !issues.length;
  $('fixes').replaceChildren(...issues.slice(0, 3).map((i) => el('li', { class: `card fix ${i.severity}` },
    el('h3', {}, i.title), el('p', {}, i.detail), el('ol', {}, i.steps.map((s) => el('li', {}, s))))));

  const changes = (state.compare || []).filter((d) => d.before !== d.after);
  $('compare').hidden = !changes.length;
  if (changes.length) {
    $('compare-when').textContent = `Compared with ${new Date(state.compare_time).toLocaleString()}`;
    $('compare-table').replaceChildren(
      el('thead', {}, el('tr', {}, ['Metric', 'Before', 'After'].map((c) => el('th', { scope: 'col' }, c)))),
      el('tbody', {}, changes.map((d) => el('tr', {}, el('td', {}, d.label), el('td', {}, d.before),
        el('td', { class: d.change === 'better' ? 'good' : d.change === 'worse' ? 'bad' : false }, `${d.after} ${d.change === 'better' ? '▲' : d.change === 'worse' ? '▼' : ''}`)))));
  }
  $('grid').replaceChildren(...SECTIONS.map(card));
  for (const [id, value, focused] of typed) {
    if (!value && !focused) continue;
    const input = $(id);
    if (!input) continue;
    input.value = value;
    if (focused) input.focus();
  }

  $('db-info').textContent = `Lookup data: ${state.databases.map((d) =>
    `${d.name}, ${d.downloaded ? 'downloaded' : 'built in'} ${new Date(d.date).toLocaleDateString()}`).join(' · ')}`;
  $('update-db').hidden = !state.loopback;
  $('update-db').disabled = state.updating || running;
  $('update-db').textContent = state.updating ? 'Updating...' : 'Update databases';
  $('medium').value = state.medium || '';
  $('pair').hidden = !state.pair_url;
  $('full-pdf').classList.toggle('disabled', !scan);
  if (scan && !document.getElementById('set-baseline')) {
    $('when').after(el('button', { id: 'set-baseline', class: 'quiet small', onclick: async () => {
      await post('/api/baseline', { scan_id: state.scan.id }).then(() => say('Saved as "before". Make your fix, then run the check again.'), fail);
      await load();
    } }, 'Mark as "before" for Verify Fix'));
  }
}

function setRunning(on) {
  running = on;
  $('run').disabled = $('run-bar').disabled = on;
  $('run').textContent = $('run-bar').textContent = on ? 'Checking...' : 'Run Full Check';
  $('progress').hidden = !on;
}

async function load() {
  const res = await fetch('/api/state');
  if (!res.ok) throw new Error(await res.text());
  state = await res.json();
  setRunning(state.scanning);
  render();
}

async function run(sections = []) {
  setRunning(true);
  $('progress').value = 0;
  say('Starting...');
  try { await post('/api/scan', { sections }); } catch (err) { setRunning(false); fail(err); }
}

function showPair(page = '') {
  const url = page ? state.pair_url.replace('/?', '/speed?') : state.pair_url;
  $('qr').src = `/api/qr.png?page=${page}`;
  $('pair-link').textContent = $('pair-link').href = url;
  $('pair-dialog').showModal();
}

function listen() {
  const events = new EventSource('/api/events');
  events.onmessage = (msg) => {
    const e = JSON.parse(msg.data);
    if (e.type === 'progress') {
      setRunning(true);
      $('progress').value = e.total ? (100 * e.done) / e.total : 0;
      say(`Checking: ${bench.features[e.section]?.title || 'your connection'}...`);
    } else if (e.type === 'done') { say('Check finished.'); load().catch(fail); }
    else if (e.type === 'error') { setRunning(false); say(e.message); }
    else if (e.type === 'refresh') load().catch(fail);
    else if (e.type === 'db') { say(e.message); load().then(() => alert(e.message), fail); }
  };
  events.onopen = () => load().catch(fail);
}

async function start() {
  bench = await (await fetch('/api/benchmarks')).json();
  $('pdf-sections').append(...SECTIONS.map((k) => el('label', { class: 'check' },
    el('input', { type: 'checkbox', value: k, checked: true }), bench.features[k].title)));
  $('run').onclick = $('run-bar').onclick = () => run();
  $('custom').onclick = () => $('pdf-dialog').showModal();
  $('pdf-cancel').onclick = () => $('pdf-dialog').close();
  $('pdf-form').onsubmit = (e) => {
    e.preventDefault();
    const picked = [...$('pdf-sections').querySelectorAll('input:checked')].map((i) => i.value);
    if (!picked.length) return;
    const q = new URLSearchParams({ sections: picked.join(','), redact: $('redact').checked, style: $('family').checked ? 'family' : 'full' });
    $('pdf-dialog').close();
    location.href = `/api/report/pdf?${q}`;
  };
  $('pair').onclick = () => showPair();
  $('update-db').onclick = async () => {
    if (!confirm('Download new lookup data from iptoasn.com and ieee.org? Nothing about you or your network is sent.')) return;
    try {
      await post('/api/update-db');
      say('Downloading lookup data...');
      await load();
    } catch (err) { fail(err); }
  };
  $('room-bar').onclick = () => {
    $('card-wifi').scrollIntoView({ behavior: 'smooth' });
    $('room-name').focus({ preventScroll: true });
  };
  $('medium').onchange = async () => {
    await post('/api/settings', { medium: $('medium').value });
    say('Saved. Run the check again to grade with these targets.');
    state.medium = $('medium').value;
  };
  await load();
  listen();
}

start().catch(fail);
