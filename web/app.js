import { $, copy, el, post, roomTest } from '/common.js';
import { roomSummary, scanSummary, showToast, wallSummary } from '/toast.js';
import { hostView } from '/host.js';
import { timelineView } from '/timeline.js';

const SECTIONS = ['speed', 'multihop', 'wan', 'wifi', 'cable', 'devices', 'printers', 'call_dns', 'transit_interception', 'security', 'host_security', 'watchdog'];
// Screen order: paired half-width cards first, then the full-width ones.
const LAYOUT = ['speed', 'multihop', 'wan', 'cable', 'call_dns', 'transit_interception', 'printers', 'security', 'wifi', 'devices', 'host_security', 'watchdog'];
const WIDE = new Set(['wifi', 'devices', 'host_security', 'watchdog']);
const WORDS = { good: 'GOOD', fair: 'FAIR', bad: 'BAD', info: 'INFO' };
const VERDICTS = { HEALTHY: ['Healthy', 'good'], 'NEEDS ATTENTION': ['Needs Attention', 'fair'], 'PROBLEM FOUND': ['Problem Found', 'bad'] };
const MEDIUMS = { fiber: 'Fiber', coax: 'Coax Cable', dsl: 'DSL/Landline', wireless: '5G / Satellite' };

let bench = { metrics: {}, features: {} };
let state = {};
let running = false;
let testing = ''; // room being measured, shown until it is saved
let pending = null; // sections of the check started here, so only it is announced
const open = new Set(); // details the user expanded, kept across re-renders

const say = (text) => { $('status').textContent = text; };
// fail reports an error in the status line and as a notice. 409 means a test is already running.
const fail = (err) => {
  const message = err.message || String(err);
  say(message);
  showToast(message, err.status === 409 ? 'warn' : 'error');
};

function metricButton(m, big = false) {
  return el('button', { class: `${big ? 'stat' : 'metric'} ${m.status}`, 'data-metric-id': m.id, onclick: () => inspect(m) },
    el('span', { class: 'name' }, m.label || m.id),
    el('span', { class: 'value' }, m.display),
    big ? null : el('span', { class: `pill ${m.status}` }, WORDS[m.status] || ''));
}

function inspect(m) {
  // A value with no rule of its own is explained by its card.
  const feature = bench.features[m.section];
  const def = bench.metrics[m.id] || (feature && { what: feature.what, why: feature.why, fix_title: 'How to improve it', improve: [feature.improve] });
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

// value is any figure that opens the inspector. A button, so the keyboard works.
function value(text, grade, section, label) {
  const m = { id: grade?.id || `info.${section}`, section, label, display: text, status: grade?.status || 'info', normal: grade?.normal };
  return el('button', { class: `cell ${m.status}`, 'data-metric-id': m.id, onclick: () => inspect(m) }, text || '-');
}

function grid(t, section) {
  return el('table', { class: t.columns.length > 4 ? 'stackable' : false },
    el('thead', {}, el('tr', {}, t.columns.map((c) => el('th', { scope: 'col' }, c)))),
    el('tbody', {}, t.rows.map((r, i) => el('tr', {}, r.map((c, k) =>
      el('td', { 'data-label': t.columns[k] }, value(c, t.grades?.[i]?.[k], section, k ? `${t.columns[k]}: ${r[0]}` : t.columns[k])))))));
}

function table(t, id, section) {
  const d = el('details', { open: open.has(id), ontoggle: () => (d.open ? open.add(id) : open.delete(id)) },
    el('summary', {}, `${t.title} (${t.rows.length})`), el('div', { class: 'scroll' }, grid(t, section)));
  return d;
}

function action(label, fn, cls = '') {
  const b = el('button', { class: cls, onclick: async () => {
    b.disabled = true;
    try { await fn(); } catch (err) { fail(err); } finally { b.disabled = false; }
  } }, label);
  return b;
}

const results = {}; // latest one-off results shown inside cards

const extras = {
  wifi: () => {
    const name = el('input', { id: 'room-name', maxlength: 40, placeholder: 'Room name', 'aria-label': 'Room name' });
    const rooms = state.room_table;
    const test = action(testing ? 'Testing...' : 'Test This Room', async () => {
      // The card may have been redrawn since, so read the box that is on screen.
      const room = $('room-name').value.trim();
      if (!room) {
        $('room-name').focus();
        showToast('Type a room name first, for example Office or 1.', 'error');
        return;
      }
      say(`Testing ${room}...`);
      showToast(`Testing ${room}. Stay where you are...`, 'info');
      testing = room;
      render();
      let result;
      try {
        result = roomSummary(await roomTest(room, state.loopback));
      } finally {
        testing = '';
        render();
      }
      await load();
      say(result.message);
      showToast(result.message, result.type);
    });
    test.id = 'room-test';
    test.disabled = !!testing;
    name.addEventListener('keydown', (e) => { if (e.key === 'Enter') $('room-test').click(); });
    return {
      main: [
        el('div', { class: 'actions' }, name, test),
        testing ? el('p', { class: 'muted' }, `Testing ${testing}. Stay where you are...`) : null,
      ],
      side: [
        el('h4', {}, 'Room comparison'),
        rooms.rows.length ? el('div', { class: 'scroll' }, grid(rooms, 'wifi')) : el('p', { class: 'muted small' }, 'No rooms tested yet. Walk to a room, type its name and test it.'),
        rooms.rows.length ? action('Clear rooms', async () => { await post('/api/rooms/clear'); await load(); }, 'quiet small') : null,
      ],
    };
  },
  cable: () => {
    const p = state.peer;
    const pin = el('input', { id: 'peer-pin', inputmode: 'numeric', maxlength: 4, autocomplete: 'off', placeholder: '4-digit PIN', 'aria-label': 'PIN shown on the listening laptop' });
    const peer = el('input', { id: 'peer-ip', inputmode: 'decimal', autocomplete: 'off', placeholder: 'IP (optional)', 'aria-label': 'Address shown on the listening laptop' });
    return [
      el('p', { class: 'muted' }, 'Plug the second laptop into the far wall port, run NetPulse on it and press Listen. Then type the PIN it shows here and test.'),
      el('div', { class: 'actions' },
        action(state.listening ? 'Stop listening' : 'Listen as Wall Receiver', async () => {
          const res = await post('/api/lan/listen', { on: !state.listening });
          await load();
          showToast(res.on ? `Listening. Type PIN ${res.pin} on the other laptop.` : 'Stopped listening.', 'info');
        }),
        state.listening ? null : pin,
        state.listening ? null : peer,
        state.listening ? null : action('Test Wall Port', async () => {
          if (!/^\d{4}$/.test(pin.value)) {
            pin.focus();
            showToast('Enter the 4-digit PIN shown on the listening laptop.', 'error');
            return;
          }
          showToast('Testing the wall port (about 15 seconds)...', 'info');
          say('Looking for the other laptop (about 15 seconds)...');
          const result = wallSummary(await post('/api/lan/test', { pin: pin.value, peer_ip: peer.value.trim() }));
          say(result.message);
          showToast(result.message, result.type);
          await load();
        })),
      state.listening ? el('p', {}, 'Listening. Type this PIN on the other laptop: ', el('strong', { class: 'pin' }, state.listen_pin), ' ',
        el('button', { class: 'copy', 'aria-label': 'Copy PIN', onclick: (e) => copy(state.listen_pin, e.currentTarget) }, 'Copy')) : null,
      state.listening && state.listen_addr ? el('p', {}, `This laptop's address is ${state.listen_addr}. It ${state.listen_router ? 'reaches' : 'does NOT reach'} the router.`) : null,
      state.listening ? el('p', { class: 'muted small' }, 'It stops by itself after 10 minutes.') : null,
      state.listen_locked ? el('p', { class: 'bad' }, 'Listening stopped after too many wrong PINs. Press Listen for a new one.') : null,
      p && p.error ? el('p', { class: 'bad' }, p.error) : null,
    ];
  },
  printers: () => {
    const target = el('input', { id: 'printer-target', autocomplete: 'off', placeholder: 'Printer IP or subnet', 'aria-label': 'Printer address or subnet on another network' });
    target.value = state.printer_target || '';
    return [el('div', { class: 'actions' }, target, action('Check this address', async () => {
      const address = target.value.trim();
      if (running) return busy();
      await post('/api/settings', { printer_target: address });
      await run(['printers'], address ? `Checking the printer at ${address}...` : 'Printer address cleared. Re-checking printers...');
    }))];
  },
  devices: () => ({
    side: [el('div', { class: 'actions' },
      action('Find bandwidth hog', async () => { say('Measuring traffic for 6 seconds...'); results.hog = (await post('/api/hog')).Verdict; say(''); render(); }),
      el('a', { class: 'button', href: '/speed' }, 'Test this device'),
      state.pair_url ? action('Speed link for others', () => showPair('speed'), 'quiet') : null),
    results.hog ? el('p', {}, results.hog) : null],
    below: state.speed_table.rows.length ? el('div', { class: 'scroll' }, grid(state.speed_table, 'devices')) : null,
  }),
  host_security: (sec) => hostView(sec, bench.host_rules),
  watchdog: () => [
    el('div', { class: 'actions' }, action(state.watchdog ? 'Stop watchdog' : 'Start watchdog', async () => {
      const { on } = await post('/api/watchdog', { on: !state.watchdog });
      await load();
      showToast(on ? '24-hour watchdog is on.' : '24-hour watchdog is off.', on ? 'success' : 'info');
    })),
    state.watchdog ? el('p', {}, 'Watching every 30 seconds. Keep NetPulse running.') : null,
    timelineView(state.timeline),
  ],
};

function card(key) {
  const sec = state.scan?.sections.find((s) => s.key === key);
  const f = bench.features[key];
  const host = key === 'host_security'; // it has its own searchable list
  const summary = [
    sec ? el('div', { class: 'metrics' }, sec.metrics.map((m) => metricButton(m))) : el('p', { class: 'muted' }, 'Not checked yet.'),
    ...(sec?.notes || []).map((n) => el('p', { class: host ? 'muted small' : 'note' }, n)),
    sec?.skipped?.length ? el('div', { class: 'callout' }, sec.skipped.map((n) => el('p', {}, `Not checked: ${n}`))) : null,
  ];
  // A card returns its controls as a list, or as columns for a full-width card.
  const extra = extras[key]?.(sec);
  const body = extra && !Array.isArray(extra)
    ? [el('div', { class: 'split' },
      el('div', { class: 'col' }, ...summary, ...(extra.main || [])),
      el('div', { class: 'col' }, ...extra.side)), extra.below]
    : [...summary, ...(extra || [])];
  return el('section', { class: WIDE.has(key) ? 'card wide' : 'card', id: `card-${key}` },
    el('div', { class: 'card-head' },
      el('span', { class: `dot ${sec?.status || 'info'}`, title: WORDS[sec?.status] || 'Not run' }),
      el('h3', {}, f.title),
      el('div', { class: 'card-actions' },
        el('button', { class: 'recheck', 'aria-label': `Re-check ${f.title}`, 'aria-disabled': running ? 'true' : false, onclick: () => run([key]) }, 'Re-check'),
        el('button', { class: 'icon', 'aria-label': 'Explain this feature', onclick: () => help(key) }, '?'),
        el('a', { class: 'icon', 'aria-label': `Download ${f.title} PDF`, href: `/api/report/pdf?sections=${key}`, download: true }, 'PDF'))),
    ...body,
    // The room list is already shown above.
    (host || key === 'watchdog' ? [] : sec?.tables || []).filter((t) => t.rows?.length && t.title !== state.room_table.title)
      .map((t) => table(t, `${key}/${t.title}`, key)));
}

function render() {
  // Keep what was typed, and the cursor, across rebuilds.
  const typed = ['room-name', 'peer-pin', 'peer-ip', 'printer-target', 'host-search'].map((id) => [id, $(id)?.value, document.activeElement?.id === id]);
  const scan = state.scan;
  const [word, cls] = VERDICTS[scan?.verdict] || ['Not checked yet', 'info'];
  $('verdict').textContent = word;
  $('verdict').className = cls;
  $('badge').hidden = !scan?.env.medium;
  $('badge').textContent = MEDIUMS[scan?.env.medium] || '';
  $('badge').onclick = () => inspect(scan.sections.flatMap((x) => x.metrics).find((m) => m.id === 'wan.medium')
    || { id: 'wan.medium', section: 'wan', label: 'Connection type', display: MEDIUMS[scan.env.medium], status: 'info' });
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
      el('tbody', {}, changes.map((d) => {
        const at = (text, status, normal, when) => el('td', {}, value(text, { id: d.id, status, normal }, d.section, `${d.label} (${when})`));
        const after = at(d.after, d.after_status, d.after_normal, 'after');
        after.append(d.change === 'better' ? el('span', { class: 'good', title: 'Better' }, ' \u25b2') : d.change === 'worse' ? el('span', { class: 'bad', title: 'Worse' }, ' \u25bc') : '');
        return el('tr', {}, el('td', {}, value(d.label, { id: d.id, status: d.after_status, normal: d.after_normal }, d.section, d.label)),
          at(d.before, d.before_status, d.before_normal, 'before'), after);
      })));
  }
  $('grid').replaceChildren(...LAYOUT.map(card));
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
  for (const b of [$('run'), $('run-bar'), ...document.querySelectorAll('.recheck')]) {
    if (on) b.setAttribute('aria-disabled', 'true');
    else b.removeAttribute('aria-disabled');
  }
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

const busy = () => showToast('A check is already running. Wait for it to finish.', 'warn');

async function run(sections = [], announce = '') {
  if (running) return busy();
  setRunning(true);
  pending = sections;
  $('progress').value = 0;
  say('Starting...');
  showToast(announce || (sections.length ? `Re-checking ${bench.features[sections[0]].title}...` : 'Running full network check (about 1-2 minutes)...'), 'info');
  try {
    await post('/api/scan', { sections });
  } catch (err) {
    pending = null;
    setRunning(false);
    fail(err);
    await load().catch(fail); // another device may have started a check
  }
}

// finished shows the new results and, for a check started here, how it went.
async function finished() {
  const sections = pending;
  pending = null;
  say('Check finished.');
  await load();
  if (!sections) return;
  const result = scanSummary(state.scan, sections, bench.features[sections[0]]?.title);
  showToast(result.message, result.type);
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
      $('progress').value = e.total ? (100 * (e.done || 0)) / e.total : 0;
      say(`Checking: ${bench.features[e.section]?.title || 'your connection'}...`);
    } else if (e.type === 'done') finished().catch(fail);
    else if (e.type === 'error') { pending = null; setRunning(false); fail(new Error(e.message)); }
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
    if ($('room-name').value.trim()) return $('room-test').click();
    $('room-name').focus({ preventScroll: true });
    showToast('Type a room name, then tap Test This Room.', 'info');
  };
  $('medium').onchange = async () => {
    const medium = $('medium').value;
    try {
      await post('/api/settings', { medium });
    } catch (err) {
      $('medium').value = state.medium || '';
      return fail(err);
    }
    state.medium = medium;
    const message = `Connection type: ${$('medium').selectedOptions[0].text}. Run the check again to grade with these targets.`;
    say(message);
    showToast(message, 'success');
  };
  $('pair-copy').onclick = (e) => copy($('pair-link').textContent, e.currentTarget);
  await load();
  listen();
}

start().catch(fail);
