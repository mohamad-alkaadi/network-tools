// Short notices in the corner, and the sentences they carry. No imports, so the
// wording can be tested outside a browser.

const LIFETIME = 4000;
const LIMIT = 3;

// container is the live region. An open modal dialog makes the rest of the page
// inert and covers it, so the region moves into the dialog while one is open.
function container() {
  const box = document.getElementById('toasts');
  if (!box) return null; // the speed page has none
  const parent = document.querySelector('dialog[open]') || document.body;
  if (box.parentNode !== parent) parent.append(box);
  return box;
}

// showToast shows message as plain text. type: info, success, warn or error.
export function showToast(message, type = 'info') {
  const box = container();
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  const text = document.createElement('span');
  text.textContent = message; // never markup: names and errors come from outside
  const close = document.createElement('button');
  close.type = 'button';
  close.setAttribute('aria-label', 'Dismiss');
  close.textContent = '×';
  close.addEventListener('click', () => toast.remove());
  toast.append(text, close);
  box.append(toast);
  while (box.children.length > LIMIT) box.firstElementChild.remove();
  setTimeout(() => toast.remove(), LIFETIME);
}

// Notices follow dialogs as they open and close, or they would be hidden with
// one. The attribute is watched because the close event can arrive late.
if (globalThis.document) {
  new MutationObserver(() => container()).observe(document.body, { subtree: true, attributeFilter: ['open'] });
}

const plural = (n, one, many) => (n === 1 ? one : many);

// scanSummary says how a finished check went. sections is empty for a full one.
export function scanSummary(scan, sections, name) {
  const full = !sections.length;
  const what = full ? 'Full network check' : name;
  const metrics = scan.sections.filter((s) => full || sections.includes(s.key)).flatMap((s) => s.metrics);
  if (!metrics.some((m) => m.status !== 'info')) {
    return { type: 'info', message: `${what} finished. Nothing could be graded; see the card.` };
  }
  // The full check counts what "Fix these first" lists; a card counts its values.
  const n = full ? (scan.issues || []).length : metrics.filter((m) => m.status === 'bad' || m.status === 'fair').length;
  if (!n) return { type: 'success', message: `${what} finished: no issues found.` };
  return {
    type: 'warn',
    message: full
      ? `${what} finished: ${n} ${plural(n, 'issue', 'issues')} found. See "Fix these first".`
      : `${what} finished: ${n} ${plural(n, 'value needs', 'values need')} attention.`,
  };
}

// roomSummary reports a saved room test. Zero means a figure was not measured.
export function roomSummary(t) {
  const silent = !t.ping_ms && t.loss_pct >= 100;
  const parts = [
    t.rssi ? `${t.rssi.toFixed(0)} dBm signal` : '',
    silent ? 'no ping reply' : '',
    t.ping_ms ? `${t.ping_ms.toFixed(0)} ms ping, ${t.loss_pct.toFixed(0)}% loss` : '',
    t.down_mbps ? `${t.down_mbps.toFixed(0)} Mbps down` : '',
  ].filter(Boolean);
  if (!parts.length) return { type: 'warn', message: `${t.room} saved, but nothing could be measured.` };
  return { type: silent ? 'warn' : 'success', message: `${t.room} saved: ${parts.join(', ')}.` };
}

export function wallSummary(r) {
  if (r.error) return { type: 'error', message: `Wall port test failed: ${r.error}` };
  return { type: 'success', message: `Wall port test finished: ${r.down_mbps.toFixed(0)} Mbps down, ${r.up_mbps.toFixed(0)} Mbps up.` };
}
