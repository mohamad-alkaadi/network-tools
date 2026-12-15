// Helpers shared by the dashboard and the device speed page.

import { showToast } from '/toast.js';

export const $ = (id) => document.getElementById(id);

// el builds a node. Strings are always added as text, never as markup.
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value !== false && value != null) node.setAttribute(key, value === true ? '' : value);
  }
  node.append(...children.flat().filter((c) => c != null && c !== false));
  return node;
}

export async function post(path, body = {}) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-NetPulse': '1' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw Object.assign(new Error((await res.text()).trim() || res.statusText), { status: res.status });
  return res.status === 202 ? null : res.json();
}

// copy also works on paired phones, where the clipboard API is not offered.
export async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const box = el('textarea', { class: 'offscreen', readonly: true });
    box.value = text;
    (button.closest('dialog') || document.body).append(box);
    box.select();
    const ok = document.execCommand('copy');
    box.remove();
    if (!ok) return showToast('Could not copy. Select the text and copy it yourself.', 'error');
  }
  showToast('Copied to clipboard', 'success');
}

async function drain(res) {
  if (!res.ok) throw new Error(res.statusText);
  const reader = res.body.getReader();
  let bytes = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return bytes;
    bytes += value.length;
  }
}

// rate repeats transfer for a few seconds and returns Mbps.
async function rate(transfer, seconds = 5) {
  const start = performance.now();
  let bytes = 0;
  while (performance.now() - start < seconds * 1000) bytes += await transfer();
  return (bytes * 8) / ((performance.now() - start) / 1000) / 1e6;
}

const upload = new Uint8Array(1 << 20);

export const lanDown = () => rate(async () => drain(await fetch('/api/speed/down?mb=8', { cache: 'no-store' })));
export const lanUp = () => rate(async () => {
  const res = await fetch('/api/speed/up', { method: 'POST', headers: { 'X-NetPulse': '1' }, body: upload });
  return (await res.json()).bytes;
});
export const netDown = () => rate(async () => drain(await fetch('https://speed.cloudflare.com/__down?bytes=10000000', { cache: 'no-store' })));
export const netUp = () => rate(async () => {
  await fetch('https://speed.cloudflare.com/__up', { method: 'POST', body: upload, mode: 'no-cors' });
  return upload.length;
});

// latency measures round trips to the computer running NetPulse.
export async function latency(count = 15) {
  const times = [];
  let lost = 0;
  for (let i = 0; i < count; i++) {
    const start = performance.now();
    try {
      await drain(await fetch('/api/speed/down?mb=0', { cache: 'no-store', signal: AbortSignal.timeout(2000) }));
      times.push(performance.now() - start);
    } catch { lost++; }
  }
  times.sort((a, b) => a - b);
  return { ping: times[Math.floor(times.length / 2)] || 0, loss: (100 * lost) / count };
}

// roomTest records this spot. A phone measures itself; the host reads its radio.
export async function roomTest(room, loopback) {
  const body = { room };
  if (!loopback) {
    const l = await latency();
    body.ping_ms = l.ping;
    body.loss_pct = l.loss;
    body.down_mbps = await lanDown();
  }
  return post('/api/room-test', body);
}
