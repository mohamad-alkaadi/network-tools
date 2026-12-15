// Run with: node --test webtest/toast.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { roomSummary, scanSummary, wallSummary } from '../web/toast.js';

const scan = {
  issues: [{ section: 'wifi' }, { section: 'speed' }],
  sections: [
    { key: 'wifi', metrics: [{ status: 'bad' }, { status: 'good' }] },
    { key: 'speed', metrics: [{ status: 'good' }] },
    { key: 'cable', metrics: [{ status: 'info' }] },
  ],
};

test('scan summaries say whether anything needs attention', () => {
  const cases = [
    [[], 'warn', 'Full network check finished: 2 issues found. See "Fix these first".'],
    [['wifi'], 'warn', 'Wi-Fi finished: 1 value needs attention.'],
    [['speed'], 'success', 'Wi-Fi finished: no issues found.'],
    [['cable'], 'info', 'Wi-Fi finished. Nothing could be graded; see the card.'],
  ];
  for (const [sections, type, message] of cases) {
    assert.deepEqual(scanSummary(scan, sections, 'Wi-Fi'), { type, message }, sections.join());
  }
  assert.equal(scanSummary({ issues: [], sections: scan.sections.slice(1) }, []).type, 'success');
});

test('room summaries report what was measured', () => {
  const cases = [
    [{ room: 'Office', rssi: -52, ping_ms: 3.4, loss_pct: 0, down_mbps: 0 }, 'success', 'Office saved: -52 dBm signal, 3 ms ping, 0% loss.'],
    [{ room: '1', rssi: 0, ping_ms: 12, loss_pct: 10, down_mbps: 88.6 }, 'success', '1 saved: 12 ms ping, 10% loss, 89 Mbps down.'],
    [{ room: 'Shed', rssi: -80, ping_ms: 0, loss_pct: 100, down_mbps: 0 }, 'warn', 'Shed saved: -80 dBm signal, no ping reply.'],
    [{ room: 'Room 1', rssi: 0, ping_ms: 0, loss_pct: 0, down_mbps: 0 }, 'warn', 'Room 1 saved, but nothing could be measured.'],
  ];
  for (const [room, type, message] of cases) assert.deepEqual(roomSummary(room), { type, message });
});

test('wall port results are success or error', () => {
  assert.deepEqual(wallSummary({ down_mbps: 941.2, up_mbps: 929.8 }),
    { type: 'success', message: 'Wall port test finished: 941 Mbps down, 930 Mbps up.' });
  assert.deepEqual(wallSummary({ error: 'wrong PIN' }), { type: 'error', message: 'Wall port test failed: wrong PIN' });
});
