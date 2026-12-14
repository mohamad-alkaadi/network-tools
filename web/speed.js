import { $, post, lanDown, lanUp, netDown, netUp, roomTest } from '/common.js';

$('name').value = localStorage.getItem('device-name') || '';

$('go').onclick = async () => {
  $('go').disabled = true;
  const result = { name: $('name').value.trim() };
  localStorage.setItem('device-name', result.name);
  const steps = [['lan_down', 'lan-down', lanDown], ['lan_up', 'lan-up', lanUp], ['net_down', 'net-down', netDown], ['net_up', 'net-up', netUp]];
  for (const [key, id, test] of steps) {
    $('status').textContent = `Testing ${key.replace('_', ' ')}...`;
    try {
      result[key] = await test();
      $(id).textContent = `${result[key].toFixed(0)} Mbps`;
    } catch {
      $(id).textContent = 'failed';
    }
  }
  try {
    await post('/api/speed/result', result);
    $('status').textContent = 'Done. The result is on the dashboard.';
  } catch (err) {
    $('status').textContent = err.message;
  }
  $('go').disabled = false;
};

$('test-room').onclick = async () => {
  const room = $('room').value.trim();
  if (!room) { $('room').focus(); return; }
  $('test-room').disabled = true;
  $('room-status').textContent = 'Testing, stay where you are...';
  try {
    const onHost = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
    const r = await roomTest(room, onHost);
    $('room-status').textContent = `${r.room}: ${r.ping_ms.toFixed(0)} ms, ${r.loss_pct.toFixed(0)}% loss${r.down_mbps ? `, ${r.down_mbps.toFixed(0)} Mbps` : ''}`;
  } catch (err) {
    $('room-status').textContent = err.message;
  }
  $('test-room').disabled = false;
};
