'use strict';
const filter = document.querySelector('#severity-filter');
if (filter) filter.addEventListener('change', () => {
  document.querySelectorAll('[data-severity]').forEach(el => { el.hidden = filter.value !== 'all' && el.dataset.severity !== filter.value; });
});
const running = document.querySelector('[data-status-url]');
if (running) {
  const poll = async () => {
    try {
      const response = await fetch(running.dataset.statusUrl, {cache:'no-store'});
      if (response.ok && (await response.json()).status !== 'running') { location.reload(); return; }
    } catch (_) { /* retry on transient local failure */ }
    setTimeout(poll, 3000);
  };
  setTimeout(poll, 2500);
}
