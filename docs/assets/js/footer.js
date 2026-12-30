/** Footer uptime. */
(function () {
  'use strict';

  const output = document.getElementById('site-uptime');
  if (!output) return;

  function updateUptime() {
    const diff = Date.now() - new Date('2022-07-16T00:00:00').getTime();
    if (diff < 0) return;

    const years = Math.floor(diff / 31536000000);
    const days = Math.floor((diff % 31536000000) / 86400000);
    const hours = Math.floor((diff % 86400000) / 3600000);
    const mins = Math.floor((diff % 3600000) / 60000);
    const secs = Math.floor((diff % 60000) / 1000);
    output.textContent = `${years}y ${days}d ${hours}h ${mins}m ${secs}s`;
  }

  let timer;
  new IntersectionObserver(([entry]) => {
    window.clearInterval(timer);
    if (!entry.isIntersecting) return;
    updateUptime();
    timer = window.setInterval(updateUptime, 1000);
  }).observe(output);
}());
