// boreale-site (README.md), v4: what moves in the page chrome, loaded by each
// of Boréale's sites with `defer`, beside boreale.js. The aurora behind a
// home page's header, the header's row of links, the cards' glow and the
// sections' reveal; each does nothing on a page without its markup.
'use strict';

// The aurora behind a home page's header and hero (canvas#sky, Site.sky()):
// three soft curtains in the brand's colours under a few stars; they move
// only while the sky is in view, the page visible and the visitor has not
// asked for less motion. Without script, chrome.css's gradient stands in.
(function () {
  const canvas = document.getElementById('sky');
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext('2d');
  // The curtains are drawn here at a quarter of the size, softened a little on
  // a second canvas of the same size, then scaled up onto the sky: blurring
  // each strip, or the full-size sky, would be slow.
  const glow = document.createElement('canvas');
  const gtx = glow.getContext('2d');
  const soft = document.createElement('canvas');
  const stx = soft.getContext('2d');
  const still = window.matchMedia('(prefers-reduced-motion: reduce)');
  const curtains = [
    { rgb: [0, 255, 204], y: 0.34, amp: 0.08, freq: 1.2, speed: 0.00012, height: 0.42, alpha: 0.34 },
    { rgb: [51, 187, 255], y: 0.26, amp: 0.06, freq: 1.7, speed: -0.00009, height: 0.34, alpha: 0.26 },
    { rgb: [138, 92, 255], y: 0.18, amp: 0.05, freq: 0.9, speed: 0.00007, height: 0.3, alpha: 0.26 },
  ];
  let w = 0, h = 0, stars = [];

  function size() {
    // One canvas pixel per CSS pixel, whatever the screen: on a phone, filling
    // a sky of 2 or 3 times as many pixels took 100 ms and more a frame
    // (Lighthouse's total blocking time); the curtains are soft, and only the
    // stars lose a little sharpness.
    const ratio = 1;
    w = canvas.clientWidth; h = canvas.clientHeight;
    canvas.width = Math.max(1, Math.round(w * ratio));
    canvas.height = Math.max(1, Math.round(h * ratio));
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    glow.width = Math.max(1, Math.round(w / 4));
    glow.height = Math.max(1, Math.round(h / 4));
    soft.width = glow.width; soft.height = glow.height;
    let seed = 7; // the same stars at each load
    const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
    stars = Array.from({ length: Math.round((w * h) / 2600) }, () => ({
      x: random() * w, y: random() * h * 0.75, r: random() * 1.1 + 0.2, a: random() * 0.6 + 0.2,
    }));
  }

  function draw(t) {
    const gw = glow.width, gh = glow.height;
    gtx.globalCompositeOperation = 'source-over';
    gtx.clearRect(0, 0, gw, gh);
    gtx.globalCompositeOperation = 'lighter';
    const step = Math.max(2, gw / 120);
    for (const c of curtains) {
      const [r, g, b] = c.rgb;
      const phase = t * c.speed;
      for (let x = -step; x < gw + step; x += step) {
        const u = x / gw;
        const base = gh * (c.y + c.amp * Math.sin((u * c.freq + phase) * 2 * Math.PI) + 0.03 * Math.sin(u * 17 + phase * 20));
        const length = gh * c.height * (0.6 + 0.4 * Math.sin(u * 9 + phase * 11));
        const flicker = 0.65 + 0.35 * Math.sin(u * 31 + phase * 40);
        const fill = gtx.createLinearGradient(0, base - length, 0, base);
        fill.addColorStop(0, `rgba(${r}, ${g}, ${b}, 0)`);
        fill.addColorStop(0.75, `rgba(${r}, ${g}, ${b}, ${c.alpha * flicker * 0.6})`);
        fill.addColorStop(1, `rgba(${r}, ${g}, ${b}, ${c.alpha * flicker})`);
        gtx.fillStyle = fill;
        gtx.fillRect(x, base - length, step + 1, length);
      }
    }

    ctx.fillStyle = '#0b1424';
    ctx.fillRect(0, 0, w, h);
    stx.clearRect(0, 0, gw, gh);
    stx.filter = 'blur(0.8px)'; // where the browser can; scaling up softens it anyway
    stx.drawImage(glow, 0, 0);
    ctx.drawImage(soft, 0, 0, w, h);
    for (const s of stars) {
      ctx.fillStyle = `rgba(232, 238, 247, ${s.a})`;
      ctx.beginPath(); ctx.arc(s.x, s.y, s.r, 0, 2 * Math.PI); ctx.fill();
    }
  }

  // The curtains drift slowly: 30 frames a second is plenty. Nothing moves
  // while the sky is scrolled out of view, the page hidden, or less motion asked.
  const FRAME = 1000 / 30;
  let frame = 0, last = 0, seen = true;
  function loop(t) {
    if (t - last >= FRAME - 1) { last = t; draw(t); }
    frame = requestAnimationFrame(loop);
  }
  function start() {
    cancelAnimationFrame(frame);
    if (still.matches || document.hidden || !seen) draw(last);
    else frame = requestAnimationFrame(loop);
  }

  size();
  start();
  let resizing = 0; // once per frame, however many resize events come
  window.addEventListener('resize', () => {
    cancelAnimationFrame(resizing);
    resizing = requestAnimationFrame(() => { size(); draw(last); });
  });
  document.addEventListener('visibilitychange', start);
  still.addEventListener('change', start);
  if ('IntersectionObserver' in window) {
    new IntersectionObserver((entries) => {
      seen = entries[entries.length - 1].isIntersecting;
      start();
    }).observe(canvas);
  }
})();

// The header's links on a phone, a row to scroll: its edge fades while there
// are more of them to scroll to.
(function () {
  const nav = document.querySelector('.top .nav');
  if (!nav) return;
  const fade = () => nav.classList.toggle('more', nav.scrollLeft + nav.clientWidth < nav.scrollWidth - 2);
  nav.addEventListener('scroll', fade, { passive: true });
  addEventListener('resize', fade);
  fade();
})();

// The cards' edge lit where the pointer is, and a home page's sections
// rising into view once (not with less motion asked).
(function () {
  for (const card of document.querySelectorAll('.card')) {
    card.addEventListener('pointermove', (e) => {
      const box = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${e.clientX - box.left}px`);
      card.style.setProperty('--my', `${e.clientY - box.top}px`);
    });
  }

  if (matchMedia('(prefers-reduced-motion: reduce)').matches || !('IntersectionObserver' in window)) return;
  const parts = document.querySelectorAll('.sky-home ~ main > .section, .sky-home ~ main > .band');
  const seen = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (e.isIntersecting) { e.target.classList.add('in'); seen.unobserve(e.target); }
    }
  }, { rootMargin: '0px 0px -12% 0px' });
  for (const part of parts) {
    // Already in view at load (a link to a section): shown at once.
    if (part.getBoundingClientRect().top < innerHeight * 0.88) continue;
    part.classList.add('reveal');
    [...part.querySelectorAll('.card')].forEach((card, i) => card.style.setProperty('--i', i % 5));
    seen.observe(part);
  }
})();
