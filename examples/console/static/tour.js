// The tour: a pointer that walks the page, presses the real buttons and says
// in a sentence what each part is for. It uses console.js's page as it is,
// so what it shows is what anyone pressing the buttons would see.
'use strict';

(() => {
  const SEEN = 'writgate-tour-seen';
  const q = (sel) => document.querySelector(sel);
  const beside = () => window.matchMedia('(min-width: 1181px)').matches; // the panel sits next to the sections

  // at: what to point to. press: press it. show: what the press reveals, lit
  // up with the button afterwards. tab: the panel tab to show first.
  // after: something to tidy up, unannounced, before moving on.
  const steps = [
    { at: () => q('h1'),
      say: 'writgate stands between an AI agent and your API. This tour presses the real buttons for you.' },
    { at: () => q('#mapping'),
      say: 'It turns each operation your API describes into a tool an agent can call.' },
    { at: () => q('#switches li[data-key="cancel_refund"] button'), press: true, show: () => [q('#policy .pair')],
      say: 'A policy decides which tools the agent sees. One press allows this one.' },
    { at: () => q('[data-act="refund"]'), press: true, show: () => [q('#charges'), q('#log-said')],
      say: 'This customer was charged twice. Here the agent refunds the duplicate.' },
    { at: () => (beside() ? q('#pane-story > li') : q('#log-said')), tab: 'story',
      say: 'writgate wrote the call down before sending it, then added the outcome.' },
    { at: () => q('[data-act="charge"]'), press: true, show: () => [q('#log-said')],
      say: 'Charging the customer is not allowed, so nothing is sent and the refusal is recorded.' },
    { at: () => q('[data-act="tamper"]'), press: true, show: () => [q('#verdict'), q('#problems'), q('#chain-said')],
      say: 'Suppose someone edits the log file by hand.' },
    { at: () => (beside() ? q('#pane-chain > li.edited') : null) || q('#verdict'),
      say: 'Each record carries the fingerprint of the one before, so the edit is caught.',
      after: () => press(q('[data-act="restore"]')) },
    { at: () => q('[data-act="crash"]'), press: true, show: () => [q('#recovery .facts'), q('#recovery-said')],
      say: 'Now writgate is killed mid-refund. The API paid out, and the log cannot say so.' },
    { at: () => q('[data-act="restart-up"]'), press: true, show: () => [q('#recovery .facts'), q('#recovery-said')],
      say: 'On restarting, writgate asks the API about that exact refund first.' },
    { at: () => q('#evidence-facts'),
      say: 'It found the refund and settled the record. Nothing was sent twice.' },
    { at: () => q('[data-act="http"]'), press: true, show: () => [q('#transport-said')],
      say: 'Remote agents come in over HTTP with a key. Without it, the door stays shut.' },
    { at: () => q('#secrets .facts'),
      say: 'The agent never held the API key, and it is never written to the log.' },
    { at: () => q('[data-act="reset"]'),
      say: 'That is writgate. Every button is yours to press now.' },
  ];

  let run = null; // the tour in progress

  class Stopped extends Error {}

  const pointer = document.createElement('div');
  pointer.id = 'tour-pointer';
  pointer.hidden = true;
  pointer.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 2 L4 19 L8.6 15 L11.6 22 L14.6 20.7 L11.7 13.9 L18 13.5 Z"/></svg>';

  // Everything outside the spot is darkened, so only the step in hand shows.
  const spot = document.createElement('div');
  spot.id = 'tour-spot';
  spot.hidden = true;
  let lit = [];
  let gliding = 0;

  // frame fits the spot around what is lit. shift is how far the page is
  // about to scroll, so the spot can head for where things will be.
  function frame(shift) {
    const boxes = lit.filter(Boolean).map((n) => n.getBoundingClientRect()).filter((b) => b.width > 0 && b.height > 0);
    if (boxes.length === 0) return;
    const pad = 12;
    const left = Math.min(...boxes.map((b) => b.left)) - pad;
    const top = Math.min(...boxes.map((b) => b.top)) - pad - shift;
    const right = Math.max(...boxes.map((b) => b.right)) + pad;
    const bottom = Math.max(...boxes.map((b) => b.bottom)) + pad - shift;
    Object.assign(spot.style, { left: `${left}px`, top: `${top}px`, width: `${right - left}px`, height: `${bottom - top}px` });
  }

  function light(nodes, shift) {
    lit = nodes;
    spot.classList.add('glide');
    frame(shift);
    clearTimeout(gliding);
    gliding = setTimeout(() => spot.classList.remove('glide'), 750);
  }

  // Once the spot has arrived it follows what is lit exactly, through
  // scrolling and anything that moves the page under it.
  setInterval(() => { if (run && !spot.classList.contains('glide')) frame(0); }, 40);

  const bar = document.createElement('div');
  bar.id = 'tour-bar';
  bar.hidden = true;
  bar.setAttribute('role', 'region');
  bar.setAttribute('aria-label', 'Tour');
  bar.innerHTML = '<p id="tour-say" aria-live="polite"></p>'
    + '<p class="tour-controls"><span id="tour-count"></span>'
    + '<button type="button" id="tour-pause">Pause</button>'
    + '<button type="button" id="tour-next">Next</button>'
    + '<button type="button" id="tour-skip">Skip the tour</button></p>';
  document.body.append(spot, pointer, bar);

  // wait holds for ms, ends early when Next is pressed, and stands still
  // while the tour is paused.
  function wait(ms, skippable) {
    return new Promise((resolve, reject) => {
      let left = ms;
      let last = performance.now();
      const tick = () => {
        if (!run || run.stopped) return reject(new Stopped());
        const now = performance.now();
        if (!run.paused) left -= now - last;
        last = now;
        if (skippable && run.next) {
          run.next = false;
          return resolve();
        }
        if (left <= 0) return resolve();
        setTimeout(tick, 60);
      };
      tick();
    });
  }

  const BAR = 170; // room the caption bar takes at the bottom

  function aim(node, shift) {
    const box = node.getBoundingClientRect();
    const x = Math.min(box.left + Math.min(box.width / 2, 120), window.innerWidth - 30);
    const y = Math.min(box.top - shift + Math.min(box.height / 2, 60), window.innerHeight - 30);
    pointer.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
  }

  // pointAt brings the element clear of the caption bar and moves the
  // pointer to where it will be, while the page is still scrolling there.
  async function pointAt(node) {
    document.querySelector('.tour-target')?.classList.remove('tour-target');
    const panel = node.closest('aside');
    if (panel && beside()) panel.scrollTop += node.getBoundingClientRect().top - panel.getBoundingClientRect().top - 56;

    const box = node.getBoundingClientRect();
    const view = window.innerHeight;
    let dest = window.scrollY;
    if (box.top < 80 || box.bottom > view - BAR) {
      const limit = document.documentElement.scrollHeight - view;
      dest = Math.max(0, Math.min(limit, window.scrollY + box.top - Math.max((view - BAR - box.height) / 2, 80)));
    }
    aim(node, dest - window.scrollY);
    light([node], dest - window.scrollY);
    window.scrollTo({ top: dest, behavior: 'smooth' });
    for (let i = 0; i < 20 && Math.abs(window.scrollY - dest) > 2; i++) await wait(80);
    // A page that isn't being drawn never finishes a smooth scroll, so jump.
    if (Math.abs(window.scrollY - dest) > 2) window.scrollTo({ top: dest, behavior: 'instant' });
    await wait(450);
    aim(node, 0); // the page may have shifted under it
    node.classList.add('tour-target');
  }

  // press clicks a button as a visitor would and waits for the page to
  // finish what the click started.
  async function press(button) {
    if (!button || button.disabled) return;
    pointer.classList.add('press');
    await wait(160);
    button.click();
    pointer.classList.remove('press');
    for (let i = 0; i < 200 && button.textContent === 'Working'; i++) await wait(100);
    await wait(300);
  }

  function finish() {
    document.querySelector('.tour-target')?.classList.remove('tour-target');
    document.body.classList.remove('touring');
    pointer.hidden = true;
    bar.hidden = true;
    spot.hidden = true;
    lit = [];
    run = null;
    try { localStorage.setItem(SEEN, '1'); } catch { /* private browsing */ }
  }

  async function start() {
    if (run) return;
    run = { paused: false, next: false, stopped: false };
    q('#tour-pause').textContent = 'Pause';
    document.body.classList.add('touring');
    pointer.style.transform = `translate(${Math.round(window.innerWidth / 2)}px, ${Math.round(window.innerHeight / 2)}px)`;
    Object.assign(spot.style, { left: '50%', top: '40%', width: '0px', height: '0px' });
    pointer.hidden = false;
    bar.hidden = false;
    spot.hidden = false;
    q('#tour-say').textContent = 'Setting up a new customer';
    q('#tour-count').textContent = '';
    try {
      await press(q('[data-act="reset"]'));
      for (const [i, step] of steps.entries()) {
        if (step.tab) showTab(step.tab);
        const node = step.at();
        if (!node) continue;
        await pointAt(node);
        q('#tour-say').textContent = step.say;
        q('#tour-count').textContent = `${i + 1} of ${steps.length}`;
        run.next = false;
        if (step.press) {
          await press(node);
          aim(node, 0); // what the press showed may have moved the button
          if (step.show) light([node, ...step.show()], 0);
        }
        await wait(900 + step.say.split(' ').length * 230, true);
        if (step.after) await step.after();
      }
    } catch (err) {
      if (!(err instanceof Stopped)) throw err;
    } finally {
      finish();
    }
  }

  q('#tour-pause').addEventListener('click', (e) => {
    if (!run) return;
    run.paused = !run.paused;
    e.target.textContent = run.paused ? 'Carry on' : 'Pause';
  });
  q('#tour-next').addEventListener('click', () => {
    if (run) Object.assign(run, { next: true, paused: false }), (q('#tour-pause').textContent = 'Pause');
  });
  q('#tour-skip').addEventListener('click', () => { if (run) run.stopped = true; });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && run) run.stopped = true; });
  q('#tour-start').addEventListener('click', start);

  // First visit: play it once the page has drawn.
  let seen = false;
  try { seen = localStorage.getItem(SEEN) === '1'; } catch { /* private browsing */ }
  if (!seen) {
    const ready = setInterval(() => {
      if (typeof state !== 'undefined' && state) {
        clearInterval(ready);
        setTimeout(start, 700);
      }
    }, 100);
  }
})();
