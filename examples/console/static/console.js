// The page draws whatever /api/state says and nothing else, so it can't
// drift from what writgate actually did.
'use strict';

const $ = (id) => document.getElementById(id);
const money = (minor) => '£' + (minor / 100).toFixed(2);
let state = null;

function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props || {});
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

// keyed keeps the nodes of a list between draws, so only new rows animate in.
function keyed(list, items, key, make, update) {
  const old = new Map([...list.children].map((n) => [n.dataset.key, n]));
  const wanted = [];
  for (const item of items) {
    const k = String(key(item));
    let node = old.get(k);
    if (!node) {
      node = make(item);
      node.dataset.key = k;
      if (list.dataset.drawn) {
        node.classList.add('enter');
        node.addEventListener('animationend', () => node.classList.remove('enter'), { once: true });
      }
    }
    update(node, item);
    wanted.push(node);
  }
  // Putting a row back where it already is would replay its animation.
  const same = wanted.length === list.children.length && wanted.every((n, i) => n === list.children[i]);
  if (!same) list.replaceChildren(...wanted);
  list.dataset.drawn = '1';
}

function setText(node, text) {
  if (node.textContent === text) return;
  const first = node.textContent === '';
  node.textContent = text;
  if (!first) {
    node.classList.remove('changed');
    void node.offsetWidth; // restart the animation
    node.classList.add('changed');
  }
}

function say(id, text, tone) {
  const node = $(id);
  node.textContent = text;
  node.classList.toggle('bad', tone === 'bad');
  node.classList.toggle('good', tone === 'good');
}

async function post(path, body) {
  const res = await fetch('/api/' + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body || {}),
  });
  const out = await res.json();
  if (out.state) draw(out.state);
  if (out.error) throw new Error(out.error);
  return out.result;
}

const short = (hash) => (hash ? hash.slice(7, 15) : '');
const pretty = (raw) => { try { return JSON.stringify(JSON.parse(raw), null, 2); } catch { return raw; } };

// What each record says, as a headline and a line of explanation.
function story(r) {
  const amount = r.arguments && r.arguments.amount ? ` for ${money(r.arguments.amount)}` : '';
  switch (r.type) {
    case 'intent': return [`The agent called ${r.tool}${amount}`, `Allowed by the rule "${r.rule}". Written before anything was sent`];
    case 'denied': return [`The agent called ${r.tool}${amount}`, `Refused: ${r.rule}. Nothing was sent`];
    case 'recovered':
      if (r.result === 'applied') return [`writgate asked the API about ${r.tool}`, `It happened: ${r.error}`];
      if (r.result === 'not_applied') return [`writgate asked the API about ${r.tool}`, `It did not happen: ${r.error}`];
      return [`writgate tried to ask the API about ${r.tool}`, `Still unknown: ${r.error}`];
    case 'outcome':
      if (r.result === 'completed') return [`The API answered ${r.response ? r.response.status : ''}`, `${r.tool} went through`];
      if (r.result === 'not_sent') return [`${r.tool} was not sent`, r.error || ''];
      return ['No answer came back', `Whether ${r.tool} happened is unknown`];
    default: return [r.tool || 'A line that is not a record', ''];
  }
}

// The side panel: the same records told two ways.
function showTab(name) {
  for (const t of ['story', 'chain']) {
    $('tab-' + t).setAttribute('aria-selected', String(t === name));
    $('pane-' + t).hidden = t !== name;
  }
}
for (const t of ['story', 'chain']) $('tab-' + t).addEventListener('click', () => showTab(t));

function openRecord(seq) {
  showTab('chain');
  const li = [...$('pane-chain').children].find((n) => n.dataset.key === String(seq));
  if (!li) return;
  li.querySelector('.detail').hidden = false;
  li.querySelector('.cell').setAttribute('aria-expanded', 'true');
  $('panel').scrollTop = li.offsetTop - 60;
}

function light(li, on) {
  li.classList.toggle('lit', on);
  if (li.previousElementSibling) li.previousElementSibling.classList.toggle('src', on);
}

function drawPanel(s, records) {
  const grew = records.length > Number($('panel').dataset.count || 0);
  $('panel').dataset.count = records.length;
  $('panel-empty').hidden = records.length > 0;

  keyed($('pane-story'), records, (r) => r.seq, (r) => {
    const jump = el('button', null, `Record ${r.seq}`);
    jump.addEventListener('click', () => openRecord(r.seq));
    return el('li', null, el('time'), el('span', { className: 'what' }), el('span', { className: 'why' }), jump);
  }, (li, r) => {
    const [what, why] = story(r);
    const edited = s.tampered === r.seq;
    li.className = [r.type, r.result === 'unknown' ? 'unknown' : '', edited ? 'edited' : '', li.classList.contains('enter') ? 'enter' : ''].join(' ').trim();
    li.querySelector('time').textContent = (r.time || '').slice(11, 19);
    li.querySelector('.what').textContent = what;
    li.querySelector('.why').textContent = edited ? `${why}. This record was edited by hand` : why;
  });

  keyed($('pane-chain'), records, (r) => r.seq, (r) => {
    const detail = el('div', { className: 'detail', hidden: true });
    const cell = el('button', { className: 'cell' });
    cell.setAttribute('aria-expanded', 'false');
    cell.addEventListener('click', () => {
      detail.hidden = !detail.hidden;
      cell.setAttribute('aria-expanded', String(!detail.hidden));
    });
    const li = el('li', null, el('span', { className: 'joint' }), cell, detail);
    for (const [on, off] of [['mouseenter', 'mouseleave'], ['focusin', 'focusout']]) {
      li.addEventListener(on, () => light(li, true));
      li.addEventListener(off, () => light(li, false));
    }
    return li;
  }, (li, r) => {
    const next = records[r.seq];
    li.classList.toggle('broken', !r.link_ok);
    li.classList.toggle('breaks', Boolean(next) && !next.link_ok);
    li.classList.toggle('edited', s.tampered === r.seq);
    li.querySelector('.joint').hidden = r.seq === 1;
    li.querySelector('.cell').replaceChildren(
      el('span', { className: 'n' }, `Record ${r.seq}`), el('span', { className: 'kind' }, r.type),
      el('span', { className: 'fp' }, ...(r.seq === 1
        ? ['The first record, so it carries nothing. Its fingerprint is ', el('code', { className: 'own' }, short(r.hash))]
        : ['Carries ', el('code', { className: 'prev' }, short(r.prev) || 'nothing'), ' and its own fingerprint is ', el('code', { className: 'own' }, short(r.hash))])));
    const rows = [];
    if (r.seq > 1) {
      rows.push(el('dt', null, `The fingerprint it carries, which should be record ${r.seq - 1}'s`), el('dd', null, r.prev || 'none'),
        el('dt', null, `Does it match record ${r.seq - 1} as the file stands?`),
        el('dd', { className: 'plainly' + (r.link_ok ? '' : ' bad') }, r.link_ok ? 'Yes' : `No. Record ${r.seq - 1} has changed since this was written`));
    }
    rows.push(el('dt', null, next ? `Its own fingerprint, which record ${r.seq + 1} carries` : 'Its own fingerprint, which the next record will carry'), el('dd', null, r.hash));
    li.querySelector('.detail').replaceChildren(el('dl', null, ...rows), el('pre', { className: 'block' }, pretty(r.raw)));
  });

  if (grew && $('panel').dataset.drawn) $('panel').scrollTop = $('panel').scrollHeight;
  $('panel').dataset.drawn = '1';
}

// The crash scene's evidence: what writgate did on starting, and what the
// API holds when asked directly.
function drawEvidence(s, records) {
  const ev = s.recovery;
  $('evidence').hidden = !ev;
  if (!ev) return;
  const intent = records.find((r) => r.type === 'intent' && r.request && r.request.idempotency_key === ev.key);
  const settled = intent && records.filter((r) => r.type === 'recovered' && r.intent_seq === intent.seq).pop();
  const held = ev.held || [];
  const rows = [
    ['The interrupted refund', intent ? `Record ${intent.seq}, sent under the key ${ev.key}` : `Sent under the key ${ev.key}`, ''],
    ['What the API holds under that key, asked directly', held.length === 0 ? 'Nothing'
      : held.map((h) => `${h.id} for ${money(h.amount)}`).join(', '), held.length > 1 ? 'bad' : ''],
  ];
  if (ev.restarted) {
    rows.push(['What writgate sent the API on starting', (ev.asked || []).length === 0 ? 'Nothing got through' : ev.asked.join(', '), ''],
      ['Requests among those that could move money', String(ev.writes), ev.writes === 0 ? 'good' : 'bad']);
  }
  if (settled) {
    const agrees = (settled.result === 'applied') === (held.length > 0);
    rows.push([`What the log now says, in record ${settled.seq}`, `${settled.result.replace('_', ' ')}: ${settled.error}`, settled.result === 'unknown' ? 'bad' : ''],
      ['Do the log and the API agree?', settled.result === 'unknown' ? 'Not yet known' : agrees ? 'Yes' : 'No', agrees && settled.result !== 'unknown' ? 'good' : 'bad']);
  }
  keyed($('evidence-facts'), rows, (row) => row[0], () => el('div', null, el('dt'), el('dd')), (div, [label, value, tone]) => {
    div.firstChild.textContent = label;
    setText(div.lastChild, value);
    div.lastChild.classList.toggle('good', tone === 'good');
    div.lastChild.classList.toggle('bad', tone === 'bad');
  });
  setText($('verify-out'), ev.verify);
}

function draw(s) {
  state = s;

  keyed($('mapping'), s.tools, (t) => t.name, () => el('li', { className: 'mapping' }), (li, t) => {
    li.replaceChildren(
      el('span', { className: 'code' }, el('span', { className: 'verb' }, t.method), t.path),
      el('span', null, el('code', null, t.name), el('span', { className: 'what' }, t.description || '')));
  });

  keyed($('switches'), s.tools, (t) => t.name, (t) => {
    const button = el('button', { className: 'quiet' });
    button.addEventListener('click', () => run(button, () => post('policy', { tool: t.name, allow: button.dataset.allow === '1' })));
    return el('li', null, el('code', { className: 'name' }, t.name), button, el('span', { className: 'why' }));
  }, (li, t) => {
    li.classList.toggle('hidden', !t.allowed);
    const button = li.querySelector('button');
    button.textContent = t.allowed ? 'Hide' : 'Allow';
    button.dataset.allow = t.allowed ? '0' : '1';
    li.querySelector('.why').textContent = (t.allowed ? 'The agent can see it: ' : 'Hidden from the agent: ') + t.rule;
  });
  setText($('policy-text'), s.policy_text);

  const charges = s.charges || [];
  keyed($('charges').tBodies[0], charges, (c) => c.id, () => el('tr', null,
    el('td'), el('td', { className: 'money' }), el('td', { className: 'money' })), (tr, c) => {
    tr.cells[0].textContent = c.description;
    tr.cells[1].textContent = money(c.amount);
    setText(tr.cells[2], money(c.amount_refunded));
  });

  const records = s.records || [];
  drawPanel(s, records);
  drawEvidence(s, records);
  const v = s.verify;
  const verdict = $('verdict');
  verdict.classList.toggle('bad', !v.ok);
  if (records.length === 0) verdict.textContent = 'Nothing to check yet';
  else if (v.ok) verdict.textContent = `Intact: all ${records.length} records follow one another`;
  else verdict.textContent = 'Tampered or damaged';
  keyed($('problems'), v.ok ? [] : v.problems, (p) => p, () => el('li'), (li, p) => { li.textContent = p; });

  // Recovery: the £40 charge is the one the crash scene refunds.
  const big = charges.find((c) => c.amount === 4000);
  const unknown = (v.unknown || []).length > 0;
  const settled = records.filter((r) => r.type === 'recovered' && r.result !== 'unknown').pop();
  const blocked = records.length > 0 && records[records.length - 1].type === 'recovered' && records[records.length - 1].result === 'unknown';
  if (big) {
    setText($('api-says'), big.amount_refunded > 0 ? `${money(big.amount_refunded)} of the ${money(big.amount)} charge is refunded` : 'Nothing refunded on the £40.00 charge');
  }
  const logSays = $('log-says');
  logSays.classList.toggle('bad', unknown);
  logSays.classList.toggle('good', !unknown && Boolean(settled));
  if (unknown) setText(logSays, 'A refund was sent and its result is unknown');
  else if (settled) setText(logSays, `The interrupted refund was ${settled.result.replace('_', ' ')}`);
  else setText(logSays, 'No interrupted calls');
  enable('crash', !unknown && !s.tampered);
  enable('restart-down', unknown && !blocked);
  enable('retry', unknown && blocked);
  enable('restart-up', unknown);

  const sec = s.secrets;
  $('secret-api').textContent = sec.api_requests === 0 ? 'No requests yet'
    : sec.api_saw_key ? `Yes, on the ${sec.api_requests} sent so far (key ${sec.key_hint})` : 'No';
  const inLog = $('secret-log');
  inLog.textContent = `${sec.in_log}, in ${sec.log_bytes.toLocaleString()} bytes of log`;
  inLog.classList.toggle('good', sec.in_log === 0 && sec.log_bytes > 0);
  inLog.classList.toggle('bad', sec.in_log > 0);
  $('secret-tools').textContent = `${sec.tools_asked} of ${s.tools.length}`;

  enable('restore', Boolean(s.tampered));
  enable('tamper', !s.tampered && records.length > 1);
}

function enable(act, on) {
  for (const b of document.querySelectorAll(`[data-act="${act}"]`)) b.disabled = !on;
}

// run disables a button while its action is in flight and shows a failure
// next to where it was pressed.
async function run(button, action, sayId) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = 'Working';
  try {
    await action();
  } catch (err) {
    if (sayId) say(sayId, err.message, 'bad');
  } finally {
    button.textContent = label;
    button.disabled = false;
    if (state) draw(state);
  }
}

const key = (prefix) => prefix + '-' + Math.random().toString(36).slice(2, 8);

function showResult(id, result, good) {
  if (result.refused) say(id, 'The agent was told: ' + result.text, 'bad');
  else say(id, good(result), 'good');
}

const actions = {
  reset: ['reset-note', async () => {
    await post('reset');
    for (const id of ['log-said', 'chain-said', 'recovery-said', 'transport-said']) say(id, '');
    say('reset-note', 'A new customer, charged twice');
  }],
  refund: ['log-said', async () => {
    showTab('story');
    const pair = state.charges.filter((c) => c.amount === 1250);
    const target = pair.find((c) => c.amount_refunded === 0);
    if (pair.some((c) => c.amount_refunded > 0) || !target) {
      say('log-said', 'The duplicate is already refunded', 'good');
      return;
    }
    const result = await post('call', { tool: 'create_refund', args: { charge_id: target.id, reason: 'duplicate', 'Idempotency-Key': key('refund') } });
    showResult('log-said', result, () => `The agent refunded ${money(1250)}. Two records were written: the intent, then the outcome`);
  }],
  charge: ['log-said', async () => {
    showTab('story');
    const result = await post('call', { tool: 'create_charge', args: { customer_id: state.customer, amount: 1000, 'Idempotency-Key': key('charge') } });
    showResult('log-said', result, () => 'The policy allows create_charge now, so the customer was charged £10.00');
  }],
  tamper: ['chain-said', async () => {
    const note = await post('tamper', {});
    openRecord(note.seq);
    say('chain-said', `Record ${note.seq} was changed in the file: ${note.what}. Record ${note.seq + 1} still carries the old fingerprint`, 'bad');
  }],
  restore: ['chain-said', async () => {
    const seq = state.tampered;
    await post('restore');
    openRecord(seq);
    say('chain-said', 'The record is back as it was written', 'good');
  }],
  crash: ['recovery-said', async () => {
    showTab('story');
    const big = state.charges.find((c) => c.amount === 4000);
    await post('crash', { args: { charge_id: big.id, amount: 500, 'Idempotency-Key': key('goodwill') } });
    say('recovery-said', 'writgate was killed. The API made the refund, and the log only has the intent', 'bad');
  }],
  'restart-down': ['recovery-said', async () => {
    showTab('story');
    await post('restart', { reachable: false });
    say('recovery-said', "writgate is back, but it couldn't reach the API to ask. The refund stays unknown", 'bad');
  }],
  retry: ['recovery-said', async () => {
    showTab('story');
    const args = { ...state.pending.args, 'Idempotency-Key': key('retry') };
    const result = await post('call', { tool: 'create_refund', args });
    showResult('recovery-said', result, () => 'The retry went through');
  }],
  'restart-up': ['recovery-said', async () => {
    showTab('story');
    await post('restart', { reachable: true });
    say('recovery-said', 'On starting, writgate asked the API for a refund with that Idempotency-Key and found it. Nothing was sent twice', 'good');
  }],
  stdio: ['transport-said', async () => {
    showTab('story');
    const result = await post('call', { tool: 'get_charge', args: { charge_id: state.charges[0].id } });
    showResult('transport-said', result, () => 'Answered over stdio, and written to the same log');
  }],
  http: ['transport-said', async () => {
    showTab('story');
    const result = await post('call', { tool: 'get_charge', transport: 'http', args: { charge_id: state.charges[0].id } });
    showResult('transport-said', result, () => `Answered over HTTP with the key. The same request without the key got ${result.unauthorized}`);
  }],
};

for (const button of document.querySelectorAll('[data-act]')) {
  const [sayId, action] = actions[button.dataset.act];
  button.addEventListener('click', () => run(button, action, sayId));
}

// Sections ease in as they are reached, and the list on the left follows.
const links = new Map([...document.querySelectorAll('nav a')].map((a) => [a.hash.slice(1), a]));
const sections = [...document.querySelectorAll('main section')];
if ('IntersectionObserver' in window) {
  const reveal = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (e.isIntersecting) {
        e.target.classList.add('seen');
        reveal.unobserve(e.target);
      }
    }
  }, { rootMargin: '0px 0px -12% 0px' });
  for (const s of sections) {
    s.classList.add('reveal');
    reveal.observe(s);
  }
  const here = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (e.isIntersecting) {
        for (const a of links.values()) a.classList.remove('here');
        links.get(e.target.id)?.classList.add('here');
      }
    }
  }, { rootMargin: '-30% 0px -60% 0px' });
  for (const s of sections) here.observe(s);
}

fetch('/api/state').then((r) => r.json()).then((out) => draw(out.state));
