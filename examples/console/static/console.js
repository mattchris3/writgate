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
      if (list.dataset.drawn) node.classList.add('enter');
    }
    update(node, item);
    wanted.push(node);
  }
  list.replaceChildren(...wanted);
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

// What each record says, in a few plain words.
function summary(r) {
  switch (r.type) {
    case 'intent': return `${r.tool}, about to be sent (${r.rule})`;
    case 'denied': return `${r.tool}, refused (${r.rule})`;
    case 'recovered': return `${r.tool}, settled as ${r.result.replace('_', ' ')}`;
    case 'outcome':
      if (r.result === 'completed') return `${r.tool}, the API answered ${r.response ? r.response.status : ''}`;
      if (r.result === 'not_sent') return `${r.tool}, not sent`;
      return `${r.tool}, no answer came back`;
    default: return r.tool || '';
  }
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
  $('log-empty').hidden = records.length > 0;
  keyed($('records'), records, (r) => r.seq, (r) => {
    const raw = el('pre', { className: 'block raw', hidden: true });
    const more = el('button', { className: 'quiet' }, 'Show');
    more.addEventListener('click', () => {
      raw.hidden = !raw.hidden;
      more.textContent = raw.hidden ? 'Show' : 'Hide';
    });
    return el('li', null, el('span', { className: 'seq' }, String(r.seq)),
      el('span', { className: 'kind' }), el('span', { className: 'what' }), more, raw);
  }, (li, r) => {
    const unknown = r.type === 'outcome' && r.result === 'unknown';
    li.className = [r.type, unknown ? 'unknown' : '', s.tampered === r.seq ? 'edited' : '', li.classList.contains('enter') ? 'enter' : ''].join(' ').trim();
    li.querySelector('.kind').textContent = r.type;
    li.querySelector('.what').textContent = summary(r) + (s.tampered === r.seq ? ' (edited by hand)' : '');
    li.querySelector('.raw').textContent = JSON.stringify(JSON.parse(r.raw), null, 2);
  });

  keyed($('links'), records, (r) => r.seq, () => el('li', null,
    el('span', { className: 'joint' }), el('span', { className: 'cell' })), (li, r) => {
    li.classList.toggle('broken', !r.link_ok);
    li.classList.toggle('edited', s.tampered === r.seq);
    li.querySelector('.joint').hidden = r.seq === 1;
    li.querySelector('.cell').replaceChildren(`Record ${r.seq}`, el('small', null, r.hash.slice(7, 15)));
  });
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
    const result = await post('call', { tool: 'create_charge', args: { customer_id: state.customer, amount: 1000, 'Idempotency-Key': key('charge') } });
    showResult('log-said', result, () => 'The policy allows create_charge now, so the customer was charged £10.00');
  }],
  tamper: ['chain-said', async () => {
    const records = state.records;
    const target = records.find((r) => /"amount":(?!1[,}])\d+/.test(r.raw) && r.seq < records.length) || records[0];
    await post('tamper', { seq: target.seq });
    say('chain-said', `Record ${target.seq} was changed in the file. Record ${target.seq + 1} still carries the old fingerprint`, 'bad');
  }],
  restore: ['chain-said', async () => {
    await post('restore');
    say('chain-said', 'The record is back as it was written', 'good');
  }],
  crash: ['recovery-said', async () => {
    const big = state.charges.find((c) => c.amount === 4000);
    await post('crash', { args: { charge_id: big.id, amount: 500, 'Idempotency-Key': key('goodwill') } });
    say('recovery-said', 'writgate was killed. The API made the refund, and the log only has the intent', 'bad');
  }],
  'restart-down': ['recovery-said', async () => {
    await post('restart', { reachable: false });
    say('recovery-said', "writgate is back, but it couldn't reach the API to ask. The refund stays unknown", 'bad');
  }],
  retry: ['recovery-said', async () => {
    const args = { ...state.pending.args, 'Idempotency-Key': key('retry') };
    const result = await post('call', { tool: 'create_refund', args });
    showResult('recovery-said', result, () => 'The retry went through');
  }],
  'restart-up': ['recovery-said', async () => {
    await post('restart', { reachable: true });
    say('recovery-said', 'On starting, writgate asked the API for a refund with that Idempotency-Key and found it. Nothing was sent twice', 'good');
  }],
  stdio: ['transport-said', async () => {
    const result = await post('call', { tool: 'get_charge', args: { charge_id: state.charges[0].id } });
    showResult('transport-said', result, () => 'Answered over stdio, and written to the same log');
  }],
  http: ['transport-said', async () => {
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
