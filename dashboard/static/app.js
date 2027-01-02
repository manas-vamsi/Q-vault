// Q-Vault dashboard. File names and log text come from outside, so every
// value is written with textContent, never as HTML.
'use strict';

const $ = (id) => document.getElementById(id);
const KEY = 'qvault-token'; // kept for this browser tab only

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function when(iso) {
  const d = new Date(iso);
  return isNaN(d) ? iso || '' : d.toLocaleString();
}

async function api(path, options = {}) {
  const response = await fetch('/api/' + path, {
    ...options,
    headers: { Authorization: 'Bearer ' + sessionStorage.getItem(KEY), ...(options.headers || {}) },
  });
  if (response.status === 401) {
    signOut('That token was not accepted.');
    throw new Error('not signed in');
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : 'Request failed (' + response.status + ')');
  return body;
}

function signOut(message) {
  sessionStorage.removeItem(KEY);
  $('app').hidden = true;
  $('gate').hidden = false;
  $('gate-error').textContent = message || '';
  $('token').focus();
}

function fill(tbody, rows, columns, emptyText) {
  tbody.replaceChildren();
  if (!rows.length) {
    const cell = el('td', emptyText, 'empty');
    cell.colSpan = columns;
    const row = el('tr');
    row.append(cell);
    tbody.append(row);
  }
  return rows.length > 0;
}

function showResult(prefix, good, verdict, output) {
  const box = $(prefix + '-result');
  box.hidden = false;
  box.className = 'result ' + (good ? 'good' : 'bad');
  $(prefix + '-verdict').textContent = verdict;
  $(prefix + '-output').textContent = output || '';
}

// Runs one action behind a button, which is disabled while it runs.
async function busy(button, work) {
  const label = button.textContent;
  button.disabled = true;
  button.textContent = 'Working…';
  try {
    await work();
  } finally {
    button.disabled = false;
    button.textContent = label;
  }
}

async function loadSummary() {
  const s = await api('summary');
  $('t-documents').textContent = s.documents.toLocaleString();
  $('t-batches').textContent = s.batches.toLocaleString();
  $('t-last').textContent = s.last_sealed ? when(s.last_sealed) : 'Nothing sealed yet';
  $('t-log').textContent = s.log_on ? 'On' : 'Off (QVAULT_AUDIT_DIR is not set)';
  $('seal-section').hidden = s.seal_folders.length === 0;
  $('seal-folder').replaceChildren(...s.seal_folders.map((name) => el('option', name)));
  return s;
}

async function loadBatches() {
  const rows = await api('batches');
  const body = $('batches');
  if (!fill(body, rows, 4, 'No batches yet. Run qvault seal on a folder.')) return;
  for (const b of rows) {
    const tr = el('tr');
    tr.append(el('td', '#' + b.seq), el('td', when(b.sealed_at)), el('td', (b.leaves || 0).toLocaleString(), 'num'), el('td', b.root, 'mono'));
    body.append(tr);
  }
}

async function loadAlerts() {
  const list = await api('alerts');
  const tile = $('t-alerts');
  tile.textContent = list.length;
  tile.className = 'value ' + (list.length ? 'bad' : 'good');
  const ul = $('alerts');
  ul.replaceChildren();
  if (!list.length) ul.append(el('li', 'Nothing suspicious in the last 24 hours.'));
  for (const a of list) {
    const li = el('li', null, a.severity === 'high' ? 'high' : 'medium');
    li.append(el('strong', (a.severity === 'high' ? 'High: ' : 'Medium: ') + a.rule), el('span', ' ' + a.what));
    li.append(el('span', [when(a.time), a.who, a.remote].filter(Boolean).join(' · '), 'meta'));
    ul.append(li);
  }
}

async function loadEvents() {
  const result = $('f-result').value;
  // Each command logs "started" and then how it ended; show only the ending unless asked.
  const query = new URLSearchParams({ user: $('f-user').value.trim(), action: $('f-action').value, result, hide_started: result !== 'started' });
  const rows = await api('events?' + query);
  const body = $('events');
  if (!fill(body, rows, 7, 'No activity matches.')) return;
  for (const e of rows) {
    const tr = el('tr');
    const outcome = el('td');
    outcome.append(el('span', e.result === 'ok' ? 'OK' : e.result === 'fail' ? 'Failed' : e.result, 'tag ' + (e.result || '')));
    if (e.detail) outcome.append(el('div', e.detail, 'muted'));
    tr.append(el('td', when(e.time)), el('td', e.user), el('td', e.host), el('td', e.remote || 'this machine'),
      el('td', e.action), el('td', e.target || '', 'mono'), outcome);
    body.append(tr);
  }
}

async function refresh() {
  const error = $('error');
  error.hidden = true;
  try {
    const s = await loadSummary();
    await loadBatches();
    if (s.log_on) {
      await Promise.all([loadAlerts(), loadEvents()]);
    } else {
      $('t-alerts').textContent = '–';
      $('alerts').replaceChildren(el('li', 'The activity log is off, so there is nothing to watch.'));
      fill($('events'), [], 7, 'The activity log is off.');
    }
    $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString();
  } catch (err) {
    if (err.message === 'not signed in') return;
    error.textContent = err.message;
    error.hidden = false;
  }
}

function start() {
  $('gate').hidden = true;
  $('app').hidden = false;
  refresh();
}

$('gate').addEventListener('submit', (event) => {
  event.preventDefault();
  sessionStorage.setItem(KEY, $('token').value.trim());
  $('token').value = '';
  start();
});
$('signout').addEventListener('click', () => signOut());
$('refresh').addEventListener('click', () => busy($('refresh'), refresh));
$('filters').addEventListener('submit', (event) => {
  event.preventDefault();
  loadEvents().catch((err) => fill($('events'), [], 7, err.message));
});

$('check-file').addEventListener('change', () => {
  const file = $('check-file').files[0];
  if (file && !$('check-name').value) $('check-name').value = file.name;
});
$('check-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const file = $('check-file').files[0];
  busy(event.submitter, async () => {
    try {
      const r = await api('verify?' + new URLSearchParams({ name: $('check-name').value.trim() }), { method: 'PUT', body: file });
      showResult('check', r.valid, r.valid ? 'Unchanged: this file matches its proof.' : 'Does not match: this file is not what was sealed.', r.output);
    } catch (err) {
      showResult('check', false, 'Could not check this file.', err.message);
    }
    if ($('t-log').textContent === 'On') loadEvents().catch(() => {});
  });
});

function healthButton(id, path, title) {
  $(id).addEventListener('click', () => busy($(id), async () => {
    try {
      const r = await api(path, { method: 'POST' });
      showResult('health', r.ok, title + (r.ok ? ': intact.' : ': PROBLEM FOUND.'), r.output);
    } catch (err) {
      showResult('health', false, title + ': could not run.', err.message);
    }
  }));
}
healthButton('check-register', 'check/register', 'Register of batches');
healthButton('check-log', 'check/log', 'Activity log');

$('seal-form').addEventListener('submit', (event) => {
  event.preventDefault();
  busy(event.submitter, async () => {
    try {
      const r = await api('seal', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ folder: $('seal-folder').value }) });
      showResult('seal', true, 'Sealed.', r.output);
      refresh();
    } catch (err) {
      showResult('seal', false, 'Sealing failed.', err.message);
    }
  });
});

if (sessionStorage.getItem(KEY)) start();
else signOut();
