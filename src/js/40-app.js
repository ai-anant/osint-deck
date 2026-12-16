'use strict';

/* ------------------------------------------------------------------ *
 * App state: workspaces, module picker, runner, tables, graph wiring.
 * ------------------------------------------------------------------ */

let WORKSPACES = loadJSON(LS_KEYS.workspaces, []);
let activeId = loadJSON(LS_KEYS.active, null);
let WS = null;
let running = false;
let checkedModules = new Set();
let moduleTypeShown = '';
let runCounter = { done: 0, total: 1 };
let toastTimer = null;

const TYPE_LABELS = { domain: 'Domain', ip: 'IP', asn: 'ASN', email: 'Email', username: 'Username', org: 'Organisation', auto: 'Auto-detect' };
const PIVOT_MAP = { hostname: 'domain' };

function newWorkspace(name) {
  const now = Date.now();
  return {
    id: 'ws-' + now.toString(36) + '-' + Math.random().toString(36).slice(2, 6),
    name: name || 'Untitled workspace', created: now, updated: now,
    type: 'domain', target: '', findings: [], nodes: [], edges: []
  };
}

function ensureWorkspace() {
  if (!Array.isArray(WORKSPACES)) WORKSPACES = [];
  WS = WORKSPACES.find(function (w) { return w.id === activeId; }) || WORKSPACES[0] || null;
  if (!WS) {
    WS = newWorkspace('Default');
    WORKSPACES.push(WS);
  }
  activeId = WS.id;
  if (!Array.isArray(WS.findings)) WS.findings = [];
  if (!Array.isArray(WS.nodes)) WS.nodes = [];
  if (!Array.isArray(WS.edges)) WS.edges = [];
  persist();
}

function persist() {
  if (!WS) return;
  WS.updated = Date.now();
  saveJSON(LS_KEYS.workspaces, WORKSPACES);
  saveJSON(LS_KEYS.active, WS.id);
}

function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(function () { el.classList.remove('show'); }, 3200);
}

function detectType(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'domain';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s)) return 'email';
  if (/^AS\d+$/i.test(s)) return 'asn';
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s) || s.indexOf(':') !== -1) return 'ip';
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(s)) return 'domain';
  return 'username';
}

function currentTarget() {
  const raw = $('#target').value.trim();
  const sel = $('#typeSel').value;
  const type = sel === 'auto' ? detectType(raw) : sel;
  return { type: type, target: raw, explicit: sel !== 'auto' };
}

function hasKeyFor(mod) {
  if (!mod.keyed) return true;
  if ((mod.apis || []).indexOf('shodan') !== -1) return !!(SETTINGS.shodanKey || '').trim();
  return true;
}
function pickMods(type) {
  return MODULES.filter(function (m) { return m.types.indexOf(type) !== -1 && (!m.keyed || hasKeyFor(m)); });
}

/* ---------------------------- module picker ---------------------------- */

function renderModules() {
  const cur = currentTarget();
  const type = cur.type;
  const box = $('#moduleList');
  if (type !== moduleTypeShown) {
    moduleTypeShown = type;
    checkedModules = new Set(MODULES.filter(function (m) { return m.types.indexOf(type) !== -1; }).map(function (m) { return m.id; }));
  }
  const applicable = MODULES.filter(function (m) { return m.types.indexOf(type) !== -1; });
  if (!applicable.length) {
    box.innerHTML = '<p class="empty">No modules for this entity type.</p>';
    return;
  }
  const groups = new Map();
  for (const m of applicable) {
    if (!groups.has(m.category)) groups.set(m.category, []);
    groups.get(m.category).push(m);
  }
  let h = '';
  for (const kv of groups) {
    h += '<div class="module-group"><h3>' + esc(kv[0]) + '</h3><div class="module-grid">';
    for (const m of kv[1]) {
      const checked = checkedModules.has(m.id) ? ' checked' : '';
      const badge = m.keyed ? '<span class="badge key">key</span>' : '<span class="badge api">' + esc((m.apis || [])[0] || 'links') + '</span>';
      h += '<label class="module" title="' + escAttr(m.desc) + '">' +
        '<input type="checkbox" data-mid="' + escAttr(m.id) + '"' + checked + '>' +
        '<span><span class="m-name">' + esc(m.name) + '</span><span class="m-desc">' + esc(m.desc) + '</span></span>' +
        '<span>' + badge + '</span></label>';
    }
    h += '</div></div>';
  }
  box.innerHTML = h;
  const hint = $('#typeHint');
  if (hint) hint.textContent = 'Entity type: ' + (TYPE_LABELS[type] || type) + (cur.explicit ? ' (chosen)' : ' (detected)') + '. ' + applicable.length + ' module(s) available.';
}
function escAttr(s) { return esc(s).replace(/\n/g, ' '); }

/* --------------------------- findings and graph ------------------------ */

const GRAPH_TYPES = ['domain', 'hostname', 'ip', 'asn', 'email', 'username', 'url', 'org'];

function ensureTargetNode() {
  if (!WS.target) return;
  const id = WS.type + ':' + WS.target;
  const existing = WS.nodes.find(function (n) { return n.id === id; });
  if (existing) existing.root = true;
  else WS.nodes.unshift({ id: id, t: WS.type, v: WS.target, root: true });
}

function graphAddFinding(f) {
  if (GRAPH_TYPES.indexOf(f.t) === -1) return;
  let id = f.t + ':' + f.v;
  if (f.t === 'hostname' && WS.type === 'domain' && f.v === WS.target) id = 'domain:' + f.v;
  if (!WS.nodes.some(function (n) { return n.id === id; })) {
    WS.nodes.push({ id: id, t: f.t === 'hostname' && id.indexOf('domain:') === 0 ? 'domain' : f.t, v: f.v, root: false });
  }
  if (!WS.target) return;
  const rootId = WS.type + ':' + WS.target;
  let from = rootId;
  const m = /^Resolved from (.+)$/.exec(f.d || '');
  if (m && WS.nodes.some(function (n) { return n.id === 'hostname:' + m[1]; })) from = 'hostname:' + m[1];
  if (from === id) return;
  if (!WS.edges.some(function (e) { return e.from === from && e.to === id && e.l === f.m; })) {
    WS.edges.push({ from: from, to: id, l: f.m });
  }
}

function addFindings(list) {
  for (const f of list) {
    const dup = WS.findings.some(function (x) { return x.t === f.t && x.v === f.v && x.m === f.m && x.d === f.d; });
    if (dup) continue;
    WS.findings.push(f);
    graphAddFinding(f);
  }
  persist();
}

function refreshDataViews() {
  renderFindings();
  Graph.setData(WS.nodes, WS.edges);
}

function renderFindings() {
  if (!WS) return;
  const sel = $('#findType');
  const prev = sel.value || 'all';
  const counts = {};
  WS.findings.forEach(function (f) { counts[f.t] = (counts[f.t] || 0) + 1; });
  let opts = '<option value="all">All types (' + WS.findings.length + ')</option>';
  Object.keys(counts).sort().forEach(function (t) {
    opts += '<option value="' + escAttr(t) + '">' + esc(t) + ' (' + counts[t] + ')</option>';
  });
  sel.innerHTML = opts;
  sel.value = (prev !== 'all' && counts[prev]) ? prev : 'all';

  const q = ($('#findFilter').value || '').toLowerCase();
  const tf = sel.value;
  const rows = WS.findings.filter(function (f) {
    if (tf !== 'all' && f.t !== tf) return false;
    if (!q) return true;
    return (f.v + ' ' + f.d + ' ' + f.m + ' ' + f.t).toLowerCase().indexOf(q) !== -1;
  });
  $('#findCount').textContent = rows.length + ' of ' + WS.findings.length + ' finding(s)';

  const body = $('#findBody');
  if (!rows.length) {
    body.innerHTML = '<tr><td colspan="6" class="empty">' + (WS.findings.length ? 'No findings match the filter.' : 'No findings yet. Run a scan from the Scanner view.') + '</td></tr>';
    return;
  }
  let h = '';
  for (const f of rows) {
    const safe = safeUrl(f.v);
    const valHtml = safe
      ? '<a href="' + escAttr(safe) + '" target="_blank" rel="noopener noreferrer">' + esc(f.v) + '</a>'
      : esc(f.v);
    const ptype = PIVOT_MAP[f.t] || f.t;
    const pivotable = (GRAPH_TYPES.indexOf(f.t) !== -1) && (['domain', 'hostname', 'ip', 'asn', 'email', 'username', 'org'].indexOf(f.t) !== -1);
    h += '<tr>' +
      '<td><span class="type-pill t-' + escAttr(f.t) + '">' + esc(f.t) + '</span></td>' +
      '<td class="val">' + valHtml + '</td>' +
      '<td>' + esc(f.d) + '</td>' +
      '<td class="mono">' + esc(f.m) + '</td>' +
      '<td class="mono small">' + esc(f.s || '') + '</td>' +
      '<td>' + (pivotable ? '<button class="small" data-pivot-t="' + escAttr(ptype) + '" data-pivot-v="' + escAttr(f.v) + '">pivot</button>' : '') + '</td>' +
      '</tr>';
  }
  body.innerHTML = h;
}

function pivotTo(type, value) {
  const sel = $('#typeSel');
  const targetType = PIVOT_MAP[type] || type;
  sel.value = targetType;
  $('#target').value = value;
  moduleTypeShown = '';
  renderModules();
  showView('scan');
  $('#target').focus();
  toast('Target set to ' + value + ' (' + (TYPE_LABELS[targetType] || targetType) + ')');
}

/* ------------------------------ workspaces ----------------------------- */

function renderWorkspaces() {
  const cur = $('#wsCurrent');
  if (!WS) return;
  cur.innerHTML =
    '<div class="card-head"><h2>' + esc(WS.name) + '</h2><div class="row">' +
    '<button class="small" id="wsRename">Rename</button>' +
    '<button class="small" id="wsExport">Export JSON</button>' +
    '</div></div>' +
    '<div class="row small">' +
    '<span class="type-pill">' + esc(TYPE_LABELS[WS.type] || WS.type) + '</span>' +
    '<span class="mono">' + (WS.target ? esc(WS.target) : 'no target yet') + '</span>' +
    '<span>' + WS.findings.length + ' finding(s)</span><span>' + WS.nodes.length + ' node(s)</span><span>' + WS.edges.length + ' edge(s)</span>' +
    '</div>' +
    '<p class="tiny" style="margin:8px 0 0">Updated ' + esc(fmtTime(WS.updated)) + '. Saved automatically in this browser (localStorage).</p>';

  const list = $('#wsList');
  const sorted = WORKSPACES.slice().sort(function (a, b) { return b.updated - a.updated; });
  let h = '';
  for (const w of sorted) {
    const active = w.id === WS.id;
    h += '<div class="ws-item' + (active ? ' active' : '') + '">' +
      '<span class="ws-name">' + esc(w.name) + '</span>' +
      '<span class="ws-meta">' + (w.target ? esc(w.target) : 'empty') + ' · ' + w.findings.length + ' findings</span>' +
      '<span class="spacer"></span>' +
      (active ? '<span class="badge">active</span>' : '<button class="small" data-ws-act="switch" data-id="' + escAttr(w.id) + '">Switch</button>') +
      '<button class="small" data-ws-act="export" data-id="' + escAttr(w.id) + '">Export</button>' +
      '<button class="small danger" data-ws-act="delete" data-id="' + escAttr(w.id) + '">Delete</button>' +
      '</div>';
  }
  list.innerHTML = h;

  const rn = $('#wsRename');
  if (rn) rn.addEventListener('click', renameWorkspace);
}

function renameWorkspace() {
  if (!WS) return;
  const name = window.prompt('Workspace name', WS.name);
  if (name && name.trim()) { WS.name = name.trim(); persist(); renderWorkspaces(); }
}

function exportWorkspace(w) {
  const payload = {
    exported_at: new Date().toISOString(),
    workspace: { name: w.name, type: w.type, target: w.target, created: w.created, updated: w.updated },
    findings: w.findings,
    graph: { nodes: w.nodes.map(function (n) { return { id: n.id, type: n.t, value: n.v, root: !!n.root }; }), edges: w.edges }
  };
  download(slug(w.name) + '.json', JSON.stringify(payload, null, 2), 'application/json');
  toast('Workspace exported');
}

function slug(s) { return String(s || 'osint-deck').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'osint-deck'; }

function download(name, text, mime) {
  const blob = new Blob([text], { type: mime || 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 400);
}

/* ------------------------------- run log ------------------------------- */

function addLog(kind, name, detail) {
  const ul = $('#log');
  const li = document.createElement('li');
  const markChar = kind === 'ok' ? '✓' : kind === 'fail' ? '✕' : kind === 'skip' ? '–' : '…';
  const markCls = kind === 'ok' ? 'ok' : kind === 'fail' ? 'fail' : 'run';
  li.innerHTML = '<span class="when">' + new Date().toTimeString().slice(0, 8) + '</span>' +
    '<span class="mark ' + markCls + '">' + markChar + '</span>' +
    '<span class="lname">' + esc(name) + '</span>' +
    '<span class="detail">' + esc(detail || '') + '</span>';
  ul.appendChild(li);
  while (ul.children.length > 300) ul.removeChild(ul.firstChild);
  li.scrollIntoView({ block: 'nearest' });
  return li;
}

function updateLog(li, kind, detail) {
  if (!li) return;
  const mark = li.querySelector('.mark');
  if (mark) {
    mark.className = 'mark ' + (kind === 'ok' ? 'ok' : 'fail');
    mark.textContent = kind === 'ok' ? '✓' : '✕';
  }
  const d = li.querySelector('.detail');
  if (d) d.textContent = detail || '';
}

function setProgress(pct) {
  $('#progressFill').style.width = clamp(pct, 0, 100).toFixed(0) + '%';
}

function setRunning(v) {
  running = v;
  $('#runFull').disabled = v;
  $('#runSel').disabled = v;
  $('#statusText').textContent = v ? 'Scan running…' : 'Idle';
}

/* ------------------------------- runner -------------------------------- */

async function runModule(mod, type, target) {
  const li = addLog('run', mod.name, 'running…');
  const t0 = performance.now();
  try {
    const ctx = newCtx(type, target, mod);
    const findings = (await mod.run(ctx)) || [];
    for (const f of findings) {
      f.m = mod.id;
      f.s = (mod.apis || []).join(', ');
      f.ts = Date.now();
    }
    addFindings(findings);
    updateLog(li, 'ok', findings.length + ' finding(s), ' + Math.round(performance.now() - t0) + ' ms');
    refreshDataViews();
    return { ok: true, count: findings.length };
  } catch (err) {
    const msg = (err && err.message) ? err.message : String(err);
    updateLog(li, 'fail', msg + ' [' + Math.round(performance.now() - t0) + ' ms]');
    return { ok: false, error: msg };
  }
}

function beginWorkspaceFor(type, target) {
  if (WS.target && (WS.target !== target || WS.type !== type)) {
    WS = newWorkspace(type + ': ' + target);
    WS.type = type;
    WS.target = target;
    WORKSPACES.push(WS);
    activeId = WS.id;
  } else {
    WS.type = type;
    WS.target = target;
    if (!WS.findings.length && (!WS.name || WS.name === 'Default' || WS.name === 'Untitled workspace')) WS.name = type + ': ' + target;
  }
  ensureTargetNode();
  persist();
  renderWorkspaces();
}

function uniqueIPs() {
  const seen = new Set();
  const out = [];
  for (const f of WS.findings) {
    if (f.t !== 'ip') continue;
    /* IPv4 only: RDAP and InternetDB do not serve IPv6 well enough to chain on. */
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(f.v)) continue;
    if (seen.has(f.v)) continue;
    seen.add(f.v);
    out.push(f.v);
  }
  return out;
}

async function runList(type, target, mods) {
  const skip = MODULES.filter(function (m) { return m.types.indexOf(type) !== -1 && m.keyed && !hasKeyFor(m); });
  for (const m of skip) addLog('skip', m.name, 'skipped: needs a key in Settings');
  const active = mods.filter(function (m) { return !m.keyed || hasKeyFor(m); });
  runCounter.total = Math.max(runCounter.total, runCounter.done + active.length);
  for (const m of active) {
    runCounter.done++;
    setProgress((runCounter.done / Math.max(1, runCounter.total)) * 100);
    await runModule(m, type, target);
  }
}

function finishRun(start) {
  setProgress(100);
  setRunning(false);
  refreshDataViews();
  renderWorkspaces();
  persist();
  const ok = WS.findings.length;
  addLog('ok', 'Run complete', WS.findings.length + ' finding(s), ' + Math.round((performance.now() - start) / 1000) + ' s');
  toast('Scan finished: ' + ok + ' finding(s) in this workspace');
}

async function runFull() {
  if (running) return;
  const cur = currentTarget();
  if (!cur.target) { toast('Enter a target first'); return; }
  if (cur.type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cur.target)) { toast('That is not a valid email address'); return; }
  const t0 = performance.now();
  beginWorkspaceFor(cur.type, cur.target);
  $('#log').innerHTML = '';
  addLog('run', 'Full recon', cur.type + ' ' + cur.target);
  setRunning(true);
  setProgress(2);

  const ipMods = pickMods('ip');
  runCounter = { done: 0, total: 1 };

  if (cur.type === 'domain') {
    runCounter.total = pickMods('domain').length + 4 * ipMods.length;
    await runList('domain', cur.target, pickMods('domain'));
    const ips = uniqueIPs().slice(0, 4);
    for (const ip of ips) await runList('ip', ip, ipMods);
  } else if (cur.type === 'email') {
    const dom = cur.target.split('@')[1].toLowerCase();
    const domMods = pickMods('domain').filter(function (m) { return m.id !== 'subdomains-brute'; });
    runCounter.total = pickMods('email').length + domMods.length + 3 * ipMods.length;
    await runList('email', cur.target, pickMods('email'));
    await runList('domain', dom, domMods);
    const ips = uniqueIPs().slice(0, 3);
    for (const ip of ips) await runList('ip', ip, ipMods);
  } else if (cur.type === 'username') {
    await runList('username', cur.target, pickMods('username'));
  } else if (cur.type === 'org') {
    await runList('org', cur.target, pickMods('org'));
  } else if (cur.type === 'asn') {
    await runList('asn', cur.target, MODULES.filter(function (m) { return m.types.indexOf('asn') !== -1; }));
  } else {
    await runList('ip', cur.target, pickMods('ip'));
  }
  finishRun(t0);
}

async function runSelected() {
  if (running) return;
  const cur = currentTarget();
  if (!cur.target) { toast('Enter a target first'); return; }
  const mods = MODULES.filter(function (m) { return m.types.indexOf(cur.type) !== -1 && checkedModules.has(m.id); });
  if (!mods.length) { toast('No modules selected for ' + (TYPE_LABELS[cur.type] || cur.type)); return; }
  const t0 = performance.now();
  beginWorkspaceFor(cur.type, cur.target);
  $('#log').innerHTML = '';
  addLog('run', 'Selected modules', cur.type + ' ' + cur.target + ' (' + mods.length + ')');
  setRunning(true);
  runCounter = { done: 0, total: mods.length };
  setProgress(2);
  for (const m of mods) {
    runCounter.done++;
    setProgress((runCounter.done / runCounter.total) * 100);
    await runModule(m, cur.type, cur.target);
  }
  finishRun(t0);
}

/* ------------------------------- views -------------------------------- */

function showView(name) {
  const known = ['scan', 'graph', 'findings', 'workspaces'];
  if (known.indexOf(name) === -1) name = 'scan';
  $$('.view').forEach(function (v) { v.classList.toggle('active', v.id === 'view-' + name); });
  $$('.topnav a[data-view]').forEach(function (a) { a.classList.toggle('active', a.getAttribute('data-view') === name); });
  if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name);
  if (name === 'graph') Graph.setData(WS.nodes, WS.edges);
  if (name === 'findings') renderFindings();
  if (name === 'workspaces') renderWorkspaces();
}

/* ------------------------------ settings ------------------------------- */

function openSettings() {
  $('#shodanKey').value = SETTINGS.shodanKey || '';
  $('#githubToken').value = SETTINGS.githubToken || '';
  const dlg = $('#settingsDlg');
  if (dlg.showModal) dlg.showModal(); else dlg.setAttribute('open', '');
}
function saveSettings() {
  SETTINGS = {
    shodanKey: ($('#shodanKey').value || '').trim(),
    githubToken: ($('#githubToken').value || '').trim()
  };
  saveJSON(LS_KEYS.settings, SETTINGS);
  renderModules();
  closeSettings();
  toast('Keys saved in this browser only');
}
function closeSettings() {
  const dlg = $('#settingsDlg');
  if (dlg.close) dlg.close(); else dlg.removeAttribute('open');
}

/* -------------------------------- init --------------------------------- */

function initApp() {
  ensureWorkspace();

  if (WS.target) {
    $('#target').value = WS.target;
    $('#typeSel').value = WS.type;
  }

  Graph.init($('#graph'), $('#nodeDetail'), { onPivot: pivotTo });

  renderModules();
  renderFindings();
  renderWorkspaces();
  Graph.setData(WS.nodes, WS.edges);
  setProgress(0);

  $('#targetForm').addEventListener('submit', function (e) { e.preventDefault(); runFull(); });
  $('#runFull').addEventListener('click', function (e) { e.preventDefault(); runFull(); });
  $('#runSel').addEventListener('click', function (e) { e.preventDefault(); runSelected(); });
  $('#typeSel').addEventListener('change', function () { moduleTypeShown = ''; renderModules(); });
  let debounce = null;
  $('#target').addEventListener('input', function () {
    clearTimeout(debounce);
    debounce = setTimeout(function () { renderModules(); }, 180);
  });

  $('#moduleList').addEventListener('change', function (e) {
    const cb = e.target.closest ? e.target.closest('input[data-mid]') : null;
    if (!cb) return;
    if (cb.checked) checkedModules.add(cb.getAttribute('data-mid'));
    else checkedModules.delete(cb.getAttribute('data-mid'));
  });
  $('#selAll').addEventListener('click', function () {
    const cur = currentTarget();
    MODULES.filter(function (m) { return m.types.indexOf(cur.type) !== -1; }).forEach(function (m) { checkedModules.add(m.id); });
    renderModules();
  });
  $('#selNone').addEventListener('click', function () {
    checkedModules = new Set();
    renderModules();
  });

  $('#findFilter').addEventListener('input', renderFindings);
  $('#findType').addEventListener('change', renderFindings);
  $('#findBody').addEventListener('click', function (e) {
    const b = e.target.closest ? e.target.closest('button[data-pivot-t]') : null;
    if (!b) return;
    pivotTo(b.getAttribute('data-pivot-t'), b.getAttribute('data-pivot-v'));
  });
  $('#findExport').addEventListener('click', function () {
    download(slug(WS.name) + '-findings.json', JSON.stringify({ workspace: WS.name, target: WS.target, type: WS.type, exported_at: new Date().toISOString(), findings: WS.findings }, null, 2), 'application/json');
    toast('Findings exported');
  });

  $('#gFit').addEventListener('click', function () { Graph.fit(); });
  $('#gIn').addEventListener('click', function () { Graph.zoomIn(); });
  $('#gOut').addEventListener('click', function () { Graph.zoomOut(); });
  $('#gRelayout').addEventListener('click', function () { Graph.relayout(); });
  $$('.leggraph').forEach(function (el) { /* legend rendered in HTML */ });
  $('#gExportSvg').addEventListener('click', function () {
    download(slug(WS.name) + '-graph.svg', Graph.exportSvg(), 'image/svg+xml');
    toast('Graph SVG exported');
  });
  $('#gExportJson').addEventListener('click', function () {
    const payload = { workspace: WS.name, target: WS.target, nodes: WS.nodes.map(function (n) { return { id: n.id, type: n.t, value: n.v, root: !!n.root }; }), edges: WS.edges };
    download(slug(WS.name) + '-graph.json', JSON.stringify(payload, null, 2), 'application/json');
    toast('Graph JSON exported');
  });

  $('#wsNew').addEventListener('click', function () {
    const name = window.prompt('New workspace name', 'Workspace ' + (WORKSPACES.length + 1));
    if (name === null) return;
    WS = newWorkspace((name || '').trim() || 'Untitled workspace');
    WORKSPACES.push(WS);
    activeId = WS.id;
    persist();
    $('#target').value = ''; $('#typeSel').value = 'auto'; moduleTypeShown = '';
    Graph.clearSelection();
    renderModules(); renderFindings(); renderWorkspaces(); Graph.setData(WS.nodes, WS.edges);
    toast('Workspace created');
  });
  $('#wsList').addEventListener('click', function (e) {
    const b = e.target.closest ? e.target.closest('button[data-ws-act]') : null;
    if (!b) return;
    const id = b.getAttribute('data-id');
    const w = WORKSPACES.find(function (x) { return x.id === id; });
    if (!w) return;
    const act = b.getAttribute('data-ws-act');
    if (act === 'switch') {
      WS = w; activeId = w.id; persist();
      $('#target').value = w.target || ''; $('#typeSel').value = w.target ? w.type : 'auto'; moduleTypeShown = '';
      Graph.clearSelection(); Graph.setData(WS.nodes, WS.edges);
      renderModules(); renderFindings(); renderWorkspaces();
      toast('Switched to ' + w.name);
    } else if (act === 'export') {
      exportWorkspace(w);
    } else if (act === 'delete') {
      if (WORKSPACES.length <= 1) { toast('Keep at least one workspace'); return; }
      if (!window.confirm('Delete workspace "' + w.name + '"? This removes its findings from this browser.')) return;
      WORKSPACES = WORKSPACES.filter(function (x) { return x.id !== id; });
      if (WS.id === id) {
        WS = WORKSPACES[0]; activeId = WS.id;
        $('#target').value = WS.target || ''; $('#typeSel').value = WS.target ? WS.type : 'auto'; moduleTypeShown = '';
        Graph.clearSelection(); Graph.setData(WS.nodes, WS.edges);
      }
      persist(); renderModules(); renderFindings(); renderWorkspaces();
      toast('Workspace deleted');
    }
  });

  $('#settingsBtn').addEventListener('click', openSettings);
  $('#settingsSave').addEventListener('click', saveSettings);
  $('#settingsClear').addEventListener('click', function () {
    $('#shodanKey').value = ''; $('#githubToken').value = ''; saveSettings();
  });
  $('#settingsClose').addEventListener('click', closeSettings);

  window.addEventListener('hashchange', function () {
    showView((location.hash || '#scan').replace(/^#/, ''));
  });
  showView((location.hash || '#scan').replace(/^#/, ''));
}

document.addEventListener('DOMContentLoaded', initApp);
