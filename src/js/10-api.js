'use strict';

/* Small helpers shared by every module. */
const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

const LS_KEYS = {
  settings: 'osintdeck.settings.v1',
  workspaces: 'osintdeck.workspaces.v1',
  active: 'osintdeck.active.v1'
};

function loadJSON(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch (e) { return fallback; }
}
function saveJSON(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch (e) { return false; }
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function stripHtml(s) {
  return String(s == null ? '' : s).replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
}
function stripDot(s) { return String(s || '').replace(/\.$/, ''); }
function normUrl(u) {
  const s = String(u || '').trim();
  if (!s) return '';
  return /^https?:\/\//i.test(s) ? s : 'https://' + s;
}
function safeUrl(u) {
  const s = String(u || '').trim();
  return /^https?:\/\//i.test(s) ? s : '';
}
function clamp(n, lo, hi) { return Math.max(lo, Math.min(hi, n)); }
function fmtTime(ts) {
  try { return new Date(ts).toLocaleString(); } catch (e) { return ''; }
}

let SETTINGS = Object.assign({ shodanKey: '', githubToken: '' }, loadJSON(LS_KEYS.settings, {}));

const API = (() => {
  async function request(url, opts) {
    opts = opts || {};
    const timeout = opts.timeout || 20000;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeout);
    const t0 = performance.now();
    try {
      const res = await fetch(url, {
        method: opts.method || 'GET',
        headers: opts.headers || {},
        signal: ctrl.signal,
        redirect: 'follow'
      });
      const text = await res.text();
      let data = null;
      try { data = JSON.parse(text); } catch (e) { /* not json */ }
      return { ok: res.ok, status: res.status, data: data, text: text, url: res.url, ms: Math.round(performance.now() - t0) };
    } catch (err) {
      const isTimeout = err && err.name === 'AbortError';
      const e = new Error(isTimeout ? 'request timed out' : 'network or CORS error');
      e.isNetwork = true;
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  async function json(url, opts) {
    const r = await request(url, opts);
    if (!r.ok) {
      const d = r.data;
      const detail = d && (d.detail || d.message || d.error || (d.status && d.status.desc) || d.title);
      const e = new Error(typeof detail === 'string' ? detail : ('HTTP ' + r.status));
      e.status = r.status;
      throw e;
    }
    if (r.data === null) throw new Error('response was not JSON');
    return r;
  }

  function githubHeaders(extra) {
    const h = Object.assign({ 'Accept': 'application/vnd.github+json' }, extra || {});
    if (SETTINGS.githubToken && SETTINGS.githubToken.trim()) h['Authorization'] = 'Bearer ' + SETTINGS.githubToken.trim();
    return h;
  }

  /* DNS-over-HTTPS with Google as primary and Cloudflare as fallback. */
  async function doh(name, type) {
    const q = encodeURIComponent(name);
    const urls = [
      { u: 'https://dns.google/resolve?name=' + q + '&type=' + encodeURIComponent(type), h: {} },
      { u: 'https://cloudflare-dns.com/dns-query?name=' + q + '&type=' + encodeURIComponent(type), h: { accept: 'application/dns-json' } }
    ];
    let last = null;
    for (const item of urls) {
      try {
        const r = await request(item.u, { headers: item.h, timeout: 12000 });
        if (r.ok && r.data && typeof r.data.Status === 'number') return r.data;
        last = new Error('resolver HTTP ' + r.status);
      } catch (e) { last = e; }
    }
    throw last || new Error('DNS lookup failed');
  }

  return { request: request, json: json, doh: doh, githubHeaders: githubHeaders };
})();
