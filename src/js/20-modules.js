'use strict';

/* ------------------------------------------------------------------ *
 * Module registry. Each module declares which entity types it accepts,
 * which catalogued APIs it calls, and returns an array of findings:
 *   { t: type, v: value, d: detail, r: relation }
 * The runner stamps module id and source onto each finding.
 * ------------------------------------------------------------------ */

const MODULES = [];
function addMod(m) { MODULES.push(m); }

function newCtx(type, target, mod) {
  const ctx = {
    type: type,
    target: target,
    mod: mod || null,
    add: function (arr, t, v, d, rel) {
      v = String(v == null ? '' : v).trim();
      if (!v) return;
      d = d || '';
      if (arr.some(function (f) { return f.t === t && f.v === v; })) return;
      arr.push({ t: t, v: v, d: d, r: rel || '' });
    }
  };
  return ctx;
}

function isPublicIPv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || ''));
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4]);
  if ([a, b, c, d].some(function (x) { return x > 255; })) return false;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;      /* CGNAT */
  if (a === 169 && b === 254) return false;                 /* link-local */
  if (a === 172 && b >= 16 && b <= 31) return false;        /* RFC1918 */
  if (a === 192 && b === 168) return false;                 /* RFC1918 */
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

async function safe(promiseFactory) {
  try { return await promiseFactory(); } catch (e) { return null; }
}

const WORDLIST = [
  'www', 'mail', 'api', 'dev', 'staging', 'stage', 'test', 'admin', 'portal', 'app', 'apps',
  'blog', 'shop', 'store', 'cdn', 'static', 'assets', 'img', 'images', 'files', 'docs', 'wiki',
  'support', 'help', 'status', 'vpn', 'remote', 'git', 'gitlab', 'github', 'ci', 'jenkins', 'jira',
  'confluence', 'auth', 'sso', 'login', 'my', 'dashboard', 'intranet', 'internal', 'secure',
  'server', 'ns1', 'ns2', 'mx', 'mx1', 'smtp', 'imap', 'pop', 'webmail', 'ftp', 'm', 'mobile',
  'beta', 'demo', 'sandbox', 'analytics', 'metrics', 'monitoring', 'grafana', 'prometheus',
  'kibana', 'elastic', 'db', 'sql', 'backup', 'old', 'new', 'legacy', 'v1', 'v2', 'api-dev',
  'api-staging', 'preprod', 'uat', 'qa', 'partner', 'partners', 'affiliate', 'crm', 'erp', 'hr',
  'recruit', 'careers', 'news', 'press', 'events', 'community', 'forum', 'feedback', 'survey',
  'download', 'downloads', 'upload', 'uploads'
];

const TAKEOVER_SERVICES = [
  's3.amazonaws.com', 'cloudfront.net', 'elasticbeanstalk.com', 'azurewebsites.net',
  'cloudapp.azure.com', 'trafficmanager.net', 'herokuapp.com', 'herokudns.com', 'netlify.app',
  'vercel.app', 'github.io', 'zendesk.com', 'freshdesk.com', 'fastly.net', 'surge.sh',
  'wordpress.com', 'tumblr.com', 'bitbucket.io', 'readthedocs.io', 'sendgrid.net',
  'statuspage.io', 'unbounce.com', 'webflow.io', 'helpscoutdocs.com', 'ghost.io', 'fly.dev',
  'pantheon.io', 'smugmug.com', 'teamwork.com'
];

async function dnsAnswers(name, type) {
  try {
    const d = await API.doh(name, type);
    if (!d || d.Status !== 0) return [];
    return (d.Answer || []).map(function (a) { return { type: a.type, data: String(a.data) }; });
  } catch (e) { return []; }
}

/* ----------------------------- domain ----------------------------- */

addMod({
  id: 'dns',
  name: 'DNS records',
  category: 'Domain',
  types: ['domain'],
  apis: ['googledoh', 'cloudflaredoh'],
  keyed: false,
  desc: 'A, AAAA, MX, NS, TXT, SOA, CNAME, CAA, DMARC and CNAME takeover heuristic over DoH.',
  run: async function (ctx) {
    const target = ctx.target;
    const out = [];
    const types = ['A', 'AAAA', 'NS', 'MX', 'TXT', 'SOA', 'CNAME', 'CAA'];
    let failed = 0;
    const results = await Promise.all(types.map(async function (t) {
      try { return [t, await API.doh(target, t)]; }
      catch (e) { failed++; return [t, null]; }
    }));
    if (failed === types.length) throw new Error('all DNS-over-HTTPS queries failed');

    const cnames = [];
    for (const pair of results) {
      const t = pair[0], d = pair[1];
      if (!d || d.Status !== 0) continue;
      for (const a of (d.Answer || [])) {
        const data = String(a.data);
        if (t === 'A' || t === 'AAAA') ctx.add(out, 'ip', data, 'DNS ' + t + ' record', 'resolves');
        else if (t === 'MX') {
          const p = data.trim().split(/\s+/);
          ctx.add(out, 'hostname', stripDot(p[p.length - 1]).toLowerCase(), 'MX preference ' + p[0], 'mail');
        } else if (t === 'NS') ctx.add(out, 'hostname', stripDot(data).toLowerCase(), 'Authoritative nameserver', 'nameserver');
        else if (t === 'CNAME') {
          const c = stripDot(data).toLowerCase();
          cnames.push(c);
          ctx.add(out, 'hostname', c, 'CNAME target', 'aliases');
        } else if (t === 'TXT') ctx.add(out, 'meta', data.slice(0, 240), 'TXT record', 'txt');
        else if (t === 'SOA') {
          const p = data.trim().split(/\s+/);
          if (p[0]) ctx.add(out, 'hostname', stripDot(p[0]).toLowerCase(), 'SOA primary nameserver', 'soa');
          ctx.add(out, 'meta', (p[0] || '') + ' serial ' + (p[2] || '?'), 'SOA record', 'soa');
        } else if (t === 'CAA') ctx.add(out, 'meta', data, 'CAA record', 'caa');
      }
    }

    for (const c of cnames) {
      for (const svc of TAKEOVER_SERVICES) {
        if (c === svc || c.endsWith('.' + svc)) {
          ctx.add(out, 'meta', c + ' points at ' + svc + '. Check that the target is still claimed before calling it a dangling CNAME.', 'CNAME takeover heuristic (verify manually)', 'takeover');
        }
      }
    }

    try {
      const dm = await API.doh('_dmarc.' + target, 'TXT');
      const vals = (dm.Answer || []).filter(function (a) { return a.type === 16; }).map(function (a) { return String(a.data); });
      const pol = vals.find(function (v) { return v.toLowerCase().includes('v=dmarc1'); });
      ctx.add(out, 'meta', pol ? pol.slice(0, 220) : 'No DMARC record', 'DMARC policy', 'dmarc');
    } catch (e) { /* optional */ }

    if (!out.length) ctx.add(out, 'meta', 'Resolver returned no records', 'DNS result', 'dns');
    return out;
  }
});

addMod({
  id: 'subdomains-ct',
  name: 'Certificate Transparency',
  category: 'Domain',
  types: ['domain'],
  apis: ['crtsh', 'certspotter', 'anubisdb'],
  keyed: false,
  desc: 'Hostnames from CT logs via crt.sh and Cert Spotter plus passive DNS from AnubisDB. All key-free and CORS-enabled.',
  run: async function (ctx) {
    const target = ctx.target;
    const out = [];
    const hosts = new Map();
    function note(host, src) {
      if (!host) return;
      host = String(host).trim().toLowerCase().replace(/\.$/, '');
      if (!host || host.includes('*') || host.includes(' ')) return;
      if (host === target || !host.endsWith('.' + target)) return;
      if (!hosts.has(host)) hosts.set(host, new Set());
      hosts.get(host).add(src);
    }

    let crtErr = '', csErr = '';
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const r = await API.request('https://crt.sh/?q=%25.' + encodeURIComponent(target) + '&output=json', { timeout: 25000 });
        if (r.ok && Array.isArray(r.data)) {
          const issuers = new Map();
          for (const row of r.data) {
            for (const n of String(row.name_value || row.common_name || '').split('\n')) note(n, 'crt.sh');
            if (row.issuer_name) issuers.set(row.issuer_name, (issuers.get(row.issuer_name) || 0) + 1);
          }
          if (issuers.size) {
            const top = Array.from(issuers.entries()).sort(function (a, b) { return b[1] - a[1]; }).slice(0, 3)
              .map(function (kv) { return kv[0].replace(/^.*?CN=/, ''); }).join('; ');
            ctx.add(out, 'meta', top.slice(0, 220), 'Issuer(s) seen in CT logs', 'ct-issuer');
          }
          crtErr = '';
          break;
        }
        crtErr = 'HTTP ' + r.status;
      } catch (e) { crtErr = e.message; }
    }

    try {
      const r = await API.request('https://api.certspotter.com/v1/issuances?domain=' + encodeURIComponent(target) + '&include_subdomains=true&expand=dns_names', { timeout: 20000 });
      if (r.ok && Array.isArray(r.data)) {
        for (const row of r.data) for (const n of (row.dns_names || [])) note(n, 'Cert Spotter');
        if (r.data.length >= 100) ctx.add(out, 'meta', 'Cert Spotter returned the anonymous cap of 100 issuances; an API token lifts it', 'CT coverage note', 'ct-cap');
      } else csErr = 'HTTP ' + r.status;
    } catch (e) { csErr = e.message; }

    let anErr = '';
    try {
      const r = await API.request('https://anubisdb.com/anubis/subdomains/' + encodeURIComponent(target), { timeout: 15000 });
      if (r.ok && Array.isArray(r.data)) {
        for (const n of r.data) note(n, 'AnubisDB');
      } else anErr = 'HTTP ' + r.status;
    } catch (e) { anErr = e.message; }

    if (!hosts.size && crtErr && csErr && anErr) throw new Error('Subdomain sources failed (crt.sh: ' + crtErr + '; Cert Spotter: ' + csErr + '; AnubisDB: ' + anErr + ')');

    let n = 0;
    for (const kv of hosts) {
      if (n >= 250) break;
      ctx.add(out, 'hostname', kv[0], 'CT log (' + Array.from(kv[1]).join(', ') + ')', 'ct');
      n++;
    }
    ctx.add(out, 'meta', hosts.size + ' unique hostname(s) across CT logs and AnubisDB' + (hosts.size > 250 ? ' (first 250 shown)' : ''), 'Subdomain summary', 'ct-summary');
    if (crtErr) ctx.add(out, 'meta', 'crt.sh unavailable: ' + crtErr, 'One CT source failed', 'ct-warn');
    if (csErr) ctx.add(out, 'meta', 'Cert Spotter unavailable: ' + csErr, 'One source failed', 'ct-warn');
    if (anErr) ctx.add(out, 'meta', 'AnubisDB unavailable: ' + anErr, 'One source failed', 'ct-warn');
    return out;
  }
});

addMod({
  id: 'subdomains-brute',
  name: 'Subdomain brute force',
  category: 'Domain',
  types: ['domain'],
  apis: ['googledoh', 'cloudflaredoh'],
  keyed: false,
  desc: 'Resolves ' + WORDLIST.length + ' common labels through DoH (10 concurrent) and records hits.',
  run: async function (ctx) {
    const target = ctx.target;
    const out = [];
    let idx = 0;
    let queries = 0;
    async function worker() {
      while (idx < WORDLIST.length) {
        const label = WORDLIST[idx++];
        const host = label + '.' + target;
        queries++;
        try {
          const d = await API.doh(host, 'A');
          if (d && d.Status === 0 && d.Answer && d.Answer.length) {
            const ips = d.Answer.filter(function (a) { return a.type === 1; }).map(function (a) { return String(a.data); });
            ctx.add(out, 'hostname', host, 'Brute-force hit (A record)', 'brute');
            for (const ip of ips) ctx.add(out, 'ip', ip, 'Resolved from ' + host, 'brute-ip');
          }
        } catch (e) { /* counts as a miss */ }
      }
    }
    await Promise.all(Array.from({ length: 10 }, worker));
    const found = out.filter(function (f) { return f.t === 'hostname'; }).length;
    ctx.add(out, 'meta', queries + ' labels checked, ' + found + ' hostname(s) found', 'Brute-force summary', 'brute-summary');
    return out;
  }
});

addMod({
  id: 'whois',
  name: 'RDAP registration',
  category: 'Registration',
  types: ['domain', 'ip'],
  apis: ['rdap'],
  keyed: false,
  desc: 'Registration and network data via RDAP: registrar, events, statuses, nameservers, range.',
  run: async function (ctx) {
    const target = ctx.target;
    const out = [];
    if (ctx.type === 'ip' && target.indexOf(':') !== -1) {
      ctx.add(out, 'meta', 'RDAP.org answered HTTP 400 for IPv6 lookups during testing; registration details skipped', 'IPv6 note', 'rdap');
      return out;
    }
    if (ctx.type === 'ip' && !isPublicIPv4(target)) {
      ctx.add(out, 'meta', 'Private or reserved IPv4 address; no public RDAP record expected', 'Reserved range note', 'rdap');
      return out;
    }
    const path = ctx.type === 'ip' ? 'ip' : 'domain';
    const r = await API.json('https://rdap.org/' + path + '/' + encodeURIComponent(target), { timeout: 20000 });
    const d = r.data || {};
    function vcard(ent, key) {
      const v = ent && ent.vcardArray && ent.vcardArray[1];
      if (!Array.isArray(v)) return '';
      const row = v.find(function (x) { return x[0] === key; });
      return row ? String(row[3] || '') : '';
    }
    if (ctx.type === 'domain') {
      for (const ev of (d.events || [])) ctx.add(out, 'meta', String(ev.eventDate || '').slice(0, 10), 'Event: ' + (ev.eventAction || 'event'), 'rdap');
      for (const s of (d.status || [])) ctx.add(out, 'meta', s, 'Domain status', 'rdap');
      for (const ent of (d.entities || [])) {
        const roles = (ent.roles || []).join(',');
        const fn = vcard(ent, 'fn'), org = vcard(ent, 'org');
        if (roles.indexOf('registrar') !== -1 && (fn || org)) ctx.add(out, 'meta', String(org || fn).slice(0, 160), 'Registrar', 'rdap');
        if (roles.indexOf('registrant') !== -1 && (fn || org)) ctx.add(out, 'meta', String(org || fn).slice(0, 160), 'Registrant entity (often redacted)', 'rdap');
        if (roles.indexOf('abuse') !== -1 && vcard(ent, 'email')) ctx.add(out, 'email', vcard(ent, 'email').toLowerCase(), 'Abuse contact', 'rdap');
      }
      for (const ns of (d.nameservers || [])) if (ns.ldhName) ctx.add(out, 'hostname', String(ns.ldhName).toLowerCase(), 'Nameserver (RDAP)', 'rdap');
    } else {
      if (d.name) ctx.add(out, 'meta', d.name, 'Network name', 'rdap');
      if (d.handle) ctx.add(out, 'meta', d.handle, 'Network handle', 'rdap');
      if (d.country) ctx.add(out, 'meta', d.country, 'Registry country', 'rdap');
      if (d.type) ctx.add(out, 'meta', d.type, 'Network type', 'rdap');
      const cidr = (d.cidr0_cidrs || []).map(function (c) {
        if (c.v4prefix) return c.v4prefix + '/' + c.v4length;
        if (c.v6prefix) return c.v6prefix + '/' + c.v6length;
        return '';
      }).filter(Boolean);
      if (cidr.length) ctx.add(out, 'meta', cidr.join(', '), 'Registered range (RDAP)', 'rdap');
      for (const ent of (d.entities || [])) {
        const fn = vcard(ent, 'fn');
        if (fn) ctx.add(out, 'meta', fn.slice(0, 160), 'Entity: ' + ((ent.roles || []).join(',') || 'entity'), 'rdap');
      }
    }
    if (!out.length) ctx.add(out, 'meta', 'RDAP returned no fields', 'Empty RDAP record', 'rdap');
    return out;
  }
});

addMod({
  id: 'archive',
  name: 'Wayback archive',
  category: 'Archives',
  types: ['domain'],
  apis: ['wayback'],
  keyed: false,
  desc: 'Closest Wayback snapshot through the Availability API, plus a manual CDX link.',
  run: async function (ctx) {
    const target = ctx.target;
    const out = [];
    const r = await API.request('https://archive.org/wayback/available?url=' + encodeURIComponent(target), { timeout: 15000 });
    if (!r.ok) throw new Error('Wayback availability HTTP ' + r.status);
    const snap = r.data && r.data.archived_snapshots && r.data.archived_snapshots.closest;
    if (snap && snap.url) {
      const ts = String(snap.timestamp || '');
      const label = ts.length >= 8 ? (ts.slice(0, 4) + '-' + ts.slice(4, 6) + '-' + ts.slice(6, 8)) : ts;
      ctx.add(out, 'meta', 'Closest snapshot: ' + label, 'Wayback Machine', 'wayback');
      ctx.add(out, 'url', snap.url, 'Wayback snapshot', 'wayback');
    } else {
      ctx.add(out, 'meta', 'No Wayback snapshot available', 'Wayback Machine', 'wayback');
    }
    ctx.add(out, 'meta', 'https://web.archive.org/cdx/search/cdx?url=' + target + '/*&output=txt&collapse=urlkey&limit=200', 'CDX view (open manually: the CDX API has no CORS header)', 'cdx');
    return out;
  }
});

addMod({
  id: 'domain-rank',
  name: 'Tranco rank',
  category: 'Domain',
  types: ['domain'],
  apis: ['tranco'],
  keyed: false,
  desc: 'Tranco top-1M rank history for the domain (research-grade site ranking).',
  run: async function (ctx) {
    const out = [];
    const r = await API.request('https://tranco-list.eu/api/ranks/domain/' + encodeURIComponent(ctx.target), { timeout: 15000 });
    if (r.status === 404) {
      ctx.add(out, 'meta', 'Not present in the Tranco top-1M ranking', 'Tranco rank', 'rank');
      return out;
    }
    if (!r.ok || !r.data) throw new Error('Tranco HTTP ' + r.status);
    const ranks = Array.isArray(r.data.ranks) ? r.data.ranks : [];
    if (!ranks.length) {
      ctx.add(out, 'meta', 'No Tranco rank snapshots returned', 'Tranco rank', 'rank');
      return out;
    }
    const latest = ranks[0], oldest = ranks[ranks.length - 1];
    ctx.add(out, 'meta', 'Rank ' + latest.rank + ' on ' + latest.date + ' (was ' + oldest.rank + ' on ' + oldest.date + '; ' + ranks.length + ' snapshot(s))', 'Tranco top-1M rank', 'rank');
    return out;
  }
});

/* ------------------------------- ip ------------------------------- */

addMod({
  id: 'ip-intel',
  name: 'IP intelligence',
  category: 'IP',
  types: ['ip'],
  apis: ['ipinfo', 'ipdatum', 'vpndetection'],
  keyed: false,
  desc: 'Geolocation, hostname, ASN and organisation (ipinfo) plus hosting and anonymity flags (IPDatum, VPNDetection).',
  run: async function (ctx) {
    const out = [];
    let infoErr = '';
    try {
      const r = await API.json('https://ipinfo.io/' + encodeURIComponent(ctx.target) + '/json', { timeout: 15000 });
      const d = r.data || {};
      const loc = [d.city, d.region, d.country].filter(Boolean).join(', ');
      if (loc) ctx.add(out, 'meta', loc, 'Location (ipinfo)', 'geo');
      if (d.org) {
        const m = String(d.org).match(/^(AS\d+)\s+(.*)$/);
        if (m) ctx.add(out, 'asn', m[1], 'Organisation: ' + m[2] + ' (ipinfo)', 'org');
        else ctx.add(out, 'meta', String(d.org), 'Organisation (ipinfo)', 'org');
      }
      if (d.hostname) ctx.add(out, 'hostname', d.hostname.toLowerCase(), 'PTR / hostname (ipinfo)', 'hostname');
      if (d.timezone) ctx.add(out, 'meta', d.timezone, 'Timezone (ipinfo)', 'tz');
      if (d.loc) ctx.add(out, 'meta', d.loc, 'Coordinates (ipinfo)', 'geo');
      if (d.bogon) ctx.add(out, 'meta', 'Bogon address (not globally routable)', 'Note (ipinfo)', 'bogon');
    } catch (e) { infoErr = e.message; }

    const pairs = await Promise.all([
      safe(function () { return API.request('https://api.ipdatum.com/v1/ip/' + encodeURIComponent(ctx.target), { timeout: 15000 }); }),
      safe(function () { return API.request('https://api.vpndetection.io/' + encodeURIComponent(ctx.target), { timeout: 15000 }); })
    ]);
    const idm = pairs[0], vpn = pairs[1];

    if (idm && idm.ok && idm.data && idm.data.security) {
      const sec = idm.data.security;
      const on = Object.keys(sec).filter(function (k) { return sec[k] === true; });
      ctx.add(out, 'meta', on.length ? on.join(', ') : 'no privacy or hosting flags set', 'Security flags (IPDatum)', 'ipdatum');
      if (idm.data.network) {
        const bits = [];
        if (idm.data.network.network_type) bits.push('network type ' + idm.data.network.network_type);
        if (idm.data.network.org_type) bits.push('org type ' + idm.data.network.org_type);
        if (bits.length) ctx.add(out, 'meta', bits.join(', '), 'Network classification (IPDatum)', 'ipdatum');
      }
    } else if (infoErr) {
      /* leave a note only when the primary also failed */
    }

    if (vpn && vpn.ok && vpn.data) {
      const v = vpn.data;
      const on = ['is_vpn', 'is_tor', 'is_relay', 'is_anycast', 'is_bogon'].filter(function (k) { return v[k] === true; });
      ctx.add(out, 'meta', on.length ? on.join(', ') : 'none of is_vpn, is_tor, is_relay, is_anycast, is_bogon set', 'Anonymity flags (VPNDetection)', 'vpndetection');
      if (v.asn && v.asn.prefix) {
        ctx.add(out, 'meta', 'Prefix ' + v.asn.prefix + ' (' + (v.asn.name || ('AS' + v.asn.asn)) + ') RPKI: ' + (v.asn.rpki_status || 'unknown'), 'Announced prefix and RPKI status (VPNDetection)', 'rpki');
      }
      if (v.hostname) ctx.add(out, 'hostname', String(v.hostname).toLowerCase(), 'PTR / hostname (VPNDetection)', 'hostname');
    }

    if (!out.length) {
      if (infoErr) throw new Error('All IP sources failed: ipinfo ' + infoErr);
      ctx.add(out, 'meta', 'No IP intelligence returned', 'Empty result', 'ipinfo');
    } else if (infoErr) {
      ctx.add(out, 'meta', 'ipinfo unavailable: ' + infoErr, 'One source failed', 'ipinfo');
    }
    return out;
  }
});

addMod({
  id: 'asn',
  name: 'ASN and routing',
  category: 'IP',
  types: ['ip', 'asn'],
  apis: ['ripestat'],
  keyed: false,
  desc: 'Origin AS, holder, announced prefix, BGP neighbour counts and registry whois via RIPEstat.',
  run: async function (ctx) {
    const target = ctx.target;
    const out = [];
    let asn = '';
    if (ctx.type === 'asn' || /^AS?\d+$/i.test(target.trim())) {
      asn = 'AS' + target.trim().replace(/^AS/i, '');
    } else {
      const pr = await API.json('https://stat.ripe.net/data/prefix-overview/data.json?resource=' + encodeURIComponent(target), { timeout: 15000 });
      const pd = pr.data && pr.data.data;
      if (pd) {
        if (pd.resource) ctx.add(out, 'meta', pd.resource, 'Announced prefix', 'prefix');
        const a0 = (pd.asns || [])[0];
        if (a0) {
          asn = 'AS' + a0.asn;
          ctx.add(out, 'asn', asn, 'Origin AS: ' + (a0.holder || ''), 'origin');
        }
      }
    }
    if (!asn) throw new Error('No origin ASN found for ' + target);

    try {
      const r = await API.json('https://stat.ripe.net/data/as-overview/data.json?resource=' + asn, { timeout: 15000 });
      const d = (r.data && r.data.data) || {};
      if (d.holder) ctx.add(out, 'meta', d.holder, 'AS holder (' + asn + ')', 'holder');
    } catch (e) { ctx.add(out, 'meta', 'as-overview failed: ' + e.message, 'RIPEstat', 'err'); }

    try {
      const r = await API.json('https://stat.ripe.net/data/asn-neighbours/data.json?resource=' + asn, { timeout: 15000 });
      const d = (r.data && r.data.data) || {};
      const nc = d.neighbour_counts || {};
      ctx.add(out, 'meta', 'left ' + (nc.left != null ? nc.left : '?') + ', right ' + (nc.right != null ? nc.right : '?') + ', unique ' + (nc.unique != null ? nc.unique : '?'), 'BGP neighbour counts (' + asn + ')', 'peers');
      const top = (d.neighbours || []).slice().sort(function (a, b) { return (b.power || 0) - (a.power || 0); }).slice(0, 5).map(function (n) { return 'AS' + n.asn; });
      if (top.length) ctx.add(out, 'meta', top.join(', '), 'Top neighbours by power', 'peers');
    } catch (e) { /* optional */ }

    if (ctx.type === 'ip') {
      try {
        const r = await API.json('https://stat.ripe.net/data/whois/data.json?resource=' + encodeURIComponent(target), { timeout: 15000 });
        const recs = (r.data && r.data.data && r.data.data.records) || [];
        const flat = [];
        for (const grp of recs) for (const rec of (grp || [])) if (rec && rec.key) flat.push(rec);
        function get(names) {
          for (const rec of flat) {
            const k = String(rec.key).toLowerCase().replace(/[^a-z]/g, '');
            if (names.indexOf(k) !== -1 && rec.value) return String(rec.value);
          }
          return '';
        }
        const nm = get(['netname']);
        const org = get(['orgname', 'organization', 'organisation', 'org']);
        const ctry = get(['country']);
        if (nm) ctx.add(out, 'meta', nm, 'Registry netname', 'whois');
        if (org) ctx.add(out, 'meta', org.slice(0, 160), 'Registry organisation', 'whois');
        if (ctry) ctx.add(out, 'meta', ctry, 'Registry country', 'whois');
      } catch (e) { /* optional */ }
    }
    return out;
  }
});

addMod({
  id: 'exposure',
  name: 'Exposure (InternetDB)',
  category: 'IP',
  types: ['ip'],
  apis: ['internetdb', 'epss', 'osv'],
  keyed: false,
  desc: 'Open ports, hostnames, tags, CPEs and CVEs from Shodan InternetDB, with EPSS scores and OSV details for those CVEs.',
  run: async function (ctx) {
    const r = await API.request('https://internetdb.shodan.io/' + encodeURIComponent(ctx.target), { timeout: 15000 });
    const out = [];
    if (r.status === 404) {
      ctx.add(out, 'meta', 'Not indexed by Shodan InternetDB', 'No exposure data', 'internetdb');
      return out;
    }
    if (!r.ok || !r.data) throw new Error('InternetDB HTTP ' + r.status);
    const d = r.data;
    const ports = d.ports || [];
    ctx.add(out, 'meta', ports.length ? ports.join(', ') : 'none listed', 'Open ports (InternetDB)', 'ports');
    for (const h of (d.hostnames || [])) ctx.add(out, 'hostname', String(h).toLowerCase(), 'Hostname (InternetDB)', 'hostname');
    if ((d.tags || []).length) ctx.add(out, 'meta', d.tags.join(', '), 'Tags (InternetDB)', 'tags');
    if ((d.cpes || []).length) ctx.add(out, 'meta', d.cpes.slice(0, 12).join(', '), 'CPEs (InternetDB)', 'cpes');
    const rawVulns = d.vulns;
    const vulns = Array.isArray(rawVulns) ? rawVulns.map(String) : Object.keys(rawVulns || {});
    if (vulns.length) {
      ctx.add(out, 'meta', vulns.slice(0, 25).join(', ') + (vulns.length > 25 ? ' and ' + (vulns.length - 25) + ' more' : ''), 'Known CVEs (InternetDB)', 'vulns');

      /* EPSS scores in one batch request. */
      try {
        const er = await API.request('https://api.first.org/data/v1/epss?cve=' + encodeURIComponent(vulns.slice(0, 25).join(',')), { timeout: 15000 });
        if (er.ok && er.data && Array.isArray(er.data.data)) {
          for (const row of er.data.data.slice(0, 10)) {
            const pct = row.percentile != null ? ' (percentile ' + Number(row.percentile).toFixed(2) + ')' : '';
            ctx.add(out, 'meta', row.cve + ': EPSS ' + Number(row.epss).toFixed(3) + pct, 'Exploit prediction (FIRST EPSS)', 'epss');
          }
        }
      } catch (e) { /* optional enrichment */ }

      /* OSV detail for the first three CVEs. */
      for (const cve of vulns.slice(0, 3)) {
        try {
          const or = await API.request('https://api.osv.dev/v1/vulns/' + encodeURIComponent(cve), { timeout: 15000 });
          if (or.ok && or.data) {
            const summary = String(or.data.summary || (or.data.details || '').split('\n')[0] || '').slice(0, 200);
            if (summary) ctx.add(out, 'meta', cve + ': ' + summary, 'CVE detail (OSV)', 'osv');
          }
        } catch (e) { /* optional enrichment */ }
      }
    }
    return out;
  }
});

addMod({
  id: 'exposure-shodan',
  name: 'Shodan host (key)',
  category: 'IP',
  types: ['ip'],
  apis: ['shodan'],
  keyed: true,
  desc: 'Optional Shodan Host API lookup. Needs a Shodan key in Settings; stays in localStorage.',
  run: async function (ctx) {
    const key = (SETTINGS.shodanKey || '').trim();
    if (!key) throw new Error('Shodan API key missing: open Keys and add one');
    const r = await API.json('https://api.shodan.io/shodan/host/' + encodeURIComponent(ctx.target) + '?key=' + encodeURIComponent(key), { timeout: 20000 });
    const d = r.data || {};
    const out = [];
    if (d.org) ctx.add(out, 'meta', d.org, 'Organisation (Shodan)', 'shodan');
    if (d.isp) ctx.add(out, 'meta', d.isp, 'ISP (Shodan)', 'shodan');
    if (d.os) ctx.add(out, 'meta', d.os, 'Operating system (Shodan)', 'shodan');
    if (d.country_name) ctx.add(out, 'meta', d.country_name, 'Country (Shodan)', 'shodan');
    if (d.ports) ctx.add(out, 'meta', d.ports.join(', '), 'Open ports (Shodan)', 'ports');
    for (const h of (d.hostnames || [])) ctx.add(out, 'hostname', String(h).toLowerCase(), 'Hostname (Shodan)', 'shodan');
    const vulns = Object.keys(d.vulns || {});
    if (vulns.length) ctx.add(out, 'meta', vulns.slice(0, 25).join(', '), 'Known CVEs (Shodan)', 'vulns');
    if (!out.length) ctx.add(out, 'meta', 'Shodan returned no fields', 'Empty response', 'shodan');
    return out;
  }
});

/* ----------------------------- email ------------------------------ */

addMod({
  id: 'email-validate',
  name: 'Email validation and mail routing',
  category: 'Email',
  types: ['email'],
  apis: ['googledoh', 'cloudflaredoh', 'disify'],
  keyed: false,
  desc: 'Syntax check, MX, A, SPF, DMARC plus disposable/role/free signals from Disify.',
  run: async function (ctx) {
    const email = ctx.target;
    const out = [];
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw new Error('Not a valid email address');
    const domain = email.split('@')[1].toLowerCase();
    ctx.add(out, 'domain', domain, 'Email domain', 'domain');

    let mx = [];
    try {
      const d = await API.doh(domain, 'MX');
      mx = (d.Answer || []).filter(function (a) { return a.type === 15; }).map(function (a) {
        return String(a.data).trim().split(/\s+/).pop().toLowerCase().replace(/\.$/, '');
      }).filter(Boolean);
    } catch (e) { throw new Error('MX lookup failed: ' + e.message); }

    if (mx.length) {
      ctx.add(out, 'meta', mx.length + ' MX host(s)', 'Mail routing (DoH)', 'mx');
      mx.slice(0, 5).forEach(function (h) { ctx.add(out, 'hostname', h, 'MX for ' + domain, 'mx'); });
    } else {
      ctx.add(out, 'meta', 'No MX records: the domain may not accept mail', 'Mail routing (DoH)', 'mx');
    }

    for (const a of await dnsAnswers(domain, 'A')) {
      if (a.type === 1) ctx.add(out, 'ip', a.data, 'A record of the email domain', 'dns');
    }
    const txts = (await dnsAnswers(domain, 'TXT')).map(function (a) { return a.data; });
    const spf = txts.find(function (s) { return s.toLowerCase().includes('v=spf1'); });
    ctx.add(out, 'meta', spf ? 'SPF present' : 'No SPF record', 'Mail policy', 'spf');
    const dms = (await dnsAnswers('_dmarc.' + domain, 'TXT')).map(function (a) { return a.data; });
    const dm = dms.find(function (s) { return s.toLowerCase().includes('v=dmarc1'); });
    ctx.add(out, 'meta', dm ? dm.slice(0, 200) : 'No DMARC record', 'DMARC', 'dmarc');

    try {
      const dr = await API.request('https://www.disify.com/api/email/' + encodeURIComponent(email), { timeout: 15000 });
      if (dr.ok && dr.data && typeof dr.data.disposable === 'boolean') {
        const dd = dr.data;
        const signals = Array.isArray(dd.signals) && dd.signals.length ? dd.signals.join(', ') : 'none';
        ctx.add(out, 'meta', 'disposable=' + dd.disposable + ', role=' + dd.role + ', free=' + dd.free + ', confidence=' + dd.confidence + '; signals: ' + signals, 'Disposable/role/free email signals (Disify)', 'disify');
      } else {
        ctx.add(out, 'meta', 'Disify returned HTTP ' + dr.status, 'Disify lookup unavailable', 'disify');
      }
    } catch (e) {
      ctx.add(out, 'meta', 'Disify lookup failed: ' + e.message, 'Disify lookup unavailable', 'disify');
    }
    return out;
  }
});

addMod({
  id: 'email-github',
  name: 'GitHub commit search by email',
  category: 'Email',
  types: ['email'],
  apis: ['github'],
  keyed: false,
  desc: 'Public commits authored with this email, the repo and the GitHub account behind them.',
  run: async function (ctx) {
    const email = ctx.target;
    const out = [];
    const r = await API.request('https://api.github.com/search/commits?q=' + encodeURIComponent('author-email:"' + email + '"') + '&per_page=10', {
      headers: API.githubHeaders({ accept: 'application/vnd.github.cloak-preview+json' }),
      timeout: 20000
    });
    if (r.status === 403 || r.status === 429) {
      throw new Error('GitHub rate limited (HTTP ' + r.status + ')' + (SETTINGS.githubToken ? '' : '; add a token in Keys to raise the limit'));
    }
    if (!r.ok || !r.data) throw new Error('GitHub search HTTP ' + r.status);
    const total = r.data.total_count || 0;
    const items = r.data.items || [];
    ctx.add(out, 'meta', total + ' public commit hit(s) reported by GitHub search (mirrors can inflate the count)', 'GitHub commit search', 'github');

    const seen = new Set();
    for (const it of items.slice(0, 8)) {
      const repo = it.repository || {};
      const uname = (it.author && it.author.login) || (it.committer && it.committer.login) || '';
      if (uname && !seen.has('@' + uname)) {
        seen.add('@' + uname);
        ctx.add(out, 'username', uname, 'GitHub account on a matching commit' + (it.commit && it.commit.author && it.commit.author.name ? ' (' + it.commit.author.name + ')' : ''), 'commit');
      }
      if (repo.html_url && !seen.has(repo.html_url)) {
        seen.add(repo.html_url);
        ctx.add(out, 'url', repo.html_url, 'Repository with a matching commit', 'commit');
      }
      if (repo.full_name) ctx.add(out, 'meta', repo.full_name, 'Matching repository' + (it.commit && it.commit.author && it.commit.author.date ? ' (latest ' + String(it.commit.author.date).slice(0, 10) + ')' : ''), 'commit-repo');
    }
    return out;
  }
});

/* --------------------------- username ----------------------------- */

addMod({
  id: 'username-profiles',
  name: 'Username across API-readable services',
  category: 'Username',
  types: ['username'],
  apis: ['github', 'gitlab', 'keybase', 'hn-firebase', 'npm', 'mastodon'],
  keyed: false,
  desc: 'Checks GitHub, GitLab, Keybase, Hacker News, npm and mastodon.social through APIs a browser may read.',
  run: async function (ctx) {
    const u = ctx.target.trim().replace(/^@/, '');
    if (!/^[a-zA-Z0-9._-]{1,64}$/.test(u)) throw new Error('Username contains characters outside [a-zA-Z0-9._-]');
    const out = [];
    const checked = { found: [], miss: [], err: [] };

    const gh = await safe(function () {
      return API.request('https://api.github.com/users/' + encodeURIComponent(u), { headers: API.githubHeaders(), timeout: 15000 });
    });
    if (gh && gh.ok && gh.data && gh.data.login) {
      const d = gh.data;
      checked.found.push('GitHub');
      ctx.add(out, 'url', d.html_url, 'GitHub profile', 'github');
      const bits = [];
      if (d.name) bits.push(d.name);
      if (d.company) bits.push(d.company);
      if (d.location) bits.push(d.location);
      if (d.bio) bits.push(d.bio);
      bits.push(d.public_repos + ' public repos');
      bits.push(d.followers + ' followers');
      ctx.add(out, 'meta', bits.join(' | ').slice(0, 260), 'GitHub profile: ' + d.login + (d.created_at ? ' (joined ' + d.created_at.slice(0, 10) + ')' : ''), 'github');
      if (d.blog) ctx.add(out, 'url', normUrl(d.blog), 'Blog link on GitHub profile', 'github');
      if (d.twitter_username) ctx.add(out, 'username', d.twitter_username, 'Twitter handle on GitHub profile', 'github');
    } else if (gh && gh.status === 404) checked.miss.push('GitHub');
    else checked.err.push('GitHub');

    const kb = await safe(function () {
      return API.request('https://keybase.io/_/api/1.0/user/lookup.json?username=' + encodeURIComponent(u), { timeout: 15000 });
    });
    if (kb && kb.ok && kb.data && kb.data.status) {
      if (kb.data.status.code === 0 && kb.data.them) {
        const t = kb.data.them, prof = t.profile || {}, basics = t.basics || {};
        checked.found.push('Keybase');
        ctx.add(out, 'meta', [prof.full_name, prof.location, prof.bio].filter(Boolean).join(' | ').slice(0, 240) || 'Profile present', 'Keybase profile: ' + (basics.username || u), 'keybase');
        const by = (t.proofs_summary && t.proofs_summary.by_presentation_group) || {};
        const proofs = [];
        for (const grp of Object.keys(by)) {
          for (const p of (by[grp] || [])) {
            if (p && p.human_url) proofs.push({ type: p.proof_type || grp, url: p.human_url, label: p.nametag || '' });
          }
        }
        for (const p of proofs.slice(0, 8)) ctx.add(out, 'url', p.url, 'Keybase proof: ' + p.type + (p.label ? ' (' + p.label + ')' : ''), 'keybase');
        if (proofs.length) ctx.add(out, 'meta', proofs.length + ' linked proof(s) on Keybase', 'Keybase proofs', 'keybase');
      } else if (kb.data.status.code === 205) checked.miss.push('Keybase');
      else checked.err.push('Keybase');
    } else checked.err.push('Keybase');

    const hn = await safe(function () {
      return API.request('https://hacker-news.firebaseio.com/v0/user/' + encodeURIComponent(u) + '.json', { timeout: 15000 });
    });
    if (hn && hn.ok) {
      if (hn.data) {
        const d = hn.data;
        checked.found.push('Hacker News');
        ctx.add(out, 'meta', 'karma ' + d.karma + ', joined ' + new Date((d.created || 0) * 1000).toISOString().slice(0, 10) + (d.about ? ' | ' + stripHtml(d.about).slice(0, 120) : ''), 'Hacker News user', 'hn');
        ctx.add(out, 'url', 'https://news.ycombinator.com/user?id=' + encodeURIComponent(u), 'Hacker News profile', 'hn');
      } else checked.miss.push('Hacker News');
    } else checked.err.push('Hacker News');

    const np = await safe(function () {
      return API.request('https://registry.npmjs.org/-/v1/search?text=' + encodeURIComponent('maintainer:' + u) + '&size=5', { timeout: 15000 });
    });
    if (np && np.ok && np.data) {
      const total = np.data.total || 0;
      const ms = (np.data.objects || []).filter(function (o) {
        return (o.package.maintainers || []).some(function (m) { return String(m.username).toLowerCase() === u.toLowerCase(); });
      });
      if (ms.length) {
        checked.found.push('npm');
        ctx.add(out, 'meta', total + ' package(s), e.g. ' + ms.map(function (o) { return o.package.name; }).slice(0, 4).join(', '), 'npm maintainer search', 'npm');
        ctx.add(out, 'url', 'https://www.npmjs.com/~' + encodeURIComponent(u), 'npm profile', 'npm');
      } else checked.miss.push('npm');
    } else checked.err.push('npm');

    const ms = await safe(function () {
      return API.request('https://mastodon.social/api/v1/accounts/lookup?acct=' + encodeURIComponent(u), { timeout: 15000 });
    });
    if (ms && ms.ok && ms.data && ms.data.url) {
      const d = ms.data;
      checked.found.push('Mastodon (mastodon.social)');
      ctx.add(out, 'url', d.url, 'Mastodon profile (mastodon.social)', 'mastodon');
      ctx.add(out, 'meta', [d.display_name, (d.followers_count != null ? d.followers_count : '?') + ' followers', stripHtml(d.note || '').slice(0, 120)].filter(Boolean).join(' | ').slice(0, 240), 'Mastodon account: @' + (d.acct || u), 'mastodon');
    } else if (ms && ms.status === 404) checked.miss.push('Mastodon (mastodon.social)');
    else checked.err.push('Mastodon (mastodon.social)');

    const gl = await safe(function () {
      return API.request('https://gitlab.com/api/v4/users?username=' + encodeURIComponent(u), { timeout: 15000 });
    });
    if (gl && gl.ok && Array.isArray(gl.data)) {
      const hit = gl.data.find(function (x) { return String(x.username).toLowerCase() === u.toLowerCase(); });
      if (hit) {
        checked.found.push('GitLab');
        ctx.add(out, 'url', hit.web_url || ('https://gitlab.com/' + hit.username), 'GitLab profile', 'gitlab');
        const bits = [hit.name, hit.bio, hit.location, hit.organization, hit.created_at ? 'joined ' + String(hit.created_at).slice(0, 10) : ''].filter(Boolean);
        ctx.add(out, 'meta', (bits.join(' | ') || 'Profile present').slice(0, 240), 'GitLab user: ' + hit.username, 'gitlab');
      } else checked.miss.push('GitLab');
    } else checked.err.push('GitLab');

    const totalChecked = checked.found.length + checked.miss.length;
    ctx.add(out, 'meta', checked.found.length + ' of ' + totalChecked + ' API-checked services reported a profile (' + checked.found.join(', ') + ')'
      + (checked.miss.length ? '; absent on: ' + checked.miss.join(', ') : '')
      + (checked.err.length ? '; could not check: ' + checked.err.join(', ') : ''), 'API check summary', 'summary');
    if (!out.length) throw new Error('No API-checked service returned a usable answer');
    return out;
  }
});

const USERNAME_SITES = [
  ['GitHub', 'https://github.com/{u}'],
  ['GitLab', 'https://gitlab.com/{u}'],
  ['Codeberg', 'https://codeberg.org/{u}'],
  ['Bitbucket', 'https://bitbucket.org/{u}'],
  ['SourceHut', 'https://sr.ht/~{u}'],
  ['Hugging Face', 'https://huggingface.co/{u}'],
  ['Kaggle', 'https://www.kaggle.com/{u}'],
  ['Docker Hub', 'https://hub.docker.com/u/{u}'],
  ['npm', 'https://www.npmjs.com/~{u}'],
  ['PyPI', 'https://pypi.org/user/{u}'],
  ['X / Twitter', 'https://x.com/{u}'],
  ['Bluesky', 'https://bsky.app/profile/{u}.bsky.social'],
  ['Mastodon (mastodon.social)', 'https://mastodon.social/@{u}'],
  ['Reddit', 'https://www.reddit.com/user/{u}'],
  ['Hacker News', 'https://news.ycombinator.com/user?id={u}'],
  ['Keybase', 'https://keybase.io/{u}'],
  ['Instagram', 'https://www.instagram.com/{u}/'],
  ['Facebook', 'https://www.facebook.com/{u}'],
  ['TikTok', 'https://www.tiktok.com/@{u}'],
  ['YouTube', 'https://www.youtube.com/@{u}'],
  ['Twitch', 'https://www.twitch.tv/{u}'],
  ['Steam', 'https://steamcommunity.com/id/{u}'],
  ['Pinterest', 'https://www.pinterest.com/{u}/'],
  ['Medium', 'https://medium.com/@{u}'],
  ['Substack', 'https://{u}.substack.com'],
  ['Dev.to', 'https://dev.to/{u}'],
  ['Telegram', 'https://t.me/{u}'],
  ['ORCID', 'https://orcid.org/{u}'],
  ['Speaker Deck', 'https://speakerdeck.com/{u}'],
  ['Product Hunt', 'https://www.producthunt.com/@{u}'],
  ['Dribbble', 'https://dribbble.com/{u}'],
  ['Behance', 'https://www.behance.net/{u}'],
  ['SoundCloud', 'https://soundcloud.com/{u}']
];

addMod({
  id: 'username-links',
  name: 'Profile link-outs',
  category: 'Username',
  types: ['username'],
  apis: [],
  keyed: false,
  desc: 'Sherlock/Maigret-style profile URLs to open manually. Not fetched, so not asserted as hits.',
  run: async function (ctx) {
    const u = ctx.target.trim().replace(/^@/, '');
    const out = [];
    for (const site of USERNAME_SITES) {
      ctx.add(out, 'link', site[1].replace('{u}', encodeURIComponent(u)), 'Manual check: ' + site[0], 'link');
    }
    ctx.add(out, 'meta', USERNAME_SITES.length + ' manual profile links generated. A 404 on the target site is the only way to confirm absence; these are not checked automatically.', 'Link-outs', 'links');
    return out;
  }
});

/* ------------------------------ org ------------------------------- */

addMod({
  id: 'org-intel',
  name: 'Organisation and keyword intel',
  category: 'Org',
  types: ['org'],
  apis: ['wikipedia', 'wikidata', 'hn-algolia', 'nominatim', 'github', 'ror', 'openalex', 'wsystem'],
  keyed: false,
  desc: 'Wikipedia, Wikidata, Hacker News, OpenStreetMap, ROR, OpenAlex, W System company and sanctions screening, and a GitHub org/user lookup for a name.',
  run: async function (ctx) {
    const q = ctx.target;
    const out = [];
    const qEnc = encodeURIComponent(q);

    const tasks = [];
    tasks.push(safe(async function () {
      const r = await API.request('https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=' + qEnc + '&format=json&origin=*&srlimit=5', { timeout: 15000 });
      if (r.ok && r.data && r.data.query) {
        for (const s of (r.data.query.search || [])) {
          ctx.add(out, 'url', 'https://en.wikipedia.org/wiki/' + encodeURIComponent(String(s.title).replace(/ /g, '_')), 'Wikipedia: ' + stripHtml(s.snippet).slice(0, 140), 'wikipedia');
        }
      }
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://www.wikidata.org/w/api.php?action=wbsearchentities&search=' + qEnc + '&language=en&format=json&origin=*&limit=5', { timeout: 15000 });
      if (r.ok && r.data) {
        for (const e of (r.data.search || [])) {
          ctx.add(out, 'url', 'https://www.wikidata.org/wiki/' + e.id, 'Wikidata ' + e.id + ': ' + (e.label || '') + (e.description ? ' - ' + e.description : ''), 'wikidata');
        }
      }
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://hn.algolia.com/api/v1/search?query=' + qEnc + '&tags=story&hitsPerPage=5', { timeout: 15000 });
      if (r.ok && r.data) {
        const hits = r.data.hits || [];
        ctx.add(out, 'meta', (r.data.nbHits != null ? r.data.nbHits : hits.length) + ' story hit(s) on Hacker News', 'HN mention count', 'hn');
        for (const h of hits) {
          ctx.add(out, 'url', h.url || ('https://news.ycombinator.com/item?id=' + h.objectID), 'HN: ' + (h.title || '') + ' (' + (h.points || 0) + ' points)', 'hn');
        }
      }
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://nominatim.openstreetmap.org/search?q=' + qEnc + '&format=json&limit=1', { timeout: 15000 });
      if (r.ok && r.data && r.data.length) {
        const p = r.data[0];
        ctx.add(out, 'meta', String(p.display_name || '').slice(0, 200) + ' (' + p.lat + ', ' + p.lon + ')', 'First Nominatim place match (keyword match, relevance unverified)', 'nominatim');
      }
    }));
    tasks.push(safe(async function () {
      const slug = q.trim().toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '');
      if (!slug) return;
      let r = await API.request('https://api.github.com/orgs/' + encodeURIComponent(slug), { headers: API.githubHeaders(), timeout: 15000 });
      let kind = 'organisation';
      if (r.status === 404) {
        r = await API.request('https://api.github.com/users/' + encodeURIComponent(slug), { headers: API.githubHeaders(), timeout: 15000 });
        kind = 'user';
      }
      if (r.ok && r.data && r.data.login) {
        const d = r.data;
        ctx.add(out, 'url', d.html_url, 'GitHub ' + kind + ': ' + d.login + ' (' + (d.public_repos != null ? d.public_repos : '?') + ' public repos)', 'github');
        const bits = [d.description, d.company, d.location].filter(Boolean);
        if (bits.length) ctx.add(out, 'meta', bits.join(' | ').slice(0, 220), 'GitHub ' + kind + ' details', 'github');
      }
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://api.ror.org/v2/organizations?query=' + qEnc, { timeout: 15000 });
      const item = r.ok && r.data && Array.isArray(r.data.items) ? r.data.items[0] : null;
      if (item) {
        const names = item.names || [];
        const disp = (names.find(function (x) { return x.types && x.types.indexOf('ror_display') !== -1; }) || names[0] || {}).value || item.id || q;
        const gl = (item.locations && item.locations[0] && item.locations[0].geonames_details) || {};
        const where = [gl.name, gl.country_name].filter(Boolean).join(', ');
        ctx.add(out, 'meta', disp + (where ? ' (' + where + ')' : ''), 'Research organisation registry (ROR)', 'ror');
        if (item.id) ctx.add(out, 'url', item.id, 'ROR record: ' + disp, 'ror');
        const web = (item.links || []).find(function (l) { return l.type === 'website'; });
        if (web && web.value) ctx.add(out, 'url', web.value, 'Website on ROR record: ' + disp, 'ror');
      }
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://api.openalex.org/institutions?search=' + qEnc + '&per-page=1', { timeout: 15000 });
      const inst = r.ok && r.data && Array.isArray(r.data.results) ? r.data.results[0] : null;
      if (inst) {
        const bits = [inst.type, inst.country_code].filter(Boolean).join(', ');
        ctx.add(out, 'meta', inst.display_name + (bits ? ' (' + bits + ')' : '') + ' - ' + (inst.works_count != null ? inst.works_count : '?') + ' works, ' + (inst.cited_by_count != null ? inst.cited_by_count : '?') + ' citations', 'Institution record (OpenAlex)', 'openalex');
        if (inst.id) ctx.add(out, 'url', inst.id, 'OpenAlex record: ' + inst.display_name, 'openalex');
        if (inst.homepage_url) ctx.add(out, 'url', inst.homepage_url, 'Homepage on OpenAlex record', 'openalex');
      }
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://api.wsystem.dev/company?q=' + qEnc, { timeout: 15000 });
      const rows = r.ok && r.data && Array.isArray(r.data.results) ? r.data.results : [];
      for (const c of rows.slice(0, 3)) {
        const bits = [c.country, c.city, c.status ? String(c.status).toLowerCase() : '', c.registry_id ? 'registry ' + c.registry_id : '', c.lei ? 'LEI ' + c.lei : '', c.source ? 'via ' + c.source : ''].filter(Boolean);
        ctx.add(out, 'meta', (c.name || '') + ' - ' + bits.join('; '), 'Company registry (W System)', 'wsystem');
        if (c.website) ctx.add(out, 'url', normUrl(c.website), 'Website in company record: ' + c.name, 'wsystem');
        if (c.source_url) ctx.add(out, 'url', c.source_url, 'Registry source for ' + c.name, 'wsystem');
      }
      if (!rows.length) ctx.add(out, 'meta', 'No company registry match for ' + q, 'Company registry (W System)', 'wsystem');
    }));
    tasks.push(safe(async function () {
      const r = await API.request('https://api.wsystem.dev/sanctions/screen?name=' + qEnc, { timeout: 15000 });
      if (r.ok && r.data) {
        const d = r.data;
        const matches = Array.isArray(d.matches) ? d.matches : [];
        if (d.status === 'no_match' || !matches.length) {
          ctx.add(out, 'meta', 'No match in EU, UN, OFAC and UK sanctions lists (top score ' + (d.top_score != null ? d.top_score : 'n/a') + ')', 'Sanctions screening (W System)', 'sanctions');
        } else {
          for (const mt of matches.slice(0, 3)) {
            ctx.add(out, 'meta', (mt.sanctioned_name || mt.matched_name || 'match') + ' - ' + (mt.list || '') + ' ' + (mt.list_id || '') + ' (score ' + (mt.score != null ? mt.score : '?') + ')' + (mt.matched_name ? '; matched "' + mt.matched_name + '"' : ''), 'Sanctions candidate (W System)', 'sanctions');
          }
        }
      }
    }));

    await Promise.all(tasks);
    if (!out.length) throw new Error('No results from Wikipedia, Wikidata, Hacker News, Nominatim, GitHub, ROR, OpenAlex or W System');
    return out;
  }
});
