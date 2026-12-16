'use strict';

/* Force-directed entity graph rendered as plain SVG. No library. */
const Graph = (() => {
  const W = 1000, H = 700;
  const COLORS = {
    domain: '#3ddc97', hostname: '#3ddc97', ip: '#6aa9ff', asn: '#b48cff', email: '#ffb454',
    username: '#ff7bc2', url: '#7fd3ff', org: '#e9d28a', default: '#dbe4ee'
  };
  const PIVOTABLE = ['domain', 'hostname', 'ip', 'asn', 'email', 'username', 'org'];

  let svg = null, detailEl = null;
  let nodes = [], edges = [];
  let vb = { x: 0, y: 0, w: W, h: H };
  let layoutKey = '';
  let selected = null;
  let onPivot = null;
  let drag = null;
  let fittedOnce = false;

  function colorOf(t) { return COLORS[t] || COLORS.default; }
  function escAttr(s) { return esc(s).replace(/\n/g, ' '); }
  function trunc(s, n) { s = String(s || ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
  function radius(n, deg) {
    const base = n.root ? 12 : 6.5;
    return Math.min(18, base + Math.sqrt(deg || 1) * 2.1);
  }
  function degreeMap() {
    const m = new Map();
    for (const e of edges) {
      m.set(e.from, (m.get(e.from) || 0) + 1);
      m.set(e.to, (m.get(e.to) || 0) + 1);
    }
    return m;
  }
  function computeLayout() {
    const n = nodes.length;
    if (!n) return;
    // seed positions on a phyllotaxis spiral so the initial state is spread out
    nodes.forEach(function (nd, i) {
      const ang = i * 2.399963229728653;
      const rad = 46 + Math.sqrt(i) * (n > 80 ? 44 : 62);
      nd.x = 500 + Math.cos(ang) * rad;
      nd.y = 350 + Math.sin(ang) * rad * 0.72;
    });
    const idx = new Map(nodes.map(function (nd, i) { return [nd.id, i]; }));
    const E = [];
    for (const e of edges) {
      const a = idx.get(e.from), b = idx.get(e.to);
      if (a != null && b != null && a !== b) E.push([a, b]);
    }
    const rep = n > 160 ? 650 : (n > 60 ? 1300 : 2400);
    const iters = n > 200 ? 70 : 130;
    for (let it = 0; it < iters; it++) {
      const fx = new Float64Array(n), fy = new Float64Array(n);
      for (let i = 0; i < n; i++) {
        for (let j = i + 1; j < n; j++) {
          let dx = nodes[i].x - nodes[j].x, dy = nodes[i].y - nodes[j].y;
          let d2 = dx * dx + dy * dy;
          if (d2 < 4) { dx = (i % 2 ? 1 : -1) * 0.7; dy = (j % 2 ? 1 : -1) * 0.7; d2 = 1; }
          const f = rep / d2;
          const d = Math.sqrt(d2);
          fx[i] += (dx / d) * f; fy[i] += (dy / d) * f;
          fx[j] -= (dx / d) * f; fy[j] -= (dy / d) * f;
        }
      }
      for (const pair of E) {
        const a = pair[0], b = pair[1];
        const dx = nodes[b].x - nodes[a].x, dy = nodes[b].y - nodes[a].y;
        const d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (d - 90) * 0.014;
        fx[a] += (dx / d) * f; fy[a] += (dy / d) * f;
        fx[b] -= (dx / d) * f; fy[b] -= (dy / d) * f;
      }
      for (let i = 0; i < n; i++) {
        fx[i] += (500 - nodes[i].x) * 0.008;
        fy[i] += (350 - nodes[i].y) * 0.008;
        const step = 0.6;
        nodes[i].x = clamp(nodes[i].x + clamp(fx[i], -40, 40) * step, 30, W - 30);
        nodes[i].y = clamp(nodes[i].y + clamp(fy[i], -40, 40) * step, 30, H - 30);
      }
    }
  }

  function applyVb() { svg.setAttribute('viewBox', vb.x + ' ' + vb.y + ' ' + vb.w + ' ' + vb.h); }

  function render() {
    if (!svg) return;
    const deg = degreeMap();
    const nodeById = new Map(nodes.map(function (nd) { return [nd.id, nd]; }));
    let s = '';
    const showEdgeLabels = nodes.length <= 70 && vb.w < 1600;
    for (const e of edges) {
      const a = nodeById.get(e.from), b = nodeById.get(e.to);
      if (!a || !b) continue;
      s += '<line x1="' + a.x.toFixed(1) + '" y1="' + a.y.toFixed(1) + '" x2="' + b.x.toFixed(1) + '" y2="' + b.y.toFixed(1) + '" stroke="#243447" stroke-width="1.1"/>';
      if (showEdgeLabels && e.l) {
        const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
        s += '<text x="' + mx.toFixed(1) + '" y="' + (my - 3).toFixed(1) + '" text-anchor="middle" font-size="8.5" fill="#5f758a" style="pointer-events:none">' + escAttr(trunc(e.l, 26)) + '</text>';
      }
    }
    nodes.forEach(function (nd, i) {
      const r = radius(nd, deg.get(nd.id));
      const sel = selected === nd.id;
      s += '<g class="gnode" data-i="' + i + '" style="cursor:pointer">';
      s += '<circle cx="' + nd.x.toFixed(1) + '" cy="' + nd.y.toFixed(1) + '" r="' + r.toFixed(1) + '" fill="' + colorOf(nd.t) + '" fill-opacity="' + (nd.root ? '1' : '0.88') + '" stroke="' + (sel ? '#ffffff' : '#0b0f14') + '" stroke-width="' + (sel ? '2.4' : '1.5') + '"/>';
      s += '<text x="' + nd.x.toFixed(1) + '" y="' + (nd.y + r + 12).toFixed(1) + '" text-anchor="middle" font-size="10.5" fill="' + (sel ? '#ffffff' : '#a9bbcd') + '" style="pointer-events:none;font-family:ui-monospace,Menlo,Consolas,monospace">' + escAttr(trunc(nd.v, 30)) + '</text>';
      s += '</g>';
    });
    svg.innerHTML = s;
    renderDetail();
  }

  function renderDetail() {
    if (!detailEl) return;
    if (!selected) {
      detailEl.innerHTML = '<h2>Node detail</h2><p class="small">Click a node to inspect it. Drag the canvas to pan, scroll to zoom. Click the target again or press Re-layout to tidy the graph.</p>' +
        '<p class="small">' + nodes.length + ' node(s), ' + edges.length + ' edge(s).</p>';
      return;
    }
    const nd = nodes.find(function (n) { return n.id === selected; });
    if (!nd) { selected = null; renderDetail(); return; }
    const neigh = [];
    for (const e of edges) {
      if (e.from === nd.id) neigh.push({ id: e.to, l: e.l });
      else if (e.to === nd.id) neigh.push({ id: e.from, l: e.l });
    }
    const byId = new Map(nodes.map(function (n) { return [n.id, n]; }));
    let h = '<h2>Node detail</h2>';
    h += '<dl class="kv"><dt>type</dt><dd><span class="type-pill t-' + escAttr(nd.t) + '">' + esc(nd.t) + '</span></dd><dt>value</dt><dd>' + esc(nd.v) + '</dd><dt>edges</dt><dd>' + neigh.length + '</dd></dl>';
    if (PIVOTABLE.indexOf(nd.t) !== -1) {
      h += '<div class="row" style="margin-bottom:10px"><button class="small primary" id="pivotNode">Pivot to this ' + esc(nd.t) + '</button></div>';
    }
    if (neigh.length) {
      h += '<h3 class="small" style="color:var(--faint);letter-spacing:.06em;text-transform:uppercase;font-size:11px">Neighbours (' + neigh.length + ')</h3><ul>';
      for (const nb of neigh.slice(0, 60)) {
        const target = byId.get(nb.id);
        if (!target) continue;
        h += '<li><button class="linklike" data-goto="' + escAttr(nb.id) + '"><span class="type-pill t-' + escAttr(target.t) + '">' + esc(target.t) + '</span> ' + esc(trunc(target.v, 70)) + '</button>' + (nb.l ? ' <span class="tiny">' + esc(nb.l) + '</span>' : '') + '</li>';
      }
      if (neigh.length > 60) h += '<li class="tiny">and ' + (neigh.length - 60) + ' more</li>';
      h += '</ul>';
    }
    detailEl.innerHTML = h;
    const pv = $('#pivotNode', detailEl);
    if (pv) pv.addEventListener('click', function () {
      const type = nd.t === 'hostname' ? 'domain' : nd.t;
      if (onPivot) onPivot(type, nd.v);
    });
    $$('[data-goto]', detailEl).forEach(function (b) {
      b.addEventListener('click', function () {
        selected = b.getAttribute('data-goto');
        render();
      });
    });
  }

  function fit() {
    if (!nodes.length) { vb = { x: 0, y: 0, w: W, h: H }; applyVb(); return; }
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const n of nodes) {
      minX = Math.min(minX, n.x); maxX = Math.max(maxX, n.x);
      minY = Math.min(minY, n.y); maxY = Math.max(maxY, n.y);
    }
    const pad = 70;
    let w = Math.max(200, (maxX - minX) + pad * 2);
    let h = Math.max(140, (maxY - minY) + pad * 2);
    if (w / h > W / H) h = w * H / W; else w = h * W / H;
    vb = { x: (minX + maxX) / 2 - w / 2, y: (minY + maxY) / 2 - h / 2, w: w, h: h };
    applyVb();
  }

  function zoomBy(factor, cx, cy) {
    if (cx == null) { cx = vb.x + vb.w / 2; cy = vb.y + vb.h / 2; }
    const nw = clamp(vb.w * factor, 150, 4200);
    const nh = nw * H / W;
    const rx = (cx - vb.x) / vb.w, ry = (cy - vb.y) / vb.h;
    vb = { x: cx - rx * nw, y: cy - ry * nh, w: nw, h: nh };
    applyVb();
    render();
  }

  function setData(newNodes, newEdges) {
    nodes = newNodes;
    edges = newEdges;
    nodes.forEach(function (n) { if (n.x == null || n.y == null) n._pos = false; });
    const key = nodes.length + ':' + edges.length + ':' + nodes.map(function (n) { return n.id; }).join('|').length;
    const anyMissing = nodes.some(function (n) { return typeof n.x !== 'number' || typeof n.y !== 'number'; });
    if (key !== layoutKey || anyMissing) {
      layoutKey = key;
      computeLayout();
      if (!fittedOnce) { fittedOnce = true; fit(); } else { fit(); }
      render();
    } else {
      // recompute layout on explicit relayout, otherwise just redraw
      render();
    }
  }

  function relayout() {
    computeLayout();
    fit();
    render();
  }

  function exportSvg() {
    const clone = svg.cloneNode(true);
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    clone.setAttribute('width', '1200');
    clone.setAttribute('height', '840');
    clone.setAttribute('viewBox', vb.x + ' ' + vb.y + ' ' + vb.w + ' ' + vb.h);
    const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bg.setAttribute('x', vb.x); bg.setAttribute('y', vb.y);
    bg.setAttribute('width', vb.w); bg.setAttribute('height', vb.h);
    bg.setAttribute('fill', '#0b0f14');
    clone.insertBefore(bg, clone.firstChild);
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + new XMLSerializer().serializeToString(clone);
  }

  function init(svgEl, detail, opts) {
    svg = svgEl;
    detailEl = detail;
    onPivot = (opts && opts.onPivot) || null;
    applyVb();
    render();

    svg.addEventListener('click', function (e) {
      const g = e.target.closest ? e.target.closest('.gnode') : null;
      if (g) {
        const i = Number(g.getAttribute('data-i'));
        if (nodes[i]) { selected = selected === nodes[i].id ? null : nodes[i].id; render(); }
      }
    });
    svg.addEventListener('pointerdown', function (e) {
      if (e.button !== 0) return;
      drag = { x: e.clientX, y: e.clientY, vx: vb.x, vy: vb.y, moved: false };
      svg.setPointerCapture(e.pointerId);
      svg.classList.add('dragging');
    });
    svg.addEventListener('pointermove', function (e) {
      if (!drag) return;
      const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      if (!drag.moved) return;
      const rect = svg.getBoundingClientRect();
      const sx = vb.w / Math.max(1, rect.width), sy = vb.h / Math.max(1, rect.height);
      vb.x = drag.vx - dx * sx;
      vb.y = drag.vy - dy * sy;
      applyVb();
    });
    function endDrag(e) {
      if (!drag) return;
      const moved = drag.moved;
      drag = null;
      svg.classList.remove('dragging');
      try { svg.releasePointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      if (moved) render();
    }
    svg.addEventListener('pointerup', endDrag);
    svg.addEventListener('pointercancel', endDrag);
    svg.addEventListener('wheel', function (e) {
      e.preventDefault();
      const rect = svg.getBoundingClientRect();
      const px = (e.clientX - rect.left) / Math.max(1, rect.width);
      const py = (e.clientY - rect.top) / Math.max(1, rect.height);
      const wx = vb.x + px * vb.w, wy = vb.y + py * vb.h;
      const factor = e.deltaY < 0 ? 0.88 : 1 / 0.88;
      const nw = clamp(vb.w * factor, 150, 4200);
      const nh = nw * H / W;
      vb = { x: wx - px * nw, y: wy - py * nh, w: nw, h: nh };
      applyVb();
      render();
    }, { passive: false });
    window.addEventListener('resize', function () { /* viewBox scales automatically */ });
  }

  return {
    init: init, setData: setData, relayout: relayout, fit: fit,
    zoomIn: function () { zoomBy(0.8); }, zoomOut: function () { zoomBy(1.25); },
    exportSvg: exportSvg,
    clearSelection: function () { selected = null; render(); }
  };
})();
