// tickwise charts: the offset ruler, offset traces over time and the
// stratum tree, drawn as SVG with no library.

const NS = 'http://www.w3.org/2000/svg';

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) el.append(k instanceof Node ? k : String(k));
  return el;
}

// dur writes nanoseconds the way the command line does: µs, ms or s with
// three significant figures.
export function dur(ns) {
  const a = Math.abs(ns);
  const fig = (v, unit) => `${v >= 100 ? Math.round(v) : v >= 10 ? v.toFixed(1).replace(/\.0$/, '') : v.toFixed(2).replace(/\.?0+$/, '')}${unit}`;
  if (a < 1e3) return `${Math.round(a)}ns`;
  if (a < 1e6) return fig(a / 1e3, 'µs');
  if (a < 1e9) return fig(a / 1e6, 'ms');
  return fig(a / 1e9, 's');
}

export function signed(ns) {
  if (ns === 0) return '0';
  return (ns > 0 ? '+' : '−') + dur(ns);
}

const cls = (worst) => (worst === 'bad' || worst === 'warn' || worst === 'info' ? worst : 'ok');

// --- ruler ----------------------------------------------------------------
// The ruler places every server and client on one axis by how far its
// clock is from the consensus. The scale is logarithmic away from a linear
// middle so that a microsecond and a few seconds both find a place.
const LIN = 1e5; // 100µs: below this the scale is linear

function symlog(ns) { return Math.sign(ns) * Math.log10(1 + Math.abs(ns) / LIN); }

export function ruler(items, opts) {
  const W = 1100;
  const padX = 30;
  const reach = Math.max(10e6, opts.tol * 2, ...items.map((i) => Math.abs(i.offset) * 1.3));
  const top = symlog(reach);
  const x = (ns) => padX + ((symlog(ns) + top) / (2 * top)) * (W - 2 * padX);
  const servers = items.filter((i) => i.kind === 'server');
  const clients = items.filter((i) => i.kind === 'client');
  // Stack marks that would overlap.
  const stack = (list, step) => {
    const used = new Map();
    return list.slice().sort((a, b) => Math.abs(a.offset) - Math.abs(b.offset)).map((it) => {
      const px = x(it.offset);
      const slot = Math.round(px / 11);
      const n = used.get(slot) || 0;
      used.set(slot, n + 1);
      return { it, px, row: n, step };
    });
  };
  const sMarks = stack(servers, -13);
  const cMarks = stack(clients, 13);
  const rows = (ms) => Math.max(1, ...ms.map((m) => m.row + 1));
  const axisY = 34 + rows(sMarks) * 13;
  const H = axisY + 40 + rows(cMarks) * 13 + 12;
  const ticks = [];
  for (const t of [1e6, 1e7, 1e8, 1e9, 1e10, 1e11]) if (t < reach) ticks.push(t, -t);
  const g = s('svg', { class: 'chart ruler', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Offset of every clock from the consensus' });
  const bx0 = x(-opts.tol);
  const bx1 = x(opts.tol);
  g.append(
    s('rect', { class: 'band', x: bx0, y: 8, width: bx1 - bx0, height: H - 16 }),
    s('line', { class: 'band-edge', x1: bx0, x2: bx0, y1: 8, y2: H - 8 }),
    s('line', { class: 'band-edge', x1: bx1, x2: bx1, y1: 8, y2: H - 8 }),
    s('text', { x: bx1 + 5, y: 18 }, `±${dur(opts.tol)}`),
    s('text', { class: 'lane', x: padX, y: 18 }, 'servers'),
    s('text', { class: 'lane', x: padX, y: H - 8 }, 'clients'),
    s('line', { class: 'axis', x1: padX, x2: W - padX, y1: axisY, y2: axisY }),
    s('line', { class: 'zero', x1: x(0), x2: x(0), y1: 8, y2: H - 8 }));
  for (const t of ticks) {
    g.append(s('line', { class: 'axis', x1: x(t), x2: x(t), y1: axisY - 4, y2: axisY + 4 }),
      s('text', { x: x(t), y: axisY + 17, 'text-anchor': 'middle' }, signed(t)));
  }
  g.append(s('text', { x: x(0), y: axisY + 17, 'text-anchor': 'middle' }, '0'));
  const draw = (m, kind) => {
    const y = axisY + (kind === 'server' ? -12 : 34) + m.row * m.step;
    const c = cls(m.it.worst);
    const attrs = {
      class: `mark ${c}`,
      onmousemove: (e) => opts.tip(e, m.it),
      onmouseleave: opts.hide,
      onclick: () => opts.open(m.it),
    };
    return kind === 'server'
      ? s('rect', { ...attrs, x: m.px - 4.5, y: y - 4.5, width: 9, height: 9, transform: `rotate(45 ${m.px} ${y})` })
      : s('circle', { ...attrs, cx: m.px, cy: y, r: 4.5 });
  };
  for (const m of sMarks) g.append(draw(m, 'server'));
  for (const m of cMarks) g.append(draw(m, 'client'));
  return g;
}

// --- trace ----------------------------------------------------------------
function niceStep(range, n) {
  const raw = range / n;
  const p = 10 ** Math.floor(Math.log10(raw));
  for (const m of [1, 2, 5, 10]) if (m * p >= raw) return m * p;
  return 10 * p;
}

// trace draws one clock's offset over the capture, the zero line and the
// tolerance band.
export function trace(points, opts) {
  const W = 1100;
  const H = opts.height || 230;
  const L = 70;
  const R = 16;
  const T = 14;
  const B = 26;
  const t0 = new Date(opts.start).getTime();
  const t1 = Math.max(new Date(opts.end).getTime(), t0 + 1000);
  const vals = points.map((p) => p.offset);
  let span = Math.max(1e3, ...vals.map(Math.abs)) * 1.25;
  if (opts.tol < span && opts.tol * 3 > span) span = opts.tol * 1.3;
  const x = (iso) => L + ((new Date(iso).getTime() - t0) / (t1 - t0)) * (W - L - R);
  const y = (ns) => T + ((span - ns) / (2 * span)) * (H - T - B);
  const g = s('svg', { class: 'chart trace-chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': opts.label || 'Offset over time' });
  const tb = Math.min(opts.tol, span);
  g.append(s('rect', { class: 'band', x: L, y: y(tb), width: W - L - R, height: y(-tb) - y(tb) }));
  if (opts.tol < span) {
    g.append(s('line', { class: 'band-edge', x1: L, x2: W - R, y1: y(opts.tol), y2: y(opts.tol) }),
      s('line', { class: 'band-edge', x1: L, x2: W - R, y1: y(-opts.tol), y2: y(-opts.tol) }));
  }
  const step = niceStep(2 * span, 4);
  for (let v = 0; v <= span; v += step) {
    for (const sv of v === 0 ? [0] : [v, -v]) {
      g.append(s('line', { class: sv === 0 ? 'zero' : 'grid', x1: L, x2: W - R, y1: y(sv), y2: y(sv) }),
        s('text', { x: L - 8, y: y(sv) + 4, 'text-anchor': 'end' }, sv === 0 ? '0' : signed(sv)));
    }
  }
  const minutes = (t1 - t0) / 60000;
  const every = minutes > 60 ? 15 : minutes > 20 ? 5 : minutes > 6 ? 2 : 1;
  for (let m = 0; m <= minutes; m += every) {
    const at = new Date(t0 + m * 60000);
    const px = L + ((m * 60000) / (t1 - t0)) * (W - L - R);
    g.append(s('line', { class: 'axis', x1: px, x2: px, y1: H - B, y2: H - B + 4 }),
      s('text', { x: px, y: H - 6, 'text-anchor': 'middle' }, at.toISOString().slice(11, 16)));
  }
  g.append(s('line', { class: 'axis', x1: L, x2: W - R, y1: H - B, y2: H - B }));
  if (!points.length) {
    g.append(s('text', { x: W / 2, y: H / 2, 'text-anchor': 'middle' }, 'no exchange gave an offset'));
    return g;
  }
  const c = cls(opts.worst);
  const d = points.map((p, i) => `${i ? 'L' : 'M'}${x(p.at).toFixed(1)},${y(p.offset).toFixed(1)}`).join('');
  g.append(s('path', { class: `trace ${c === 'ok' || c === 'info' ? '' : c}`, d }));
  for (const p of points) {
    const out = Math.abs(p.offset) > opts.tol;
    g.append(s('circle', { class: `pt ${out ? (c === 'ok' || c === 'info' ? 'warn' : c) : ''}`, cx: x(p.at), cy: y(p.offset), r: 2.4 }),
      s('circle', { class: 'hit', cx: x(p.at), cy: y(p.offset), r: 7, onmousemove: (e) => opts.tip(e, p), onmouseleave: opts.hide }));
  }
  return g;
}

// --- tree -----------------------------------------------------------------
const LAST = 99;

function layerOf(n) {
  if (n.kind === 'refclock' || n.kind === 'external') return 0;
  if (!n.stratum || n.stratum >= 16) return LAST;
  return n.stratum;
}

// short keeps a long address readable in a crowded row.
function short(label, crowded) {
  if (!crowded) return label;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(label)) return '.' + label.split('.').pop();
  const i = label.lastIndexOf('::');
  if (label.includes(':') && i >= 0) return label.slice(i);
  return label;
}

// tree lays the stratum tree out in rows, one per stratum, with the
// reference clocks on top and unsynchronised hosts at the bottom.
export function tree(t, opts) {
  const nodes = new Map(t.nodes.map((n) => [n.id, { ...n, layer: layerOf(n), parents: [], x: 0, y: 0 }]));
  for (const e of t.edges) {
    if (e.kind === 'sync' && nodes.has(e.from) && nodes.has(e.to)) nodes.get(e.from).parents.push(e.to);
  }
  const layers = [...new Set([...nodes.values()].map((n) => n.layer))].sort((a, b) => a - b);
  const rows = layers.map((l) => [...nodes.values()].filter((n) => n.layer === l));
  const gapOf = (row) => (row.length > 9 ? 58 : Math.max(58, Math.max(...row.map((n) => n.label.length)) * 7.4 + 16));
  const W = Math.max(1100, Math.max(...rows.map((r) => r.length * gapOf(r))) + 140);
  const rowH = 92;
  const H = rows.length * rowH + 20;
  // place puts each clock under its sources where it can, keeping the
  // row's clocks a gap apart and inside the picture.
  const place = (row, want) => {
    const gap = gapOf(row);
    const span = (row.length - 1) * gap;
    const lo = 110;
    const hi = W - 30;
    row.forEach((n, i) => { n.x = want ? want(n, i) : lo + (hi - lo - span) / 2 + i * gap; });
    if (!want) return;
    for (let i = 1; i < row.length; i++) row[i].x = Math.max(row[i].x, row[i - 1].x + gap);
    const over = row[row.length - 1].x - hi;
    if (over > 0) for (const n of row) n.x -= over;
    for (let i = row.length - 2; i >= 0; i--) row[i].x = Math.min(row[i].x, row[i + 1].x - gap);
    const under = lo - row[0].x;
    if (under > 0) for (const n of row) n.x += under;
  };
  rows[0].sort((a, b) => a.id.localeCompare(b.id));
  place(rows[0]);
  for (let pass = 0; pass < 2; pass++) {
    for (let r = 1; r < rows.length; r++) {
      const bary = (n) => {
        const ps = n.parents.map((p) => nodes.get(p)).filter((p) => p.layer < n.layer);
        return ps.length ? ps.reduce((a, p) => a + p.x, 0) / ps.length : Infinity;
      };
      rows[r].sort((a, b) => bary(a) - bary(b) || a.id.localeCompare(b.id, undefined, { numeric: true }));
      place(rows[r]);
      const even = new Map(rows[r].map((n) => [n, n.x]));
      place(rows[r], (n) => (Number.isFinite(bary(n)) ? bary(n) : even.get(n)));
    }
  }
  rows.forEach((row, r) => row.forEach((n) => { n.y = 30 + r * rowH; }));
  const g = s('svg', { class: 'chart tree', viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': 'Who takes time from whom' });
  rows.forEach((row, r) => {
    const l = layers[r];
    const label = l === 0 ? 'sources' : l === LAST ? 'unsynced' : `stratum ${l}`;
    g.append(s('line', { class: 'layer', x1: 0, x2: W, y1: row[0].y + rowH / 2 + 4, y2: row[0].y + rowH / 2 + 4 }),
      s('text', { class: 'lane', x: 0, y: row[0].y + 4 }, label));
  });
  const edgeEls = [];
  for (const e of t.edges) {
    const a = nodes.get(e.from);
    const b = nodes.get(e.to);
    if (!a || !b) continue;
    let d;
    let k = e.kind === 'sync' ? 'sync' : 'poll';
    if (b.layer < a.layer) {
      const my = (a.y + b.y) / 2;
      d = `M${b.x},${b.y + 42} C${b.x},${my + 20} ${a.x},${my + 20} ${a.x},${a.y - 9}`;
    } else {
      // A source at the same stratum or below: time runs in a circle.
      if (k === 'sync' && a.layer !== LAST) k = 'loop';
      const bend = Math.max(40, Math.abs(a.x - b.x) / 2);
      d = `M${a.x + 9},${a.y} C${a.x + bend},${a.y - 34} ${b.x + bend},${b.y - 34} ${b.x + 9},${b.y}`;
    }
    const el = s('path', { class: `edge ${k}`, d });
    el.dataset.from = e.from;
    el.dataset.to = e.to;
    edgeEls.push(el);
  }
  // Poll edges first, so the sync edges lie on top.
  edgeEls.sort((p, q) => (p.classList.contains('poll') ? 0 : 1) - (q.classList.contains('poll') ? 0 : 1));
  g.append(...edgeEls);
  const light = (id, on) => {
    for (const el of edgeEls) if (el.dataset.from === id || el.dataset.to === id) el.classList.toggle('on', on);
  };
  for (const row of rows) {
    const crowded = row.length > 9;
    for (const n of row) {
      const c = n.worst || '';
      const kind = n.kind === 'refclock' ? 'ref' : n.kind === 'external' ? 'ext' : n.layer === LAST ? 'dead' : '';
      const shape = n.kind === 'refclock' || n.kind === 'external'
        ? s('rect', { x: n.x - 9, y: n.y - 9, width: 18, height: 18 })
        : n.kind === 'server'
          ? s('rect', { x: n.x - 8, y: n.y - 8, width: 16, height: 16, transform: `rotate(45 ${n.x} ${n.y})` })
          : s('circle', { cx: n.x, cy: n.y, r: 7.5 });
      const grp = s('g', {
        class: `node ${c} ${kind}`,
        tabindex: n.kind === 'refclock' || n.kind === 'external' ? null : '0',
        onmouseenter: () => light(n.id, true),
        onmousemove: (e) => opts.tip(e, n),
        onmouseleave: () => { light(n.id, false); opts.hide(); },
        onclick: () => opts.open(n),
        onkeydown: (e) => { if (e.key === 'Enter') opts.open(n); },
      }, shape,
      s('text', { x: n.x, y: n.y + 24, 'text-anchor': 'middle' }, short(n.label, crowded)),
      n.hasOffset ? s('text', { class: 'sm', x: n.x, y: n.y + 37, 'text-anchor': 'middle' }, signed(n.offset)) : null);
      g.append(grp);
    }
  }
  return g;
}
