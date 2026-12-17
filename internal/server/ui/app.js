// tickwise panel: hash-routed pages over the JSON API, redrawn when the
// server says a capture changed.
import { ruler, trace, tree, dur, signed } from './charts.js';

const $ = (sel) => document.querySelector(sel);
const page = $('#page');
const tip = $('#tip');

const DEFAULT_TOL = 128e6;

const state = {
  token: '',
  meta: null,
  policy: null,
  captures: [],
  cid: sessionStorage.getItem('tickwise.capture') || '',
  view: null,
  viewKey: '',
  checks: null,
  srvUI: { q: '', only: '' },
  cliUI: { q: '', only: '' },
  findUI: { level: '', open: new Set() },
  checkText: '',
  checkResult: null,
};

// --- DOM helper; text is always set as text ----------------------------------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(Infinity)) {
    if (k == null || k === false) continue;
    el.append(k instanceof Node ? k : String(k));
  }
  return el;
}

// --- API -----------------------------------------------------------------------
function withToken(path) {
  if (!state.token) return path;
  return path + (path.includes('?') ? '&' : '?') + 'token=' + encodeURIComponent(state.token);
}

class Unauthorized extends Error {}

async function api(path, opts) {
  const res = await fetch(withToken(path), { cache: 'no-store', ...(opts || {}) });
  if (res.status === 401) throw new Unauthorized();
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

const current = () => state.captures.find((c) => c.id === state.cid) || null;

async function view() {
  const c = current();
  if (!c) return null;
  const key = c.id + ':' + c.version;
  if (state.view && state.viewKey === key) return state.view;
  state.view = await api(`/api/captures/${c.id}`);
  state.viewKey = key;
  return state.view;
}

async function checks() {
  if (!state.checks) state.checks = await api('/api/checks');
  return state.checks;
}

const checkFor = (code) => (state.checks || []).find((c) => c.code === code) || { code, level: 'warn', title: code, why: '', fix: '' };
const tol = () => (state.policy && state.policy.maxOffset) || DEFAULT_TOL;

// --- formatting ----------------------------------------------------------------
const num = (n) => Number(n || 0).toLocaleString('en');
const plural = (n, noun, many) => `${num(n)} ${n === 1 ? noun : many || noun + 's'}`;
const clock = (iso) => (iso && !iso.startsWith('0001') ? new Date(iso).toISOString().slice(11, 19) : '–');
const mono = (t) => h('span', { class: 'mono' }, t);
const dash = (v) => (v ? v : h('span', { class: 'muted' }, '–'));
const durOr = (ns) => (ns ? dur(ns) : '–');

function fmtSecs(sec) {
  if (!(sec > 0)) return '0 s';
  sec = Math.round(sec);
  if (sec < 60) return `${sec} s`;
  if (sec < 3600) return `${Math.floor(sec / 60)} min ${sec % 60} s`;
  return `${Math.floor(sec / 3600)} h ${Math.floor((sec % 3600) / 60)} min`;
}

function offset(has, ns, big) {
  if (!has) return h('span', { class: 'muted' }, '–');
  const a = Math.abs(ns);
  const c = a > tol() * 4 ? 'bad' : a > tol() ? 'warn' : '';
  return h('span', { class: `off ${c} ${big ? 'big' : ''}` }, signed(ns));
}

function stratum(n) {
  if (!n) return '–';
  if (n >= 16) return 'unsynced';
  return String(n);
}

function showTip(e, ...lines) {
  tip.replaceChildren(...lines);
  tip.hidden = false;
  const pad = 14;
  let x = e.clientX + pad;
  let y = e.clientY + pad;
  if (x + tip.offsetWidth > innerWidth - 8) x = e.clientX - tip.offsetWidth - pad;
  if (y + tip.offsetHeight > innerHeight - 8) y = e.clientY - tip.offsetHeight - pad;
  tip.style.left = `${x}px`;
  tip.style.top = `${y}px`;
}

function hideTip() { tip.hidden = true; }

// --- pieces ----------------------------------------------------------------------
function head(title, sub, ...right) {
  return h('div', { class: 'head' },
    h('div', {}, h('h1', {}, title), sub ? h('p', { class: 'sub' }, sub) : null),
    right.length ? h('div', { class: 'head-right' }, right) : null);
}

function noCapture() {
  page.replaceChildren(head('No capture yet', 'Load one on the Captures page, or start tickwise with a file.'),
    h('p', {}, h('a', { class: 'btn', href: '#/captures' }, 'Go to Captures')));
}

const LEVEL = { bad: 'serious', warn: 'warning', info: 'note' };

function level(lv) {
  return h('span', { class: `lv ${lv || 'none'}` }, LEVEL[lv] || 'fine');
}

const POLICY = { listed: 'listed', unlisted: 'not listed' };

function policyTag(p) {
  if (!p) return h('span', { class: 'muted' }, '–');
  return h('span', { class: `tag ${p}` }, POLICY[p] || p);
}

function authTag(a) {
  if (!a) return h('span', { class: 'muted' }, '–');
  return h('span', { class: `tag ${a === 'none' ? 'weak' : ''}` }, a === 'nts' ? 'NTS' : a);
}

const label = (s) => s.name || s.addr;
const serverLink = (addr, text) => h('a', { href: `#/server/${encodeURIComponent(addr)}` }, text || addr);
const clientLink = (addr) => h('a', { class: 'mono', href: `#/client/${encodeURIComponent(addr)}` }, addr);

function subjectOf(f) {
  if (f.kind === 'server') return [serverLink(f.subject, f.label), f.label !== f.subject ? h('span', { class: 'mono muted' }, ' ' + f.subject) : null];
  if (f.kind === 'client') return clientLink(f.subject);
  return mono(f.subject);
}

function table(cols, rows) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, cols.map((c) => h('th', { class: c.num ? 'num' : '' }, c.label)))),
    h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { class: 'empty', colspan: cols.length }, 'Nothing here.')))));
}

function td(content, cls) { return h('td', { class: cls || '' }, content); }

function facts(list) {
  return h('dl', { class: 'facts' }, list.filter(Boolean).map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v))));
}

function tabs(options, on, set) {
  return h('div', { class: 'tabs', role: 'group' }, options.map(([k, l]) => h('button', { class: on === k ? 'on' : '', onclick: () => set(k) }, l)));
}

function findingList(fs) {
  if (!fs.length) return h('p', { class: 'muted' }, 'None.');
  return h('ul', { class: 'flist' }, fs.map((f) => h('li', {},
    level(f.level),
    h('div', {}, h('strong', {}, f.title), h('span', { class: 'code' }, f.code), h('p', {}, f.detail),
      h('p', { class: 'muted small' }, `${plural(f.count, 'time')}, ${clock(f.first)} to ${clock(f.last)}. `, checkFor(f.code).fix)))));
}

function markTip(e, it) {
  showTip(e,
    h('strong', {}, it.label),
    it.label !== it.addr ? h('div', { class: 'mono' }, it.addr) : null,
    h('div', {}, `${signed(it.offset)} from the consensus`),
    h('div', { class: 'muted' }, it.kind === 'server' ? `server, stratum ${stratum(it.stratum)}` : `client, asks ${(it.servers || []).length || 'no'} server${(it.servers || []).length === 1 ? '' : 's'}`),
    it.worst ? h('div', { class: it.worst }, LEVEL[it.worst]) : null);
}

function legendRuler() {
  return h('div', { class: 'legend' },
    h('span', {}, h('i', { class: 'k-band' }), `within ±${dur(tol())}`),
    h('span', {}, h('i', { class: 'k-srv' }), 'server'),
    h('span', {}, h('i', { class: 'k-cli' }), 'client'),
    h('span', {}, h('i', { class: 'k-warn' }), 'warning'),
    h('span', {}, h('i', { class: 'k-bad' }), 'serious'));
}

function traceTip(e, p) {
  showTip(e, h('strong', {}, signed(p.offset)), h('div', { class: 'muted' }, clock(p.at)));
}

// --- Time -------------------------------------------------------------------------
const VERDICT = { bad: 'Time is wrong or under attack', warn: 'Needs attention', info: 'In step', '': 'In step' };

function worstOf(s) {
  const f = s.findings || {};
  return f.bad ? 'bad' : f.warn ? 'warn' : '';
}

async function timePage() {
  setNav('time');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const s = v.summary;
  const f = s.findings || {};
  const w = worstOf(s);
  const items = [
    ...v.servers.filter((x) => x.hasOffset).map((x) => ({ kind: 'server', addr: x.addr, label: label(x), offset: x.offset, worst: x.worst, stratum: x.stratum })),
    ...v.clients.filter((x) => x.hasOffset).map((x) => ({ kind: 'client', addr: x.addr, label: x.addr, offset: x.offset, worst: x.worst, servers: x.servers })),
  ];
  const wrong = v.clients.filter((c) => c.hasOffset && Math.abs(c.offset) > tol()).length;
  const bad = v.findings.filter((x) => x.level === 'bad');
  page.replaceChildren(
    h('div', { class: `verdict ${w}` }, h('i', { class: 'dot' }), h('strong', {}, VERDICT[w]),
      h('span', {}, `${v.info.name} · ${plural(v.info.frames, 'frame')} over ${fmtSecs(s.seconds)}${v.info.live ? ' · live' : ''}`)),
    h('div', { class: 'figures' },
      figure(s.servers, 'servers answered'),
      figure(s.clients, 'clients asked'),
      figure(wrong, `clients off by more than ${dur(tol())}`, wrong ? 'bad' : ''),
      figure(s.hasConsensus ? signed(s.consensus) : '–', 'consensus against the capture clock', 'accent'),
      figure(f.bad || 0, `serious · ${num(f.warn)} warnings`, f.bad ? 'bad' : '')),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Every clock against the consensus'), legendRuler()),
      items.length ? ruler(items, {
        tol: tol(), tip: markTip, hide: hideTip,
        open: (it) => { location.hash = `#/${it.kind}/${encodeURIComponent(it.addr)}`; },
      }) : h('p', { class: 'muted' }, 'No exchange in this capture gave an offset.'),
      h('p', { class: 'muted small' }, 'The consensus is the median of what the servers say. The scale is logarithmic beyond 100µs: a laptop seconds off sits far out, a desktop a millisecond off near the middle.')),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Serious'), h('a', { href: '#/findings' }, 'All findings')),
      bad.length ? h('ul', { class: 'flist' }, bad.map((x) => h('li', {},
        h('span', { class: 'mono muted' }, clock(x.first)),
        h('div', {}, h('strong', {}, x.title), h('span', { class: 'muted' }, ' · '), subjectOf(x), h('p', { class: 'muted' }, x.detail)))))
        : h('p', { class: 'muted' }, 'None seen.')));
}

function figure(n, text, cls) {
  return h('div', { class: `figure ${cls || ''}` }, h('b', {}, typeof n === 'number' ? num(n) : n), h('span', {}, text));
}

// --- Servers ----------------------------------------------------------------------
async function serversPage() {
  setNav('servers');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.srvUI;
  const body = h('div');
  const rows = () => v.servers.filter((x) => {
    if (ui.only === 'trouble' && !(x.worst === 'bad' || x.worst === 'warn')) return false;
    if (ui.only === 'unlisted' && x.policy !== 'unlisted') return false;
    const q = ui.q.toLowerCase();
    return !q || x.addr.includes(q) || (x.name || '').toLowerCase().includes(q) || (x.refid || '').toLowerCase().includes(q);
  }).map((x) => h('tr', {},
    td([serverLink(x.addr, label(x)), x.name ? h('div', { class: 'mono muted small' }, x.addr) : null]),
    td(stratum(x.stratum), 'num'),
    td(x.upstream ? serverLink(x.upstream, x.upstream) : dash(x.refid)),
    td(offset(x.hasOffset, x.offset), 'num'),
    td(durOr(x.jitter), 'num'),
    td(durOr(x.rootDistance), 'num'),
    td(num(x.clients), 'num'),
    td(authTag(x.auth)),
    td(policyTag(x.policy)),
    td(level(x.worst))));
  const draw = () => body.replaceChildren(table([
    { label: 'Server' }, { label: 'Stratum', num: true }, { label: 'Takes time from' }, { label: 'Offset', num: true },
    { label: 'Jitter', num: true }, { label: 'Root distance', num: true }, { label: 'Clients', num: true }, { label: 'Auth' }, { label: 'Policy' }, { label: 'State' }], rows()));
  draw();
  page.replaceChildren(head('Servers', `${plural(v.servers.length, 'host')} answered with time. Offsets are against the consensus of all of them.`),
    h('div', { class: 'toolbar' },
      h('input', { type: 'search', placeholder: 'name, address or reference', value: ui.q, 'aria-label': 'Filter', oninput: (e) => { ui.q = e.target.value; draw(); } }),
      tabs([['', 'All'], ['trouble', 'With trouble'], ['unlisted', 'Not in the policy']], ui.only, (k) => { ui.only = k; serversPage(); })),
    body);
}

function pairTable(pairs, side) {
  return table([
    { label: side === 'server' ? 'Client' : 'Server' }, { label: 'Requests', num: true }, { label: 'Replies', num: true }, { label: 'Offset', num: true },
    { label: 'Jitter', num: true }, { label: 'Delay', num: true }, { label: 'Poll', num: true }, { label: 'Auth' }, { label: 'Unanswered replies', num: true }],
  pairs.map((p) => h('tr', {},
    td(side === 'server' ? clientLink(p.client) : serverLink(p.server)),
    td(num(p.requests), 'num'), td(num(p.replies), 'num'), td(offset(p.hasOffset, p.offset), 'num'),
    td(durOr(p.jitter), 'num'), td(durOr(p.delay), 'num'), td(durOr(p.poll), 'num'),
    td([authTag(p.auth), p.symmetric ? h('span', { class: 'muted small' }, ' symmetric') : null]),
    td(p.bogus ? h('b', { class: 'bad-text' }, num(p.bogus)) : '0', 'num'))));
}

async function serverPage(addr) {
  setNav('servers');
  const c = current();
  if (!c) return noCapture();
  const v = await view();
  await checks();
  const x = await api(`/api/captures/${c.id}/servers/${encodeURIComponent(addr)}`);
  const kisses = Object.entries(x.kisses || {}).map(([k, n]) => `${k} ×${n}`).join(', ');
  const asServer = x.pairList.filter((p) => p.server === x.addr);
  const asClient = x.pairList.filter((p) => p.client === x.addr);
  page.replaceChildren(
    h('p', { class: 'crumb' }, h('a', { href: '#/servers' }, 'Servers'), ' / ', mono(x.addr)),
    head(label(x), `${x.addr} · stratum ${stratum(x.stratum)}${x.upstream ? ` · takes time from ${x.upstream}` : x.refid ? ` · reference ${x.refid}` : ''}`,
      policyTag(x.policy), level(x.worst)),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Offset from the consensus'), offset(x.hasOffset, x.offset, true)),
      trace(x.points || [], { start: v.summary.start, end: v.summary.end, tol: tol(), worst: x.worst, tip: traceTip, hide: hideTip, label: `Offset of ${label(x)} over time` })),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Clock'), facts([
        ['Stratum', stratum(x.stratum)], ['Reference', x.refid || '–'], ['Leap indicator', ['none', 'second to add', 'second to delete', 'alarm'][x.leap] || '–'],
        ['Precision', x.precision ? `2^${x.precision} s` : '–'], ['Jitter', durOr(x.jitter)], ['Root delay', durOr(x.rootDelay)],
        ['Root dispersion', durOr(x.rootDisp)], ['Root distance', durOr(x.rootDistance)], ['Reference age', durOr(x.refAge)],
      ])),
      h('section', {}, h('h2', {}, 'Service'), facts([
        ['Replies', num(x.replies)], ['Clients', num(x.clients)], ['Modes', (x.modes || []).join(', ') || '–'], ['Version', x.version ? `NTPv${x.version}` : '–'],
        ['Authentication', authTag(x.auth)], ['Unsynchronised replies', num(x.unsynced)], ['Kiss codes', kisses || '–'],
        ['Control answers', num(x.control)], ['Heard', `${clock(x.first)} to ${clock(x.last)}`],
      ]))),
    h('section', {}, h('h2', {}, `Clients it served (${num(asServer.length)})`), pairTable(asServer, 'server')),
    asClient.length ? h('section', {}, h('h2', {}, 'Servers it asks'), pairTable(asClient, 'client')) : null,
    h('section', {}, h('h2', {}, 'Findings'), findingList(x.findingList)));
}

// --- Clients ------------------------------------------------------------------------
async function clientsPage() {
  setNav('clients');
  const v = await view();
  if (!v) return noCapture();
  const ui = state.cliUI;
  const body = h('div');
  const rows = () => v.clients.filter((x) => {
    if (ui.only === 'off' && !(x.hasOffset && Math.abs(x.offset) > tol())) return false;
    if (ui.only === 'noauth' && x.auth !== 'none') return false;
    const q = ui.q.toLowerCase();
    return !q || x.addr.includes(q) || (x.servers || []).some((s) => s.includes(q));
  }).map((x) => h('tr', {},
    td(clientLink(x.addr)),
    td(offset(x.hasOffset, x.offset), 'num'),
    td(durOr(x.jitter), 'num'),
    td(durOr(x.delay), 'num'),
    td((x.servers || []).map((s, i) => [i ? ', ' : '', serverLink(s, s)])),
    td(x.mode || '–'),
    td(x.version ? `v${x.version}` : '–'),
    td(authTag(x.auth)),
    td(level(x.worst))));
  const draw = () => body.replaceChildren(table([
    { label: 'Client' }, { label: 'Offset', num: true }, { label: 'Jitter', num: true }, { label: 'Delay', num: true },
    { label: 'Asks' }, { label: 'Mode' }, { label: 'NTP' }, { label: 'Auth' }, { label: 'State' }], rows()));
  draw();
  page.replaceChildren(head('Clients', 'Hosts that asked for time, the furthest off first. A client’s offset is its own clock against the consensus, worked out through the servers it asked.'),
    h('div', { class: 'toolbar' },
      h('input', { type: 'search', placeholder: 'address or server', value: ui.q, 'aria-label': 'Filter', oninput: (e) => { ui.q = e.target.value; draw(); } }),
      tabs([['', 'All'], ['off', `Off by more than ${dur(tol())}`], ['noauth', 'Unauthenticated']], ui.only, (k) => { ui.only = k; clientsPage(); })),
    body);
}

async function clientPage(addr) {
  setNav('clients');
  const c = current();
  if (!c) return noCapture();
  const v = await view();
  await checks();
  const x = await api(`/api/captures/${c.id}/clients/${encodeURIComponent(addr)}`);
  page.replaceChildren(
    h('p', { class: 'crumb' }, h('a', { href: '#/clients' }, 'Clients'), ' / ', mono(x.addr)),
    head(x.addr, `${x.mode || 'client'} · NTPv${x.version} · asks ${(x.servers || []).join(', ') || 'no server'}`, level(x.worst)),
    h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, 'Offset from the consensus'), offset(x.hasOffset, x.offset, true)),
      trace(x.points || [], { start: v.summary.start, end: v.summary.end, tol: tol(), worst: x.worst, tip: traceTip, hide: hideTip, label: `Offset of ${x.addr} over time` })),
    h('section', {}, facts([
      ['Requests', num(x.requests)], ['Replies', num(x.replies)], ['Jitter', durOr(x.jitter)], ['Delay', durOr(x.delay)],
      ['Poll', x.poll ? `every ${dur(2 ** x.poll * 1e9)}` : '–'], ['Claims stratum', stratum(x.stratum)], ['Reference', x.refid || '–'],
      ['Authentication', authTag(x.auth)], ['Heard', `${clock(x.first)} to ${clock(x.last)}`],
    ])),
    h('section', {}, h('h2', {}, 'Exchanges'), pairTable(x.pairList, 'client')),
    h('section', {}, h('h2', {}, 'Findings'), findingList(x.findingList)));
}

// --- Tree ----------------------------------------------------------------------------
async function treePage() {
  setNav('tree');
  const v = await view();
  if (!v) return noCapture();
  const t = v.tree;
  const kinds = new Map(t.nodes.map((n) => [n.id, n.kind]));
  const body = t.nodes.length ? h('div', { class: 'tree-wrap' }, tree(t, {
    tip: (e, n) => showTip(e,
      h('strong', {}, n.label),
      n.label !== n.id && (n.kind === 'server' || n.kind === 'client') ? h('div', { class: 'mono' }, n.id) : null,
      h('div', { class: 'muted' }, n.kind === 'refclock' ? 'reference clock' : n.kind === 'external' ? 'a server outside the capture' : `${n.kind}, stratum ${stratum(n.stratum)}`),
      n.hasOffset ? h('div', {}, `${signed(n.offset)} from the consensus`) : null,
      n.worst ? h('div', { class: n.worst }, LEVEL[n.worst]) : null),
    hide: hideTip,
    open: (n) => {
      const k = kinds.get(n.id);
      if (k === 'server' || k === 'client') location.hash = `#/${k}/${encodeURIComponent(n.id)}`;
    },
  })) : h('p', { class: 'muted' }, 'No server answered in this capture.');
  page.replaceChildren(head('Stratum tree', 'Each clock under the one it takes time from, read from the reference IDs in the replies. Hover a clock to light up the servers it asks.'),
    h('div', { class: 'legend' },
      h('span', {}, h('i', { class: 'k-sync' }), 'takes time from'),
      h('span', {}, h('i', { class: 'k-poll' }), 'also asks'),
      h('span', {}, h('i', { class: 'k-loop' }), 'time running in a circle'),
      h('span', {}, h('i', { class: 'k-srv' }), 'server'),
      h('span', {}, h('i', { class: 'k-cli' }), 'client')),
    body);
}

// --- Findings ---------------------------------------------------------------------------
async function findingsPage(query) {
  setNav('findings');
  const v = await view();
  if (!v) return noCapture();
  await checks();
  const ui = state.findUI;
  const q = new URLSearchParams(query || '');
  if (q.has('level')) ui.level = q.get('level');
  const counts = { bad: 0, warn: 0, info: 0 };
  for (const f of v.findings) counts[f.level]++;
  const list = v.findings.filter((f) => !ui.level || f.level === ui.level);
  const items = list.map((f) => {
    const key = f.code + '|' + f.subject;
    const c = checkFor(f.code);
    const open = ui.open.has(key);
    return h('li', { class: `finding ${f.level}` },
      h('button', { class: 'frow', 'aria-expanded': String(open), onclick: () => { if (open) ui.open.delete(key); else ui.open.add(key); findingsPage(); } },
        level(f.level), h('span', { class: 'ftitle' }, f.title),
        h('span', { class: 'fsub' }, f.label, f.label !== f.subject ? h('span', { class: 'mono' }, ' ' + f.subject) : null),
        h('span', { class: 'fcount' }, `×${num(f.count)}`), h('span', { class: 'fwhen' }, clock(f.last))),
      open ? h('div', { class: 'fbody' },
        h('p', {}, subjectOf(f), ': ', f.detail),
        h('p', { class: 'muted' }, c.why),
        h('p', {}, h('b', {}, 'What to do. '), c.fix),
        h('p', { class: 'muted small' }, `Code ${f.code} · first ${clock(f.first)}, last ${clock(f.last)}`)) : null);
  });
  page.replaceChildren(head('Findings', 'Wrong time and attacks first, then weak settings, then things worth knowing. Open one for what it means.'),
    h('div', { class: 'toolbar' }, tabs([['', `All ${num(v.findings.length)}`], ['bad', `Serious ${num(counts.bad)}`], ['warn', `Warnings ${num(counts.warn)}`], ['info', `Notes ${num(counts.info)}`]],
      ui.level, (k) => { ui.level = k; findingsPage(); })),
    items.length ? h('ul', { class: 'findings' }, items) : h('p', { class: 'muted' }, 'No findings at this level.'));
}

// --- Policy ---------------------------------------------------------------------------------
async function copyText(btn, text) {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Copy failed';
  }
  setTimeout(() => { btn.textContent = 'Copy'; }, 1500);
}

async function policyPage() {
  setNav('policy');
  const pv = await api('/api/policy');
  const c = current();
  const v = c ? await view() : null;
  const p = pv.policy;
  const heard = new Map((v ? v.servers : []).map((x) => [x.addr, x]));
  const inForce = p ? h('section', {},
    h('h2', {}, `In force: ${p.source}`),
    facts([
      ['Largest offset', p.maxOffset ? dur(p.maxOffset) : `${dur(DEFAULT_TOL)} (default)`],
      ['Largest jitter', p.maxJitter ? dur(p.maxJitter) : 'default'],
      ['Largest delay', p.maxDelay ? dur(p.maxDelay) : 'default'],
      ['Largest root distance', p.maxDistance ? dur(p.maxDistance) : 'default'],
      ['Least authentication', p.auth || 'none'],
      ['May query state', (p.control || []).join(', ') || 'nobody'],
    ]),
    table([{ label: 'Server' }, { label: 'Address' }, { label: 'Stratum at most', num: true }, { label: 'In this capture' }],
      p.servers.map((sv) => {
        const x = heard.get(sv.addr);
        const high = x && sv.maxStratum && x.stratum > sv.maxStratum;
        return h('tr', {}, td(sv.name || '–'), td(serverLink(sv.addr, sv.addr)), td(sv.maxStratum || 'any', 'num'),
          td(x ? (high ? h('span', { class: 'warn-text' }, `stratum ${stratum(x.stratum)}`) : h('span', { class: 'ok-text' }, `answered ${plural(x.replies, 'time')}`)) : h('span', { class: 'muted' }, 'not heard')));
      })))
    : h('section', {}, h('h2', {}, 'No policy'), h('p', { class: 'muted' }, 'Without a policy tickwise compares servers only with each other. Start it with -policy, or draft one below.'));

  const area = h('textarea', { rows: 9, spellcheck: 'false', 'aria-label': 'Policy to check', placeholder: 'server 192.0.2.1 name ntp1 stratum 2\ncontrol 192.0.2.250\nmax-offset 100ms\nauth symmetric' });
  area.value = state.checkText;
  const out = h('p', { class: 'status-line' });
  const show = () => {
    const r = state.checkResult;
    if (!r) return;
    out.className = r.ok ? 'status-line ok-text' : 'status-line bad-text';
    out.textContent = r.ok ? `Reads fine: ${plural(r.policy.servers.length, 'server')}, ${plural((r.policy.control || []).length, 'control prefix', 'control prefixes')}.` : r.error;
  };
  const run = async () => {
    state.checkText = area.value;
    state.checkResult = await api('/api/policy/check', { method: 'POST', body: area.value });
    show();
  };
  area.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
  show();

  let draft = null;
  if (c) {
    const d = await api(`/api/captures/${c.id}/learn`);
    const copy = h('button', { class: 'btn small', onclick: () => copyText(copy, d.text) }, 'Copy');
    draft = h('section', {}, h('div', { class: 'sec-head' }, h('h2', {}, `Drafted from ${c.name}`),
      h('div', {}, copy, ' ', h('button', { class: 'btn small', onclick: () => { area.value = d.text; state.checkText = d.text; area.focus(); } }, 'Edit below'))),
    h('p', { class: 'muted' }, 'Every server that answered and looked healthy. Check each one before you trust it.'),
    h('pre', { class: 'code-block' }, d.text),
    d.skipped.length ? h('details', {}, h('summary', {}, `Left out ${plural(d.skipped.length, 'server')}`),
      h('ul', { class: 'plain' }, d.skipped.map((x) => h('li', {}, mono(x.addr), h('span', { class: 'muted' }, ` · ${x.reason}`))))) : null);
  }
  page.replaceChildren(head('Policy', 'Which servers are ours, who may query their state, how far clocks may drift and the authentication exchanges must carry.'),
    inForce, draft,
    h('section', {}, h('h2', {}, 'Check a policy'), area, h('div', { class: 'row' }, h('button', { class: 'btn primary', onclick: run }, 'Check'), h('span', { class: 'muted small' }, 'Ctrl+Enter')), out));
}

// --- Captures --------------------------------------------------------------------------------
async function capturesPage() {
  setNav('captures');
  const statusLine = h('p', { class: 'status-line' });
  const input = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', hidden: true });
  const drop = h('div', { class: 'drop' },
    h('strong', {}, 'Drop a pcap or pcapng here'),
    h('span', { class: 'muted' }, 'or ', h('button', { class: 'linkish', onclick: () => input.click() }, 'choose one'), '. A capture filtered to udp port 123 is all tickwise needs. It is read in memory; nothing leaves this machine.'));
  const upload = async (file) => {
    if (!file) return;
    statusLine.className = 'status-line';
    statusLine.textContent = `Reading ${file.name}…`;
    try {
      const info = await api(`/api/captures?name=${encodeURIComponent(file.name)}`, { method: 'POST', body: file });
      pick(info.id);
      statusLine.textContent = `${info.name}: ${plural(info.frames, 'frame')} (${info.link}).`;
      await refreshCaptures();
      location.hash = '#/time';
    } catch (e) {
      if (e instanceof Unauthorized) throw e;
      statusLine.className = 'status-line bad-text';
      statusLine.textContent = e.message;
    }
  };
  input.addEventListener('change', () => upload(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); upload(e.dataTransfer.files[0]); });

  const rows = state.captures.map((c) => {
    const skipped = Object.values(c.skipped || {}).reduce((a, b) => a + b, 0);
    return h('tr', {},
      td([h('a', { href: '#/time', onclick: () => pick(c.id) }, c.name), h('div', { class: 'muted small' }, c.source)]),
      td(c.format ? `${c.format} · ${c.link}` : '–'),
      td(num(c.frames), 'num'),
      td(skipped ? h('span', { title: Object.entries(c.skipped).map(([k, n]) => `${k}: ${n}`).join(', ') }, num(skipped)) : '–', 'num'),
      td(c.live ? h('span', { class: 'ok-text' }, 'live') : c.error ? h('span', { class: 'warn-text', title: c.error }, 'stopped early') : h('span', { class: 'muted' }, 'read')),
      td(h('div', { class: 'actions' }, ['markdown', 'json', 'table'].map((f) => h('a', { class: 'btn small', href: withToken(`/api/captures/${c.id}/report?format=${f}`) }, f === 'table' ? 'text' : f)))));
  });
  page.replaceChildren(head('Captures', 'Files this panel has read. Frames that are not NTP are counted and skipped. Reports carry the summary and every finding.'),
    table([{ label: 'Name' }, { label: 'Format' }, { label: 'Frames', num: true }, { label: 'Skipped', num: true }, { label: 'State' }, { label: 'Report' }], rows),
    h('section', {}, h('h2', {}, 'Add a capture'),
      state.meta && state.meta.uploads ? [drop, input, statusLine] : h('p', { class: 'muted' }, 'Uploads are turned off for this panel (-max-upload 0). Start it with the files instead.')));
}

// --- About -----------------------------------------------------------------------------------
async function aboutPage() {
  setNav('about');
  const m = state.meta || {};
  const all = await checks();
  page.replaceChildren(head('About', `tickwise ${m.version || ''} · ${m.mode || ''} mode`),
    h('div', { class: 'prose' },
      h('p', {}, 'tickwise reads packet captures and audits the time service in them: which hosts answer as NTP servers, how far each clock is from the others, who takes time from whom, and the abuse and forgery the packets give away. It never sends a packet.'),
      h('h2', {}, 'How offsets are found'),
      h('p', {}, 'Every matched request and reply carries four timestamps: when the client sent, when the server received and answered, and when the capture saw the reply. From them tickwise works out each server’s clock against the capture’s own clock and takes the median of all servers as the consensus. A server far from it is a falseticker; a client’s offset is its own clock against the consensus, worked out through the servers it asked.'),
      h('h2', {}, 'Why it matters'),
      h('p', {}, 'Certificates, Kerberos tickets, log correlation and one-time codes all rely on clocks that agree. Plain NTP is not authenticated, so a reply can be forged, a server can be talked into flooding a stranger, and a clock that drifts quietly breaks things far away.'),
      h('h2', {}, 'Policy'),
      h('p', {}, 'A policy names our time servers, who may query their state, how far clocks may drift and the least authentication exchanges must carry. ', h('code', {}, 'tickwise learn'), ' drafts one from a capture.'),
      h('h2', {}, 'What it checks'),
      h('table', { class: 'checks' }, h('tbody', {}, all.map((c) => h('tr', {}, h('th', {}, level(c.level)), h('td', {}, h('strong', {}, c.title), h('span', { class: 'code' }, c.code), h('p', {}, c.why)))))),
      h('h2', {}, 'Privacy'),
      h('p', {}, 'A capture shows every host that keeps time and where it gets it. It stays in this process; the panel listens on loopback unless started with ', h('code', {}, '-listen-any'), ', which needs a token.')));
}

// --- token prompt -----------------------------------------------------------------------------
function askToken() {
  const input = h('input', { type: 'password', placeholder: 'token', 'aria-label': 'API token' });
  const form = h('form', { class: 'token-form', onsubmit: (e) => { e.preventDefault(); state.token = input.value; sessionStorage.setItem('tickwise.token', state.token); boot(); } },
    input, h('button', { class: 'btn primary', type: 'submit' }, 'Open'));
  page.replaceChildren(head('Token needed', 'This panel was started with a token. Paste it to continue.'), form);
  input.focus();
}

// --- picker and navigation ---------------------------------------------------------------------
function pick(id) {
  state.cid = id;
  sessionStorage.setItem('tickwise.capture', id);
  renderPicker();
}

function renderPicker() {
  const sel = $('#capture-pick');
  sel.replaceChildren(...(state.captures.length
    ? state.captures.map((c) => h('option', { value: c.id, selected: c.id === state.cid }, `${c.name}${c.live ? ' · live' : ''}`))
    : [h('option', { value: '' }, 'no capture')]));
}

$('#capture-pick').addEventListener('change', (e) => { pick(e.target.value); route(); });

function setNav(name) {
  for (const a of document.querySelectorAll('.nav a')) {
    if (a.dataset.page === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
}

let busy = false;
let again = false;

async function route(keep) {
  if (busy) { again = true; return; }
  busy = true;
  hideTip();
  const [path, query] = (location.hash || '#/time').split('?');
  const [, name, ...rest] = path.split('/');
  const arg = decodeURIComponent(rest.join('/'));
  const y = keep ? window.scrollY : 0;
  try {
    switch (name) {
      case 'servers': await serversPage(); break;
      case 'server': await serverPage(arg); break;
      case 'clients': await clientsPage(); break;
      case 'client': await clientPage(arg); break;
      case 'tree': await treePage(); break;
      case 'findings': await findingsPage(keep ? '' : query); break;
      case 'policy': await policyPage(); break;
      case 'captures': await capturesPage(); break;
      case 'about': await aboutPage(); break;
      default: await timePage();
    }
    if (keep) window.scrollTo(0, y);
  } catch (e) {
    if (e instanceof Unauthorized) askToken();
    else page.replaceChildren(head('Something went wrong', e.message));
  } finally {
    busy = false;
    if (again) { again = false; route(true); }
  }
}

window.addEventListener('hashchange', () => { route(); page.focus({ preventScroll: true }); window.scrollTo(0, 0); });

async function refreshCaptures() {
  state.captures = await api('/api/captures');
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
}

let lastRefresh = 0;
let pending = null;

function onCaptures(list) {
  const before = current();
  state.captures = list;
  if (!current() && list.length) state.cid = list[0].id;
  renderPicker();
  const now = current();
  if (!now || (before && before.version === now.version && before.id === now.id)) return;
  // Redraw at most every two seconds while a capture grows, and never
  // under someone typing.
  clearTimeout(pending);
  const wait = Math.max(0, 2000 - (Date.now() - lastRefresh));
  pending = setTimeout(() => {
    const name = (location.hash || '').split('/')[1];
    const active = document.activeElement;
    if (name === 'about' || name === 'policy' || (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA'))) return;
    lastRefresh = Date.now();
    route(true);
  }, wait);
}

function stream() {
  const conn = $('#conn');
  const es = new EventSource(withToken('/api/stream'));
  es.addEventListener('hello', (e) => { conn.className = 'conn on'; conn.title = 'connected'; onCaptures(JSON.parse(e.data)); });
  es.addEventListener('captures', (e) => onCaptures(JSON.parse(e.data)));
  es.onerror = () => { conn.className = 'conn off'; conn.title = 'reconnecting'; };
}

async function boot() {
  const params = new URLSearchParams(location.search);
  state.token = params.get('token') || sessionStorage.getItem('tickwise.token') || state.token;
  if (params.get('token')) {
    sessionStorage.setItem('tickwise.token', state.token);
    history.replaceState(null, '', location.pathname + location.hash);
  }
  try {
    state.meta = await api('/api/meta');
    state.policy = (await api('/api/policy')).policy;
  } catch (e) {
    if (e instanceof Unauthorized) return askToken();
    page.replaceChildren(head('Cannot reach tickwise', e.message));
    return;
  }
  state.captures = state.meta.captures;
  if (!current() && state.captures.length) state.cid = state.captures[0].id;
  renderPicker();
  stream();
  route();
}

boot();
