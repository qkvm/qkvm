'use strict';

// --- small helpers -------------------------------------------------------------

const $ = (sel, root = document) => root.querySelector(sel);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const prefs = {
  get(key, fallback) {
    try { return localStorage.getItem('qkvm.' + key) ?? fallback; } catch { return fallback; }
  },
  set(key, value) {
    try { localStorage.setItem('qkvm.' + key, value); } catch { /* private mode */ }
  },
};

// h('button', { class: 'primary', onclick: fn }, 'Save') -> element. Text children are never parsed as HTML.
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === 'spellcheck') {
      // The one property whose "false" has to be said: left out, the browser checks spelling, and some
      // browsers send what is typed (commands, addresses, a revealed password) to a spelling service.
      el.setAttribute('spellcheck', String(Boolean(value)));
      continue;
    }
    if (value == null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key in el) el[key] = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  el.append(...children.flat(Infinity).filter(child => child != null && child !== false));
  return el;
}

// Line icons on a 24x24 grid (Feather set). Each is a list of [shape, attributes].
const ICONS = {
  keyboard: [['rect', { x: 2, y: 5, width: 20, height: 14, rx: 2 }], ['path', { d: 'M6 9h.01M10 9h.01M14 9h.01M18 9h.01M6 12h.01M10 12h.01M14 12h.01M18 12h.01M7 16h10' }]],
  sun: [['circle', { cx: 12, cy: 12, r: 4 }],
    ['path', { d: 'M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41' }]],
  moon: [['path', { d: 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z' }]],
  system: [['rect', { x: 2, y: 3, width: 20, height: 14, rx: 2 }], ['path', { d: 'M8 21h8M12 17v4' }]],
  eye: [['path', { d: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z' }], ['circle', { cx: 12, cy: 12, r: 3 }]],
  eyeOff: [['path', { d: 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24' }],
    ['path', { d: 'M1 1l22 22' }]],
  check: [['path', { d: 'M20 6L9 17l-5-5' }]],
  grid: [['rect', { x: 3, y: 3, width: 7, height: 7, rx: 1 }], ['rect', { x: 14, y: 3, width: 7, height: 7, rx: 1 }],
    ['rect', { x: 3, y: 14, width: 7, height: 7, rx: 1 }], ['rect', { x: 14, y: 14, width: 7, height: 7, rx: 1 }]],
  power: [['path', { d: 'M18.36 6.64a9 9 0 1 1-12.73 0M12 2v10' }]],
  shield: [['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }]],
  search: [['circle', { cx: 11, cy: 11, r: 8 }], ['path', { d: 'M21 21l-4.35-4.35' }]],
  zoomIn: [['circle', { cx: 11, cy: 11, r: 8 }], ['path', { d: 'M21 21l-4.35-4.35M11 8v6M8 11h6' }]],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
  x: [['path', { d: 'M18 6L6 18M6 6l12 12' }]],
  sliders: [['path', { d: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6' }]],
  maximize: [['path', { d: 'M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3' }]],
  minimize: [['path', { d: 'M8 3v3a2 2 0 0 1-2 2H3m18 0h-3a2 2 0 0 1-2-2V3m0 18v-3a2 2 0 0 1 2-2h3M3 16h3a2 2 0 0 1 2 2v3' }]],
  external: [['path', { d: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14L21 3' }]],
  code: [['path', { d: 'M16 18l6-6-6-6M8 6l-6 6 6 6' }]],
  bell: [['path', { d: 'M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0' }]],
  tv: [['rect', { x: 2, y: 7, width: 20, height: 15, rx: 2 }], ['path', { d: 'M17 2l-5 5-5-5' }]],
  zap: [['path', { d: 'M13 2L3 14h9l-1 8 10-12h-9l1-8z' }]],
  rotate: [['path', { d: 'M23 4v6h-6M20.49 15a9 9 0 1 1-2.12-9.36L23 10' }]],
  alert: [['path', { d: 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0zM12 9v4M12 17h.01' }]],
  info: [['circle', { cx: 12, cy: 12, r: 10 }], ['path', { d: 'M12 16v-4M12 8h.01' }]],
  lock: [['rect', { x: 3, y: 11, width: 18, height: 11, rx: 2 }], ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }]],
  wifiOff: [['path', { d: 'M1 1l22 22M16.72 11.06A10.94 10.94 0 0 1 19 12.55M5 12.55a10.94 10.94 0 0 1 5.17-2.39M10.71 5.05A16 16 0 0 1 22.58 9M1.42 9a15.91 15.91 0 0 1 4.7-2.88M8.53 16.11a6 6 0 0 1 6.95 0M12 20h.01' }]],
  edit: [['path', { d: 'M12 20h9M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z' }]],
  activity: [['path', { d: 'M22 12h-4l-3 9L9 3l-3 9H2' }]],
  clock: [['circle', { cx: 12, cy: 12, r: 10 }], ['path', { d: 'M12 6v6l4 2' }]],
  logOut: [['path', { d: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9' }]],
  logIn: [['path', { d: 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3' }]],
  users: [['path', { d: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M23 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75' }],
    ['circle', { cx: 9, cy: 7, r: 4 }]],
  globe: [['circle', { cx: 12, cy: 12, r: 10 }],
    ['path', { d: 'M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' }]],
  list: [['path', { d: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01' }]],
  columns: [['path', { d: 'M12 3h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7m0-18H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h7m0-18v18' }]],
  checkSquare: [['path', { d: 'M9 11l3 3L22 4M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11' }]],
  type: [['path', { d: 'M4 7V4h16v3M9 20h6M12 4v16' }]],
  command: [['path', { d: 'M18 3a3 3 0 0 0-3 3v12a3 3 0 0 0 3 3 3 3 0 0 0 3-3 3 3 0 0 0-3-3H6a3 3 0 0 0-3 3 3 3 0 0 0 3 3 3 3 0 0 0 3-3V6a3 3 0 0 0-3-3 3 3 0 0 0-3 3 3 3 0 0 0 3 3h12a3 3 0 0 0 3-3 3 3 0 0 0-3-3z' }]],
  coffee: [['path', { d: 'M18 8h1a4 4 0 0 1 0 8h-1M2 8h16v9a4 4 0 0 1-4 4H6a4 4 0 0 1-4-4V8zM6 1v3M10 1v3M14 1v3' }]],
  enter: [['path', { d: 'M9 10l-5 5 5 5M20 4v7a4 4 0 0 1-4 4H4' }]],
  star: [['path', { d: 'M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z' }]],
  download: [['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3' }]],
  copy: [['rect', { x: 9, y: 9, width: 13, height: 13, rx: 2 }], ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }]],
  repeat: [['path', { d: 'M17 1l4 4-4 4M3 11V9a4 4 0 0 1 4-4h14M7 23l-4-4 4-4M21 13v2a4 4 0 0 1-4 4H3' }]],
  camera: [['path', { d: 'M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z' }], ['circle', { cx: 12, cy: 13, r: 4 }]],
  pointer: [['path', { d: 'M3 3l7.07 16.97 2.51-7.39 7.39-2.51L3 3zM13 13l6 6' }]],
  upload: [['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12' }]],
  archive: [['path', { d: 'M21 8v13H3V8M1 3h22v5H1zM10 12h4' }]],
  chevronLeft: [['path', { d: 'M15 18l-6-6 6-6' }]],
  chevronRight: [['path', { d: 'M9 18l6-6-6-6' }]],
  chevronDown: [['path', { d: 'M6 9l6 6 6-6' }]],
  disc: [['circle', { cx: 12, cy: 12, r: 10 }], ['circle', { cx: 12, cy: 12, r: 3 }]],
  eject: [['path', { d: 'M5 15h14L12 6z' }], ['path', { d: 'M5 19h14' }]],
  trash: [['path', { d: 'M3 6h18' }], ['path', { d: 'M8 6V4h8v2' }], ['path', { d: 'M6 6l1 14h10l1-14' }]],
  database: [['ellipse', { cx: 12, cy: 5, rx: 9, ry: 3 }], ['path', { d: 'M21 12c0 1.7-4 3-9 3s-9-1.3-9-3' }], ['path', { d: 'M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5' }]],
  printer: [['path', { d: 'M6 9V2h12v7' }], ['path', { d: 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2' }], ['path', { d: 'M6 14h12v8H6z' }]],
};
const SVG_NS = 'http://www.w3.org/2000/svg';

function icon(name, extraClass) {
  const el = document.createElementNS(SVG_NS, 'svg');
  const attrs = {
    viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2,
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true',
    class: extraClass ? `icon ${extraClass}` : 'icon',
  };
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
  // A name that is not in the list draws nothing. It must not be what keeps a dialog from opening (a tab
  // without an icon once did: the whole of Settings); tests/test_page.py is what says a name is missing.
  for (const [tag, shapeAttrs] of ICONS[name] || []) {
    const shape = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(shapeAttrs)) shape.setAttribute(key, value);
    el.append(shape);
  }
  return el;
}

function still() {
  return matchMedia('(prefers-reduced-motion: reduce)').matches;
}

// A change of the page, shown as a movement. The movement is decoration: a change that comes while the one
// before is still on its way takes over from it (a key held down in the search box does, thirty times a
// second), and so does a window that goes out of sight. The browser says that by refusing the earlier
// one's `ready`, which is nobody's fault and is not reported as one. What `update` itself throws still is:
// the browser tells that through another promise, and that one is left alone.
function moving(update) {
  const movement = document.startViewTransition(update);
  movement.ready.catch(() => {});
  return movement;
}

// Runs `update` as one animated change. Each [element, name] pair in `named` glides from where
// it was to where it ends up; without browser support (or with motion turned off) it just runs.
function glide(update, named = []) {
  if (!document.startViewTransition || still() || document.hidden || named.length > 80) {
    update();
    return;
  }
  for (const [el, name] of named) el.style.viewTransitionName = name;
  const clear = () => { for (const [el] of named) el.style.viewTransitionName = ''; };
  moving(update).finished.then(clear, clear);
}

class ApiError extends Error {
  constructor(message, code, status, data = null) {
    super(message);
    this.code = code;
    this.status = status;
    this.data = data;  // what else the server said: which device this one is the same as, for instance
  }
}

// An action is over when the KVM says so, and typing a long text takes it more than a minute.
// Giving up on it sooner would invite a second click, and the text typed twice.
const ACTION_PATIENCE = 150000;  // ms
const INSTALL_PATIENCE = 1800000;  // ms: an update that downloads its libraries on a slow line (the page follows the view meanwhile)
// Start into BIOS setup over a slow controller: two minutes to come to its restart (SETUP_WITHIN), and what is under way
// then (a request, a clearing of the boot override) is finished before it answers, so that the answer can say what is left.
const SETUP_PATIENCE = 240000;  // ms
// An addition is waited for as long as a slow server controller takes to be told apart and signed in to (more than
// the usual 30 s on a real one: the wall added it while the page said it took too long, and it was added again).
const ADD_PATIENCE = 180000;  // ms
const CODE_PATIENCE = 60000;  // ms: a KVM's two-factor code (it is asked whether it is there first, and may take its time to say no)
// Find KVMs asks every address of a network, 64 at once, and most of them answer nothing: each 64 take four seconds (1,024, the
// most one search asks, 65 in all), and a tailnet's machines come on top (a real one took 40 s: the wall found 15 KVMs, and the
// page had said it took too long). The wall ends every search after 150 s (Looking.LONGEST), and what it found then is waited for.
const FIND_PATIENCE = 180000;  // ms

// The words the wall shows for a state, a device's trouble or a kind of device, what a tile can be asked
// (`can`), and every code the wall answers with: read from one file, static/words.json, which the other
// programs that talk to a wall are built from, so that none of them says a thing another way. Filled once,
// before anything is drawn (boot); until then each part is empty.
const WORDS = { states: {}, server_states: {}, code_states: {}, codes: {}, refusals: {}, kinds: {}, can: {} };

async function loadWords() {
  let reply;
  try {
    // (Asked afresh of the server each time the page starts: a page kept for hours by a browser shows the words of the program that runs.)
    reply = await fetch('static/words.json', { cache: 'no-cache', signal: AbortSignal.timeout(30000) });
  } catch (ex) {
    if (ex.name === 'TimeoutError') throw new ApiError('qKVM took too long to answer', 'timeout', 0);
    throw new ApiError('qKVM is not responding', 'network', 0);
  }
  if (!reply.ok) throw new ApiError(`The page's words could not be read (HTTP ${reply.status})`, 'error', reply.status);
  const words = await reply.json();
  for (const part of Object.keys(WORDS)) Object.assign(WORDS[part], words[part] || {});
}

async function api(method, path, body, patience = 30000) {
  // The wall this was asked for: answered "signed out" after a new sign-in started another (a request that waited at the wall,
  // an edit that talked to a KVM, asked under the session that ended), it says nothing of the one on show now, and does not
  // end it (the fresh review of the HA round, M1). So for the page's other requests that go the way back to the sign-in page.
  const run = wallRun;
  let res;
  try {
    res = await fetch(path, {
      method,
      cache: 'no-store',
      signal: AbortSignal.timeout(patience),
      // The server refuses any change that doesn't carry this header (cross-site pages can't send it).
      headers: { 'X-QKVM': '1', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch (ex) {
    if (ex.name === 'TimeoutError') throw new ApiError('qKVM took too long to answer', 'timeout', 0);
    throw new ApiError('qKVM is not responding', 'network', 0);
  }
  let data = null;
  try { data = await res.json(); } catch {
    // A successful status does not make an interrupted or malformed body a usable answer.
    // 204 is the API's intentional empty response; other successes must contain JSON.
    if (res.ok && res.status !== 204) throw new ApiError('qKVM returned an unreadable response', 'invalid_response', res.status);
  }
  if (!res.ok) {
    if (res.status === 401 && data?.code === 'unauthorized' && run === wallRun) sessionExpired();
    if (res.status === 403 && data?.code === 'totp_required') mustEnroll();
    throw new ApiError(data?.message || `Request failed (HTTP ${res.status})`, data?.code || 'error', res.status, data);
  }
  return data;
}

const TOAST_ICONS = { ok: 'check', error: 'alert', info: 'info' };

function toast(message, kind = 'info') {
  const el = h('div', { class: `toast ${kind}` }, icon(TOAST_ICONS[kind] || 'info'), h('span', {}, message));
  // A click takes it away; not one that ends marking its words, to copy them.
  el.addEventListener('click', () => { if (getSelection().isCollapsed) toastLeaves(el); });
  showToast(el);
  // Long enough to read: errors stay longer, and so does a longer sentence.
  setTimeout(() => toastLeaves(el), Math.min(12000, Math.max(kind === 'error' ? 8000 : 4000, message.length * 70)));
}

function toastLeaves(el) {
  if (el.classList.contains('leaving')) return;
  el.classList.add('leaving');  // plays the exit animation
  setTimeout(() => el.remove(), 300);
}

// The button pressed last, by a click or a key. What is said of it stands at the window's lower edge, and at the upper one
// where it would lie over that button: it is mostly the one to press again.
let pressed = null;
document.addEventListener('click', event => { pressed = event.target.closest?.('button') || pressed; }, true);

function showToast(el) {
  const box = $('#toasts');
  // Modal dialogs sit above the page, so the toasts have to live inside the topmost one.
  const host = [...document.querySelectorAll('dialog[open]')].pop() || document.body;
  if (box.parentElement !== host) host.append(box);
  box.append(el);
  box.classList.remove('up');
  const [a, b] = [box, pressed?.isConnected ? pressed : null].map(each => each?.getBoundingClientRect());
  if (b?.width && a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom) box.classList.add('up');
}

// Escape takes what was said away as well. An error goes first, and nothing else by that press: it can lie over a box with
// words in it that Escape would close. The rest goes along with whatever Escape does.
window.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || event.isComposing || focus?.control?.on) return;  // (the key is the machine's while keyboard and mouse are held)
  const said = [...document.querySelectorAll('.toast:not(.working, .leaving)')];
  said.forEach(toastLeaves);
  if (!said.some(el => el.classList.contains('error'))) return;
  event.preventDefault();
  event.stopImmediatePropagation();
}, true);

// A notice that stays for as long as something is under way. Returns what takes it away again.
function working(message) {
  const el = h('div', { class: 'toast working', role: 'status' }, h('span', { class: 'spinner' }), h('span', {}, message));
  showToast(el);
  return () => el.remove();
}

// size: '' (a form) or 'wide' (settings, the action menu).
let dialogsOpened = 0;

function openDialog(title, build, { size = '' } = {}) {
  const heading = h('h2', { id: `dialog-title-${++dialogsOpened}` }, title);
  const dialog = h('dialog', { class: size ? `dialog ${size}` : 'dialog', 'aria-labelledby': heading.id });
  const close = () => dialog.close();
  const body = h('div', { class: 'dialog-body' });
  dialog.append(
    h('header', { class: 'dialog-head' },
      heading,
      h('button', { type: 'button', class: 'icon-btn ghost', title: 'Close', 'aria-label': 'Close', onclick: close }, icon('x'))),
    body,
  );
  dialog.addEventListener('close', () => {
    const box = $('#toasts');
    if (dialog.contains(box)) document.body.append(box);
    setTimeout(() => dialog.remove(), 300);  // after it has faded out
  });
  document.body.append(dialog);
  // Opened before it is filled: only then can a builder put the focus on its first field.
  // (Opening by itself puts it on the Close button, where typing goes nowhere and Enter closes.)
  dialog.showModal();
  build(body, close);
  return dialog;
}

// `picks`: the machine the question is about, as the box or button it came from had it ([{ id, target, keys: false }]): the
// question closes, answered no, once the wall shows the tile at another machine, as an action's question does (watchPicks; a
// Media box's own questions stayed over the wall once their box had closed: the third fresh review of the HA round, L1).
function confirmBox({ title, message, action, danger = true, picks = null }) {
  return new Promise(resolve => {
    let answer = false;
    const dialog = openDialog(title, (body, close) => {
      body.append(
        h('p', {}, message),
        h('div', { class: 'actions' },
          h('button', { type: 'button', onclick: close }, 'Cancel'),
          h('button', {
            type: 'button',
            class: danger ? 'danger' : 'primary',
            onclick: () => { answer = true; close(); },
          }, action)),
      );
    });
    if (picks) watchPicks(dialog, picks);
    dialog.addEventListener('close', () => resolve(answer));
  });
}

function field(label, input, hint) {
  return h('label', { class: 'field' }, h('span', {}, label), input, hint && h('small', {}, hint));
}

function check(input, label, hint) {
  return h('label', { class: 'check' }, input, h('span', {}, label), hint && h('small', {}, hint));
}

// What a section of Settings is made of: one shape for all of them.
// Its first line says what it is and has, at its right, what one does in the section as a whole (add, save,
// export): `does`, which every section is handed. Under it come blocks, each a small heading and a frame of
// lines. Every line reads the same way: what it is at the left, with a sentence under it where one is
// needed; what one does about it at the right. A `field` and a `check` put into a block are such lines; a
// `setting` is one whose right-hand side is a button, or just what is so. A list is framed the same way. What
// explains stands before the first block (class "intro") or after the last ("footnote"), never under a button.
function block(title, ...lines) {
  return h('section', { class: 'block' }, title && h('h3', {}, title), h('div', { class: 'lines' }, lines));
}

function setting(label, hint, ...does) {
  return h('div', { class: 'setting' },
    h('div', { class: 'what' }, h('strong', {}, label), hint && h('small', {}, hint)),
    h('div', { class: 'does' }, does));
}

// A list in the same frame: its table, or one line that says there is nothing in it yet.
function listed(table, nothing) {
  return h('section', { class: 'block' }, h('div', { class: 'lines' }, table || h('p', { class: 'nothing' }, nothing)));
}

// A section whose lines are saved together has its Save in its first line, like every section's main button:
// outside the form it sends, and tied to it by the form's id.
function saves(form, label = 'Save') {
  const button = h('button', { type: 'submit', class: 'primary' }, label);
  button.setAttribute('form', form.id);
  return button;
}

// Shows a spinner on a button while its work runs, and stops a double click from sending things twice.
async function busy(button, work) {
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  try {
    return await work();
  } finally {
    button.disabled = false;
    button.removeAttribute('aria-busy');
  }
}

// "3 min ago" for a number of seconds.
function ago(seconds) {
  if (seconds < 10) return 'just now';
  if (seconds < 90) return `${Math.round(seconds)} s ago`;
  if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 129600) return `${Math.round(seconds / 3600)} h ago`;
  return `${Math.round(seconds / 86400)} d ago`;
}

// A password box with a show/hide button. Returns { el, input }.
function passwordField(label, props, hint) {
  const input = h('input', { type: 'password', spellcheck: false, ...props });
  const toggle = h('button', { type: 'button', class: 'reveal' }, icon('eye', 'i-show'), icon('eyeOff', 'i-hide'));
  const reveal = show => {
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.title = show ? 'Hide password' : 'Show password';
    toggle.setAttribute('aria-label', toggle.title);
  };
  reveal(false);
  toggle.addEventListener('click', () => {
    reveal(input.type === 'password');
    input.focus();
  });
  input.addEventListener('conceal', () => reveal(false));
  const el = h('label', { class: 'field' },
    h('span', {}, label),
    h('span', { class: 'password-box' }, input, toggle),
    hint && h('small', {}, hint));
  return { el, input };
}

// A shown password is an ordinary text box, and browsers remember what was typed into those.
// Turn every one back into a password box before its form is submitted.
document.addEventListener('submit', event => {
  for (const input of event.target.querySelectorAll('.password-box input')) input.dispatchEvent(new Event('conceal'));
}, true);

// Live feedback while choosing a password: a strength bar, and the rules ticked off as they are met.
function passwordCoach(password, again) {
  const bar = h('div', { class: 'strength', role: 'img' }, h('i'), h('i'), h('i'), h('i'));
  const word = h('span', { class: 'strength-label' });
  const rule = () => h('li', {}, icon('check'), h('span', {}));
  const [length, variety, match] = [rule(), rule(), rule()];
  $('span', variety).textContent = 'Hard to guess: 16+ characters, or letters mixed with numbers and symbols';
  $('span', match).textContent = 'Both entries match';
  const state = { longEnough: false, matches: false };

  const update = () => {
    const value = password.value;
    const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter(kind => kind.test(value)).length;
    state.longEnough = value.length >= minPassword;
    state.matches = value.length > 0 && value === again.value;
    const varied = state.longEnough && (value.length >= 16 || kinds >= 3);
    const repetitive = new Set(value).size < 5;

    let score = 0;
    if (value) score = 1;
    if (state.longEnough && !repetitive) {
      score = 2 + (value.length >= 14 || kinds >= 3) + (value.length >= 18 || (value.length >= 14 && kinds >= 3));
    }
    const words = ['', state.longEnough ? 'Weak' : 'Too short', 'Fair', 'Good', 'Strong'];
    bar.dataset.score = score;
    bar.setAttribute('aria-label', `Password strength: ${words[score] || 'not entered'}`);
    word.textContent = words[score];

    const short = value && !state.longEnough ? ` (${value.length} of ${minPassword})` : '';
    $('span', length).textContent = `At least ${minPassword} characters${short}`;
    length.classList.toggle('met', state.longEnough);
    variety.classList.toggle('met', varied);
    match.classList.toggle('met', state.matches);
  };
  password.addEventListener('input', update);
  again.addEventListener('input', update);
  update();

  return {
    meter: h('div', { class: 'strength-row' }, bar, word),
    rules: h('ul', { class: 'rules' }, length, variety, match),
    // What still stands in the way of submitting, if anything.
    problem: () => {
      if (!state.longEnough) return `Use at least ${minPassword} characters.`;
      if (!state.matches) return 'The two passwords are not the same.';
      return null;
    },
  };
}

// Problems nothing else caught: keep a trace, and say so instead of failing silently.
let pageErrors = 0;
function reportPageError(error) {
  const text = String(error?.message || error);
  if (text.includes('ResizeObserver')) return;  // a harmless browser notice, not a fault
  console.error(error);
  pageErrors += 1;
  if (pageErrors <= 2) toast('Something went wrong on this page. Reload it if anything looks stuck.', 'error');
}
window.addEventListener('error', event => reportPageError(event.error || event.message));
window.addEventListener('unhandledrejection', event => reportPageError(event.reason));

// --- theme ------------------------------------------------------------------------

const THEMES = { auto: 'System theme', light: 'Light theme', dark: 'Dark theme' };

function themeFor(pref) {
  const dark = pref === 'dark' || (pref !== 'light' && !matchMedia('(prefers-color-scheme: light)').matches);
  return dark ? 'dark' : 'light';
}

function nextTheme(pref) {
  const order = Object.keys(THEMES);
  return order[(order.indexOf(pref) + 1) % order.length];
}

function applyTheme() {
  const saved = prefs.get('theme', 'auto');
  const pref = saved in THEMES ? saved : 'auto';
  const root = document.documentElement;
  root.dataset.theme = themeFor(pref);
  root.dataset.themePref = pref;  // picks which icon the toggle shows
  const label = `${THEMES[pref]} (click for ${THEMES[nextTheme(pref)].toLowerCase()})`;
  for (const button of document.querySelectorAll('.theme-toggle')) {
    button.title = label;
    button.setAttribute('aria-label', label);
  }
}

function cycleTheme(event) {
  const saved = prefs.get('theme', 'auto');
  const pref = nextTheme(saved in THEMES ? saved : 'auto');
  prefs.set('theme', pref);
  if (themeFor(pref) === document.documentElement.dataset.theme || !document.startViewTransition || still()) {
    applyTheme();
    return;
  }
  // The new colours spread across the page from the button that was pressed.
  const box = event.currentTarget.getBoundingClientRect();
  const x = box.left + box.width / 2;
  const y = box.top + box.height / 2;
  const radius = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  document.startViewTransition(applyTheme).ready.then(() => {
    document.documentElement.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${radius}px at ${x}px ${y}px)`] },
      { duration: 500, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' },
    );
  }).catch(applyTheme);
}

// Turns `button` (or a new one) into the sun / moon / screen toggle.
function themeButton(button = h('button', { type: 'button' })) {
  button.classList.add('theme-toggle');
  button.replaceChildren(icon('sun', 'i-light'), icon('moon', 'i-dark'), icon('system', 'i-auto'));
  button.addEventListener('click', cycleTheme);
  return button;
}

// --- setup and sign-in ----------------------------------------------------------------

let minPassword = 10;

// --- the signed-in account --------------------------------------------------------------------------

const RANK = { viewer: 0, operator: 1, admin: 2 };
const ROLE_NAMES = { admin: 'Admin', operator: 'Operator', viewer: 'Viewer' };
const ROLE_HINTS = {
  admin: 'Everything, including settings, KVMs and accounts.',
  operator: 'Sees the wall and runs actions on the machines: keys, text, power, reboot.',
  viewer: 'Sees the wall. Cannot do anything to a machine.',
};
let me = null;        // { id, name, role } of the account signed in here
let ssoOn = false;    // an identity proxy in front of qKVM signs people in: accounts need no password here
let askName = false;  // there are several accounts, so signing in asks which one
let hasRecovery = false;  // a recovery key exists, so a forgotten password can be replaced from the sign-in page

// Is this account at least a `role`? The page only hides what is not allowed; the server is what refuses it.
function can(role) {
  return me != null && RANK[me.role] >= RANK[role];
}

function setMe(user) {
  me = user || null;
  document.documentElement.dataset.role = me ? me.role : '';
  $('#me-toggle').title = me ? `Your account (${me.name})` : 'Your account';
  $('#me-name').textContent = me?.name || '';
  $('#me-role').textContent = me ? (me.token ? 'A screen on the wall' : ROLE_NAMES[me.role]) : '';
  // Signed in by the identity proxy, there is nothing to sign out of here: the next look would sign in again.
  $('#sign-out').hidden = Boolean(me?.sso);
  $('#my-security').hidden = Boolean(me?.token);  // a screen has no password of its own
}

const HERO = {
  welcome: ['Welcome to qKVM.', 'Every KVM on one screen, on your own network. Setting up takes about a minute.'],
  back: ['Welcome back.', 'Sign in to see your KVMs.'],
  plain: ['qKVM', 'Every KVM on one screen, on your own network.'],
};

function hero(kind) {
  const [title, lead] = HERO[kind];
  const feature = (name, heading, text) => h('li', {}, icon(name), h('strong', {}, heading), h('span', {}, text));
  return [
    h('div', { class: 'brand' }, h('img', { src: 'static/favicon.svg', alt: '' }),
      h('span', { class: 'wordmark' }, h('b', {}, 'q'), 'KVM')),
    h('h1', {}, title),
    h('p', { class: 'lead' }, lead),
    // A little wall of screens coming to life; decoration only.
    h('div', { class: 'hero-wall', 'aria-hidden': 'true' }, [1, 2, 3, 4, 5, 6].map(() => h('span', {}, h('i')))),
    kind === 'welcome' && h('ul', { class: 'features' },
      feature('grid', 'See every screen at once', 'Live thumbnails and status for all your KVMs.'),
      feature('power', 'Act from the wall', 'Reboot, power buttons, Ctrl+Alt+Del, Wake-on-LAN.'),
      feature('shield', 'Private by design', 'No cloud. Passwords stay encrypted on this computer.')),
  ].filter(Boolean);
}

// kind picks the greeting next to the form: 'welcome' (first run), 'back' (sign-in) or 'plain'.
function showAuth(kind, ...content) {
  stopWall();
  toSignIn = false;  // (here: from now on the sign-in page itself says that the way back is taken)
  const auth = $('#auth');
  $('#shell').hidden = true;
  auth.hidden = false;
  if (auth.dataset.kind !== kind) {
    // Only when it changes, so the artwork doesn't restart between wizard steps.
    auth.dataset.kind = kind;
    $('#auth-hero').replaceChildren(...hero(kind));
  }
  $('#auth-card').replaceChildren(themeButton(), ...content.flat().filter(Boolean));
  applyTheme();
}

function steps(current) {
  const names = ['Password', 'Recovery key', 'Network', 'KVMs'];
  return h('ol', { class: 'steps' }, names.map((name, i) =>
    h('li', { 'aria-current': i === current ? 'step' : null }, `${i + 1}. ${name}`)));
}

// Signing in through the team's identity provider (OpenID Connect), where an admin set it up: { on, name }, asked of the
// wall before the sign-in page is shown. The password's sign-in stays beside it: it is the way in when the provider is down.
let providerOffer = { on: false, name: '' };

// The way back from a session that ended waits this long for the answer before it shows the sign-in page, the plain one where
// none came by then; the button is added to that page when the answer comes (lateOffer). The page's first opening waits for
// it as for any question: on a wall slow to answer, a page without the button that never got it left accounts the provider
// made, which have no password, nothing but a reload (the third fresh review of the HA round, L2).
const OFFER_PATIENCE = 5000;

async function askProviderOffer() {
  try {
    providerOffer = await api('GET', 'api/v1/oidc/offer');
  } catch {
    providerOffer = { on: false, name: '' };  // (said nothing: the page offers the password, which always works)
  }
}

// Why a sign-in through the provider was refused, by the word the wall sent the browser back with (in the address's
// fragment, which goes to no server). What is not here is said as the last line: the activity log has the reason.
const PROVIDER_REFUSED = {
  state: 'That sign-in was not begun in this browser, took longer than ten minutes, or was finished already. Try again.',
  browser: 'That sign-in was begun in another browser. Try again in this one.',
  changed: 'Signing in through the identity provider was changed while you were signing in. Try again.',
  provider_error: 'The identity provider did not sign you in.',
  no_group: 'Your account at the identity provider is in no group that gives a role on this wall. Ask an admin.',
  email_domain: 'Your account at the identity provider is not of the email domain this wall lets in.',
  email_unverified: 'The identity provider does not say that your email address is verified.',
  suspended: 'Your account is suspended on this wall. An admin can lift that.',
  locked: 'qKVM was restarted and nobody has signed in with a password since. Ask an admin to sign in once.',
  not_reached: 'The identity provider could not be reached. Try again in a moment, or sign in with your password.',
};
const PROVIDER_REFUSED_ELSE = 'The identity provider\'s answer did not pass this wall\'s checks, so nobody was signed in. An admin finds why in the activity log.';

// Signing a program in through this browser (the Desktop App, 0.5.0). The program opens this page with the id of its request
// in the address's fragment, which goes to no server, and shows a code; a person who is signed in here types that code.
// Program and wall each work it out, over the address the program is connected to as well, which is therefore on the page.
// The id is all that is taken from the address. A code that came with it is not looked at, and the page says so by its empty
// box: whoever made the link could have put it there, and typing it is what shows that the person sees the program.
const HANDOFF_FIRST = 'A program asks to be signed in to this wall through your browser. Sign in here first: the code it shows is asked for after that.';
const HANDOFF_KEPT = 5 * 60000;  // (as long as the wall keeps a request)
let handoffHeld = null;  // { id, until }: kept for this tab, through the sign-in and the way to the identity provider and back

function keepHandoff(held) {
  handoffHeld = held;
  try {
    if (held) sessionStorage.setItem('qkvm.handoff', JSON.stringify(held));
    else sessionStorage.removeItem('qkvm.handoff');
  } catch { /* kept by the page alone, then: a sign-in by a password does not leave it */ }
}

// Out of the address at once, whatever it is; kept only where it is an id and nothing else.
function takeHandoff() {
  if (!location.hash.startsWith('#handoff=')) return;
  const given = /^#handoff=([A-Za-z0-9_-]{43})$/.exec(location.hash);
  history.replaceState(null, '', `${location.pathname}${location.search}`);
  if (given) keepHandoff({ id: given[1], until: Date.now() + HANDOFF_KEPT });
}

// The id of the request this tab was opened with, '' for none.
function keptHandoff() {
  let held = handoffHeld;
  if (!held) {
    try { held = JSON.parse(sessionStorage.getItem('qkvm.handoff')); } catch { /* none */ }
  }
  if (!held) return '';
  if (typeof held.id === 'string' && held.until > Date.now()) return held.id;
  keepHandoff(null);
  return '';
}

async function handoffSignIn(notice = HANDOFF_FIRST) {
  const run = wallRun;
  await askProviderOffer();
  if (run === wallRun) showLogin(notice);
}

// How it ended, or why it cannot go on: with the way to the wall, and another try where one may help.
function handoffSaid(title, text, again) {
  if (!again) keepHandoff(null);
  showAuth('plain', h('div', { class: 'handoff' },
    h('h2', {}, title),
    h('p', { role: 'status' }, text),
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: again ? 'link left' : 'primary', onclick: () => { keepHandoff(null); startWall(); } }, 'Go to the wall'),
      again && h('button', { type: 'button', class: 'primary', onclick: () => showHandoff() }, 'Try again'))));
}

const HANDOFF_ENDED = ['not_found', 'denied', 'not_offered', 'not_allowed'];

function handoffRefused(ex) {
  if (ex.code === 'totp_required') return;  // (the page that says so is up)
  if (ex.code === 'unauthorized') handoffSignIn('Your session ended. Sign in again: the code of the program is asked for after that.');
  else handoffSaid('The program was not signed in', ex.message, !HANDOFF_ENDED.includes(ex.code));
}

// The request, named: when and from where it was made, by a program connected to which address, and as whom it would be signed
// in. A yes needs the code, typed. `asks`: why it is shown again, { code, message } of what the wall said to the answer before.
async function showHandoff(asks = null) {
  const id = keptHandoff();
  if (!id) {
    startWall();
    return;
  }
  showAuth('plain', h('p', { class: 'muted', role: 'status' }, 'One moment...'));
  const run = wallRun;
  let asked;
  try {
    asked = await api('POST', 'api/v1/handoff/look', { id });
  } catch (ex) {
    if (run === wallRun) handoffRefused(ex);
    return;
  }
  if (run !== wallRun) return;
  const code = h('input', { type: 'text', class: 'handoff-code', autocomplete: 'off', autocapitalize: 'characters', spellcheck: false, maxLength: 24, required: true });
  // Said by the person before a yes counts, always (and held to by the wall): an address does not tell whose a program is.
  const mine = h('input', { type: 'checkbox', required: true });
  // A machine that stands between the program and the wall has an address of its own (handoff.py): asked about where it is not this page's.
  const known = asked.other_address && h('input', { type: 'checkbox', required: true });
  // (Under the box, in one place with what it is: a wrong code moves nothing on the page.)
  const hint = 'Type it from the window of the program.';
  const below = h('small', { role: 'status' }, hint);
  const box = field('Code the program shows', code);
  box.append(below);
  // Asked for again where it was typed a while ago: the program stays signed in long after this browser does.
  const why = 'You signed in here a while ago, so it is asked for once more.';
  const again = asked.password && passwordField('Your password', { autocomplete: 'current-password', required: true, maxLength: 256 });
  const under = h('small', { role: 'status' }, why);
  if (again) again.el.append(under);
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Sign it in');
  const no = h('button', { type: 'button', class: 'left' }, 'No, this was not me');
  const answer = async (button, said) => busy(button, async () => {
    below.textContent = hint;
    under.textContent = why;
    below.classList.remove('error');
    under.classList.remove('error');
    submit.disabled = no.disabled = true;
    try {
      await api('POST', 'api/v1/handoff/answer', { id, ...said });
    } catch (ex) {
      if (shown !== wallRun) return;
      if (ex.code === 'changed' || ex.code === 'password_needed') {  // (signed in as somebody else in another tab by now; or ten minutes ago by now)
        showHandoff(ex);
      } else if (ex.code === 'unauthorized' || HANDOFF_ENDED.includes(ex.code)) {
        handoffRefused(ex);
      } else if (again && ex.code === 'bad_password') {
        under.textContent = ex.message;
        under.classList.add('error');
        again.input.select();
      } else {
        below.textContent = ex.message;
        below.classList.add('error');
        code.select();
      }
      return;
    } finally {
      submit.disabled = no.disabled = false;
    }
    if (shown !== wallRun) return;
    if (said.yes) {
      handoffSaid('Done', `The program will be signed in as ${asked.account.name} in a few seconds. It stays signed in after you sign out here. To end that, sign out in the program, or press Sign out my other browsers under Settings > Security. You can close this tab.`);
    }
    else handoffSaid('The program was turned away', 'Nobody was signed in. If you did not begin this yourself, be careful with whoever sent you here.');
  });
  no.addEventListener('click', () => answer(no, { yes: false }));
  const form = h('form', {
    class: 'handoff',
    onsubmit: event => {
      event.preventDefault();
      answer(submit, { yes: true, code: code.value, account: asked.account.id, mine: mine.checked, other_address: Boolean(known && known.checked), password: again ? again.input.value : '' });
    },
  },
    h('h2', {}, 'Sign a program in?'),
    h('p', {}, 'A program, such as the Desktop App, asks to be signed in to this wall as you.'),
    h('p', {}, 'The program is connected to ', h('strong', {}, asked.wall)),
    h('dl', {},
      h('dt', {}, 'Asked'), h('dd', {}, new Date(asked.asked * 1000).toLocaleTimeString()),
      h('dt', {}, 'Asked from'), h('dd', {}, asked.address),
      h('dt', {}, 'This browser is at'), h('dd', {}, asked.browser),
      h('dt', {}, 'Signs in as'), h('dd', {}, `${asked.account.name} (${ROLE_NAMES[asked.account.role] || asked.account.role})`,
        askName && h('button', { type: 'button', class: 'link', onclick: () => handoffSignIn('Sign in with the account the program is to have.') }, 'Use another account'))),
    h('div', { class: 'note warn' },
      'Go on only if you began this yourself, in a program you see in front of you. Did somebody send you the link or the code? Then press No: whoever sent it would be signed in as you.'),
    check(mine, 'The program is mine, and I began this'),
    known && check(known, 'I know that address, and it is this qKVM too',
      `This page is at ${location.origin}, and the program is connected to ${asked.wall}. What stands at an address you do not know would be signed in as you, in the program's place.`),
    box,
    again && [h('input', { type: 'text', autocomplete: 'username', value: asked.account.name, hidden: true }), again.el],
    h('div', { class: 'actions' }, no, submit));
  showAuth('plain', form);
  const shown = wallRun;  // (this page: an answer that comes after another took its place says nothing any more)
  setTimeout(() => {
    if (shown === wallRun && form.isConnected && !submit.disabled) handoffSaid('The program was not signed in', 'This took too long. Begin it again in the program.');
  }, asked.left * 1000);
  code.focus();  // (not the tick: a blank typed on from somewhere else would set it)
  if (asks) {
    // At the box it is about, and not over the buttons. (Said now that the page stands: what is there from the start is read out to nobody.)
    const at = again && asks.code === 'password_needed' ? under : below;
    at.textContent = asks.message;
    at.classList.add('error');
  }
}

// The word a refused sign-in through the provider came back with, taken out of the address at once. '' for none.
function takeProviderRefusal() {
  const given = /^#signin=([a-z_]{1,40})$/.exec(location.hash);
  if (!given) return '';
  history.replaceState(null, '', `${location.pathname}${location.search}`);
  return given[1];
}

// The sign-in page on show: its form, and where the provider's button goes in it (before the user name).
let loginShown = null;

// The answer about the provider, come after the sign-in page was shown without it: the button is added to that page, what was
// typed in it left as it is.
function lateOffer() {
  const { form, before } = loginShown || {};
  if (!providerOffer.on || !form?.isConnected || $('#auth').hidden || form.querySelector('.provider-sign-in')) return;
  form.insertBefore(providerButton(), before);
}

function providerButton() {
  const error = h('p', { class: 'error', hidden: true });
  const button = h('button', { type: 'button', class: 'primary' }, icon('logIn'), `Sign in with ${providerOffer.name}`);
  button.addEventListener('click', () => busy(button, async () => {
    error.hidden = true;
    let begun;
    try {
      begun = await api('POST', 'api/v1/oidc/begin');
    } catch (ex) {
      // Begun at another address than the one the provider sends back to: that address, to open qKVM at (with the request of a
      // program that this tab was opened for).
      const asked = keptHandoff();
      error.replaceChildren(ex.message, ...(ex.code === 'elsewhere' && ex.data?.at
        ? [' ', h('a', { href: ex.data.at + (asked && `/#handoff=${asked}`) }, ex.data.at)] : []));
      error.hidden = false;
      return;
    }
    location.assign(begun.url);  // (to the provider, which sends the browser back to the wall)
    await new Promise(() => {});  // (the button stays busy until the page is left)
  }));
  return h('div', { class: 'provider-sign-in' }, button, error, h('p', { class: 'or' }, h('span', {}, 'or with a password of this wall')));
}

// `notice`: a word before the form; `problem`: why the last sign-in did not come about (one through the provider).
function showLogin(notice, problem) {
  const name = h('input', { type: 'text', autocomplete: 'username', maxLength: 64, spellcheck: false, autocapitalize: 'none' });
  const nameBox = field('User name', name);
  const { el: passwordBox, input: password } = passwordField('Password', { autocomplete: 'current-password', required: true });
  // Asked for only once the password was right, and only for accounts with two-factor sign-in.
  const code = codeInput();
  // The phone is lost, broken or at home: one of the codes handed out when the second step was set up.
  const noPhone = h('button', {
    type: 'button', class: 'link',
    onclick: () => {
      Object.assign(code, { inputMode: 'text', maxLength: 24, placeholder: 'abcde-12345', value: '' });
      $('span', codeBox).textContent = 'One-time code';
      noPhone.hidden = true;
      code.focus();
    },
  }, 'No phone at hand? Use a one-time code');
  const codeBox = field('Code from your authenticator app', code);
  codeBox.append(noPhone);
  codeBox.hidden = true;
  const remember = h('input', { type: 'checkbox' });
  const error = h('p', { class: 'error', hidden: true });
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Sign in');
  // With a single account its password is all that is asked.
  const askFor = wanted => {
    askName = wanted;
    nameBox.hidden = !wanted;
    name.required = wanted;
  };
  const form = h('form', {
    onsubmit: event => {
      event.preventDefault();
      error.hidden = true;
      busy(submit, async () => {
        try {
          const reply = await api('POST', 'api/v1/login', {
            name: askName ? name.value : '', password: password.value, remember: remember.checked,
            code: codeBox.hidden ? '' : code.value,
          });
          setMe(reply.user);
        } catch (ex) {
          if (ex.code === 'name_required') {  // an account was added since this page was loaded
            askFor(true);
            name.focus();
            return;
          }
          if (ex.code === 'code_required') {
            codeBox.hidden = false;
            code.required = true;
            code.focus();
            return;
          }
          error.textContent = ex.message;
          error.hidden = false;
          (ex.code === 'bad_code' ? code : password).select();
          return;
        }
        startWall();
      });
    },
  },
    h('h2', {}, 'Sign in'),
    notice && h('p', { class: 'muted' }, notice),
    problem && h('p', { class: 'error', role: 'alert' }, problem),
    providerOffer.on && providerButton(),
    nameBox,
    passwordBox,
    codeBox,
    check(remember, 'Keep this browser signed in for 30 days', 'For a display that should stay on the wall.'),
    error,
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'link left', onclick: forgotDialog }, 'Forgot your password?'),
      submit),
  );
  askFor(askName);
  showAuth('back', form);
  loginShown = { form, before: nameBox };
  (askName ? name : password).focus();
}

function showSetup(session) {
  const first = passwordField('Password', { autocomplete: 'new-password', required: true });
  const second = passwordField('Repeat password', { autocomplete: 'new-password', required: true });
  const [password, again] = [first.input, second.input];
  const coach = passwordCoach(password, again);
  const code = h('input', { type: 'text', autocomplete: 'off', inputMode: 'numeric', required: true });
  const error = h('p', { class: 'error', hidden: true });
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Continue');
  const form = h('form', {
    onsubmit: event => {
      event.preventDefault();
      error.hidden = true;
      const problem = coach.problem();
      if (problem) {
        error.textContent = problem;
        error.hidden = false;
        return;
      }
      busy(submit, async () => {
        let made;
        try {
          made = await api('POST', 'api/v1/setup', { password: password.value, setup_code: code.value });
        } catch (ex) {
          error.textContent = ex.message;
          error.hidden = false;
          return;
        }
        setMe(made.user);
        hasRecovery = Boolean(made.recovery_key);
        if (made.recovery_key) showRecoveryKey(made.recovery_key);
        else setupNetwork();
      });
    },
  },
    steps(0),
    h('h2', {}, 'Create your password'),
    h('p', { class: 'muted' },
      'This is the password of the first account, "admin". It protects qKVM and encrypts the KVM passwords ',
      'saved on this computer. qKVM does not store it: the recovery key you get next is the only way around a ',
      'forgotten password. More accounts can be added later.'),
    h('input', { type: 'text', autocomplete: 'username', value: 'admin', hidden: true }),
    first.el,
    coach.meter,
    second.el,
    coach.rules,
    session.setup_code_required && field('Setup code', code,
      'This qKVM was started with --setup-code. The code is where it runs: in its terminal, or in its log (journalctl -u qkvm for a service, docker logs qkvm for a container). It proves this copy is yours.'),
    error,
    h('div', { class: 'actions' }, submit),
  );
  showAuth('welcome', form);
  password.focus();
}

// The second step of the first run: the key is shown this once, so make sure it gets kept.
function showRecoveryKey(key) {
  const kept = h('input', { type: 'checkbox' });
  const next = h('button', { type: 'button', class: 'primary', disabled: true, onclick: setupNetwork }, 'Continue');
  kept.addEventListener('change', () => { next.disabled = !kept.checked; });
  showAuth('welcome',
    steps(1),
    h('h2', {}, 'Keep your recovery key'),
    recoveryKeyView(key),
    check(kept, 'I have saved the recovery key'),
    h('div', { class: 'actions' }, next));
}

async function setupNetwork() {
  let settings;
  try {
    settings = await api('GET', 'api/v1/settings');
  } catch (ex) {
    showAuth('welcome', h('p', { class: 'error' }, ex.message));
    return;
  }
  const network = networkForm(settings, false);
  showAuth(
    'welcome',
    steps(2),
    h('h2', {}, 'Where should qKVM be reachable?'),
    settings.overridden && h('div', { class: 'note warn' },
      'qKVM was started with --bind or --port (in a container it always is). Those decide where it listens, ',
      'whatever is chosen here.'),
    network.el,
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'primary', onclick: () => setupDevices(settings, network.read()) }, 'Continue')),
  );
}

function setupDevices(settings, wanted) {
  const finish = h('button', { type: 'button', class: 'left' }, 'Finish');
  finish.addEventListener('click', () => busy(finish, async () => {
    if ($('#auth-card textarea')?.value.trim() && !(await confirmBox({
      title: 'Finish without adding them?',
      message: 'The addresses in the list have not been added yet. "Check and add" adds them; or finish now and add them later from the wall.',
      action: 'Finish anyway',
      danger: false,
    }))) return;
    const changed = ['bind', 'port', 'https'].some(key => String(wanted[key]) !== String(settings[key]));
    try {
      if (changed && await applyNetwork(wanted)) return;
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    startWall();
  }));
  showAuth(
    'welcome',
    steps(3),
    h('h2', {}, 'Add your KVMs'),
    addDevicesForm(() => {}, finish),
  );
}

// --- network settings (setup wizard and Settings) ------------------------------------------

function networkForm(settings, advanced) {
  const { tailscale, lan } = settings.addresses;
  const has = name => settings.bind.includes(name);
  const local = h('input', { type: 'checkbox', checked: true, disabled: true });
  const ts = h('input', { type: 'checkbox', checked: has('tailscale') });
  const lanBox = h('input', { type: 'checkbox', checked: has('lan') });
  // Said when qKVM was started (--https, or a certificate of its owner's): not something to switch off from here.
  const https = h('input', { type: 'checkbox', checked: settings.https, disabled: settings.https_forced });
  const port = h('input', { type: 'number', min: 1, max: 65535, value: settings.port, required: true });
  const interval = h('input', { type: 'number', min: 0.2, max: 60, step: 0.1, value: settings.interval, required: true });
  // Anything set by hand in the data file ("all", explicit addresses) is kept as it is.
  const other = settings.bind.filter(name => !['local', 'tailscale', 'lan'].includes(name));
  lanBox.addEventListener('change', () => { if (lanBox.checked) https.checked = true; });

  // Its lines, for whoever lays them out: the first run stacks them (`el`), Settings puts them into cards.
  const listen = [
    check(local, 'This computer', '127.0.0.1, always on, so you can never lock yourself out.'),
    check(ts, tailscale ? `Tailscale: ${tailscale}` : 'Tailscale: not connected on this computer',
      tailscale ? 'Reachable from your other Tailscale devices; Tailscale encrypts the traffic.'
        : 'qKVM starts listening there as soon as Tailscale connects.'),
    check(lanBox, lan ? `Local network: ${lan}` : 'Local network',
      'Anyone on your network can reach the sign-in page.'),
  ];
  const secure = check(https, 'Encrypt connections (HTTPS)', settings.https_forced
    ? 'On because qKVM was started that way. It cannot be switched off from here.'
    : 'Uses a certificate made on this computer; your browser asks you to accept it once. '
      + 'Recommended whenever the local network is enabled.');
  const more = advanced ? [
    field('Port', port, "The number after the colon in the wall's address."),
    field('Tile refresh (seconds)', interval,
      'What a browser starts with. One where a rate was picked in the top bar keeps its own.'),
  ] : [];
  return {
    listen,
    secure,
    more,
    other,
    get el() {
      return h('div', {}, listen, other.length > 0 && h('p', { class: 'muted' }, `Also listening on: ${other.join(', ')}`), secure);
    },
    read: () => ({
      bind: ['local', ...(ts.checked ? ['tailscale'] : []), ...(lanBox.checked ? ['lan'] : []), ...other],
      port: Number(port.value),
      https: https.checked,
      interval: Number(interval.value),
    }),
  };
}

// Saves network settings. Returns true when the page is being taken over by the "restarting" notice.
async function applyNetwork(values) {
  const result = await api('PUT', 'api/v1/settings', values);
  if (!result.restart) return false;
  // The server says where it will be; a --port given on its command line outranks the saved one.
  const { protocol: scheme, port } = new URL(result.urls[0]);
  const here = `${scheme}//${location.hostname}:${port}/`;
  const stillServed = result.urls.includes(here) || location.hostname === 'localhost';
  // Same host and scheme: the session cookie still applies, so the page can simply follow.
  const sameSite = stillServed && scheme === location.protocol;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  showAuth(
    'plain',
    h('h2', {}, 'Network settings saved'),
    h('p', {}, 'qKVM is restarting its listeners. It is now reachable at:'),
    h('ul', {}, result.urls.map(url => h('li', {}, h('a', { href: url }, url)))),
    scheme === 'https:' && location.protocol !== 'https:' && h('div', { class: 'note warn' },
      'Your browser will warn that the certificate is self-signed. Before accepting, check that it shows this SHA-256 fingerprint:',
      h('code', { class: 'fingerprint' }, result.cert_fingerprint || '')),
    !sameSite && h('p', { class: 'muted' }, 'You will need to sign in again at the new address.'),
  );
  if (sameSite && here === `${location.origin}/`) {
    // Same address: follow along as soon as the new listeners answer.
    await sleep(1000);
    for (let attempt = 0; attempt < 40; attempt++) {
      try {
        await api('GET', 'api/v1/session');
        break;
      } catch {
        await sleep(500);
      }
    }
    location.reload();
  } else if (sameSite) {
    // Another port: the page is not allowed to probe it, so give the restart time to finish.
    await sleep(5000);
    location.assign(here);
  }
  return true;
}

// --- adding and editing devices ---------------------------------------------------------------

const ASKS_FOR_CODE = 'This KVM asks for a two-factor code';
const ASKS_FOR_CODE_HINT = 'For a KVM with two-factor login switched on. qKVM then never sends the password alone: somebody types the code from the authenticator app when one is needed.';

// `finish`: the first run's button, where the form is its last step. The two buttons are then at the foot of the step, in sight
// however long the form is, and what became of each address is over them.
function addDevicesForm(onAdded, finish = null) {
  const addresses = h('textarea', { rows: 4, required: true, spellcheck: false, placeholder: '192.168.1.20\n192.168.1.21' });
  const username = h('input', { type: 'text', value: 'admin', autocomplete: 'off', required: true });
  // new-password: stops the browser from filling in the wall's own password here.
  const { el: passwordBox, input: password } = passwordField('Password', { autocomplete: 'new-password' },
    'Leave empty only for a JetKVM or a VNC server that has no password.');
  const groupName = groupInput('');
  // A KVM with two-factor login on: its password never goes out alone, and the code typed here goes with it. For one address:
  // of several, nothing says whose code it is, and each is asked for in its line under the form.
  const asksForCode = h('input', { type: 'checkbox' });
  const code = kvmCodeInput();
  code.disabled = true;
  asksForCode.addEventListener('change', () => {
    code.disabled = !asksForCode.checked;
    code.value = '';
    if (asksForCode.checked) code.focus();
  });
  // What the addresses name. A KVM or a server is asked what it is; a VNC server speaks no HTTP and is not asked.
  const what = h('select', { 'aria-label': 'What to add' },
    h('option', { value: 'auto' }, 'KVMs, servers and Intel AMT PCs (told apart automatically)'),
    h('option', { value: 'vnc' }, 'VNC servers'),
    h('option', { value: 'proxmox' }, 'Virtual machines on Proxmox VE'));
  const HINTS = {
    auto: 'One per line: IP address or name of each KVM, of a server\'s management controller (BMC), or of a PC with Intel AMT. GL.iNet Comet, PiKVM, JetKVM, Redfish controllers and Intel AMT PCs are told apart automatically. They are all added with the login below; you can rename them later.',
    vnc: 'One per line: IP address or name of each VNC server, with its port after a colon where it is not 5900 (192.168.1.20:5901). The password below is the VNC password; the user name is not used.',
    proxmox: 'One per line: the address of a Proxmox VE host (its port after a colon where it is not 8006). The virtual machines the API token may see are listed to pick from; to add one at once, put its ID after the address (192.168.1.5/100). The user name below is the token\'s ID (user@realm!token), the password its secret.',
  };
  const addressHint = h('span', {}, HINTS.auto);
  what.addEventListener('change', () => {
    addressHint.textContent = HINTS[what.value];
    username.disabled = what.value === 'vnc';
    // A Proxmox is signed in to with an API token: its ID where a user name goes, its secret where the password goes.
    username.placeholder = what.value === 'proxmox' ? 'user@pve!wall' : '';
    if (what.value === 'proxmox' && username.value === 'admin') username.value = '';
    if (what.value !== 'proxmox' && !username.value) username.value = 'admin';
    // (Neither a VNC server nor a Proxmox has such a login.)
    if (what.value !== 'auto' && asksForCode.checked) asksForCode.click();  // (while it can still be pressed)
    asksForCode.disabled = what.value !== 'auto';
  });
  const results = h('ul', { class: 'results' });
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Check and add');

  // Looking for KVMs on the networks of the computer qKVM runs on and among the machines of its tailnets: a box of its own.
  const find = h('button', { type: 'button' }, icon('search'), 'Find KVMs on my network');
  find.addEventListener('click', () => findDialog({
    relocate,
    use: urls => {
      const list = new Set(addresses.value.split(/[\s,;]+/).filter(Boolean));
      for (const url of urls) list.add(url);
      addresses.value = [...list].join('\n');
      password.focus();
    },
  }));

  // A KVM that needs a two-factor code for what was just tried: asked for, and tried `again` with it, once.
  function askForCode(ex, row, name, again, ...others) {
    if (!WANTS_A_CODE.includes(ex.code)) return false;
    row.className = 'ask';
    row.append(h('button', { type: 'button', onclick: () => codeDialog(name, given => { again(given); }) }, 'Type the code'), ...others);
    return true;
  }

  // A KVM the search found somewhere else than the wall has it: its tile is given the new address, and
  // nothing else about it changes. The password saved for it is used; none is typed.
  async function relocate(entry, row, given) {
    const text = $('span', row);
    for (const button of row.querySelectorAll('button')) button.remove();
    text.textContent = `${entry.known_as}: checking ${entry.address}...`;
    try {
      const there = tiles.get(entry.known_id)?.device || (await api('GET', 'api/v1/wall')).devices.find(device => device.id === entry.known_id);
      if (!there) throw new ApiError(`${entry.known_as} is no longer on the wall`, 'not_found', 404);
      await api('PUT', `api/v1/devices/${there.id}`, {
        name: there.name, url: entry.url, username: there.username || 'admin', password: '',
        open_url: there.custom_open_url || '', tls: there.tls, group: there.group || '', code: given,
      });
      row.className = 'ok';
      text.textContent = `${entry.known_as} now uses ${entry.address}`;
      onAdded();
    } catch (ex) {
      row.className = 'bad';
      text.textContent = `${entry.known_as}: ${ex.message}`;
      if (askForCode(ex, row, entry.known_as, another => relocate(entry, row, another))) return;
      row.append(h('button', { type: 'button', onclick: () => relocate(entry, row) }, 'Try again'));
    }
  }

  // What is typed in the form now. Each line of the results keeps what it was first sent with, and its buttons send that: by
  // the time one is pressed, the form may hold the password of the next KVM, which is none of this one's.
  // (A two-factor code is not one of these: it is good for the one press it was typed for.)
  const typedNow = () => ({
    username: username.value, password: password.value, group: groupName.value, kind: what.value, two_factor: asksForCode.checked || undefined,
  });

  // "Use this address instead": the tile that is there already is given the address just typed.
  async function moveTo(twin, url, row, typed, given) {
    const text = $('span', row);
    for (const button of row.querySelectorAll('button')) button.remove();
    text.textContent = `${url}: checking...`;
    try {
      // What is saved for that tile now, so that only its address changes. Asked for where no wall is drawn
      // (the first-run steps): guessing "none" there would take its group and its console link away.
      const there = tiles.get(twin.id)?.device || (await api('GET', 'api/v1/wall')).devices.find(device => device.id === twin.id);
      if (!there) throw new ApiError(`${twin.name} is no longer on the wall`, 'not_found', 404);
      await api('PUT', `api/v1/devices/${twin.id}`, {
        url, username: typed.username, password: typed.password, two_factor: typed.two_factor,
        group: there.group || '', open_url: there.custom_open_url || '', code: given,
      });
      row.className = 'ok';
      text.textContent = `${twin.name} now uses ${url}`;
      onAdded();
    } catch (ex) {
      row.className = 'bad';
      text.textContent = `${url}: ${ex.message}`;
      askForCode(ex, row, twin.name, another => moveTo(twin, url, row, typed, another));
    }
  }

  async function add(url, row, typed, force, keepBoth = false, given = undefined) {
    const text = $('span', row);
    row.className = '';
    text.textContent = `${url}: checking...`;
    for (const button of row.querySelectorAll('button')) button.remove();
    try {
      const { device, about, note } = await api('POST', 'api/v1/devices', {
        url, ...typed, force, keep_both: keepBoth, code: given,
      }, ADD_PATIENCE);
      const model = [about.model, about.version].filter(Boolean).join(' ');
      row.className = 'ok';
      // Said where it is so: what is typed and seen there, and the device's password, are not encrypted on the way. In
      // brackets with what it is, as the Desktop App says it: "name added (model, over plain HTTP)".
      const plain = String(device.url || '').startsWith('http://') ? 'over plain HTTP' : '';
      const more = [model, plain].filter(Boolean).join(', ');
      // (`note`: it was added, and a two-factor code typed with it did not sign qKVM in.)
      text.textContent = `${device.name} added${more ? ` (${more})` : ''}${note ? `. ${note}` : ''}`;
      onAdded();
      return true;
    } catch (ex) {
      const twin = ex.code === 'same_device' && ex.data?.same_as;
      if (twin) {
        // Not a failure: the device is on the wall, under another of its addresses. What is to become of
        // this one is for the person to say, and nothing is done until they have.
        row.className = 'ask';
        text.textContent = `${url}: ${ex.message}.`;
        row.append(
          h('button', { type: 'button', onclick: () => moveTo(twin, url, row, typed) }, 'Use this address instead'),
          h('button', { type: 'button', onclick: () => add(url, row, typed, force, true) }, 'Keep both'));
        return true;
      }
      const instead = ex.code === 'https_only' && ex.data?.use;
      if (instead) {
        // A KVM whose plain address sends everybody on to HTTPS at the same host: nothing was added, and the address it
        // names is offered. Never taken by itself: where a redirect points is not for qKVM to send a password to unasked.
        row.className = 'ask';
        text.textContent = `${url}: ${ex.message}.`;
        // (Without a code typed for this press: one is good for the press it was typed for, and for no other.)
        row.append(h('button', { type: 'button', onclick: () => add(instead, row, typed, force, keepBoth) }, `Use ${instead}`));
        return true;
      }
      row.className = 'bad';
      text.textContent = `${url}: ${ex.message}`;
      // (Whoever has not its phone at hand puts it on the wall as it is: it is asked for there, of anybody who may act on it.)
      if (askForCode(ex, row, url, another => add(url, row, typed, force, keepBoth, another),
        h('button', { type: 'button', onclick: () => add(url, row, typed, true, keepBoth) }, 'Add anyway'))) return true;
      // Worth saving anyway only when the device simply couldn't be reached right now. (Not where it answers
      // and signs nobody in: an address that is no KVM at all does that, and would be sent the password from then on.)
      if (CANNOT_BE_REACHED.includes(ex.code)) {
        row.append(h('button', { type: 'button', onclick: () => add(url, row, typed, true, keepBoth) }, 'Add anyway'));
      }
      return false;
    }
  }

  // A Proxmox: the virtual machines its token may see, to tick and add; or, where the address names one, that one at once.
  async function fromProxmox(address, row, typed) {
    const text = $('span', row);
    text.textContent = `${address}: asking for its virtual machines...`;
    let said;
    try {
      said = await api('POST', 'api/v1/proxmox/guests', { url: address, username: typed.username, password: typed.password });
    } catch (ex) {
      row.className = 'bad';
      text.textContent = `${address}: ${ex.message}`;
      return false;
    }
    if (said.named) return add(said.named, row, typed, false);
    row.className = 'ask';
    const count = said.guests.length;
    text.textContent = count
      ? `${address}: ${count} virtual machine${count === 1 ? '' : 's'} the token may see. Tick the ones to put on the wall:`
      : `${address}: the token may see no virtual machine there. It needs VM.Audit on them (on their pool, say).`;
    const picks = said.guests.map(guest => {
      // (A VM made under the number of a guest that was deleted is not that guest's tile: said so, and its box stays off while
      // that tile has the number.)
      const box = h('input', { type: 'checkbox', disabled: Boolean(guest.known_as || guest.new_under) });
      const how = guest.known_as ? `on the wall as ${guest.known_as}`
        : guest.new_under ? `a new VM under the number of ${guest.new_under}, whose guest it is not: remove that tile to add this one`
          : `${guest.node}${guest.status ? ` · ${guest.status}` : ''}`;
      return { guest, box, row: check(box, `${guest.vmid} · ${guest.name}`, how) };
    });
    const added = h('ul', { class: 'results' });
    const go = h('button', { type: 'button', class: 'primary' }, 'Add the ticked ones');
    go.addEventListener('click', () => busy(go, async () => {
      for (const pick of picks) {
        if (!pick.box.checked || pick.box.disabled) continue;
        const one = h('li', {}, h('span', {}));
        added.append(one);
        if (await add(pick.guest.url, one, typed, false)) {
          pick.box.checked = false;
          pick.box.disabled = true;
        }
      }
    }));
    row.append(h('div', { class: 'pick-guests' },
      count > 0 && h('div', { class: 'picklist' }, picks.map(pick => pick.row)),
      said.containers > 0 && h('p', { class: 'muted' }, `${said.containers} container${said.containers === 1 ? ' is' : 's are'} not listed: the wall shows virtual machines only.`),
      count > 0 && h('div', { class: 'actions left' }, go),
      added));
    return true;
  }

  return h('form', {
    onsubmit: event => {
      event.preventDefault();
      const list = [...new Set(addresses.value.split(/[\s,;]+/).filter(Boolean))];
      const typed = typedNow();
      const given = list.length === 1 && code.value ? code.value : undefined;
      code.value = '';
      busy(submit, async () => {
        const failed = [];
        for (const url of list) {
          // What an earlier try said of this address goes: only this try's answer is true now.
          for (const earlier of results.querySelectorAll('li')) if (earlier.dataset.url === url) earlier.remove();
          const row = h('li', {}, h('span', {}));
          row.dataset.url = url;
          results.append(row);
          row.scrollIntoView({ block: 'nearest' });
          if (!(await (typed.kind === 'proxmox' ? fromProxmox(url, row, typed) : add(url, row, typed, false, false, given)))) failed.push(url);
          row.scrollIntoView({ block: 'nearest' });  // (it may say more by now, and have buttons)
        }
        addresses.value = failed.join('\n');
        addresses.required = failed.length > 0;
      });
    },
  },
    field('What to add', what),
    field('Addresses', addresses, addressHint),
    h('div', { class: 'field' }, h('div', { class: 'actions left' }, find)),
    h('div', { class: 'row' },
      field('User name', username, 'A JetKVM and a VNC server have none; it is ignored there. For Proxmox: the API token\'s ID, and its secret as the password.'),
      passwordBox),
    check(asksForCode, ASKS_FOR_CODE, ASKS_FOR_CODE_HINT),
    field('Two-factor code', code, 'Six digits from the authenticator app. Used once, and not kept.'),
    field('Group', groupName, 'Optional: a rack, a room, a customer. The wall can show one group at a time.'),
    h('p', { class: 'muted' },
      'Each one is contacted to check the login. Its certificate is remembered, so qKVM will refuse to send the password to anything else at that address.'),
    finish ? [results, h('div', { class: 'actions foot' }, finish, submit)] : [h('div', { class: 'actions' }, submit), results],
  );
}

// What the search was last told to look through, for as long as this page is open. It is saved nowhere: a list kept for the
// wall would be one press for every admin to search a network somebody typed once.
const findChoice = { ticked: new Map(), typed: '' };
const FIND_AT_ONCE = 64;  // addresses asked at the same time (discover.AT_ONCE)
const FIND_SILENT = 4.2;  // seconds one of them that answers nothing takes
const FIND_TYPING = 200;  // ms after the last key until the wall is asked what a typed network is
const FIND_END_TRIES = 40;  // times a stop is said again, four a second, while the search it is for is on its way
const FIND_LOOK_EVERY = 1000;  // ms between two looks at how far it has come
// No answer that is the wall's own word on the search: whoever stands between (a proxy) gave the request up, or the line was cut.
const FIND_CUT_OFF = ex => ['timeout', 'network', 'invalid_response'].includes(ex.code) || (ex.code === 'error' && ex.status >= 502);

const inWords = words => (words.length > 1 ? `${words.slice(0, -1).join(', ')} and ${words.at(-1)}` : words[0] || '');

// "Find KVMs on my network": which networks there are, before anybody is asked; how far the search has come; what it found.
// One box of one size: its first line says what is searched as it is ticked now, with Stop and Search at its right; under it
// the one part that scrolls (the networks, then what was found), the field for a network that is not among them, a line for
// what is said, and at its foot the way back to the networks and the button that takes what was found over.
function findDialog({ use, relocate }) {
  openDialog('Find KVMs', body => {
    const dialog = body.closest('dialog');
    const what = h('p', { class: 'find-what', role: 'status' });
    const stop = h('button', { type: 'button', disabled: true }, 'Stop');
    const search = h('button', { type: 'button', class: 'primary', disabled: true }, icon('search'), 'Search');
    const list = h('div', { class: 'find-list' }, h('p', { class: 'loading' }, h('span', { class: 'spinner' }), 'Looking which networks there are...'));
    const said = h('p', { class: 'media-said', role: 'status' });
    const back = h('button', { type: 'button', class: 'left', disabled: true }, 'Networks');
    const take = h('button', { type: 'button', class: 'primary', disabled: true }, 'Put the ticked ones in the list');
    const typed = h('input', { type: 'text', value: findChoice.typed, spellcheck: false, autocomplete: 'off', placeholder: '10.0.5.0/24' });
    const boxes = [];  // [its checkbox, 'networks' or 'tailnets', the word the wall has for it, its name]
    let may = false;  // (as far as the wall has said)
    let reckoned = 0;  // how often it was asked: only its last answer counts
    let picks = [];
    let running = false;
    let started = false;  // (by this box, and not only followed by it)
    let theirs = null;  // the search of another admin's that stands in the way, where one does: Stop ends that one

    const tell = (text, bad = false, working = false) => {
      said.textContent = text || '';
      said.classList.toggle('error', Boolean(text) && bad);
      said.classList.toggle('working', working);
    };
    const written = () => typed.value.split(/[\s,;]+/).filter(Boolean);

    const ticked = part => boxes.filter(([box, is]) => is === part && box.checked);
    const chosen = () => ({ networks: [...ticked('networks').map(([, , word]) => word), ...written()], tailnets: ticked('tailnets').map(([, , word]) => word) });
    const fit = () => {
      search.disabled = running || !may;
      stop.disabled = !running && !theirs;
      for (const [box] of boxes) box.disabled = running;
      typed.disabled = running;
    };
    const say = (words, can) => {
      what.textContent = what.title = words;
      may = can;
      fit();
    };

    // What would be searched as it is ticked now, in words, and whether it may be: the wall's to say, and so is the number of its
    // addresses. (Until it has said so the button can be pressed: the wall refuses a search by the same words.)
    const reckon = async (wait = 0) => {
      const turn = ++reckoned;
      findChoice.typed = typed.value;
      const { networks, tailnets } = chosen();
      const machines = inWords(ticked('tailnets').map(([, , , name]) => name));
      if (!networks.length) {
        say(tailnets.length ? `Asks the machines of ${machines}.` : 'Nothing is ticked. Tick a network, or type one.', tailnets.length > 0);
        return;
      }
      may = true;
      fit();
      if (wait) await sleep(wait);
      if (turn !== reckoned || !dialog.open) return;
      let there = null;
      let no = null;
      try {
        there = await api('POST', 'api/v1/discover/count', { networks });
      } catch (ex) {
        no = ex;
      }
      if (turn !== reckoned || !dialog.open) return;
      if (no) {
        say(`${no.message}.`, no.code !== 'invalid');
        return;
      }
      const count = there.addresses;
      const seconds = Math.ceil(count / FIND_AT_ONCE) * FIND_SILENT;
      say(`Asks the ${count.toLocaleString('en')} ${count === 1 ? 'address' : 'addresses'} of ${inWords(there.networks)}${machines ? `, and the machines of ${machines}` : ''}. ${
        seconds < 25 ? 'This takes some seconds.' : seconds < 45 ? 'This can take about half a minute.' : 'This can take about a minute.'}`, true);
    };

    const choose = h('div', {});
    const another = h('form', { onsubmit: event => { event.preventDefault(); if (!search.disabled) search.click(); } },
      field('Another network', typed, 'With its size: 10.0.5.0/24 is 254 addresses. Private networks only; several with a space between them.'));
    const line = (part, word, on, label, hint) => {
      const box = h('input', { type: 'checkbox', checked: findChoice.ticked.has(word) ? findChoice.ticked.get(word) : on });
      box.addEventListener('change', () => { findChoice.ticked.set(word, box.checked); reckon(); });
      boxes.push([box, part, word, label]);
      return check(box, label, hint);
    };
    const showNetworks = () => {
      list.replaceChildren(choose);
      back.disabled = true;
      take.disabled = true;
    };
    const offer = there => {
      boxes.length = 0;
      choose.replaceChildren(...[
        there.left_out && h('p', { class: 'muted' }, there.left_out),
        h('div', { class: 'lines' },
          there.networks.map(one => line('networks', one.network, one.main, one.network, [
            one.name, one.main && 'the main network of the computer qKVM runs on', one.virtual && (one.about ? `virtual (${one.about})` : 'virtual'),
            one.part_of && `the part of ${one.part_of} around ${one.address}`, one.guessed && `the 254 addresses around ${one.address}, as its size is not known`,
          ].filter(Boolean).join(', '))),
          there.tailnets.map(one => line('tailnets', one.id, true, one.name, 'its machines that are online, whatever network they are on')),
          !there.networks.length && !there.tailnets.length && h('p', { class: 'nothing' }, 'No network of the computer qKVM runs on is known. Type one.')),
        there.container && h('p', { class: 'muted' },
          'qKVM runs in a container, and the networks above are the container\'s, which are usually not yours. Type yours if the container reaches it, ',
          'or start the container on the network of its host (--network host, on Linux).'),
      ].filter(Boolean));
      showNetworks();
      reckon();
    };

    const show = result => {
      const fresh = result.found.filter(entry => !entry.known);
      // On the wall, and not where the wall has it any more: found by its certificate at another address.
      const moved = result.found.filter(entry => entry.moved_from).map(entry => {
        const row = h('li', {}, h('span', {},
          `${entry.known_as} is on the wall at ${entry.moved_from}, where it no longer answers. It answers at ${entry.address}.`));
        row.append(h('button', { type: 'button', onclick: () => relocate(entry, row) }, 'Use this address'));
        return row;
      });
      picks = fresh.map(entry => {
        const box = h('input', { type: 'checkbox', checked: true });
        const row = check(box, entry.name ? `${entry.address} · ${entry.name}` : entry.address, KINDS[entry.kind]);
        // One KVM that answered at two addresses (on the network, and over the VPN) is one line, with a
        // choice of which address the wall is to use for it. The nearer one comes first.
        const others = entry.also || [];
        const where = others.length > 0 && h('select', { 'aria-label': `Address to use for ${entry.address}` },
          [entry, ...others].map(one => h('option', { value: one.url }, one.address)));
        return { entry, box, where, row: where ? h('div', { class: 'pick-twice' }, row, h('span', { class: 'muted' }, 'use'), where) : row };
      });
      const already = result.found.length - fresh.length - moved.length;
      tell([
        `Asked ${result.scanned.toLocaleString('en')} ${result.scanned === 1 ? 'address' : 'addresses'} on ${inWords(result.networks) || 'no network'}.`,
        fresh.length ? `${fresh.length} KVM${fresh.length === 1 ? '' : 's'} not on the wall yet.` : 'No KVM was found that is not on the wall already.',
        already && `${already} already on the wall.`,
      ].filter(Boolean).join(' '));
      list.replaceChildren(...[
        fresh.length > 0 && h('div', { class: 'lines' }, picks.map(pick => pick.row)),
        moved.length > 0 && h('ul', { class: 'results' }, moved),
        picks.some(pick => pick.where) && h('p', { class: 'muted' }, 'A KVM that answered at two addresses, on your network and on Tailscale or NetBird, is listed once. Choose which address the wall uses for it.'),
        // A tailnet that is there and could not be asked (its local API said no, its management API took no token): why.
        (result.notes || []).map(note => h('p', { class: 'muted' }, note)),
        !result.found.length && !result.notes?.length && h('p', { class: 'nothing' }, 'Nothing found. A KVM on another network is found once that network is ticked or typed.'),
      ].flat().filter(Boolean));
      list.scrollTop = 0;
      back.disabled = false;
      take.disabled = !picks.length;
    };

    // How far the search `id` has come, looked at until it is over: its answer, where that is to be had this way alone.
    const follow = async (over, id) => {
      let missed = 0;
      while (dialog.open && !over()) {
        await sleep(FIND_LOOK_EVERY);
        if (!dialog.open || over()) break;
        let now;
        try {
          now = (await api('GET', 'api/v1/discover')).search;
          missed = 0;
        } catch (ex) {
          if (++missed > 5 || ex.status === 401 || ex.status === 403) throw ex;
          continue;
        }
        if (over()) break;
        if (now?.mine && !now.running && id.of === now.id) return now.result;  // (and not that of the one before it)
        if (!now?.mine || !now.running) {
          if (!id.lost) continue;  // (its answer is on its way by the request that waits for it)
          throw id.of ? new ApiError('The search ended, and its answer did not come. Search again.', 'error', 0) : id.lost;  // (it never began)
        }
        id.of = now.id;
        tell(now.of ? `Asking ${now.network || 'the first of them'}: ${now.asked.toLocaleString('en')} of ${now.of.toLocaleString('en')} addresses done.` : 'Asking which machines there are...', false, true);
      }
      return null;
    };

    const inTheWay = search => {
      theirs = search;
      tell(`${search.by} is looking for KVMs just now. One search runs at a time: Stop ends that one.`);
      fit();
    };

    const run = async (choice, id) => {
      running = true;
      theirs = null;
      started = Boolean(choice);
      fit();
      back.disabled = true;
      take.disabled = true;
      if (choose.isConnected === false) showNetworks();
      tell('Asking...', false, true);
      let over = false;
      try {
        let result = null;
        if (choice) {
          id = { of: null, lost: false };
          const asked = api('POST', 'api/v1/discover', choice, FIND_PATIENCE);
          asked.catch(() => {});
          follow(() => over || id.lost, id).catch(() => {});
          try {
            result = await asked;
          } catch (ex) {
            if (!FIND_CUT_OFF(ex)) throw ex;
            id.lost = ex;  // it goes on without the request that asked for it: looked after until it is over
          }
        }
        result = result || await follow(() => false, id);
        if (result && dialog.open) show(result);
      } catch (ex) {
        const other = ex.code === 'busy' && await api('GET', 'api/v1/discover').then(there => there.search, () => null);
        if (other?.running && !other.mine) inTheWay(other);
        else tell(ex.message, true);
      } finally {
        over = true;
        running = false;
        said.classList.remove('working');
        fit();
      }
    };

    // The search this box asked for is to end. Where the wall knows of none, this may have overtaken the request that asks for
    // the search: said again while that one is on its way.
    const end = async () => {
      for (let tries = 1; running; tries++) {
        try {
          await api('DELETE', 'api/v1/discover');
          return;
        } catch (ex) {
          if (ex.code !== 'not_found' || tries === FIND_END_TRIES) throw ex;
        }
        await sleep(250);
      }
    };

    search.addEventListener('click', () => { run(chosen()); });
    stop.addEventListener('click', () => {
      stop.disabled = true;
      if (theirs) {
        const { id, by } = theirs;
        theirs = null;
        api('DELETE', `api/v1/discover?of=${encodeURIComponent(id)}`)
          .then(() => tell(`The search of ${by} is stopped.`), ex => tell(ex.code === 'not_found' ? `The search of ${by} is over.` : ex.message, ex.code !== 'not_found'));
        return;
      }
      tell('Stopping...', false, true);
      end().catch(fit);
    });
    back.addEventListener('click', () => { showNetworks(); tell(''); });
    typed.addEventListener('input', () => { reckon(FIND_TYPING); });
    take.addEventListener('click', () => {
      const urls = picks.filter(pick => pick.box.checked).map(pick => (pick.where ? pick.where.value : pick.entry.url));
      dialog.close();
      use(urls);
    });
    // Closed while it looks: nobody is there for what it finds, and the next search has to wait for it. One that is only followed
    // here may have its own box open elsewhere: the wall ends it when no page asks for it any more.
    dialog.addEventListener('close', () => { if (running && started) end().catch(() => {}); });

    body.append(
      h('div', { class: 'find-head' }, what, h('div', { class: 'section-does' }, stop, search)),
      list, another, said,
      h('div', { class: 'actions' }, back, take));
    api('GET', 'api/v1/discover').then(there => {
      offer(there);
      // One this account asked for is under way: its page was loaded anew. It is taken up again.
      if (there.search?.mine && there.search.running) run(null, { of: there.search.id, lost: true });
      else if (there.search?.running) inTheWay(there.search);
      else search.focus();
    }).catch(ex => {
      list.replaceChildren();
      tell(ex.message, true);
    });
  }, { size: 'finder' });
}

function addDevicesDialog() {
  openDialog('Add KVMs', body => body.append(addDevicesForm(reloadWall)));
}

const KINDS = WORDS.kinds;  // what each kind of device is called, by the word a tile carries (words.json)
const NO_USER_NAME = ['jetkvm', 'vnc'];  // kinds that sign in with a password alone, or with nothing
// Whether a device shows a certificate that qKVM checks: over https://, and a VNC server over vncs:// (TLS from the first byte).
const showsCertificate = device => /^(https|vncs):/.test(device.url);

// A text box for a KVM's group that suggests the groups already in use.
function groupInput(value) {
  const input = h('input', { type: 'text', value, maxLength: 40, autocomplete: 'off', placeholder: 'None' });
  const names = h('datalist', { id: `groups-${Math.random().toString(36).slice(2, 8)}` },
    groupNames().map(name => h('option', { value: name })));
  input.setAttribute('list', names.id);
  queueMicrotask(() => input.after(names));  // next to the box, once the box has been put into its form
  return input;
}

function editDeviceDialog(device, onDone) {
  openDialog(`Edit ${device.name}`, (body, close) => {
    const name = h('input', { type: 'text', value: device.name, maxLength: 80, required: true });
    const url = h('input', { type: 'text', value: device.url, required: true, spellcheck: false });
    const username = h('input', { type: 'text', value: device.username, autocomplete: 'off', required: true });
    const token = device.kind === 'proxmox';  // (signed in to with an API token: its ID and its secret)
    const { el: passwordBox, input: password } = passwordField(token ? 'API token secret' : 'Password', {
      autocomplete: 'new-password', placeholder: device.has_password ? 'Unchanged' : 'Not saved yet',
    }, 'Leave empty to keep the saved one.');
    const openUrl = h('input', { type: 'text', value: device.custom_open_url, spellcheck: false, placeholder: token ? device.open_url : `${device.url}/` });
    const groupName = groupInput(device.group || '');
    const tls = h('select', {},
      h('option', { value: 'pinned' }, 'Remember the certificate (recommended)'),
      h('option', { value: 'system' }, 'Require a certificate from a trusted authority'),
      h('option', { value: 'insecure' }, 'Do not check (unsafe)'));
    tls.value = device.tls;
    const tell = h('input', { type: 'checkbox', checked: device.alerts !== false });
    // How hard a Fingerbot paired with the KVM presses: offered where the KVM said it has one (or one was set before).
    const tile = tiles.get(device.id);
    const hasBot = device.kind === 'kvmd' && ((tile && canDo(tile, 'fingerbot')) || device.fingerbot_strength === 'light');
    const strength = h('select', {},
      h('option', { value: 'firm' }, 'Press firmly'),
      h('option', { value: 'light' }, 'Press lightly'));
    strength.value = device.fingerbot_strength || 'firm';
    // Its screen watched, told through the alerts (minutes; empty is off): where its tile shows a screen.
    const watchable = device.picture !== false;
    const minutesBox = value => h('input', {
      type: 'number', min: 0, max: 1440, step: 1, inputmode: 'numeric', value: value || '', placeholder: 'Off', class: 'minutes',
    });
    const dark = minutesBox(device.no_signal_minutes);
    const same = minutesBox(device.unchanged_minutes);
    const minutesOf = box => (box.value.trim() === '' ? 0 : Number(box.value));
    // Whether its own login asks for a two-factor code: a KVM's with the kvmd interface.
    const isKvm = device.kind === 'kvmd';
    const asksForCode = h('input', { type: 'checkbox', checked: device.two_factor === true });
    const code = kvmCodeInput();
    code.disabled = !asksForCode.checked;
    asksForCode.addEventListener('change', () => {
      code.disabled = !asksForCode.checked;
      code.value = '';
    });
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, 'Save');
    const saveAnyway = h('button', { type: 'button', hidden: true }, 'Save without checking');
    // A KVM whose plain address sends everybody on to HTTPS at the same host: that address offered, put in the box when it is
    // taken, and saved only as any other address is (its password typed, as nothing knows it there by itself).
    const useInstead = h('button', { type: 'button', hidden: true });

    const send = async force => {
      error.hidden = true;
      saveAnyway.hidden = true;  // offered again only for what is refused now
      useInstead.hidden = true;
      const typed = isKvm && code.value ? code.value : undefined;
      code.value = '';  // (good for one try)
      let saved;
      try {
        saved = await api('PUT', `api/v1/devices/${device.id}`, {
          name: name.value, url: url.value, username: username.value, password: password.value,
          open_url: openUrl.value, tls: tls.value, group: groupName.value, alerts: tell.checked, force,
          fingerbot_strength: hasBot ? strength.value : undefined,
          no_signal_minutes: watchable ? minutesOf(dark) : undefined,
          unchanged_minutes: watchable ? minutesOf(same) : undefined,
          two_factor: isKvm ? asksForCode.checked : undefined, code: typed,
        });
      } catch (ex) {
        error.textContent = ex.message;
        error.hidden = false;
        // Also where it is there and signs nobody in just now, or says it answers on HTTPS (its plain address sends everybody
        // there), as long as nothing about how it is signed in to was changed: a tile in that state can still be given another
        // name or group. (The wall saves such a KVM unchecked only so: the independent review of 0.3.2, L1.)
        const asItWas = url.value.trim() === device.url && username.value === device.username && !password.value;
        // One that needs a two-factor code can be saved without (a password typed is then tried with the next code).
        const later = WANTS_A_CODE.includes(ex.code) && (asItWas || password.value !== '');
        saveAnyway.hidden = !(CANNOT_BE_REACHED.includes(ex.code) || (['no_sign_in', 'https_only'].includes(ex.code) && asItWas) || later);
        if (WANTS_A_CODE.includes(ex.code) && !code.disabled) code.focus();
        const instead = ex.code === 'https_only' && ex.data?.use;
        if (instead) {
          useInstead.textContent = `Use ${instead}`;
          useInstead.dataset.use = instead;
          useInstead.hidden = false;
        }
        return;
      }
      close();
      // (`note`: what the wall has to say of it, for one that a code typed with it did not sign qKVM in.)
      toast(saved.note ? `${name.value} saved. ${saved.note}` : `${name.value} saved`, saved.note ? 'info' : 'ok');
      onDone();
    };
    saveAnyway.addEventListener('click', () => busy(saveAnyway, () => send(true)));
    useInstead.addEventListener('click', () => {
      url.value = useInstead.dataset.use;
      useInstead.hidden = true;
      error.hidden = true;
      password.focus();
    });
    // It is offered for what was refused, as it was sent. Left on show, it saved unchecked whatever was
    // typed after: another address and a password for it, which then went there every five minutes.
    for (const box of [url, username, password, tls, asksForCode]) box.addEventListener('input', () => { saveAnyway.hidden = true; });
    url.addEventListener('input', () => { useInstead.hidden = true; });  // (offered for the address it was refused at)

    body.append(h('form', { onsubmit: event => { event.preventDefault(); busy(save, () => send(false)); } },
      field('Name', name),
      field('Address', url, `Type: ${KINDS[device.kind] || device.kind}`),
      h('div', { class: 'row' },
        !NO_USER_NAME.includes(device.kind) && field(token ? 'API token ID' : 'User name', username),
        passwordBox),
      isKvm && check(asksForCode, ASKS_FOR_CODE, ASKS_FOR_CODE_HINT),
      isKvm && field('Two-factor code', code,
        'Six digits from the authenticator app, needed only where qKVM has to sign in again. Used once, and not kept.'),
      field('Group', groupName, 'Optional: a rack, a room, a customer. The wall can show one group at a time.'),
      field('Console link', openUrl,
        'Where "Open console" goes. Set it if you view the wall from somewhere the address above is not reachable.'),
      showsCertificate(device) && field('Certificate', tls,
        device.fingerprint ? `Remembered SHA-256: ${device.fingerprint}` : 'No certificate remembered yet.'),
      check(tell, 'Send alerts about this one', 'Off for a machine that is switched on and off all day, or sleeps: its changes are nobody\'s news.'),
      watchable && h('div', { class: 'row' },
        field('No signal for', dark, 'Minutes. Told once the computer has shown nothing that long, with its last picture.'),
        field('Screen unchanged for', same, 'Minutes, while its tile is on a screen somewhere. Not the same as hung: an idle screen does not change either.')),
      hasBot && field('Fingerbot', strength,
        'How hard the Fingerbot paired with this KVM presses the power button. A light press may not move a stiff button.'),
      error,
      h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'danger left', onclick: () => removeDevice(device, () => { close(); onDone(); }) }, 'Remove'),
        showsCertificate(device) && h('button', { type: 'button', onclick: () => certificateDialog(device, () => { close(); onDone(); }) }, 'Review certificate'),
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        saveAnyway,
        useInstead,
        save),
    ));
  });
}

// Two tiles that are one device, reached by two addresses. Whoever looks after the wall says what is to be.
function twinsDialog(device) {
  openDialog('On the wall twice', (body, close) => {
    const all = [device, ...device.same_as.map(twin => tiles.get(twin.id)?.device).filter(Boolean)];
    const done = () => { close(); reloadWall(); };
    const keep = h('button', { type: 'button', class: 'admin-only' }, all.length > 2 ? 'Keep them all' : 'Keep both');
    keep.addEventListener('click', () => busy(keep, async () => {
      try {
        // Said of each of them but the first: the first then has no twin left either.
        for (const one of all.slice(1)) {
          await api('PUT', `api/v1/devices/${one.id}`, {
            name: one.name, url: one.url, username: one.username, open_url: one.custom_open_url, group: one.group,
            keep_both: true, force: true,
          });
        }
      } catch (ex) {
        toast(ex.message, 'error');
        return;
      }
      done();
    }));
    body.append(h('div', {},
      h('p', {}, 'These tiles are one and the same device, reached by different addresses. Each fetches its pictures separately, so the device does the work twice.'),
      h('table', { class: 'rows' }, h('tbody', {}, all.map(one => h('tr', {},
        h('td', { class: 'wrap' }, one.name),
        h('td', { class: 'wrap' }, one.host),
        h('td', {}, h('button', { type: 'button', class: 'danger admin-only', onclick: () => removeDevice(one, done) }, 'Remove')))))),
      h('p', { class: 'muted' }, can('admin')
        ? 'Remove the one you do not need. Or keep both, if you want the device on the wall under each address: it is then not brought up again.'
        : 'An admin can remove one of them, or decide to keep both.'),
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Decide later'), keep)));
  });
}

async function removeDevice(device, onDone) {
  const sure = await confirmBox({
    title: `Remove ${device.name}?`,
    message: 'The KVM disappears from the wall and its saved password is erased. The KVM itself is not touched.',
    action: 'Remove',
  });
  if (!sure) return;
  try {
    await api('DELETE', `api/v1/devices/${device.id}`);
  } catch (ex) {
    toast(ex.message, 'error');
    return;
  }
  toast(`${device.name} removed`, 'ok');
  onDone();
}

// Takes the KVMs ticked in select mode off the wall: in one request, every one of them or none. Asked first, with each
// one named and what goes with them said; several want the same tick as what can cost somebody their work (confirmRun).
// The question then shows how it went, the wall is fetched again, and select mode is left once they are gone.
let removing = false;  // a removal is on its way: no second one until it is answered (its question may have been closed meanwhile)

function removeSelected(ids) {
  const targets = ids.map(id => tiles.get(id)).filter(Boolean);
  if (!targets.length || removing) return;
  const many = targets.length > 1;
  const what = many ? `${targets.length} KVMs` : targets[0].device.name;
  const dialog = openDialog(`Remove ${what}?`, (body, close) => {
    const agree = h('input', { type: 'checkbox' });
    const go = h('button', { type: 'button', class: 'danger fill', disabled: many }, many ? `Remove ${targets.length} KVMs` : 'Remove');
    agree.addEventListener('change', () => { go.disabled = !agree.checked; });
    const cancel = h('button', { type: 'button', onclick: close }, 'Cancel');
    const done = h('button', { type: 'button', class: 'primary', hidden: true, onclick: close }, 'Close');
    const summary = h('p', { role: 'status' }, many ? `These ${targets.length} KVMs are taken off the wall:` : 'This KVM is taken off the wall:');
    const asked = [
      h('ul', { class: 'targets' }, targets.map(tile =>
        markState(h('li', {},
          h('span', { class: 'dot' }), tile.device.name, h('span', { class: 'muted' }, tile.device.host),
          h('span', { class: 'muted' }, stateLabel(tile.state, tile.status, tile.view) || tile.state)), tile.state, tile.status, tile.view))),
      h('div', { class: 'note warn' }, many
        ? 'Their saved passwords and their history go with them, for good: this cannot be undone. The machines themselves are not touched.'
        : 'Its saved password and its history go with it, for good: this cannot be undone. The machine itself is not touched.'),
      h('p', { class: 'muted' }, 'To keep a copy, export the wall first: Settings > Export and import.'),
      many && check(agree, `Yes, remove all ${targets.length} machines`),
    ].filter(Boolean);
    const rows = new Map(targets.map(tile => [tile.device.id,
      h('li', {}, h('span', { class: 'spinner' }), h('strong', {}, tile.device.name), h('span', { class: 'muted' }, 'Removing...'))]));
    const progress = h('ul', { class: 'progress', hidden: true }, [...rows.values()]);
    const mark = (id, kind, text) => {
      const row = rows.get(id);
      row.className = kind;
      row.firstChild.replaceWith(icon(ROW_ICONS[kind]));
      row.lastChild.textContent = text;
    };
    body.append(h('div', {}, summary, ...asked, progress, h('div', { class: 'actions' }, cancel, go, done)));

    go.addEventListener('click', () => busy(go, async () => {
      // What is sent cannot be called back: from here on the question is what happened.
      for (const part of [...asked, cancel]) part.hidden = true;
      dialog.querySelector('.dialog-head h2').textContent = `Remove ${what}`;  // (asked no more)
      progress.hidden = false;
      summary.textContent = `Removing ${what}...`;
      let told;
      let ok = false;
      removing = true;
      renderSelection();
      try {
        await api('POST', 'api/v1/devices/remove', { ids: targets.map(tile => tile.device.id) });
        for (const tile of targets) mark(tile.device.id, 'ok', 'Removed');
        told = `${many ? `${targets.length} KVMs` : what} removed.`;
        ok = true;
        setSelecting(false);  // what was ticked is gone
      } catch (ex) {
        const gone = new Set(ex.code === 'not_found' && Array.isArray(ex.data?.unknown) ? ex.data.unknown : []);
        if (unanswered(ex)) {
          for (const tile of targets) mark(tile.device.id, 'unknown', 'No answer');
          told = `No full answer came from qKVM, so whether ${many ? 'they were' : 'it was'} removed is not known: the wall shows what is there now.`;
        } else if (gone.size) {
          // Taken off by somebody else meanwhile: what is left of the selection is looked at again before anything goes.
          for (const tile of targets) mark(tile.device.id, gone.has(tile.device.id) ? 'bad' : 'skipped', gone.has(tile.device.id) ? 'No longer on the wall' : 'Not removed');
          const names = targets.filter(tile => gone.has(tile.device.id)).map(tile => tile.device.name);
          told = `${names.join(', ')} ${names.length === 1 ? 'is' : 'are'} no longer on the wall, so nothing was removed. Look at the selection again.`;
        } else {
          for (const tile of targets) mark(tile.device.id, 'bad', 'Not removed');
          told = ex.message;
        }
      } finally {
        removing = false;
        renderSelection();
      }
      summary.textContent = told;
      go.hidden = true;
      done.hidden = false;
      done.focus();
      if (!dialog.open) toast(told, ok ? 'ok' : 'error');  // closed while it was under way: said where it can still be seen
      reloadWall();
    }));
  });
}

// `device`: the tile's machine as the menu or editor it comes from had it; its certificate and Trust are for that one only (409
// `machine_changed` where an edit has put another under the tile since: the second fresh review of the HA round, L2).
async function certificateDialog(device, onDone) {
  let cert;
  const run = wallRun;
  try {
    cert = await api('GET', `api/v1/devices/${device.id}/certificate?target=${encodeURIComponent(device.target)}`);
  } catch (ex) {
    toast(`${device.name}: ${ex.message}`, 'error');
    lookAgainAfter(ex);
    return;
  }
  if (run !== wallRun || toSignIn) return;  // (no box over the sign-in page: as for the Actions menu)
  openDialog(`${device.name} certificate`, (body, close) => {
    const same = cert.saved && cert.saved === cert.presented;
    const trust = h('button', { type: 'button', class: 'danger' }, 'Trust this certificate');
    trust.addEventListener('click', () => busy(trust, async () => {
      try {
        await api('POST', `api/v1/devices/${device.id}/trust`, { fingerprint: cert.presented, target: device.target });
      } catch (ex) {
        toast(ex.message, 'error');
        lookAgainAfter(ex);
        if (ex.code === 'machine_changed') close();  // (the box is of a machine the tile is not at any more)
        return;
      }
      close();
      toast(`${device.name}: certificate trusted`, 'ok');
      onDone();
    }));
    body.append(
      h('p', {}, 'Remembered by qKVM:', h('code', { class: 'fingerprint' }, cert.saved || 'none yet')),
      h('p', {}, 'Presented by the device right now:', h('code', { class: 'fingerprint' }, cert.presented)),
      same
        ? h('div', { class: 'note' }, 'They match. qKVM is talking to the same KVM as before.')
        : h('div', { class: 'note bad' },
          'A KVM gets a new certificate after a factory reset or some firmware updates. ',
          'If neither happened, something else may be answering at this address: do not trust it.'),
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, same ? 'Close' : 'Cancel'),
        !same && trust),
    );
  });
}

// --- actions ------------------------------------------------------------------------------------
// One catalogue of things to do, used the same way for a single KVM and for a selection of them.
// A spec says what to send and how to talk about it:
//   { title, body, done, confirm?, danger?, tick?, warning?, question?, detail? }
// (tick: on several machines at once it asks for a tick as well, as everything marked danger does.)

const MODIFIERS = [['ControlLeft', 'Ctrl'], ['AltLeft', 'Alt'], ['ShiftLeft', 'Shift'], ['MetaLeft', 'Win']];
const KEY_LABELS = {
  ControlLeft: 'Ctrl', ControlRight: 'Ctrl', AltLeft: 'Alt', AltRight: 'AltGr', ShiftLeft: 'Shift', ShiftRight: 'Shift',
  MetaLeft: 'Win', MetaRight: 'Win', Escape: 'Esc', Delete: 'Del', Insert: 'Ins', PageUp: 'PgUp', PageDown: 'PgDn',
  ArrowUp: '↑', ArrowDown: '↓', ArrowLeft: '←', ArrowRight: '→', PrintScreen: 'PrtSc',
};
// The keys offered in the picker, as [code, label].
const KEY_CHOICES = [
  ...'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('').map(letter => [`Key${letter}`, letter]),
  ...'0123456789'.split('').map(digit => [`Digit${digit}`, digit]),
  ...Array.from({ length: 12 }, (_, i) => [`F${i + 1}`, `F${i + 1}`]),
  ...['Enter', 'Escape', 'Tab', 'Space', 'Backspace', 'Delete', 'Insert', 'Home', 'End', 'PageUp', 'PageDown',
    'ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'PrintScreen'].map(code => [code, KEY_LABELS[code] || code]),
];
// Shortcuts worth one click. `confirm` asks first even for a single machine.
const QUICK_KEYS = [
  { icon: 'sun', label: 'Wake screen', keys: 'ShiftLeft' },
  { icon: 'command', label: 'Ctrl+Alt+Del', keys: 'ControlLeft,AltLeft,Delete', confirm: true },
  { icon: 'lock', label: 'Lock screen', keys: 'MetaLeft,KeyL' },
  { icon: 'activity', label: 'Task Manager', keys: 'ControlLeft,ShiftLeft,Escape' },
  { icon: 'grid', label: 'Show desktop', keys: 'MetaLeft,KeyD' },
  { icon: 'enter', label: 'Enter', keys: 'Enter' },
  { icon: 'chevronLeft', label: 'Esc', keys: 'Escape' },
  { icon: 'x', label: 'Close window', keys: 'AltLeft,F4', confirm: true, danger: true },
];

let savedActions = [];  // the user's own actions, from Settings > Actions

// "ControlLeft,AltLeft,Delete" -> "Ctrl+Alt+Del"
function keysLabel(keys) {
  return keys.split(',').map(code => KEY_LABELS[code] || code.replace(/^(Key|Digit)/, '')).join('+');
}

async function loadSavedActions() {
  if (!can('operator')) return savedActions;
  try {
    savedActions = (await api('GET', 'api/v1/actions')).actions;
  } catch { /* keep the list we had */ }
  return savedActions;
}

function keySpec(label, keys, extra = {}) {
  return { title: label, body: { action: 'keys', keys }, done: `${keysLabel(keys)} sent`, ...extra };
}

function savedSpec(action) {
  return {
    title: action.name,
    // With what state of it was shown here: changed by somebody since, it is not run on the strength of an old button.
    body: { action: 'custom', custom_id: action.id, custom_changed: action.changed },
    done: `${action.name} sent`,
    danger: action.danger,
    // Typing text into the wrong window can do anything, so that always asks first.
    confirm: action.danger || action.kind === 'text',
    tick: action.kind === 'text',
  };
}

// Modifier toggles plus one more key. read() gives "ControlLeft,KeyC", or "" when nothing is chosen.
function keyPicker(initial = '') {
  const codes = initial ? initial.split(',') : [];
  const toggles = MODIFIERS.map(([code, label]) => {
    const input = h('input', { type: 'checkbox', checked: codes.includes(code) });
    return { code, input, el: h('label', { class: 'chip-toggle' }, input, h('span', {}, label)) };
  });
  const key = h('select', { 'aria-label': 'Key' },
    h('option', { value: '' }, 'No other key'),
    KEY_CHOICES.map(([code, label]) => h('option', { value: code }, label)));
  key.value = codes.find(code => !MODIFIERS.some(([modifier]) => modifier === code)) || '';
  const preview = h('kbd', {});
  const read = () => [...toggles.filter(toggle => toggle.input.checked).map(toggle => toggle.code), key.value]
    .filter(Boolean).join(',');
  const update = () => { preview.textContent = read() ? keysLabel(read()) : 'Nothing chosen'; };
  for (const toggle of toggles) toggle.input.addEventListener('change', update);
  key.addEventListener('change', update);
  update();
  return { el: h('div', { class: 'keypicker' }, toggles.map(toggle => toggle.el), key, preview), read };
}

// Asks before running `spec` on `targets`. What can lose somebody's work needs a tick as well when it goes
// to several machines: anything marked danger, a power button (a short press shuts a running system down),
// and typed text (which does whatever the window it lands in makes of it).
// `targets`: picks (picksOf), named as they were when the menu or editor was opened, each with its port for keys and text.
function confirmRun(targets, spec) {
  const many = targets.length > 1;
  const who = many ? `${targets.length} KVMs` : pickNamed(targets[0], spec);
  return new Promise(resolve => {
    let answer = false;
    const dialog = openDialog(spec.title, (body, close) => {
      const agree = h('input', { type: 'checkbox' });
      const pace = h('select', { 'aria-label': 'How fast' },
        h('option', { value: '' }, 'A few at a time'),
        h('option', { value: '0' }, 'One after the other'),
        h('option', { value: '10' }, 'One after the other, 10 seconds apart'),
        h('option', { value: '30' }, 'One after the other, 30 seconds apart'),
        h('option', { value: '120' }, 'One after the other, 2 minutes apart'));
      const run = h('button', {
        type: 'button',
        class: spec.danger ? 'danger fill' : 'primary',
        onclick: () => { answer = { gap: pace.value === '' ? undefined : Number(pace.value) }; close(); },
      }, many ? `Run on ${targets.length} KVMs` : spec.title);
      const needsTick = many && (spec.danger || spec.tick);
      run.disabled = needsTick;
      agree.addEventListener('change', () => { run.disabled = !agree.checked; });
      body.append(h('div', {},
        h('p', {}, spec.question ? spec.question(who) : `${spec.title} on ${who}?`),
        spec.detail && h('div', { class: 'note' }, h('code', {}, spec.detail)),
        spec.warning && h('div', { class: 'note warn' }, spec.warning),
        many && h('ul', { class: 'targets' }, targets.map(pick => {
          const tile = tiles.get(pick.id) || pick.tile;  // (how it is now; what it is, as it was picked)
          return markState(h('li', {},
            h('span', { class: 'dot' }), pick.name, h('span', { class: 'muted' }, pick.host),
            sendsKeys(spec) && pick.port && h('span', { class: 'muted' }, pick.port),
            unnamed(pick, spec) && h('span', { class: 'muted' }, 'computer on screen not known: not sent'),
            h('span', { class: 'muted' }, stateLabel(tile.state, tile.status, tile.view) || tile.state)), tile.state, tile.status, tile.view);
        })),
        needsTick && check(agree, `Yes, do this on all ${targets.length} machines`),
        many && h('label', { class: 'field' }, h('span', {}, 'In the order shown'), pace),
        h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), run)));
    });
    watchPicks(dialog, targets);
    dialog.addEventListener('close', () => resolve(answer));
  });
}

function afterAction(tile, spec) {
  if (tile.device.picture === false) lookAgainSoon();
  if (spec.body.action !== 'reboot') return;
  Object.assign(tile, { rebootUntil: Date.now() + 180000, wentDown: false });
  render(tile);
}

// What is being done to which machine at this moment: device id -> what it is called. One thing at a time
// per machine. The answer to a power button can take half a minute, and a second press while the first is
// still out does not do it again: it does the opposite.
const acting = new Map();

// What a device is saved in spite of: it could not be reached just now, which says nothing about what was typed.
const CANNOT_BE_REACHED = ['unreachable', 'timeout', 'dropped'];

// No answer is not a refusal: the request may have arrived, and been carried out. So is an answer broken on its way
// (`dropped`), a slip of the wall's own (`internal`), and an error that is no answer of the wall's at all (a 500 of the
// web server when qKVM was stopped while a power button was held; a proxy's 502): a power button pressed again is not a
// retry.
const unanswered = ex => ['timeout', 'network', 'dropped', 'internal'].includes(ex.code) || (ex.status >= 500 && ex.code === 'error');
const ROW_ICONS = { ok: 'check', bad: 'alert', unknown: 'info', skipped: 'x' };

// Refused because an edit put another machine under the tile since it was looked at (409 `machine_changed`: nothing was
// sent). The wall is fetched again, so that the tile shows what it is at now and the next question is asked of that one;
// nothing is sent again from here. Refused because another computer is on screen, or which one is not known (409
// `input_changed`): how each machine is, fetched again at once, also while the wall's own looks are paused.
function lookAgainAfter(ex) {
  if (ex?.code === 'machine_changed') refetchWall();  // (the one fetch at a time that a status or a picture of another machine shares)
  if (ex?.code === 'input_changed') lookNow().catch(() => {});
}

// Runs `spec` on every target, a few at a time, and shows how each one went.
// `gap`: undefined for a few at a time; else one after the other, that many seconds apart (machines that are
// switched on together draw their starting current together, and a storage server wants to be up first).
// `targets`: what the question named (picksOf), each sent with its machine and input however long it waits its turn; one an
// edit has put another machine under since (or another input on screen, or none known) is refused, and is not offered again
// from here.
function runBulk(targets, spec, gap) {
  // Ties this run's entries together in the activity log.
  const batch = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  let running = false;
  let stop = () => {};
  let shown = null;  // the dialog, once there is one to ask whether it is still open
  const dialog = openDialog(`${spec.title} · ${targets.length} KVMs`, (body, close) => {
    const rows = new Map(targets.map(pick => [pick,
      h('li', {}, h('span', { class: 'spinner' }), h('strong', {}, pickNamed(pick, spec)), h('span', { class: 'muted' }, 'Waiting...'))]));
    const summary = h('p', { role: 'status' }, 'Starting...');
    const retry = h('button', { type: 'button', hidden: true }, 'Retry failed');
    const halt = h('button', { type: 'button', class: 'danger' }, 'Stop');
    const done = h('button', { type: 'button', class: 'primary', hidden: true, onclick: close }, 'Close');
    body.append(summary, h('ul', { class: 'progress' }, [...rows.values()]), h('div', { class: 'actions' }, retry, halt, done));

    const mark = (tile, kind, text) => {
      const row = rows.get(tile);
      row.className = kind;
      row.firstChild.replaceWith(ROW_ICONS[kind] ? icon(ROW_ICONS[kind]) : h('span', { class: 'spinner' }));
      row.lastChild.textContent = text;
    };
    const run = async list => {
      for (const button of [retry, done]) button.hidden = true;
      Object.assign(halt, { hidden: false, disabled: false });
      for (const tile of list) mark(tile, '', 'Waiting...');
      const queue = [...list];
      const failed = [];
      const skipped = [];
      const moved = new Set();  // of `failed`: another machine is under the tile now, or another computer on screen, which this question did not name
      const refusals = new Set();  // ...and which of the two refusals came
      let ok = 0;
      let unknown = 0;
      running = true;
      let wake = () => {};  // ends the wait between two machines at once
      // What is on its way cannot be called back. What has not been sent yet is not sent.
      stop = () => {
        for (const tile of queue.splice(0)) {
          mark(tile, 'skipped', 'Not sent');
          skipped.push(tile);
        }
        halt.disabled = true;
        wake();
      };
      halt.onclick = stop;
      // Looked at before every request, and not left to the "close" event alone: nothing more is to go out
      // from a run that nobody can see any longer, whatever the browser does or does not tell the page.
      const next = () => {
        if (shown && !shown.open) stop();
        return queue.shift();
      };
      const worker = async () => {
        for (let tile = next(); tile; tile = next()) {
          if (acting.has(tile.id)) {
            // Something sent from a tile, or by a run before this one, is still out to this machine. Nothing is
            // sent on top of it, and its mark is its own to take away. Offered again with what failed.
            mark(tile, 'bad', `"${acting.get(tile.id)}" is still under way here`);
            failed.push(tile);
            summary.textContent = `${ok + failed.length + unknown} of ${list.length} done...`;
            continue;
          }
          if (unnamed(tile, spec)) {  // (keys or text where it could not be told which computer is on screen: never sent)
            mark(tile, 'bad', UNNAMED);
            failed.push(tile);
            moved.add(tile);
            refusals.add('input_changed');
            summary.textContent = `${ok + failed.length + unknown} of ${list.length} done...`;
            continue;
          }
          mark(tile, '', 'Sending...');
          acting.set(tile.id, spec.title);
          try {
            const result = await api('POST', `api/v1/devices/${tile.id}/actions`, { ...spec.body, batch, ...pickSent(tile, spec) }, ACTION_PATIENCE);
            mark(tile, 'ok', result?.note || spec.done);  // "already on": left as it was, and that is not a failure
            if (tiles.has(tile.id)) afterAction(tiles.get(tile.id), spec);
            ok += 1;
          } catch (ex) {
            if (unanswered(ex)) {
              mark(tile, 'unknown', 'No answer. It may have been done.');
              unknown += 1;
            } else {
              mark(tile, 'bad', ex.message);
              failed.push(tile);
              if (ex.code === 'machine_changed' || ex.code === 'input_changed') {
                moved.add(tile);
                refusals.add(ex.code);
              }
            }
          } finally {
            acting.delete(tile.id);
          }
          summary.textContent = `${ok + failed.length + unknown} of ${list.length} done...`;
          if (gap > 0 && queue.length) {
            summary.textContent += ` Next in ${gap} s.`;
            await new Promise(resolve => { wake = resolve; setTimeout(resolve, gap * 1000); });
          }
        }
      };
      await Promise.all(Array.from({ length: gap === undefined ? Math.min(4, list.length) : 1 }, worker));
      running = false;
      const told = ok === list.length
        ? `Done on ${ok === 1 ? 'the KVM' : `all ${ok} KVMs`}.`
        : `${[`${ok} succeeded`, failed.length && `${failed.length} failed`, unknown && `${unknown} without an answer`,
          skipped.length && `${skipped.length} not sent`].filter(Boolean).join(', ')}.`;
      summary.textContent = told;
      halt.hidden = true;
      done.hidden = false;
      // Offered again: what was refused, and what was never sent. Not what got no answer, which may have been
      // carried out: pressing a power button a second time is not a retry. Nor what is at another machine now than
      // this question named: that one is asked of afresh, once the wall shows what it is at.
      const again = [...failed.filter(tile => !moved.has(tile)), ...skipped];
      for (const code of refusals) lookAgainAfter({ code });  // (their tiles show what they are at now, and which input is on)
      retry.hidden = again.length === 0;
      retry.textContent = !skipped.length ? 'Retry failed' : failed.length ? 'Retry failed, send the rest' : 'Send the rest';
      retry.onclick = () => run(again);
      // Closed while it ran: how it ended is said where it can still be seen.
      if (!dialog.open) toast(`${spec.title}: ${told}`, ok === list.length ? 'ok' : 'error');
    };
    run(targets);
  });
  shown = dialog;
  // Closing it while it runs (the X, Esc) is the fastest way to say "stop": nothing more is sent.
  dialog.addEventListener('close', () => { if (running) stop(); });
}

// The one way anything is done to a machine: ask if needed, then run it on one KVM or on many. `picks`: what the menu or the
// editor it comes from was opened for (picksOf). Each goes with the machine its pick names (`target`), and keys and text with
// the input lit then (`input`): where an edit has put another machine under the tile by the time it arrives, or another
// computer is on screen, the wall sends nothing (409 `machine_changed`, `input_changed`), and nothing is sent again from here.
async function perform(picks, spec, onStarted) {
  const targets = picks.filter(pick => tiles.has(pick.id));
  if (!targets.length) return;
  const many = targets.length > 1;
  if (!many && acting.has(targets[0].id)) {  // said before asking "are you sure" about something that will not be sent
    toast(`${targets[0].name}: "${acting.get(targets[0].id)}" is still under way. Wait for its answer.`, 'info');
    return;
  }
  if (!many && unnamed(targets[0], spec)) {
    toast(`${targets[0].name}: ${UNNAMED}`, 'error');
    return;
  }
  const go = spec.confirm || many ? await confirmRun(targets, spec) : {};
  if (!go) return;
  if (many) {
    onStarted?.();
    runBulk(targets, spec, go.gap);
    return;
  }
  const [pick] = targets;
  const tile = tiles.get(pick.id);
  if (!tile) return;  // (taken off the wall while it was asked)
  if (acting.has(pick.id)) {
    toast(`${pick.name}: "${acting.get(pick.id)}" is still under way. Wait for its answer.`, 'info');
    return;
  }
  acting.set(pick.id, spec.title);
  const finished = working(`${pick.name}: ${spec.title}...`);
  let result;
  let releasedLine = null;
  // Keyboard and mouse let go of for it are asked for again, as its question said: once it went, and once it was refused,
  // nothing sent (they were not, and the view was left without them: the outside review 6.2's narrow look). Not where it got no
  // answer, whose keys may still be on their way; and only while the line they were let go of on is the view's still.
  const takeBack = () => { if (releasedLine && focus?.live === releasedLine && releasedLine.open && !releasedLine.ended) askControl(); };
  try {
    // Text actions use the device action channel. Release only this page's ownership
    // after confirmation, and wait for the server acknowledgement before sending. (So do keys: the large view's Ctrl+Alt+Del
    // and Alt+F4 go this way on every machine that takes keys as an action. The outside review 6.2 third re-check, H4, and the narrow
    // look at its fixes, HIGH 4.)
    if (sendsKeys(spec) && focus?.id === tile.device.id && focus.control?.on) {
      releasedLine = focus.live;
      giveBack();
      const deadline = performance.now() + 3000;
      while (releasedLine.open && !releasedLine.ended && releasedLine.owed.length && performance.now() < deadline) await sleep(25);
      if (performance.now() >= deadline || !releasedLine.open || releasedLine.ended || releasedLine.owed.length || focus?.live !== releasedLine) throw new Error(`Control release was not confirmed; ${spec.body.action === 'text' ? 'no text' : 'nothing'} was sent.`);
    }
    // (Looked at again after the question and that wait: the KVM may have been found to have several inputs meanwhile.)
    if (unnamed(pick, spec)) throw new Error(UNNAMED);
    // From this machine's large view: the server is told so (a PC with Intel AMT then opens a session before switching on).
    const body = focus?.id === tile.device.id ? { ...spec.body, watching: true } : spec.body;
    result = await api('POST', `api/v1/devices/${pick.id}/actions`, { ...body, ...pickSent(pick, spec) }, ACTION_PATIENCE);
  } catch (ex) {
    toast(unanswered(ex)
      ? `${pick.name}: no answer to "${spec.title}". It may have been done all the same: look before sending it again.`
      : `${pick.name}: ${ex.message}`, 'error');
    if (['changed', 'machine_changed', 'input_changed'].includes(ex.code)) {
      for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();  // the list it was clicked in is out of date
      loadSavedActions();
    }
    lookAgainAfter(ex);
    if (!unanswered(ex) && ex.code !== 'unauthorized') takeBack();
    return;
  } finally {
    acting.delete(pick.id);
    finished();
  }
  takeBack();
  toast(`${pick.name}: ${result?.note || spec.done}`, 'ok');
  afterAction(tile, spec);
  if (spec.body.action === 'reboot') onStarted?.();
}

// A KVM with several inputs (its status's `several_inputs`, or its `ports`): keys and text go to the computer on screen, so
// every keyboard action names the input lit (`input`), and none is offered or sent while which one is lit is not known (its
// switch did not answer: `ports` null). The wall asks the KVM itself right before they go, and sends nothing where another
// is on screen by then, or it cannot tell (409 `input_changed`; the outside review 6.2 re-checks, R2 and H3).
const KEYBOARD = ['keys', 'text', 'custom', 'ctrl_alt_del'];  // (a saved action presses keys or types)
const sendsKeys = spec => KEYBOARD.includes(spec.body.action);

// Whether the page has word of the machine a tile is at: a status of that machine (applyStatuses), and one of a look that reached
// it (not "connecting" to a machine never seen). Until then nothing says whether it has several inputs (the outside review 6.2 third
// re-check, H1 and H2).
const heardOf = tile => Boolean(tile.status) && !(tile.status.state === 'connecting' && tile.status.last_seen_ago == null);

function inputLit(tile) {
  const active = tile.status?.ports?.active;
  if (Number.isInteger(active)) return active;
  return !heardOf(tile) || tile.status.several_inputs === true || tile.status.ports ? null : undefined;  // (undefined: a machine of one input)
}

// What a menu, an editor or a question was opened for, taken once as it opened: each machine as its tile showed it then, its
// name and the machine it is at (`target`), and on a KVM with several inputs the input lit (null: not known) and that port's
// name. What its questions name and what its requests carry come from this one selection, however long it stays open, and it
// is closed when the wall is fetched again and a tile of its is at another machine by then (watchPicks; the outside review 6.2 re-checks,
// R1, H1 and H2).
function picksOf(ids) {
  return ids.map(id => tiles.get(id)).filter(Boolean).map(tile => {
    const input = inputLit(tile);
    const port = Number.isInteger(input) ? tile.status.ports.list?.[input] : null;
    const label = !Number.isInteger(input) ? '' : port?.name ? `${port.name} (port ${input + 1})` : `port ${input + 1}`;
    return { id: tile.device.id, tile, name: tile.device.name, host: tile.device.host, target: tile.device.target, input, port: label };
  });
}

// The machine of a pick as a question names it: with the port its keys and text go to, on a KVM with several inputs.
const pickNamed = (pick, spec) => (sendsKeys(spec) && pick.port ? `${pick.name}, ${pick.port}` : pick.name);

// What a request carries of its pick: the machine, and for keys and text the input lit then, or that the KVM was one of a single
// input (`one_input`), which the wall holds them to (the narrow look at the third re-check's fixes, HIGH 5). Never neither: where
// it could say neither, nothing is sent (unnamed).
const pickSent = (pick, spec) => ({
  target: pick.target,
  ...(!sendsKeys(spec) ? {} : Number.isInteger(pick.input) ? { input: pick.input } : pick.input === undefined ? { one_input: true } : {}),
});

// A selection taken without an input lit (no word of the machine yet, or of one input) whose tile, still at that machine, has
// learned since that it has several, or which one is lit: what it sends would name no input, or not the one it showed.
function learnedSeveral(pick) {
  const tile = tiles.get(pick.id);
  // (`keys: false`: a box that sends no keys, as the Media box, which inputs found meanwhile do not close.)
  if (!tile || pick.keys === false || tile.device.target !== pick.target || Number.isInteger(pick.input)) return false;
  const now = inputLit(tile);
  return now !== undefined && now !== pick.input;
}

// Keys or text for a KVM with several inputs whose input lit was not known: never sent (they would go to whichever is on).
const unnamed = (pick, spec) => sendsKeys(spec) && (pick.input === null || learnedSeveral(pick));
const UNNAMED = 'qKVM could not tell which computer it shows when this was chosen (its switch did not answer, or there was no word from it yet). Nothing was sent: look at it again.';

// Open menus, editors and questions -> what each was opened for (picksOf): closed by the wall's next fetch where a tile of
// theirs is at another machine by then, or gone (buildTiles).
const watched = new Map();
function watchPicks(dialog, picks) {
  watched.set(dialog, picks);
  dialog.addEventListener('close', () => watched.delete(dialog));
  return dialog;
}

// `picks`: what the menu it came from was opened for (picksOf), or the large view's machine as it was when this was opened.
function typeTextDialog(picks) {
  const ids = picks.map(pick => pick.id);
  watchPicks(openDialog('Type text', (body, close) => {
    const text = h('textarea', { rows: 4, required: true, maxLength: 2000, spellcheck: false, placeholder: 'ipconfig /all' });
    const enter = h('input', { type: 'checkbox', checked: true });
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        close();
        perform(picks, {
          title: 'Type text',
          body: { action: 'text', text: text.value, enter: enter.checked },
          done: 'text typed',
          confirm: true,
          tick: true,
          question: who => `Type this on ${who}?`,
          detail: text.value + (enter.checked ? ' ⏎' : ''),
          warning: ids.length === 1 && focus?.id === ids[0] && focus.control?.on ? 'Control is briefly released to type this text, then requested again once qKVM has answered. Another session holding control will still block this action.' : '',
        });
      },
    },
      field('Text', text,
        'Typed on the connected computer as if on its keyboard (US layout; on a JetKVM, the layout set on its own page). It is not saved, and its content is not written to the activity log.'),
      check(enter, 'Press Enter afterwards'),
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        h('button', { type: 'submit', class: 'primary' }, 'Continue'))));
    text.focus();
  }), picks);
}

function sendKeysDialog(picks) {
  watchPicks(openDialog('Send keys', (body, close) => {
    const picker = keyPicker();
    const error = h('p', { class: 'error', hidden: true }, 'Choose at least one key.');
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        const keys = picker.read();
        error.hidden = Boolean(keys);
        if (!keys) return;
        close();
        perform(picks, keySpec(`Send ${keysLabel(keys)}`, keys, { confirm: true }));
      },
    },
      h('p', { class: 'muted' }, 'Pressed together on the connected computer, then released.'),
      picker.el,
      error,
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        h('button', { type: 'submit', class: 'primary' }, 'Continue'))));
  }), picks);
}

// "Open console" on a server whose controller hands out a pass for it: straight into the console, signed
// in, instead of to the controller's sign-in page. Anywhere else, and for an account that may only look,
// the click is left to do what a link does.
let enteringConsole = false;
// Where "Open console" goes for a device; '' where no link is offered. None is offered to a page on the host
// name this wall is looked at under (another port of one name, say: a router that forwards two ports, a
// tunnel to localhost). A browser keeps what signs it in by host name and not by port: it would hand the
// sign-in to this wall to the device's own page, and a device is not trusted with that.
function consoleLink(device) {
  if (!/^https?:\/\//i.test(device.open_url)) return '';
  return sharesOurName(device) ? '' : device.open_url;
}

// As the server reads it (security.shares_our_name, exchange.console_link): the host as the browser reads it, numbers
// one way, small letters, and a dot at the end of a name dropped on both sides. "localhost." is the name "localhost", and a
// browser hands it the sign-in to a wall looked at as "localhost" (I2 of 0.2.1).
function sharesOurName(device) {
  const bare = name => name.toLowerCase().replace(/\.+$/, '');
  try {
    return bare(new URL(device.open_url).hostname) === bare(location.hostname);
  } catch {
    return false;
  }
}

// "Open in" (GUIDE.md "Open in"): where else a machine is opened, as an admin set it and the server checked it (open_in.py),
// shown to operators and admins. Built here by the same rules of characters again, so that nothing else becomes a link, or
// a line of an .rdp file. A MeshCentral page on the host name this wall is looked at under is not offered (consoleLink).
const OPEN_IN = { meshcentral: 'MeshCentral', rustdesk: 'RustDesk', rdp: 'Remote Desktop' };
const OPEN_IN_SHAPE = {
  meshcentral: /^https:\/\/[!-~]{1,504}$/,
  rustdesk: /^[A-Za-z0-9][A-Za-z0-9_-]{5,31}$/,
  rdp: /^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9_.-]{1,253})(:[0-9]{1,5})?$/,
};

function openInLinks(device) {
  const links = device.open_in || {};
  const fits = kind => typeof links[kind] === 'string' && OPEN_IN_SHAPE[kind].test(links[kind]);
  return [
    fits('meshcentral') && !sharesOurName({ open_url: links.meshcentral }) && h('a', {
      class: 'btn', href: links.meshcentral, target: '_blank', rel: 'noopener noreferrer', 'data-open-in': 'meshcentral',
    }, icon('external'), h('span', {}, 'MeshCentral')),
    fits('rustdesk') && h('a', { class: 'btn', href: `rustdesk://connection/new/${links.rustdesk}`, 'data-open-in': 'rustdesk' },
      icon('external'), h('span', {}, 'RustDesk'), h('kbd', {}, links.rustdesk)),
    fits('rdp') && h('button', { type: 'button', onclick: () => saveRdp(device, links.rdp), 'data-open-in': 'rdp' },
      icon('download'), h('span', {}, 'Remote Desktop'), h('kbd', {}, '.rdp')),
  ].filter(Boolean);
}

// A Remote Desktop file holding the host and nothing else: the client asks for the account and password itself.
function saveRdp(device, host) {
  const url = URL.createObjectURL(new Blob([`full address:s:${host}\r\n`], { type: 'application/x-rdp' }));
  const name = (device.name || host).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '').slice(0, 60) || 'machine';
  const link = h('a', { href: url, download: `${name}.rdp` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// An admin's: the three links of a machine, set at once (an empty one is none of that kind).
function openInDialog(device, done) {
  const links = device.open_in || {};
  openDialog(`Open in: ${device.name}`, (body, close) => {
    const inputs = {
      meshcentral: h('input', { type: 'url', value: links.meshcentral || '', spellcheck: false, autocomplete: 'off', maxLength: 512, placeholder: 'https://mesh.example.org/?gotonode=...' }),
      rustdesk: h('input', { type: 'text', value: links.rustdesk || '', spellcheck: false, autocomplete: 'off', maxLength: 64, placeholder: '123 456 789' }),
      rdp: h('input', { type: 'text', value: links.rdp || '', spellcheck: false, autocomplete: 'off', maxLength: 260, placeholder: 'pc-7.example.org' }),
    };
    const error = h('p', { class: 'error', role: 'alert', hidden: true });
    const submit = h('button', { type: 'submit', class: 'primary' }, 'Save');
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(submit, async () => {
          try {
            // (For the machine this box was opened for: refused where an edit has put another under the tile since, L1.)
            const answer = await api('PUT', `api/v1/devices/${encodeURIComponent(device.id)}/open-in`,
              { ...Object.fromEntries(Object.entries(inputs).map(([kind, input]) => [kind, input.value])), target: device.target });
            device.open_in = answer.open_in;
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            lookAgainAfter(ex);
            return;
          }
          close();
          toast(`${device.name}: Open in links saved`, 'ok');
          done?.();
        });
      },
    },
      h('p', { class: 'muted' }, 'Links in this machine\'s menu for its operators, to open it in another tool. No password is kept for them or put in them: each tool asks for its own.'),
      field('MeshCentral', inputs.meshcentral, 'The https address of the machine\'s page on your MeshCentral, as its browser shows it.'),
      field('RustDesk', inputs.rustdesk, 'The machine\'s RustDesk ID, as the RustDesk app shows it. The link opens the app at that ID.'),
      field('Remote Desktop', inputs.rdp, 'Its host name or address, with :port where it is not 3389. The menu gives a small .rdp file holding only that.'),
      error,
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        submit)));
    inputs.meshcentral.focus();
  });
}

async function openSignedIn(event, tile) {
  // Where no link is offered (consoleLink), no way in either: the pass would take the device's page to the same name.
  if (!tile || !consoleLink(tile.device)) {
    event.preventDefault();
    return;
  }
  if (!tile.status?.console || !can('operator')) return;
  event.preventDefault();
  if (enteringConsole) return;  // a second click while the first is being answered would have a second pass made out
  enteringConsole = true;
  let url;
  try {
    // (For the server the menu was opened for: no way into the one an edit put under the tile since, L1.)
    ({ url } = await api('POST', `api/v1/devices/${tile.device.id}/console?target=${encodeURIComponent(tile.device.target)}`));
  } catch (ex) {
    toast(`${tile.device.name}: ${ex.message}`, 'error');
    lookAgainAfter(ex);
    return;
  } finally {
    enteringConsole = false;
  }
  // The answer came within moments of the click, which a browser still counts as the person's own doing.
  // One that does not (or that was told to open nothing by itself) gets a link to click instead: that always works.
  const tab = window.open(url, '_blank');
  if (tab) {
    try { tab.opener = null; } catch { /* already cut off from this page, which is the point */ }
    return;
  }
  openDialog(`Console of ${tile.device.name}`, (body, close) => {
    body.append(h('div', {},
      h('p', {}, 'The console is ready. It opens in a new tab, signed in.'),
      h('p', { class: 'muted' }, 'The link works once. If it is not used, nothing needs to be undone.'),
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        h('a', { class: 'btn primary', href: url, target: '_blank', rel: 'noopener noreferrer', onclick: () => setTimeout(close, 0) },
          icon('external'), h('span', {}, 'Open console')))));
  });
}

// The action menu for one KVM (an id) or for several (an array of ids).
const menusWaiting = new Set();  // the selections whose menu waits for the page's first word of their machines
// Firmware with publicly known holes (`firmware` in a machine's status, which only an admin is sent): what to do, in the machine's
// own box and nowhere else, as a plain note. What is to be done before an update comes before the update. What is known opens in
// a box of its own, so that the buttons under the note stay where they are.
function firmwareNote(told) {
  if (!told) return null;
  const source = hole => h('a', { href: hole.source, target: '_blank', rel: 'noopener noreferrer' }, `Read more at ${new URL(hole.source).host}`);
  return h('div', { class: 'note firmware' },
    h('p', {}, 'This firmware has publicly known holes.'),
    told.holes.filter(hole => hole.first).map(hole => h('p', {}, hole.first, ' ', source(hole))),
    h('p', {}, told.update_to ? `Update it to ${told.update_to} or later. ${told.how}` : 'qKVM knows of no version without them yet: ask its maker.'),
    h('button', {
      type: 'button',
      onclick: () => openDialog('What is known of this firmware', body => body.append(h('ul', { class: 'holes' }, told.holes.map(hole => h('li', {},
        h('p', {}, hole.says),
        h('p', { class: 'muted' }, hole.known_as.join(', '), ' ', source(hole))))))),
    }, 'What is known'));
}

async function actionsDialog(target) {
  let ids = (Array.isArray(target) ? target : [target]).filter(id => tiles.has(id));
  if (!ids.length) return;
  if (ids.some(id => !tiles.get(id).status)) {
    // No word of the machine yet (the page just opened, its tile just pointed at another): asked first, for a moment at most,
    // so that its keys are offered named for the input lit, or not at all (the outside review 6.2 third re-check, H1). Asked
    // again meanwhile, for the same machines, it is the one menu on its way (two clicks opened two: the outside review 6.2's narrow look).
    const selection = ids.join(' ');
    if (menusWaiting.has(selection)) return;
    menusWaiting.add(selection);
    const run = wallRun;
    try {
      await Promise.race([lookNow().catch(() => {}), sleep(2000)]);
    } finally {
      menusWaiting.delete(selection);
    }
    // (The session ended meanwhile, and the page is on its way back to the sign-in page, or there: no menu over it, M2.)
    if (run !== wallRun || toSignIn) return;
    ids = ids.filter(id => tiles.has(id));
    if (!ids.length) return;
  }
  const picks = picksOf(ids);  // (what it shows, which its questions name and its buttons send: perform)
  const picked = picks.map(pick => pick.tile);
  const single = picked.length === 1 ? picked[0] : null;
  watchPicks(openDialog(single ? single.device.name : `${ids.length} KVMs selected`, (body, close) => {
    // While one of its buttons is being answered the menu holds still: a second click, or a key held down,
    // is not a second request.
    const go = async spec => {
      body.inert = true;
      try {
        await perform(picks, spec, close);
      } finally {
        body.inert = false;
      }
    };
    const quick = (name, label, spec, hint) => h('button', {
      type: 'button', class: spec.danger ? 'danger' : '', onclick: () => go(spec),
    }, icon(name), h('span', {}, label), hint && h('kbd', {}, hint));
    const power = (name, label, action, done, warning, danger) => quick(name, label, {
      title: label, body: { action }, done, warning, danger, tick: true, confirm: true,
    });

    // What the picked machines can be asked, by the server's word for each (`can`): with one picked, what
    // that one can; with several, what any of them can, and each answers for itself when it is sent.
    // Keys and text: only of those that can name the computer on screen (on a KVM with several inputs, the one lit was known).
    const able = what => picks.some(pick => canDo(pick.tile, what) && !(['keys', 'text'].includes(what) && pick.input === null));
    const saved = h('div', { class: 'action-grid' });
    const fillSaved = () => saved.replaceChildren(...[
      // (A saved action presses keys or types a text: offered where one of the picked can take that.)
      ...savedActions.filter(action => able(action.kind)).map(action => quick(action.kind === 'text' ? 'type' : 'star', action.name, savedSpec(action),
        action.kind === 'keys' ? keysLabel(action.keys) : null)),
      h('button', { type: 'button', class: 'admin-only', onclick: () => { close(); settingsDialog('actions'); } },
        icon('plus'), h('span', {}, savedActions.length ? 'Manage...' : 'Add your own...')),
      !savedActions.length && !can('admin') && h('p', { class: 'muted' }, 'None yet. An admin can add some under Settings > Actions.'),
    ].filter(Boolean));
    fillSaved();
    loadSavedActions().then(fillSaved);

    // A server's management controller has a power button and no keyboard, and a KVM without a power board
    // has no power button: what none of the picked can do is left out.
    const hasAtx = able('power') || able('reset');
    // A Fingerbot paired with a KVM presses its power button with an arm: offered under its own name, beside a power
    // board's buttons where the KVM has both (the board's stay the power buttons).
    const bot = able('fingerbot');
    const servers = picked.every(tile => tile.device.picture === false);  // (for the words only: a controller is restarted, a KVM rebooted)
    // Switching on, or asking to shut down, by what is wanted: a server, which knows whether it is on. The
    // power button, which does not know: a KVM with a power board (a server is offered the other two).
    const anyServer = able('power_state');
    const kvmAtx = picked.some(tile => canDo(tile, 'power') && !canDo(tile, 'power_state'));
    const serverOn = single && canDo(single, 'power_state') ? single.status?.atx?.power : null;
    const itself = servers ? 'controller' : 'KVM';
    const lights = picked.filter(tile => canDo(tile, 'locator'));  // the machines that have a light to find them by
    const ports = single && canDo(single, 'ports') ? single.status?.ports : null;
    const wol = h('div', { class: 'action-grid' });
    const head = [];
    if (single) {
      const { device, status, view } = single;
      const [state, message] = stateOf(status, view);
      const certProblem = [view.error?.code, status?.error?.code].some(code => code === 'cert_mismatch' || (code === 'cert_invalid' && device.tls === 'pinned'));
      head.push(
        h('p', { class: 'muted' }, [device.host, status?.about?.model, status?.about?.version].filter(Boolean).join(' · ')),
        firmwareNote(status?.firmware),
        state !== 'online' && h('div', { class: 'note warn' }, message || stateLabel(state, status, view)),
        canDo(single, 'fingerbot') && status?.fingerbot?.low && h('div', { class: 'note warn' },
          `The battery of its Fingerbot is low (${status.fingerbot.battery} %). A press may fail: charge it.`),
        device.kind === 'jetkvm' && h('p', { class: 'muted' },
          'A JetKVM shows its picture to one viewer at a time. Opening its console takes the picture from this wall until you choose Show here on the tile. Text is typed in the keyboard layout set on its own page.'),
        sharesOurName(device) && h('div', { class: 'note warn' },
          `No link to its console is offered here: its page is at ${location.hostname}, the same name qKVM is looked at under, and a browser would hand that page your sign-in to qKVM. Look at one of the two under another name or address.`),
        h('div', { class: 'action-grid' },
          consoleLink(device) && h('a', {
            class: 'btn', href: consoleLink(device), target: '_blank', rel: 'noopener noreferrer',
            onclick: event => openSignedIn(event, single),
          }, icon('external'), h('span', {}, 'Open console'), status?.console && can('operator') && h('kbd', {}, 'signed in')),
          openInLinks(device),
          h('button', { type: 'button', onclick: () => { close(); openFocus(device.id); } }, icon('maximize'), h('span', {}, 'Enlarge')),
          h('button', { type: 'button', class: 'admin-only', onclick: () => { close(); editDeviceDialog(device, reloadWall); } }, icon('edit'), h('span', {}, 'Edit...')),
          h('button', { type: 'button', class: 'admin-only', onclick: () => { close(); openInDialog(device, reloadWall); } }, icon('external'), h('span', {}, 'Open in...')),
          // Virtual media: an admin's (the server's media right), for a machine whose driver offers it.
          canDo(single, 'media') && h('button', { type: 'button', class: 'admin-only', onclick: () => { close(); mediaDialog(device.id); } }, icon('disc'), h('span', {}, 'Media...')),
          certProblem && h('button', {
            type: 'button', class: 'danger admin-only', onclick: () => certificateDialog(device, () => { close(); reloadWall(); }),
          }, icon('shield'), h('span', {}, 'Review certificate')),
          // A PC with Intel AMT: its KVM switched on where it is off, and off where it is on, in this one place (the Health
          // view's button switches it on as well). An admin's, asked first either way.
          // (Each for the PC this box was opened for: picks[0], its name and `target`.)
          device.kind === 'amt' && amtKvmOff(status?.server?.amt) && h('button', {
            type: 'button', class: 'admin-only', onclick: async () => { if (await switchKvmOn(picks[0])) close(); },
          }, icon('power'), h('span', {}, 'Switch on its KVM')),
          device.kind === 'amt' && status?.server?.amt?.kvm === 'enabled' && !amtKvmOff(status.server.amt) && h('button', {
            type: 'button', class: 'admin-only', onclick: () => switchKvmOff(picks[0], close),
          }, icon('power'), h('span', {}, 'Switch off its KVM'))));
      // (The computers the machine this menu was opened for wakes: picks[0]'s `target`.)
      if (canDo(single, 'wol')) api('GET', `api/v1/devices/${device.id}/wol?target=${encodeURIComponent(picks[0].target)}`).then(({ targets }) => {
        wol.replaceChildren(...targets.map(entry => quick('activity', `Wake ${entry.name || entry.mac}`, {
          title: `Wake ${entry.name || entry.mac}`, body: { action: 'wol', mac: entry.mac }, done: 'Wake-on-LAN sent', confirm: true,
        })));
      }).catch(lookAgainAfter);  // (none offered; and where its tile is at another machine, the wall fetched again closes the menu)
    } else {
      head.push(h('p', { class: 'muted' }, 'The action you choose runs on every selected KVM. You are asked to confirm first.'));
    }

    // A PC with Intel AMT: which of its three views its tile is in, an operator's to change as an admin's.
    const amtViews = single && amtView(single) && h('div', { class: 'operator-only' },
      h('h3', {}, 'View'),
      h('div', { class: 'action-grid' }, Object.keys(AMT_VIEWS).map(which => {
        const now = amtView(single) === which;
        return h('button', {
          type: 'button', disabled: now, 'aria-pressed': String(now),
          onclick: async () => { if (await setAmtView(single, which, picks[0].target)) close(); },
        }, icon(AMT_VIEW_ICONS[which]), h('span', {}, AMT_VIEWS[which]), now && h('kbd', {}, 'now'));
      })),
      h('p', { class: 'muted' }, 'Health only opens no KVM session: Intel\'s border never shows on the PC, and its screen, keys and text are not offered. Stills take a picture every five minutes (the border shows for a few seconds); the large view is live. Live KVM holds a session while the tile is shown: the border stays on the PC\'s monitor.'));

    body.append(h('div', {},
      head,
      amtViews,
      ports && [
        h('h3', {}, 'Computer on screen'),
        h('div', { class: 'action-grid' }, ports.list.map((port, index) => h('button', {
          type: 'button', disabled: ports.active === index,
          onclick: () => { close(); switchPort(single, index); },
        }, icon('system'), h('span', {}, portName(port, index)),
          // (Its number, where it has a name of its own. One without a name is called by its number already.)
          h('kbd', {}, ports.active === index ? 'on screen' : port.signal === false ? 'empty' : port.name ? `port ${index + 1}` : 'switch')))),
        h('p', { class: 'muted' }, 'This KVM shows one computer at a time. Switching takes a few seconds and also changes a monitor plugged into the KVM. Keys and text go to the computer on screen.'),
      ],
      (able('keys') || able('text')) && [
        h('h3', {}, 'Keyboard'),
        h('div', { class: 'action-grid' },
          // The keys are shown next to the name, unless the name already is the keys.
          able('keys') && QUICK_KEYS.map(key => quick(key.icon, key.label, keySpec(key.label, key.keys, { confirm: key.confirm, danger: key.danger }),
            keysLabel(key.keys) === key.label ? null : keysLabel(key.keys))),
          able('keys') && h('button', { type: 'button', onclick: () => { close(); sendKeysDialog(picks); } }, icon('command'), h('span', {}, 'Send keys...')),
          able('text') && h('button', { type: 'button', onclick: () => { close(); typeTextDialog(picks); } }, icon('type'), h('span', {}, 'Type text...'))),
        h('h3', {}, 'Your actions'),
        saved,
      ],
      single && picks[0].input === null && canDo(single, 'keys') && [
        h('h3', {}, 'Keyboard'),
        h('p', { class: 'muted' }, heardOf(single)
          ? 'qKVM cannot tell which computer this KVM shows at this moment (its switch did not answer), so no keys or text are offered: they go to the computer on screen. Open this menu again in a moment.'
          : 'qKVM has had no word from this machine yet, so no keys or text are offered: on a KVM with several inputs they go to the computer on screen. Open this menu again in a moment.'),
      ],
      h('h3', {}, 'Power'),
      h('div', { class: 'action-grid' },
        able('jiggler') && [
          quick('coffee', 'Keep awake', { title: 'Keep awake', body: { action: 'jiggler_on' }, done: 'mouse jiggler on' }),
          quick('moon', 'Allow sleep', { title: 'Allow sleep', body: { action: 'jiggler_off' }, done: 'mouse jiggler off' }),
        ],
        hasAtx && [
          // A server's controller knows whether the server is on: it is asked for what is wanted, and leaves
          // alone a server that is there already. One server is offered the one that applies.
          anyServer && serverOn !== true && power('power', servers ? 'Power on' : 'Power on (servers)', 'power_on', 'switched on',
            'Switches on what is off. A server that is on already is left as it is.'),
          anyServer && serverOn !== false && power('moon', servers ? 'Shut down' : 'Shut down (servers)', 'power_off', 'asked to shut down',
            'Asks the operating system to shut down. A server that is off already is left as it is.'),
          // A KVM presses a button, and what that does depends on whether the computer is on, which it cannot vouch for.
          kvmAtx && power('power', 'Press power button', 'atx_power', 'power button pressed',
            'A short press turns the computer on, or asks a running system to shut down.'),
          able('power') && power('power', 'Hold power button', 'atx_power_long', 'power button held',
            'A long press cuts the power. Unsaved work is lost.', true),
          able('reset') && power('rotate', 'Press reset button', 'atx_reset', 'reset button pressed',
            'A hard reset. Unsaved work is lost.', true),
          // Start into the BIOS setup, once: one machine at a time (it opens the large view to show the setup screen).
          single && canDo(single, 'bios_setup') && h('button', {
            type: 'button', class: 'danger', onclick: () => { close(); bootIntoSetup(single); },
          }, icon('sliders'), h('span', {}, 'Start into BIOS setup'),
            h('kbd', {}, single.status?.atx?.power === false ? 'power on' : 'restart')),
        ],
        // (Nothing of the computer's power comes from a Fingerbot: it presses, and the tile shows what follows.)
        bot && [
          power('power', 'Press with Fingerbot', 'fingerbot_power', 'pressed by the Fingerbot',
            'The Fingerbot presses the power button for half a second: a computer that is off comes on, a running system is asked to shut down.'),
          power('power', 'Hold with Fingerbot', 'fingerbot_power_long', 'held by the Fingerbot',
            'The Fingerbot holds the power button for 8 seconds, which cuts the power. Unsaved work is lost.', true),
        ]),
      !hasAtx && !bot && h('p', { class: 'muted' }, single
        ? 'Power and reset buttons appear here when the KVM has an ATX power board, or a Fingerbot paired with it.'
        : 'None of the selected KVMs has an ATX power board or a Fingerbot, so there are no power buttons.'),
      wol,
      lights.length > 0 && [
        h('h3', {}, 'Find it in the rack'),
        h('div', { class: 'action-grid' },
          // One machine is offered the one that applies; a selection may hold some of each.
          (!single || single.status.server.locator === false) && quick('sun', 'Locator light on',
            { title: 'Locator light on', body: { action: 'locate_on' }, done: 'locator light on' }),
          (!single || single.status.server.locator === true) && quick('moon', 'Locator light off',
            { title: 'Locator light off', body: { action: 'locate_off' }, done: 'locator light off' })),
        h('p', { class: 'muted' }, 'The light on the machine itself, front and back, for whoever is standing in front of the rack.'),
      ],
      able('reboot') && h('h3', {}, single ? `This ${itself}` : `The ${itself}s themselves`),
      able('reboot') && h('div', { class: 'action-grid' },
        quick('rotate', servers ? 'Restart controller' : 'Reboot KVM', {
          title: servers ? 'Restart controller' : 'Reboot KVM',
          body: { action: 'reboot' },
          done: servers ? 'restarting' : 'rebooting',
          danger: true,
          confirm: true,
          question: who => (servers ? `Restart the management controller of ${who}?` : `Reboot ${who}?`),
          warning: servers
            ? 'This restarts the management controller, not the server, which keeps running. The controller is away for a minute or two.'
            : 'This restarts the KVM itself, not the computer. Anyone using its console is disconnected for about a minute.',
        }))));
  }, { size: 'wide' }), picks);
}

// --- the recovery key, and a forgotten password ------------------------------------------------------

// Shows a recovery key with ways to keep it. The key exists only here: the server keeps a locked copy.
function recoveryKeyView(key) {
  const box = h('input', {
    type: 'text', readOnly: true, value: key, class: 'mono', spellcheck: false, 'aria-label': 'Recovery key',
    onfocus: event => event.target.select(),
  });
  const copy = h('button', { type: 'button' }, icon('copy'), 'Copy');
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(key);
      toast('Recovery key copied', 'ok');
    } catch {  // no clipboard access on a plain http address
      box.focus();
      box.select();
      toast('Press Ctrl+C to copy it', 'info');
    }
  });
  const save = h('button', { type: 'button' }, icon('download'), 'Save as a file');
  save.addEventListener('click', () => {
    const text = `qKVM recovery key\n\n${key}\n\nWith this key the password of any qKVM account can be replaced.\n`
      + 'Keep it somewhere safe that is not the computer qKVM runs on.\n';
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    const link = h('a', { href: url, download: 'qkvm-recovery-key.txt' });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  return h('div', { class: 'recovery' },
    h('p', {}, 'If a password is ever forgotten, this key sets a new one without losing the saved KVM passwords.'),
    box,
    h('div', { class: 'actions left' }, copy, save),
    h('p', { class: 'muted' }, 'It is shown only now. Keep it in a password manager or on paper, not on this computer. ',
      'Whoever has it can take over any account, so treat it like a password.'));
}

function newRecoveryKey(onDone) {
  askPassword('Recovery key', 'A new recovery key replaces the one made before, which stops working.', 'Create the key',
    async (password, body, close) => {
      const made = await api('POST', 'api/v1/recovery', { password });
      hasRecovery = true;
      body.replaceChildren(recoveryKeyView(made.recovery_key), h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'primary', onclick: () => { close(); onDone(); } }, 'I have saved it')));
    });
}

// From the sign-in page: every way back in, from the gentlest to the last resort.
function forgotDialog() {
  openDialog('Forgot your password?', (body, close) => {
    const name = h('input', { type: 'text', autocomplete: 'username', maxLength: 64, spellcheck: false, required: askName });
    const key = h('input', {
      type: 'text', class: 'mono', spellcheck: false, autocomplete: 'off', required: true, maxLength: 80,
      placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX',
    });
    const nameBox = field('User name', name);
    nameBox.hidden = !askName;
    const first = passwordField('New password', { autocomplete: 'new-password', required: true });
    const second = passwordField('Repeat new password', { autocomplete: 'new-password', required: true });
    const coach = passwordCoach(first.input, second.input);
    const error = h('p', { class: 'error', hidden: true });
    const go = h('button', { type: 'submit', class: 'primary' }, 'Set the new password');
    const withKey = h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        const problem = coach.problem();
        if (problem) {
          error.textContent = problem;
          error.hidden = false;
          return;
        }
        busy(go, async () => {
          try {
            await api('POST', 'api/v1/recover', {
              name: nameBox.hidden ? '' : name.value, recovery_key: key.value, new_password: first.input.value,
            });
          } catch (ex) {
            if (ex.code === 'name_required') {  // an account was added since this page was loaded
              askName = true;
              nameBox.hidden = false;
              name.required = true;
              name.focus();
              return;
            }
            error.textContent = ex.message;
            error.hidden = false;
            return;
          }
          close();
          toast('Password changed. Sign in with the new one.', 'ok');
        });
      },
    },
      nameBox,
      field('Recovery key', key, 'The key shown when qKVM was set up, or made later under Settings > Security.'),
      first.el,
      coach.meter,
      second.el,
      coach.rules,
      error,
      h('div', { class: 'actions' }, go));

    body.append(h('div', { class: 'ways' },
      h('h3', {}, 'With the recovery key'),
      hasRecovery ? withKey : h('p', { class: 'muted' }, 'No recovery key has been made for this copy of qKVM.'),
      askName && h('h3', {}, 'With the help of an admin'),
      askName && h('p', {}, 'Any admin can set a new password for you under Settings > Accounts.'),
      h('h3', {}, 'Starting over'),
      h('p', {}, 'If neither is possible, run this on the computer qKVM runs on, with qKVM stopped:'),
      h('p', {}, h('code', {}, 'qkvm --reset-password')),
      h('p', { class: 'muted' }, 'It removes every account and the saved KVM passwords. The list of KVMs and the other settings stay. ',
        'Opening qKVM then starts with choosing a password, and the KVM passwords have to be entered again.'),
      h('h3', {}, 'Lost the phone with your authenticator app?'),
      h('p', { class: 'muted' }, 'An admin can switch two-factor sign-in off for your account under Settings > Accounts, or run ',
        h('code', {}, 'qkvm --disable-2fa NAME'), ' on that computer.')));
    (hasRecovery ? (askName ? name : key) : body).focus?.();
  });
}

// --- two-factor sign-in ----------------------------------------------------------------------------

function codeInput(more = {}) {
  return h('input', {
    type: 'text', inputMode: 'numeric', autocomplete: 'one-time-code', maxLength: 7, spellcheck: false, placeholder: '123 456', ...more,
  });
}

// For a KVM's own code. Not marked as a code for this page: a password manager or a phone would offer the one of the account that is
// signed in to qKVM, and it would go to the KVM.
const kvmCodeInput = (more = {}) => codeInput({ autocomplete: 'off', ...more });

// The box a KVM's two-factor code is typed in: for one that asks for a code with every sign-in, and is on the wall or being put there.
// `send` is handed what was typed, and throws what was said against it: that stands where the explanation stood, and the box stays as
// it is, empty, for the next code (a code is good for one try). Without a throw, the box closes.
const WANTS_A_CODE = ['code_needed', 'code_refused'];  // what a KVM's sign-in is refused with where the next code may help

function codeDialog(name, send) {
  return openDialog(`Sign in to ${name}`, (body, close) => {
    const code = kvmCodeInput({ required: true });
    const said = h('p', { class: 'code-said', role: 'status' },
      'This KVM asks for a two-factor code. Type the one its authenticator app shows now. It signs in the whole wall, and is not kept.');
    const go = h('button', { type: 'submit', class: 'primary' }, 'Sign in');
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        const typed = code.value;
        code.value = '';
        busy(go, async () => {
          try {
            await send(typed);
          } catch (ex) {
            said.textContent = ex.message;
            said.classList.add('error');
            code.focus();
            return;
          }
          close();
        });
      },
    }, said, field('Two-factor code', code),
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), go)));
    code.focus();
  });
}

// Signs the wall in to a KVM on it. One person's code does it for everybody, so the box of whoever is second goes by itself
// (settleCodeBoxes): there is nothing to type any more. `needed`: a status said since that a code is needed, which the next one can end.
const codeBoxes = new Map();  // open box -> { id, name, needed, sending }

function typeCode(device) {
  const box = { id: device.id, name: device.name, needed: false, sending: false };
  const dialog = codeDialog(device.name, async code => {
    box.sending = true;
    try {
      await api('POST', `api/v1/devices/${device.id}/code`, { code, target: device.target }, CODE_PATIENCE);
    } catch (ex) {
      lookAgainAfter(ex);
      if (!dialog.open) toast(`${device.name}: ${ex.message}`, 'error');
      throw ex;
    } finally {
      box.sending = false;
    }
    box.needed = false;
    toast(`${device.name} is signed in`, 'ok');
    shownAnew(device.id);
    lookAgainSoon();
  });
  codeBoxes.set(dialog, box);
  dialog.addEventListener('close', () => codeBoxes.delete(dialog));
  watchPicks(dialog, [{ id: device.id, target: device.target, keys: false }]);
}

function settleCodeBoxes() {
  for (const [dialog, box] of codeBoxes) {
    const status = tiles.get(box.id)?.status;
    if (status?.error?.code === 'code_needed') box.needed = true;
    else if (box.needed && !box.sending && ['online', 'no_signal'].includes(status?.state)) {
      dialog.close();
      toast(`${box.name} is signed in`, 'ok');  // (not by whom: the answer to a code typed right here may have been lost)
    }
  }
}

// Asks for the account's own password, then hands it to `then`, which may throw to show a message.
function askPassword(title, explanation, action, then) {
  openDialog(title, (body, close) => {
    const { el: passwordBox, input: password } = passwordField('Your password', { autocomplete: 'current-password', required: true });
    const error = h('p', { class: 'error', hidden: true });
    const go = h('button', { type: 'submit', class: 'primary' }, action);
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(go, async () => {
          try {
            await then(password.value, body, close);
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            password.select();
          }
        });
      },
    }, h('p', {}, explanation), passwordBox, error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), go)));
    password.focus();
  });
}

// Draws a QR code from its rows of "1" (dark) and "0", with the quiet margin readers need.
function qrPicture(rows, label) {
  const margin = 4;
  const size = rows.length + 2 * margin;
  let path = '';
  rows.forEach((row, r) => {
    for (let c = 0; c < row.length; c++) {
      if (row[c] === '1') path += `M${c + margin} ${r + margin}h1v1h-1z`;
    }
  });
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('class', 'qr');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', label);
  svg.setAttribute('shape-rendering', 'crispEdges');
  const paper = document.createElementNS(SVG_NS, 'rect');
  paper.setAttribute('width', size);
  paper.setAttribute('height', size);
  paper.setAttribute('fill', '#fff');
  const ink = document.createElementNS(SVG_NS, 'path');
  ink.setAttribute('d', path);
  ink.setAttribute('fill', '#000');
  svg.append(paper, ink);
  return svg;
}

function twoFactorSetup(onDone) {
  askPassword('Two-factor sign-in',
    'Signing in will ask for your password and for a 6-digit code from an authenticator app on your phone.',
    'Continue',
    async (password, body, close) => {
      const setup = await api('POST', 'api/v1/totp/begin', { password });
      const code = codeInput();
      code.required = true;
      const problem = h('p', { class: 'error', hidden: true });
      const turnOn = h('button', { type: 'submit', class: 'primary' }, 'Turn on');
      body.replaceChildren(h('form', {
        onsubmit: event => {
          event.preventDefault();
          problem.hidden = true;
          busy(turnOn, async () => {
            let reply;
            try {
              reply = await api('POST', 'api/v1/totp/enable', { code: code.value });
            } catch (ex) {
              problem.textContent = ex.message;
              problem.hidden = false;
              code.select();
              return;
            }
            setMe(reply.user);
            toast('Two-factor sign-in is on', 'ok');
            body.replaceChildren(oneTimeCodes(reply.recovery_codes || [], () => { close(); onDone(); }));
          });
        },
      },
        h('p', {}, h('strong', {}, '1. '), 'In an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Aegis...) ',
          'add an account and scan this code.'),
        qrPicture(setup.qr, 'QR code to scan with an authenticator app'),
        field('Or type the setup key', h('input', {
          type: 'text', readOnly: true, value: setup.secret, class: 'mono', spellcheck: false, onfocus: event => event.target.select(),
        }), 'Time based. Name the account whatever you like, for example qKVM.'),
        h('p', { class: 'muted' }, 'Reading this on the phone itself? ', h('a', { href: setup.uri }, 'Open it in the app'), '.'),
        h('p', {}, h('strong', {}, '2. '), 'Enter the code the app shows now.'),
        field('Code', code),
        problem,
        h('p', { class: 'muted' }, 'Next you are given ten one-time codes for when the phone is not at hand. Beyond those, an admin ',
          'can take the second step off an account under Accounts, or run ', h('code', {}, 'qkvm --disable-2fa NAME'),
          ' on the computer qKVM runs on.'),
        h('div', { class: 'actions' }, turnOn)));
      code.focus();
    });
}

// The codes that each stand in once for the phone. Shown when they are made, and never again.
function oneTimeCodes(codes, done) {
  const text = codes.join('\n');
  const copy = h('button', { type: 'button' }, icon('copy'), 'Copy');
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      toast('Codes copied', 'ok');
    } catch {  // no clipboard access on a plain http address
      toast('Select them and press Ctrl+C to copy', 'info');
    }
  });
  const save = h('button', { type: 'button' }, icon('download'), 'Save as a file');
  save.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([
      `qKVM one-time codes for ${me?.name || 'your account'}\n\n${text}\n\nEach signs you in once, in place of a code from the authenticator app.\n`,
    ], { type: 'text/plain' }));
    const link = h('a', { href: url, download: 'qkvm-one-time-codes.txt' });
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
  return h('div', {},
    h('p', {}, h('strong', {}, 'Keep these where the phone is not. '),
      'Each one signs you in once, in place of a code from the app: for a phone that is lost, broken or at home. They are not shown again.'),
    h('pre', { class: 'codes mono', tabIndex: 0 }, text),
    h('div', { class: 'actions' }, copy, save, h('button', { type: 'button', class: 'primary', onclick: done }, icon('check'), 'I have kept them')));
}

function newOneTimeCodes(onDone) {
  askPassword('New one-time codes', 'Ten new codes are made. The ones that are left of the old stop working.', 'Make new codes',
    async (password, body, close) => {
      const reply = await api('POST', 'api/v1/totp/codes', { password });
      setMe(reply.user);
      body.replaceChildren(oneTimeCodes(reply.recovery_codes, () => { close(); onDone(); }));
    });
}

// Signed in by password alone where two-factor sign-in is required: nothing is shown or done until it is set up.
let enrolling = false;  // the page that says so is up

function mustEnroll() {
  if (enrolling) return;
  enrolling = true;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  const again = async () => {
    enrolling = false;
    // Who this is now was answered when the second step was switched on. It is asked once more, and an answer
    // that does not come (qKVM busy at that moment, a cable out) is no reason to stay on this page: nothing
    // on it leads anywhere any more.
    try {
      setMe((await api('GET', 'api/v1/session')).user);
    } catch { /* as it was answered a moment ago */ }
    startWall();
  };
  showAuth('plain', h('div', {},
    h('h2', {}, 'One more step'),
    h('p', {}, 'Two-factor sign-in is required for your account. Set it up now: it takes a minute and an authenticator app on your phone.'),
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'left', onclick: async () => { await api('POST', 'api/v1/logout', { scope: 'this' }).catch(() => {}); location.reload(); } }, 'Sign out'),
      h('button', { type: 'button', class: 'primary', onclick: () => twoFactorSetup(again) }, 'Set it up'))));
}

function twoFactorOff(onDone) {
  askPassword('Switch off two-factor sign-in?', 'After this your password alone signs you in.', 'Switch off',
    async (password, body, close) => {
      setMe((await api('POST', 'api/v1/totp/disable', { password })).user);
      close();
      toast('Two-factor sign-in is off', 'ok');
      onDone();
    });
}

// --- tokens: for a script, and for a screen on the wall ------------------------------------------

// Something that is shown once and has to be taken away: a token, a link.
function shownOnce(value, label) {
  const box = h('input', {
    type: 'text', readOnly: true, value, class: 'mono', spellcheck: false, 'aria-label': label, onfocus: event => event.target.select(),
  });
  const copy = h('button', { type: 'button' }, icon('copy'), 'Copy');
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(value);
      toast('Copied', 'ok');
    } catch {  // no clipboard access on a plain http address
      box.focus();
      box.select();
      toast('Press Ctrl+C to copy it', 'info');
    }
  });
  return h('div', { class: 'once' }, box, copy);
}

async function tokensTab(refresh, does) {
  const [{ tokens }, { devices }] = await Promise.all([api('GET', 'api/v1/tokens'), api('GET', 'api/v1/wall')]);
  does.append(
    h('button', { type: 'button', onclick: () => tokenDialog('display', devices, refresh) }, icon('tv'), 'Link for a wall screen'),
    h('button', { type: 'button', class: 'primary', onclick: () => tokenDialog('api', devices, refresh) }, icon('plus'), 'Token for a script'));
  const names = new Map(devices.map(device => [device.id, device.name]));
  const day = at => new Date(at * 1000).toLocaleDateString();
  const sees = token => (token.devices === null ? 'All KVMs'
    : [...(token.groups || []).map(group => `everything in ${group}`), ...token.devices.filter(id => names.has(id)).map(id => names.get(id))]
      .join(', ').replace(/^e/, 'E') || 'No KVMs');
  const takeBack = async token => {
    const sure = await confirmBox({
      title: `Take back "${token.name}"?`,
      message: token.kind === 'display'
        ? 'The screen that is showing with this link goes back to the sign-in page at once, and the link opens nothing any more.'
        : 'Whatever uses this token is refused from now on.',
      action: 'Take it back',
    });
    if (!sure) return;
    try {
      await api('DELETE', `api/v1/tokens/${token.id}`);
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    toast(`${token.name} taken back`, 'ok');
    refresh();
  };
  return [
    h('p', { class: 'intro' },
      'For using qKVM without a person signing in. A token lets a script look at the wall or act on machines; a link keeps ',
      'a screen on the wall showing, and brings it back by itself after a restart. Each has the machines it is for, neither can ',
      'change settings or accounts, and both are shown once when they are made.'),
    listed(tokens.length > 0 && h('table', { class: 'rows' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'For'), h('th', {}, 'Can use'), h('th', {}, 'Ends'), h('th', {}))),
      h('tbody', {}, tokens.map(token => h('tr', {},
        h('td', { class: 'wrap' }, token.name,
          h('div', { class: 'muted' }, token.used ? `Last used ${ago(Date.now() / 1000 - token.used)}` : 'Not used yet')),
        h('td', {}, token.kind === 'display' ? 'A wall screen' : `A script · ${ROLE_NAMES[token.role]}`),
        h('td', { class: 'wrap' }, sees(token)),
        h('td', {}, token.expires ? (token.expires * 1000 < Date.now() ? 'Run out' : day(token.expires)) : 'When taken back'),
        h('td', {}, h('button', { type: 'button', class: 'danger', onclick: () => takeBack(token) }, 'Take back')))))),
      'None yet.'),
  ];
}

function tokenDialog(kind, devices, onDone) {
  const display = kind === 'display';
  openDialog(display ? 'Link for a wall screen' : 'Token for a script', (body, close) => {
    const name = h('input', { type: 'text', required: true, maxLength: 60, placeholder: display ? 'Screen in the hall' : 'Nightly reboot of the build machines' });
    const role = h('select', {},
      h('option', { value: 'viewer' }, 'Viewer: look at the wall and the pictures'),
      h('option', { value: 'operator' }, 'Operator: look, and act on the machines'));
    const days = h('select', {}, [['', 'Until it is taken back'], ['30', '30 days'], ['90', '90 days'], ['365', 'A year']]
      .map(([value, label]) => h('option', { value }, label)));
    const machines = machinePicker(devices, null);
    const error = h('p', { class: 'error', hidden: true });
    const make = h('button', { type: 'submit', class: 'primary' }, display ? 'Make the link' : 'Make the token');
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(make, async () => {
          let made;
          try {
            made = await api('POST', 'api/v1/tokens', {
              name: name.value, kind, role: display ? 'viewer' : role.value, days: days.value ? Number(days.value) : null,
              ...machines.read(),
            });
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            return;
          }
          const here = `${location.origin}${location.pathname}`;
          body.replaceChildren(h('div', {}, display
            ? [
              h('p', {}, h('strong', {}, 'Open this address once in the browser of that screen. '),
                'It then shows the wall as a display, and comes back by itself after qKVM was restarted. It is not shown again.'),
              shownOnce(`${here}#display&key=${made.token}`, 'Display link'),
              h('p', { class: 'muted' }, 'Whoever has the address can look at these machines, and no more than look. Take it back under Tokens if a screen is given away.'),
            ]
            : [
              h('p', {}, h('strong', {}, 'Give this to the script. '), 'It is not shown again.'),
              shownOnce(made.token, 'Token'),
              h('p', { class: 'muted' }, 'Sent with every request, for example:'),
              h('pre', { class: 'mono wrap' }, `curl -H "Authorization: Bearer ${made.token}" ${here}api/v1/status`),
            ],
          h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: () => { close(); onDone(); } }, 'I have it'))));
        });
      },
    },
      field('Name', name, 'What it is for. Shown here and in the activity log.'),
      !display && field('May', role),
      machines.el,
      field('Works', days),
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), make)));
    name.focus();
  });
}

// --- alerts ----------------------------------------------------------------------------------------

// Numbers for a monitoring system (Prometheus and what reads its format), behind a token of their own.
// The parts of a wall that a file can hold, as the page names them.
const FILE_PARTS = { devices: 'KVMs and servers', actions: 'Saved actions', alerts: 'Alert settings', wall: 'Wall settings', signin: 'Identity provider' };

// Hand a file to the browser to save: `text` under `name`.
function saveAs(text, name) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const link = h('a', { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function exportDialog() {
  openDialog('Export to a file', (body, close) => {
    const parts = Object.entries(FILE_PARTS).map(([key, label]) => {
      const box = h('input', { type: 'checkbox', checked: true });
      return { key, box, row: check(box, label) };
    });
    // (Not 'new-password': beside the box for one's own password, a password manager takes the two for a
    // change of the wall's password, and offers to keep the file's passphrase as that.)
    const passphrase = passwordField('Passphrase for the file', { autocomplete: 'off', maxLength: 256 },
      'With a passphrase the file is encrypted, and holds the passwords of the devices, the saved texts, where alerts go and the client secret of the identity provider. Left empty, it is a plain file with none of those in it.');
    const own = passwordField('Your password', { autocomplete: 'current-password', required: true, maxLength: 256 });
    const error = h('p', { class: 'error', hidden: true });
    const make = h('button', { type: 'submit', class: 'primary' }, icon('download'), 'Download');
    const send = async () => {
      error.hidden = true;
      const wanted = parts.filter(part => part.box.checked).map(part => part.key);
      const fail = message => { error.textContent = message; error.hidden = false; };
      if (!wanted.length) return fail('Choose what the file is to hold.');
      const typed = passphrase.input.value;
      if (typed && typed.length < 10) return fail('The passphrase needs 10 characters or more. Leave it empty for a file without passwords.');
      let reply;
      const run = wallRun;  // (as in api(): an answer for an earlier wall ends no newer one)
      try {
        reply = await fetch('api/v1/export', {
          method: 'POST', cache: 'no-store', signal: AbortSignal.timeout(60000),
          headers: { 'X-QKVM': '1', 'Content-Type': 'application/json' },
          body: JSON.stringify({ password: own.input.value, passphrase: typed, parts: wanted }),
        });
      } catch {
        return fail('qKVM is not responding');
      }
      if (!reply.ok) {
        let said = null;
        try { said = await reply.json(); } catch { /* not JSON */ }
        if (reply.status === 401 && said?.code === 'unauthorized' && run === wallRun) sessionExpired();
        return fail(said?.message || `The file could not be made (HTTP ${reply.status})`);
      }
      const named = /filename="([A-Za-z0-9._-]+)"/.exec(reply.headers.get('content-disposition') || '');
      // A saved password or text that does not open any more (saved before the wall's password was reset,
      // or damaged in the settings file) is not in the file: said, since the file is kept for what is in it.
      const without = Number(reply.headers.get('x-qkvm-not-opened')) || 0;
      saveAs(await reply.text(), named ? named[1] : (typed ? 'qkvm-export.qkvm' : 'qkvm-export.json'));
      close();
      if (without) {
        toast(`Exported, without ${without === 1 ? 'one saved password or text that does' : `${without} saved passwords or texts that do`} not open any more. `
          + `qKVM's log says which. Give ${without === 1 ? 'it' : 'them'} again on the wall, then export once more.`, 'error');
      } else {
        toast(typed ? 'Exported. The file opens with its passphrase only: keep the two apart.' : 'Exported, without passwords', 'ok');
      }
    };
    body.append(h('form', { onsubmit: event => { event.preventDefault(); busy(make, send); } },
      h('div', {}, parts.map(part => part.row)),
      passphrase.el,
      own.el,
      h('p', { class: 'muted' }, 'Accounts, tokens and two-factor keys are not in the file: each belongs to the qKVM it was made on.'),
      error,
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        make)));
  });
}

function importDialog(onDone) {
  openDialog('Import from a file', (body, close) => {
    let text = '';
    const file = h('input', { type: 'file', accept: '.qkvm,.json,application/json' });
    const passphrase = passwordField('Passphrase of the file', { autocomplete: 'off', maxLength: 256 });
    passphrase.el.hidden = true;
    const error = h('p', { class: 'error', hidden: true });
    const found = h('div', {});
    const read = h('button', { type: 'submit', class: 'primary' }, 'Read the file');
    const take = h('button', { type: 'button', class: 'primary', hidden: true }, icon('upload'), 'Take in');
    const fail = message => { error.textContent = message; error.hidden = false; };
    let boxes = [];
    // What is read, shown and taken belongs to one choice of file and passphrase. Another file chosen while
    // the first was still being read by the server left the first one's summary on show, with a "Take in"
    // that took the second: somebody approved a list and got another. A newer choice outdates whatever is
    // still on its way (`turn`), and what is taken is what the summary on show was made from (`shown`).
    let turn = 0;
    let shown = null;
    const again = () => { turn += 1; shown = null; found.replaceChildren(); take.hidden = true; read.hidden = false; error.hidden = true; boxes = []; };
    file.addEventListener('change', async () => {
      again();
      const mine = turn;
      text = '';
      passphrase.el.hidden = true;
      const chosen = file.files[0];
      if (!chosen) return;
      // (The server writes a plain file of up to four million characters, and a sealed one a third larger: it
      // has the last word on what is too large. This only keeps a film or a disk image from being read in.)
      if (chosen.size > 8000000) return fail('The file is larger than anything qKVM writes.');
      const read = await chosen.text();
      if (mine !== turn) return;  // another file was chosen while this one was being read
      text = read;
      // An encrypted file says so in the open: only then is there a passphrase to ask for.
      try { passphrase.el.hidden = !('sealed' in JSON.parse(text)); } catch { passphrase.el.hidden = true; }
      if (!passphrase.el.hidden) passphrase.input.focus();
    });
    const sent = () => ({ file: text, passphrase: passphrase.el.hidden ? '' : passphrase.input.value });
    const look = async () => {
      error.hidden = true;
      if (!text) return fail('Choose a file first.');
      const mine = turn;
      const asked = sent();
      let there;
      try {
        there = await api('POST', 'api/v1/import/read', asked, 60000);
      } catch (ex) {
        if (mine !== turn) return;
        if (ex.code === 'passphrase_needed') passphrase.el.hidden = false;
        return fail(ex.message);
      }
      if (mine !== turn) return;  // the answer is about a file that is no longer the one chosen
      shown = asked;
      const row = (key, label, hint, on) => {
        const box = h('input', { type: 'checkbox', checked: on, disabled: !on });
        boxes.push({ key, box });
        return check(box, label, hint);
      };
      // Everything that is about to be taken is said, each device and each action by itself: a file may come
      // from somebody else, with names one knows on addresses, console links and texts that are the writer's.
      const listed = lines => h('div', { class: 'picklist' }, lines);
      const hostOf = address => { try { return new URL(address).host; } catch { return address; } };
      const ofDevice = device => h('div', {}, h('strong', {}, device.name), ` · ${device.host}`,
        [device.tls === 'insecure' && 'its certificate is not checked', device.tls === 'system' && 'its certificate is checked against the public list',
          !device.password && 'no password', device.open_url && `console link to ${hostOf(device.open_url)}`, device.group && `group ${device.group}`,
        ].filter(Boolean).map(note => ` · ${note}`).join(''));
      const ofAction = action => {
        const typed = h('code', { hidden: true }, action.text);
        const show = h('button', { type: 'button', class: 'link' }, 'show what it types');
        show.addEventListener('click', () => { typed.hidden = !typed.hidden; show.textContent = typed.hidden ? 'show what it types' : 'hide it'; });
        return h('div', {}, h('strong', {}, action.name), action.kind === 'keys' ? ` · presses ${keysLabel(action.keys)}` : ' · types a text',
          action.enter && ', then Enter', action.danger && ' · asks before it runs', action.kind === 'text' && ' · ', action.kind === 'text' && show, typed);
      };
      const rows = [];
      if (there.devices) {
        const fresh = there.devices.filter(device => device.new);
        const twins = there.devices.filter(device => device.same_as);
        const here = there.devices.length - fresh.length - twins.length;
        rows.push(row('devices', `KVMs and servers: ${fresh.length} to add`,
          [here ? `${here} are on this wall already and stay as they are.` : '',
            twins.length ? `${twins.length} are left out as the same device as one that is here or earlier in the file (${twins.slice(0, 3).map(device => `${device.name}: ${device.same_as}`).join('; ')}${twins.length > 3 ? '; ...' : ''}).` : '',
          ].filter(Boolean).join(' '), fresh.length > 0));
        if (fresh.length) rows.push(listed(fresh.map(ofDevice)));
      }
      if (there.actions) {
        const fresh = there.actions.filter(action => action.new);
        rows.push(row('actions', `Saved actions: ${fresh.length} to add`,
          there.actions.length > fresh.length ? `${there.actions.length - fresh.length} are left out: an action of that name is here already.` : '', fresh.length > 0));
        if (fresh.length) rows.push(listed(fresh.map(ofAction)));
      }
      if (there.alerts) {
        const KINDS_TOLD = { offline: 'went offline', no_signal: 'lost its picture', problem: 'has a problem', recovered: 'is over' };
        const about = there.alerts.kinds.map(kind => KINDS_TOLD[kind] || kind).join(', ') || 'nothing';
        rows.push(row('alerts', 'Alert settings',
          `Replaces what is set here: alerts ${there.alerts.enabled ? 'on' : 'off'}, told about: ${about}. ${there.alerts.address ? `They will go to ${there.alerts.host}, the address in the file.` : 'The address this wall sends them to is kept.'}`, true));
        boxes[boxes.length - 1].box.checked = false;  // what replaces something is asked for, not assumed
      }
      if (there.wall && Object.keys(there.wall).length) {
        rows.push(row('wall', 'Wall settings', `Replaces what is set here: ${[
          there.wall.interval && `a picture every ${there.wall.interval} s`,
          there.wall.update_check !== undefined && (there.wall.update_check ? 'asks once a day whether there is a newer version' : 'does not ask for newer versions'),
        ].filter(Boolean).join(', ')}.`, true));
        boxes[boxes.length - 1].box.checked = false;
      }
      if (there.signin) {
        const gives = there.signin.roles.map(each => `${each.group}: ${ROLE_NAMES[each.role] || each.role}`).join(', ') || 'no group';
        rows.push(row('signin', 'Identity provider', `Replaces what is set here: ${there.signin.issuer || 'no issuer'}, client ${there.signin.client_id || 'none'}`
          + `${there.signin.password ? ' with its secret' : ''}; groups and roles: ${gives}${there.signin.anyone ? `; anybody else as ${ROLE_NAMES[there.signin.anyone]}` : ''}`
          + `${there.signin.domain ? `; only email addresses at ${there.signin.domain}` : ''}. Taken in switched off: switch it on under Accounts, where the provider is asked first.`, true));
        boxes[boxes.length - 1].box.checked = false;
      }
      // (Only what is there: handed a `false`, the browser writes the word.)
      found.replaceChildren(...[
        h('p', { class: 'muted' }, [
          there.encrypted ? 'An encrypted file' : 'A plain file',
          there.program && `made by qKVM ${there.program}`,
          there.made ? `on ${new Date(there.made * 1000).toLocaleDateString()}` : '',
        ].filter(Boolean).join(', ') + '.'),
        !there.encrypted && there.secrets && h('div', { class: 'note warn' }, 'This file holds passwords in plain text. Whoever wrote it chose to; delete it once it is taken in.'),
        h('div', {}, rows),
        there.left_out.length > 0 && h('div', { class: 'note warn' },
          `${there.left_out.length} ${there.left_out.length === 1 ? 'entry was' : 'entries were'} left out: `, there.left_out.slice(0, 5).join('; '), there.left_out.length > 5 ? '...' : ''),
        !rows.length && h('p', {}, 'There is nothing in this file to take in.'),
      ].filter(Boolean));
      read.hidden = true;
      take.hidden = !boxes.some(part => !part.box.disabled);
    };
    take.addEventListener('click', () => busy(take, async () => {
      error.hidden = true;
      const wanted = boxes.filter(part => part.box.checked).map(part => part.key);
      if (!wanted.length) return fail('Tick what is to be taken in.');
      if (!shown) return fail('Read the file first.');
      let done;
      try {
        done = await api('POST', 'api/v1/import', { ...shown, take: wanted }, 120000);
      } catch (ex) {
        return fail(ex.message);
      }
      close();
      toast([`${done.devices} ${done.devices === 1 ? 'device' : 'devices'} added`, done.actions ? `${done.actions} saved actions` : '',
        done.alerts ? 'alert settings replaced' : '', done.wall ? 'wall settings replaced' : '', done.signin ? 'identity provider replaced (switched off)' : ''].filter(Boolean).join(', '), 'ok');
      onDone();
    }));
    passphrase.input.addEventListener('input', () => { if (!read.hidden) return; again(); });
    body.append(h('form', { onsubmit: event => { event.preventDefault(); if (!read.hidden) busy(read, look); } },
      field('File', file, 'A .qkvm or .json file that qKVM exported.'),
      passphrase.el,
      found,
      error,
      h('div', { class: 'actions' },
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        read,
        take)));
  });
}

async function filesTab(refresh, does) {
  const toFile = h('button', { type: 'button' }, icon('download'), 'Export...');
  toFile.addEventListener('click', exportDialog);
  const fromFile = h('button', { type: 'button', class: 'primary' }, icon('upload'), 'Import...');
  fromFile.addEventListener('click', () => importDialog(() => { refresh(); reloadWall(); }));
  does.append(toFile, fromFile);
  return [
    h('p', { class: 'intro' }, 'The KVMs and servers on this wall, the saved actions and the alert settings can be written to a file, and a file can be taken in here or on another qKVM.'),
    block('A file is one of two kinds',
      setting('Encrypted (.qkvm)', 'Made with a passphrase you choose. It holds the passwords of the devices, the saved texts and the address alerts go to, and opens with that passphrase only.'),
      setting('Plain (.json)', 'Made without a passphrase. The same, with every password and saved text left out: its devices ask for their password where they are taken in.')),
    block('Taking a file in',
      setting('Adds what is not here yet', 'Nothing on this wall is changed or removed by it. The alert and wall settings are replaced only where you tick them.')),
    h('p', { class: 'footnote' }, 'Accounts, tokens, two-factor keys and the recovery key are in no such file: each belongs to the qKVM it was made on. To keep a whole qKVM, accounts and all, keep a copy of its data folder.'),
  ];
}

// --- backups of the whole wall (backup.py) --------------------------------------------------------------------------

// The recovery kit of a backup key, as the wall shows it the once it is made: its text, to print or to save as a file. The
// key is in nothing else the page keeps: once this is closed, it is gone from the page.
function backupKitView(made) {
  const kit = h('pre', { class: 'kit', 'aria-label': 'Recovery kit' }, made.kit);
  const print = h('button', { type: 'button' }, icon('printer'), 'Print');
  print.addEventListener('click', () => {
    const root = document.documentElement;
    root.classList.add('printing-kit');  // (only the kit is printed: see app.css)
    window.addEventListener('afterprint', () => root.classList.remove('printing-kit'), { once: true });
    window.print();
  });
  const save = h('button', { type: 'button' }, icon('download'), 'Save as a file');
  save.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([made.kit], { type: 'text/plain' }));
    const link = h('a', { href: url, download: `qkvm-backup-kit-${made.id}.txt` });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  return h('div', { class: 'recovery' },
    h('p', {}, 'This is the backup key\'s recovery kit. It is all it takes to restore a backup on a new computer, and it is shown only now.'),
    kit,
    h('div', { class: 'actions left' }, print, save),
    h('p', { class: 'muted' }, 'Whoever has it and a backup has every device password in it: keep it as a password is kept, printed and put away or in a password manager, not on this computer and not in the folder of the backups.'));
}

function backupKeyDialog(first, onDone) {
  askPassword(first ? 'Make the backup key' : 'Make a new backup key',
    first ? 'The key every backup is encrypted with. Its recovery kit is shown once, next: print it or save it.'
      : 'Backups made from now on open with the new kit only. Those made before open with the kit before: keep it for as long as you keep them.',
    first ? 'Make the key' : 'Make a new key',
    async (password, body, close) => {
      const made = await api('POST', 'api/v1/backups/key', { password });
      body.replaceChildren(backupKitView(made), h('div', { class: 'actions' },
        h('button', { type: 'button', class: 'primary', onclick: close }, 'I have kept it')));
      // Out of the page the moment the box closes, however it is closed (here, its X, Escape): not while it fades.
      body.closest('dialog').addEventListener('close', () => { body.replaceChildren(); onDone(); }, { once: true });
    });
}

async function backupsTab(refresh, does) {
  const state = await api('GET', 'api/v1/backups');
  const when = at => new Date(at * 1000).toLocaleString();
  const on = h('input', { type: 'checkbox', checked: state.enabled, disabled: !state.key });
  const folder = h('input', {
    type: 'text', spellcheck: false, autocomplete: 'off', value: state.folder, maxLength: 1000,
    placeholder: navigator.platform?.startsWith('Win') ? 'D:\\qkvm-backups' : '/srv/qkvm-backups',
  });
  const hour = h('select', {}, Array.from({ length: 24 }, (_, at) => h('option', { value: String(at), selected: at === state.hour }, `${String(at).padStart(2, '0')}:00`)));
  const keep = h('input', { type: 'number', min: 1, max: 365, step: 1, value: String(state.keep), required: true });
  const history = h('input', { type: 'checkbox', checked: state.history });
  const form = h('form', {
    id: 'backups-form',
    onsubmit: event => {
      event.preventDefault();
      busy(save, async () => {
        try {
          await api('PUT', 'api/v1/backups', { enabled: on.checked, folder: folder.value, hour: Number(hour.value), keep: Number(keep.value), history: history.checked });
        } catch (ex) {
          toast(ex.message, 'error');
          return;
        }
        toast('Backup settings saved', 'ok');
        refresh();
      });
    },
  },
    block('Every day',
      check(on, 'Back up every day', state.key ? 'At the hour below, by the clock of the computer qKVM runs on.' : 'Make the backup key first, below.'),
      field('Folder', folder, 'A whole path on the computer qKVM runs on: another disk, a mounted share, or a folder another tool copies elsewhere. Not the data folder.'),
      field('At', hour),
      field('Keep', keep, 'Backups kept. The oldest go once a new one is written and read back whole.'),
      check(history, 'With the history', 'What the wall saw of each machine. It can be large, and a wall comes back without it.')));
  const save = saves(form);
  // Each waited for as long as the wall gives it, and half a minute more: Back up now a minute before it answers that the run
  // goes on, Verify ten minutes before it says the folder does not answer. (With the ordinary 30 s, a Verify of 31 s was said
  // to have taken too long and what it found was lost, and "Still being made" was never reached.) After a wait that ran out
  // all the same, the section is read again: the run, or the folder, may have answered meanwhile.
  const waits = state.waits || { run: 60, verify: 600 };
  const now = h('button', { type: 'button', disabled: !state.key || !state.folder || state.running }, icon('download'), 'Back up now');
  now.addEventListener('click', () => busy(now, async () => {
    let done;
    try {
      done = await api('POST', 'api/v1/backups/run', undefined, (waits.run + 30) * 1000);
    } catch (ex) {
      toast(ex.message, 'error');
      if (ex.code === 'timeout') refresh();
      return;
    }
    if (done.running) toast('Still being made: the last run below says how it went, in a moment', 'info');
    else if (done.ok) toast(`Backup made: ${done.name}`, 'ok');
    else toast(`No backup was made: ${done.error}`, 'error');
    refresh();
  }));
  does.append(now, save);

  const last = state.last;
  // (Where the backup last made is not in the folder backups go to now, saved since: said where it is.)
  const elsewhere = last && last.name && !state.latest && last.folder && last.folder !== state.folder ? ` It is in ${last.folder}, not in the folder backups go to now.` : '';
  const lastSaid = state.running ? 'Being made just now.'
    : !last ? 'None yet.'
      : last.ok ? `${when(last.at)}: ${last.name}, ${bytesText(last.size)}.${elsewhere}`
        : `${when(last.at)}: no backup was made. ${last.error}${last.good ? ` The last one made is from ${when(last.good)}.` : ''}`;
  const checked = h('div', { class: 'made' });  // what Verify found, for as long as this section stays open
  const verify = h('button', { type: 'button', disabled: !state.latest || !state.key }, 'Verify');
  verify.addEventListener('click', () => busy(verify, async () => {
    let held;
    try {
      held = await api('POST', 'api/v1/backups/verify', undefined, (waits.verify + 30) * 1000);
    } catch (ex) {
      if (ex.code === 'timeout') {  // (said where it stays, and the section read again)
        toast(ex.message, 'error');
        refresh();
        return;
      }
      checked.replaceChildren(h('p', { class: 'error' }, ex.message));
      return;
    }
    const parts = [
      `${held.devices} ${held.devices === 1 ? 'machine' : 'machines'}`, `${held.accounts} ${held.accounts === 1 ? 'account' : 'accounts'}`,
      `${held.secrets} saved ${held.secrets === 1 ? 'secret' : 'secrets'}${held.not_opening ? `, ${held.not_opening} of them not opening` : ', each opening'}`,
      `the activity log (${bytesText(held.activity_bytes)})`, held.history === null ? 'no history' : `the history (${bytesText(held.history)})`,
    ];
    checked.replaceChildren(h('div', { class: 'note' }, h('strong', {}, `${held.name} reads back whole.`), ` Made ${when(held.made)} by qKVM ${held.program}: ${parts.join(', ')}.`));
  }));
  const keyLine = state.key
    ? setting('Backup key', `Made ${when(state.key.made)}, known as ${state.key.id}. Its recovery kit was shown when it was made, and is not shown again.`,
      h('button', { type: 'button', onclick: () => backupKeyDialog(false, refresh) }, 'Make a new key'))
    // (A button of its line, at its right, as every line's: what the section does as a whole stays in its first line, the same
    // buttons in the same place whether there is a key or not.)
    : setting('Backup key', 'None yet. Every backup is encrypted with it, and its recovery kit, shown once, is all it takes to restore one.',
      h('button', { type: 'button', onclick: () => backupKeyDialog(true, refresh) }, 'Make the backup key'));
  // Backups of another key in the folder (another wall's, or this wall's before its key was made new), as the last run
  // found them: never touched here, and said, since nothing else would say why they stay.
  const others = state.others ? h('div', { class: 'note warn' }, h('strong', {}, `The folder also holds ${state.others} ${state.others === 1 ? 'backup' : 'backups'} of another key.`),
    ' Another wall\'s, or this wall\'s from before its key was made new: qKVM never touches them. Delete them yourself when they are no longer wanted.') : null;
  // Runs their hour cut off that still wait for their folders (a share whose server is gone): each holds a thread until its
  // folder answers, and none is begun into that folder meanwhile. Said, with what frees them.
  const waiting = (state.waiting || []).length ? h('div', { class: 'note warn' },
    h('strong', {}, `A backup cut off after its hour is still waiting for ${state.waiting.map(each => each.folder).join(', ')}.`),
    ` It has waited since ${when(Math.min(...state.waiting.map(each => each.since)))} and holds a thread of qKVM's until that folder answers; `
    + 'none is begun into it meanwhile, and backups into another folder go on. A restart of qKVM frees it.') : null;
  return [
    h('p', { class: 'intro' }, 'An encrypted copy of the whole wall, made every day: its machines and their passwords, accounts, alerts, '
      + 'the activity log and, where you choose, the history. It opens with the backup key\'s recovery kit and nothing else.'),
    waiting,
    others,
    block('Key', keyLine),
    form,
    block('As it is now',
      setting('Last run', null, h('span', { class: last && !last.ok && !state.running ? 'value error' : 'value' }, lastSaid)),
      setting('Next', null, h('span', { class: 'value' }, state.next ? when(state.next) : 'Not by the clock: backups are off.')),
      setting('Latest backup', state.latest ? `${state.latest.name}, ${bytesText(state.latest.size)}` : 'None in the folder.', verify)),
    checked,
    h('p', { class: 'footnote' }, 'To restore, on a new computer: python -m qkvm --restore BACKUP_FILE --backup-key KIT_FILE --data-dir NEW_FOLDER. '
      + 'The guide\'s chapter Backups says how, and what a backup does not protect against.'),
  ];
}

async function metricsTab(refresh, does) {
  const state = await api('GET', 'api/v1/metrics');
  const address = new URL('metrics', document.baseURI).href;
  const shown = h('div', { class: 'made' });  // the token, for as long as this section stays open after it was made
  const make = h('button', { type: 'button', class: 'primary' }, state.enabled ? 'Make a new token' : 'Switch on and make a token');
  make.addEventListener('click', () => busy(make, async () => {
    if (state.enabled && !(await confirmBox({
      title: 'Make a new token?',
      message: 'The token in use now stops working at once. Whatever collects the metrics has to be given the new one.',
      action: 'Make a new token',
    }))) return;
    let made;
    try {
      made = await api('POST', 'api/v1/metrics/token');
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    state.enabled = true;
    make.textContent = 'Make a new token';
    off.hidden = false;
    how.textContent = 'On. The token was made just now.';
    const once = shownOnce(made.token, 'Metrics token');
    shown.replaceChildren(
      h('div', { class: 'note' }, h('strong', {}, 'This token is shown once.'), ' qKVM keeps only what it needs to recognise it.'),
      once,
      h('p', { class: 'muted' }, 'For Prometheus, in the job that collects from qKVM:'),
      h('pre', { class: 'notes' }, `metrics_path: /metrics\nauthorization:\n  credentials: ${made.token}\nstatic_configs:\n  - targets: ['${location.host}']`));
    $('input', once).focus();
  }));
  const off = h('button', { type: 'button', class: 'danger', hidden: !state.enabled }, 'Switch off');
  off.addEventListener('click', () => busy(off, async () => {
    try {
      await api('DELETE', 'api/v1/metrics/token');
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    toast('Metrics are off', 'ok');
    refresh();
  }));
  does.append(off, make);
  const how = h('small', {}, state.enabled ? `On. The token was made ${ago(Date.now() / 1000 - state.created)}.` : 'Off: the address answers nobody.');
  return [
    h('p', { class: 'intro' }, 'A monitoring system can collect the state of the wall from qKVM: how many machines are online, and for each one '
      + 'whether it answers, whether it has a picture, when it was last heard from and how warm it is.'),
    shown,
    block(null,
      h('div', { class: 'setting' }, h('div', { class: 'what' }, h('strong', {}, 'Collected from'), how), h('div', { class: 'does' }, h('code', {}, address)))),
    h('p', { class: 'footnote' }, 'It is given to whoever sends the token, without signing in, so the token is to be kept like a password. '
      + 'It lets its holder read what is listed above and nothing else. While metrics are on, qKVM goes on watching the machines '
      + 'after the last person has signed out, as it does for alerts.'),
  ];
}

// --- alerts on this browser, by Web Push (webpush.py) ---------------------------------------------------------------

// The worker that shows them, in a scope that holds no page: no request of the wall's passes through it.
const PUSH_WORKER = 'static/push.js';
const PUSH_SCOPE = 'static/push/';
const PUSH_WORKER_STATES = ['activated', 'redundant'];
const PUSH_SERVICES = [['.push.apple.com', 'Apple'], ['.googleapis.com', 'Google'], ['.mozilla.com', 'Mozilla'], ['.notify.windows.com', 'Microsoft']];

// Whose push service a browser is reached through, by its name: "Google" for fcm.googleapis.com.
function pushService(host) {
  const found = PUSH_SERVICES.find(([end]) => `.${host}`.endsWith(end));
  return found ? found[1] : host;
}

// What this browser is, for the list of those told the alerts: "Chrome on Android".
function browserName() {
  const said = navigator.userAgent;
  const kind = /Edg\//.test(said) ? 'Edge' : /Firefox\/|FxiOS/.test(said) ? 'Firefox' : /Chrome\/|CriOS/.test(said) ? 'Chrome' : /Safari\//.test(said) ? 'Safari' : 'A browser';
  const on = /iPhone/.test(said) ? 'iPhone' : /iPad/.test(said) ? 'iPad' : /Android/.test(said) ? 'Android'
    : /Windows/.test(said) ? 'Windows' : /Mac OS X/.test(said) ? 'a Mac' : /Linux/.test(said) ? 'Linux' : '';
  return on ? `${kind} on ${on}` : kind;
}

function keyBytes(text) {
  const plain = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4));
  return Uint8Array.from(plain, ch => ch.charCodeAt(0));
}

function sameKey(buffer, bytes) {
  if (!buffer) return false;
  const have = new Uint8Array(buffer);
  return have.length === bytes.length && have.every((byte, at) => byte === bytes[at]);
}

// Why this browser cannot be told the alerts, in words; '' where it can.
function pushUnfit() {
  if (!window.isSecureContext) {
    return 'The wall is not reached over HTTPS here. A browser takes alerts only from a wall with a certificate it trusts.';
  }
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    return /iPhone|iPad/.test(navigator.userAgent)
      ? 'On an iPhone or iPad: add the wall to the Home Screen (Share, Add to Home Screen), open it from there, and turn alerts on there.'
      : 'This browser cannot be told alerts by Web Push.';
  }
  return '';
}

// The worker's registration: the one there is, or (with `make`) a new one, once it has started.
async function pushRegistration(make) {
  const scope = new URL(PUSH_SCOPE, location.href).href;
  let registration = await navigator.serviceWorker.getRegistration(scope);
  if (registration?.scope !== scope) {
    if (!make) return null;
    registration = await navigator.serviceWorker.register(PUSH_WORKER, { scope: PUSH_SCOPE });
  }
  // (A worker's own words for where it is, which are no tile's: 'activated' once it runs, 'redundant' where it never will.)
  const [running, never] = PUSH_WORKER_STATES;
  const worker = registration.active || registration.waiting || registration.installing;
  if (worker && worker.state !== running) {
    await new Promise((resolve, reject) => {
      const late = setTimeout(() => reject(new Error('The worker that shows the alerts did not start')), 15000);
      const look = () => {
        if (worker.state === running) { clearTimeout(late); resolve(); }
        if (worker.state === never) { clearTimeout(late); reject(new Error('The worker that shows the alerts did not start')); }
      };
      worker.addEventListener('statechange', look);
      look();
    });
  }
  return registration;
}

// This browser's subscription to the wall's key, where it has one.
async function pushSubscription(key) {
  try {
    const registration = await pushRegistration(false);
    const subscription = registration && await registration.pushManager.getSubscription();
    return subscription && key && sameKey(subscription.options?.applicationServerKey, keyBytes(key)) ? subscription : null;
  } catch {
    return null;
  }
}

// "This browser", and the list of the browsers told the alerts: the account's own, and for an admin everybody's.
async function pushBlocks(refresh) {
  let pushed;
  try {
    pushed = await api('GET', 'api/v1/push');
  } catch (ex) {
    return [block('Phones and browsers', setting('This browser', ex.message))];
  }
  const unfit = pushUnfit();
  const ours = prefs.get('push', '');
  const thisOne = pushed.browsers.find(browser => browser.id === ours && browser.mine);
  const subscription = unfit ? null : await pushSubscription(pushed.key);
  const on = Boolean(thisOne && subscription);
  const button = (label, name, work, kind = '') => {
    const made = h('button', { type: 'button', class: kind }, icon(name), label);
    made.addEventListener('click', () => busy(made, work));
    return made;
  };
  const turnOn = button('Turn on', 'bell', async () => {
    // Asked first, in the press itself: an iPhone asks for it only there.
    const allowed = Notification.requestPermission();
    try {
      const [answer, registration] = await Promise.all([allowed, pushRegistration(true)]);
      if (answer !== 'granted') {
        toast('This browser was not allowed to show notifications for the wall. Allow them in its settings for this site, then press again.', 'error');
        return;
      }
      const key = pushed.key || (await api('POST', 'api/v1/push/key')).key;
      const bytes = keyBytes(key);
      let had = await registration.pushManager.getSubscription();
      if (had && !sameKey(had.options?.applicationServerKey, bytes)) {
        await had.unsubscribe();  // (to a key the wall no longer has)
        had = null;
      }
      const made = had || await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytes });
      const said = made.toJSON();
      const kept = await api('POST', 'api/v1/push', { endpoint: said.endpoint, keys: said.keys, name: browserName(), key });
      prefs.set('push', kept.id);
    } catch (ex) {
      toast(ex instanceof ApiError ? ex.message : `This browser could not be turned on: ${ex.message}`, 'error');
      return;
    }
    toast('This browser is told the alerts now', 'ok');
    refresh();
  });
  const test = button('Send a test', 'zap', async () => {
    try {
      await api('POST', `api/v1/push/${thisOne.id}/test`);
    } catch (ex) {
      toast(ex.message, 'error');
      refresh();
      return;
    }
    toast('Test alert sent: it shows here in a moment', 'ok');
  });
  const remove = async browser => {
    try {
      await api('DELETE', `api/v1/push/${browser.id}`);
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    if (browser.id === ours) {
      prefs.set('push', '');
      await subscription?.unsubscribe().catch(() => {});
    }
    toast(`${browser.name} is told the alerts no more`, 'ok');
    refresh();
  };
  const off = button('Turn off', 'x', () => remove(thisOne));
  const offWall = pushed.alerts ? '' : ' Alerts are off on this wall just now: an admin switches them on.';
  const here = unfit
    ? setting('This browser', unfit)
    : on
      ? setting('This browser', `On, as ${thisOne.name}, through ${pushService(thisOne.service)}.${offWall}`, test, off)
      : setting('This browser', `Off. Turned on, it shows the alerts of the machines you may see, with the wall closed too.${offWall}`, turnOn);
  const everybody = pushed.browsers.some(browser => !browser.mine);
  const day = at => new Date(at * 1000).toLocaleDateString();
  return [
    block('Phones and browsers', here),
    block('Browsers told the alerts', pushed.browsers.length
      ? h('table', { class: 'rows' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Browser'), everybody && h('th', {}, 'Account'), h('th', {}, 'Last alert'), h('th', {}))),
        h('tbody', {}, pushed.browsers.map(browser => h('tr', {},
          h('td', { class: 'wrap' }, browser.name, browser.id === ours && on && h('span', { class: 'muted' }, ' (this one)'),
            h('div', { class: 'muted' }, `Through ${pushService(browser.service)}, since ${day(browser.created)}`)),
          everybody && h('td', {}, browser.account),
          h('td', { class: 'wrap' }, browser.last_error ? h('span', { class: 'error' }, browser.last_error)
            : browser.last_sent ? ago(Date.now() / 1000 - browser.last_sent) : 'None yet'),
          h('td', {}, h('button', { type: 'button', class: 'danger', onclick: () => remove(browser) }, 'Remove'))))))
      : h('p', { class: 'nothing' }, 'No browser is told the alerts yet.')),
  ];
}

const PUSH_LIMITS = 'Alerts on a phone: the wall has to be reached over HTTPS, with a certificate the phone trusts; on an iPhone or iPad '
  + 'it has to be added to the Home Screen and opened from there. They pass, encrypted, through the push service of the browser\'s maker '
  + '(Apple\'s, Google\'s, Mozilla\'s or Microsoft\'s), which cannot read them: a machine\'s name and what happened, nothing more.';

// The places alerts go (0.4.0): each in its own box, of one size whatever its kind, its list of what it is told scrolling.
// Every address, key, token and password is typed in and never shown again: the box says whether one is saved.
const DESTINATION_HINTS = {
  email: 'Mail through your own mail server, or Gmail with an app password: STARTTLS on port 587, or TLS on 465.',
  resend: 'Mail through Resend, by its API key. The sender has to be of a domain you verified there.',
  m365: 'Mail from one mailbox of Microsoft 365, sent by an application of yours that may do nothing else. The guide has the steps in Microsoft Entra and Exchange Online.',
  slack: 'A Slack incoming webhook (Apps, Incoming Webhooks), or a service that takes Slack\'s messages.',
  teams: 'A Teams Workflows webhook (Workflows, "Post to a channel when a webhook request is received"). The retired Office 365 connectors take nothing any more.',
  googlechat: 'A webhook of a Google Chat space (the space\'s menu, Apps & integrations, Webhooks). The account has to be one of Google Workspace.',
  telegram: 'A bot (from BotFather) and the chat it writes to: its number, -100... for a group or a channel, or a channel\'s @name.',
  discord: 'A Discord webhook (Server Settings, Integrations, Webhooks).',
  matrix: 'A room of a Matrix server: the homeserver, the access token of an account that has joined the room, and the room\'s ID. Sent without end-to-end encryption.',
  pagerduty: 'An integration of the Events API v2 on a PagerDuty service: its routing key. A problem opens an incident, "back to normal" resolves it.',
  pushover: 'Pushover, on phones and desktops: the API token of an application you make there, and your user key or the key of a group.',
  ntfy: 'An ntfy topic: on ntfy.sh, or on a server of your own, with an access token where it asks for one.',
  gotify: 'A Gotify server of your own: its address, and the token of an application you make there (Apps, not Clients).',
  webhook: 'Any address that takes a JSON POST. Each alert is signed by the Standard Webhooks scheme, with a secret shown once.',
};
// What the box calls a kind's address and its token, where not "Address" and "Access token".
const DESTINATION_ADDRESS = { matrix: 'Homeserver address', gotify: 'Server address' };
const DESTINATION_TOKEN = { gotify: 'Application token' };
const LEVEL_NAMES = { info: 'Everything', warning: 'Warnings and worse', error: 'Errors and worse', critical: 'Critical only' };
const DAY_NAMES = { mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat', sun: 'Sun' };
const REMIND_NAMES = { 0: 'Never', 30: 'Every 30 minutes', 60: 'Every hour', 120: 'Every 2 hours', 240: 'Every 4 hours', 480: 'Every 8 hours', 1440: 'Once a day' };

const minuteText = minute => (minute < 0 ? '' : `${String(Math.floor(minute / 60) % 24).padStart(2, '0')}:${String(minute % 60).padStart(2, '0')}`);
const minuteOf = text => {
  const found = /^(\d{1,2}):(\d{2})$/.exec(text || '');
  return found ? Number(found[1]) * 60 + Number(found[2]) : -1;
};

// Mail through Microsoft 365: whose application it is (its secret is asked for again where that is another), the day its secret
// ends, and the mailbox. Each is called as Microsoft Entra's pages call it.
const MICROSOFT_CLOUDS = {
  global: 'Worldwide, and US government GCC', gcc_high: 'US government GCC High', dod: 'US government DoD', china: 'China (21Vianet)',
};

function microsoftFields(config, fields, secret, askAgain, saved) {
  const input = props => h('input', { type: 'text', autocomplete: 'off', spellcheck: false, ...props });
  const tenant = input({ value: config.tenant || '', maxLength: 253, placeholder: 'example.onmicrosoft.com' });
  const client = input({ value: config.client_id || '', maxLength: 40, placeholder: '00001111-aaaa-2222-bbbb-3333cccc4444' });
  const value = secret('Client secret', saved, { maxLength: 200 });
  const expires = h('input', { type: 'date', value: config.secret_expires || '', required: true });
  const cloud = h('select', {}, Object.entries(MICROSOFT_CLOUDS).map(([key, label]) => h('option', { value: key }, label)));
  cloud.value = config.cloud || 'global';
  const mailbox = input({ value: config.sender || '', maxLength: 320, placeholder: 'alerts@example.com' });
  const to = input({ value: (config.to || []).join(', '), maxLength: 1000, placeholder: 'ops@example.com, oncall@example.com' });
  Object.assign(fields, {
    tenant: () => tenant.value.trim(), client_id: () => client.value.trim(), client_secret: () => value.input.value.trim(), cloud: () => cloud.value,
    secret_expires: () => expires.value, sender: () => mailbox.value.trim(), to: () => to.value.split(/[,;\s]+/).filter(Boolean),
  });
  const same = (typed, kept) => typed.trim().toLowerCase() === (kept || '').toLowerCase();
  const sync = askAgain(value, () => !same(tenant.value, config.tenant) || !same(client.value, config.client_id) || cloud.value !== (config.cloud || 'global'), saved);
  for (const each of [tenant, client, cloud]) each.addEventListener('input', sync);
  return [
    field('Tenant', tenant, 'The Directory (tenant) ID of the application\'s page in Microsoft Entra, or a domain of the tenant.'),
    field('Application ID', client, 'The Application (client) ID on the same page.'),
    h('div', {}, value.el, h('small', { class: 'muted' }, 'Its value, which Microsoft Entra shows once, when it is made: not its ID. Stored encrypted, and never shown again.')),
    field('The secret ends', expires, 'The day beside the secret (Expires). qKVM says so by mail 30, 14, 7, 3 and 1 days before, while it still can.'),
    field('Microsoft\'s cloud', cloud),
    field('Mailbox', mailbox, 'The mailbox the alerts are sent from, by its address alone.'),
    field('To', to, 'Up to ten addresses.'),
  ];
}

// How long a client secret still lasts, from a month before its end on.
function secretEnds(place) {
  const days = place.secret_days;
  if (days === null || days === undefined || days > 30) return null;
  const on = place.config.secret_expires;
  const said = days < 0 ? `Its client secret ended on ${on}: enter a new one`
    : `Its client secret ends ${days === 0 ? 'today' : `in ${days} day${days === 1 ? '' : 's'}`} (${on})`;
  return h('div', { class: days > 7 ? 'muted' : 'error' }, said);
}

function destinationDialog(kind, place, catalog, devices, onDone) {
  const editing = Boolean(place);
  const config = place?.config || {};
  openDialog(editing ? `Edit ${place.name || catalog.kinds[kind]}` : `Add ${catalog.kinds[kind]}`, (body, close) => {
    const input = (props = {}) => h('input', { type: 'text', autocomplete: 'off', spellcheck: false, ...props });
    const secret = (label, saved, props = {}) => passwordField(label, {
      autocomplete: 'off', maxLength: 500, placeholder: saved ? 'Saved. Enter another to replace it.' : '', ...props,
    });
    const name = input({ value: place?.name || '', maxLength: 80, placeholder: catalog.kinds[kind] });
    const fields = {};
    const own = [];
    const savedSecret = editing && !place.last_error?.includes('does not open');
    // A saved password, token or key goes only where it was saved for: where the destination is to be reached elsewhere
    // (another address, mail server, port or region), the box asks for it again, as the wall refuses it otherwise.
    const askAgain = (field, elsewhere, saved) => {
      const sync = () => {
        const again = saved && elsewhere();
        field.input.required = again;
        field.input.placeholder = again ? 'Type it again: it is reached elsewhere now' : (saved ? 'Saved. Enter another to replace it.' : '');
      };
      return sync;
    };
    let url = null;
    let key = null;  // (PagerDuty's: asked for again where its region changes)
    if (['slack', 'teams', 'googlechat', 'discord', 'matrix', 'ntfy', 'gotify', 'webhook'].includes(kind)) {
      url = secret(DESTINATION_ADDRESS[kind] || 'Address', savedSecret, { maxLength: 2048, inputMode: 'url' });
      fields.url = () => url.input.value.trim();
      own.push(h('div', {}, url.el, h('small', { class: 'muted' }, editing ? `Goes to ${place.host}. Stored encrypted, and never shown again.` : 'Stored encrypted, and never shown again.')));
    }
    if (kind === 'ntfy' || kind === 'gotify' || kind === 'matrix') {
      const token = secret(DESTINATION_TOKEN[kind] || 'Access token', place?.has_token);
      const forget = h('input', { type: 'checkbox' });
      fields.token = () => token.input.value.trim();
      fields.forget_token = () => forget.checked;
      const elsewhere = () => {
        if (forget.checked || !url.input.value.trim()) return false;
        // (By its name alone, which is all the page knows of the saved address: another port the wall refuses by itself.)
        try { return new URL(url.input.value.trim()).hostname.replace(/^\[|\]$/g, '').toLowerCase() !== (place?.host || '').toLowerCase(); } catch { return false; }
      };
      const sync = askAgain(token, elsewhere, Boolean(place?.has_token));
      url.input.addEventListener('input', sync);
      forget.addEventListener('change', sync);
      own.push(token.el, kind === 'ntfy' && place?.has_token && check(forget, 'Forget the saved token'));
    }
    if (kind === 'matrix') {
      const room = input({ value: config.room || '', maxLength: 255, placeholder: '!abcdefgh:example.org' });
      fields.room = () => room.value.trim();
      own.push(field('Room ID', room, 'Its internal ID, not its #name. In Element: the room\'s settings, Advanced.'));
    }
    if (kind === 'pushover') {
      const token = secret('API token of the application', savedSecret, { maxLength: 100 });
      fields.token = () => token.input.value.trim();
      own.push(token.el);
    }
    if (kind === 'webhook') {
      const unsigned = h('input', { type: 'checkbox', checked: editing && !place.signed });
      fields.forget_signing = () => unsigned.checked;
      fields.format = () => (config.format === 'auto' ? 'auto' : 'json');
      own.push(check(unsigned, 'Send without a signature', 'Only for a receiver that cannot check one.'));
      if (editing) {
        const again = h('button', { type: 'button' }, 'Make a new one');
        again.addEventListener('click', () => busy(again, async () => {
          const sure = await confirmBox({ title: 'Make a new signing secret?', message: 'The one in use stops working at once: the receiver needs the new one.', action: 'Make a new one' });
          if (!sure) return;
          let made;
          try {
            made = await api('POST', `api/v1/alerts/destinations/${place.id}/secret`);
          } catch (ex) {
            toast(ex.message, 'error');
            return;
          }
          signingShown(body, made.signing_secret, () => { close(); onDone(); });
        }));
        own.push(setting('Signing secret', place.signed ? 'Each alert is signed with it. It is shown once, when it is made.' : 'None: alerts go unsigned.', again));
      }
    }
    if (kind === 'telegram') {
      const token = secret('Bot token', savedSecret, { maxLength: 200 });
      const chat = input({ value: config.chat || '', maxLength: 40, placeholder: '-1001234567890' });
      fields.token = () => token.input.value.trim();
      fields.chat = () => chat.value.trim();
      own.push(token.el, field('Chat', chat));
    }
    if (kind === 'pagerduty' || kind === 'resend' || kind === 'pushover') {
      key = secret({ pagerduty: 'Routing key', resend: 'API key', pushover: 'User or group key' }[kind], savedSecret, { maxLength: 200 });
      fields.key = () => key.input.value.trim();
      own.push(key.el);
    }
    if (kind === 'pagerduty') {
      const region = h('select', {}, h('option', { value: 'us' }, 'United States (events.pagerduty.com)'), h('option', { value: 'eu' }, 'Europe (events.eu.pagerduty.com)'));
      region.value = config.region || 'us';
      fields.region = () => region.value;
      region.addEventListener('change', askAgain(key, () => region.value !== (config.region || 'us'), savedSecret));
      own.push(field('Service region', region));
    }
    if (kind === 'email') {
      const host = input({ value: config.host || '', maxLength: 253, placeholder: 'smtp.gmail.com' });
      const port = h('select', {}, h('option', { value: '587' }, '587 (STARTTLS)'), h('option', { value: '465' }, '465 (TLS)'));
      port.value = String(config.port || 587);
      const user = input({ value: config.user || '', maxLength: 200, placeholder: 'you@gmail.com' });
      const password = secret('Password', savedSecret && Boolean(config.user));
      fields.host = () => host.value.trim();
      fields.port = () => Number(port.value);
      fields.user = () => user.value.trim();
      fields.password = () => password.input.value;
      const sync = askAgain(password, () => host.value.trim().toLowerCase() !== String(config.host || '').toLowerCase() || port.value !== String(config.port || 587),
        savedSecret && Boolean(config.user));
      host.addEventListener('input', sync);
      port.addEventListener('change', sync);
      own.push(field('Mail server', host), field('Port', port), field('User name', user, 'Empty for a server that takes mail without a login.'), password.el,
        h('small', { class: 'muted' }, 'For Gmail: an app password (Google Account, Security, App passwords), not the password of the account.'));
    }
    if (kind === 'm365') own.push(...microsoftFields(config, fields, secret, askAgain, savedSecret));
    if (kind === 'email' || kind === 'resend') {
      const sender = input({ value: config.sender || '', maxLength: 320, placeholder: 'qKVM <alerts@example.com>' });
      const to = input({ value: (config.to || []).join(', '), maxLength: 1000, placeholder: 'ops@example.com, oncall@example.com' });
      fields.sender = () => sender.value.trim();
      fields.to = () => to.value.split(/[,;\s]+/).filter(Boolean);
      own.push(field('From', sender), field('To', to, 'Up to ten addresses.'));
    }
    // What it is told, about which machines, and when it is left in peace.
    const events = Object.entries(catalog.events).map(([key, label]) => {
      const box = h('input', { type: 'checkbox', checked: !place || place.events.includes(key) });
      return { key, box, row: check(box, label, key === 'recovered' ? 'Where the trouble it ends was told here.' : `Severity: ${catalog.severity[key]}.`) };
    });
    const least = h('select', {}, catalog.levels.map(level => h('option', { value: level }, LEVEL_NAMES[level] || level)));
    least.value = place?.least || (kind === 'pagerduty' ? 'error' : 'info');
    const machines = machinePicker(devices, place ? { devices: place.devices, groups: place.groups } : null);
    const quietFrom = h('input', { type: 'time', value: minuteText(place?.quiet_from ?? -1) });
    const quietTo = h('input', { type: 'time', value: minuteText(place?.quiet_to ?? -1) });
    const days = Object.entries(DAY_NAMES).map(([key, label]) => {
      const box = h('input', { type: 'checkbox', checked: Boolean(place?.quiet_days?.includes(key)) });
      return { key, box, row: check(box, label) };
    });
    const remind = h('select', {}, catalog.remind.map(minutes => h('option', { value: String(minutes) }, REMIND_NAMES[minutes] || `${minutes} min`)));
    remind.value = String(place?.remind || 0);
    const minimal = h('input', { type: 'checkbox', checked: Boolean(place?.minimal) });
    // The activity log's daily seal (its head, kept where the wall cannot reach: GUIDE.md "Activity log"). Not to PagerDuty,
    // whose every event opens an incident.
    const sealed = h('input', { type: 'checkbox', checked: Boolean(place?.log_seal) });
    const privately = h('input', { type: 'checkbox', checked: Boolean(place?.private) });
    const enabled = h('input', { type: 'checkbox', checked: place ? place.enabled : true });
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, editing ? 'Save' : 'Add');
    const form = h('form', {
      class: 'destination-form',
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(save, async () => {
          const said = {
            kind, name: name.value.trim(), enabled: enabled.checked, private: kind !== 'm365' && privately.checked, minimal: minimal.checked,
            events: events.filter(each => each.box.checked).map(each => each.key), least: least.value, ...machines.read(),
            quiet_from: minuteOf(quietFrom.value), quiet_to: minuteOf(quietTo.value),
            quiet_days: days.filter(each => each.box.checked).map(each => each.key), remind: Number(remind.value),
            log_seal: kind !== 'pagerduty' && sealed.checked,
          };
          for (const [key, read] of Object.entries(fields)) said[key] = read();
          let made;
          try {
            made = editing ? await api('PUT', `api/v1/alerts/destinations/${place.id}`, said) : await api('POST', 'api/v1/alerts/destinations', said);
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            return;
          }
          if (made.signing_secret) {
            signingShown(body, made.signing_secret, () => { close(); onDone(); });
            return;
          }
          toast(editing ? 'Destination saved' : 'Destination added', 'ok');
          close();
          onDone();
        });
      },
    },
      h('div', { class: 'destination-fields' },
        h('p', { class: 'muted' }, DESTINATION_HINTS[kind]),
        field('Name', name, 'What you call it, in the list and in the activity log.'),
        ...own,
        h('h3', {}, 'Tell it'),
        ...events.map(each => each.row),
        field('From', least, 'How serious an event has to be (the guide says what each is).'),
        machines.el,
        h('h3', {}, 'Quiet hours'),
        h('div', { class: 'quiet-hours' }, field('From', quietFrom), field('To', quietTo)),
        h('div', { class: 'quiet-days' }, days.map(each => each.row)),
        h('small', { class: 'muted' }, 'In this wall\'s time. No days ticked is every day. What is still wrong when they end is told then.'),
        field('Remind while still wrong', remind),
        kind !== 'pagerduty' && check(sealed, 'Daily seal of the activity log',
          'Once a day, a quiet message with the head of the activity log. Kept there, it shows a later rewrite of the log. No secret is in it.'),
        check(minimal, 'Minimal content', 'The machine\'s name, what happened and the link: no address, no detail.'),
        // (Not for Microsoft 365: its hosts are Microsoft's own, and what is sent there goes to no address of a network's own.)
        kind !== 'm365' && check(privately, 'May be a private address', 'This computer (localhost), or an address of your own network (10.x, 172.16 to 31.x, 192.168.x, fc00::/7, and 100.64.0.0/10, where Tailscale is). Link-local addresses and qKVM itself never are.'),
        check(enabled, 'On')),
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), save));
    body.append(form);
    name.focus();
  }, { size: 'destination' });
}

// A webhook's signing secret, shown once: in place of the box's form, which holds still.
function signingShown(body, secret, done) {
  body.replaceChildren(h('div', { class: 'destination-form' },
    h('div', { class: 'destination-fields' },
      h('p', {}, h('strong', {}, 'The signing secret of this webhook. '), 'It is not shown again. Whoever receives the alerts checks each with it '
        + '(Standard Webhooks: the webhook-signature header, v1 and HMAC-SHA256 over the webhook-id, the webhook-timestamp and the body).'),
      shownOnce(secret, 'Signing secret')),
    h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: done }, 'I have it'))));
}

function chooseKindDialog(catalog, devices, onDone) {
  openDialog('Add destination', (body, close) => {
    body.append(h('div', { class: 'lines' }, Object.entries(catalog.kinds).map(([kind, label]) => setting(label, DESTINATION_HINTS[kind],
      h('button', { type: 'button', onclick: () => { close(); destinationDialog(kind, null, catalog, devices, onDone); } }, 'Choose')))));
  }, { size: 'destination' });
}

function deliveriesDialog(place, catalog) {
  openDialog(`Delivered to ${place.name || catalog.kinds[place.kind]}`, async body => {
    let deliveries;
    try {
      ({ deliveries } = await api('GET', `api/v1/alerts/destinations/${place.id}/log`));
    } catch (ex) {
      body.append(h('p', { class: 'error' }, ex.message));
      return;
    }
    body.append(h('div', { class: 'destination-log' }, deliveries.length ? h('table', { class: 'rows' },
      h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'What'), h('th', {}, 'How it went'))),
      h('tbody', {}, deliveries.map(each => h('tr', {},
        h('td', {}, new Date(each.at * 1000).toLocaleString()),
        h('td', { class: 'wrap' }, each.what, each.test && h('div', { class: 'muted' }, 'A test')),
        // (Withheld: not sent by the wall's own rules, the destination or alerts switched off while it waited; no failure of
        // the destination's. A pause or quiet hours stop new alerts only: what was on its way goes.)
        h('td', { class: 'wrap' }, h('span', { class: each.ok ? 'ok' : each.withheld ? 'muted' : 'bad' },
          each.ok ? 'Delivered' : each.withheld ? 'Not sent' : 'Not delivered'),
          h('div', { class: 'muted' }, `${each.said}${each.attempts > 1 ? ` · after ${each.attempts} attempts` : ''}`))))))
      : h('p', { class: 'nothing' }, 'Nothing was sent here since qKVM started.')),
    h('p', { class: 'footnote' }, 'The last fifty, since qKVM started. What could not be delivered is in the activity log as well.'));
  }, { size: 'destination' });
}

// (Made once what the section shows has all come: what it does is put in its first line together with it.)
function destinationBlocks(catalog, refresh, devices, does) {
  const add = h('button', { type: 'button', class: 'primary', disabled: catalog.destinations.length >= catalog.most,
    onclick: () => chooseKindDialog(catalog, devices, refresh) }, icon('plus'), 'Add destination');
  does.append(add);
  const names = new Map(devices.map(device => [device.id, device.name]));
  const told = place => {
    const events = place.events.length === Object.keys(catalog.events).length ? 'Every event' : place.events.map(key => catalog.events[key]).join(', ') || 'Nothing';
    const machines = place.devices === null ? 'all machines'
      : [...place.groups.map(group => `everything in ${group}`), ...place.devices.filter(id => names.has(id)).map(id => names.get(id))].join(', ') || 'no machines';
    const quiet = place.quiet_from >= 0 ? ` · quiet ${minuteText(place.quiet_from)} to ${minuteText(place.quiet_to)}` : '';
    return `${events}${place.least !== 'info' ? ` (${LEVEL_NAMES[place.least].toLowerCase()})` : ''}, ${machines}${quiet}`;
  };
  const test = place => async event => {
    const button = event.currentTarget;
    await busy(button, async () => {
      try {
        const done = await api('POST', `api/v1/alerts/destinations/${place.id}/test`, undefined, 60000);
        toast(`Test alert delivered (${done.said})`, 'ok');
      } catch (ex) {
        toast(ex.message, 'error');
      }
      refresh();
    });
  };
  const remove = place => async () => {
    const sure = await confirmBox({ title: `Remove ${place.name || catalog.kinds[place.kind]}?`, message: 'Alerts are no longer sent there. What waits to be sent there is dropped.', action: 'Remove' });
    if (!sure) return;
    try {
      await api('DELETE', `api/v1/alerts/destinations/${place.id}`);
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    toast('Destination removed', 'ok');
    refresh();
  };
  const state = place => {
    if (!place.known) return h('span', { class: 'bad' }, 'Of a kind this version does not know');
    if (place.last_error) return h('span', { class: 'bad' }, `Not delivered: ${place.last_error}`);
    if (!place.enabled) return h('span', { class: 'muted' }, 'Off');
    return h('span', { class: 'muted' }, place.last_sent ? `Delivered ${ago(Date.now() / 1000 - place.last_sent)}` : 'Nothing sent yet');
  };
  return [
    block('Destinations', catalog.destinations.length ? h('table', { class: 'rows' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Where'), h('th', {}, 'Told'), h('th', {}, 'Last'), h('th', {}))),
      h('tbody', {}, catalog.destinations.map(place => h('tr', { 'data-destination': place.id },
        h('td', { class: 'wrap' }, h('strong', {}, place.name || catalog.kinds[place.kind] || place.kind),
          h('div', { class: 'muted' }, [catalog.kinds[place.kind] || place.kind, place.host, place.private && 'private address'].filter(Boolean).join(' · '))),
        h('td', { class: 'wrap' }, told(place)),
        h('td', { class: 'wrap' }, state(place), secretEnds(place)),
        h('td', { class: 'does' },
          h('button', { type: 'button', disabled: !place.known, onclick: test(place) }, 'Send test'),
          h('button', { type: 'button', onclick: () => deliveriesDialog(place, catalog) }, 'Log'),
          h('button', { type: 'button', disabled: !place.known, onclick: () => destinationDialog(place.kind, place, catalog, devices, refresh) }, 'Edit'),
          h('button', { type: 'button', class: 'danger', onclick: remove(place) }, 'Remove'))))))
      : h('p', { class: 'nothing' }, 'None yet: alerts go to the activity log, and to the browsers below. Add destination, at the top right, sends them on.')),
  ];
}

async function alertsTab(refresh, does) {
  if (!can('admin')) {
    return [
      h('p', { class: 'intro' }, 'An alert tells you when a machine you may see goes offline, loses its picture or has a problem, and when that is over.'),
      ...await pushBlocks(refresh),
      h('p', { class: 'footnote' }, PUSH_LIMITS),
    ];
  }
  const [state, phone, { devices }, catalog] = await Promise.all([
    api('GET', 'api/v1/alerts'), pushBlocks(refresh), api('GET', 'api/v1/wall'), api('GET', 'api/v1/alerts/destinations'),
  ]);
  const enabled = h('input', { type: 'checkbox', checked: state.enabled });
  const kinds = [
    ['offline', 'A KVM goes offline', 'It stopped answering.'],
    ['no_signal', 'A computer loses its picture', 'Powered off, asleep, or unplugged from the KVM.'],
    ['problem', 'A KVM has a problem', 'Its login is rejected, its certificate changed, or a server reports a critical fault.'],
    ['recovered', 'It is over', 'The KVM answers again, or the picture is back.'],
  ].map(([key, label, hint]) => {
    const box = h('input', { type: 'checkbox', checked: state[key] });
    return { key, box, row: check(box, label, hint) };
  });
  // Where an alert leads: this wall, as whoever sets it up reaches it. Offered, not assumed: a phone on the
  // road may need another address than the desk this is typed at.
  const link = h('input', {
    type: 'text', inputMode: 'url', spellcheck: false, autocomplete: 'off', value: state.link || `${location.origin}${location.pathname}`,
  });
  const pause = minutes => async () => {
    try {
      await api('POST', 'api/v1/alerts/pause', { minutes });
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    toast(minutes ? 'Alerts paused' : 'Alerts are sent again', 'ok');
    refresh();
  };
  const form = h('form', {
    id: 'alerts-form',
    onsubmit: event => {
      event.preventDefault();
      busy(save, async () => {
        // (What is said of the destinations is theirs: this saves what is the wall's, and leaves them as they are.)
        const body = { enabled: enabled.checked, link: link.value };
        for (const kind of kinds) body[kind.key] = kind.box.checked;
        try {
          await api('PUT', 'api/v1/alerts', body);
        } catch (ex) {
          toast(ex.message, 'error');
          return;
        }
        toast('Alerts saved', 'ok');
        refresh();
      });
    },
  },
    block(null,
      check(enabled, 'Watch the KVMs and send alerts', 'A change counts once it has lasted about half a minute, so one hiccup stays quiet.'),
      field('Link in alerts', link, 'The address of this wall. An alert then leads to the tile it is about. Leave empty for alerts without a link.')),
    block('Tell me when', kinds.map(kind => kind.row)));
  const save = saves(form);
  save.classList.remove('primary');  // (the section's main button is Add destination)
  does.append(save);
  const places = destinationBlocks(catalog, refresh, devices, does);
  const until = state.paused_until && new Date(state.paused_until * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return [
    h('p', { class: 'intro' },
      'Alerts go to the destinations below (mail, a chat, PagerDuty, ntfy, a webhook), each told what it asked for, and to the browsers ',
      'turned on under This browser. What is ticked under Tell me when is told at all.'),
    form,
    ...places,
    ...phone,
    block('Maintenance', state.paused_until
      ? setting(`Paused until ${until}`, 'Nothing new is sent meanwhile; what was already on its way still goes. What is not as it was by then is told then.',
        h('button', { type: 'button', onclick: pause(0) }, 'Send alerts again'))
      : setting('Pause alerts', 'While machines are worked on. What is still wrong when the time is over is told then.',
        h('button', { type: 'button', onclick: pause(60) }, 'For an hour'),
        h('button', { type: 'button', onclick: pause(240) }, 'For four hours'))),
    h('p', { class: 'footnote' },
      'A machine not to be heard about at all: Settings > KVMs > Edit. Every change is in the activity log as well. While alerts ',
      'are on, the saved KVM passwords stay unlocked in the memory of qKVM after everyone has signed out. The chapter Alerts of the guide ',
      'says what each destination is sent, and what never leaves the wall.'),
  ];
}

// Virtual media of servers: the folder whose ISO images can be mounted on a server, and the address the servers'
// controllers reach qKVM at to read them (each by an address made for its mount alone).
async function mediaTab(refresh, does) {
  const state = await api('GET', 'api/v1/settings/media');
  const folder = h('input', {
    type: 'text', spellcheck: false, autocomplete: 'off', value: state.folder,
    placeholder: navigator.platform?.startsWith('Win') ? 'D:\\images' : '/srv/images',
  });
  const address = h('input', {
    type: 'text', inputMode: 'url', spellcheck: false, autocomplete: 'off', value: state.address,
    placeholder: state.serving_at && !state.address ? state.serving_at : `${state.https ? 'https' : 'http'}://192.168.1.10:8787`,
  });
  const form = h('form', {
    id: 'media-form',
    onsubmit: event => {
      event.preventDefault();
      busy(save, async () => {
        try {
          await api('PUT', 'api/v1/settings/media', { folder: folder.value, address: address.value });
        } catch (ex) {
          toast(ex.message, 'error');
          return;
        }
        toast('Server image settings saved', 'ok');
        refresh();
      });
    },
  },
    block('Images for servers',
      field('Folder', folder, 'On the computer qKVM runs on, as a whole path. The ISO images directly in it can be mounted on a server; nothing is written there. Empty: none.'),
      field('Address servers reach qKVM at', address, 'As the servers\' controllers reach this computer: http:// or https://, a host and a port. '
        + 'Empty: where qKVM listens on the network.')),
    block('As it is now',
      setting('Read from', null, h('span', { class: 'value' }, state.serving_at || 'Nowhere: qKVM listens on this computer alone (Settings, Network).'))));
  const save = saves(form);
  does.append(save);
  return [
    form,
    h('p', { class: 'footnote' }, 'A mounted image is read by the server\'s controller from qKVM for as long as it is mounted, '
      + 'by an address made for that mount alone, from the controller\'s own address alone; over HTTPS with a user and a password '
      + 'made for it as well. Most controllers do not check qKVM\'s certificate: on a network you do not trust, an image could be changed on its way. '
      + 'Mounting is for admins, on the server\'s Actions, Media...'),
  ];
}

// --- about ---------------------------------------------------------------------------------------

const SITE = 'https://qkvm.com';
const REPO = 'https://github.com/qkvm/qkvm';
const DOCS = 'https://qkvm.com/docs/';
const PYPV = 'https://pypv.com';
const COPYRIGHT = '© 2026 qKVM, part of ';
const LICENCE = 'https://www.gnu.org/licenses/agpl-3.0.html';

async function aboutTab() {
  const version = $('meta[name="qkvm-version"]').content;
  let running = {};
  try {
    running = await api('GET', 'api/v1/about');
  } catch { /* said without it: the page knows its own version */ }
  const outside = (href, text) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
  const place = (href, hint) => h('a', { class: 'setting', href, target: '_blank', rel: 'noopener noreferrer' },
    h('div', { class: 'what' }, h('strong', {}, href.replace('https://', '')), h('small', {}, hint)),
    h('div', { class: 'does' }, icon('external')));
  return [
    h('div', { class: 'about-lead' },
      h('div', { class: 'brand' }, h('img', { src: 'static/favicon.svg', alt: '' }),
        h('span', { class: 'wordmark' }, h('b', {}, 'q'), 'KVM'),
        h('span', { class: 'muted' }, `Version ${running.version || version}`)),
      h('p', {}, "A self-hosted screen wall and command center for IP KVMs and servers. Nothing goes through anyone's cloud: ",
        'qKVM talks to each KVM directly, over your network or VPN.')),
    block('Where to find it',
      place(SITE, 'Website'),
      place(DOCS, 'Documentation'),
      place(REPO, 'Source code, releases and the place to report a problem')),
    h('section', { class: 'block text' },
      h('h3', {}, 'Licence'),
      h('p', {}, 'qKVM is free software under the ', outside(LICENCE, 'GNU Affero General Public License, version 3'),
        ` (${running.licence || 'AGPL-3.0-only'}). You may use it, study it, change it and share it.`),
      h('p', { class: 'muted' }, 'If you pass it on, or run a changed version for other people to use over a network, the licence asks you to offer ',
        'them the source of what you run, under the same licence. It comes with no warranty. The licence itself is in the file LICENSE of the source.')),
    // What it stands on, to the version: for those who look after it (an admin is told; nobody else is).
    running.libraries && h('section', { class: 'block' },
      h('h3', {}, 'Runs on'),
      h('p', { class: 'intro' }, `Python ${running.python} on ${running.system}, and these libraries, each under its own licence:`),
      h('div', { class: 'lines' }, h('table', { class: 'rows libraries' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Library'), h('th', {}, 'Version'), h('th', {}, 'Licence'))),
        h('tbody', {}, running.libraries.map(library => h('tr', {},
          h('td', {}, library.name), h('td', {}, library.version), h('td', { class: 'wrap' }, library.licence))))))),
    h('p', { class: 'footnote' }, COPYRIGHT, h('strong', {}, outside(PYPV, 'PyPV Python Platform Ventures')), '. ',
      'qKVM is not affiliated with GL.iNet, PiKVM or JetKVM, or with the makers of the servers it talks to; those names belong to their owners.'),
  ];
}

// --- settings ------------------------------------------------------------------------------------

const EVENTS = {
  setup: 'qKVM set up', login: 'Signed in', login_failed: 'Wrong password', logout: 'Signed out',
  password_changed: 'Password changed', device_added: 'KVM added', device_changed: 'KVM changed',
  device_moved: 'KVM followed to its other address',
  device_removed: 'KVM removed', certificate_trusted: 'Certificate trusted', action: 'Action',
  action_failed: 'Action failed', console_opened: 'Console opened', settings_changed: 'Network settings changed',
  live_control: 'Keyboard and mouse', export_refused: 'Export refused: wrong password',
  kvm_switched: 'Intel AMT KVM switched', kvm_switch_failed: 'Intel AMT KVM not switched', amt_view_changed: 'Intel AMT PC view changed',
  open_in_changed: 'Open in links changed',
  code_taken: 'Signed in to a KVM with a two-factor code', code_refused: 'Two-factor code not taken by a KVM',
  saved_action_added: 'Action saved', saved_action_changed: 'Saved action changed', saved_action_removed: 'Saved action removed',
  update_installed: 'Update installed', update_failed: 'Update failed', update_cut_off: 'Update cut off',
  user_added: 'Account added', user_changed: 'Account changed', user_removed: 'Account removed',
  totp_enabled: 'Two-factor switched on', totp_disabled: 'Two-factor switched off', alert: 'Alert',
  password_recovered: 'Password replaced with the recovery key', recovery_failed: 'Wrong recovery key',
  recovery_key_created: 'Recovery key created',
  metrics_token_created: 'Metrics token created', metrics_switched_off: 'Metrics switched off',
  unlocked_at_start: 'Carried on by itself after a restart', unlock_at_start_on: 'Carries on by itself after a restart from now on',
  unlock_at_start_off: 'No longer carries on by itself after a restart',
  settings_restored: 'Settings file unreadable: read from its second copy',
  export_made: 'The wall exported to a file', import_done: 'A file taken in',
  login_code_asked: 'Password right, second step asked for',
  log_gap: 'Entries are missing from this log: it could not be written',
  alerts_paused: 'Alerts paused', alerts_resumed: 'Alerts sent again',
  alert_not_delivered: 'Alerts not delivered to a destination', alert_delivered_again: 'Alerts delivered to a destination again',
  alert_secret_expires: 'The client secret of an alert destination ends',
  destination_added: 'Alert destination added', destination_changed: 'Alert destination changed', destination_removed: 'Alert destination removed',
  push_subscribed: 'Browser told the alerts', push_removed: 'Browser told the alerts no more', push_key_made: 'Key for alerts by Web Push made',
  totp_codes_created: 'New one-time codes made', security_changed: 'Two-factor rule changed',
  token_created: 'Token made', token_removed: 'Token taken back', display_opened: 'Wall screen opened with its link',
  wall_arranged: 'Order of the tiles set',
  oidc_changed: 'Identity provider settings changed', provider_signed_out: 'Everybody of the identity provider signed out',
  handoff_begun: 'A program asked to be signed in through the browser', handoff_approved: 'Program let in through the browser',
  handoff_denied: 'Program turned away in the browser',
  netbird_changed: 'NetBird settings changed', networks_searched: 'Other networks searched for KVMs', search_stopped: 'Search for KVMs of another admin stopped',
  user_suspended: 'Account suspended', user_resumed: 'Account no longer suspended', user_signed_out: 'Account signed out everywhere',
  live_opened: 'Live view opened', live_closed: 'Live view closed', console_failed: 'Console not opened',
  activity_left_out: 'Entries not written',
  activity_exported: 'Activity log downloaded', accounts_reset: 'Accounts and saved passwords erased',
  log_sealed: 'Activity log sealed', log_checked: 'Activity log checked',
  backup_made: 'Backup made', backup_failed: 'Backup failed', backup_verified: 'Backup verified', backup_key_made: 'Backup key made',
  backup_settings_changed: 'Backup settings changed', backup_not_started: 'Backup not started', backup_ended_late: 'Backup cut off, ended late', backup_still_waiting: 'Backup still waiting for its folder', backup_times_mended: 'Backup times set right', wall_restored: 'Restored from a backup',
  media_mounted: 'Image mounted', media_mount_failed: 'Image not mounted', media_booted: 'Started from the image',
  media_boot_failed: 'Not started from the image', media_unmounted: 'Image taken out', media_unmount_failed: 'Image not taken out',
  media_restarted: 'Restart for the image', media_restart_failed: 'Not restarted for the image',
  media_uploaded: 'Image uploaded', media_upload_failed: 'Image not uploaded', media_deleted: 'Image deleted', media_delete_failed: 'Image not deleted',
  media_settings_changed: 'Server image settings changed',
};
const ACTION_NAMES = {
  reboot: 'Reboot KVM', ctrl_alt_del: 'Ctrl+Alt+Del', atx_power: 'Power button', power_on: 'Power on', power_off: 'Shut down',
  atx_power_long: 'Power button held', atx_reset: 'Reset button', bios_setup: 'Start into BIOS setup', wol: 'Wake-on-LAN',
  fingerbot_power: 'Pressed by the Fingerbot', fingerbot_power_long: 'Held by the Fingerbot',
  keys: 'Keys', text: 'Typed text', custom: 'Saved action', jiggler_on: 'Keep awake', jiggler_off: 'Allow sleep',
  port: 'Port switched', resume: 'Picture taken back',
};

const TAB_ICONS = {
  devices: 'grid', actions: 'zap', users: 'users', network: 'globe', security: 'shield', updates: 'download', activity: 'list',
  about: 'info', alerts: 'bell', metrics: 'activity', tokens: 'code', files: 'archive', media: 'disc', backups: 'database',
};

// The sections of the settings, in the groups they are listed under: [key, name, what is in it, what draws it].
// A row of tabs did for five of them. With eleven it had come to wrap, and nothing said which belonged together.
const SETTINGS = [
  ['The wall', [
    ['devices', 'KVMs', 'The KVMs and servers on the wall: add, change, remove.', devicesTab],
    ['actions', 'Actions', 'Key combinations and text of your own, to run on any machine.', actionsTab],
    ['alerts', 'Alerts', 'Who is told when a machine changes, and how.', alertsTab],
    ['media', 'Server images', 'ISO images to mount on a server, and how servers reach qKVM for them.', mediaTab],
    ['files', 'Export and import', 'The wall as a file: to keep, or to take to another qKVM.', filesTab],
  ]],
  ['People', [
    ['users', 'Accounts', 'Who may sign in, as what, and to which machines.', usersTab],
    ['tokens', 'Tokens', 'For scripts, and for screens on the wall.', tokensTab],
    ['security', 'Security', 'Your own password, second step and sessions.', securityTab],
  ]],
  ['This qKVM', [
    ['network', 'Network', 'Where it listens, and how.', networkTab],
    ['metrics', 'Metrics', 'Numbers for a monitoring system to collect.', metricsTab],
    ['activity', 'Activity', 'Who signed in, changed what, and did what to which machine.', activityTab],
    ['backups', 'Backups', 'An encrypted copy of the whole wall, every day, to a folder.', backupsTab],
    ['updates', 'Updates', 'The version that is running, and newer ones.', updatesTab],
    ['about', 'About', 'What this is, whose it is, and under which licence.', aboutTab],
  ]],
];

function settingsDialog(first) {
  openDialog('Settings', body => {
    // Someone who is not an admin can still change their own password and sign out elsewhere; a screen on the
    // wall has not even that.
    // And have the alerts told to their own browsers (Web Push), of the machines they may see.
    const mine = key => can('admin') || key === 'about' || ((key === 'security' || key === 'alerts') && !me?.token);
    const groups = SETTINGS.map(([group, sections]) => [group, sections.filter(([key]) => mine(key))]).filter(([, sections]) => sections.length);
    const all = new Map(groups.flatMap(([, sections]) => sections.map(section => [section[0], section])));
    const pane = h('div', { class: 'section', role: 'tabpanel' });
    const nav = h('nav', { class: 'sections', role: 'tablist', 'aria-orientation': 'vertical', 'aria-label': 'Settings' });
    const buttons = new Map();
    let current = null;
    let loads = 0;
    const show = async key => {
      current = key;
      prefs.set('settings', key);  // opened next time where it was left
      const turn = ++loads;  // a section that loads slowly must not replace the one chosen after it
      const [, label, about, draw] = all.get(key);
      for (const [name, button] of buttons) {
        button.setAttribute('aria-selected', String(name === key));
        button.tabIndex = name === key ? 0 : -1;
      }
      buttons.get(key).scrollIntoView({ block: 'nearest', inline: 'nearest' });
      // What the section is, at the left; what one does in it ("Add", "New"), at the right of the same line,
      // where it is looked for. The section puts its own buttons there.
      const does = h('div', { class: 'section-does' });
      const head = h('header', { class: 'section-head' },
        h('div', { class: 'section-what' }, h('strong', {}, label), h('span', { class: 'muted' }, about)), does);
      pane.replaceChildren(head, h('p', { class: 'loading' }, h('span', { class: 'spinner' }), 'Loading...'));
      pane.scrollTop = 0;
      let content;
      try {
        // A section asks to be drawn again after a change; by then another one may be showing.
        content = [await draw(() => { if (current === key) show(key); }, does)].flat().filter(Boolean);
      } catch (ex) {
        does.replaceChildren();
        content = [h('p', { class: 'error' }, ex.message)];
      }
      if (turn === loads) pane.replaceChildren(head, ...content);
    };
    for (const [group, sections] of groups) {
      if (groups.length > 1) nav.append(h('span', { class: 'group' }, group));
      for (const [key, label] of sections) {
        const button = h('button', { type: 'button', role: 'tab', dataset: { tab: key }, onclick: () => show(key) }, icon(TAB_ICONS[key]), label);
        buttons.set(key, button);
        nav.append(button);
      }
    }
    // Up and down (or left and right, where they lie in a row) go from one section to the next, as in any list of tabs.
    nav.addEventListener('keydown', event => {
      const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[event.key];
      if (!step) return;
      event.preventDefault();
      const keys = [...buttons.keys()];
      const next = keys[(keys.indexOf(current) + step + keys.length) % keys.length];
      buttons.get(next).focus();
      show(next);
    });
    body.append(nav, pane);
    const wanted = first || prefs.get('settings', '');
    show(all.has(wanted) ? wanted : all.keys().next().value);
  }, { size: 'settings' });
}

// Who may sign in, as what, and which KVMs they see.
async function usersTab(refresh, does) {
  const [{ users }, { devices }, rule, provider] = await Promise.all([
    api('GET', 'api/v1/users'), api('GET', 'api/v1/wall'), api('GET', 'api/v1/security'), api('GET', 'api/v1/oidc'),
  ]);
  does.append(h('button', { type: 'button', class: 'primary', onclick: () => editUserDialog(null, devices, refresh) }, icon('plus'), 'Add account'));
  const required = h('select', {}, [
    ['', 'Nobody: each account decides for itself'], ['admin', 'Admins'], ['operator', 'Admins and operators'], ['viewer', 'Everybody'],
  ].map(([value, label]) => h('option', { value }, label)));
  required.value = rule.require_totp;
  required.addEventListener('change', async () => {
    try {
      await api('PUT', 'api/v1/security', { require_totp: required.value });
    } catch (ex) {
      toast(ex.message, 'error');
      required.value = rule.require_totp;
      return;
    }
    toast('Saved', 'ok');
    refresh();
  });
  const names = new Map(devices.map(device => [device.id, device.name]));
  const sees = user => {
    if (user.role === 'admin' || user.devices === null) return 'All KVMs';
    const known = [...(user.groups || []).map(group => `everything in ${group}`), ...user.devices.filter(id => names.has(id)).map(id => names.get(id))];
    return known.length ? known.join(', ').replace(/^e/, 'E') : 'No KVMs';
  };
  return [
    h('p', { class: 'intro' },
      'Admins manage everything. Operators see the wall and run actions on the machines. Viewers only see the wall. ',
      'An operator or a viewer can be limited to some of the KVMs.'),
    listed(h('table', { class: 'rows' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Role'), h('th', {}, 'Can see'), h('th', {}))),
      h('tbody', {}, users.map(user => h('tr', {},
        h('td', { class: 'wrap' }, user.name, user.you && h('span', { class: 'muted' }, ' (you)'),
          user.suspended && h('div', { class: 'muted' }, 'Suspended'),
          user.totp && h('div', { class: 'muted' }, 'Two-factor sign-in on'),
          user.must_enroll && h('div', { class: 'muted' }, 'Has to set up two-factor sign-in'),
          user.provider && h('div', { class: 'muted' }, 'Signed in by the identity provider'),
          user.sessions > 0 && !user.you && h('div', { class: 'muted' }, 'Signed in now')),
        h('td', {}, ROLE_NAMES[user.role]),
        h('td', { class: 'wrap' }, sees(user)),
        h('td', {},
          h('button', { type: 'button', onclick: () => editUserDialog(user, devices, refresh) }, 'Edit'),
          !user.you && h('button', { type: 'button', class: 'danger', onclick: () => removeUser(user, refresh) }, 'Remove'))))))),
    block('Two-factor sign-in',
      field('Required of', required, rule.without.length
        ? `Still to set it up: ${rule.without.join(', ')}. They can sign in with their password, and do nothing but set it up.`
        : 'An account it is required of signs in with its password once more, to set it up, and to nothing else until that is done.')),
    providerBlock(provider, refresh),
  ];
}

// Signing in through the team's identity provider (OpenID Connect): whether it is on, and the box that sets it up.
function providerBlock(provider, refresh) {
  const state = provider.offered ? `On: "Sign in with ${provider.name || new URL(provider.issuer).hostname}"` : provider.enabled ? 'On, but not complete' : 'Off';
  const everyone = h('button', { type: 'button', class: 'danger' }, 'Sign them out');
  everyone.addEventListener('click', () => busy(everyone, async () => {
    const sure = await confirmBox({
      title: 'Sign out everybody of the identity provider?',
      message: 'Every browser the identity provider signed in is signed out now. They sign in again with its button, with the role their groups give them then.',
      action: 'Sign them out',
    });
    if (!sure) return;
    try {
      const { ended } = await api('POST', 'api/v1/oidc/logout');
      toast(`${ended} browser${ended === 1 ? '' : 's'} signed out`, 'ok');
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    refresh();
  }));
  return block('Identity provider',
    setting(state, 'People sign in with your team\'s identity provider (Entra ID, Google, Authentik, Keycloak: anything that speaks OpenID Connect), and its groups give their role here. Passwords of this wall keep working.',
      h('button', { type: 'button', onclick: () => providerDialog(provider, refresh) }, provider.issuer ? 'Change' : 'Set up')),
    provider.accounts > 0 && setting('Signed in by the provider now',
      `${provider.signed_in} ${provider.signed_in === 1 ? 'browser' : 'browsers'}. A sign-in by the provider lasts 8 hours at the most, with the role it was given; this ends them all now.`,
      everyone),
    provider.locked_start && provider.enabled && h('p', { class: 'muted' },
      'qKVM was started with --locked-start: after a restart, the button works once somebody has signed in with a password.'));
}

const ANYONE_NAMES = { '': 'Nobody else: only those in a group above', viewer: 'Anybody else, as a viewer', operator: 'Anybody else, as an operator', admin: 'Anybody else, as an admin' };

// The box that sets the identity provider up. It holds still: one size, its Cancel and Save where they stand; only what
// it holds scrolls, the list of groups with it.
function providerDialog(provider, onDone) {
  openDialog('Identity provider', (body, close) => {
    const input = (props = {}) => h('input', { type: 'text', autocomplete: 'off', spellcheck: false, ...props });
    const enabled = h('input', { type: 'checkbox', checked: provider.enabled || !provider.issuer });
    const name = input({ value: provider.name, maxLength: 40, placeholder: 'Microsoft, Google, Company login' });
    const issuer = input({ value: provider.issuer, maxLength: 500, inputMode: 'url', placeholder: 'https://login.example.org/realms/team' });
    const client = input({ value: provider.client_id, maxLength: 256 });
    const secret = passwordField('Client secret', {
      autocomplete: 'off', maxLength: 512, placeholder: provider.has_secret ? 'Saved. Enter another to replace it.' : '',
    }, 'Stored encrypted, and never shown again. Kept for this issuer and client ID only.');
    const scopes = input({ value: provider.scopes, maxLength: 500 });
    const claim = input({ value: provider.groups_claim, maxLength: 100, placeholder: 'groups' });
    const rows = h('div', { class: 'group-roles' });
    const addRow = (group = '', role = 'viewer') => {
      const named = input({ value: group, maxLength: 256, placeholder: 'The group, as the provider writes it', 'aria-label': 'Group' });
      const gives = h('select', { 'aria-label': 'Role it gives' }, Object.entries(ROLE_NAMES).map(([value, label]) => h('option', { value }, label)));
      gives.value = role;
      const row = h('div', { class: 'group-role' }, named, gives,
        h('button', { type: 'button', class: 'icon-btn ghost', title: 'Remove this group', 'aria-label': 'Remove this group', onclick: () => row.remove() }, icon('x')));
      row.read = () => ({ group: named.value.trim(), role: gives.value });
      rows.append(row);
      return named;
    };
    for (const each of provider.roles) addRow(each.group, each.role);
    const anyone = h('select', {}, Object.entries(ANYONE_NAMES).map(([value, label]) => h('option', { value }, label)));
    anyone.value = provider.anyone;
    const domain = input({ value: provider.domain, maxLength: 253, placeholder: 'example.org' });
    // Anybody else let in, and no email domain: anybody the provider signs in at all (for Google, refused by the wall).
    const wide = h('div', { class: 'note warn', hidden: true },
      'Anybody the provider signs in gets this role. Where anybody can have an account there (Google\'s own accounts, a provider that lets people sign up), set the email domain, or give roles by groups only.');
    const widen = () => { wide.hidden = !anyone.value || Boolean(domain.value.trim()); };
    anyone.addEventListener('change', widen);
    domain.addEventListener('input', widen);
    widen();
    const privately = h('input', { type: 'checkbox', checked: provider.private });
    // The address the provider sends people back to: this wall's own, as this page is looked at. Entered at the provider.
    const back = `${location.origin}${provider.callback}`;
    const backShown = input({ value: back, readOnly: true, 'aria-label': 'Redirect URI' });
    const copy = h('button', { type: 'button', title: 'Copy', 'aria-label': 'Copy the redirect URI', onclick: () => navigator.clipboard?.writeText(back)?.then(() => toast('Copied', 'ok'), () => {}) }, icon('copy'));
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, 'Save');
    const form = h('form', {
      class: 'destination-form',
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(save, async () => {
          const said = {
            enabled: enabled.checked, name: name.value.trim(), issuer: issuer.value.trim(), client_id: client.value.trim(), client_secret: secret.input.value,
            scopes: scopes.value.trim(), groups_claim: claim.value.trim(), roles: [...rows.children].map(row => row.read()).filter(row => row.group),
            anyone: anyone.value, domain: domain.value.trim(), private: privately.checked, redirect_uri: back,
          };
          try {
            await api('PUT', 'api/v1/oidc', said, 60000);  // (the provider is asked what it is before anything is saved)
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            return;
          }
          toast('Identity provider saved', 'ok');
          close();
          onDone();
        });
      },
    },
      h('div', { class: 'destination-fields' },
        h('p', { class: 'muted' }, 'At the provider, register qKVM as an application (a client of OpenID Connect, with a secret), with the redirect URI below. The guide has the steps for Entra ID, Google, Authentik and Keycloak.'),
        h('div', { class: 'field' }, h('span', {}, 'Redirect URI'), h('div', { class: 'with-button' }, backShown, copy),
          h('small', {}, provider.redirect_uri && provider.redirect_uri !== back
            ? `Saved as ${provider.redirect_uri}. Saving here changes it to this address: open these settings at the address your team uses.`
            : 'Enter it at the provider. People sign in at this address.')),
        check(enabled, 'On', 'The sign-in page offers the provider\'s button.'),
        field('Name on the button', name, '"Sign in with" and this. Empty: the provider\'s host.'),
        field('Issuer', issuer, 'The provider\'s address, exactly as it says it of itself (its /.well-known/openid-configuration is read from there).'),
        field('Client ID', client),
        secret.el,
        field('Scopes', scopes, 'openid, and what the provider needs to send the email and the groups.'),
        field('Groups claim', claim, 'Where the provider puts a person\'s groups: groups, roles, or a path such as realm_access.roles. Empty: none is read.'),
        h('h3', {}, 'Groups and the role each gives'),
        h('small', { class: 'muted' }, 'Written exactly as the provider sends them (Entra ID: the group\'s object ID). Somebody in several gets the highest.'),
        rows,
        h('button', { type: 'button', class: 'link', onclick: () => addRow().focus() }, 'Add a group'),
        field('Who else may sign in', anyone),
        field('Email domain', domain, 'Only people whose email address at this domain the provider says is verified. For Google, which sends no groups.'),
        wide,
        check(privately, 'May be a private address', 'The provider is on your own network (10.x, 172.16 to 31.x, 192.168.x, fc00::/7, 100.64.0.0/10). This computer and link-local addresses never are.')),
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), save));
    body.append(form);
    issuer.focus();
  }, { size: 'destination' });
}

// "Which machines": all of them, or whole groups (with whatever is added to them later) and single machines.
// read() gives { devices, groups } as the server takes them.
function machinePicker(devices, chosen) {
  const all = h('input', { type: 'checkbox', checked: !chosen || chosen.devices === null });
  const named = [...new Set(devices.map(device => device.group).filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const has = group => (chosen?.groups || []).some(name => name.toLowerCase() === group.toLowerCase());
  const groups = named.map(group => {
    const box = h('input', { type: 'checkbox', checked: has(group) });
    return { group, box, row: check(box, `Everything in ${group}`, 'Also what is added to it later.') };
  });
  const picks = devices.map(device => {
    const box = h('input', { type: 'checkbox', checked: Boolean(chosen?.devices?.includes(device.id)) });
    return { id: device.id, box, row: check(box, device.name, device.group ? `${device.host} · ${device.group}` : device.host) };
  });
  const list = h('div', { class: 'picklist' }, groups.map(pick => pick.row), picks.map(pick => pick.row),
    !devices.length && h('p', { class: 'muted' }, 'There are no KVMs yet.'));
  const sync = () => { list.hidden = all.checked; };
  all.addEventListener('change', sync);
  sync();
  return {
    el: h('div', {}, h('h3', {}, 'KVMs'), check(all, 'All KVMs', 'Including the ones added later.'), list),
    read: () => (all.checked ? { devices: null, groups: [] } : {
      devices: picks.filter(pick => pick.box.checked).map(pick => pick.id),
      groups: groups.filter(pick => pick.box.checked).map(pick => pick.group),
    }),
  };
}

function editUserDialog(user, devices, onDone) {
  openDialog(user ? `Edit ${user.name}` : 'Add account', (body, close) => {
    const name = h('input', {
      type: 'text', value: user?.name || '', required: true, maxLength: 64, autocomplete: 'off', spellcheck: false,
      pattern: '[A-Za-z0-9][A-Za-z0-9._@+\\-]{0,63}', title: 'Letters, digits, dot, dash, underscore, @ and +',
    });
    const role = h('select', {}, Object.entries(ROLE_NAMES).map(([value, label]) => h('option', { value }, label)));
    role.value = user?.role || 'viewer';
    // Nobody changes their own role: that is how the last admin gets lost. Nor that of somebody the identity provider signs
    // in, whose groups there give it at each sign-in.
    role.disabled = Boolean(user?.you || user?.provider);
    const roleHint = h('p', { class: 'muted' });
    const { el: passwordBox, input: password } = passwordField(user ? 'New password' : 'Password', {
      autocomplete: 'new-password', required: !user && !ssoOn, minLength: minPassword, placeholder: user ? 'Unchanged' : '',
    }, user
      ? 'Leave empty to keep the current one. A new one signs the account out everywhere.'
      : ssoOn
        ? `Leave empty for somebody your identity provider signs in: the name above is then what it calls them. Otherwise at least ${minPassword} characters.`
        : `At least ${minPassword} characters. They can change it after signing in.`);
    const totpOff = h('input', { type: 'checkbox' });
    const machines = machinePicker(devices, user);
    const access = machines.el;
    const onHold = h('input', { type: 'checkbox', checked: Boolean(user?.suspended) });
    const sync = () => {
      roleHint.textContent = ROLE_HINTS[role.value] + (user?.provider ? ' Given by their groups at the identity provider, at each sign-in.' : user?.you ? ' You cannot change your own role.' : '');
      access.hidden = role.value === 'admin';
    };
    role.addEventListener('change', sync);
    sync();
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, user ? 'Save' : 'Add account');

    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(save, async () => {
          const account = {
            name: name.value.trim(), role: role.value, password: user?.you || user?.provider ? '' : password.value, totp_off: totpOff.checked,
            ...(role.value === 'admin' ? { devices: null, groups: [] } : machines.read()),
            suspended: onHold.checked,
          };
          try {
            if (user) await api('PUT', `api/v1/users/${user.id}`, account);
            else await api('POST', 'api/v1/users', account);
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            return;
          }
          if (user?.you) setMe({ ...me, name: account.name });
          close();
          toast(user ? `${account.name} saved` : `${account.name} added`, 'ok');
          onDone();
        });
      },
    },
      h('div', { class: 'row' }, field('User name', name), field('Role', role)),
      roleHint,
      user?.provider ? h('p', { class: 'muted' }, 'Signed in by the identity provider, which does its own second step: no password here, ever. Suspend the account to keep them out.')
        : user?.you ? h('p', { class: 'muted' }, 'Your own password and second step are changed under Security, where your current password is asked for.') : passwordBox,
      user?.totp && !user.you && check(totpOff, 'Switch off their two-factor sign-in',
        'For a lost phone. Their password alone signs them in until they set it up again.'),
      access,
      user && !user.you && check(onHold, 'Suspended', 'Cannot sign in until this is lifted, and is signed out now. Password, role and limits are kept.'),
      error,
      h('div', { class: 'actions' },
        user && !user.you && user.sessions > 0 && h('button', {
          type: 'button', class: 'left',
          onclick: async event => {
            try {
              const { ended } = await api('POST', `api/v1/users/${user.id}/logout`);
              toast(`${user.name} signed out of ${ended} browser${ended === 1 ? '' : 's'}`, 'ok');
              event.target.remove();
              onDone();
            } catch (ex) {
              toast(ex.message, 'error');
            }
          },
        }, 'Sign out everywhere'),
        h('button', { type: 'button', onclick: close }, 'Cancel'),
        save)));
    name.focus();
  });
}

async function removeUser(user, onDone) {
  const sure = await confirmBox({
    title: `Remove ${user.name}?`,
    message: 'The account is signed out everywhere and can no longer sign in.',
    action: 'Remove',
  });
  if (!sure) return;
  try {
    await api('DELETE', `api/v1/users/${user.id}`);
  } catch (ex) {
    toast(ex.message, 'error');
    return;
  }
  toast(`${user.name} removed`, 'ok');
  onDone();
}

async function devicesTab(refresh, does) {
  const { devices } = await api('GET', 'api/v1/wall');
  const changed = () => { refresh(); reloadWall(); };
  const modes = { pinned: 'Certificate remembered', system: 'Public certificate', insecure: 'Not checked' };
  does.append(h('button', {
    type: 'button',
    class: 'primary',
    onclick: () => openDialog('Add KVMs', body => body.append(addDevicesForm(changed))),
  }, icon('plus'), 'Add KVMs'));
  return [
    listed(devices.length > 0 && h('table', { class: 'rows' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Address'), h('th', {}, 'Connection'), h('th', {}))),
      h('tbody', {}, devices.map(device => h('tr', {},
        h('td', { class: 'wrap' }, device.name,
          device.same_as?.length > 0 && h('div', { class: 'error' }, `Same device as ${device.same_as.map(twin => twin.name).join(', ')}`)),
        h('td', { class: 'wrap' }, device.host, h('div', { class: 'muted' }, KINDS[device.kind] || device.kind)),
        // (A console over vncs:// is encrypted, and its certificate checked as one over https:// is; over vnc:// it is not.)
        h('td', {}, /^(https|vncs):/.test(device.url) ? modes[device.tls] : device.url.startsWith('vnc:') ? 'Unencrypted (vnc)' : 'Unencrypted (http)',
          !device.has_password && !NO_USER_NAME.includes(device.kind) && h('div', { class: 'error' }, 'No password saved')),
        h('td', {},
          h('button', { type: 'button', onclick: () => editDeviceDialog(device, changed) }, 'Edit'),
          h('button', { type: 'button', class: 'danger', onclick: () => removeDevice(device, changed) }, 'Remove')))))),
      'No KVMs yet. Add the first one with the button above.'),
  ];
}

// The user's own actions: key combinations and text to type, offered in every action menu.
async function actionsTab(refresh, does) {
  const actions = await loadSavedActions();
  does.append(h('button', { type: 'button', class: 'primary', onclick: () => editActionDialog(null, refresh) }, icon('plus'), 'New action'));
  const remove = async action => {
    const sure = await confirmBox({
      title: `Remove "${action.name}"?`,
      message: 'It disappears from the action menu of every KVM.',
      action: 'Remove',
    });
    if (!sure) return;
    try {
      await api('DELETE', `api/v1/actions/${action.id}`);
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    refresh();
  };
  return [
    h('p', { class: 'intro' },
      'Save the key combinations and commands you use often. They appear in the action menu of every KVM, ',
      'and can be run on many KVMs at once.'),
    listed(actions.length > 0 && h('table', { class: 'rows' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Does'), h('th', {}))),
      h('tbody', {}, actions.map(action => h('tr', {},
        h('td', { class: 'wrap' }, action.name, action.danger && h('span', { class: 'muted' }, ' · asks twice')),
        h('td', {}, action.kind === 'keys'
          ? h('kbd', {}, keysLabel(action.keys))
          : `Types saved text${action.enter ? ', then Enter' : ''}`),
        h('td', {},
          h('button', { type: 'button', onclick: () => editActionDialog(action, refresh) }, 'Edit'),
          h('button', { type: 'button', class: 'danger', onclick: () => remove(action) }, 'Remove')))))),
      'None yet.'),
  ];
}

// Create (action = null) or change one of the user's own actions.
function editActionDialog(action, onDone) {
  openDialog(action ? `Edit "${action.name}"` : 'New action', (body, close) => {
    const name = h('input', { type: 'text', value: action?.name || '', maxLength: 60, required: true, placeholder: 'Restart print spooler' });
    const kinds = ['keys', 'text'].map(kind => h('input', { type: 'radio', name: 'kind', value: kind, checked: (action?.kind || 'keys') === kind }));
    const picker = keyPicker(action?.kind === 'keys' ? action.keys : '');
    const keepsText = action?.kind === 'text';
    const text = h('textarea', {
      rows: 4, maxLength: 2000, spellcheck: false,
      placeholder: keepsText ? 'Leave empty to keep the saved text' : 'net stop spooler && net start spooler',
    });
    const enter = h('input', { type: 'checkbox', checked: action ? action.enter : true });
    const danger = h('input', { type: 'checkbox', checked: Boolean(action?.danger) });
    const keysPane = h('div', {}, h('p', { class: 'muted' }, 'Pressed together on the connected computer, then released.'), picker.el);
    const textPane = h('div', {},
      field('Text to type', text,
        "Typed as if on the computer's keyboard (US layout; on a JetKVM, the layout set on its own page). Stored encrypted; it is never shown again or written to the activity log."),
      check(enter, 'Press Enter afterwards'));
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, 'Save');
    const kind = () => kinds.find(input => input.checked).value;
    const show = () => { keysPane.hidden = kind() !== 'keys'; textPane.hidden = kind() !== 'text'; };
    for (const input of kinds) input.addEventListener('change', show);
    show();

    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(save, async () => {
          const payload = {
            name: name.value, kind: kind(), keys: picker.read(), text: text.value,
            enter: enter.checked, danger: danger.checked,
          };
          try {
            await api(action ? 'PUT' : 'POST', action ? `api/v1/actions/${action.id}` : 'api/v1/actions', payload);
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            return;
          }
          close();
          toast(`${name.value} saved`, 'ok');
          onDone();
        });
      },
    },
      field('Name', name),
      h('div', { class: 'row' },
        check(kinds[0], 'Key combination', 'Such as Win+L or Ctrl+Shift+Esc.'),
        check(kinds[1], 'Type text', 'A command, a path, a login.')),
      keysPane,
      textPane,
      check(danger, 'Ask for extra confirmation', 'For anything that restarts, deletes or logs out.'),
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), save)));
    name.focus();
  });
}

async function networkTab(refresh, does) {
  const [settings, netbird] = await Promise.all([api('GET', 'api/v1/settings'), api('GET', 'api/v1/netbird')]);
  const network = networkForm(settings, true);
  const form = h('form', {
    id: 'network-form',
    onsubmit: event => {
      event.preventDefault();
      busy(save, async () => {
        try {
          if (!(await applyNetwork(network.read()))) toast('Settings saved', 'ok');
        } catch (ex) {
          toast(ex.message, 'error');
        }
      });
    },
  },
    block('Reachable from',
      network.listen,
      network.other.length > 0 && setting('Also listening on', 'Written into the settings file by hand, and kept as it is.',
        h('span', { class: 'value' }, network.other.join(', ')))),
    block('Connection', network.secure, network.more));
  // (Outside the form: NetBird's settings are saved by a box of their own, and asked once before they are.)
  const tailnets = netbirdBlock(netbird, refresh);
  const save = saves(form);
  does.append(save);
  return [
    settings.bind_error && h('div', { class: 'note bad' },
      `The last change could not be applied and was undone: ${settings.bind_error}`),
    (settings.not_listening || []).length > 0 && h('div', { class: 'note bad' },
      `qKVM cannot listen on ${settings.not_listening.join(' and ')} at the moment. It keeps trying.`),
    settings.overridden && h('div', { class: 'note warn' },
      'qKVM was started with --bind or --port, which take priority over what is saved here.'),
    form,
    tailnets,
    block('As it runs now',
      setting('Listening on', null, h('span', { class: 'value' }, settings.listening.join('  ') || 'unknown')),
      settings.cert_fingerprint && setting('Certificate', 'Its SHA-256 fingerprint, to compare with what a browser shows.',
        h('code', {}, settings.cert_fingerprint)),
      settings.tailscale_certificate && setting('Tailscale\'s certificate',
        settings.tailscale_certificate.name
          ? `For https://${settings.tailscale_certificate.name}, until ${settings.tailscale_certificate.until.slice(0, 10)}. Every other name and address is served the certificate above.`
          : `None yet: ${settings.tailscale_certificate.said || 'not asked for yet'}. The certificate above is served meanwhile.`,
        settings.tailscale_certificate.fingerprint && h('code', {}, settings.tailscale_certificate.fingerprint)),
      setting('Version', null, h('span', { class: 'value' }, `qKVM ${settings.version}, started ${ago(settings.uptime)}`))),
  ];
}

// "Find KVMs" asks NetBird's own client where it is on this computer; where it is not (qKVM in a container beside NetBird's),
// NetBird's management API, with a token: set up here.
function netbirdBlock(netbird, refresh) {
  if (netbird.client) {
    return block('NetBird', setting('Its client is on this computer', 'Find KVMs asks it for the machines of your NetBird network. Nothing needs setting up here.'));
  }
  const state = netbird.url ? `On: ${new URL(netbird.url).host}` : 'Off';
  return block('NetBird',
    setting(state, 'Where qKVM runs in a container beside NetBird\'s, Find KVMs lists the machines of your NetBird network from its management API, with a token.',
      h('button', { type: 'button', onclick: () => netbirdDialog(netbird, refresh) }, netbird.url ? 'Change' : 'Set up')));
}

// The box that sets NetBird's management API up. It holds still: one size, its buttons where they stand.
function netbirdDialog(netbird, onDone) {
  openDialog('NetBird', (body, close) => {
    const address = h('input', {
      type: 'text', autocomplete: 'off', spellcheck: false, inputMode: 'url', maxLength: 500, value: netbird.url, placeholder: 'https://api.netbird.io',
    });
    const token = passwordField('Token', {
      autocomplete: 'off', maxLength: 400, placeholder: netbird.has_token ? 'Saved. Enter another to replace it.' : 'nbp_...',
    }, 'Of a service user that may see the peers. Stored encrypted, never shown again, and sent only to the address above.');
    const privately = h('input', { type: 'checkbox', checked: netbird.private });
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, 'Save');
    const send = async said => {
      error.hidden = true;
      try {
        return await api('PUT', 'api/v1/netbird', said, 60000);  // (the management API is asked once before anything is saved)
      } catch (ex) {
        error.textContent = ex.message;
        error.hidden = false;
        return null;
      }
    };
    const off = netbird.url && h('button', { type: 'button', class: 'danger' }, 'Turn off');
    if (off) {
      off.addEventListener('click', () => busy(off, async () => {
        if (!(await send({ url: '', token: '', private: false }))) return;
        toast('NetBird turned off', 'ok');
        close();
        onDone();
      }));
    }
    const form = h('form', {
      class: 'destination-form',
      onsubmit: event => {
        event.preventDefault();
        busy(save, async () => {
          const done = await send({ url: address.value.trim(), token: token.input.value, private: privately.checked });
          if (!done) return;
          toast(done.url ? `Saved: NetBird lists ${done.peers} connected machine${done.peers === 1 ? '' : 's'}` : 'NetBird turned off', 'ok');
          close();
          onDone();
        });
      },
    },
      h('div', { class: 'destination-fields' },
        h('p', { class: 'muted' }, 'In NetBird, make a service user, and a token for it. Find KVMs asks for its peers and suggests the KVMs among them; nothing is added without you.'),
        field('Management API', address, 'https://api.netbird.io for NetBird\'s own; your management server\'s address where you run it yourself.'),
        token.el,
        check(privately, 'May be a private address', 'The management server is on your own network (10.x, 172.16 to 31.x, 192.168.x, fc00::/7, 100.64.0.0/10). This computer and link-local addresses never are.')),
      error,
      h('div', { class: 'actions' }, off, h('button', { type: 'button', onclick: close }, 'Cancel'), save));
    body.append(form);
    address.focus();
  }, { size: 'destination' });
}

// --- updates ------------------------------------------------------------------------------------------

// Shows the "Update available" button in the top bar when there is something newer.
async function refreshUpdateBadge() {
  if (!can('admin')) return;
  let status;
  try {
    status = await api('GET', 'api/v1/update');
  } catch {
    return;
  }
  const badge = $('#update-badge');
  badge.hidden = !status.available;
  if (status.available) badge.title = `Version ${status.latest.version} is available`;
}

// After an update the wall restarts by itself; wait for the new version to answer, then load its page.
async function followRestart(version) {
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  showAuth('plain',
    h('h2', {}, `Updating to ${version}`),
    h('p', { class: 'loading' }, h('span', { class: 'spinner' }), 'qKVM is restarting. This page reloads by itself.'));
  for (let attempt = 0; attempt < 120; attempt++) {
    await sleep(1000);
    try {
      const health = await (await fetch('healthz', { cache: 'no-store', signal: AbortSignal.timeout(4000) })).json();
      if (health.version === version) {
        location.reload();
        return;
      }
    } catch { /* still restarting */ }
  }
  showAuth('plain',
    h('h2', {}, 'qKVM did not come back'),
    h('p', {}, `Version ${version} was installed, but it is not answering. If the new version could not start, `
      + 'the previous one is started again automatically; check its window or qkvm.log.'),
    h('div', { class: 'actions' }, h('button', { type: 'button', class: 'primary', onclick: () => location.reload() }, 'Reload')));
}

// "48.2 MB", "310 KB": a download's size, as the Updates view says it.
function sizeInWords(bytes) {
  return bytes >= 100000 ? `${(bytes / 1e6).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1000))} KB`;
}

// What installing a version brings beside the program: the libraries it downloads, or that it has them all already.
function bringsInWords(libraries) {
  if (!libraries?.brought) return null;
  return libraries.fetch.length
    ? `It brings ${libraries.brought} ${libraries.brought === 1 ? 'library' : 'libraries'} of its own and downloads ${sizeInWords(libraries.size)}: ${libraries.fetch.join(', ')}.`
    : `It brings ${libraries.brought} ${libraries.brought === 1 ? 'library' : 'libraries'} of its own, all on this computer already: nothing more to download.`;
}

// Installing new code asks for the password again, like changing it does.
function installUpdateDialog(status, onDone) {
  const version = status.latest.version;
  openDialog(`Install version ${version}`, (body, close) => {
    const { el, input } = passwordField('Your password', { autocomplete: 'current-password', required: true });
    const error = h('p', { class: 'error', hidden: true });
    const progress = h('p', { class: 'muted progress', hidden: true });
    const install = h('button', { type: 'submit', class: 'primary' }, 'Install');
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        busy(install, async () => {
          // How far it is, from the view, while the request runs (a download of many MB on a slow line takes minutes).
          let asking = true;
          const follow = (async () => {
            while (asking) {
              await sleep(1500);
              try {
                const now = await api('GET', 'api/v1/update');
                if (asking && now.progress) {
                  progress.textContent = `${now.progress}...`;
                  progress.hidden = false;
                }
              } catch { /* asked again in a moment */ }
            }
          })();
          let result;
          try {
            // The download is part of this request. Given up on after half a minute, the page would say
            // "took too long" while the new version is installed and started under it all the same.
            result = await api('POST', 'api/v1/update/install', { password: input.value }, INSTALL_PATIENCE);
          } catch (ex) {
            if (ex.code === 'unfit') {  // (what stands in the way, and how to install it instead, the view says: once)
              asking = false;
              close();
              onDone();
              return;
            }
            // A proxy that cut the long request (or a line that dropped it) leaves the installation running: the view says
            // how it ends.
            const cut = ex.code === 'network' || ex.code === 'timeout' || ex.code === 'invalid_response' || (!ex.data && [502, 504].includes(ex.status));
            const ended = cut ? await installEnded(version) : null;
            asking = false;
            await follow;
            if (ended?.current === version) {
              result = { restarting: true };  // (qKVM restarted on it before the page looked: followed, and the page reloads)
            } else if (ended?.installed === version) {
              result = { restarting: ended.supervised };
            } else {
              error.textContent = ended?.error || ex.message;
              error.hidden = false;
              progress.hidden = true;
              return;
            }
          }
          asking = false;
          close();
          if (result.restarting) {
            followRestart(version);
          } else {
            toast(`Version ${version} is installed. Restart qKVM to start using it.`, 'ok');
            refreshUpdateBadge();
            onDone();
          }
        });
      },
    },
      h('p', {}, status.supervised
        ? 'The new version is downloaded, checked, and installed next to the current one. qKVM then restarts by itself; everyone has to sign in again.'
        : 'The new version is downloaded, checked, and installed next to the current one. It takes effect the next time qKVM is started.'),
      bringsInWords(status.libraries) && h('p', {}, bringsInWords(status.libraries)),
      h('p', { class: 'muted' }, 'If the new version cannot start, qKVM goes back to this one by itself.'),
      h('input', { type: 'text', autocomplete: 'username', value: me?.name || 'admin', hidden: true }),
      el,
      progress,
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), install)));
    input.focus();
  });
}

// How an installation whose request was cut ended, as the Updates view says it once it is no longer under way (or null
// where the wall did not answer for that long). (An update's own word for where it is, which is no tile's.)
const UPDATE_INSTALLING = 'installing';

async function installEnded(version) {
  for (let attempt = 0; attempt < 600; attempt++) {
    try {
      const now = await api('GET', 'api/v1/update');
      if (now.state !== UPDATE_INSTALLING) return now;
    } catch (ex) {
      if (ex.status === 401 || ex.status === 403) return null;
    }
    await sleep(2000);
  }
  return null;
}

// A command to be typed on the computer qKVM runs on, as it is, with a button that copies it.
function commandLine(command) {
  const box = h('input', {
    type: 'text', readOnly: true, value: command, class: 'mono', spellcheck: false, 'aria-label': 'Command',
    onfocus: event => event.target.select(),
  });
  const copy = h('button', { type: 'button' }, icon('copy'), 'Copy');
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(command);
      toast('Copied', 'ok');
    } catch {  // no clipboard access on a plain http address
      box.focus();
      box.select();
      toast('Press Ctrl+C to copy it', 'info');
    }
  });
  return h('div', { class: 'once command' }, box, copy);
}

async function updatesTab(refresh, does) {
  const status = await api('GET', 'api/v1/update');
  const latest = status.latest;
  const checkNow = h('button', { type: 'button', disabled: !status.repo }, icon('rotate'), 'Check for updates');
  checkNow.addEventListener('click', () => busy(checkNow, async () => {
    try {
      await api('POST', 'api/v1/update/check');
    } catch (ex) {
      toast(ex.message, 'error');
    }
    refreshUpdateBadge();
    refresh();
  }));
  const auto = h('input', { type: 'checkbox', checked: status.auto_check, disabled: !status.repo });
  auto.addEventListener('change', async () => {
    try {
      await api('PUT', 'api/v1/update', { auto_check: auto.checked });
    } catch (ex) {
      toast(ex.message, 'error');
    }
  });

  // What is so, in a sentence under the version; what needs doing something about, as a notice above it
  // (and then not said a second time under the version).
  let state = null;
  let notice = null;
  if (!status.repo) {
    notice = h('div', { class: 'note warn' },
      'Updates are not set up. This copy does not know which GitHub repository its releases are published in; ',
      'see "Publishing releases" in the qKVM guide (GUIDE.md).');
  } else if (status.installed && !status.supervised) {
    notice = h('div', { class: 'note' }, `Version ${status.installed} is installed. Restart qKVM to start using it.`);
  } else if (status.installed) {
    // Under a starter the page that installed it follows the restart that comes a second later, and other pages see this
    // for that second; it stays where that restart was not made: whoever asked for it lost the right while it was written.
    notice = h('div', { class: 'note' }, `Version ${status.installed} is installed and is used from the next start of qKVM. `,
      h('code', {}, 'qkvm restart'), ' on its computer starts it now.');
  } else if (status.available) {
    state = 'A newer version is available.';
  } else if (status.checked_ago == null) {
    state = 'Not checked for updates yet.';
  } else {
    state = `You have the newest version. Checked ${ago(status.checked_ago)}.`;
  }
  does.append(checkNow);
  // Offered only where the wall found, when it found the update, that this copy can take it in place: never a password
  // asked for first and then "needs a newer library" (0.2.0 did that).
  if (status.available && !status.container && status.installable && status.in_place === true) {
    does.append(h('button', { type: 'button', class: 'primary', onclick: () => installUpdateDialog(status, refresh) },
      icon('download'), `Install ${latest.version}`));
  }

  return [
    notice,
    status.error && h('div', { class: 'note bad' }, status.error),
    status.available && status.container && status.image_commands?.length === 2 && h('div', { class: 'note' },
      'This copy runs in a container. To update it, get the new image and start the container from it. With compose:',
      commandLine(status.image_commands[0]),
      'Without compose, pull the image, then remove the container and run it again as before:',
      commandLine(status.image_commands[1])),
    status.available && !status.container && !status.installable && h('div', { class: 'note' },
      'This copy has no release key built in, so it cannot tell who published an update and does not install one by itself. ',
      'Install the new version by hand, or start qKVM with ', h('code', {}, '--allow-unsigned-updates'), '.'),
    status.available && !status.container && status.installable && status.in_place === false && h('div', { class: 'note' },
      `Version ${latest.version} cannot be installed from here. ${status.unfit}`,
      // (No command where it needs another Python: pip, run by this one, keeps the version there is.)
      status.command && [' Install it with pip on the computer qKVM runs on, then restart qKVM:', commandLine(status.command)]),
    block(null,
      setting('This copy', state || 'The version that is running.', h('span', { class: 'value' }, `qKVM ${status.current}`)),
      status.own_libraries?.length > 0 && setting('Its libraries',
        `It runs ${status.own_libraries.length} ${status.own_libraries.length === 1 ? 'library' : 'libraries'} of its own, brought with it when it was installed in place.`),
      status.available && setting(`Version ${latest.version}`,
        [latest.published ? `Released ${new Date(latest.published).toLocaleDateString()}.` : null,
          status.in_place === true && !status.container && bringsInWords(status.libraries)].filter(Boolean).join(' ') || null,
        /^https:\/\/github\.com\//.test(latest.url) && h('a', {
          class: 'btn', href: latest.url, target: '_blank', rel: 'noopener noreferrer',
        }, icon('external'), 'Release page'))),
    status.available && latest.notes && h('pre', { class: 'notes' }, latest.notes),
    block('How updates work',
      check(auto, 'Check automatically once a day',
        'Asks GitHub whether a newer release exists. Nothing about your KVMs is sent. Installing is always your decision.')),
    status.repo && h('p', { class: 'footnote' },
      `Releases come from github.com/${status.repo}. `,
      status.signed
        ? 'A release is installed only if it carries a valid signature from the publisher.'
        : status.installable
          ? 'qKVM was started with --allow-unsigned-updates: a download is only checked against the checksum published with it.'
          : 'This copy tells you about new versions and leaves installing them to you.'),
  ];
}

// One's own password, changed: asked for with the one it replaces, as everything is that changes who gets in.
function changePasswordDialog() {
  openDialog('Change password', (body, close) => {
    const boxes = [
      passwordField('Current password', { autocomplete: 'current-password', required: true }),
      passwordField('New password', { autocomplete: 'new-password', required: true }),
      passwordField('Repeat new password', { autocomplete: 'new-password', required: true }),
    ];
    const [current, next, again] = boxes.map(box => box.input);
    const coach = passwordCoach(next, again);
    const error = h('p', { class: 'error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, 'Change password');
    body.append(h('form', {
      onsubmit: event => {
        event.preventDefault();
        error.hidden = true;
        const problem = coach.problem();
        if (problem) {
          error.textContent = problem;
          error.hidden = false;
          return;
        }
        busy(save, async () => {
          try {
            await api('POST', 'api/v1/password', { current: current.value, new: next.value });
          } catch (ex) {
            error.textContent = ex.message;
            error.hidden = false;
            current.select();
            return;
          }
          close();
          toast('Password changed. Other browsers were signed out.', 'ok');
        });
      },
    },
      h('input', { type: 'text', autocomplete: 'username', value: me?.name || 'admin', hidden: true }),
      boxes[0].el,
      boxes[1].el,
      coach.meter,
      boxes[2].el,
      coach.rules,
      error,
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: close }, 'Cancel'), save)));
    current.focus();
  });
}

async function securityTab(refresh) {
  const asked = await api('GET', 'api/v1/session');
  const session = can('admin') ? asked : null;  // only admins deal with the recovery key
  const unattended = asked.unlocks_at_start;
  const signOut = scope => async () => {
    try {
      await api('POST', 'api/v1/logout', { scope });
    } catch (ex) {
      toast(ex.message, 'error');
      if (ex.code !== 'not_saved') return;
      if (scope === 'others') return;
      await sleep(8000);  // signed out all the same: time to read why a restart might undo it, then the page shows it
      location.reload();
      return;
    }
    if (scope === 'others') toast('Other browsers signed out', 'ok');
    else location.reload();
  };
  const does = (label, work, danger) => {
    const button = h('button', { type: 'button', class: danger ? 'danger' : '' }, label);
    button.addEventListener('click', () => busy(button, async () => work()));
    return button;
  };
  return [
    block('Sessions',
      setting('This browser', `Signed in as ${me?.name || 'you'}.`, does('Sign out', signOut('this'))),
      setting('Other browsers', 'Every other browser signed in as you has to enter the password again.',
        does('Sign out my other browsers', signOut('others')))),
    session && block('Recovery key',
      setting('Recovery key',
        session.recovery
          ? `The way back in when a password is forgotten. The current key is from ${new Date(session.recovery_created * 1000).toLocaleDateString()}; a new one replaces it.`
          : 'The way back in when a password is forgotten. None has been made yet.',
        does(session.recovery ? 'Create a new recovery key' : 'Create a recovery key', () => newRecoveryKey(refresh)))),
    block('Two-factor sign-in', me?.totp
      ? [
        setting('Second step', 'On: signing in asks for a code from your authenticator app.', does('Switch off...', () => twoFactorOff(refresh), true)),
        setting('One-time codes', `${me.recovery_codes} left. For signing in when the phone is not at hand; each works once.`,
          does('Make ten new ones...', () => newOneTimeCodes(refresh))),
      ]
      : setting('Second step', 'Off. With it, signing in also asks for a 6-digit code from an authenticator app on your phone.',
        does('Add a second step', () => twoFactorSetup(refresh)))),
    block('Password',
      setting('Password', 'Asked for with the one it replaces. Changing it signs your other browsers out.',
        does('Change password...', changePasswordDialog))),
    h('p', { class: 'footnote' },
      "KVM passwords are stored encrypted, and each account's password can unlock them for the running program. ",
      unattended
        ? 'This qKVM opens them itself after a restart and carries on watching: the key for that is kept in its data folder, or where --unlock-file says. Whoever has that key and the data folder has the KVM passwords. Started with --locked-start, it keeps no such key.'
        : 'After a restart this qKVM cannot reach the KVMs until someone signs in: it was started with --locked-start, or nobody has signed in yet since it was told otherwise.'),
  ];
}

// What is written of a program's sign-in through the browser, beside who and from where.
function handoffDetail(entry) {
  if (!entry.handoff && !entry.event?.startsWith('handoff_')) return [];
  return [
    entry.asked_from && `asked from ${entry.asked_from}`, entry.approved_from && `let in from ${entry.approved_from}`,
    entry.wall && `connected to ${entry.wall}`, entry.provider && 'an account of the identity provider',
    entry.ended && 'too many wrong ones: the program has to begin again',
    entry.why === 'verifier' && 'asked for with another secret than it was begun with', entry.why === 'stopped' && 'the sign-in in the browser had ended',
    entry.full && 'refused: too many were under way',
    entry.unsaid && `${entry.unsaid} more before it, not listed`,
  ].filter(Boolean);
}

function eventLabel(entry) {
  if (entry.event === 'login_failed' && entry.step === 'code') return 'Wrong two-factor code';
  if (entry.handoff) {  // (a program signed in through the browser)
    if (entry.event === 'login') return 'Program signed in through the browser';
    return entry.step === 'handoff_code' ? 'Wrong code for a program' : 'Program not signed in through the browser';
  }
  if (entry.event === 'login_failed' && entry.provider) return 'Not signed in by the identity provider';
  if (entry.event === 'login' && entry.provider) return 'Signed in by the identity provider';
  if (entry.event === 'settings_changed' && 'alerts' in entry) return entry.alerts ? 'Alerts saved (on)' : 'Alerts saved (off)';
  if (entry.event === 'settings_changed' && 'update_check' in entry) {
    return entry.update_check ? 'Daily update check switched on' : 'Daily update check switched off';
  }
  if (entry.event === 'live_control') {
    if (entry.on) return entry.from ? 'Keyboard and mouse taken over' : 'Keyboard and mouse taken';
    return !entry.why || entry.why === 'closed' || entry.why === 'idle' ? 'Keyboard and mouse given back' : 'Keyboard and mouse taken away';
  }
  return EVENTS[entry.event] || entry.event;
}

// Why a live line's keyboard and mouse were taken away (`why` of `live_control`, the line's own words: live.py).
const TAKEN_AWAY = {
  signed_out: 'the sign-in ended', unconfirmed: 'the identity proxy had not confirmed the sign-in for a while', not_allowed: 'the account may no longer act on it', not_found: 'no longer on the wall of this account',
  gone: 'the machine was changed or taken off the wall', dropped: 'the machine stopped taking them', closing: 'qKVM stopped',
  flooding: 'the line sent far more than a viewer would', bad_message: 'the line sent a message longer than any it carries',
};

// What the activity log says of keyboard and mouse: taken over from whom, taken away and why, given back for want of input.
function liveControlDetail(entry) {
  if (entry.event !== 'live_control') return '';
  if (entry.on) return entry.from ? `from ${entry.from}` : '';
  if (entry.why === 'taken') return entry.by ? `taken over by ${entry.by}` : 'taken over';
  if (entry.why === 'idle') return entry.minutes ? `after ${entry.minutes} minutes without input` : 'after a time without input';
  return entry.why && entry.why !== 'closed' ? TAKEN_AWAY[entry.why] || entry.why : '';
}

// The machine the activity log is to show when it is opened from that machine's enlarged view (its id): taken once.
let activityFor = null;

// What a download of the activity log was of (`asked` of `activity_exported`), in the page's words.
function exportedOf(entry, names) {
  if (entry.event !== 'activity_exported') return '';
  const asked = entry.asked && typeof entry.asked === 'object' ? entry.asked : {};
  const when = at => (typeof at === 'number' ? new Date(at * 1000).toLocaleString() : '');
  return [
    entry.format === 'jsonl' ? 'JSON lines' : 'CSV',
    asked.device && `of ${names.get(asked.device) || asked.device}`, asked.user && `by ${asked.user}`,
    asked.kind && { signin: 'signing in', action: 'actions on machines', change: 'changes', alert: 'alerts' }[asked.kind],
    asked.since != null && `from ${when(asked.since)}`, asked.until != null && `to ${when(asked.until)}`,
    Array.isArray(asked.q) && asked.q.length && `with "${asked.q[0]}"`,
  ].filter(Boolean).join(' ');
}

// What the activity log says of a live view: how long it was open, why it ended where that was not its viewer's doing,
// and how many entries of the same account's live views were left out before it (more than are written in an hour).
function liveViewDetail(entry) {
  if (entry.event !== 'live_opened' && entry.event !== 'live_closed') return [];
  return [
    entry.event === 'live_closed' && typeof entry.seconds === 'number' && `open ${spanText(entry.seconds)}`,
    entry.event === 'live_closed' && entry.why && entry.why !== 'closed' && (TAKEN_AWAY[entry.why] || entry.why),
    entry.unsaid && `${entry.unsaid} earlier ${entry.unsaid === 1 ? 'entry' : 'entries'} of this account's live views not written: more than are kept an hour`,
  ];
}

// Said as the listeners end (qKVM stopping, or its network settings changed): what an account's allowance left out, and no
// later entry of it had said yet.
function leftOutDetail(entry) {
  if (entry.event !== 'activity_left_out' || !entry.unsaid) return [];
  const of = { live: 'live views', console_opened: 'consoles opened', console_failed: 'consoles not opened' }[entry.of] || entry.of;
  return [`${entry.unsaid} ${entry.unsaid === 1 ? 'entry' : 'entries'} of this account's ${of} not written: more than are kept an hour`];
}

// The activity log's own lines (its chain: GUIDE.md "Activity log"): a seal and why it was written, and a check and what it found.
const SEALED_WHY = {
  start: 'qKVM started', stop: 'qKVM stopped', hourly: 'every hour', daily: 'for the daily seal of the alerts',
};
function sealDetail(entry) {
  if (entry.event === 'log_checked') {
    const intact = entry.unproved ? `intact where it is chained, ${entry.unproved} ${entry.unproved === 1 ? 'line' : 'lines'} not proved` : 'intact';
    return [entry.intact ? intact : `broken${entry.broken_at != null ? ` at line ${entry.broken_at}` : ''}`, entry.last != null && `to line ${entry.last}`];
  }
  if (entry.event !== 'log_sealed') return [];
  if (entry.why === 'genesis') return [`the chain begins${entry.before ? `: ${entry.before} earlier ${entry.before === 1 ? 'line' : 'lines'} taken in` : ''}`];
  if (entry.why === 'unchained') return [`${entry.count} ${entry.count === 1 ? 'line' : 'lines'} written without the chain after the wall stopped taken in, not proved`];
  if (entry.why === 'broken') return ['the log was not as the wall left it', entry.said];
  if (entry.why === 'pruned') return [entry.to != null ? `lines up to ${entry.to} let go with the oldest file` : `${entry.let_go} lines from before the chain let go with the oldest file`];
  return [SEALED_WHY[entry.why] || entry.why];
}

function consoleDetail(entry) {
  if (entry.event !== 'console_opened' && entry.event !== 'console_failed') return [];
  return [entry.unsaid && `${entry.unsaid} earlier ${entry.unsaid === 1 ? 'entry' : 'entries'} of this account's consoles not written: more than are kept an hour`];
}

// An alert of a machine's screen watch (screens.py), as words: what went off, or that it is over.
function watchText(entry) {
  const minutes = `${entry.minutes} ${entry.minutes === 1 ? 'minute' : 'minutes'}`;
  if (entry.watch === 'no_signal') return entry.back ? 'Back to normal: a picture again' : `No signal for ${minutes}`;
  return entry.back ? 'Back to normal: the screen changes again' : `Screen unchanged for ${minutes}`;
}

// The alert's line, and where it kept the picture that set it off, a link that shows it.
function alertWords(entry) {
  return entry.watch ? watchText(entry) : `${LABELS[entry.was] || entry.was} to ${WORDS.code_states[entry.code] || LABELS[entry.state] || entry.state}`;
}

function pictureLink(entry) {
  if (!entry.picture || !entry.device_id) return null;
  return h('button', { type: 'button', class: 'link', onclick: () => alertPictureDialog(entry) }, 'Picture');
}

function alertPictureDialog(entry) {
  openDialog(`${entry.device}: ${watchText(entry)}`, body => {
    const gone = h('p', { class: 'muted', hidden: true }, 'This picture is no longer kept: only the last alert\'s of each machine is, for 30 days.');
    const picture = h('img', {
      class: 'alert-picture', alt: `The screen of ${entry.device} when the alert went off`,
      src: `api/v1/devices/${encodeURIComponent(entry.device_id)}/alert-picture/${encodeURIComponent(entry.picture)}`,
    });
    picture.addEventListener('error', () => { picture.remove(); gone.hidden = false; });
    body.append(picture, gone);
    if (entry.picture_at) body.append(h('p', { class: 'muted' }, `Seen by the wall ${new Date(entry.picture_at * 1000).toLocaleString()}.`));
  }, { size: 'wide' });
}

// What a check of the activity log's chain found (POST /api/v1/audit/check): intact, or where it is broken and how, in a box
// of one size whose list scrolls.
function logCheckDialog(state) {
  const result = state.result;
  // (Lines taken in without the chain after a stop are not proved: never said as plainly intact.)
  const title = !result ? 'The activity log could not be checked'
    : result.intact ? (result.unchained ? 'The activity log is intact where it is chained' : 'The activity log is intact') : 'The activity log is broken';
  openDialog(title, body => {
    const how = result ? (result.intact ? (result.unchained ? 'unproved' : 'intact') : 'broken') : 'failed';
    body.append(h('p', { class: { intact: 'note good', unproved: 'note warn' }[how] || 'note bad', 'data-check': how }, state.said));
    if (result) {
      const found = [
        ...result.problems.map(problem => h('li', { class: 'bad' }, icon('alert'), h('span', {}, problem.line != null ? `Line ${problem.line}: ${problem.said}` : problem.said))),
        ...(result.more ? [h('li', { class: 'bad' }, icon('alert'), h('span', {}, `and ${result.more} more`))] : []),
        ...result.notes.map(note => h('li', { class: 'unknown' }, icon('info'), h('span', {}, note))),
      ];
      if (found.length) body.append(h('ul', { class: 'progress check-found' }, found));
      if (result.last != null) {
        body.append(h('p', { class: 'muted' }, `The head of the log: line ${result.last}`), h('code', { class: 'fingerprint mono' }, result.head));
      }
      // (What intact cannot show is said wherever it is: the outside review of 0.4.0, the settings and the log put back together.)
      body.append(h('p', { class: 'muted', 'data-check-limits': true },
        'Checked on the wall with its key, against the head it wrote last and the place its settings keep. Intact means the lines '
        + 'are as the wall wrote them. It cannot show an older copy of the whole data folder put back (the settings and the log '
        + 'together), nor a log written anew by someone who holds the wall or its vault: both check as intact here. The heads kept '
        + 'outside it (syslog, the daily seal of an alert destination) show them, checked with python -m qkvm.checklog --heads.'));
    }
  }, { size: 'wide' });
}

// What the activity log is short of where it was read (`missing` of its answer): entries the wall could not write, or only has
// not yet, which come (its `why` begins so: store.NOT_YET).
const notYet = lost => lost.why.startsWith('not written yet:');

function logShort(lost) {
  const [entries, are] = lost.count === 1 ? ['1 entry', 'is'] : [`${lost.count} entries`, 'are'];
  const since = new Date(lost.since * 1000).toLocaleString();
  if (notYet(lost)) return `${entries} since ${since} ${are} ${lost.why}. Look again in a moment.`;
  return `${entries} ${are} missing from this log since ${since}: it could not be written (${lost.why}). What was done in that time was done all the same.`;
}

async function activityTab(refresh, does) {
  // What can be narrowed to: the machines on the wall, the accounts and the tokens (a token acts under its name and "(token)").
  const [{ devices }, { users }, { tokens }] = await Promise.all([api('GET', 'api/v1/wall'), api('GET', 'api/v1/users'), api('GET', 'api/v1/tokens')]);
  const names = new Map(devices.map(device => [device.id, device.name]));
  const detail = entry => [
    entry.device, entry.account, ROLE_NAMES[entry.role], entry.name || ACTION_NAMES[entry.action] || entry.action,
    entry.strength && (entry.strength === 'light' ? 'pressing lightly' : 'pressing firmly'),
    entry.event === 'alert' && alertWords(entry),
    entry.held && 'not sent: alerts were paused', entry.event !== 'live_control' && !entry.watch && entry.minutes && `${entry.minutes} minutes`,
    entry.browser, entry.service && `through ${entry.service}`, entry.event === 'push_removed' && entry.why === 'gone' && 'its push service said it is no longer subscribed',
    entry.destination, entry.event?.startsWith('destination_') && entry.host, entry.event === 'alert_not_delivered' && entry.said,
    entry.event === 'alert_secret_expires' && (entry.days < 0 ? `it ended on ${entry.expires}: enter a new one` : `on ${entry.expires}`),
    entry.untold && `not sent: ${entry.untold}`,
    entry.event === 'push_key_made' && entry.replaced && 'in place of one that did not open',
    entry.recovery_code && `with a one-time code (${entry.codes_left} left)`,
    entry.event === 'login_failed' && entry.suspended && 'the account is suspended',
    ...handoffDetail(entry),
    entry.event === 'login_failed' && entry.no_second_step && 'the key of its second step does not open',
    entry.event === 'login_failed' && entry.provider && entry.said,
    entry.event === 'user_added' && entry.provider && 'at its first sign-in by the identity provider',
    entry.event === 'user_changed' && entry.by === 'provider' && entry.was && `by its groups at the identity provider (was ${ROLE_NAMES[entry.was] || entry.was})`,
    entry.event === 'oidc_changed' && (entry.enabled ? `on, ${entry.issuer}` : 'off'),
    entry.event === 'oidc_changed' && entry.secret && 'client secret replaced',
    entry.event === 'networks_searched' && `${inWords(entry.networks || [])}: ${entry.asked} addresses asked, ${entry.found} found`,
    entry.event === 'open_in_changed' && (Object.keys(entry.open_in || {}).map(kind => OPEN_IN[kind] || kind).join(', ') || 'none left'),
    entry.no_such_account && 'no account of the name that was typed',
    entry.event?.startsWith('media_') && entry.image, entry.event?.startsWith('media_') && entry.drive && entry.drive !== 'cd' && MEDIA_DRIVES_SAID[entry.drive],
    entry.event?.startsWith('media_') && entry.writable && 'writable', entry.event?.startsWith('media_') && MEDIA_BOOT_SAID[entry.boot],
    entry.event?.startsWith('media_') && entry.restart && 'with a restart',
    entry.event?.startsWith('media_') && entry.size != null && (entry.sent != null ? `${bytesText(entry.sent)} of ${bytesText(entry.size)} came` : bytesText(entry.size)),
    entry.event?.startsWith('media_') && entry.sha256 && `SHA-256 ${entry.sha256}`,
    entry.event === 'export_made' && (entry.encrypted ? 'encrypted, with the passwords' : 'plain, without passwords'),
    entry.event === 'export_made' && entry.not_opened && `${entry.not_opened} saved ${entry.not_opened === 1 ? 'secret' : 'secrets'} did not open and ${entry.not_opened === 1 ? 'is' : 'are'} not in it`,
    (entry.event === 'export_made' || entry.event === 'import_done') && Array.isArray(entry.parts) && entry.parts.map(part => FILE_PARTS[part] || part).join(', '),
    entry.event === 'import_done' && `${entry.devices} ${entry.devices === 1 ? 'device' : 'devices'} and ${entry.actions} saved ${entry.actions === 1 ? 'action' : 'actions'} added`,
    entry.event === 'log_gap' && `${entry.count} since ${new Date(entry.since * 1000).toLocaleString()} (${entry.why})`,
    entry.event === 'settings_restored' && entry.damaged && `the file is kept as ${entry.damaged}`,
    entry.event === 'settings_restored' && entry.why && `what was wrong with it: ${entry.why}`,
    entry.event === 'login' && entry.sso && 'by the identity provider', entry.sessions != null && `${entry.sessions} browsers`,
    entry.require_totp && `required of: ${{ admin: 'admins', operator: 'admins and operators', viewer: 'everybody' }[entry.require_totp] || 'nobody'}`,
    entry.action === 'port' && entry.port && `port ${entry.port}`,
    liveControlDetail(entry),
    entry.keys && keysLabel(entry.keys), entry.chars && `${entry.chars} characters`,
    entry.input && `for port ${entry.input}`, entry.one_input && 'sent as for a KVM of one input', entry.mac,
    entry.batch && 'bulk run', entry.version && `version ${entry.version}`, entry.note, entry.error, entry.url,
    ...liveViewDetail(entry), ...consoleDetail(entry), ...leftOutDetail(entry), exportedOf(entry, names), ...sealDetail(entry),
  ].filter(Boolean).join(' · ');
  const line = entry => h('tr', {},
    h('td', { class: 'when' }, new Date(entry.time * 1000).toLocaleString()),
    h('td', {}, entry.user || ''),
    h('td', {}, eventLabel(entry)),
    h('td', { class: 'wrap' }, detail(entry), entry.picture && ' ', pictureLink(entry)),
    h('td', {}, entry.ip));
  const find = h('input', {
    type: 'search', placeholder: 'A name, a machine, an address...', 'aria-label': 'Find in the activity log', spellcheck: false, autocomplete: 'off',
  });
  const kind = h('select', { 'aria-label': 'What kind' }, [
    ['', 'Everything'], ['signin', 'Signing in'], ['action', 'Actions on machines'], ['change', 'Changes'], ['alert', 'Alerts'],
  ].map(([value, label]) => h('option', { value }, label)));
  const byName = (a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' });
  const machine = h('select', { 'aria-label': 'Which machine' },
    h('option', { value: '' }, 'Every machine'),
    [...devices].sort((a, b) => byName(a.name, b.name)).map(device => h('option', { value: device.id }, device.name)));
  // Whose, by the name it is written under: typed, with the accounts and tokens of today offered. (An account that was
  // removed is in the log all the same, and is often the one looked for.)
  const offered = h('datalist', { id: 'activity-accounts' },
    [...users.map(user => user.name), ...tokens.map(token => `${token.name} (token)`)].sort(byName).map(name => h('option', { value: name })));
  const who = h('input', {
    type: 'text', class: 'who', placeholder: 'Anybody', 'aria-label': 'Whose: an account or a token, by its name',
    spellcheck: false, autocomplete: 'off', maxLength: 100,
  });
  who.setAttribute('list', 'activity-accounts');  // (an attribute only: the property of that name cannot be set)
  if (activityFor && names.has(activityFor)) machine.value = activityFor;
  activityFor = null;
  // From and to, to the minute: "to 10:30" is to the end of that minute.
  const from = h('input', { type: 'datetime-local', 'aria-label': 'From' });
  const to = h('input', { type: 'datetime-local', 'aria-label': 'To' });
  const moment = (input, end) => {
    const at = input.value ? new Date(input.value).getTime() / 1000 : NaN;
    return Number.isFinite(at) && at >= 0 ? at + (end ? 59.999 : 0) : null;
  };
  const rows = h('tbody', {});
  const none = h('p', { class: 'nothing', hidden: true }, 'Nothing found.');
  // A log that could not be written for a while has a hole in it, and says so: what was done then was done all the same.
  const hole = h('div', { class: 'note bad', hidden: true });
  const older = h('button', { type: 'button', class: 'link' }, 'Show older');
  const foot = h('div', { class: 'lines-foot', hidden: true }, older);  // the list's last line, while there is more of it
  // `upTo`: the time of the oldest entry shown, for the next page (what is that old or older; "To" is later than it).
  const asked = (upTo = null) => {
    const typed = find.value.trim();
    const lower = typed.toLowerCase();
    // What is shown here ("Keep awake", "Wrong password") is not what the log is written with (jiggler_on,
    // login_failed). Somebody looks for what they see: it is asked for under both names.
    const also = typed.length < 3 ? [] : Object.entries({ ...EVENTS, ...ACTION_NAMES, ...LABELS, ...WORDS.code_states })
      .filter(([, label]) => label.toLowerCase().includes(lower)).map(([key]) => key).slice(0, 15);
    const since = moment(from, false);
    const until = upTo != null ? upTo : moment(to, true);
    return [...new Set([typed, ...also])].filter(Boolean).map(word => `q=${encodeURIComponent(word)}`).join('&') + `&kind=${kind.value}`
      + (machine.value ? `&device=${encodeURIComponent(machine.value)}` : '') + (who.value.trim() ? `&user=${encodeURIComponent(who.value.trim())}` : '')
      + (since != null ? `&since=${since}` : '') + (until != null ? `&until=${until}` : '');
  };
  // The next page is what is as old as the oldest entry shown, or older, with the entries of that very moment that are shown
  // already asked for again and left out, by what they are. (Asked for as what is older than it, "Show older" never came to
  // the rest of a moment that a page's edge cut through: on Windows before Python 3.13, whose clock ticks every 15.6 ms, a
  // removal of many machines or a file taken in writes hundreds of entries of one time. Left out by their count, entries of
  // that moment written since came first and pushed as many shown ones onto the page again: the reviewer of FX-C.)
  const PAGE = 200;
  const MOST = 500;  // (the most the route gives at once)
  let last = null;  // the time of the oldest entry shown
  let atLast = new Map();  // the entries shown of that time, as JSON, and how often each (two alike are two)
  let tied = 0;  // how many those are
  // What the list shown answers (asked()): "Show older" goes on with that question only. (A narrowing typed and "Show older"
  // clicked without Enter: the click came after the box's change, went on from the old list's oldest entry with the new
  // question, and the list held what the box left out: the second reviewer of FX-C.)
  let shownFor = null;
  let turn = 0;
  const load = async more => {
    const mine = ++turn;  // an answer that comes after a newer question was asked is not shown
    const since = moment(from, false);
    const until = moment(to, true);
    if (since != null && until != null && since > until) {
      toast('"From" has to be before "To"', 'error');
      return;
    }
    const question = asked();
    const paging = more && last != null && question === shownFor;
    const ask = async path => {
      try {
        return await api('GET', path);
      } catch (ex) {
        // The log is read one question at a time of each account: one asked while the last was still being answered (a
        // search typed on, a click from the enlarged view) is told to come back in a moment, and is, once.
        if (ex.code !== 'busy' || mine !== turn) throw ex;
        await sleep(2000);
        if (mine !== turn) return null;
        return api('GET', path);
      }
    };
    let found;
    let entries;
    try {
      found = await ask(paging ? `api/v1/audit?limit=${Math.min(MOST, PAGE + tied)}&${asked(last)}` : `api/v1/audit?limit=${PAGE}&${question}`);
      if (found == null || mine !== turn) return;
      entries = found.entries;
      if (paging) {
        const unmet = new Map(atLast);  // (what of the shown is still to be met in the answer)
        entries = entries.filter(entry => {
          if (entry.time !== last) return true;
          const said = JSON.stringify(entry);
          const left = unmet.get(said) || 0;
          if (!left) return true;
          unmet.set(said, left - 1);
          return false;
        });
        if (!entries.length && found.more) {
          // More of one moment than the route gives at once: the rest of it cannot be asked for by time, and the page goes on
          // to what is older, as it did before.
          found = await ask(`api/v1/audit?limit=${PAGE}&${question}&before=${last}`);
          if (found == null || mine !== turn) return;
          entries = found.entries;
        }
      }
    } catch (ex) {
      if (mine === turn) toast(ex.message, 'error');  // (a question asked since then has the say)
      return;
    }
    if (mine !== turn) return;
    if (!paging) {
      rows.replaceChildren();
      last = null;
      atLast = new Map();
      tied = 0;
      shownFor = question;
    }
    rows.append(...entries.map(line));
    for (const entry of entries) {
      if (entry.time !== last) {
        last = entry.time;
        atLast = new Map();
        tied = 0;
      }
      const said = JSON.stringify(entry);
      atLast.set(said, (atLast.get(said) || 0) + 1);
      tied += 1;
    }
    foot.hidden = !found.more;
    none.hidden = rows.childElementCount > 0;
    hole.hidden = !found.missing;
    if (found.missing) {
      hole.className = notYet(found.missing) ? 'note warn' : 'note bad';
      hole.textContent = logShort(found.missing);
    }
  };
  let typing = null;
  find.addEventListener('input', () => {
    clearTimeout(typing);
    typing = setTimeout(() => load(false), 300);
  });
  for (const narrowing of [kind, machine, who, from, to]) narrowing.addEventListener('change', () => load(false));
  older.addEventListener('click', () => busy(older, () => load(true)));
  // What is shown, or all of it when nothing is being looked for, as a file to keep or to hand on.
  const take = format => async () => {
    try {
      const path = `api/v1/audit/export?format=${format}&${asked()}`;
      let reply = await fetch(path, { headers: { 'X-QKVM': '1' } });
      if (reply.status === 503 && (await reply.clone().json().catch(() => ({}))).code === 'busy') {
        await sleep(2000);  // (this account's last question to the log was still being answered: asked again, once)
        reply = await fetch(path, { headers: { 'X-QKVM': '1' } });
      }
      if (!reply.ok) {
        const said = await reply.json().catch(() => ({}));
        throw new Error(said.message || `The log could not be fetched (HTTP ${reply.status})`);
      }
      const url = URL.createObjectURL(await reply.blob());
      // (A file that is short of entries and cannot say so itself has it in its name, as the wall named it.)
      const short = /-incomplete\./.test(reply.headers.get('Content-Disposition') || '') ? '-incomplete' : '';
      const link = h('a', { href: url, download: `qkvm-activity${short}.${format}` });
      document.body.append(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (ex) {
      toast(ex.message, 'error');
    }
  };
  const csvButton = h('button', { type: 'button' }, icon('download'), 'Download CSV');
  csvButton.addEventListener('click', () => busy(csvButton, take('csv')));
  const linesButton = h('button', { type: 'button' }, icon('download'), 'JSON lines');
  linesButton.addEventListener('click', () => busy(linesButton, take('jsonl')));
  // Whether the log is as the wall wrote it: its chain read through on the wall (GUIDE.md, "Activity log"), the result in a box.
  const checkButton = h('button', { type: 'button' }, icon('shield'), 'Check the log');
  checkButton.addEventListener('click', () => busy(checkButton, async () => {
    const done = working('Checking the activity log: the wall reads it through');
    try {
      let state = await api('POST', 'api/v1/audit/check', undefined, 60000);
      while (state.running) {
        await sleep(1500);
        state = await api('GET', 'api/v1/audit/check');
      }
      logCheckDialog(state);
      await load(false);  // (the check is in the log itself now)
    } catch (ex) {
      toast(ex.message, 'error');
    } finally {
      done();
    }
  }));
  does.append(csvButton, linesButton, checkButton);
  await load(false);
  return [
    hole,
    h('div', { class: 'toolbar' }, find, kind, machine, who, offered,
      h('label', { class: 'when' }, h('span', {}, 'From'), from), h('label', { class: 'when' }, h('span', {}, 'To'), to)),
    h('section', { class: 'block' }, h('div', { class: 'lines' },
      h('table', { class: 'rows' },
        h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Who'), h('th', {}, 'What'), h('th', {}, 'Details'), h('th', {}, 'From'))),
        rows),
      none,
      foot)),
  ];
}

// --- the wall --------------------------------------------------------------------------------------

// Tile state -> what the tile says for it (words.json, read at boot).
const LABELS = WORDS.states;
// The code of the trouble behind a state, where that is what the state is shown for: the status's, or the last picture's.
function troubleOf(state, status, view) {
  const code = status?.state === state ? status.error?.code : view?.error?.code;
  return FEED_STATES[code] === state ? code : undefined;
}
// A server that is switched off is not a computer without a picture: it is called what it is. Nor has a login failed where a KVM
// needs a two-factor code.
function stateLabel(state, status, view) {
  return WORDS.code_states[troubleOf(state, status, view)] || (status?.picture === false && WORDS.server_states[state]) || LABELS[state];
}
// Marks what is shown of a machine with its state, which has the colours; `waits`: with one that waits for a person and is no failure.
function markState(el, state, status, view) {
  el.dataset.state = state;
  if (WORDS.code_states[troubleOf(state, status, view)]) el.dataset.waits = 'code';
  else delete el.dataset.waits;
  return el;
}

// A KVM whose power board says the computer behind it is off: its power light is out. That is a computer off, or one
// asleep whose light goes out then (a real PC did, and its Comet said "off" of it), and not one unplugged from the KVM.
// (Without a board, a KVM cannot tell those apart; and a light that says "off" beside a picture is not wired up.)
function switchedOff(status) {
  return status?.picture !== false && status?.atx?.enabled === true && status.atx.power === false && status.video?.signal !== true;
}

// A device's trouble, by its code -> the tile state it is shown under (words.json); a code not in there is "error".
const FEED_STATES = WORDS.codes;

// What a tile can do, by the server's word: the status's list once there is one, the wall's until then
// (both `can`, of the same words). Never by the kind of device: a client that guessed by kind offered a
// keyboard to a server, and power buttons to a KVM without a power board.
function canDo(tile, what) {
  return (tile.status?.can || tile.device.can || []).includes(what);
}
// Tile state -> the filter it is counted under ("connecting" tiles only show under All).
const GROUPS = { online: 'online', no_signal: 'no_signal', offline: 'attention', auth: 'attention', error: 'attention', busy: 'attention' };
const FILTERS = [['all', 'All', null], ['online', 'Online', 'online'], ['no_signal', 'No signal', 'no_signal'], ['attention', 'Attention', 'offline']];
const VEIL_ICONS = { no_signal: 'system', offline: 'wifiOff', auth: 'lock', error: 'alert', busy: 'eye' };
const FOCUS_PERIOD = 250;  // ms; the enlarged view refreshes faster than the tiles
const RETRY_PERIOD = 3000; // ms between attempts while a device is failing

let period = 1000;  // ms between tile refreshes, 0 = paused
let wallDown = false;
let wallRun = 0;    // bumped whenever the wall is torn down, so old loops notice and stop
let focus = null;   // { id, feed, view } while a tile is enlarged
let focusRequest = 0, focusOpening = null;  // newest requested view, including one waiting for a transition
let filter = 'all'; // which group of tiles is shown
let query = '';     // text typed into the search box
let selecting = false;       // picking KVMs for a bulk action
const selected = new Set();  // ids of the KVMs picked
const tiles = new Map();

// The size of an element in real screen pixels, kept current by the browser. With display
// scaling (125%, 135%, 150%...) this is the only number that lets a picture be drawn 1:1.
const boxPixels = new WeakMap();
const pixelWatcher = new ResizeObserver(entries => {
  for (const entry of entries) {
    const exact = entry.devicePixelContentBoxSize?.[0];
    const ratio = window.devicePixelRatio || 1;
    boxPixels.set(entry.target, exact
      ? { w: exact.inlineSize, h: exact.blockSize }
      : { w: Math.round(entry.contentRect.width * ratio), h: Math.round(entry.contentRect.height * ratio) });
    entry.target.dispatchEvent(new Event('pixelsize'));
  }
});

function watchPixels(box) {
  try {
    pixelWatcher.observe(box, { box: 'device-pixel-content-box' });
  } catch {
    pixelWatcher.observe(box);  // a browser without exact sizes: rounding is the best there is
  }
}

function pixelsOf(box) {
  const ratio = window.devicePixelRatio || 1;
  return boxPixels.get(box) || { w: Math.round(box.clientWidth * ratio), h: Math.round(box.clientHeight * ratio) };
}

// Where a picture of w by h pixels goes in a canvas, and how large the canvas is, in screen pixels: fitted into `box` (the
// canvas as large as the box), or at `scale` of the picture's own pixels (the enlarged view at a size of its own: the
// canvas as large as the picture is then, which the view centres or scrolls).
function pictureAt(box, w, h, scale) {
  if (scale) {
    const width = Math.max(1, Math.round(w * scale)), height = Math.max(1, Math.round(h * scale));
    return { width, height, x: 0, y: 0, w: width, h: height };
  }
  const { w: boxW, h: boxH } = pixelsOf(box);
  return { width: boxW, height: boxH, ...fitted(boxW, boxH, w, h) };
}

// The canvas's size on the page: the box's (the style sheet's, for Fit), or its own pixels' at a scale.
function sizeCanvas(canvas, at, scale) {
  const ratio = window.devicePixelRatio || 1;
  canvas.style.width = scale ? `${at.width / ratio}px` : '';
  canvas.style.height = scale ? `${at.height / ratio}px` : '';
}

// Draws a frame into `canvas` so that every canvas pixel is one screen pixel: the frame is
// resampled exactly once, with the browser's best filter, straight to the size it is shown at.
// Letting the browser stretch an <img> instead resamples a second time, which is what blurs.
// `scale`: the enlarged view's size of the picture (see `pictureAt`); 0, fitted into the box.
async function paintSharp(canvas, box, blob, stillWanted, scale = 0) {
  const { w: boxW, h: boxH } = pixelsOf(box);
  if (boxW < 2 || boxH < 2) return;  // not on screen right now
  const frame = await createImageBitmap(blob);
  let sized = frame;
  try {
    const at = pictureAt(box, frame.width, frame.height, scale);
    const { x, y, w, h } = at;
    if (w < frame.width) sized = await createImageBitmap(frame, { resizeWidth: w, resizeHeight: h, resizeQuality: 'high' });
    if (stillWanted()) {
      if (canvas.width !== at.width || canvas.height !== at.height) {
        canvas.width = at.width;
        canvas.height = at.height;
      }
      sizeCanvas(canvas, at, scale);
      const context = canvas.getContext('2d');
      context.fillStyle = '#000';
      context.fillRect(0, 0, at.width, at.height);
      context.imageSmoothingQuality = 'high';
      context.drawImage(sized, x, y, w, h);
    }
  } finally {
    // Whatever happened above: a decoded picture is memory the browser does not take back by itself in time.
    frame.close();
    if (sized !== frame) sized.close();
  }
}

// Turns to make a request, for those who must not make too many at once.
class Slots {
  constructor(count) {
    this.free = count;
    this.waiting = [];
  }
  take() {
    if (this.free > 0) {
      this.free -= 1;
      return Promise.resolve();
    }
    return new Promise(resolve => this.waiting.push(resolve));
  }
  release() {
    const next = this.waiting.shift();
    if (next) next();
    else this.free += 1;
  }
}

// A browser makes six requests at a time to one address and keeps the rest waiting. The tiles share
// four of them, so that a click (an action, the settings, the enlarged view) never waits behind pictures.
const tileSlots = new Slots(4);

// Polls one snapshot URL and paints it. getUrl is asked every time, because the size wanted changes with the layout.
// `slots`: the turns its requests are made in, for feeds that are many.
class Feed {
  constructor(canvas, box, getUrl, getPeriod, isActive, onResult, slots = null) {
    Object.assign(this, {
      canvas, box, getUrl, getPeriod, isActive, onResult, slots,
      running: false, failing: false, waking: false, blob: null, paints: 0, sent: 0,
    });
  }
  // Draws the newest frame again, for instance when the tile has changed size. (`scale`, where it is set: the size the
  // enlarged view shows its picture at, see `pictureAt`.)
  async paint() {
    if (!this.blob) return;
    const turn = ++this.paints;
    await paintSharp(this.canvas, this.box, this.blob, () => turn === this.paints, this.scale?.() || 0);
  }
  start() {
    if (this.running) return;
    this.running = true;
    this.run();
  }
  stop() {
    this.running = false;
    this.paints += 1;  // whatever is still being decoded is no longer wanted
  }
  async run() {
    while (this.running) {
      const period = this.getPeriod();
      if (!period || !this.isActive()) {
        // Paused, hidden or scrolled away: look again soon, so the picture is fresh right after returning.
        await sleep(400);
        continue;
      }
      this.sent = performance.now();
      await this.tick();
      // Decided after the attempt: a device that is down is asked less often than one delivering
      // frames, and a stream that is being woken up is checked again soon even on a slow refresh.
      let wait = period;
      if (this.failing) wait = Math.max(period, RETRY_PERIOD);
      else if (this.waking) wait = Math.min(period, 1000);
      // Counted from when the request went out. From when it began to wait for its turn, two requests
      // could follow each other closely enough for the second to be handed the picture of the first.
      await sleep(Math.max(80, wait - (performance.now() - this.sent)));
    }
  }
  fail(code, message) {
    // An idle stream is being woken up and will have frames within a second.
    this.waking = code === 'no_stream';
    this.failing = !this.waking;
    this.onResult({ error: { code, message } });
  }
  async tick() {
    let res, blob;
    const run = wallRun;  // (as in api(): an answer for an earlier wall ends no newer one)
    await this.slots?.take();
    try {
      if (!this.running || !this.isActive()) return;  // no longer wanted by the time its turn came
      this.sent = performance.now();
      res = await fetch(this.getUrl(), { cache: 'no-store', signal: AbortSignal.timeout(12000) });
      if (res.ok) blob = await res.blob();
    } catch {
      if (this.running) this.fail('wall', 'qKVM is not responding');
      return;
    } finally {
      this.slots?.release();
    }
    if (!this.running) return;
    if (!blob) {
      let error = {};
      try { error = await res.json(); } catch { /* not JSON */ }
      if (res.status === 401 && error.code === 'unauthorized') {
        if (run === wallRun) sessionExpired();
        return;
      }
      if (res.status === 409 && error.code === 'machine_changed') {
        refetchWall();  // (its tile is at another machine now: no error of this one's, the wall as it is now)
        return;
      }
      this.fail(error.code || 'error', error.message || `HTTP ${res.status}`);
      return;
    }
    this.blob = blob;
    try {
      await this.paint();
    } catch {
      this.blob = null;
      this.fail('error', 'The KVM sent a picture that could not be shown');
      return;
    }
    this.failing = this.waking = false;
    // A still kept between sessions (a PC with Intel AMT whose tile is only shown): its age, so the tile can say it.
    const still = res.headers.get('X-KVM-Still') === '1';
    const age = still ? Number(res.headers.get('X-KVM-Age') || 0) : null;
    this.onResult({ signal: res.headers.get('X-KVM-Signal') !== '0', still, age });
  }
}

// How wide a frame to ask for: twice the screen pixels a 16:9 picture fitted in `box` covers.
// The spare detail is what makes the scaled-down result crisp; for a normal tile this means
// the KVM's full frame, for the tiny tiles of a big wall a smaller one.
function sharpWidth(box) {
  const { w, h } = pixelsOf(box);
  const fitted = Math.min(w, h * 16 / 9) || w || 640;
  return Math.max(480, Math.ceil(fitted * 2));
}

// `shared`: ms between refreshes of a view that can do with a picture another browser fetched a
// moment ago. Several people on one wall then cost each KVM little more than one of them would.
// `big`: this is the enlarged (large) view, so a PC with Intel AMT holds a session open for it (and opens one before a
// power-on to show the start), where a tile that is only shown gets a still now and then.
// `whole`: the picture as large as the machine has it (the enlarged view at a scale of the machine's own pixels).
// `target`: the machine the picture is for, as the page has the tile: refused (409 `machine_changed`) where an edit has put
// another under the tile since, whose screen a page with the wall as it was showed under the old one's name (the fresh review
// of the HA round, L2); the wall is fetched again then (Feed.tick).
function snapshotUrl(id, box, shared = 0, big = false, whole = false, target = '') {
  const age = shared ? `&age=${(shared * 0.8 / 1000).toFixed(2)}` : '';
  const seen = target ? `&target=${encodeURIComponent(target)}` : '';
  return `api/v1/devices/${encodeURIComponent(id)}/snapshot?w=${whole ? WHOLE_WIDTH : sharpWidth(box)}${age}${big ? '&big=1' : ''}${seen}`;
}
const WHOLE_WIDTH = 16384;  // the widest picture asked for (the server's own limit): the machine's own, whatever it is

// A view is what one feed knows about a device: { hasFrame, frameAt, signal, error }.
function newView() {
  return { hasFrame: false, frameAt: 0, signal: true, error: null };
}

// How long a picture stays up while its KVM says "ask again": a KVM that is slow with its pictures
// keeps showing the last one, rather than "Connecting..." between every two of them.
const PICTURE_KEPT = 8000;  // ms

function applyResult(view, result) {
  if (result.error) {
    const slow = result.error.code === 'no_stream' && view.hasFrame && !view.error
      && performance.now() - view.frameAt < PICTURE_KEPT;
    if (!slow) view.error = result.error;
  } else {
    Object.assign(view, { error: null, hasFrame: true, frameAt: performance.now(), signal: result.signal,
      still: Boolean(result.still), stillAge: result.still ? result.age : null });
  }
}

// What a tile says it shows between stills (a PC with Intel AMT whose tile is only shown): the age of the still.
function stillNote(view, word = 'still') {
  if (!view?.still) return '';
  const age = Math.max(0, Math.round(view.stillAge || 0));
  return `${word}, ${age < 60 ? `${age} s` : `${Math.round(age / 60)} min`} ago`;
}

// The three views of a PC with Intel AMT, a setting of its tile (the server's `amt_view`): none opens a KVM session, a still
// now and then (a session while the large or live view is open), or a session held while the tile is shown.
const AMT_VIEWS = { health: 'Health only', stills: 'Stills', live: 'Live KVM' };
const AMT_VIEW_ICONS = { health: 'activity', stills: 'camera', live: 'tv' };

function amtView(tile) {
  if (tile?.device.kind !== 'amt') return null;
  const said = tile.status?.server?.amt?.view;  // (the status's is the fresher: another browser may have changed it)
  return AMT_VIEWS[said] ? said : AMT_VIEWS[tile.device.amt_view] ? tile.device.amt_view : 'stills';
}

// What a tile (or its large view, `large`) says of what it shows: for a PC with Intel AMT, which view it is in, with the
// age of the still it shows where it shows one; for every other machine, that age where it has one.
function viewNote(tile, view, screen, large = false) {
  const which = amtView(tile);
  if (!which) return screen ? stillNote(view) : '';
  if (which === 'stills' && screen && view?.still) return stillNote(view, AMT_VIEWS.stills);  // "Stills, 2 min ago"
  if (which === 'stills' && large && screen) return 'Stills on the wall, live here';
  return [AMT_VIEWS[which], screen ? stillNote(view) : ''].filter(Boolean).join(' · ');
}

// The view changed from the Actions box (an operator's or an admin's): said, and shown at once, with the status that says
// what the tile can do now. `target`: the PC the box was opened for (picksOf), refused where an edit has put another under
// the tile since (409 `machine_changed`, nothing changed; the outside review 6.2 second re-check, M1).
async function setAmtView(tile, which, target) {
  try {
    const answer = await api('PUT', `api/v1/devices/${encodeURIComponent(tile.device.id)}/view`, { view: which, target });
    tile.device.amt_view = answer.amt_view;
    toast(`${tile.device.name}: ${AMT_VIEWS[answer.amt_view]}`, 'ok');
    try {
      await lookNow();
    } catch { /* the regular look brings it */ }
    render(tile);
    renderFocus();
    return true;
  } catch (ex) {
    toast(ex.message, 'error');
    lookAgainAfter(ex);
    return ex.code === 'machine_changed';  // (the box it was clicked in is out of date: closed)
  }
}

// A server is seen through its management controller. Where that has a console qKVM reads (the status says
// so), the server's screen is taken from it and shown as a KVM's is; where not, the tile says how the server is.
function showsScreen(device, status) {
  return device.picture !== false || status?.screen === true;
}

// A server whose screen is on the tile right now (and not the panel that says how it is): there is a picture
// of it, and the server is running. A fault does not cover the screen of a server that runs: the tile's edge
// says the rest. Switched off, what its controller says of it is what there is to see, and not "no signal:
// not plugged into the KVM", which is a KVM's story. Nor where its status says its screen is not to be had any more (a PC
// set to health only, or whose KVM was switched off): the last picture the tile has is not the screen, and is not shown.
// Nor a PC's still from before, while its status says why there is no newer one (beside `screen` too: a picture may be asked
// for again, and until one comes that is what there is to say). A live picture is shown as it comes.
function pictured(device, view, state, status) {
  if (view.still && status?.server?.no_screen) return false;
  return Boolean(device.picture === false && view.hasFrame && !view.error && (state === 'online' || state === 'error') && status?.screen !== false);
}

function stateOf(status, view) {
  // What a server's controller says of it decides its state: its picture comes and goes with whoever looks.
  if (status?.picture === false) return [status.state, status.error?.message];
  const live = !view.error && performance.now() - view.frameAt < 3000;
  // The status poll lags a few seconds; frames that are arriving right now win over it.
  if (status && status.state !== 'online' && status.state !== 'no_signal' && !live) {
    return [status.state, status.error?.message];
  }
  // A KVM that says its computer sends no picture has none to give, also while it takes its time to say so for each
  // picture asked of it: a Comet whose computer is off answers every request for one with nothing, five seconds later.
  if (view.error?.code === 'no_stream' && status?.state === 'no_signal') return ['no_signal', null];
  if (view.error) return [FEED_STATES[view.error.code] || 'error', view.error.message];
  if (!view.hasFrame) return ['connecting', null];
  if (!view.signal || status?.state === 'no_signal') return ['no_signal', null];
  return ['online', null];
}

// What a tile's footer says of the machine: which it is, or how it is; what is in its virtual drive, for everybody; and `note`,
// what the tile shows (viewNote). In the order it gives way where the line is short (`.meta` in app.css): the model, what else is
// known, and what stays, a warning above all. Pairs of the kind and its words, none without words.
function metaParts(status, note = '') {
  const { model = [], known = [], stays = [] } = machineParts(status);
  if (status?.media) known.push(`${MEDIA_DRIVES[status.media.drive] || 'Media'}: ${status.media.name}`);
  return [['model', model], ['known', known], ['stays', [...stays, note]]]
    .map(([kind, words]) => [kind, words.filter(Boolean).join(' · ').replace(/\s+/g, ' ')]).filter(([, words]) => words);
}

function metaText(status, note = '') {
  return metaParts(status, note).map(([, words]) => words).join(' · ');
}

function machineParts(status) {
  if (!status || !status.video) return {};
  if (status.picture === false) {
    // A PC with Intel AMT reached over its plain port (only where it offers no other): said on its tile, every time.
    const plain = status.kind === 'amt' && status.server?.amt?.plain ? 'over plain HTTP' : null;
    // A server's panel already says whether it is on and how warm: its footer says which machine it is.
    if (!status.video.width) return { model: [status.about?.model], stays: [plain] };
    // With its screen on the tile, the footer says what the panel would have.
    const health = status.server?.health;
    const word = powerWord(status, status.atx?.power !== false);
    return { known: [`${status.video.width}×${status.video.height}`, status.health?.temp != null ? `${Math.round(status.health.temp)}°C` : null],
      stays: [word !== 'On' && word !== 'Off' ? word : null, health && health !== 'OK' ? health : null, plain] };
  }
  const known = [];
  const stays = [];
  const shown = status.ports?.list[status.ports.active];
  if (shown) known.push(portName(shown, status.ports.active));
  if (status.video.width) known.push(`${status.video.width}×${status.video.height}`);
  if (status.atx?.enabled) {
    // A computer that sends a picture is on. A power light that says otherwise is not wired up, and
    // "Power off" under a running machine is worse than saying nothing.
    if (status.atx.power) known.push('Power on');
    else if (status.atx.power === false && !status.video.signal) stays.push('Power off');
    // Off beside a picture: no witness. Why, where the wall can say (the wall's words, powerNote); on a KVM with several
    // inputs it cannot, its board perhaps another computer's than the one on screen.
    else if (status.atx.power === false && (status.atx.note || status.ports)) stays.push('Power unknown');
  }
  // A Fingerbot paired with the KVM, and its battery where that is low.
  if (status.fingerbot?.low) stays.push(`Fingerbot battery low (${status.fingerbot.battery}%)`);
  else if (status.fingerbot) known.push('Fingerbot');
  // (A computer that is off has no USB for the KVM to be plugged into: that is not a cable that is out.)
  if (status.usb?.keyboard === false && !switchedOff(status)) stays.push('USB not connected');
  if (status.health?.temp != null) known.push(`${Math.round(status.health.temp)}°C`);
  return { known, stays };
}

// Why a KVM's power board is no witness of the computer's power, in the wall's words (`atx.note`: a light that says off beside
// a picture is probably not wired). Whole in the enlarged view's Details; the title of a tile's footer, whose one line says
// "Power unknown". A PC with Intel AMT: a shutdown the wall asked for that has not come about in time (`server.amt.shutdown`).
function powerNote(status) {
  return status?.picture !== false ? status?.atx?.note?.message || '' : status?.server?.amt?.shutdown || '';
}

// How a machine's power is, in a word: a PC with Intel AMT has words of its own beyond on and off (shutting down, from the
// moment the wall's shutdown is taken until it is seen off; sleeping; restarting), which its tile says where it is on.
function powerWord(status, on) {
  const said = status?.kind === 'amt' ? status.server?.power : null;
  return on ? (said || 'On') : 'Off';
}

// --- servers: seen through their management controller, which has no picture to give ---------------

const HEALTH_TONES = { OK: 'ok', Warning: 'warn', Critical: 'bad' };

// Fills what a server's tile shows where a KVM's shows the screen: power, health, heat, fans, and what
// the machine is. `full`: with every temperature, for the enlarged view (of the machine `id`). Returns whether there is
// anything to show.
// `device`: the large view's tile's machine, as the page has it (its id, name and `target`, which its KVM switch names).
function fillPanel(panel, status, full = false, device = null) {
  const server = status?.server;
  const key = server ? JSON.stringify([server, status.health?.temp, full, device?.id, device?.name, device?.target, me?.role]) : '';
  if (panel.dataset.key === key) return Boolean(server);  // unchanged: leave the DOM alone
  panel.dataset.key = key;
  if (!server) {
    panel.replaceChildren();
    return false;
  }
  const on = status.atx?.power !== false;
  const reading = (label, value, tone) => h('div', { class: 'reading', dataset: tone ? { tone } : {} },
    h('span', {}, label), h('b', {}, value));
  const temp = status.health?.temp;
  const running = server.fans.filter(fan => fan.reading > 0).length;
  const failing = server.fans.filter(fan => !fan.ok).length;
  const hardware = [
    server.processor && `${server.processors > 1 ? `${server.processors} × ` : ''}${server.processor}`,
    server.memory_gib != null && `${server.memory_gib} GiB`,
  ].filter(Boolean).join(' · ');
  panel.dataset.power = on ? 'on' : 'off';
  panel.dataset.tone = HEALTH_TONES[server.health] || '';
  // A PC with Intel AMT, or a guest of Proxmox, is said as a server is, and is no server: its tile says what it is (the
  // kind's word, words.json).
  const what = status.kind !== 'redfish' && KINDS[status.kind] ? KINDS[status.kind] : 'Server';
  panel.replaceChildren(...[
    h('div', { class: 'panel-power' }, h('span', { class: 'led' }), h('strong', {}, powerWord(status, on)),
      // Somebody is looking for this machine: the tile says so as plainly as the light on it does.
      server.locator ? h('span', { class: 'locating' }, h('i', {}), 'Locator light on') : h('span', {}, what)),
    h('div', { class: 'readings' },
      reading('Health', server.health || 'Not reported', HEALTH_TONES[server.health]),
      temp != null && reading('Temp', `${Math.round(temp)} °C`),
      server.fans.length > 0 && reading(failing ? `Fans · ${failing} not well` : 'Fans', `${running} running`, failing ? 'warn' : null)),
    hardware && h('p', { class: 'panel-hardware' }, hardware),
    full && server.unwell.length > 0 && h('p', { class: 'panel-unwell' }, `Not well: ${server.unwell.join(', ')}`),
    // A shutdown the wall asked for that has not come about in time (a PC with Intel AMT): what may be the matter.
    server.amt?.shutdown && h('p', { class: 'panel-why', title: full ? null : server.amt.shutdown }, server.amt.shutdown),
    // Why there is no picture, where there could be one: on the tile as well, in as many lines as it has room for.
    server.no_screen && h('p', { class: 'panel-why', title: full ? null : server.no_screen }, `Its screen is not shown: ${server.no_screen}`),
    full && kvmSwitch(status, device),
    full && server.temperatures.length + server.fans.length > 0 && h('div', { class: 'sensors' },
      server.temperatures.map(sensor => h('div', { dataset: sensor.ok ? {} : { tone: 'warn' } },
        h('span', {}, sensor.name), h('b', {}, `${Math.round(sensor.celsius)} °C`))),
      server.fans.map(fan => h('div', { dataset: fan.ok ? {} : { tone: 'warn' } },
        h('span', {}, fan.name), h('b', {}, fan.reading == null ? '-' : `${Math.round(fan.reading)} ${fan.unit}`)))),
  ].filter(Boolean));
  return true;
}

// A PC with Intel AMT whose KVM is switched off on its engine (as an engine set up by hand comes): an admin may switch it
// on from here. It is a setting of the PC's, kept by its engine, and it is said so before anything is changed.
function kvmSwitch(status, device) {
  const amt = status.server?.amt;
  if (!device || !can('admin') || !amtKvmOff(amt)) return null;
  const pc = { id: device.id, name: device.name, target: device.target };  // (the PC this button was drawn for)
  const button = h('button', {
    type: 'button',
    onclick: () => switchKvmOn(pc, busy => { button.disabled = busy; }),
  }, 'Switch on its KVM');
  return h('div', { class: 'panel-actions' }, button);
}

// Whether a PC's KVM is switched off on its engine, as its tile says it (its redirection listener off counts: no screen
// comes either), and so to be switched on.
function amtKvmOff(amt) {
  return Boolean(amt) && (amt.kvm === 'disabled' || (amt.kvm === 'enabled' && amt.listener === false));
}

// Switching it on, from the Health view or under Actions: asked first, and said how it went. True where it was done, or
// where the box it was clicked in is out of date. `pc`: the PC the button was drawn for, its `id`, `name` and `target`: the
// switch is refused, nothing changed, where an edit has put another PC under the tile since (409 `machine_changed`; the fresh
// review of the HA round, H1), and the wall is fetched again. `busy`: told true while it is being done, and false again where
// it failed.
async function switchKvmOn(pc, busy) {
  const yes = await confirmBox({
    title: 'Switch on its KVM',
    message: `This changes a setting of ${pc.name}: its management engine will let whoever has its password see its screen and use its keyboard and mouse, from the network. Its redirection listener is switched on with it, which the engine's serial console and remote storage use as well. The KVM stays on until it is switched off again: under Actions here (the listener is then left on), or in the PC's MEBx. Intel AMT draws a red and yellow border on the PC's own screen while somebody looks.`,
    action: 'Switch on',
    danger: false,
    picks: [{ id: pc.id, target: pc.target, keys: false }],
  });
  if (!yes) return false;
  busy?.(true);
  try {
    await api('POST', `api/v1/devices/${encodeURIComponent(pc.id)}/kvm`, { on: true, target: pc.target });
    toast('Its KVM is on. Its screen comes with the next look.', 'ok');
    lookAgainSoon();
    return true;
  } catch (ex) {
    toast(ex.message, 'error');
    lookAgainAfter(ex);
    busy?.(false);
    return ex.code === 'machine_changed';
  }
}

// "Start into BIOS setup" for a PC with Intel AMT or a server over Redfish: the machine is told to boot into its
// firmware setup once, then switched on (if off) or restarted (if on). Its large view opens first, so the setup screen
// shows from the start. One machine at a time (not offered in a bulk run).
async function bootIntoSetup(tile) {
  const name = tile.device.name;
  const target = tile.device.target;  // (the machine the question names: see perform)
  const on = tile.status?.atx?.power !== false;
  const yes = await confirmBox({
    title: 'Start into BIOS setup',
    message: `${name} will ${on ? 'restart now' : 'be switched on'} and start straight into its BIOS setup screen, once.`
      + (on ? ' Any unsaved work on it is lost.' : '') + ' Its large view opens so you can watch the setup.',
    action: on ? 'Restart into setup' : 'Switch on into setup',
    danger: on,
    picks: [{ id: tile.device.id, target, keys: false }],
  });
  if (!yes) return;
  // The large view, so the setup screen shows (and the server opens a session before the press: `watching`). Not opened
  // again where it is open already: that would end its live line and give its keyboard back.
  if (focus?.id !== tile.device.id) openFocus(tile.device.id);
  if (acting.has(tile.device.id)) {
    toast(`${name}: "${acting.get(tile.device.id)}" is still under way. Wait for its answer.`, 'info');
    return;
  }
  acting.set(tile.device.id, 'Start into BIOS setup');
  const finished = working(`${name}: starting into BIOS setup...`);
  try {
    await api('POST', `api/v1/devices/${tile.device.id}/actions`, { action: 'bios_setup', watching: true, target }, SETUP_PATIENCE);
    toast(`${name}: starting into BIOS setup`, 'ok');
    lookAgainSoon();
  } catch (ex) {
    // The server's own words where it answered (whether the boot is armed, or was cleared again); else "no answer".
    toast(ex.data?.message || !unanswered(ex)
      ? `${name}: ${ex.message}`
      : `${name}: no answer to "Start into BIOS setup". It may have been done, and its setup boot may be set for the next boot: look at the machine before sending it again (an admin finds how it ended in the activity log).`, 'error');
    lookAgainAfter(ex);
  } finally {
    acting.delete(tile.device.id);
    finished();
  }
}

// `pc`: as for switchKvmOn.
async function switchKvmOff(pc, close) {
  const yes = await confirmBox({
    title: 'Switch off its KVM',
    message: `This changes a setting of ${pc.name}: its management engine will no longer show its screen or take keys and the mouse from the network, from qKVM or anybody else, until its KVM is switched on again. ${pc.name} stays on the wall with its power buttons and how it is.`,
    action: 'Switch off',
    picks: [{ id: pc.id, target: pc.target, keys: false }],
  });
  if (!yes) return;
  try {
    await api('POST', `api/v1/devices/${encodeURIComponent(pc.id)}/kvm`, { on: false, target: pc.target });
    toast('Its KVM is off.', 'ok');
    close();
    lookAgainSoon();
  } catch (ex) {
    toast(ex.message, 'error');
    lookAgainAfter(ex);
    if (ex.code === 'machine_changed') close();  // (the box it was clicked in is out of date)
  }
}

// --- virtual media: an image mounted on a machine, and the machine started from it (admins) ----------------------
// One box that holds still: one size and place whatever it shows, and only its list of images scrolls. Its main button,
// Mount, is at the right of its first line, with Upload and Delete before it; what is in the drive is under it, with
// Unmount at its right; then what the image goes in as, how the machine is to start, the list, and one line for what is
// said (an upload's progress too). A control that cannot be used is shown disabled, never taken away, so that nothing comes
// to stand where another one stood. Each mount, unmount, upload and deletion asks first, naming the machine and the image,
// and sends both, with the machine the box listed (`listed`): the server does nothing where either is not what was named,
// nor where the tile's machine is no longer the one listed (its tile edited to another address meanwhile: the box closes).

// A mount that restarts the machine waits for it to stop and to start again, each as long as a power button's.
const MEDIA_LOOK_AGAIN = 5000;  // ms: a look at the box's machine that got no answer is asked again once, this much later
const MEDIA_LIST_PATIENCE = 60000;  // ms: a server's controller is asked first, and its folder of images then has 30 s to answer
const MEDIA_PATIENCE = 420000;  // ms: a server's mount may wait for its drive to show (90 s), its answer (60 s) and its task (120 s)
const MEDIA_DRIVES = { cd: 'CD', flash: 'Flash', disk: 'Disk' };  // (on the tile: "CD: debian-13.iso")
const MEDIA_DRIVES_SAID = { cd: 'CD-ROM drive', flash: 'USB flash drive', disk: 'disk' };
// What an image goes in as: a drive, and whether the machine may change what is on it (only where it is chosen so).
const MEDIA_AS = [
  ['cd', 'CD-ROM drive, read-only'],
  ['flash', 'USB flash drive, read-only'],
  ['flash_rw', 'USB flash drive, writable'],
  ['disk', 'Disk, read-only'],
];
const MEDIA_MOST_UPLOAD = 16e9;  // bytes, as the server has it (MOST_UPLOAD)
const MEDIA_MOST_CD = (256 * 60 * 75 - 1) * 2048;  // bytes a KVM's CD-ROM drive gives its machine of an image (kvm.MOST_CD)
const MEDIA_PROGRESS_EVERY = 1000;  // ms between two looks at how far an upload has come
// How each way of starting from it is said: in the box, and in the activity log.
const MEDIA_BOOT_SAID = { none: '', once: 'started from it once', until_unmounted: 'started from it until it is unmounted' };
const MEDIA_BOOT_CHOICES = [
  ['none', 'Leave its boot order as it is'],
  ['once', 'Start from it once, now'],
  ['until_unmounted', 'Start from it until it is unmounted'],
];
const MEDIA_WHERE = {
  proxmox: 'On the storages of its Proxmox that the token may see',
  device: 'On the KVM\'s own storage',
  qkvm: 'In the folder qKVM serves them from',
};
const MEDIA_NONE = {
  proxmox: 'No ISO images here. They are put on a storage of the Proxmox that the token may see (Datastore.Audit) on Proxmox itself.',
  device: 'No images on the KVM\'s own storage yet. Upload one: it is carried through qKVM as it is read, and kept nowhere on the way.',
  qkvm: 'No ISO images in the folder for server images. Put them there on the computer qKVM runs on (Settings, Server images).',
};
const MEDIA_FOOT = {
  proxmox: 'An image goes into the guest\'s CD-ROM drive, read-only. Proxmox has no start "once": qKVM starts the guest anew with the CD-ROM drive first and puts its boot order back after, so a restart from inside the guest starts from the image again while it is in the drive. A restart stops the guest at once and starts it again.',
};

// What the box says at its foot of a machine's drive, by what it offers (and, for a server, where it reads the image from).
function mediaFoot(offers, servedFrom) {
  if (MEDIA_FOOT[offers.where]) return MEDIA_FOOT[offers.where];
  if (offers.where === 'qkvm') {
    return [
      'An image goes into the server\'s virtual CD-ROM drive, read-only.',
      `Its controller reads it from qKVM${servedFrom ? ` at ${servedFrom}` : ''} for as long as it is mounted, by an address made for that mount alone: keep qKVM running until it is unmounted.`,
      'Most controllers do not check qKVM\'s certificate: on a network you do not trust, an image could be changed on its way.',
    ].join(' ');
  }
  return [
    offers.drives.includes('flash')
      ? 'An image goes in as a CD-ROM drive (read-only) or a USB flash drive (read-only, unless you choose it writable: then the machine can change and delete what is on it).'
      : 'An image goes in as a CD-ROM drive or a disk, both read-only.',
    offers.drops_input && 'A switch between the two drops its keyboard and mouse for a moment.',
    offers.boot.length ? '' : `A KVM cannot tell the machine to start from it: ${offers.restart ? 'restart it from here, or ' : ''}pick the KVM's drive in the machine's boot menu.`,
    'One image at a time. Images stay on the KVM, readable to anyone with its own password: delete them after use.',
  ].filter(Boolean).join(' ');
}

function bytesText(bytes) {
  if (bytes == null) return '';
  const units = ['bytes', 'kB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  return `${unit ? value.toFixed(value < 10 ? 1 : 0) : value} ${units[unit]}`;
}

// What is in a machine's drive, in one line: the image, where it is, what it is in, how the machine starts, and who put it
// there.
function mountedText(mounted) {
  if (!mounted) return 'Nothing is mounted.';
  const at = mounted.at ? ` at ${new Date(mounted.at * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : '';
  return [
    mounted.where ? `${mounted.name} on ${mounted.where}` : mounted.name,
    mounted.drive !== 'cd' && MEDIA_DRIVES_SAID[mounted.drive],
    mounted.read_only ? 'read-only' : 'writable',
    mounted.first === true && 'first in its boot order', mounted.first === false && 'not first in its boot order',
    mounted.by && `mounted by ${mounted.by}${at}`,
  ].filter(Boolean).join(' · ');
}

function mediaDialog(id) {
  const tile = tiles.get(id);
  if (!tile) return;
  const { device } = tile;
  // Made for the machine its tile is at as it opens (`target`): it lists for that one only, and closes once the wall shows the
  // tile at another, as on `moved` (it listed again by the tile's id alone, and its next change went to the machine an edit
  // had put there: the second fresh review of the HA round, HIGH).
  const seen = `?target=${encodeURIComponent(device.target)}`;
  const mine = [{ id: device.id, target: device.target, keys: false }];  // (the box, and each of its questions)
  const box = openDialog(`Virtual media of ${device.name}`, body => {
    const dialog = body.closest('dialog');
    const mount = h('button', { type: 'button', class: 'primary', disabled: true }, icon('disc'), h('span', {}, 'Mount'));
    const upload = h('button', { type: 'button', class: 'media-upload', title: 'Upload an image from this computer', disabled: true }, icon('upload'), h('span', {}, 'Upload...'));
    const remove = h('button', { type: 'button', class: 'media-delete', title: 'Delete the image that is picked', disabled: true }, icon('trash'), h('span', {}, 'Delete'));
    const unmount = h('button', { type: 'button', disabled: true }, icon('eject'), h('span', {}, 'Unmount'));
    const file = h('input', { type: 'file', hidden: true, 'aria-label': 'Image to upload' });
    const where = h('span', { class: 'muted' }, '');
    const now = h('small', { class: 'media-now' }, 'Looking...');
    const as = h('select', { 'aria-label': 'Mount as' }, MEDIA_AS.map(([value, label]) => h('option', { value }, label)));
    const how = h('select', { 'aria-label': 'Start from it' }, MEDIA_BOOT_CHOICES.map(([value, label]) => h('option', { value }, label)));
    const restart = h('input', { type: 'checkbox' });
    const list = h('div', { class: 'lines media-list', role: 'radiogroup', 'aria-label': 'Images' }, h('p', { class: 'nothing' }, 'Looking for images...'));
    const said = h('p', { class: 'media-said', role: 'status' });
    const foot = h('p', { class: 'media-foot muted' });
    let shown = null;  // the last answer: what can be mounted, and what is
    let picked = null;  // the image picked, by its id
    let turn = 0;  // a newer look outdates an answer still on its way
    let carrying = null;  // the upload under way from this box: how to stop it
    let again = null;  // the one look asked again after one that got no answer (the newest look's alone)
    const tell = (text, bad = false) => {
      said.textContent = text || '';
      said.classList.toggle('error', Boolean(text) && bad);
    };
    const pickedImage = () => shown?.images.find(image => image.id === picked) || null;
    // What can be pressed, by what is so. Nothing comes or goes: a control is enabled, or not.
    const fit = () => {
      const offers = shown?.offers;
      for (const option of as.options) {
        const [drive, writable] = option.value.split('_');
        option.disabled = !(offers?.drives || []).includes(drive) || (writable === 'rw' && !(offers?.writable || []).includes(drive));
      }
      if (as.selectedOptions[0]?.disabled) as.value = [...as.options].find(option => !option.disabled)?.value || 'cd';
      for (const option of how.options) option.disabled = option.value !== 'none' && !(offers?.boot || []).includes(option.value);
      if (how.selectedOptions[0]?.disabled) how.value = 'none';
      const boots = Boolean(offers?.boot?.length);
      if (how.value === 'once') restart.checked = true;
      if (how.value === 'none' && boots) restart.checked = false;
      // (Where it can be told to start from it, a restart goes with "until unmounted"; where it cannot, a KVM, on its own.)
      restart.disabled = !offers?.restart || (boots && how.value !== 'until_unmounted');
      if (restart.disabled && !boots) restart.checked = false;
      const image = pickedImage();
      mount.disabled = !image || image.partial;
      remove.disabled = !offers?.delete || !image || shown?.mounted?.image === image.id;
      upload.disabled = !offers?.upload;
      unmount.disabled = !shown?.mounted;
    };
    const load = async (retried = false) => {
      const mine = ++turn;
      clearTimeout(again);  // (a newer look owns the one asked again: the outside review's fourth round)
      again = null;
      let answer;
      try {
        answer = await api('GET', `api/v1/devices/${encodeURIComponent(device.id)}/media${seen}`, undefined, MEDIA_LIST_PATIENCE);
      } catch (ex) {
        if (mine !== turn) return;
        if (ex.code === 'machine_changed') {  // (its tile is at another machine now: closed, as on `moved`)
          toast(ex.message, 'error');
          dialog.close();
          lookAgainAfter(ex);
          return;
        }
        // No answer this time (a real server's controller missed one look a second after an unmount): what the last look
        // showed stays, but for what is in its drive, which is not known now; it is asked again once, a little later.
        if (shown) {
          show({ ...shown, mounted: null });
          now.textContent = now.title = 'Not known just now: its controller did not answer.';
        } else {
          now.textContent = now.title = '';
          list.replaceChildren(h('p', { class: 'nothing' }, 'No images to show.'));
        }
        const missed = String(ex.message || 'No answer').replace(/[.\s]+$/, '');
        tell(retried ? `${missed}.` : `${missed}. Asked again in a moment.`, true);
        fit();
        if (!retried) {  // (once: a look asked again that gets no answer either is not asked again)
          again = setTimeout(() => {
            again = null;
            if (dialog.open && mine === turn) load(true);
          }, MEDIA_LOOK_AGAIN);
        }
        return;
      }
      if (mine !== turn) return;
      show(answer);
      tell([
        ...(answer.notes || []),
        answer.unseen.length && `Not listed: ${answer.unseen.join('; ')}`,
        answer.left_out && `${answer.left_out} ${answer.left_out === 1 ? 'entry was' : 'entries were'} left out: no image that qKVM passes on`,
        answer.uploading && !carrying && `${answer.uploading.name} is being uploaded by ${answer.uploading.by}: ${bytesText(answer.uploading.sent)} of ${bytesText(answer.uploading.size)}`,
      ].filter(Boolean).join('. '), answer.unseen.length > 0 || Boolean(answer.notes?.length));
      fit();
    };
    // What a look showed: where the images are, what is in the drive, the images.
    const show = answer => {
      shown = answer;
      const space = answer.space ? ` · ${bytesText(answer.space.free)} free of ${bytesText(answer.space.size)}` : '';
      where.textContent = where.title = `${MEDIA_WHERE[answer.offers.where] || ''}${space}`;
      foot.textContent = mediaFoot(answer.offers, answer.served_from);
      now.textContent = now.title = mountedText(answer.mounted);
      if (!answer.images.some(image => image.id === picked)) picked = null;
      list.replaceChildren(...(answer.images.length ? answer.images.map(image => {
        const radio = h('input', { type: 'radio', name: `media-${device.id}`, value: image.id, checked: image.id === picked });
        radio.addEventListener('change', () => { picked = image.id; fit(); });
        return check(radio, image.name, [
          image.partial && 'an upload of it was cut off: only to delete', image.where, bytesText(image.size),
          answer.mounted?.image === image.id && 'mounted now', image.sha256 && `uploaded from qKVM, SHA-256 ${image.sha256.slice(0, 16)}...`,
        ].filter(Boolean).join(' · '));
      }) : [h('p', { class: 'nothing' }, MEDIA_NONE[answer.offers.where] || 'No images here.')]));
    };
    // While something is out, the box holds still: nothing in it takes a click (its Close does).
    const carry = async (what, note, send) => {
      if (acting.has(device.id)) {
        tell(`"${acting.get(device.id)}" is still under way on ${device.name}. Wait for its answer.`, true);
        return;
      }
      acting.set(device.id, what);
      body.inert = true;
      tell(note);
      // While it is out, its line spins and counts the seconds (a server's mount can take minutes): it is under way.
      const began = Date.now();
      said.classList.add('working');
      const counting = setInterval(() => {
        const seconds = Math.floor((Date.now() - began) / 1000);
        if (seconds >= 1) said.dataset.waited = `${seconds} s`;
      }, 500);
      let moved = false;
      try {
        const done = await send();
        toast(`${device.name}: ${what} done${done.note ? `. ${done.note}` : ''}`, 'ok');
        tell(done.said || done.note || `${what}: done.`);  // (said in the box too: a quick one is over before its spinner is seen)
      } catch (ex) {
        // The wall's own words where it answered (a controller that took a mount and does not show it, say: a real board
        // did), as for Start into BIOS setup; "no answer" where nothing came back, or something went wrong inside it.
        const answered = (ex.data?.message && ex.code !== 'internal') || !unanswered(ex);
        tell(answered ? ex.message : `No answer to "${what}": it may have been done. Look at ${device.name} before trying again.`, true);
        // The tile's machine is not the one this box listed any more (its tile was edited meanwhile): nothing was done, and
        // the box, made for that one, closes. Opened again, it lists the machine the tile is at now.
        if (ex.code === 'moved' || ex.code === 'machine_changed') {
          toast(ex.message, 'error');
          lookAgainAfter(ex);
          moved = true;
        }
      } finally {
        clearInterval(counting);
        said.classList.remove('working');
        delete said.dataset.waited;
        acting.delete(device.id);
        body.inert = false;
      }
      lookAgainSoon();
      if (moved) {
        dialog.close();
        return;
      }
      const message = said.textContent;
      const bad = said.classList.contains('error');
      if (dialog.open) await load();
      if (!said.textContent) tell(message, bad);  // (what the answer said stays, where the look has nothing to say)
      else if (message && !bad && said.classList.contains('error')) tell(`${message} ${said.textContent}`, true);  // (and where it got no answer)
    };
    // An upload: the file as this browser reads it, carried through qKVM to the device as it comes. Its progress is the
    // server's count of what went through, asked every second; closing the box stops it, and what came of it is taken off.
    const send = async (chosen, listed) => {
      const controller = new AbortController();
      carrying = controller;
      const shownProgress = async () => {
        try {
          const { uploading } = await api('GET', `api/v1/devices/${encodeURIComponent(device.id)}/media/upload`);
          if (carrying === controller && uploading?.name === chosen.name && uploading.size) {
            tell(`Uploading ${chosen.name}: ${bytesText(uploading.sent)} of ${bytesText(uploading.size)} (${Math.floor((uploading.sent / uploading.size) * 100)} %)`);
          }
        } catch { /* asked again in a second */ }
      };
      const progress = setInterval(shownProgress, MEDIA_PROGRESS_EVERY);
      try {
        // The machine this box listed, asked again before a byte goes. The wall refuses an upload listed for another one (409
        // `moved`) before it reads it, and closes the connection under a browser still sending, which may then see it reset
        // and not the answer: the box said that it may have been done, and stayed open, where nothing was (the independent
        // review of 0.3.2, L4). Where the tile is at another machine by now, that is said and the box closes, as for the
        // other changes, and nothing is sent. (Where that look gets no answer, the upload goes: the wall still refuses it.)
        const relisted = await api('GET', `api/v1/devices/${encodeURIComponent(device.id)}/media${seen}`, undefined, MEDIA_LIST_PATIENCE)
          .catch(ex => { if (ex.code === 'machine_changed') throw ex; return null; });
        if (controller.signal.aborted) throw new ApiError('The upload was stopped: the box was closed', 'disconnected', 0);
        if (relisted?.listed && listed && relisted.listed !== listed) {
          throw new ApiError(`${device.name} is not the machine its images were listed for any more: its address, or what qKVM knows of the machine there, was changed since. Nothing was uploaded: list its images again.`, 'moved', 409);
        }
        const query = `name=${encodeURIComponent(chosen.name)}&machine=${encodeURIComponent(device.name)}&listed=${encodeURIComponent(listed)}`;
        let reply;
        try {
          reply = await fetch(`api/v1/devices/${encodeURIComponent(device.id)}/media/upload?${query}`, {
            method: 'POST', cache: 'no-store', signal: controller.signal, body: chosen,
            headers: { 'X-QKVM': '1', 'Content-Type': 'application/octet-stream' },
          });
        } catch (ex) {
          if (controller.signal.aborted) throw new ApiError('The upload was stopped: the box was closed', 'disconnected', 0);
          throw new ApiError('qKVM is not responding', 'network', 0);
        }
        let data = null;
        try { data = await reply.json(); } catch { /* said below */ }
        if (!reply.ok) throw new ApiError(data?.message || `Request failed (HTTP ${reply.status})`, data?.code || 'error', reply.status, data);
        return { note: null, said: data?.sha256 ? `${chosen.name} is on the KVM, SHA-256 ${data.sha256}` : null };
      } finally {
        clearInterval(progress);
        carrying = null;
      }
    };
    // What the wall refuses before it reads a byte, said here by the last look, and nothing sent: refused there, its answer
    // can be lost, the connection closed under a browser still sending. (The wall still refuses it where it comes.)
    const refusedAtOnce = chosen => {
      if (!chosen.size) return 'An empty file is no image.';
      const there = shown?.images.find(image => image.name === chosen.name);
      if (there?.partial) return `A part of an earlier upload of ${chosen.name} is on the KVM: delete it in the list first, or upload it under another name.`;
      if (there) return `${chosen.name} is on the KVM's own storage already: delete it first, or upload it under another name.`;
      const free = shown?.space?.free;
      if (typeof free === 'number' && chosen.size > free) {
        return `The KVM's own storage has ${bytesText(free)} free, and ${chosen.name} is ${bytesText(chosen.size)}: delete an image there first.`;
      }
      if (shown?.uploading) return `${shown.uploading.name} is being uploaded to ${device.name} at this moment, by ${shown.uploading.by}. Wait for it to finish.`;
      return null;
    };
    dialog.addEventListener('close', () => carrying?.abort());
    as.addEventListener('change', fit);
    how.addEventListener('change', fit);
    upload.addEventListener('click', () => { file.value = ''; file.click(); });
    file.addEventListener('change', async () => {
      const chosen = file.files?.[0];
      if (!chosen) return;
      if (chosen.size > MEDIA_MOST_UPLOAD) {
        tell(`${chosen.name} is ${bytesText(chosen.size)}: an image carried through qKVM may be ${bytesText(MEDIA_MOST_UPLOAD)} at the most.`, true);
        return;
      }
      const refused = refusedAtOnce(chosen);
      if (refused) {
        tell(refused, true);
        return;
      }
      const { listed } = shown;  // (the machine the box listed, as it was when it was asked to upload to it)
      const yes = await confirmBox({
        title: `Upload ${chosen.name}`,
        message: `${chosen.name} (${bytesText(chosen.size)}) is carried through qKVM to the KVM's own storage of ${device.name} as this browser reads it, and kept nowhere on the way. Keep this box open until it is done: closing it stops the upload, and what came of it is taken off the KVM.`,
        action: 'Upload',
        danger: false,
        picks: mine,
      });
      if (!yes) return;
      await carry(`Upload ${chosen.name}`, `Uploading ${chosen.name}...`, () => send(chosen, listed));
    });
    remove.addEventListener('click', async () => {
      const image = pickedImage();
      if (!image) return;
      const { listed } = shown;  // (the machine the list was made of, as it was when the image was picked from it)
      const yes = await confirmBox({
        title: `Delete ${image.name}`,
        message: `${image.name} is deleted from the KVM's own storage of ${device.name}. It cannot be brought back from here.`,
        action: 'Delete',
        picks: mine,
      });
      if (!yes) return;
      await carry(`Delete ${image.name}`, 'Deleting...', () => api('POST', `api/v1/devices/${encodeURIComponent(device.id)}/media/delete`, { image: image.id, machine: device.name, listed }, MEDIA_PATIENCE));
    });
    mount.addEventListener('click', async () => {
      const image = pickedImage();
      if (!image) return;
      const { offers, listed } = shown;
      const [drive, rw] = as.value.split('_');
      const writable = rw === 'rw';
      const boot = how.value;
      const again = restart.checked;
      const into = {
        cd: 'in its CD-ROM drive, read-only',
        flash: writable ? 'as a USB flash drive, writable: the machine can change and delete what is on it' : 'as a USB flash drive, read-only',
        disk: 'as a disk, read-only',
      }[drive];
      const then = offers.boot.length ? {
        none: 'and its boot order is left as it is.',
        once: 'and is restarted now to start from it once: stopped at once (unsaved work on it is lost) and started, with its boot order as before after that.',
        until_unmounted: again
          ? 'and starts from it until it is unmounted: it is restarted now, stopped at once (unsaved work on it is lost) and started.'
          : 'and starts from it at its next start, until it is unmounted.',
      }[boot] : again
        ? 'and is restarted now with its reset button (its power button where it is known to be off): unsaved work on it is lost. Pick the KVM\'s drive in its boot menu.'
        : 'and nothing else is done: pick the KVM\'s drive in its boot menu at its next start.';
      const drops = offers.drops_input ? ' Its keyboard and mouse drop for a moment if this switches its drive between CD-ROM and disk.' : '';
      // (A KVM's drive is Linux's USB gadget, whose CD-ROM drive reads no further than 256*60*75 sectors: kvm.MOST_CD.)
      const other = offers.drives.includes('disk') ? 'a disk' : 'a USB flash drive';
      const cut = drive === 'cd' && offers.where === 'device' && image.size > MEDIA_MOST_CD
        ? ` Linux's USB gadget, which KVMs such as this one are built on, gives the machine only the first 2.36 GB of an image in a CD-ROM drive, so one this large may not be read whole. As ${other} it is (whether the machine starts from it there is the image's to say).`
        : '';
      const yes = await confirmBox({
        title: `Mount ${image.name}`,
        message: `${device.name} gets ${image.name}${image.where ? ` (on ${image.where})` : ''} ${into}, ${then}${drops}${cut}`,
        action: again ? 'Mount and restart' : 'Mount',
        danger: again || writable,
        picks: mine,
      });
      if (!yes) return;
      await carry(`Mount ${image.name}`, again ? 'Mounting and restarting: as long as it takes to stop and to start...' : 'Mounting...',
        () => api('POST', `api/v1/devices/${encodeURIComponent(device.id)}/media`, { image: image.id, machine: device.name, listed, drive, writable, boot, restart: again }, MEDIA_PATIENCE));
    });
    unmount.addEventListener('click', async () => {
      const mounted = shown?.mounted;
      if (!mounted) return;
      const { listed } = shown;
      const drops = shown.offers.drops_input ? ' Its keyboard and mouse may drop for a moment.' : '';
      const yes = await confirmBox({
        title: `Unmount ${mounted.name}`,
        message: `${mounted.name} is taken out of the drive of ${device.name}${mounted.first ? ', and its boot order put back where it was set from here' : ''}. A system running from it loses it.${drops}`,
        action: 'Unmount',
        picks: mine,
      });
      if (!yes) return;
      await carry(`Unmount ${mounted.name}`, 'Unmounting...',
        () => api('POST', `api/v1/devices/${encodeURIComponent(device.id)}/media/unmount`, { image: mounted.image, machine: device.name, listed }, MEDIA_PATIENCE));
    });
    body.append(
      h('div', { class: 'media-head' },
        h('div', { class: 'section-what' }, h('strong', {}, 'Images'), where),
        h('div', { class: 'section-does' }, upload, remove, mount, file)),
      h('div', { class: 'lines media-how' },
        h('div', { class: 'setting' }, h('div', { class: 'what' }, h('strong', {}, 'In its drive'), now), h('div', { class: 'does' }, unmount)),
        field('Mount as', as),
        field('Start from it', how),
        check(restart, 'Restart it now', 'At once: unsaved work on it is lost. One that is known to be off is started.')),
      list,
      said,
      foot);
    fit();
    load();
  }, { size: 'media' });
  watchPicks(box, mine);
}

// --- multi-port KVMs: one KVM, several computers, one of them on screen ----------------------------

function portName(port, index) {
  return port.name || `Port ${index + 1}`;
}

async function switchPort(tile, index) {
  const ports = tile.status?.ports;
  if (!ports || ports.active === index || tile.switching != null) return;
  tile.switching = index;
  render(tile);
  renderFocus();
  try {
    await api('POST', `api/v1/devices/${tile.device.id}/actions`, { action: 'port', port: index, target: tile.device.target }, ACTION_PATIENCE);
    if (tile.status?.ports) tile.status.ports.active = index;  // a status poll may have replaced it meanwhile
    toast(`${tile.device.name}: showing ${portName(ports.list[index], index)}`, 'ok');
  } catch (ex) {
    toast(`${tile.device.name}: ${ex.message}`, 'error');
    lookAgainAfter(ex);
  }
  tile.switching = null;
  render(tile);
  renderFocus();
}

// One button per input. The lit one is on screen; a dimmed one has nothing plugged in.
function fillPorts(strip, tile) {
  const ports = tile.status?.ports;
  strip.hidden = !ports;
  const key = ports ? JSON.stringify([tile.device.id, ports, tile.switching]) : '';
  if (strip.dataset.key === key) return;  // unchanged: leave the DOM (and any hover) alone
  strip.dataset.key = key;
  strip.replaceChildren(...(ports ? ports.list : []).map((port, index) => {
    const name = portName(port, index);
    const note = ports.active === index ? 'on screen now' : port.signal === false ? 'nothing connected'
      : can('operator') ? 'show this computer' : 'not on screen';
    return h('button', {
      type: 'button',
      disabled: !can('operator') && ports.active !== index,  // a viewer sees which one is shown, and cannot switch
      class: port.signal === false ? 'empty' : '',
      'aria-pressed': String(ports.active === index),
      'aria-busy': String(tile.switching === index),
      'aria-label': `${name} of ${tile.device.name}: ${note}`,
      title: `${name} · ${note}`,
      onclick: () => switchPort(tile, index),
    }, String(index + 1));
  }));
}

// A JetKVM serves one viewer. When its own console was opened the wall stepped aside; this takes the picture back.
async function showHere(device) {
  const target = device.target;  // (the machine the question names: see perform)
  const sure = await confirmBox({
    title: `Show ${device.name} here?`,
    message: 'Whoever has its console open is disconnected from it.',
    action: 'Show here',
    danger: false,
  });
  if (!sure) return;
  try {
    await api('POST', `api/v1/devices/${device.id}/actions`, { action: 'resume', target }, ACTION_PATIENCE);
  } catch (ex) {
    toast(`${device.name}: ${ex.message}`, 'error');
    lookAgainAfter(ex);
    return;
  }
  shownAnew(device.id);
}

// Say "connecting" until the first new picture arrives, rather than "in use" (or that a code is needed) for another few seconds.
function shownAnew(id) {
  const tile = tiles.get(id);
  if (!tile?.status) return;
  tile.status = { ...tile.status, state: 'connecting', error: null };
  tile.view.error = null;
  if (focus?.id === id) focus.view.error = null;
  render(tile);
  renderFocus();
}

// --- groups, and display mode ------------------------------------------------------------------------

let group = prefs.get('group', '');  // which group of KVMs is shown; '' means all of them
let displayMode = false;             // the screens and nothing else, for a monitor on the wall
let rotateTimer = 0;
let awakeTimer = 0;
const ROTATE_EVERY = 20000;          // ms each group stays up while rotating

function groupNames() {
  const names = new Set([...tiles.values()].map(tile => tile.device.group).filter(Boolean));
  return [...names].sort((a, b) => a.localeCompare(b));
}

function renderGroups() {
  const names = groupNames();
  if (group && !names.includes(group)) group = '';
  const select = $('#group');
  select.replaceChildren(h('option', { value: '' }, 'All groups'), ...names.map(name => h('option', { value: name }, name)));
  select.value = group;
  $('#group-pick').hidden = names.length === 0;
  $('#display-group').textContent = group || 'All groups';
  $('#display-rotate-box').hidden = names.length < 2;
}

function setGroup(name, animated = true, remember = true) {
  group = name;
  if (remember) prefs.set('group', name);
  renderGroups();
  applyFilter(animated);
}

function syncRotation() {
  clearInterval(rotateTimer);
  const on = prefs.get('rotate', '0') === '1';
  $('#display-rotate').checked = on;
  if (!displayMode || !on) return;
  rotateTimer = setInterval(() => {
    const names = groupNames();
    if (names.length > 1 && !focus && !$('dialog[open]')) setGroup(names[(names.indexOf(group) + 1) % names.length], true, false);
  }, ROTATE_EVERY);
}

// The address keeps "#display", so a browser on a wall screen can simply be pointed at it.
function setDisplay(on) {
  displayMode = on;
  if (on) setSelecting(false);
  $('#shell').classList.toggle('display', on);
  $('#display-bar').hidden = !on;
  if ((location.hash === '#display') !== on) history.replaceState(null, '', on ? '#display' : location.pathname + location.search);
  syncRotation();
  layout();
  if (on) wakeDisplayBar();
}

// The little bar in display mode shows for a moment when the mouse moves, then gets out of the way.
function wakeDisplayBar() {
  if (!displayMode) return;
  $('#shell').classList.add('awake');
  clearTimeout(awakeTimer);
  awakeTimer = setTimeout(() => $('#shell').classList.remove('awake'), 3000);
}

// What a tile says when it has no live picture: a heading, a line of detail, and sometimes a way out.
function veilContent(device, status, view, state, message) {
  const code = view.error?.code || status?.error?.code;
  const content = { title: LABELS[state], text: message, action: null, owner: device.id };
  const wantsCode = troubleOf(state, status, view) === 'code_needed';
  // The button stays while what it says stays, which can be longer than the details it was made with: the
  // device is looked up when the button is pressed, so that an edit starts from what is saved now.
  const now = () => tiles.get(device.id)?.device || device;
  if (message === 'Rebooting...') {
    Object.assign(content, { title: 'Rebooting...', text: device.picture === false ? 'Back in a minute or two.' : 'Back in about a minute.' });
  } else if (state === 'no_signal' && switchedOff(status)) {
    content.text = 'Its power board says the computer is off or asleep.';
  } else if (state === 'no_signal') {
    content.text = 'The computer is off, asleep or not plugged into the KVM.';
  } else if (state === 'offline' && status?.last_seen_ago != null) {
    content.text = `${message || 'Device is unreachable'} · last seen ${ago(status.last_seen_ago)}`;
  } else if (wantsCode) {
    content.title = stateLabel(state, status, view);
    content.action = ['Type the code', () => typeCode(now())];
  } else if (state === 'auth') {
    content.action = ['Update login', () => editDeviceDialog(now(), reloadWall)];
  } else if (state === 'busy') {
    content.text = 'Someone has this JetKVM\'s own console open. It shows its picture to one viewer at a time.';
    content.action = ['Show here', () => showHere(now())];
  }
  // (A certificate that is another one than was remembered, or one that was remembered and cannot be read.)
  const certificate = code === 'cert_mismatch' || (code === 'cert_invalid' && device.tls === 'pinned');
  if (certificate) content.action = ['Review certificate', () => certificateDialog(now(), reloadWall)];
  // Taking the picture back is an action on the machine, and so is a code typed for it; the other two change how the KVM is saved.
  if (content.action && !can((state === 'busy' || wantsCode) && !certificate ? 'operator' : 'admin')) content.action = null;
  return content;
}

function fillVeil(veil, state, { title, text, action, owner }) {
  const key = [owner, state, title, text, action?.[0]].join('|');
  if (veil.dataset.key === key) return;  // unchanged: leave the DOM (and any hover) alone
  veil.dataset.key = key;
  veil.replaceChildren(...[
    h('span', { class: 'veil-icon' },
      state === 'connecting' ? h('span', { class: 'spinner' }) : icon(VEIL_ICONS[state] || 'alert')),
    h('strong', {}, title),
    text && h('span', {}, text),
    action && h('button', { type: 'button', onclick: action[1] }, action[0]),
  ].filter(Boolean));
  if (veil.closest('.tile')) fitVeil(veil);
}

// Whether a tile has the room for its sentence too, with 8 px over and under it all (see `wordless` in app.css).
function fitVeil(veil) {
  const { firstChild: sign, lastChild: last } = veil;  // (a button, or the sentence where there is none)
  veil.classList.remove('wordless');
  if (sign && last.offsetTop + last.offsetHeight - sign.offsetTop > veil.clientHeight - 16) veil.classList.add('wordless');
}

function makeTile(device, index) {
  const canvas = h('canvas', { role: 'img', 'aria-label': `${device.name} screen` });
  const veil = h('div', { class: 'veil' });
  const panel = h('div', { class: 'panel', role: 'group', 'aria-label': `How ${device.name} is doing` });
  const tick = h('button', {
    type: 'button', class: 'tile-check', role: 'checkbox', 'aria-checked': 'false',
    title: 'Select for a bulk action', 'aria-label': `Select ${device.name}`,
    onclick: () => toggleSelected(device.id),
  }, icon('check'));
  const ports = h('div', { class: 'ports', role: 'group', 'aria-label': `Ports of ${device.name}`, hidden: true });
  const screen = h('div', { class: 'screen' },
    canvas,
    panel,
    veil,
    tick,
    ports,
    h('div', { class: 'tile-tools' },
      consoleLink(device) && h('a', {
        class: 'tool', href: consoleLink(device), target: '_blank', rel: 'noopener noreferrer',
        title: 'Open console', 'aria-label': `Open the console of ${device.name}`,
        onclick: event => openSignedIn(event, tiles.get(device.id)),
      }, icon('external')),
      h('button', {
        type: 'button', class: 'tool operator-only', title: 'Actions', 'aria-label': `Actions for ${device.name}`,
        onclick: () => actionsDialog(device.id),
      }, icon('zap'))));
  const el = h('article', {
    class: 'tile', tabIndex: 0, dataset: { id: device.id, state: 'connecting' },
    'aria-label': `${device.name}. Press Enter to enlarge.`,
  },
    screen,
    h('footer', {},
      h('span', { class: 'dot' }),
      h('span', { class: 'name' }, device.name),
      device.same_as?.length > 0 && h('button', {
        type: 'button', class: 'twin', title: `The same device as ${device.same_as.map(twin => twin.name).join(', ')}`,
        onclick: () => twinsDialog(device),
      }, 'twice'),
      device.host !== device.name && h('span', { class: 'host' }, h('span', {}, device.host)),  // (not twice where it is called by its address)
      h('span', { class: 'meta' })),
  );
  el.style.setProperty('--i', Math.min(index, 24));  // staggers the entrance
  const tile = {
    device, el, canvas, screen, veil, panel, tick, ports,
    status: null, view: newView(), visible: true, state: 'connecting', rebootUntil: 0, wentDown: false, switching: null,
  };
  watchPixels(screen);
  // A window being dragged, or the columns changed, gives every tile a new size many times over. The picture
  // is decoded and drawn again once the size has held still for a moment, and not at all for a tile that is
  // scrolled out of sight: that one is drawn when it comes back (see `seen`).
  let settled = 0;
  screen.addEventListener('pixelsize', () => {
    fitVeil(veil);
    clearTimeout(settled);
    settled = setTimeout(() => {
      if (tile.visible) tile.feed.paint().catch(() => {});
      else tile.redraw = true;
    }, 120);
  });
  tile.feed = new Feed(
    canvas,
    screen,
    () => snapshotUrl(device.id, screen, period, false, false, device.target),
    () => period,
    () => showsScreen(device, tile.status) && !document.hidden && tile.visible && !focus,
    result => { applyResult(tile.view, result); render(tile); },
    tileSlots,
  );
  el.addEventListener('click', event => {
    if (arranging || event.target.closest('a, button')) return;
    // While picking, a click ticks the tile; otherwise it enlarges it.
    if (selecting) toggleSelected(device.id);
    else openFocus(device.id);
  });
  el.addEventListener('keydown', event => {
    if ((event.key === 'Enter' || event.key === ' ') && event.target === el && !arranging) {
      event.preventDefault();
      if (selecting) toggleSelected(device.id);
      else openFocus(device.id);
    }
  });
  return tile;
}

function render(tile) {
  let [state, message] = stateOf(tile.status, tile.view);
  if (tile.rebootUntil) {
    // After "Reboot KVM": call the outage what it is until the KVM is back (or clearly isn't coming).
    if (Date.now() > tile.rebootUntil) {
      tile.rebootUntil = 0;
    } else if (state !== 'online') {
      tile.wentDown = true;
      state = 'connecting';
      message = 'Rebooting...';
    } else if (tile.wentDown) {
      tile.rebootUntil = 0;
    }
  }
  markState(tile.el, state, tile.status, tile.view);
  const screen = pictured(tile.device, tile.view, state, tile.status);
  tile.el.classList.toggle('has-frame', Boolean(tile.view.hasFrame));
  tile.el.classList.toggle('has-panel', Boolean(tile.device.picture === false && !screen && state !== 'connecting' && fillPanel(tile.panel, tile.status)));
  tile.el.classList.toggle('pictured', screen);
  if (state !== 'online') fillVeil(tile.veil, state, veilContent(tile.device, tile.status, tile.view, state, message));
  fillLine(tile, metaParts(tile.status, viewNote(tile, tile.view, screen)), powerNote(tile.status));
  fillPorts(tile.ports, tile);
  if (state !== tile.state) {
    tile.state = state;
    tallySoon();
  }
}

// The line under the picture: `parts` as metaParts gives them, each in an element of its own, which gives way by its kind (app.css).
// What is cut there is whole in the line's title; `why`, the reason for "Power unknown", is the title of what it says it of.
function fillLine(tile, parts, why) {
  const meta = $('.meta', tile.el);
  const said = parts.map(([, words]) => words).join(' · ');
  if (meta.textContent !== said) {
    meta.replaceChildren(...parts.map(([kind, words], i) => h('span', { class: kind },
      h('span', {}, `${i ? ' ' : ''}${words}${i < parts.length - 1 ? ' ·' : ''}`))));
  }
  if (why) meta.title = why;
  else meta.removeAttribute('title');
  const { name, host } = tile.device;
  const whole = [name, host !== name && host, said, why].filter(Boolean).join('\n');
  const line = meta.parentElement;
  if (line.title !== whole) line.title = whole;
}

// When a switch goes away, or qKVM itself, every tile changes state within the same moment. The counts on
// the filters and the grid are then brought up to date once for all of them, not once for each: each time
// is a pass over every tile and a new layout.
let tallyDue = false;
function tallySoon() {
  if (tallyDue) return;
  tallyDue = true;
  setTimeout(() => {
    tallyDue = false;
    renderFilters();
    if (filter !== 'all') applyFilter();
    if (order === 'state') reorder();
  }, 0);
}

// --- picking KVMs for a bulk action ---------------------------------------------------------------

function renderSelection() {
  for (const id of [...selected]) {
    if (!tiles.has(id)) selected.delete(id);
  }
  $('#shell').classList.toggle('selecting', selecting);
  $('#select-toggle').setAttribute('aria-pressed', String(selecting));
  for (const tile of tiles.values()) {
    const on = selected.has(tile.device.id);
    tile.el.classList.toggle('selected', on);
    tile.tick.setAttribute('aria-checked', String(on));
  }
  $('#bulkbar').hidden = !selecting;
  $('#bulk-count').textContent = `${selected.size} selected`;
  $('#bulk-run').disabled = selected.size === 0;
  $('#bulk-remove').disabled = selected.size === 0 || removing;
  $('#bulk-none').disabled = selected.size === 0;
}

function setSelecting(on) {
  selecting = on;
  if (!on) selected.clear();
  renderSelection();
}

function toggleSelected(id) {
  if (!selecting) return;  // tiles are only picked in select mode
  if (selected.has(id)) selected.delete(id);
  else selected.add(id);
  renderSelection();
}

// "Select all" means all that are shown, so a filter or a search narrows it.
function selectShown() {
  for (const tile of tiles.values()) {
    if (!tile.el.hidden) selected.add(tile.device.id);
  }
  renderSelection();
}

// --- filtering and layout ------------------------------------------------------------------------

function renderFilters() {
  const tally = { all: tiles.size, online: 0, no_signal: 0, attention: 0 };
  for (const tile of tiles.values()) {
    const group = GROUPS[tile.state];
    if (group) tally[group] += 1;
  }
  const box = $('#filters');
  if (!box.children.length) {
    for (const [key, label, dot] of FILTERS) {
      box.append(h('button', {
        type: 'button', dataset: { filter: key, ...(dot ? { state: dot } : {}) },
        onclick: () => { filter = filter === key ? 'all' : key; renderFilters(); applyFilter(); },
      }, dot && h('span', { class: 'dot' }), label, h('b', {})));
    }
  }
  for (const button of box.children) {
    const key = button.dataset.filter;
    const count = $('b', button);
    if (count.textContent !== String(tally[key])) {
      count.textContent = tally[key];
      count.classList.remove('bump');
      void count.offsetWidth;  // restarts the little "number changed" animation
      count.classList.add('bump');
    }
    // Empty groups stay out of the way, unless one is the current choice.
    button.hidden = !tally[key] && filter !== key && key !== 'all' && key !== 'online';
    button.setAttribute('aria-pressed', String(filter === key));
  }
}

function namedTiles() {
  return [...tiles.values()].map(tile => [tile.el, `tile-${tile.device.id}`]);
}

// Shows the tiles that match the chosen group and the search text, and re-fits the grid.
function applyFilter(animated = true) {
  const words = query.trim().toLowerCase();
  const change = () => {
    let shown = 0;
    for (const tile of tiles.values()) {
      const text = `${tile.device.name} ${tile.device.host} ${tile.device.group}`.toLowerCase();
      const visible = (!words || text.includes(words)) && (filter === 'all' || GROUPS[tile.state] === filter)
        && (!group || tile.device.group === group);
      tile.el.hidden = !visible;
      if (visible) shown += 1;
    }
    const none = $('#no-match');
    if (none) none.hidden = shown > 0 || tiles.size === 0;
    layout();
  };
  if (animated) glide(change, namedTiles());
  else change();
}

function layout() {
  const wall = $('#wall');
  const count = [...tiles.values()].filter(tile => !tile.el.hidden).length;
  if (!count) return;
  const style = getComputedStyle(wall);
  const gap = parseFloat(style.columnGap) || 12;
  const width = wall.clientWidth - 2 * (parseFloat(style.paddingLeft) || 0);
  const height = wall.clientHeight - 2 * (parseFloat(style.paddingTop) || 0);
  const chrome = (parseFloat(style.getPropertyValue('--bar-h')) || 38) + 2;  // tile footer + borders
  const choice = displayMode ? 'auto' : $('#cols').value;  // a wall screen shows everything, as large as fits

  // A chosen number is a maximum: a narrow window gets fewer columns rather than unreadable tiles.
  let cols = Math.max(1, Math.min(Number(choice), Math.floor((width + gap) / (240 + gap))));
  let tileWidth = '1fr';
  if (choice === 'auto') {
    // Largest 16:9 tile such that every screen fits without scrolling.
    let best = 0;
    for (let c = 1; c <= count; c++) {
      const rows = Math.ceil(count / c);
      const byWidth = (width - gap * (c - 1)) / c;
      const byHeight = ((height - gap * (rows - 1)) / rows - chrome) * 16 / 9;
      const size = Math.min(byWidth, byHeight);
      if (size > best) { best = size; cols = c; }
    }
    if (best >= 260) {
      tileWidth = `${Math.floor(best)}px`;
    } else {
      // Too many screens for this window: fall back to readable tiles and scroll.
      cols = Math.max(1, Math.floor((width + gap) / (300 + gap)));
    }
  }
  wall.style.setProperty('--cols', cols);
  wall.style.setProperty('--tile-w', tileWidth);
}

// --- live picture and control -----------------------------------------------------------------------
// The enlarged view over a qKVM server's live line (desktop/SPEC.md section 6.2, draft 2): one WebSocket
// per machine that is looked at, pictures down it as H.264 or JPEG, keys and the mouse up it once the
// server has said that this page holds them. A wall that has no such line is looked at as before, by
// snapshots; so is a machine the server has no live picture of.

const LIVE_FORM = 2;             // the form of the live connection this page speaks
const LIVE_OPEN_WITHIN = 10000;  // ms the server has to take the line
// ms the server has to answer an asking for keyboard and mouse: a little more than its longest way in to a machine
// (live.py WAY_IN_WITHIN, a minute: a JetKVM connected anew took some forty-seven seconds). Given up on after five, a
// take-over went on at the server, the holder lost them, and this page gave them back: nobody held the machine.
const CONTROL_ANSWER = 65000;
const OWED_FOR = 5000;           // ms a word the server still owes is waited for before Control is offered again
const POINTER_EVERY = 10;        // ms between the places the pointer is said to be at
const FARTHEST = 32767;          // the pointer's place is said as 0 to this, each way over the picture
const HIDDEN_FPS = 1;            // pictures a second asked for while nobody sees the tab
const MOST_UNSENT = 1024 * 1024; // bytes waiting to go to a server that takes nothing: then it is gone
const MOST_NOTCHES = 16;         // the most clicks of the wheel one turn is said as
let wallLive = false;            // the wall said that its server speaks the live connection
// (What a tile can do is asked with canDo, above: "live" is a live picture over the line, "control" its keyboard and mouse.)

// A key as the browser names its place on the keyboard (KeyboardEvent.code, the W3C list) to its USB HID
// usage (the Keyboard/Keypad page, 0x07, of the USB HID Usage Tables). Typed from the two standards: the
// usage is the number the standard gives the key, the name is the one the W3C gives the same key. A key
// the browser names and the standard does not number as a key of this page (Fn, the media keys) is not
// here, and goes nowhere.
const USAGES = {
  KeyA: 0x04, KeyB: 0x05, KeyC: 0x06, KeyD: 0x07, KeyE: 0x08, KeyF: 0x09, KeyG: 0x0A, KeyH: 0x0B, KeyI: 0x0C,
  KeyJ: 0x0D, KeyK: 0x0E, KeyL: 0x0F, KeyM: 0x10, KeyN: 0x11, KeyO: 0x12, KeyP: 0x13, KeyQ: 0x14, KeyR: 0x15,
  KeyS: 0x16, KeyT: 0x17, KeyU: 0x18, KeyV: 0x19, KeyW: 0x1A, KeyX: 0x1B, KeyY: 0x1C, KeyZ: 0x1D,
  Digit1: 0x1E, Digit2: 0x1F, Digit3: 0x20, Digit4: 0x21, Digit5: 0x22, Digit6: 0x23, Digit7: 0x24, Digit8: 0x25,
  Digit9: 0x26, Digit0: 0x27,
  Enter: 0x28, Escape: 0x29, Backspace: 0x2A, Tab: 0x2B, Space: 0x2C, Minus: 0x2D, Equal: 0x2E, BracketLeft: 0x2F,
  BracketRight: 0x30, Backslash: 0x31, Semicolon: 0x33, Quote: 0x34, Backquote: 0x35, Comma: 0x36, Period: 0x37,
  Slash: 0x38, CapsLock: 0x39,
  F1: 0x3A, F2: 0x3B, F3: 0x3C, F4: 0x3D, F5: 0x3E, F6: 0x3F, F7: 0x40, F8: 0x41, F9: 0x42, F10: 0x43, F11: 0x44, F12: 0x45,
  PrintScreen: 0x46, ScrollLock: 0x47, Pause: 0x48, Insert: 0x49, Home: 0x4A, PageUp: 0x4B, Delete: 0x4C, End: 0x4D,
  PageDown: 0x4E, ArrowRight: 0x4F, ArrowLeft: 0x50, ArrowDown: 0x51, ArrowUp: 0x52,
  NumLock: 0x53, NumpadDivide: 0x54, NumpadMultiply: 0x55, NumpadSubtract: 0x56, NumpadAdd: 0x57, NumpadEnter: 0x58,
  Numpad1: 0x59, Numpad2: 0x5A, Numpad3: 0x5B, Numpad4: 0x5C, Numpad5: 0x5D, Numpad6: 0x5E, Numpad7: 0x5F, Numpad8: 0x60,
  Numpad9: 0x61, Numpad0: 0x62, NumpadDecimal: 0x63,
  IntlBackslash: 0x64, ContextMenu: 0x65, NumpadEqual: 0x67,  // (0x66, Power, is not sent: it shuts a machine down)
  F13: 0x68, F14: 0x69, F15: 0x6A, F16: 0x6B, F17: 0x6C, F18: 0x6D, F19: 0x6E, F20: 0x6F, F21: 0x70, F22: 0x71, F23: 0x72, F24: 0x73,
  Open: 0x74, Help: 0x75, Select: 0x77, Again: 0x79, Undo: 0x7A, Cut: 0x7B, Copy: 0x7C, Paste: 0x7D, Find: 0x7E,
  AudioVolumeMute: 0x7F, AudioVolumeUp: 0x80, AudioVolumeDown: 0x81,
  NumpadComma: 0x85, IntlRo: 0x87, KanaMode: 0x88, IntlYen: 0x89, Convert: 0x8A, NonConvert: 0x8B,
  Lang1: 0x90, Lang2: 0x91, Lang3: 0x92, Lang4: 0x93, Lang5: 0x94,
  NumpadParenLeft: 0xB6, NumpadParenRight: 0xB7, NumpadBackspace: 0xBB,
  NumpadMemoryStore: 0xD0, NumpadMemoryRecall: 0xD1, NumpadMemoryClear: 0xD2, NumpadMemoryAdd: 0xD3, NumpadMemorySubtract: 0xD4,
  NumpadClear: 0xD8, NumpadClearEntry: 0xD9,
  ControlLeft: 0xE0, ShiftLeft: 0xE1, AltLeft: 0xE2, MetaLeft: 0xE3, ControlRight: 0xE4, ShiftRight: 0xE5, AltRight: 0xE6, MetaRight: 0xE7,
};
const LEAVE_KEY = USAGES.ControlRight;  // pressed and let go by itself, it gives keyboard and mouse back (as the desktop has it)
// A mouse button as the browser numbers it to the button the line names: 1 left, 2 right, 3 middle, 4 back, 5 forward.
const BUTTONS = { 0: 1, 2: 2, 1: 3, 3: 4, 4: 5 };

// What this browser can show over the line. H.264 needs WebCodecs, which a browser gives only to a page it
// takes for secure (HTTPS, or this computer's own address); JPEG every browser can show.
function codecsHere() {
  return typeof VideoDecoder !== 'undefined' && isSecureContext ? ['h264', 'jpeg'] : ['jpeg'];
}

// The profile of an H.264 picture, from its sequence parameter set: what WebCodecs is told as `avc1.` and
// six hex digits (profile, constraints, level). Every key frame carries its parameter sets (the draft's rule).
function h264Profile(data) {
  for (let at = 0; at + 4 < data.length; at++) {
    if (data[at] === 0 && data[at + 1] === 0 && data[at + 2] === 1) {
      if ((data[at + 3] & 0x1F) === 7 && at + 6 < data.length) {
        return 'avc1.' + [data[at + 4], data[at + 5], data[at + 6]].map(byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
      }
      at += 2;
    }
  }
  return '';
}

// A text a server sent where a text belongs, cut to one line; anything else is nothing.
function serverText(value, most = 200) {
  return typeof value === 'string' ? value.replace(/[\0-\x1f\x7f]+/g, ' ').slice(0, most) : '';
}

// Where a picture of w by h lands in a box of boxW by boxH: as large as it goes, keeping its shape, centred.
function fitted(boxW, boxH, w, h) {
  const scale = Math.min(boxW / w, boxH / h);
  const dw = Math.max(1, Math.round(w * scale));
  const dh = Math.max(1, Math.round(h * scale));
  return { x: Math.floor((boxW - dw) / 2), y: Math.floor((boxH - dh) / 2), w: dw, h: dh };
}

// One live line to one machine. `told` hears what comes: opened(), video(codec, w, h), h264(data, key,
// counter), jpeg(data, counter), skipped(), state(state, error, pointer), control(on, code, message, by, from), owed(),
// closed(code, message). Pictures are handed over as they come, none kept here; where H.264 begins (the
// first picture, the first after a JPEG, a new `video`) and after a gap in the counter nothing is handed over
// until a key frame, which is asked for once.
class LiveLine {
  // `target`: the machine the tile is at as the view that opens the line shows it (the wall's `target`): the pass is refused
  // where an edit has put another machine under the tile since (`machine_changed`), and a pass opens no line once it has.
  constructor(id, told, target = '') {
    Object.assign(this, {
      id, told, target, socket: null, open: false, ended: false, control: false, asking: null, owed: [],
      lastCounter: 0, needsKey: true, askedKey: false, skipped: 0, byeCode: '', byeMessage: '', need: null,
    });
  }

  async start(need) {
    this.need = need;
    let pass;
    try {
      const seen = this.target ? `?target=${encodeURIComponent(this.target)}` : '';
      pass = await api('POST', `api/v1/devices/${encodeURIComponent(this.id)}/live${seen}`, {});
    } catch (ex) {
      this.end(ex.code, ex.message);
      return;
    }
    if (this.ended) return;
    // Only a pass of the draft's shape is handed on: a few letters, digits, dashes and underscores.
    if (pass?.v !== LIVE_FORM || typeof pass.ticket !== 'string' || !/^[A-Za-z0-9_-]{16,200}$/.test(pass.ticket)) {
      this.end('bad_response', 'qKVM gave no pass for the live picture');
      return;
    }
    const url = new URL(`api/v1/devices/${encodeURIComponent(this.id)}/live`, location.href);
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    let socket;
    try {
      socket = new WebSocket(url);
    } catch {
      this.end('network', 'qKVM could not be reached for the live picture');
      return;
    }
    socket.binaryType = 'arraybuffer';
    this.socket = socket;
    this.opening = setTimeout(() => this.end('timeout', 'qKVM did not answer for the live picture'), LIVE_OPEN_WITHIN);
    socket.addEventListener('open', () => {
      clearTimeout(this.opening);
      this.open = true;
      // The line's first word: the pass, what this browser can show, and how much of it this view needs.
      this.say({ t: 'hello', v: LIVE_FORM, ticket: pass.ticket, video: codecsHere(), max_w: this.need.maxW, max_fps: this.need.maxFps });
      // A server that takes nothing off the line leaves what is said to it waiting here. Not without end.
      this.watching = setInterval(() => {
        if (this.socket.bufferedAmount > MOST_UNSENT) this.end('dropped', 'qKVM stopped taking what is sent on the live picture\'s line');
      }, 3000);
      this.told.opened();
    });
    socket.addEventListener('message', event => {
      if (typeof event.data === 'string') this.takeText(event.data);
      else this.takePicture(event.data);
    });
    socket.addEventListener('close', () => {
      if (this.byeCode) this.end(this.byeCode, this.byeMessage);
      else this.end('dropped', this.open ? 'The live picture\'s line to qKVM was closed' : 'qKVM could not be reached for the live picture');
    });
  }

  say(word) {
    if (this.open && !this.ended && this.socket?.readyState === WebSocket.OPEN) this.socket.send(JSON.stringify(word));
  }

  // The line ended, or is ended here: said once, after everything that was held has been let go.
  end(code, message) {
    if (this.ended) return;
    this.ended = true;
    this.open = false;
    clearTimeout(this.opening);
    clearInterval(this.watching);
    clearTimeout(this.asking?.timer);
    const held = this.control || this.asking;
    this.control = false;
    this.asking = null;
    this.owed = [];
    try { this.socket?.close(); } catch { /* already gone */ }
    if (held) this.told.control(false, code, message, '');
    this.told.closed(code, message);
  }

  // Ended from here: what is down on the machine is let go first, while the line can still say so.
  close() {
    if (this.ended) return;
    if (this.control) {
      this.say({ t: 'up' });
      this.say({ t: 'control', on: false });
    }
    this.ended = true;
    this.open = false;
    clearTimeout(this.opening);
    clearInterval(this.watching);
    clearTimeout(this.asking?.timer);
    this.control = false;
    this.asking = null;
    try { this.socket?.close(); } catch { /* already gone */ }
  }

  // The view is another size, or nobody sees the tab: the server is told how much is wanted now.
  shape(need) {
    if (!this.need || (need.maxW === this.need.maxW && need.maxFps === this.need.maxFps)) return;
    this.need = need;
    this.say({ t: 'shape', max_w: need.maxW, max_fps: need.maxFps });
  }

  askKeyFrame() {
    this.say({ t: 'key_frame' });
  }

  // Whether a word is still owed by the server (an answer to an asking that is over, or to a giving back):
  // keyboard and mouse are not asked for while one is, and each is waited for a few seconds at the most.
  owes() {
    const now = performance.now();
    this.owed = this.owed.filter(word => word.until > now);
    return this.owed.length > 0;
  }

  // Keyboard and mouse asked for. Answered through `told.control`; the server has a few seconds. `from`: taken
  // over from the observed grant, as an admin may (`from`, or `by` for an older server).
  askControl(from = null) {
    if (!this.open || this.ended || this.control || this.asking || this.owes()) return false;
    this.asking = {
      timer: setTimeout(() => {
        // Not answered in time: the asking is over, and its answer is owed. Whatever comes of it later is
        // given back at once (below).
        this.asking = null;
        this.say({ t: 'control', on: false });
        const until = performance.now() + OWED_FOR;
        this.owed.push({ answer: true, until }, { answer: false, until });
        this.told.control(false, 'timeout', 'The machine did not answer when its keyboard and mouse were asked for', '');
        this.told.owed();
      }, CONTROL_ANSWER),
    };
    this.say(from === null ? { t: 'control', on: true } : { t: 'control', on: true, take: true, from });
    return true;
  }

  // Given back: everything that is down on the machine is let go first.
  giveBack() {
    if (this.asking) {
      clearTimeout(this.asking.timer);
      this.asking = null;
      this.say({ t: 'control', on: false });
      const until = performance.now() + OWED_FOR;
      this.owed.push({ answer: true, until }, { answer: false, until });
      this.told.control(false, '', '', '');
      this.told.owed();
      return;
    }
    if (!this.control) return;
    this.say({ t: 'up' });
    this.control = false;
    this.say({ t: 'control', on: false });
    this.owed.push({ answer: false, until: performance.now() + OWED_FOR });
    this.told.control(false, '', '', '');
    this.told.owed();
  }

  key(usage, down) {
    if (this.control && usage > 0 && usage <= 0xFFFF) this.say({ t: 'k', u: usage, d: down });
  }
  pointerAt(x, y) {
    if (this.control) this.say({ t: 'm', x: Math.max(0, Math.min(FARTHEST, Math.round(x))), y: Math.max(0, Math.min(FARTHEST, Math.round(y))) });
  }
  pointerBy(dx, dy) {
    if (this.control && (dx || dy)) this.say({ t: 'mr', dx: Math.round(dx), dy: Math.round(dy) });
  }
  button(number, down) {
    if (this.control && number >= 1 && number <= 5) this.say({ t: 'mb', b: number, d: down });
  }
  wheel(dx, dy) {
    if (this.control && (dx || dy)) this.say({ t: 'mw', dx, dy });
  }
  releaseAll() {
    if (this.control) this.say({ t: 'up' });
  }

  takeText(text) {
    if (this.ended || text.length > 65536) return;
    let said;
    try { said = JSON.parse(text); } catch { return; }
    if (!said || typeof said !== 'object') return;
    const kind = said.t;
    if (kind === 'video') {
      if (said.codec !== 'h264' && said.codec !== 'jpeg') return;
      const side = value => (Number.isInteger(value) && value >= 1 && value <= 16384 ? value : 0);
      // What follows a new `video` is a key frame; until it has come nothing is shown.
      this.needsKey = true;
      this.askedKey = false;
      this.told.video(said.codec, side(said.w), side(said.h));
    } else if (kind === 'state') {
      const error = said.error && typeof said.error === 'object' ? said.error : {};
      // How the machine's pointer is moved: to a place, by steps, or both; a KVM drops a move of the other kind.
      const pointer = ['absolute', 'relative', 'both'].includes(said.pointer) ? said.pointer : '';
      this.told.state(serverText(said.state, 40), { code: serverText(error.code, 40), message: serverText(error.message) }, pointer);
    } else if (kind === 'control') {
      // Keep display text separate from the exact grant reference. Only older servers that omit
      // `from` use their name as the reference; an invalid supplied reference must not fall back.
      const reference = Object.hasOwn(said, 'from') ? said.from : said.by;
      this.answered(said.on === true, serverText(said.code, 40), serverText(said.message), serverText(said.by, 64),
        typeof reference === 'string' && reference.length > 0 && reference.length <= 200 ? reference : '');
    } else if (kind === 'bye') {
      // A code with a ':' in it is this program's own and no server's to say.
      const code = serverText(said.code, 40);
      this.byeCode = !code || code.includes(':') ? 'closed' : code;
      this.byeMessage = serverText(said.message) || 'qKVM closed the live picture\'s line';
    }
  }

  // The server's word about keyboard and mouse. It answers each asking and each giving back with one word
  // of its own, in the order they came: a yes or a refusal with a sentence to an asking, a bare no to a
  // giving back. Nothing carries a number, so which answer is whose is told by that order.
  answered(on, code, message, by, from = '') {
    if (this.control) {
      // Held: a no takes them away. (Nothing is owed while they are held.)
      if (!on) {
        this.control = false;
        this.told.control(false, code || 'taken', message || 'Keyboard and mouse of this machine were taken away', by, from);
      }
      return;
    }
    if (this.asking) {
      clearTimeout(this.asking.timer);
      this.asking = null;
      if (on) {
        this.control = true;
        this.told.control(true, '', '', '');
      } else {
        this.told.control(false, code || 'refused', message || 'Keyboard and mouse of this machine were not given', by, from);
      }
      return;
    }
    // Nobody waits: the word is held against what is owed.
    this.owes();
    if (!on && !message) {
      this.owed.shift();  // a giving back's answer: the first of what is owed, whichever that is
    } else {
      // A yes, or a refusal with its sentence: the first answer that is owed, and whatever is owed before it.
      const at = this.owed.findIndex(word => word.answer);
      this.owed.splice(0, at >= 0 ? at + 1 : this.owed.length);
      if (on) {
        // Given, and nobody waits for them: given back at once, and the server's word for that is owed.
        this.say({ t: 'up' });
        this.say({ t: 'control', on: false });
        this.owed.push({ answer: false, until: performance.now() + OWED_FOR });
      }
    }
    this.told.owed();
  }

  takePicture(buffer) {
    if (this.ended || !(buffer instanceof ArrayBuffer) || buffer.byteLength <= 16) return;
    const head = new DataView(buffer, 0, 16);
    const kind = head.getUint8(0);
    if (kind !== 1 && kind !== 2) return;
    const key = kind === 2 || (head.getUint8(1) & 1) !== 0;
    const counter = head.getUint32(4, true);
    const gap = counter !== ((this.lastCounter + 1) >>> 0);
    this.lastCounter = counter;
    if (kind === 2) {
      // A JPEG is a whole picture; H.264 that comes after one begins anew, as at the start.
      this.needsKey = true;
      this.askedKey = false;
      this.told.jpeg(new Uint8Array(buffer, 16), counter);
      return;
    }
    if (key) {
      this.needsKey = false;
      this.askedKey = false;
    } else if (gap || this.needsKey) {
      // It builds on a picture that never came. Asked for once; the server may be sending the key frame
      // already, as it does for whoever fell behind.
      this.needsKey = true;
      if (!this.askedKey) {
        this.askedKey = true;
        this.askKeyFrame();
      }
      this.skipped += 1;
      this.told.skipped();
      return;
    }
    this.told.h264(new Uint8Array(buffer, 16), key, counter);
  }
}

// Decodes and draws what the line hands over, on the enlarged view's canvas, one canvas pixel per screen
// pixel, the picture as large as it goes and centred. Never more than one decoded picture waits to be
// drawn: the newest wins, and the one it replaced is counted as dropped. The last picture is kept, drawn or
// not, to be drawn when the view changes size: one that came while the view had no size yet (in the moment
// it opens) is drawn as soon as it has one, for a still screen sends no other.
class LivePicture {
  constructor(canvas, box, line) {
    Object.assign(this, {
      canvas, box, line, decoder: null, codecString: '', pending: null, waiting: 0, behind: false, shown: null, shownCounter: 0,
      jpegNewest: null, painting: false, drawn: 0, dropped: 0, counter: 0, size: { w: 0, h: 0 }, rect: null,
      lastDrawnAt: 0, codec: '', failed: '', stopped: false, onDrawn: null,
      scale: null, drawnAt: null,  // the enlarged view's size of the picture (a function, see `pictureAt`), and the one it was drawn at
    });
  }

  configure(codec) {
    this.decoder?.close();
    this.codecString = codec;
    const decoder = new VideoDecoder({
      output: frame => this.show(frame),
      error: error => {
        // The browser gave up on this stream: said, and shown again from the next key frame.
        if (this.decoder === decoder) {
          this.decoder = null;
          this.codecString = '';
          this.failed = `The browser could not decode the picture (${serverText(error?.message, 80) || 'decoder error'})`;
          this.line.askKeyFrame();
        }
      },
    });
    try {
      decoder.configure({ codec, optimizeForLatency: true });
    } catch {
      this.failed = `This browser cannot show ${codec}`;
      return;
    }
    this.decoder = decoder;
    this.failed = '';
  }

  h264(data, key, counter) {
    if (this.stopped) return;
    this.codec = 'H.264';
    if (key) {
      const codec = h264Profile(data);
      if (codec && (codec !== this.codecString || !this.decoder || this.decoder.state !== 'configured')) this.configure(codec);
    }
    if (!this.decoder || this.decoder.state !== 'configured') {
      this.dropped += 1;
      return;
    }
    // Falling behind the server: what is not decoded yet is not worth decoding either. The server brings a
    // client that fell behind forward to the next key frame; this one does the same for itself.
    if (!key && this.behind) {
      this.dropped += 1;
      return;
    }
    if (!key && this.decoder.decodeQueueSize > 6) {
      this.behind = true;
      this.dropped += 1;
      this.line.askKeyFrame();
      return;
    }
    this.behind = false;
    try {
      this.decoder.decode(new EncodedVideoChunk({ type: key ? 'key' : 'delta', timestamp: counter * 1000, data }));
    } catch {
      this.dropped += 1;
    }
  }

  // A decoded picture: drawn at the next turn of the page's loop, so that where the browser is behind, the
  // newest is drawn and the one it replaced is dropped. (A timer and not an animation frame: a browser that
  // shows the page in a pane of another program paces animation frames down to a few a second, and a
  // picture nobody sees is not drawn at all.)
  show(frame) {
    if (this.stopped || document.hidden) {
      frame.close();
      if (!this.stopped) this.dropped += 1;
      return;
    }
    if (this.pending) {
      this.pending.close();
      this.dropped += 1;
    }
    this.pending = frame;
    if (!this.waiting) this.waiting = setTimeout(() => this.paint(), 0);
  }

  paint() {
    this.waiting = 0;
    const frame = this.pending;
    this.pending = null;
    if (!frame || this.stopped) {
      frame?.close();
      return;
    }
    const counter = Math.round(frame.timestamp / 1000);
    this.draw(frame, frame.displayWidth, frame.displayHeight, counter);
    this.keep(frame, counter);
  }

  // The newest picture, drawn or not (see `again`); a decoded one it replaces is memory to be given back.
  keep(source, counter) {
    if (this.shown instanceof VideoFrame && this.shown !== source) this.shown.close();
    this.shown = source;
    this.shownCounter = counter;
  }

  jpeg(data, counter) {
    if (this.stopped) return;
    this.codec = 'JPEG';
    const blob = new Blob([data], { type: 'image/jpeg' });
    if (this.painting) {
      if (this.jpegNewest) this.dropped += 1;
      this.jpegNewest = { blob, counter };
      return;
    }
    this.paintJpeg(blob, counter);
  }

  async paintJpeg(blob, counter) {
    this.painting = true;
    try {
      const bitmap = await createImageBitmap(blob);
      this.draw(bitmap, bitmap.width, bitmap.height, counter);
      this.keep(blob, counter);
      bitmap.close();
    } catch {
      this.dropped += 1;
      this.failed = 'The server sent a picture that could not be shown';
    } finally {
      this.painting = false;
    }
    const next = this.jpegNewest;
    this.jpegNewest = null;
    if (next && !this.stopped) this.paintJpeg(next.blob, next.counter);
  }

  // The last picture, drawn again, or for the first time where the view had no size when it came (the view
  // changed size).
  again() {
    if (this.stopped || !this.shown) return;
    if (this.shown instanceof VideoFrame) this.draw(this.shown, this.shown.displayWidth, this.shown.displayHeight, this.shownCounter);
    else if (!this.painting) this.paintJpeg(this.shown, this.shownCounter);
  }

  // Fitted into the box, or at the enlarged view's scale of the picture's own pixels (`scale`, see `pictureAt`).
  draw(source, w, h, counter) {
    const { w: boxW, h: boxH } = pixelsOf(this.box);
    if (boxW < 2 || boxH < 2 || !w || !h) return false;
    const scale = this.scale?.() || 0;
    const at = pictureAt(this.box, w, h, scale);
    const context = this.canvas.getContext('2d');
    if (this.canvas.width !== at.width || this.canvas.height !== at.height || this.size.w !== w || this.size.h !== h || this.drawnAt !== scale) {
      this.canvas.width = at.width;
      this.canvas.height = at.height;
      context.fillStyle = '#000';
      context.fillRect(0, 0, at.width, at.height);
    }
    sizeCanvas(this.canvas, at, scale);
    context.imageSmoothingQuality = 'high';
    context.drawImage(source, at.x, at.y, at.w, at.h);
    const rect = { x: at.x, y: at.y, w: at.w, h: at.h, boxW: at.width, boxH: at.height };
    Object.assign(this, { rect, size: { w, h }, drawnAt: scale, counter, lastDrawnAt: performance.now(), failed: '' });
    this.drawn += 1;
    this.onDrawn?.();
    return true;
  }

  // The place of a pointer event over the picture, as 0 to FARTHEST each way; null outside the picture. Measured against
  // the canvas, which is the box (Fit) or the picture at its scale, wherever the view has it scrolled to.
  placeOf(event) {
    if (!this.rect) return null;
    const bounds = this.canvas.getBoundingClientRect();
    if (!bounds.width || !bounds.height) return null;
    const px = (event.clientX - bounds.left) * (this.rect.boxW / bounds.width) - this.rect.x;
    const py = (event.clientY - bounds.top) * (this.rect.boxH / bounds.height) - this.rect.y;
    if (px < 0 || py < 0 || px > this.rect.w || py > this.rect.h) return null;
    return { x: (px / this.rect.w) * FARTHEST, y: (py / this.rect.h) * FARTHEST };
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.waiting);
    this.waiting = 0;
    this.pending?.close();
    this.pending = null;
    if (this.shown instanceof VideoFrame) this.shown.close();
    this.shown = null;
    this.jpegNewest = null;
    try { this.decoder?.close(); } catch { /* closed already */ }
    this.decoder = null;
  }
}

// Keyboard and mouse of the machine, while the line holds them. Keys go by where they are on the keyboard
// (KeyboardEvent.code), repeats are dropped, and everything that is down is let go when the page loses
// the keyboard (blur, pagehide, a hidden tab) and when they are given back. The pointer is absolute by
// default, mapped to the picture's own pixels, said every 10 ms at the most; relative through pointer lock.
// The one listener, where there is one, that lets go of a pointer lock granted after keyboard and mouse were given back
// (see Control.end). Kept here, not in a Control: the picture's canvas is every view's, and a listener left by a view
// that ended took the next view's lock away the moment it was granted.
let lateLock = null;
function forgetLateLock() {
  if (!lateLock) return;
  document.removeEventListener('pointerlockchange', lateLock);
  document.removeEventListener('pointerlockerror', lateLock);
  lateLock = null;
}

class Control {
  constructor(line, picture, box, canvas, told) {
    Object.assign(this, {
      line, picture, box, canvas, told, on: false, down: new Set(), buttons: new Set(), under: new Set(), leave: null,
      place: null, said: null, moveTimer: 0, moved: { dx: 0, dy: 0 }, turned: { x: 0, y: 0 }, relative: false, listeners: [],
      pointer: '',  // how the machine's pointer is moved, as the line said: 'absolute', 'relative', 'both' or not said
      handing: false,  // the button of the click that hands the pointer over is still held: it is no button of the machine's
    });
  }

  begin() {
    if (this.on) return;
    forgetLateLock();  // (a lock asked for before keyboard and mouse were last given back is this holding's now)
    this.on = true;
    resetScreenKeyboard(true);
    this.down.clear();
    this.buttons.clear();
    this.under.clear();
    this.leave = null;
    this.relative = document.pointerLockElement === this.canvas;
    this.handing = false;
    const on = (target, name, handler, options) => {
      target.addEventListener(name, handler, options);
      this.listeners.push(() => target.removeEventListener(name, handler, options));
    };
    on(document, 'keydown', event => this.keyDown(event), true);
    on(document, 'keyup', event => this.keyUp(event), true);
    on(window, 'blur', () => this.releaseAll());
    on(window, 'pagehide', () => this.releaseAll());
    on(document, 'visibilitychange', () => { if (document.hidden) this.releaseAll(); });
    on(this.canvas, 'pointermove', event => this.pointerMove(event));
    on(this.canvas, 'pointerdown', event => this.pointerDown(event));
    on(this.canvas, 'pointerup', event => this.pointerUp(event));
    on(this.canvas, 'pointercancel', () => this.releaseButtons());
    on(this.canvas, 'lostpointercapture', () => this.releaseButtons());
    on(this.canvas, 'contextmenu', event => event.preventDefault());
    on(this.canvas, 'wheel', event => this.wheel(event), { passive: false });
    on(document, 'pointerlockchange', () => this.lockChanged());
    // Fullscreen left by holding Esc: the Esc went down on the machine, and its up may not come here.
    on(document, 'fullscreenchange', () => { if (!document.fullscreenElement) this.releaseAll(); this.lockKeyboard(); });
    this.box.classList.add('controlling');
    this.box.focus({ preventScroll: true });
    this.lockKeyboard();
  }

  // Everything that is down on the machine is let go (the page lost the keyboard, a dialog is opened, they are
  // given back); the holding goes on where it was not ended.
  releaseAll() {
    resetScreenKeyboard();
    for (const usage of [...this.down]) this.line.key(usage, false);
    this.down.clear();
    this.releaseButtons();
    this.under.clear();
    this.leave = null;
    this.line.releaseAll();
    this.told.changed();
  }

  releaseButtons() {
    for (const number of [...this.buttons]) this.line.button(number, false);
    this.buttons.clear();
  }

  // Over: the line has let go of everything (it said `up`), or is gone, and the server lets go then (the
  // draft's rule). Nothing is sent from here; what was noted as down is forgotten.
  end() {
    if (!this.on) return;
    this.on = false;
    resetScreenKeyboard(true);
    for (const off of this.listeners) off();
    this.listeners = [];
    this.down.clear();
    this.buttons.clear();
    this.under.clear();
    this.leave = null;
    clearTimeout(this.moveTimer);
    this.moveTimer = 0;
    this.place = this.said = null;
    this.box.classList.remove('controlling');
    // (Its listener for the lock is gone already: the pointer is this PC's again from here, whatever the browser says later.)
    this.relative = this.handing = false;
    this.moved = { dx: 0, dy: 0 };
    if (document.pointerLockElement === this.canvas) document.exitPointerLock();
    else {
      // A lock asked for before (the click that hands the pointer over) may still be granted: Firefox and Safari say
      // nothing of when (their request returns nothing), and one that came now stayed until Esc. Let go of as it comes,
      // unless keyboard and mouse were taken again meanwhile, here or in a view opened since (`begin` forgets it).
      forgetLateLock();
      const canvas = this.canvas;
      lateLock = () => {
        forgetLateLock();
        if (document.pointerLockElement === canvas) document.exitPointerLock();
      };
      document.addEventListener('pointerlockchange', lateLock);
      document.addEventListener('pointerlockerror', lateLock);
    }
    navigator.keyboard?.unlock?.();
  }

  // In fullscreen a browser that can lock the keyboard hands over Alt+Tab, the Windows key and the rest.
  lockKeyboard() {
    if (!navigator.keyboard?.lock) return;
    if (document.fullscreenElement && this.on) navigator.keyboard.lock().catch(() => {});
    else navigator.keyboard.unlock();
    this.told.changed();
  }

  // The page's own keys rest while keys go to the machine: a dialog on top, or a field, gets them as ever.
  fromThePage(event) {
    return !this.on || $('dialog[open]') || event.target.matches?.('input, textarea, select') || (event.code !== 'ControlRight' && event.target.closest?.('.focus-popover, .focus-control-panel, .screen-keyboard'));
  }

  keyDown(event) {
    if (this.fromThePage(event)) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.repeat) return;  // a key that is held is down on the machine already
    const usage = USAGES[event.code];
    if (usage === undefined) return;
    if (usage === LEAVE_KEY) {
      // Kept back: by itself it gives keyboard and mouse back; with Del it is Ctrl+Alt+Del.
      if (!this.leave && !this.down.has(usage)) this.leave = { alone: true };
      return;
    }
    if (this.leave) {
      this.leave.alone = false;
      this.under.add(usage);
      if (usage === USAGES.Delete) this.ctrlAltDel();
      return;
    }
    if (this.under.has(usage) || this.down.has(usage)) return;
    this.down.add(usage);
    this.line.key(usage, true);
  }

  keyUp(event) {
    const usage = USAGES[event.code];
    if (this.fromThePage(event)) {
      // A key that went down on the machine and is let go while a dialog has the keyboard (held through a
      // click on Actions, say) goes up on the machine all the same; the dialog gets the key as well. The
      // leave-key, and a key that went down under it, let go there are let go here too.
      if (usage !== undefined && this.down.delete(usage)) this.line.key(usage, false);
      if (usage === LEAVE_KEY) this.leave = null;
      this.under.delete(usage);
      return;
    }
    event.preventDefault();
    event.stopPropagation();
    if (usage === undefined) return;
    if (usage === LEAVE_KEY) {
      const was = this.leave;
      this.leave = null;
      if (was?.alone) this.told.leave();
      return;
    }
    if (this.under.delete(usage)) return;  // a key that went down under the leave-key is nothing, up as down
    if (this.down.delete(usage)) this.line.key(usage, false);
  }

  // The keys are pressed in the order a hand presses them and let go the other way round. One that is down
  // already is left as it is.
  tap(usages) {
    if (!this.on) return;
    const pressed = usages.filter(usage => !this.down.has(usage));
    for (const usage of pressed) this.line.key(usage, true);
    for (const usage of [...pressed].reverse()) this.line.key(usage, false);
  }

  ctrlAltDel() {
    this.tap([USAGES.ControlLeft, USAGES.AltLeft, USAGES.Delete]);
  }

  // A machine whose mouse moves by steps only (a KVM set to a relative mouse drops a place): nothing is said of where
  // the pointer is over the picture until it is handed over (`stepsOnly`).
  get stepsOnly() {
    return this.pointer === 'relative' && !this.relative;
  }

  pointerMove(event) {
    if (!this.on) return;
    if (this.relative) {
      // (A second button pressed or let go while one is held comes as a move here too: see below. The button of the click
      // that handed the pointer over, granted while it was held, is not one of them.)
      // Pointer-lock cursor warps can report buttons=0 on ordinary movement even while a button is
      // held. Only a button transition (button != -1) changes the held set; primary transitions go
      // through pointerDown/pointerUp. A movement cannot finish the click that requested the lock.
      if (!this.handing && event.button !== -1 && this.buttonsDiffer(event)) this.syncButtons(event, null);
      this.moved.dx += event.movementX || 0;
      this.moved.dy += event.movementY || 0;
      this.sayMoveSoon();
      return;
    }
    if (this.stepsOnly) return;
    const place = this.picture.placeOf(event);
    // A second button pressed or let go while one is held comes as a move with `buttons` changed, not as a
    // press or release of its own: looked at on every move.
    if (this.buttonsDiffer(event)) {
      if (place) this.sayPlaceNow(place);
      this.syncButtons(event, place);
      return;
    }
    if (!place) return;  // beside the picture: the machine's pointer stays where it was
    this.place = place;
    if (!this.moveTimer) this.sayPlace();
  }

  // The place said at once (a press or release lands where the pointer is, not where it was said to be last).
  sayPlaceNow(place) {
    this.place = null;
    this.said = place;
    this.line.pointerAt(place.x, place.y);
  }

  // Which buttons the browser says are held (`buttons`: 1 left, 2 right, 4 middle, 8 back, 16 forward), as the
  // numbers the line names them by.
  static heldIn(event) {
    const held = new Set();
    for (const [bit, number] of [[1, 1], [2, 2], [4, 3], [8, 4], [16, 5]]) {
      if (event.buttons & bit) held.add(number);
    }
    return held;
  }

  buttonsDiffer(event) {
    const held = Control.heldIn(event);
    return held.size !== this.buttons.size || [...held].some(number => !this.buttons.has(number));
  }

  // What the browser says is held against what the line was told: each difference is said, a press only
  // where the pointer is over the picture (or the mouse is relative), a release wherever it is.
  syncButtons(event, place) {
    const held = Control.heldIn(event);
    for (const number of [...this.buttons]) {
      if (!held.has(number)) {
        this.buttons.delete(number);
        this.line.button(number, false);
      }
    }
    for (const number of held) {
      if (!this.buttons.has(number) && (place || this.relative)) {
        this.buttons.add(number);
        this.line.button(number, true);
      }
    }
  }

  // The first place at once; while one was said a moment ago, the last of what follows, every 10 ms.
  sayPlace() {
    const place = this.place;
    this.place = null;
    if (!place) {
      this.moveTimer = 0;
      return;
    }
    this.said = place;
    this.line.pointerAt(place.x, place.y);
    this.moveTimer = setTimeout(() => this.sayPlace(), POINTER_EVERY);
  }

  sayMoveSoon() {
    if (this.moveTimer) return;
    this.moveTimer = setTimeout(() => {
      this.moveTimer = 0;
      const { dx, dy } = this.moved;
      this.moved = { dx: 0, dy: 0 };
      this.line.pointerBy(dx, dy);
    }, POINTER_EVERY);
  }

  pointerDown(event) {
    if (!this.on || !BUTTONS[event.button]) return;
    event.preventDefault();
    if (this.stepsOnly) {
      // The click hands the pointer to the machine (the browser's pointer lock), and is no click there, also where the
      // browser grants the lock before the button is let go.
      this.handing = true;
      this.setRelative(true);
      return;
    }
    // (A press: no button was held before it, so none of a click that handed the pointer over is: the up of that one may
    // have been let go beside the picture, or in another window, and never came here.)
    this.handing = false;
    // Held from here until let go, wherever the pointer goes: the release comes back to the canvas.
    try { this.canvas.setPointerCapture(event.pointerId); } catch { /* a pointer that is gone already */ }
    const place = this.relative ? null : this.picture.placeOf(event);
    // A click lands where the pointer is, not where it was said to be last; beside the picture it is no click.
    if (place) this.sayPlaceNow(place);
    this.syncButtons(event, place);
  }

  pointerUp(event) {
    if (!this.on || !BUTTONS[event.button]) return;
    event.preventDefault();
    if (this.handing) {  // (the up of the click that handed the pointer over)
      if (!event.buttons) this.handing = false;
      return;
    }
    // Let go where the pointer is by now: what is dragged is dropped there.
    const place = this.relative ? null : this.picture.placeOf(event);
    if (place && this.buttons.size) this.sayPlaceNow(place);
    this.syncButtons(event, place);
  }

  wheel(event) {
    if (!this.on) return;
    event.preventDefault();
    if (!this.relative && !this.picture.placeOf(event)) return;
    // A notch of the wheel, in whatever the browser counts turns in: pixels, lines or pages.
    const notch = event.deltaMode === 1 ? 3 : event.deltaMode === 2 ? 1 : 100;
    this.turned.x += event.deltaX;
    this.turned.y += event.deltaY;
    const right = Math.max(-MOST_NOTCHES, Math.min(MOST_NOTCHES, Math.trunc(this.turned.x / notch)));
    const away = Math.max(-MOST_NOTCHES, Math.min(MOST_NOTCHES, Math.trunc(-this.turned.y / notch)));
    this.turned = { x: this.turned.x % notch, y: this.turned.y % notch };
    // One click of the wheel per message, as a mouse sends them: up (away from the hand) is positive.
    for (let said = 0; said < Math.abs(away); said++) this.line.wheel(0, away > 0 ? 1 : -1);
    for (let said = 0; said < Math.abs(right); said++) this.line.wheel(right > 0 ? 1 : -1, 0);
  }

  // The mouse by how far it moves, through the browser's pointer lock, for games and some BIOS screens.
  async setRelative(wanted) {
    if (!this.on) return;
    if (!wanted) {
      if (document.pointerLockElement === this.canvas) document.exitPointerLock();
      return;
    }
    try {
      await (this.canvas.requestPointerLock({ unadjustedMovement: true }) ?? Promise.resolve());
    } catch {
      try { await (this.canvas.requestPointerLock() ?? Promise.resolve()); } catch { /* refused: the button stays off */ }
    }
    // Keyboard and mouse given back or taken away while the browser was being asked: the pointer is this PC's again.
    if (!this.on && document.pointerLockElement === this.canvas) document.exitPointerLock();
  }

  lockChanged() {
    const locked = document.pointerLockElement === this.canvas;
    if (locked === this.relative) return;
    this.relative = locked;
    this.moved = { dx: 0, dy: 0 };
    this.told.changed();
  }
}

// What the bar says beside the buttons while keyboard and mouse are held: which keys this browser keeps.
function keysKeptNote() {
  if (document.fullscreenElement && navigator.keyboard?.lock) {
    return 'Every key goes to the machine, Alt+Tab and Win too. Hold Esc to leave fullscreen (the machine gets that Esc). Right Ctrl alone gives back.';
  }
  const can = navigator.keyboard?.lock ? 'not in fullscreen' : 'in this browser';
  return `Alt+Tab, Alt+F4, Win and Ctrl+W stay with the browser (${can}): the buttons send them. Right Ctrl alone gives back.`;
}

// --- enlarged view ----------------------------------------------------------------------------------

// Runs `update` so that the picture appears to grow out of `from` into `to` (or shrink back).
function zoom(from, to, update) {
  if (!document.startViewTransition || still() || document.hidden) {
    update();
    return;
  }
  const layer = $('#focus');
  from.style.viewTransitionName = 'zoom';
  layer.style.viewTransitionName = 'focus-layer';
  const clear = () => { for (const el of [from, to, layer]) el.style.viewTransitionName = ''; };
  moving(() => {
    from.style.viewTransitionName = '';
    to.style.viewTransitionName = 'zoom';
    update();
  }).finished.then(clear, clear);
}

function openFocus(id) {
  const tile = tiles.get(id);
  if (!tile) return;
  const request = ++focusRequest;
  focusOpening = id;
  const show = () => {
    // A later open, Escape, sign-out or removed tile cancels this queued opening.
    if (request !== focusRequest) return;
    focusOpening = null;
    if (tiles.get(id) !== tile || $('#shell').hidden) return;
    stopLive();
    focus?.feed.stop();
    const canvas = $('#focus-canvas');
    const box = $('#focus-screen');
    const view = newView();
    const chosen = scaleChosen(id);
    const feed = new Feed(
      canvas,
      box,
      // The large view: a PC with Intel AMT holds a session for it, even while off. At a scale, the machine's whole picture.
      // (For the machine of the tile as the page has it now: a tile rebuilt for another keeps its large view.)
      () => snapshotUrl(id, box, 0, true, Boolean(focus?.scale), tiles.get(id)?.device.target ?? tile.device.target),
      () => (period ? Math.min(period, FOCUS_PERIOD) : 0),
      () => !document.hidden && showsScreen(tile.device, tile.status),
      result => { applyResult(view, result); renderFocus(); },
    );
    feed.scale = () => focus?.scale || 0;
    // Show what the tile already has right away; fresher frames replace it as they arrive. (Not at a scale of the
    // machine's pixels: the tile's picture is a smaller one, and the view would jump to the right size a moment later.)
    if (tile.view.hasFrame && tile.feed.blob && !SCALES[chosen]) {
      feed.blob = tile.feed.blob;
      Object.assign(view, tile.view);
    } else {
      canvas.width = canvas.height = 1;  // clears the previous KVM's picture
      canvas.style.width = canvas.style.height = '';  // ...and the size it was shown at
    }
    const opening = !focus;
    focus = { id, feed, view, scale: SCALES[chosen] };
    showScale(chosen, false);
    for (const menu of document.querySelectorAll('#focus .focus-popover')) menu.open = false;
    if (opening) {
      $('#focus-details').open = false;
    }
    $('#focus').hidden = false;
    behindFocus(true);
    renderFocus();
    historyOpened(id);  // what the wall saw of it, under the picture (see "history" below)
    if (opening) $('#focus-close').focus({ preventScroll: true });
    feed.paint().catch(() => {});
    feed.start();
    // Where the server has a live line, the stills give way to it as soon as its first picture is drawn.
    startLive(id);
  };
  // Switching between KVMs while enlarged is a plain swap; opening grows out of the tile.
  if (focus) show();
  else zoom(tile.screen, $('#focus-screen'), show);
}

// While a screen is enlarged it covers the wall; the wall's controls are then out of reach of Tab and screen readers.
function behindFocus(covered) {
  for (const part of [$('.top'), $('#wall'), $('#bulkbar'), $('#banner')]) part.inert = covered;
}

function closeFocus(instant = false) {
  const request = ++focusRequest;
  focusOpening = null;
  if (!focus) return;
  const tile = tiles.get(focus.id);
  // What is closed is this view. Closed with a movement, the hiding runs a frame later; by then the view may
  // have been closed a second time, or opened again (Esc twice and Enter at once): a hiding that finds another
  // view, or none, is not this one's to do.
  const closing = focus;
  const hide = () => {
    if (request !== focusRequest || focus !== closing) return;
    stopLive();
    focus?.feed.stop();
    focus = null;
    $('#focus').hidden = true;
    historyClosed();
    behindFocus(false);
    tile?.el.focus({ preventScroll: true });
  };
  if (instant || !tile || tile.el.hidden) hide();
  else zoom($('#focus-screen'), tile.screen, hide);
}

function stepFocus(delta) {
  if (!focus) return;
  const ids = [...tiles.values()].filter(tile => !tile.el.hidden).map(tile => tile.device.id);
  if (!ids.length) return;
  openFocus(ids[(Math.max(0, ids.indexOf(focus.id)) + delta + ids.length) % ids.length]);
}

function renderFocus() {
  if (!focus) return;
  const tile = tiles.get(focus.id);
  if (!tile) return;
  // What the live line said of the machine last is at least as fresh as the wall's own look at it.
  const status = focus.said?.state ? { ...(tile.status || {}), state: focus.said.state, error: focus.said.error?.code ? focus.said.error : null } : tile.status;
  const [state, message] = stateOf(status, focus.view);
  $('#focus-name').textContent = tile.device.name;
  $('#focus-name').title = tile.device.name;
  // Not there at all where no link is offered (a page on this wall's own host name): the actions say why.
  const open = $('#focus-open');
  const link = consoleLink(tile.device);
  open.hidden = !link;
  if (link) open.href = link;
  else open.removeAttribute('href');
  for (const part of ['#focus-bar', '#focus .focus-title', '#focus']) markState($(part), state, tile.status, focus.view);
  const screen = pictured(tile.device, focus.view, state, status);
  $('#focus-screen').classList.toggle('has-frame', Boolean(focus.view.hasFrame));
  // (Boolean: a toggle given undefined flips the class at every render instead of setting it, and the panel blinked.)
  $('#focus').classList.toggle('has-panel', Boolean(tile.device.picture === false && (!screen || focus.health) && state !== 'connecting'
    && fillPanel($('#focus-panel'), tile.status, true, tile.device)));
  $('#focus').classList.toggle('pictured', Boolean(screen && !focus.health));
  // With the server's screen up, how the server is (health, every temperature, every fan) is a button away.
  $('#focus-health').hidden = !screen;
  $('#focus-health').setAttribute('aria-pressed', String(Boolean(focus.health)));
  $('#focus-state').textContent = stateLabel(state, tile.status, focus.view);
  if (state !== 'online') fillVeil($('#focus-veil'), state, veilContent(tile.device, tile.status, focus.view, state, message));
  $('#focus-meta').textContent = [tile.device.host === tile.device.name ? '' : tile.device.host, metaText(tile.status, viewNote(tile, focus.view, screen, true))].filter(Boolean).join(' · ');
  $('#focus-scale-pick').hidden = !showsScreen(tile.device, tile.status);  // (the size of a picture: none in health only, nor on a server's panel)
  fillPorts($('#focus-ports'), tile);
  renderLive();
  renderControl();
  // A machine that can be had live only after its view opened (a guest started, a PC with Intel AMT or its KVM switched
  // on, BIOS setup on a PC that was off) has its line started then, as at the opening: it stayed on stills, with no
  // keyboard and no "Live again" (register row 3 of 0.2.1). Only as it becomes possible: a line that ended while it was
  // possible all along is the person's to start again.
  const live = canDo(tile, 'live');
  const became = live && focus.liveWas === false && !focus.live;
  focus.liveWas = live;
  if (became) startLive(focus.id);
}

// How much of the picture this view needs: its own width in screen pixels (at a scale of the machine's own pixels, the
// whole picture, as large as the machine has it), and few pictures while nobody sees the tab.
function liveNeed() {
  const { w } = pixelsOf($('#focus-screen'));
  return { maxW: focus?.scale ? WHOLE_WIDTH : Math.max(320, Math.min(WHOLE_WIDTH, w || 1280)), maxFps: document.hidden ? HIDDEN_FPS : 60 };
}

// --- the enlarged picture's size ------------------------------------------------------------------------------------
// Fit (fitted into the view, the default), or a scale of the machine's own pixels: so many pixels of this screen to each of
// the machine's (100 %: one to one, sharp, whatever the browser's zoom or the system's scaling). Chosen in the bar under
// the picture, and kept by this browser for each machine, by its id (a wall screen's too). No key of its own: while
// keyboard and mouse are held every key is the machine's, and one that worked only while they are not would surprise.
const SCALES = { fit: 0, 50: 0.5, 75: 0.75, 100: 1, 125: 1.25, 140: 1.4, 200: 2 };

function scaleChosen(id) {
  const kept = prefs.get(`scale.${id}`, 'fit');
  return Object.hasOwn(SCALES, kept) ? kept : 'fit';
}

// The view at the size chosen (`chosen`, a key of SCALES), drawn again at once where it changed (`redraw`).
function showScale(chosen, redraw = true) {
  if (!focus) return;
  const scroller = $('#focus-scroll');
  const before = focus.scale;
  focus.scale = SCALES[chosen];
  $('#focus-scale').value = chosen;
  $('#focus-screen').classList.toggle('scaled', Boolean(focus.scale));
  if (!redraw) {
    scroller.scrollTo(0, 0);  // (another machine: from its top left corner)
    return;
  }
  if (before === focus.scale) return;
  // What is in the middle of the view stays there, as far as it can (kept once the canvas has its new size: `scaledToSize`).
  focus.middle = scroller.scrollWidth > scroller.clientWidth || scroller.scrollHeight > scroller.clientHeight
    ? [(scroller.scrollLeft + scroller.clientWidth / 2) / scroller.scrollWidth, (scroller.scrollTop + scroller.clientHeight / 2) / scroller.scrollHeight]
    : [0.5, 0.5];
  drawFocusAgain();
  focus.live?.shape(liveNeed());
}

// The enlarged view's picture drawn again (its size changed, or the view's): the live one where it has one, else the still.
function drawFocusAgain() {
  if (!focus) return;
  // (A live picture that came while the view had no size yet is drawn now, in place of the stills: a still screen sends
  // no other.)
  if (focus.liveShowing || focus.picture?.shown) focus.picture.again();
  else focus.feed.paint().catch(() => {});
}

// The canvas has its size: whether the picture is larger than the view (it is dragged then, while nobody holds its keyboard
// and mouse), and what was in the middle before a change of the size brought back there.
function scaledToSize() {
  const scroller = $('#focus-scroll');
  const box = $('#focus-screen');
  box.classList.toggle('pannable', Boolean(focus?.scale) && (scroller.scrollWidth > scroller.clientWidth + 1 || scroller.scrollHeight > scroller.clientHeight + 1));
  const middle = focus?.middle;
  if (!middle) return;
  focus.middle = null;
  scroller.scrollTo(middle[0] * scroller.scrollWidth - scroller.clientWidth / 2, middle[1] * scroller.scrollHeight - scroller.clientHeight / 2);
}

// A drag over a picture larger than the view moves it, while nobody here holds the machine's keyboard and mouse (while
// they are held, the mouse is the machine's, and the scroll bars move the picture). The mouse's own: a finger scrolls the
// view by itself.
function setupPanning() {
  const scroller = $('#focus-scroll');
  const canvas = $('#focus-canvas');
  const box = $('#focus-screen');
  let drag = null;
  const end = () => {
    drag = null;
    box.classList.remove('panning');
  };
  canvas.addEventListener('pointerdown', event => {
    if (!focus?.scale || focus.control?.on || event.button !== 0 || event.pointerType !== 'mouse' || !box.classList.contains('pannable')) return;
    event.preventDefault();
    drag = { x: event.clientX, y: event.clientY, left: scroller.scrollLeft, top: scroller.scrollTop };
    try { canvas.setPointerCapture(event.pointerId); } catch { /* a pointer that is gone already */ }
    box.classList.add('panning');
  });
  canvas.addEventListener('pointermove', event => {
    if (!drag) return;
    if (focus?.control?.on) {
      end();  // (keyboard and mouse taken meanwhile: the mouse is the machine's from here)
      return;
    }
    scroller.scrollTo(drag.left - (event.clientX - drag.x), drag.top - (event.clientY - drag.y));
  });
  for (const name of ['pointerup', 'pointercancel', 'lostpointercapture']) canvas.addEventListener(name, end);
  new ResizeObserver(scaledToSize).observe(canvas);
  new ResizeObserver(scaledToSize).observe(scroller);
  $('#focus-scale').addEventListener('change', event => {
    if (!focus) return;
    prefs.set(`scale.${focus.id}`, event.target.value);
    showScale(event.target.value);
    keysToTheMachine();
  });
  // (Esc on the open list: it closes, and the keys are the machine's again where they were.)
  $('#focus-scale').addEventListener('keydown', event => { if (event.key === 'Escape') keysToTheMachine(); });
}

// While keyboard and mouse are held, the keys go to the machine again once the bar's control has done its part.
function keysToTheMachine() {
  if (focus?.control?.on) $('#focus-screen').focus({ preventScroll: true });
}

// The live line for the machine that is enlarged, where the wall's server has one.
function startLive(id) {
  if (!focus || focus.id !== id || focus.live) return;
  const tile = tiles.get(id);
  if (!tile || !canDo(tile, 'live')) return;
  const canvas = $('#focus-canvas');
  const box = $('#focus-screen');
  let line, picture, control;
  const mine = () => focus?.live === line;
  line = new LiveLine(id, {
    opened: () => { if (mine()) { renderLive(); renderControl(); } },
    video: (codec, w, h) => { if (mine()) { focus.liveVideo = { codec, w, h }; renderLive(); } },
    h264: (data, key, counter) => picture.h264(data, key, counter),
    jpeg: (data, counter) => picture.jpeg(data, counter),
    skipped: () => { if (mine()) renderLive(); },
    state: (state, error, pointer) => {
      if (!mine()) return;
      focus.said = { state, error };
      control.pointer = pointer;
      renderFocus();
      renderControl();
    },
    control: (on, code, message, by, from) => { if (mine()) controlAnswered(on, code, message, by, from); },
    owed: () => { if (mine()) renderControl(); },
    closed: (code, message) => {
      if (!mine()) return;
      liveEnded(code, message);
      // The tile was changed meanwhile (another machine under it, perhaps): the wall is fetched again, so that what it is at
      // now is what the view shows, and "Open again" asks for that one. Nothing is opened again by itself.
      if (code === 'gone' || code === 'machine_changed') reloadWall();
    },
  }, tile.device.target);
  picture = new LivePicture(canvas, box, line);
  picture.scale = () => (mine() ? focus.scale : 0);
  picture.onDrawn = () => {
    if (!mine()) return;
    if (!focus.liveShowing) {
      focus.liveShowing = true;
      focus.feed.stop();  // the stills give way; drawn over the live picture they would be a step back in time
    }
    applyResult(focus.view, { signal: true });
    if (!focus.liveRendered) {
      focus.liveRendered = true;
      renderFocus();
    }
  };
  control = new Control(line, picture, box, canvas, { changed: () => { renderControl(); renderLive(); }, leave: giveBack });
  Object.assign(focus, { live: line, picture, control, liveShowing: false, liveRendered: false, liveVideo: null, said: null, refused: null, endedBy: null, fps: 0, drawnBefore: 0 });
  clearInterval(focus.liveTick);
  focus.liveTick = setInterval(() => {
    if (!mine()) return;
    focus.fps = picture.drawn - focus.drawnBefore;
    focus.drawnBefore = picture.drawn;
    renderFocus();
  }, 1000);
  line.start(liveNeed());
  renderLive();
  renderControl();
}

// The line is ended from here (the view closes, another machine is shown): what is held is let go first.
function stopLive() {
  if (!focus?.live) return;
  clearInterval(focus.liveTick);
  focus.control.end();
  focus.live.close();
  focus.picture.stop();
  Object.assign(focus, { live: null, picture: null, control: null, liveShowing: false, said: null });
}

// The line ended by itself, or the server has no live picture of this machine: the stills come back, and the
// bar says why. Everything this page had down on the machine is the server's to let go now (the draft's rule).
function liveEnded(code, message) {
  if (!focus?.live) return;
  clearInterval(focus.liveTick);
  focus.control.end();
  focus.picture.stop();
  Object.assign(focus, { live: null, picture: null, control: null, liveShowing: false, endedBy: { code, message } });
  focus.feed.start();
  renderLive();
  renderControl();
}

function askControl() {
  if (!focus?.live || !can('operator')) return;
  focus.refused = null;
  focus.live.askControl();
  renderControl();
}

// Somebody else holds the keyboard and mouse, and this is an admin in person: they may be taken over (the server
// asks again whether this account may, and whether they are still who it said).
function mayTakeOver() {
  return Boolean(focus?.refused?.code === 'taken' && focus.refused.by && focus.refused.from && can('admin') && !me?.token);
}

// Control, or the key C: taken over after a question that names whoever has them, where that is what is offered.
function controlClicked() {
  if (focus?.control?.on) giveBack();
  else if (mayTakeOver()) takeOver();
  else askControl();
}

async function takeOver() {
  const live = focus?.live;
  const refused = focus?.refused;
  if (!live || !refused?.by || !refused.from || live.owes()) return;  // (as Control rests while the server still owes a word)
  const name = tiles.get(focus.id)?.device.name || 'this machine';
  const yes = await confirmBox({
    title: 'Take over keyboard and mouse',
    message: `${refused.by} has the keyboard and mouse of ${name}. Take them over? What they hold down is let go of first, and they are told that you took over.`,
    action: 'Take over',
  });
  if (!yes || focus?.live !== live || focus.refused !== refused) return;
  if (live.askControl(refused.from)) focus.refused = null;
  renderControl();
}

function giveBack() {
  if (!focus?.live) return;
  focus.control.end();
  focus.live.giveBack();
  renderControl();
}

// The server's word about keyboard and mouse, for this page: given, refused, or taken away. Taken away while the
// line goes on (taken over by an admin, given back after a time without input, the account lowered), it is said.
function controlAnswered(on, code, message, by, from = '') {
  if (!focus?.control) return;
  const held = focus.control.on;
  if (on) {
    focus.refused = null;
    focus.control.begin();
  } else {
    focus.control.end();
    if (code || message) focus.refused = { code, message, by, from };
    if (held && message && focus.live && !focus.live.ended) toast(message, code === 'idle' ? 'info' : 'error');
  }
  renderControl();
}

// The line's own state in the bar: what comes over it, how fast, and what was dropped. For the diagnostics
// the same numbers are on the element as data.
function renderLive() {
  if (!focus) return;
  const line = $('#focus-live');
  const picture = focus.picture;
  const tile = tiles.get(focus.id);
  $('#focus-again').hidden = !(focus.endedBy && focus.endedBy.code !== 'no_live' && !focus.live && tile && canDo(tile, 'live'));
  // Said only where the wall's server has live pictures at all: a wall without them is looked at as ever.
  line.hidden = !wallLive;
  let text = '';
  let title = '';
  if (focus.live && picture?.drawn) {
    text = `Live · ${picture.codec} ${picture.size.w}×${picture.size.h} · ${focus.fps}/s · ${picture.dropped + focus.live.skipped} dropped`;
    if (picture.failed) text += ` · ${picture.failed}`;
  } else if (focus.live) {
    text = focus.live.open ? (picture?.failed || 'Live · waiting for the first picture') : 'Live · connecting...';
  } else if (focus.endedBy) {
    text = 'No live picture: stills';
    title = focus.endedBy.message;
  } else if (tile && !canDo(tile, 'live') && amtView(tile) === 'health') {
    text = 'No live picture: health only';  // (and no stills either: no KVM session is opened)
    title = tile.status?.server?.no_screen || '';
  } else if (tile && !canDo(tile, 'live')) {
    text = 'No live picture: stills';
    title = 'The server has no live picture of this machine';
  }
  if (line.textContent !== text) line.textContent = text;
  line.title = title;
  $('#focus-detail-stream').textContent = text;
  const alert = $('#focus-live-alert');
  alert.hidden = false;
  alert.textContent = (focus.endedBy || picture?.failed) ? [text, title].filter(Boolean).join(' · ') : '';
  $('#focus-status-meta').textContent = [$('#focus-state').textContent, $('#focus-meta').textContent, powerNote(tile?.status)].filter(Boolean).join(' · ');
  alert.title = alert.textContent;
  Object.assign(line.dataset, {
    codec: picture?.codec || '', width: picture?.size.w || 0, height: picture?.size.h || 0, fps: focus.fps || 0,
    dropped: picture ? picture.dropped + focus.live.skipped : 0, counter: picture?.counter || 0, drawn: picture?.drawn || 0,
    control: focus.control?.on ? 'on' : 'off', down: focus.control ? focus.control.down.size + focus.control.buttons.size : 0,
  });
}

// The Control button and the row of keys under the bar: as they are now.
function renderControl() {
  scheduleConsoleOverflow();
  const button = $('#focus-control');
  const keys = $('#focus-keys');
  const live = focus?.live;
  const control = focus?.control;
  const tile = focus && tiles.get(focus.id);
  const possible = Boolean(live && live.open && !live.ended && can('operator') && tile && canDo(tile, 'control'));
  button.hidden = !possible;
  keys.hidden = !control?.on;
  $('#focus').classList.toggle('keys-shown', !keys.hidden);  // (the row's own place under the bar: app.css)
  button.setAttribute('aria-expanded', String(!keys.hidden));
  $('#focus-control-state').textContent = control?.on ? 'Controlling' : 'Viewing';
  $('#focus-release-hint').style.visibility = control?.on ? 'visible' : 'hidden';
  for (const item of keys.querySelectorAll('button')) item.disabled = !control?.on;
  // (Typed text goes the way of an action, named for the input lit, and so do Ctrl+Alt+Del and Alt+F4 (sentAsAnAction): none
  // while which one is lit is not known.)
  if (tile && inputLit(tile) === null) for (const which of ['#focus-type', '#focus-cad', '#focus-alt-f4']) $(which).disabled = true;
  if (!control?.on) {
    $('#focus-keys .focus-input-help').open = false;
    $('#focus-keys-more').open = false;
    resetScreenKeyboard(true);
  }
  if (!possible) return;
  const on = control.on;
  const asking = Boolean(live.asking);
  const owed = live.owes();
  button.setAttribute('aria-pressed', String(on));
  button.setAttribute('aria-busy', String(asking));
  button.disabled = !on && owed;
  let label = 'Control';
  let title = on ? 'Release control (click again or press Right Ctrl)' : 'Take this machine\'s keyboard and mouse (C)';
  if (!on && asking) {
    label = 'Asking...';
    title = 'Waiting for the machine to hand over its keyboard and mouse. Some take up to a minute.';
  } else if (!on && mayTakeOver()) {
    label = `Take over from ${focus.refused.by}`;
    title = [focus.refused.message, 'As an admin you can take them over: you are asked first (C)'].filter(Boolean).join('. ');
  } else if (!on && focus.refused?.code === 'idle') {
    title = [focus.refused.message, 'Take them again (C)'].filter(Boolean).join('. ');
  } else if (!on && focus.refused) {
    label = focus.refused.by ? `Controlled by ${focus.refused.by}` : focus.refused.code === 'timeout' ? 'No answer' : 'Not given';
    title = focus.refused.message;
  } else if (!on && owed) {
    title = 'The machine has still to confirm that its keyboard and mouse are no longer held or asked for here. Control can be clicked again once it has, or after a few seconds.';
  }
  if (button.dataset.label !== label) {
    button.dataset.label = label;
    button.replaceChildren(icon('command'), label);
  }
  button.title = title;
  if (!on) return;
  const relative = $('#focus-relative');
  relative.setAttribute('aria-pressed', String(control.relative));
  // A KVM whose mouse takes places only drops steps: nothing to hand over there.
  relative.disabled = control.pointer === 'absolute' && !control.relative;
  relative.title = relative.disabled
    ? "This KVM's mouse goes to where the pointer is put, and takes no steps."
    : 'The mouse by how far it moves, for games and some BIOS screens. Esc gives the pointer back to this PC.';
  // (Set so in the KVM's own settings, as a real Comet on a newer firmware of GL.iNet's was: where to change it is said.)
  const steps = control.stepsOnly
    ? "This KVM's mouse moves by steps only: click the picture to hand it the pointer (Esc gives it back), or set its mouse to absolute on the KVM's own page. "
    : '';
  $('#focus-keys-note').textContent = steps + keysKeptNote();
}

// A button of the keys row: what is held is let go before a dialog takes the keyboard, and the picture has
// the keyboard again afterwards.
async function withControl(work) {
  const control = focus?.control;
  if (!control?.on) return;
  control.releaseAll();
  await work(control);
  if (focus?.control === control && control.on) $('#focus-screen').focus({ preventScroll: true });
}

// Ctrl+Alt+Del and Alt+F4 from the large view of every machine whose driver takes keys as an action: asked as the Actions menu
// asks them (naming the port on a KVM with several inputs; the question goes once the KVM is found to have several), and sent its
// way, with the input lit or that the KVM has one (`one_input`), which the wall holds them to right before they go; never over
// the live line, which names no input, whatever the page believed when the view opened (the outside review 6.2 third re-check, H4, and
// the narrow look at its fixes, HIGH 4). False for a machine that takes no keys action: sent over the live line, as before.
async function sentAsAnAction(label, keys, question, danger = false) {
  const tile = focus && tiles.get(focus.id);
  if (!tile) return true;  // (taken off the wall: nothing is sent)
  if (!canDo(tile, 'keys')) return false;
  await perform(picksOf([tile.device.id]), keySpec(label, keys, {
    confirm: true, danger, question, warning: 'Control is briefly released to send these keys, then requested again once qKVM has answered.',
  }));
  return true;
}

// Modifiers are armed locally for one chord, never held down between screen-key clicks.
const screenModifiers = new Set();
function resetScreenKeyboard(close = false) {
  screenModifiers.clear();
  for (const key of document.querySelectorAll('#focus-keyboard [data-modifier]')) key.setAttribute('aria-pressed', 'false');
  if (close) {
    $('#focus-keyboard').hidden = true;
    $('#focus-keyboard-toggle').setAttribute('aria-expanded', 'false');
  }
}

// Move the existing controls (and their handlers/state) into More only when they no longer fit.
// A single layout pass measures the normal row. Routine status updates do not move focused controls.
const consoleOverflow = [];
let consoleOverflowFrame = 0;
function scheduleConsoleOverflow() {
  if (consoleOverflowFrame) return;
  consoleOverflowFrame = requestAnimationFrame(() => {
    consoleOverflowFrame = 0;
    for (const fit of consoleOverflow) fit();
  });
}
function setupConsoleOverflow() {
  for (const [row, more, priorities] of [
    [$('.focus-tools'), $('#focus-more'), {'focus-prev': 20, 'focus-next': 20, 'focus-again': 80, 'focus-health': 60, 'focus-open': 40, 'focus-fullscreen': 30}],
    [$('#focus-keys'), $('#focus-keys-more'), {'focus-keyboard-toggle': 100, 'focus-cad': 70, 'focus-win': 20, 'focus-alt-tab': 40, 'focus-alt-f4': 10, 'focus-prtsc': 10, 'focus-type': 90, 'focus-relative': 60, 'focus-input-help': 0}],
  ]) {
    const items = [...row.children].filter(item => item !== more);
    const panel = more.querySelector('.focus-overflow-content');
    const summary = more.querySelector('summary');
    let signature = '';
    const fit = () => {
      if (!row.getClientRects().length) return;
      const header = row.classList.contains('focus-tools');
      const parent = header ? $('#focus-bar') : row;
      const css = getComputedStyle(parent);
      const gap = parseFloat(getComputedStyle(row).gap) || 0;
      const available = parent.clientWidth - parseFloat(css.paddingLeft) - parseFloat(css.paddingRight)
        - (header ? parseFloat(getComputedStyle($('.focus-identity')).minWidth) + parseFloat(css.gap) : 0);
      const visible = items.filter(item => !item.hidden && getComputedStyle(item).display !== 'none');
      const next = [window.innerWidth, available, ...visible.map(item => item.id + item.textContent)].join('|');
      if (signature === next) return;
      signature = next;
      const active = document.activeElement;
      // Restore the original order before measuring intrinsic button widths; menu rows use different widths.
      for (const item of items) row.insertBefore(item, more);
      more.hidden = false;
      const widths = new Map(visible.map(item => [item, item.getBoundingClientRect().width]));
      let used = visible.reduce((sum, item) => sum + widths.get(item), 0) + Math.max(0, visible.length - 1) * gap;
      const moved = new Set();
      if (used > available) {
        used += summary.getBoundingClientRect().width + gap;
        const candidates = visible.filter(item => item.id in priorities).sort((a, b) => priorities[a.id] - priorities[b.id] || items.indexOf(b) - items.indexOf(a));
        for (const item of candidates) {
          if (used <= available) break;
          moved.add(item);
          used -= widths.get(item) + gap;
        }
      }
      for (const item of items) if (moved.has(item)) panel.append(item);
      more.hidden = !moved.size;
      // Keep Close at the far right, after More, regardless of the fitted set.
      if (header) row.append($('#focus-close'));
      if (more.hidden) more.open = false;
      if (items.some(item => item === active || item.contains(active))) {
        (moved.has(items.find(item => item === active || item.contains(active))) && !more.open ? summary : active).focus({preventScroll: true});
      } else if (active === summary && more.hidden) {
        visible.find(item => !item.disabled)?.focus({preventScroll: true});
      }
    };
    consoleOverflow.push(fit);
    new ResizeObserver(scheduleConsoleOverflow).observe(row === $('#focus-keys') ? row : $('#focus-bar'));
    more.addEventListener('toggle', () => { if (more.open) focus?.control?.releaseAll(); });
    panel.addEventListener('click', event => {
      if (!event.target.closest('button, a')) return;
      more.open = false;
      // Do not steal focus from a dialog or the picture after its action ran.
      if (panel.contains(document.activeElement)) summary.focus({preventScroll: true});
    });
  }
  window.addEventListener('resize', scheduleConsoleOverflow);
}

// Only panel geometry is retained, never typed text or remote modifiers.
let keyboardGeometry = null;
function placeScreenKeyboard(reset = false) {
  const panel = $('#focus-keyboard');
  if (panel.hidden) return;
  const vw = document.documentElement.clientWidth, vh = window.innerHeight;
  const footer = $('#focus-statusbar').getBoundingClientRect().height;
  const g = reset || !keyboardGeometry ? {w: Math.min(900, vw - 16), h: Math.min(420, vh - footer - 24)} : {...keyboardGeometry};
  g.w = Math.max(Math.min(300, vw - 16), Math.min(g.w, vw - 16));
  g.h = Math.max(Math.min(180, vh - 16), Math.min(g.h, vh - 16));
  g.x = Math.max(8, Math.min(g.x ?? (vw - g.w) / 2, vw - g.w - 8));
  g.y = Math.max(8, Math.min(g.y ?? vh - footer - g.h - 8, vh - g.h - 8));
  keyboardGeometry = g;
  Object.assign(panel.style, {left: `${g.x}px`, top: `${g.y}px`, width: `${g.w}px`, height: `${g.h}px`});
}
function setupKeyboardGeometry() {
  // The wall header remains the sizing reference at every responsive breakpoint.
  new ResizeObserver(entries => {
    const height = entries[0].target.getBoundingClientRect().height;
    if (height > 0) document.documentElement.style.setProperty('--console-header-height', `${height}px`);
  }).observe($('.top'));
  $('#keyboard-close').addEventListener('click', () => { resetScreenKeyboard(true); $('#focus-keyboard-toggle').focus(); });
  $('#keyboard-reset').addEventListener('click', () => placeScreenKeyboard(true));
  for (const [id, resize] of [['keyboard-drag', false], ['keyboard-resize', true]]) {
    const handle = $('#' + id);
    let start = null;
    const change = (dx, dy) => {
      keyboardGeometry = resize ? {...start.g, w: start.g.w + dx, h: start.g.h + dy} : {...start.g, x: start.g.x + dx, y: start.g.y + dy};
      placeScreenKeyboard();
    };
    handle.addEventListener('pointerdown', event => {
      if (event.button !== 0 || (event.target.closest('button') && event.target !== handle)) return;
      event.preventDefault();
      focus?.control?.releaseAll();
      start = {x: event.clientX, y: event.clientY, g: {...keyboardGeometry}};
      handle.setPointerCapture(event.pointerId);
    });
    handle.addEventListener('pointermove', event => { if (start) change(event.clientX - start.x, event.clientY - start.y); });
    for (const type of ['pointerup', 'pointercancel', 'lostpointercapture']) handle.addEventListener(type, () => { start = null; });
    handle.addEventListener('keydown', event => {
      if (event.target !== handle || !['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(event.key)) return;
      event.preventDefault(); event.stopPropagation();
      start = {g: {...keyboardGeometry}};
      change(event.key === 'ArrowLeft' ? -20 : event.key === 'ArrowRight' ? 20 : 0, event.key === 'ArrowUp' ? -20 : event.key === 'ArrowDown' ? 20 : 0);
      start = null;
    });
  }
  window.addEventListener('resize', () => placeScreenKeyboard());
  document.addEventListener('fullscreenchange', () => placeScreenKeyboard());
}
function makeScreenKeyboard() {
  setupKeyboardGeometry();
  const rows = [
    [['Esc', 'Escape'], ...Array.from({ length: 12 }, (_, i) => [`F${i + 1}`, `F${i + 1}`])],
    [['`', 'Backquote'], ...'1234567890'.split('').map(n => [n, `Digit${n}`]), ['-', 'Minus'], ['=', 'Equal'], ['Backspace', 'Backspace']],
    [['Tab', 'Tab'], ...'QWERTYUIOP'.split('').map(k => [k, `Key${k}`]), ['[', 'BracketLeft'], [']', 'BracketRight'], ['Backslash', 'Backslash']],
    [['Caps Lock', 'CapsLock'], ...'ASDFGHJKL'.split('').map(k => [k, `Key${k}`]), [';', 'Semicolon'], ["'", 'Quote'], ['Enter', 'Enter']],
    [['Shift', 'ShiftLeft'], ...'ZXCVBNM'.split('').map(k => [k, `Key${k}`]), [',', 'Comma'], ['.', 'Period'], ['/', 'Slash'], ['Up', 'ArrowUp']],
    [['Ctrl', 'ControlLeft'], ['Win', 'MetaLeft'], ['Alt', 'AltLeft'], ['Space', 'Space'], ['Left', 'ArrowLeft'], ['Down', 'ArrowDown'], ['Right', 'ArrowRight']],
    [['Insert', 'Insert'], ['Delete', 'Delete'], ['Home', 'Home'], ['End', 'End'], ['Page Up', 'PageUp'], ['Page Down', 'PageDown'], ['PrtSc', 'PrintScreen']],
  ];
  const modifiers = new Set(['ShiftLeft', 'ControlLeft', 'AltLeft', 'MetaLeft']);
  const container = $('#focus-keyboard .screen-keyboard-rows');
  for (const row of rows) {
    const line = document.createElement('div');
    line.className = 'screen-keyboard-row';
    for (const [label, keyCode] of row) {
      const key = document.createElement('button');
      key.type = 'button';
      key.textContent = label;
      key.dataset.code = keyCode;
      if (keyCode === 'Space') key.className = 'space-key';
      if (modifiers.has(keyCode)) {
        key.dataset.modifier = keyCode;
        key.setAttribute('aria-pressed', 'false');
      }
      key.addEventListener('click', () => {
        const control = focus?.control;
        if (!control?.on || $('#focus-keyboard').hidden) return;
        if (modifiers.has(keyCode)) {
          if (screenModifiers.has(keyCode)) screenModifiers.delete(keyCode);
          else screenModifiers.add(keyCode);
          key.setAttribute('aria-pressed', String(screenModifiers.has(keyCode)));
          return;
        }
        const chord = [...screenModifiers, keyCode].map(name => USAGES[name]);
        control.releaseAll();  // releases physical keys and clears the armed screen modifiers
        control.tap(chord);   // balanced down/up events through the existing owned control channel
      });
      line.append(key);
    }
    container.append(line);
  }
  $('#focus-keyboard-toggle').addEventListener('click', () => {
    if (!focus?.control?.on) return;
    const open = $('#focus-keyboard').hidden;
    resetScreenKeyboard();
    $('#focus-keyboard').hidden = !open;
    if (open) placeScreenKeyboard();
    $('#focus-keyboard-toggle').setAttribute('aria-expanded', String(open));
  });
}

// --- history: what the wall saw of this machine, under the enlarged picture ------------------------------------
// Its own box, #focus-history, the last thing in the enlarged view; the picture and the bar above it are not
// touched by any of this. Opened and closed with the view (historyOpened, historyClosed), looked at again once a
// minute while it is open. One line: when the machine was last seen, and how much of this week it was online; and
// where it reports sensors, a small plain graph of the last day for each kind of them, drawn as the tiles are drawn.

const HISTORY_EVERY = 60000;  // ms between looks at the history while a tile is enlarged
const HISTORY_LINES = 8;      // sensors one graph draws at the most: the warmest, the fastest
// s each point of the day's graph stands for: 96 points a sensor, so that a controller's forty readings and a KVM's
// own fit into one answer of the route (5000 points at the most, whole sensors at its end left out beyond that).
const HISTORY_SPAN = 900;
const HISTORY_POINTS = 5000;
const HISTORY_KINDS = { C: ['Temperature', '°C'], RPM: ['Fans', 'RPM'], '%': ['Fans', '%'], W: ['Power', 'W'] };
let historyRun = 0;
let historyShown = null;  // { id, summary, samples } as drawn last: drawn again when the box changes size

function historyOpened(id) {
  const run = ++historyRun;
  const box = $('#focus-history');
  box.dataset.id = id;
  box.hidden = false;
  historyShown = null;
  box.replaceChildren(h('p', { class: 'history-line muted' }, 'Looking at the history...'));
  (async () => {
    // A machine just added has no history yet, and is looked at again soon: in 5 s, then 10, 20 and so on up to the
    // minute. So is a history that could not be read (the wall busy, say): asked again every 5 s, every enlarged view
    // on every screen asked a wall that was busy already twelve times as often as one that was not.
    let misses = 0;
    while (run === historyRun) {
      const known = await refreshHistory(id, run);
      misses = known ? 0 : misses + 1;
      await sleep(known ? HISTORY_EVERY : Math.min(HISTORY_EVERY, 5000 * 2 ** (misses - 1)));
    }
  })();
  if (!can('admin')) return;
  (async () => {
    // What was done to it, asked again every DONE_EVERY, not with the history once a minute: something done to it a moment
    // ago, from here or from anywhere, is there within seconds. Its ages count on every second meanwhile, from the entries
    // in hand: drawn once a minute, "13 s ago" was said for a minute (register row 8 of 0.2.1).
    let asked = Date.now();
    while (run === historyRun) {
      await sleep(1000);
      if (run !== historyRun) break;
      for (const when of $('#focus-history').querySelectorAll('.done-when[data-time]')) {
        when.textContent = ago(Math.max(0, Date.now() / 1000 - Number(when.dataset.time)));
      }
      const shown = historyShown;
      if (Date.now() - asked < DONE_EVERY || shown?.id !== id || !shown.done) continue;
      asked = Date.now();
      const done = await askDone(id);
      if (done != null && run === historyRun && historyShown === shown) showDone(shown, done);
    }
  })();
}

function historyClosed() {
  historyRun += 1;
  historyShown = null;
  const box = $('#focus-history');
  box.hidden = true;
  box.replaceChildren();
}

async function refreshHistory(id, run) {
  let summary = null;
  let samples = null;
  let problem = null;
  // What was done to it, beside: for those who may read the activity log. Asked beside the history (each is read in turns
  // of its own), and drawn when it comes: the history does not wait for it. (Live views left out: whoever has it enlarged
  // has one open, and the three lines would soon be nothing but looks.)
  const doing = can('admin') ? askDone(id) : Promise.resolve(null);
  try {
    summary = await api('GET', `api/v1/devices/${id}/history`);
    if (summary.sensors.length) samples = await api('GET', `api/v1/devices/${id}/history?what=samples&every=${HISTORY_SPAN}&limit=${HISTORY_POINTS}`);
  } catch (ex) {
    problem = ex.message;
  }
  if (run !== historyRun) return false;
  // (Until it comes, or where it could not be read this time, the column shows what it showed: it does not come and go.)
  const shown = problem ? { id, summary: null, samples: null, done: doneBefore(id), problem } : { id, summary, samples, done: doneBefore(id), problem: null };
  renderHistory(shown);
  doing.then(done => {
    if (done != null && run === historyRun && historyShown === shown) renderHistory({ ...shown, done });
  });
  return problem ? false : summary.share != null;
}

// The last few entries of the activity log that are of this machine (who did what to it), beside its history.
const DONE_SHOWN = 3;
const DONE_ASKED = 100;  // entries asked for, of which live views are left out
const DONE_EVERY = 10000;  // ms between two askings while the view is open (the history is looked at once a minute)
const doneBefore = id => (historyShown?.id === id ? historyShown.done : null);

// What was done to this machine, as the activity log has it: null where it could not be read this time.
function askDone(id) {
  return api('GET', `api/v1/audit?device=${encodeURIComponent(id)}&limit=${DONE_ASKED}`).then(found => {
    if (!Array.isArray(found?.entries)) return null;
    return {
      entries: found.entries.filter(entry => entry.event !== 'live_opened' && entry.event !== 'live_closed').slice(0, DONE_SHOWN),
      looked: found.entries.length,
      missing: found.missing,
    };
  }).catch(() => null);  // includes an unreadable answer, before waiting for the history alongside it
}

// What was done to it, asked again: drawn in place of the column's own, the history and its graphs left as they are.
function showDone(shown, done) {
  const box = $('#focus-history');
  if (box.hidden || box.dataset.id !== shown.id) return;
  historyShown = { ...shown, done };
  const section = doneSection(shown.id, done);
  const before = box.querySelector('.history-done');
  if (before) before.replaceWith(section);
  else box.append(section);
}

function doneSection(id, done) {
  const list = h('ol', { class: 'done-list' });
  if (!done.entries.length) {
    list.append(h('li', { class: 'muted' }, done.looked ? `Nothing but live views in its last ${done.looked} entries` : 'Nothing done to it in the activity log yet'));
  }
  for (const entry of done.entries) {
    // An action by its own name ("Reboot KVM", a saved one's), with the keys it pressed; anything else as the log's page says it.
    const action = entry.name || ACTION_NAMES[entry.action] || entry.action;
    const what = entry.event === 'action' ? [action, entry.keys && keysLabel(entry.keys)].filter(Boolean).join(' ')
      : entry.event === 'action_failed' ? `${action} failed`
        : entry.event === 'alert' ? `Alert: ${alertWords(entry)}`
          : eventLabel(entry);
    list.append(h('li', { title: new Date(entry.time * 1000).toLocaleString() },
      h('span', { class: 'done-when', dataset: { time: entry.time } }, ago(Math.max(0, Date.now() / 1000 - entry.time))), ' ', h('b', {}, entry.user || 'qKVM'), ` ${what}`,
      entry.picture && ' ', pictureLink(entry)));
  }
  if (done.missing) {  // (of the whole log, so perhaps of this machine: whoever looks here is not to take it for all there is)
    const { count } = done.missing;
    const said = notYet(done.missing) ? `${count} ${count === 1 ? 'entry' : 'entries'} of the log not written yet` : `${count} ${count === 1 ? 'entry' : 'entries'} missing from the log`;
    list.append(h('li', { class: 'muted', 'data-short': true, title: logShort(done.missing) }, said));
  }
  const all = h('button', { type: 'button', class: 'link', onclick: () => { activityFor = id; settingsDialog('activity'); } }, 'All of it');
  return h('section', { class: 'history-done', 'aria-label': 'Done to this machine' }, h('p', { class: 'done-head' }, h('b', {}, 'Done to it'), all), list);
}

// "6 d 3 h", "2 h 10 min", "45 min", "30 s": how long something lasted.
function spanText(seconds) {
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  if (days) return hours ? `${days} d ${hours} h` : `${days} d`;
  const minutes = Math.round((seconds % 3600) / 60);
  return minutes ? `${hours} h ${minutes} min` : `${hours} h`;
}

function renderHistory(shown) {
  const box = $('#focus-history');
  if (box.hidden || box.dataset.id !== shown.id) return;
  historyShown = shown;
  const { summary, samples, done, problem } = shown;
  const line = h('p', { class: 'history-line' });
  if (problem) {
    line.classList.add('muted');
    line.append(`The history could not be read: ${problem}`);
    box.replaceChildren(line);
    if (done) box.append(doneSection(shown.id, done));
    return;
  }
  // When it was last seen: what the tile knows right now, or else what the history kept (after a restart the
  // tile knows nothing yet of a machine that is away, and the history does).
  const status = tiles.get(shown.id)?.status;
  const seenAgo = status?.last_seen_ago != null ? status.last_seen_ago : summary.last_seen != null ? Date.now() / 1000 - summary.last_seen : null;
  line.append(h('span', {}, h('b', {}, 'Last seen'), ` ${seenAgo == null ? 'never' : ago(seenAgo)}`));
  if (summary.share == null) {
    line.append(h('span', { class: 'muted' }, 'Nothing seen of it this week yet'));
  } else if (summary.watched < 1) {
    line.append(h('span', {}, h('b', {}, 'Online'), ' since just now'));
  } else {
    // "99.2 %", and 100 only where it is the whole of it: a machine that was down a minute in a week is not at 100.
    const percent = summary.share >= 1 ? '100' : summary.share > 0.9995 ? '99.9' : (summary.share * 100).toFixed(1).replace(/\.0$/, '');
    const whole = summary.watched >= (summary.until - summary.since) * 0.9;
    line.append(h('span', {}, h('b', {}, 'Online'), ` ${percent} %${whole ? ' this week' : ` of the ${spanText(summary.watched)} it was watched this week`}`));
  }
  box.replaceChildren(line);
  const graphs = historyGraphs(samples);
  if (graphs.length) box.append(h('div', { class: 'history-graphs' }, graphs));
  if (done) box.append(doneSection(shown.id, done));
  if (graphs.length) redrawHistory();  // (drawn once they have a size: in the page)
}

// One graph per kind of reading (temperatures, fans, power) over the last day, as a figure with its caption.
function historyGraphs(samples) {
  if (!samples || !samples.series?.length) return [];
  const { since, until } = samples;
  const kinds = new Map();  // unit -> [{ sensor, points: [[t, value], ...] }, ...]
  for (const series of samples.series) {
    if (!HISTORY_KINDS[series.unit] || !series.points.length) continue;
    (kinds.get(series.unit) || kinds.set(series.unit, []).get(series.unit)).push({ sensor: series.sensor, points: series.points.map(p => [p[0], p[1]]) });
  }
  const figures = [];
  for (const [unit, sensors] of kinds) {
    const [name, shown] = HISTORY_KINDS[unit];
    // The lines that matter most: the highest readings. The rest of a controller's forty sensors would be a tangle.
    const lines = sensors.map(({ sensor, points }) => ({ sensor, points, top: Math.max(...points.map(p => p[1])) }))
      .sort((a, b) => b.top - a.top).slice(0, HISTORY_LINES);
    const values = lines.flatMap(l => l.points.map(p => p[1]));
    let low = Math.min(...values);
    let high = Math.max(...values);
    const range = `${Math.round(low)} to ${Math.round(high)} ${shown}`;
    if (high - low < 1) {  // a reading that held still all day is a line through the middle, not along the floor
      low -= 0.5;
      high += 0.5;
    }
    // "8 of 23": the lines drawn, of the readings of this kind; "and more" where the route's page was cut.
    const counted = lines.length < sensors.length || samples.more ? ` · ${lines.length} of ${sensors.length}${samples.more ? ' and more' : ''}` : '';
    const canvas = h('canvas', { role: 'img', 'aria-label': `${name} over the last day: ${range}` });
    const figure = h('figure', { class: 'history-graph', dataset: { unit } },
      h('figcaption', {}, h('span', {}, `${name} · last 24 h${counted}`), h('span', {}, range)),
      canvas);
    figure.draw = () => drawHistory(canvas, lines, { low, high, since, until });
    figures.push(figure);
  }
  return figures;
}

// A few lines on a canvas, one screen pixel per canvas pixel, as the tiles are drawn. Nothing is drawn across a
// gap: where the wall was not looking, the line stops and starts again.
function drawHistory(canvas, lines, { low, high, since, until }) {
  const ratio = window.devicePixelRatio || 1;
  const box = canvas.getBoundingClientRect();
  const w = Math.max(1, Math.round(box.width * ratio));
  const hgt = Math.max(1, Math.round(box.height * ratio));
  if (canvas.width !== w || canvas.height !== hgt) {
    canvas.width = w;
    canvas.height = hgt;
  }
  const context = canvas.getContext('2d');
  context.clearRect(0, 0, w, hgt);
  const styles = getComputedStyle(document.documentElement);
  const accent = styles.getPropertyValue('--accent-text').trim() || '#60a5fa';
  const faint = styles.getPropertyValue('--line').trim() || 'rgba(128,128,128,.2)';
  const pad = Math.round(3 * ratio);
  const span = Math.max(1e-9, high - low);
  const x = t => Math.round(((t - since) / (until - since)) * (w - 1));
  const y = v => Math.round(pad + (1 - (v - low) / span) * (hgt - 1 - 2 * pad));
  context.lineWidth = Math.max(1, Math.round(ratio));
  context.strokeStyle = faint;
  context.beginPath();
  context.moveTo(0, hgt - 0.5);
  context.lineTo(w, hgt - 0.5);
  context.stroke();
  context.strokeStyle = accent;
  context.lineJoin = 'round';
  context.lineCap = 'round';  // (a sensor with one sample so far is a dot, not nothing)
  lines.forEach((line, at) => {
    context.globalAlpha = at === 0 ? 1 : 0.45;
    context.beginPath();
    let last = null;
    for (const [t, value] of line.points) {
      if (last == null || t - last > HISTORY_SPAN * 1.5) {
        // The first point, or one after a gap (nobody looked): a new stretch. A point on its own is a dot
        // (a line of no length, with round ends), not nothing: a machine added an hour ago has one.
        context.moveTo(x(t), y(value));
        context.lineTo(x(t), y(value));
      } else {
        context.lineTo(x(t), y(value));
      }
      last = t;
    }
    context.stroke();
  });
  context.globalAlpha = 1;
}

function redrawHistory() {
  const box = $('#focus-history');
  if (box.hidden) return;
  for (const figure of box.querySelectorAll('figure.history-graph')) figure.draw?.();
}

// --- wall lifecycle -----------------------------------------------------------------------------------

// Tiles scrolled out of view (or filtered away) stop asking their KVM for frames.
const seen = new IntersectionObserver(entries => {
  for (const entry of entries) {
    const tile = tiles.get(entry.target.dataset.id);
    if (!tile) continue;
    tile.visible = entry.isIntersecting;
    if (tile.visible && tile.redraw) {  // it changed size while out of sight
      tile.redraw = false;
      tile.feed.paint().catch(() => {});
    }
  }
});

function dropTile(tile) {
  tile.feed.stop();
  seen.unobserve(tile.el);
  pixelWatcher.unobserve(tile.screen);
  tile.el.remove();
  tiles.delete(tile.device.id);
  selected.delete(tile.device.id);
}

function stopWall() {
  wallRun += 1;
  // Whoever was setting the order of the tiles is not any more. Left as it was, the bar for it and the top
  // bar it had switched off were still so on the wall that the next sign-in drew.
  if (arranging) arranging(false);
  closeFocus(true);
  selecting = false;
  selected.clear();
  $('#bulkbar').hidden = true;
  for (const tile of [...tiles.values()]) dropTile(tile);
  $('#wall').replaceChildren();
}

function emptyWall() {
  return h('div', { class: 'empty' },
    h('span', { class: 'empty-icon' }, icon('grid')),
    h('h2', {}, 'Your wall is empty'),
    h('p', {}, can('admin') ? 'Add your KVMs to see their screens here.' : 'No KVMs have been shared with your account yet.'),
    h('button', { type: 'button', class: 'primary admin-only', onclick: addDevicesDialog }, icon('plus'), 'Add KVMs'));
}

// The order the tiles are shown in: as the server lists them (the order they were added in), or one chosen
// here. It is this browser's choice, like the number of columns: a wall screen may want what needs attention
// first, the desk next to it the same machines by name.
let order = prefs.get('order', '');
let asAdded = [];  // the devices as the server listed them last
const byName = (a, b) => a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: 'base' });
const ATTENTION_FIRST = { attention: 0, no_signal: 1, online: 2 };

function inOrder(devices) {
  const rank = device => ATTENTION_FIRST[GROUPS[tiles.get(device.id)?.state]] ?? 3;  // not known yet: after what is
  const compare = {
    name: byName,
    // Machines without a group come after the groups.
    group: (a, b) => (!a.group - !b.group) || byName({ name: a.group }, { name: b.group }) || byName(a, b),
    state: (a, b) => rank(a) - rank(b) || byName(a, b),
  }[order];
  return compare ? [...devices].sort(compare) : devices;
}

// The wall's own order, set by hand: every tile says its place, and is dragged, stepped or numbered to another.
// What comes of it is saved on the server and is everybody's: this is where the screen in the hall gets its
// order from. (Sorting by name or by what needs attention stays each browser's own choice, in the View menu.)
let arranging = null;  // while it is being done: how to leave it

function arrangeTiles() {
  if (arranging || !tiles.size) return;
  if (focus || focusOpening) closeFocus(true);
  setSelecting(false);
  // All of them, in the wall's own order: nobody arranges what is hidden by a search, or sorted some other way.
  const was = { order, filter, query, group };
  order = '';
  filter = 'all';
  query = $('#search').value = '';
  group = '';
  buildTiles(asAdded);
  const wall = $('#wall');
  const shell = $('#shell');
  const placed = () => [...wall.querySelectorAll(':scope > .tile')];
  const number = () => placed().forEach((el, at) => { $('.arrange input', el).value = at + 1; });
  const put = (el, at) => {
    const others = placed().filter(other => other !== el);
    // (Counted where the tile is moved, which with a movement on screen is a moment later: counted right
    // away, every tile kept the number of the place it had been in.)
    glide(() => {
      wall.insertBefore(el, others[Math.max(0, Math.min(at, others.length))] || $('#no-match'));
      number();
    }, namedTiles());
  };
  let dragged = null;
  const marked = () => { for (const el of wall.querySelectorAll('.drop-before, .drop-after')) el.classList.remove('drop-before', 'drop-after'); };
  const cleanups = [];
  for (const tile of tiles.values()) {
    const el = tile.el;
    const at = h('input', { type: 'number', min: 1, max: tiles.size, inputMode: 'numeric', 'aria-label': `Place of ${tile.device.name}` });
    const step = by => h('button', {
      type: 'button', title: by < 0 ? 'One place earlier' : 'One place later', 'aria-label': `${tile.device.name}: ${by < 0 ? 'one place earlier' : 'one place later'}`,
      onclick: () => put(el, placed().indexOf(el) + by),
    }, icon(by < 0 ? 'chevronLeft' : 'chevronRight'));
    at.addEventListener('change', () => put(el, (Number(at.value) || 1) - 1));
    at.addEventListener('focus', () => at.select());
    const layer = h('div', { class: 'arrange' }, h('div', { class: 'where' }, step(-1), at, step(1)), h('span', {}, tile.device.name));
    el.append(layer);
    el.draggable = true;
    const on = (name, handler) => { el.addEventListener(name, handler); cleanups.push(() => el.removeEventListener(name, handler)); };
    on('dragstart', event => {
      dragged = el;
      el.classList.add('dragging');
      event.dataTransfer.effectAllowed = 'move';
      event.dataTransfer.setData('text/plain', tile.device.id);
    });
    on('dragover', event => {
      if (!dragged || dragged === el) return;
      event.preventDefault();
      const box = el.getBoundingClientRect();
      marked();
      el.classList.add(event.clientX < box.left + box.width / 2 ? 'drop-before' : 'drop-after');
    });
    on('drop', event => {
      if (!dragged || dragged === el) return;
      event.preventDefault();
      const after = el.classList.contains('drop-after');
      marked();
      put(dragged, placed().filter(other => other !== dragged).indexOf(el) + (after ? 1 : 0));
    });
    on('dragend', () => { el.classList.remove('dragging'); marked(); dragged = null; });
    cleanups.push(() => { layer.remove(); el.draggable = false; });
  }
  number();
  shell.classList.add('arranging');
  $('.top').inert = true;
  // `rebuild`: false where the wall itself is going (signed out, a session that ended): nothing is drawn again.
  let left = false;
  const leave = (saved, rebuild = true) => {
    if (left) return;  // once: an order still being saved when the wall went has nothing to leave when it is answered
    left = true;
    for (const cleanup of cleanups) cleanup();
    shell.classList.remove('arranging');
    $('.top').inert = false;
    bar.remove();
    arranging = null;
    ({ filter, query, group } = was);
    order = saved ? '' : was.order;  // an order that was just made is the one to look at
    if (saved) $('#order').value = '';
    $('#search').value = query;
    if (!saved && rebuild) buildTiles(asAdded);
  };
  const save = h('button', { type: 'button', class: 'primary' }, 'Save this order');
  save.addEventListener('click', () => busy(save, async () => {
    try {
      await api('PUT', 'api/v1/wall/order', { ids: placed().map(el => el.dataset.id) });
    } catch (ex) {
      toast(ex.message, 'error');
      return;
    }
    // (Answered after the wall it was done on went, a session that ended meanwhile: saved it is, and what is
    // on the page by now, another arranging perhaps, is not this one's to end.)
    if (left) return;
    leave(true);
    prefs.set('order', '');
    toast('The order is saved, for everybody who looks at this wall', 'ok');
    reloadWall();
  }));
  const bar = h('div', { class: 'bulkbar', role: 'toolbar', 'aria-label': 'Arrange the tiles' },
    h('strong', {}, 'Arrange'), h('span', { class: 'muted' }, 'Drag a tile to its place, or type the place it is to have.'),
    h('button', { type: 'button', onclick: () => leave(false) }, 'Cancel'), save);
  shell.append(bar);
  arranging = (rebuild = true) => leave(false, rebuild);
}

// Put the tiles in the chosen order again, if they are not: a state changed, or another order was chosen.
function reorder() {
  if (arranging) return;  // not under the hands of whoever is setting the order
  const wanted = inOrder(asAdded).map(device => device.id);
  if (wanted.length !== tiles.size || wanted.some((id, at) => id !== [...tiles.keys()][at])) glide(() => buildTiles(asAdded), namedTiles());
}

function buildTiles(devices) {
  asAdded = devices;
  devices = inOrder(devices);
  const wall = $('#wall');
  const wanted = new Set(devices.map(device => device.id));
  if ((focus && !wanted.has(focus.id)) || (focusOpening && !wanted.has(focusOpening))) closeFocus(true);
  for (const tile of [...tiles.values()]) {
    if (!wanted.has(tile.device.id)) dropTile(tile);
  }
  for (const extra of wall.querySelectorAll('.empty')) extra.remove();
  if (!devices.length) wall.append(emptyWall());

  let fresh = 0;
  let place = wall.firstElementChild;  // where the next tile belongs; what is left in the wall by now is tiles only
  for (const device of devices) {
    let tile = tiles.get(device.id);
    // A tile whose details changed is rebuilt; one that didn't keeps its picture and keeps running.
    if (tile && JSON.stringify(tile.device) !== JSON.stringify(device)) {
      const old = tile;
      const ticked = selected.has(device.id);
      if (place === old.el) place = place.nextElementSibling;
      dropTile(old);
      tile = makeTile(device, 0);
      // (What the machine said of itself only where it is still at that machine: pointed at another, it waits for that one's
      // word, and offers no keys until then. The outside review 6.2 third re-check, H2.)
      const same = old.device.target === device.target;
      Object.assign(tile, { status: same ? old.status : undefined, rebootUntil: old.rebootUntil, wentDown: old.wentDown });
      if (ticked) selected.add(device.id);  // renamed by somebody else, it is still one of the machines picked here
    } else if (!tile) {
      tile = makeTile(device, fresh++);
    }
    tiles.set(device.id, tile);
    // A tile that is where it belongs is left alone: moved, it would fade in again and lose the keyboard's
    // focus, on every tile of the wall, each time anybody saves anything.
    if (tile.el === place) place = place.nextElementSibling;
    else wall.insertBefore(tile.el, place);
    seen.observe(tile.el);
    render(tile);
    tile.feed.start();
  }
  if (devices.length) {
    wall.append(h('div', { class: 'empty', id: 'no-match', hidden: true },
      h('span', { class: 'empty-icon' }, icon('search')),
      h('h2', {}, 'No KVMs match'),
      h('button', {
        type: 'button',
        onclick: () => { filter = 'all'; query = ''; $('#search').value = ''; renderFilters(); setGroup(''); },
      }, 'Show all')));
  }
  // Keep the map in the wall's order: Previous / Next in the enlarged view walk it.
  const ordered = devices.map(device => [device.id, tiles.get(device.id)]);
  tiles.clear();
  for (const [id, tile] of ordered) tiles.set(id, tile);
  // A menu, an editor or a question opened for a machine that its tile is no longer at (an edit put another there, or the
  // tile went): closed, so that nothing in it names one machine and sends to another (watchPicks; the outside review 6.2, H1).
  for (const [dialog, picks] of watched) {
    if (picks.some(pick => tiles.get(pick.id)?.device.target !== pick.target)) dialog.close();
  }
  renderFilters();
  renderSelection();
  renderGroups();
  applyFilter(false);  // new tiles bring their own entrance
  if (location.hash === '#display' && !displayMode) setDisplay(true);
  // An alert's link: the wall, opened at the tile it is about. Once; the address is tidied so that a reload stays on the wall.
  const asked = /^#tile=([A-Za-z0-9_-]{1,40})$/.exec(location.hash);
  if (asked) {
    history.replaceState(null, '', location.pathname + location.search);
    if (tiles.has(asked[1])) openFocus(asked[1]);
  }
}

async function reloadWall() {
  if (arranging) return;  // not under the hands of whoever is setting the order: it is fetched again when they are done
  const run = wallRun;  // (an answer for a wall that has gone since, a session that ended, draws nothing over the one on show)
  try {
    const info = await api('GET', 'api/v1/wall');
    if (run !== wallRun || arranging) return;
    wallLive = info.live === LIVE_FORM;
    buildTiles(info.devices);
  } catch (ex) {
    if (ex.code !== 'unauthorized') toast(ex.message, 'error');
  }
}

function setBanner(text) {
  const banner = $('#banner');
  if (!text) {
    banner.hidden = true;
  } else if (banner.hidden || banner.textContent !== text) {
    banner.replaceChildren(h('span', { class: 'spinner' }), text);
    banner.hidden = false;
  }
}

let polls = 0;

// How each machine is, as the wall said it: `asked`, each tile's machine as the request went out (askedOf). A tile takes only the
// status of the machine it is still at: one asked before an edit pointed it at another is not that one's (its ports, what it can
// do, its input lit; the outside review 6.2 third re-check, H2). A menu, an editor or a question taken without an input lit is closed once
// its machine is found to have several (learnedSeveral: it would send keys that name none; the same re-check, H1).
// And each status says the machine it was found at (`target`): one of another machine than the tile's, as this page has the wall,
// is not taken, and the wall is fetched again. (By the tile's id alone, a page with the wall as it was before an edit took the
// other machine's ports under the old one's name: the outside review 6.2's narrow look, HIGH 6.)
const askedOf = () => new Map([...tiles].map(([id, tile]) => [id, tile.device.target]));
let refetching = null;  // the wall being fetched again for a status or a picture of another machine
function refetchWall() {
  if (!refetching) refetching = reloadWall().finally(() => { refetching = null; });
}
function applyStatuses(all, asked) {
  let elsewhere = false;
  for (const [id, status] of Object.entries(all)) {
    const tile = tiles.get(id);
    if (!tile || asked.get(id) !== tile.device.target) continue;
    if (status.target !== tile.device.target) { elsewhere = true; continue; }
    tile.status = status;
    render(tile);
  }
  for (const [dialog, picks] of watched) {
    if (picks.some(learnedSeveral)) dialog.close();
  }
  settleCodeBoxes();
  if (elsewhere) refetchWall();
}

async function lookNow() {
  const asked = askedOf();
  applyStatuses(await api('GET', 'api/v1/status'), asked);
}

// What was just done to a server (its power button, its locator light) shows on the tile once its
// controller has got round to it and been asked again: five seconds, on a real one. So the wall looks
// again at these moments after, instead of at its usual pace. However many machines it was done to,
// that is one round of looks.
const LOOKS_AFTER = [900, 2200, 3300, 3600];  // ms from one to the next: about 1, 3, 6 and 10 s after
let looksLeft = 0;
async function lookAgainSoon() {
  const underWay = looksLeft > 0;
  looksLeft = LOOKS_AFTER.length;
  if (underWay) return;
  const run = wallRun;
  while (looksLeft > 0 && run === wallRun) {
    await sleep(LOOKS_AFTER[LOOKS_AFTER.length - looksLeft]);
    looksLeft -= 1;
    try {
      const asked = askedOf();
      const all = await api('GET', 'api/v1/status');
      if (run !== wallRun) break;
      applyStatuses(all, asked);
      renderFocus();
    } catch {
      break;  // the regular look says what is wrong with the wall
    }
  }
  looksLeft = 0;
}

async function pollStatus(run) {
  while (run === wallRun) {
    if (!document.hidden) {
      try {
        const asked = askedOf();
        const all = await api('GET', 'api/v1/status');
        if (run !== wallRun) return;
        wallDown = false;
        applyStatuses(all, asked);
        // Somebody added or removed a KVM in another browser: this wall follows.
        const ids = Object.keys(all);
        if (ids.length !== tiles.size || ids.some(id => !tiles.has(id))) await reloadWall();
        if (++polls % 15 === 0) {  // about once a minute: has an admin changed what this account may do?
          const account = (await api('GET', 'api/v1/session')).user;
          if (run !== wallRun) return;
          if (account && me && (account.role !== me.role || account.name !== me.name)) {
            setMe(account);
            await reloadWall();
          }
        }
      } catch {
        if (run !== wallRun) return;
        wallDown = true;
      }
      setBanner(wallDown ? 'Lost contact with qKVM. Trying again...' : null);
      renderFocus();
    }
    await sleep(4000);
  }
}

let rateReady = false;
function setupRate(defaultSeconds) {
  if (rateReady) return;
  rateReady = true;
  const select = $('#rate');
  const fallback = String(Math.round(defaultSeconds * 1000));
  const seconds = [...new Set([0.5, 1, 2, 5, 10, defaultSeconds])].sort((a, b) => a - b);
  for (const s of seconds) select.add(new Option(`${s} s`, String(Math.round(s * 1000))));
  select.add(new Option('Paused', '0'));
  // "Paused" is for now. Remembered, the wall would open days later with every tile waiting for a picture
  // that is never asked for, and nothing to say why.
  const wanted = prefs.get('rate', fallback);
  select.value = wanted !== '0' && [...select.options].some(option => option.value === wanted) ? wanted : fallback;
  period = Number(select.value);
  select.addEventListener('change', () => {
    period = Number(select.value);
    if (period) prefs.set('rate', select.value);
  });
}

async function startWall() {
  if (me?.must_enroll) {
    mustEnroll();
    return;
  }
  if (!me?.token && keptHandoff()) {  // a program waits for a word of whoever has signed in here: first that
    showHandoff();
    return;
  }
  stopWall();
  toSignIn = false;
  const run = wallRun;
  $('#auth').hidden = true;
  $('#auth-card').replaceChildren();  // with it go the password and code that were typed there
  $('#shell').hidden = false;
  setBanner(null);
  applyTheme();
  let info;
  try {
    info = await api('GET', 'api/v1/wall');
  } catch (ex) {
    if (ex.code !== 'unauthorized') {
      $('#wall').replaceChildren(h('div', { class: 'empty' },
        h('span', { class: 'empty-icon' }, icon('alert')),
        h('h2', {}, 'The wall could not be loaded'),
        h('p', {}, ex.message),
        h('button', { type: 'button', class: 'primary', onclick: startWall }, 'Try again')));
    }
    return;
  }
  if (run !== wallRun) return;
  setupRate(info.interval);
  wallLive = info.live === LIVE_FORM;
  buildTiles(info.devices);
  loadSavedActions();
  refreshUpdateBadge();
  if (can('admin') && !hasRecovery && prefs.get('recovery-hint', '') !== 'shown') {
    // Said once per browser: a copy set up before recovery keys existed has none.
    prefs.set('recovery-hint', 'shown');
    toast('There is no recovery key yet. Create one under Settings > Security, so a forgotten password can be replaced.', 'info');
  }
  pollStatus(run);
}

let reopening = false;  // a display link is being handed in again
// On the way back to the sign-in page, which asks the wall about its identity provider before it is shown: marked at
// once, so that the other questions answered "signed out" at that moment do not each go the way again. (They did, and
// the last answer came after the person had signed in anew: the sign-in page over the new wall. Cleared where the
// sign-in page is shown or the wall starts.)
let toSignIn = false;

function sessionExpired() {
  if (!$('#auth').hidden || reopening || toSignIn) return;  // already back at the sign-in page, or on the way back in
  if (prefs.get('display-key', '')) {
    // A screen on the wall: nobody is standing there with a keyboard. Its link is what it comes back in with.
    reopening = true;
    openDisplay().then(opened => {
      reopening = false;
      if (opened) startWall();
      else sessionExpired();
    });
    reloadIfOutdated();
    return;
  }
  if (ssoOn) {
    // The identity proxy has them signed in still, most likely: asked, qKVM signs them in again by that.
    reopening = true;
    api('GET', 'api/v1/session').then(session => {
      reopening = false;
      if (session.authenticated) {
        if (me && session.user.id !== me.id) {
          // The proxy names somebody else now. What the one before had open (the accounts, the activity
          // log) is not left on the screen for them: the page is fetched anew, as that account.
          location.reload();
          return;
        }
        setMe(session.user);
        startWall();
      } else {
        ssoOn = false;  // not this time: the sign-in page, like anybody
        sessionExpired();
        ssoOn = Boolean(session.sso?.on);
      }
    }).catch(() => { reopening = false; });
    reloadIfOutdated();
    return;
  }
  toSignIn = true;
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  // The wall goes at once: its tiles, their pictures and the large view's last frame stayed on show, and took clicks, while the
  // question below was out (the second fresh review of the HA round, L1). The run is taken after that, so that the answer to the
  // question still shows the sign-in page.
  stopWall();
  $('#shell').hidden = true;
  const run = wallRun;
  // (With the identity provider's button where it is set up: asked now, as a page signed in since it was loaded never asked.
  // Answered after a newer sign-in started the wall again, or after another page of the sign-in was shown: left at that.
  // Every dialog is closed again right before the sign-in page comes: one opened while the question was out, whose own
  // questions were answered "signed out", stayed over it. The fresh review of the HA round, M2.)
  // (The provider's button as last known is not offered meanwhile: the plain page, until the answer says otherwise.)
  providerOffer = { on: false, name: '' };
  const asked = askProviderOffer();
  Promise.race([asked, sleep(OFFER_PATIENCE)]).then(() => {
    if (run !== wallRun) return;
    for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
    showLogin('Your session ended. Sign in again to continue.');
    asked.then(lateOffer);
  });
  reloadIfOutdated();  // sessions end when the program restarts, which is also when it may have become a newer one
}

// A display link (...#display&key=...) opened in this browser: the key is kept here and taken out of the address,
// where it would be on show for whoever walks past the screen.
function takeDisplayKey() {
  const given = /[#&]key=(qkvm_[A-Za-z0-9_-]{20,80})/.exec(location.hash);
  if (!given) return '';
  history.replaceState(null, '', `${location.pathname}${location.search}#display`);
  return given[1];
}

// The key of a display link is kept no longer than the link is valid by the WALL's clock: until the wall refuses it, and,
// while this page runs, no longer than the seconds the wall said the link had left when the key was handed in
// (`expires_in`), counted on the page's own steady clock from then. Never by this screen's time of day: a small computer
// without a clock chip comes back from a power cut with a time far off, and forgot a key that was still good.
let displayKeyTimer = 0;

function forgetDisplayKey() {
  clearTimeout(displayKeyTimer);
  prefs.set('display-key', '');
}

function keepDisplayKeyFor(seconds) {
  clearTimeout(displayKeyTimer);
  if (typeof seconds !== 'number') return;  // a link until it is taken back
  const until = performance.now() + seconds * 1000;
  const wait = () => {
    const left = until - performance.now();
    if (left <= 0) {
      forgetDisplayKey();
      return;
    }
    displayKeyTimer = setTimeout(wait, Math.min(left, 2 ** 30));  // (a timer waits less than 25 days at the most)
  };
  wait();
}

// Hand the kept display link in for a session. False: there is none, or it is not valid any more.
async function openDisplay() {
  for (;;) {
    const key = prefs.get('display-key', '');
    if (!key) return false;
    try {
      const opened = await api('POST', 'api/v1/display', { key });
      keepDisplayKeyFor(opened.expires_in);
      setMe(opened.user);
      return true;
    } catch (ex) {
      // Forgotten only where the wall itself refuses it (taken back, run out, or no key at all): a person has to sign in, or
      // bring a new link. Any other answer (a reverse proxy's 502 or 503 while the wall behind it restarts, no answer at all)
      // is no refusal of the wall's: this screen keeps its link, says that it waits, and asks again.
      if (ex.code === 'bad_key' || ex.code === 'invalid') {
        forgetDisplayKey();
        return false;
      }
      waitingForTheWall(ex.message);
      await sleep(5000);
    }
  }
}

// Said on a screen on the wall while its link is handed in again and the wall does not let it in yet: over the wall it
// shows, or in place of the sign-in where it shows none yet. Asked again five seconds at a time, it said nothing, for as
// long as a proxy answered for a wall that was gone (pulled back into 0.2.1). The wall, once there, takes its place.
function waitingForTheWall(why) {
  const text = `Waiting for the wall to let this screen in (${why}). It keeps its link and asks again every 5 seconds.`;
  if (!$('#shell').hidden) {
    setBanner(text);
    return;
  }
  showAuth('plain', h('h2', {}, 'Waiting for the wall'), h('p', { class: 'muted' }, text));
}

// A page belongs to one version of the program. Where an update was installed from another browser, or the
// program restarted as a newer one, a page that stayed open is the old page: its script asks for what the
// new program may no longer answer. It fetches itself again, once.
async function reloadIfOutdated() {
  const version = $('meta[name="qkvm-version"]')?.content || '';
  if (!version || version.includes('{{')) return;
  // The version, and the mark of the page's own files: the same version with other files is another page.
  const mine = `${version} ${$('meta[name="qkvm-page"]')?.content || ''}`;
  let theirs;
  try {
    const said = await (await fetch('healthz', { cache: 'no-store', signal: AbortSignal.timeout(5000) })).json();
    theirs = said.version && `${said.version} ${said.page || ''}`;
  } catch {
    return;  // not answering: there is nothing to compare with yet
  }
  if (!theirs || theirs === mine) return;
  try {
    // Once per version. If the page that comes back is still the old one, something in between keeps it,
    // and fetching it again and again would only keep the sign-in form from ever staying put.
    if (sessionStorage.getItem('qkvm.fetched-again-for') === theirs) return;
    sessionStorage.setItem('qkvm.fetched-again-for', theirs);
  } catch {
    return;  // nowhere to note that it was tried
  }
  location.reload();
}

async function signOut() {
  const sure = await confirmBox({
    title: 'Sign out?',
    message: 'qKVM keeps running. You need your password to get back in.',
    action: 'Sign out',
    danger: false,
  });
  if (!sure) return;
  try {
    await api('POST', 'api/v1/logout', { scope: 'this' });
  } catch (ex) {
    toast(ex.message, 'error');
    if (ex.code !== 'not_saved') return;
    await sleep(8000);  // signed out all the same: time to read why a restart might undo it, then the page shows it
  }
  forgetDisplayKey();  // signed out by hand, a wall screen stays out
  location.reload();
}

function toggleFullscreen() {
  if (document.fullscreenElement) document.exitFullscreen();
  else document.documentElement.requestFullscreen?.().catch(() => {});
}

// Puts the icons on the buttons that live in index.html.
function decorate() {
  $('#add-device').prepend(icon('plus'));
  $('#update-badge').prepend(icon('download'));
  $('#select-toggle').prepend(icon('checkSquare'));
  $('#sign-out').prepend(icon('logOut'));
  $('#my-security').prepend(icon('shield'));
  $('#arrange').prepend(icon('grid'));
  $('#me-toggle').append(icon('users'));
  $('#view-toggle').prepend(icon('columns'));
  $('#view-toggle').append(icon('chevronDown', 'chevron'));
  $('#bulk-run').prepend(icon('zap'));
  $('#bulk-done').append(icon('x'));
  $('#open-settings').append(icon('sliders'));
  $('#fullscreen').append(icon('maximize', 'i-enter'), icon('minimize', 'i-exit'));
  themeButton($('#theme-toggle'));
  $('#display').prepend(icon('tv'));
  $('#group-pick').prepend(icon('grid'));
  $('#group-pick').append(icon('chevronDown', 'chevron'));
  $('#search-box').prepend(icon('search'));
  $('#order-pick').prepend(icon('list'));
  $('#order-pick').append(icon('chevronDown', 'chevron'));
  $('#cols-pick').prepend(icon('columns'));
  $('#cols-pick').append(icon('chevronDown', 'chevron'));
  $('#rate-pick').prepend(icon('clock'));
  $('#rate-pick').append(icon('chevronDown', 'chevron'));
  $('#focus-prev').append(icon('chevronLeft'));
  $('#focus-next').append(icon('chevronRight'));
  $('#focus-actions').prepend(icon('zap'));
  $('#focus-actions').setAttribute('aria-label', 'Actions');
  $('#focus-actions').title = 'Actions';
  $('#focus-keyboard-toggle').prepend(icon('keyboard'));
  // (Every button in the row of keys has its icon, as Keyboard has: those of the same keys under Actions where there are.)
  $('#focus-cad').prepend(icon('command'));
  $('#focus-win').prepend(icon('grid'));
  $('#focus-alt-tab').prepend(icon('repeat'));
  $('#focus-alt-f4').prepend(icon('x'));
  $('#focus-prtsc').prepend(icon('camera'));
  $('#focus-type').prepend(icon('type'));
  $('#focus-relative').prepend(icon('pointer'));
  $('#focus-health').prepend(icon('activity'));
  $('#focus-open').prepend(icon('external'));
  $('#focus-fullscreen').prepend(icon('maximize', 'i-enter'), icon('minimize', 'i-exit'));
  $('#focus-open').addEventListener('click', event => openSignedIn(event, focus && tiles.get(focus.id)));
  $('#focus-close').append(icon('x'));
  $('#focus-scale-pick').prepend(icon('zoomIn'));
  $('#focus-scale-pick').append(icon('chevronDown', 'chevron'));
}

// A small panel that drops from a button in the top bar: for what is set now and then, and need not stand in
// the bar all day. One at a time; a click anywhere else, Esc, or what was chosen in it, closes it.
const dropped = [];

function closeDrops(except) {
  for (const [button, panel] of dropped) {
    if (panel === except || panel.hidden) continue;
    panel.hidden = true;
    button.setAttribute('aria-expanded', 'false');
  }
}

function drop(button, panel) {
  dropped.push([button, panel]);
  button.addEventListener('click', () => {
    closeDrops(panel);
    panel.hidden = !panel.hidden;
    button.setAttribute('aria-expanded', String(!panel.hidden));
  });
  // A choice that leads somewhere (a dialog, display mode) leaves no menu hanging behind it.
  panel.addEventListener('click', event => { if (event.target.closest('.menu-row')) closeDrops(); });
}

document.addEventListener('pointerdown', event => {
  if (!event.target.closest?.('.drop')) closeDrops();
});
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  const open = dropped.find(([, panel]) => !panel.hidden);
  if (!open) return;
  closeDrops();
  open[0].focus();
});

async function boot() {
  applyTheme();
  decorate();
  makeScreenKeyboard();
  setupConsoleOverflow();
  // The page states which version of the program it belongs to. A server from before that
  // existed sends the page with the placeholder still in it: the files were updated, but the
  // old program is still running and does not know the newer page's requests.
  const pageVersion = $('meta[name="qkvm-version"]')?.content || '';
  $('#stale').hidden = !pageVersion.includes('{{');
  matchMedia('(prefers-color-scheme: light)').addEventListener('change', applyTheme);
  document.addEventListener('fullscreenchange', () => {
    document.documentElement.classList.toggle('is-fullscreen', Boolean(document.fullscreenElement));
  });

  const sorted = $('#order');
  sorted.value = order;
  if (sorted.value !== order) order = sorted.value = '';  // a choice saved by another version, that is not offered here
  sorted.addEventListener('change', () => {
    order = sorted.value;
    prefs.set('order', order);
    reorder();
  });
  const cols = $('#cols');
  const savedCols = prefs.get('cols', 'auto');
  cols.value = [...cols.options].some(option => option.value === savedCols) ? savedCols : 'auto';
  cols.addEventListener('change', () => { prefs.set('cols', cols.value); glide(layout, namedTiles()); });
  new ResizeObserver(layout).observe($('#wall'));

  const search = $('#search');
  search.addEventListener('input', () => { query = search.value; applyFilter(); });
  search.addEventListener('keydown', event => {
    if (event.key !== 'Escape') return;
    search.value = query = '';
    applyFilter();
    search.blur();
  });

  $('#add-device').addEventListener('click', addDevicesDialog);
  $('#select-toggle').addEventListener('click', () => setSelecting(!selecting));
  $('#bulk-all').addEventListener('click', selectShown);
  $('#bulk-none').addEventListener('click', () => { selected.clear(); renderSelection(); });
  $('#bulk-done').addEventListener('click', () => setSelecting(false));
  $('#bulk-run').addEventListener('click', () => actionsDialog([...selected]));
  $('#bulk-remove').addEventListener('click', () => removeSelected([...selected]));
  $('#sign-out').addEventListener('click', signOut);
  $('#my-security').addEventListener('click', () => settingsDialog('security'));
  $('#arrange').addEventListener('click', arrangeTiles);
  drop($('#view-toggle'), $('#view-panel'));
  drop($('#me-toggle'), $('#me-panel'));
  $('#about').addEventListener('click', () => settingsDialog('about'));
  $('#group').addEventListener('change', event => setGroup(event.target.value));
  $('#display').addEventListener('click', () => setDisplay(true));
  $('#display-exit').addEventListener('click', () => setDisplay(false));
  $('#display-rotate').addEventListener('change', event => {
    prefs.set('rotate', event.target.checked ? '1' : '0');
    syncRotation();
  });
  for (const sign of ['pointermove', 'pointerdown', 'keydown']) document.addEventListener(sign, wakeDisplayBar);
  $('#update-badge').addEventListener('click', () => settingsDialog('updates'));
  // The server looks for a new release shortly after it starts and then once a day; ask it now and then.
  setInterval(() => { if (!$('#shell').hidden && !document.hidden) refreshUpdateBadge(); }, 10 * 60 * 1000);
  setTimeout(refreshUpdateBadge, 45 * 1000);
  // The enlarged view repaints when its size changes, like the tiles do; a live line is told the new size.
  watchPixels($('#focus-screen'));
  $('#focus-screen').addEventListener('pixelsize', () => {
    if (!focus) return;
    drawFocusAgain();
    focus.live?.shape(liveNeed());
  });
  setupPanning();
  // A tab nobody sees is sent few pictures; a page that is left ends its line, letting go of what it held first.
  document.addEventListener('visibilitychange', () => focus?.live?.shape(liveNeed()));
  window.addEventListener('pagehide', () => focus?.live?.close());
  // Back from the browser's own cache of a page that was left: the line it had is gone, and a new one is opened.
  window.addEventListener('pageshow', event => {
    if (!event.persisted || !focus?.live) return;
    liveEnded('closed', 'The page was left and came back');
    startLive(focus.id);
  });
  // ...and so do the history's graphs under it (drawn pixel for pixel: they are drawn anew at every size).
  watchPixels($('#focus-history'));
  $('#focus-history').addEventListener('pixelsize', redrawHistory);
  $('#open-settings').addEventListener('click', () => settingsDialog());
  $('#fullscreen').addEventListener('click', toggleFullscreen);
  $('#focus-close').addEventListener('click', () => closeFocus());
  $('#focus-prev').addEventListener('click', () => stepFocus(-1));
  $('#focus-next').addEventListener('click', () => stepFocus(1));
  $('#focus-actions').addEventListener('click', () => focus && actionsDialog(focus.id));
  $('#focus-control').addEventListener('click', controlClicked);
  $('#focus').addEventListener('pointerdown', event => {
    for (const menu of document.querySelectorAll('.focus-popover[open]')) {
      if (!menu.contains(event.target)) menu.open = false;
    }
  });
  $('#focus').addEventListener('keydown', event => {
    const menu = event.target.closest('.focus-popover[open]');
    if (event.key !== 'Escape' || !menu) return;
    event.preventDefault();
    event.stopPropagation();
    menu.open = false;
    menu.querySelector('summary').focus();
  }, true);

  $('#focus-details').addEventListener('toggle', () => { if ($('#focus-details').open) redrawHistory(); });
  $('#focus-again').addEventListener('click', () => focus && startLive(focus.id));
  $('#focus-cad').addEventListener('click', () => withControl(async control => {
    if (await sentAsAnAction('Ctrl+Alt+Del', 'ControlLeft,AltLeft,Delete', who => `Ctrl+Alt+Del on ${who}?`)) return;
    const name = tiles.get(focus.id)?.device.name || 'this machine';
    if (await confirmBox({ title: 'Ctrl+Alt+Del', message: `Ctrl+Alt+Del on ${name}?`, action: 'Ctrl+Alt+Del', danger: false })) control.ctrlAltDel();
  }));
  $('#focus-win').addEventListener('click', () => withControl(control => control.tap([USAGES.MetaLeft])));
  $('#focus-alt-tab').addEventListener('click', () => withControl(control => control.tap([USAGES.AltLeft, USAGES.Tab])));
  $('#focus-alt-f4').addEventListener('click', () => withControl(async control => {
    if (await sentAsAnAction('Alt+F4', 'AltLeft,F4', who => `Alt+F4 on ${who}? It closes the window that is in front there.`, true)) return;
    const name = tiles.get(focus.id)?.device.name || 'this machine';
    if (await confirmBox({ title: 'Alt+F4', message: `Alt+F4 on ${name}? It closes the window that is in front there.`, action: 'Alt+F4' })) control.tap([USAGES.AltLeft, USAGES.F4]);
  }));
  $('#focus-prtsc').addEventListener('click', () => withControl(control => control.tap([USAGES.PrintScreen])));
  // The text goes the way the wall types text already (the action), never through the clipboard.
  $('#focus-type').addEventListener('click', () => withControl(() => { typeTextDialog(picksOf([focus.id])); }));
  $('#focus-relative').addEventListener('click', () => focus?.control?.setRelative(!focus.control.relative));
  $('#focus-fullscreen').addEventListener('click', toggleFullscreen);
  $('#focus-health').addEventListener('click', () => {
    if (!focus) return;
    focus.health = !focus.health;
    renderFocus();
  });
  document.addEventListener('keydown', event => {
    if ($('dialog[open]') || $('#shell').hidden) return;
    if (focus?.control?.on) return;  // every key is the machine's while keyboard and mouse are held
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (arranging) {
      // The wall's own keys rest while its order is being set. Esc leaves it, also from the box a place is typed in.
      if (event.key === 'Escape') arranging();
      return;
    }
    if (event.target.matches?.('select, input, textarea') || (event.target.closest?.('.focus-popover, .focus-control-panel, .screen-keyboard') && !event.target.closest?.('#focus-control'))) return;
    if (event.key === 'f' || event.key === 'F') {
      toggleFullscreen();
    } else if (event.key === '/' && !focus) {
      event.preventDefault();
      search.focus();
    } else if ((event.key === 's' || event.key === 'S') && !focus && can('operator')) {
      setSelecting(!selecting);
    } else if ((event.key === 'd' || event.key === 'D') && !focus) {
      setDisplay(!displayMode);
    } else if (event.key === 'Escape' && (focus || focusOpening)) {
      closeFocus();
    } else if (event.key === 'Escape' && !focus && selecting) {
      setSelecting(false);
    } else if (event.key === 'Escape' && !focus && displayMode) {
      setDisplay(false);

    } else if (focus && (event.key === 'c' || event.key === 'C') && !$('#focus-control').hidden) {
      controlClicked();
    } else if (focus && event.key === 'ArrowLeft') {
      stepFocus(-1);
    } else if (focus && event.key === 'ArrowRight') {
      stepFocus(1);
    }
  });

  const clock = $('#clock');
  const tick = () => { clock.textContent = new Date().toLocaleTimeString(); };
  tick();
  setInterval(tick, 1000);

  // Before anything is waited for: a display link's key does not stay in the address for a moment longer than it takes to read it.
  const offered = takeDisplayKey();
  takeHandoff();
  // (Such an address opened in this very tab: as if the page were opened with it.)
  addEventListener('hashchange', () => { if (location.hash.startsWith('#handoff=')) location.reload(); });
  const providerRefused = takeProviderRefusal();  // (a sign-in through the identity provider that was refused: why, in a word)
  const refusedSaid = providerRefused && (PROVIDER_REFUSED[providerRefused] || PROVIDER_REFUSED_ELSE);
  let session;
  try {
    // (And the words the wall is drawn with, from the same server, before the first tile.)
    [session] = await Promise.all([api('GET', 'api/v1/session'), loadWords()]);
  } catch (ex) {
    showAuth('plain', h('p', { class: 'error' }, ex.message),
      h('div', { class: 'actions' }, h('button', { type: 'button', onclick: () => location.reload() }, 'Try again')));
    return;
  }
  minPassword = session.min_password;
  askName = session.ask_name;
  hasRecovery = session.recovery;
  ssoOn = Boolean(session.sso?.on);
  setMe(session.user);
  // Kept by a browser that nobody is signed in to: the screen it was made for. Where a person is signed in, it
  // is not: when their session ended, the browser would sign itself in again as the screen, for whoever sits down next.
  if (offered && !session.authenticated) prefs.set('display-key', offered);
  // A program waits for a person's word: a browser that is a screen on the wall, signed in or not, has none to give.
  const asked = keptHandoff();
  if (!session.initialized) showSetup(session);
  else if (session.authenticated && !(asked && me.token)) {
    startWall();
    if (refusedSaid) toast(refusedSaid, 'error');  // (signed in already, by a password: the provider's try is said all the same)
  } else if (!refusedSaid && !asked && await openDisplay()) startWall();
  else {
    // Signed in where the company signs in, and unknown here: said, so that nobody wonders which password is wanted.
    const stranger = session.sso?.name && !session.sso.known;
    await askProviderOffer();
    showLogin(stranger ? `You are signed in as ${session.sso.name}, and there is no qKVM account of that name. An admin can make one.` : asked ? HANDOFF_FIRST : undefined, refusedSaid);
  }
}

boot();
