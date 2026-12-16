/* ELNERA mini-app: fetch, decrypt and render a dashboard snapshot.
 * All snapshot data goes into the DOM via textContent only. The key is read from localStorage and never logged. */
(function () {
  'use strict';

  var BOOT = window.ELNERA_BOOT || { dash: 'marketing', theme: null };
  var DASH = BOOT.dash;
  var TG = (window.Telegram && window.Telegram.WebApp) || null;
  var TZ = 'Europe/Bratislava';
  var DATA_BASE = readDataBase();
  var REFRESH_MS = 30 * 1000;
  var WORKER_REFRESH_MS = 3 * 1000;
  var WORKER_TIMEOUT_MS = 4 * 1000;
  var WORKER_RETRY_MS = 60 * 1000;
  var BUILD_CHECK_MS = 60 * 1000;
  var BUILD_TIMEOUT_MS = 4 * 1000;
  var BUILD_RELOAD_MAX = 2;
  var BUILD_RELOAD_KEY = 'elnera.build.reloads';
  var BUILD_RE = /^[0-9a-f]{10}$/;
  var BUILD_META_RE = /<meta\s+name="build"\s+content="([0-9a-f]{10})"/;
  var lastBuildCheckAt = 0;
  var WORKER_RE = /^https:\/\/[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.workers\.dev$/;
  var KB_HOLD_MS = 350;
  var KB_PENDING_MS = 10 * 60 * 1000;
  var KB_ID_RE = /^[A-Za-z0-9_-]+$/;
  var KB_PAYLOAD_MAX = 60;
  var BOT_RE = /^[A-Za-z][A-Za-z0-9_]{4,31}$/;
  var STALE_MS = 10 * 60 * 1000;
  var KEY_RE = /^[A-Za-z0-9_-]{43}$/;
  var HEX_RE = /^#[0-9a-fA-F]{6}$/;
  var RING_R = 40;
  var RING_C = 2 * Math.PI * RING_R;
  var KIND_LABEL = { work: 'работает', wait: 'ждёт тебя', idle: 'свободен', stale: 'нет обновлений', none: 'нет данных' };
  var KINDS = Object.keys(KIND_LABEL);
  var TG_VARS = {
    '--bg': 'bg_color',
    '--card': 'secondary_bg_color',
    '--ink': 'text_color',
    '--muted': 'hint_color',
    '--line': 'section_separator_color'
  };

  function $(id) { return document.getElementById(id); }

  /* Base URL of the encrypted snapshots: meta dash-data-base, default "data/" (local copy). */
  function readDataBase() {
    var m = document.querySelector('meta[name="dash-data-base"]');
    var v = m ? m.getAttribute('content') : '';
    if (typeof v !== 'string' || !v) { return 'data/'; }
    return v.charAt(v.length - 1) === '/' ? v : v + '/';
  }

  var els = {
    title: $('title'),
    upd: $('upd'),
    banner: $('banner'),
    tabs: $('tabs'),
    view: $('view')
  };

  var view = { snap: null, offline: false, source: '', tab: 0, detailId: null };
  var kbPending = {};
  var kbDrag = null;
  var kbNoClickUntil = 0;
  var lastGood = null;
  var lastCt = '';
  var loading = false;
  var workerUrl = '';
  var workerCfgReady = null;
  var lastLoadAt = 0;

  /* ---------- DOM helpers ---------- */

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function svgNode(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.keys(attrs).forEach(function (k) { node.setAttribute(k, String(attrs[k])); });
    return node;
  }

  function clear(node) {
    while (node.firstChild) { node.removeChild(node.firstChild); }
  }

  /* ---------- time (Europe/Bratislava) ---------- */

  function pad(n) { return (n < 10 ? '0' : '') + n; }

  function parseIso(value) {
    if (typeof value !== 'string') { return null; }
    var d = new Date(value);
    return isNaN(d.getTime()) ? null : d;
  }

  function zoned(d) {
    var out = null;
    try {
      var f = new Intl.DateTimeFormat('en-GB', {
        timeZone: TZ, day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23'
      });
      out = {};
      f.formatToParts(d).forEach(function (p) { out[p.type] = p.value; });
      if (!out.hour || !out.minute || !out.day || !out.month) { out = null; }
    } catch (e) {
      out = null;
    }
    if (!out) {
      out = { hour: pad(d.getHours()), minute: pad(d.getMinutes()), day: pad(d.getDate()), month: pad(d.getMonth() + 1) };
    }
    return out;
  }

  function fmtTime(d) { var z = zoned(d); return z.hour + ':' + z.minute; }
  function fmtDate(d) { var z = zoned(d); return z.day + '.' + z.month; }

  /* ---------- key and crypto ---------- */

  function fail(code) {
    var e = new Error(code);
    e.code = code;
    return e;
  }

  function readKey() {
    try {
      return window.localStorage.getItem('elnera.dash.key.' + DASH) || '';
    } catch (e) {
      return '';
    }
  }

  function b64urlBytes(str) {
    if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str)) { throw fail('format'); }
    var s = str.replace(/-/g, '+').replace(/_/g, '/');
    var rem = s.length % 4;
    if (rem === 1) { throw fail('format'); }
    if (rem) { s += '===='.slice(rem); }
    var bin = atob(s);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out;
  }

  async function decryptSnapshot(env, keyStr) {
    if (!window.crypto || !window.crypto.subtle) { throw fail('nosubtle'); }
    if (!env || typeof env !== 'object' || env.v !== 1 || env.alg !== 'A256GCM' || env.dash !== DASH) {
      throw fail('format');
    }
    var keyBytes = b64urlBytes(keyStr);
    if (keyBytes.length !== 32) { throw fail('badkey'); }
    var iv = b64urlBytes(env.iv);
    var ct = b64urlBytes(env.ct);
    if (iv.length !== 12 || ct.length < 16) { throw fail('format'); }

    var plain;
    try {
      var key = await window.crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
      plain = await window.crypto.subtle.decrypt({
        name: 'AES-GCM',
        iv: iv,
        additionalData: new TextEncoder().encode('elnera-dash:v1:' + DASH),
        tagLength: 128
      }, key, ct);
    } catch (e) {
      throw fail('decrypt');
    }
    try {
      return JSON.parse(new TextDecoder().decode(plain));
    } catch (e) {
      throw fail('format');
    }
  }

  async function fetchEnvelope() {
    var res;
    try {
      res = await fetch(DATA_BASE + DASH + '.json?t=' + Date.now(), {
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer'
      });
    } catch (e) {
      throw fail('fetch');
    }
    if (res.status === 404) { throw fail('nodata'); }
    if (!res.ok) { throw fail('fetch'); }
    try {
      return await res.json();
    } catch (e) {
      throw fail('format');
    }
  }

  /* Optional Worker base URL from worker.json (same folder as this page). Invalid url = GitHub only.
   * Only *.workers.dev is accepted: that is the only host allowed in index.html connect-src.
   * Resolves {url, failed}: failed = network error, timeout, non-200 or unreadable JSON (retried by tryWorkerConfig). */
  function loadWorkerConfig() {
    return new Promise(function (resolve) {
      var settled = false;
      function done(r) { if (!settled) { settled = true; resolve(r); } }
      window.setTimeout(function () { done({ url: '', failed: true }); }, WORKER_TIMEOUT_MS);
      fetch('worker.json?t=' + Date.now(), {
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer'
      }).then(function (res) {
        if (!res.ok) { throw new Error('status'); }
        return res.json();
      }).then(function (cfg) {
        var u = (cfg && typeof cfg.url === 'string') ? cfg.url.trim() : '';
        done({ url: WORKER_RE.test(u) ? u : '', failed: false });
      }).catch(function () {
        done({ url: '', failed: true });
      });
    });
  }

  /* Read worker.json now; while it fails, retry every WORKER_RETRY_MS (never disabled for good).
   * A retry that finds a Worker url reloads the snapshot at once. */
  function tryWorkerConfig(isRetry) {
    return loadWorkerConfig().then(function (r) {
      if (r.failed) {
        window.setTimeout(function () { tryWorkerConfig(true); }, WORKER_RETRY_MS);
        return;
      }
      workerUrl = r.url;
      if (isRetry && r.url) { load(); }
    });
  }

  /* ---------- self-update (stale HTTP cache of index.html / app.js) ---------- */

  /* Page build = <meta name="build"> stamped by sync_pages.py. A fresh index.html with another build -> one reload onto ?v=<build>. */
  function pageBuild() {
    var m = document.querySelector('meta[name="build"]');
    var v = m ? m.getAttribute('content') : '';
    return (typeof v === 'string' && BUILD_RE.test(v)) ? v : '';
  }

  function reloadCount() {
    try { return parseInt(window.sessionStorage.getItem(BUILD_RELOAD_KEY) || '0', 10) || 0; } catch (e) { return 0; }
  }

  function bumpReloadCount() {
    try { window.sessionStorage.setItem(BUILD_RELOAD_KEY, String(reloadCount() + 1)); } catch (e) { /* storage blocked */ }
  }

  /* Throttled to one check per BUILD_CHECK_MS. Failures and timeouts are ignored. */
  async function checkBuild() {
    var now = Date.now();
    if (now - lastBuildCheckAt < BUILD_CHECK_MS) { return; }
    lastBuildCheckAt = now;
    var built = pageBuild();
    if (!built) { return; }
    var ctrl = window.AbortController ? new AbortController() : null;
    var timer = ctrl ? window.setTimeout(function () { ctrl.abort(); }, BUILD_TIMEOUT_MS) : null;
    try {
      var res = await fetch('index.html?t=' + Date.now(), {
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        signal: ctrl ? ctrl.signal : undefined
      });
      if (!res.ok) { return; }
      var m = BUILD_META_RE.exec(await res.text());
      if (!m || m[1] === built) { return; }
      var fresh = m[1];
      var onFresh = new URLSearchParams(window.location.search).get('v') === fresh;
      if (onFresh || reloadCount() >= BUILD_RELOAD_MAX) { return; }
      bumpReloadCount();
      window.location.replace(window.location.pathname + '?v=' + fresh + window.location.hash);
    } catch (e) {
      /* offline or timeout: keep running the current build */
    } finally {
      if (timer) { window.clearTimeout(timer); }
    }
  }

  /* Same encrypted envelope as the GitHub file, served by the Worker. Any failure throws code 'worker'. */
  async function fetchWorkerEnvelope() {
    if (!window.AbortController) { throw fail('worker'); }
    var ctrl = new AbortController();
    var timer = window.setTimeout(function () { ctrl.abort(); }, WORKER_TIMEOUT_MS);
    try {
      var res = await fetch(workerUrl + '/snapshot?dash=' + encodeURIComponent(DASH), {
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        signal: ctrl.signal
      });
      if (!res.ok) { throw fail('worker'); }
      return await res.json();
    } catch (e) {
      throw fail('worker');
    } finally {
      window.clearTimeout(timer);
    }
  }

  /* Worker first when configured; GitHub raw on any Worker failure (fetch, status, timeout or decrypt).
   * Returns {snap, source, ct}: source is 'live' (Worker) or 'github'; ct is the ciphertext, used to skip idle repaints. */
  async function loadSnapshot(key) {
    if (workerUrl) {
      try {
        var wenv = await fetchWorkerEnvelope();
        var wsnap = await decryptSnapshot(wenv, key);
        return { snap: wsnap, source: 'live', ct: String(wenv.ct) };
      } catch (e) {
        /* fall back to GitHub below */
      }
    }
    var env = await fetchEnvelope();
    var snap = await decryptSnapshot(env, key);
    return { snap: snap, source: 'github', ct: String(env.ct) };
  }

  /* ---------- theme ---------- */

  function applyTheme() {
    var root = document.documentElement;
    var scheme;
    if (BOOT.theme) {
      scheme = BOOT.theme;
    } else if (TG && (TG.colorScheme === 'dark' || TG.colorScheme === 'light')) {
      scheme = TG.colorScheme;
    } else {
      scheme = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
    }
    root.setAttribute('data-scheme', scheme);

    Object.keys(TG_VARS).forEach(function (v) { root.style.removeProperty(v); });
    if (!BOOT.theme && TG && TG.themeParams) {
      var tp = TG.themeParams;
      Object.keys(TG_VARS).forEach(function (v) {
        var c = tp[TG_VARS[v]];
        if (typeof c === 'string' && HEX_RE.test(c)) { root.style.setProperty(v, c); }
      });
    }
  }

  /* ---------- building blocks ---------- */

  function tileLabel(t, kind) {
    return (typeof t.label === 'string' && t.label) ? t.label : KIND_LABEL[kind];
  }

  function addLine(parent, label, text) {
    if (!text) { return; }
    var line = el('div', 'line');
    line.appendChild(el('b', null, label + ': '));
    line.appendChild(document.createTextNode(String(text)));
    parent.appendChild(line);
  }

  function addRow(dl, term, text) {
    dl.appendChild(el('dt', null, term));
    dl.appendChild(el('dd', null, text));
  }

  function buildRing(done, total) {
    var wrap = el('div', 'ring');
    var svg = svgNode('svg', { width: 96, height: 96, viewBox: '0 0 96 96' });
    svg.appendChild(svgNode('circle', { cx: 48, cy: 48, r: RING_R, fill: 'none', 'stroke-width': 10, class: 'track' }));
    var frac = total > 0 ? Math.max(0, Math.min(1, done / total)) : 0;
    var len = RING_C * frac;
    svg.appendChild(svgNode('circle', {
      cx: 48, cy: 48, r: RING_R, fill: 'none', 'stroke-width': 10,
      'stroke-linecap': len > 0 ? 'round' : 'butt',
      'stroke-dasharray': len.toFixed(2) + ' ' + (RING_C - len).toFixed(2),
      class: 'fill'
    }));
    wrap.appendChild(svg);
    var n = el('div', 'n', done + '/' + total);
    n.appendChild(el('small', null, 'сделано'));
    wrap.appendChild(n);
    return wrap;
  }

  // «↪ с DD.MM» из carried_from (YYYY-MM-DD); пусто, если поля нет или дата не в формате.
  function carriedLabel(cf) {
    if (typeof cf !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(cf)) { return ''; }
    return cf.slice(8, 10) + '.' + cf.slice(5, 7);
  }

  function appendGroup(parent, title, list) {
    if (!list.length) { return; }
    parent.appendChild(el('div', 'grp', title));
    list.forEach(function (it) {
      var row = el('div', 'li' + (it.done ? ' done' : ''));
      row.appendChild(el('span', 'ic', it.done ? '✅' : '⬜'));
      row.appendChild(el('span', 'it', it.text === null || it.text === undefined ? '' : it.text));
      var lbl = carriedLabel(it.carried_from);
      if (lbl) { row.appendChild(el('span', 'chip', '↪ с ' + lbl)); }
      parent.appendChild(row);
    });
  }

  function buildTasks(b) {
    var items = Array.isArray(b.items) ? b.items.filter(function (it) { return it && typeof it === 'object'; }) : [];
    var total = items.length;
    var done = items.filter(function (it) { return !!it.done; }).length;
    var mine = items.filter(function (it) { return it.who === 'owner'; });
    var team = items.filter(function (it) { return it.who !== 'owner'; });
    // перенесённые пункты наверху «Твои»: сначала самые старые (carried_from по возрастанию), затем остальные
    var carriedMine = mine.filter(function (it) { return carriedLabel(it.carried_from) !== ''; });
    var freshMine = mine.filter(function (it) { return carriedLabel(it.carried_from) === ''; });
    carriedMine.sort(function (a, b) {
      return a.carried_from < b.carried_from ? -1 : (a.carried_from > b.carried_from ? 1 : 0);
    });
    mine = carriedMine.concat(freshMine);

    var card = el('section', 'card');
    var top = el('div', 'sum-top');
    if (total > 0) { top.appendChild(buildRing(done, total)); }
    var txt = el('div', 'sum-txt');
    txt.appendChild(el('b', null, 'Задачи сегодня' + (b.date ? ' ' + b.date : '')));
    if (total > 0) {
      txt.appendChild(el('span', null,
        'Твоих ' + mine.length + ', команда ' + team.length + '. Осталось ' + (total - done) + '.'));
    } else {
      txt.appendChild(el('span', null, (typeof b.empty === 'string' && b.empty) ? b.empty : 'задач пока нет'));
    }
    top.appendChild(txt);
    card.appendChild(top);

    if (total > 0) {
      var owner = el('div', 'owner');
      appendGroup(owner, 'Твои', mine);
      appendGroup(owner, 'Команда', team);
      card.appendChild(owner);
    }
    return card;
  }

  function buildNotes(b) {
    var items = Array.isArray(b.items) ? b.items.filter(function (it) { return it && typeof it === 'object'; }) : [];

    var card = el('section', 'card notes-card');
    var top = el('div', 'sum-top');
    var txt = el('div', 'sum-txt');
    txt.appendChild(el('b', null, b.title || ''));
    if (items.length > 0) {
      txt.appendChild(el('span', null, 'Всего: ' + items.length + '.'));
    } else {
      txt.appendChild(el('span', null, (typeof b.empty === 'string' && b.empty) ? b.empty : ''));
    }
    top.appendChild(txt);
    card.appendChild(top);

    if (items.length > 0) {
      var owner = el('div', 'owner');
      var list = el('ul', 'notes-list');
      items.forEach(function (it) {
        var row = el('li', 'note');
        row.appendChild(el('span', 'nt', it.text === null || it.text === undefined ? '' : it.text));
        row.appendChild(el('span', 'nd', it.added === null || it.added === undefined ? '' : it.added));
        list.appendChild(row);
      });
      owner.appendChild(list);
      card.appendChild(owner);
    }
    return card;
  }

  function buildTile(t) {
    var kind = KINDS.indexOf(t.kind) >= 0 ? t.kind : 'none';
    var btn = el('button', 'tile' + (t.wide ? ' wide' : ''));
    btn.type = 'button';
    btn.appendChild(el('div', 'strip ' + kind));

    var body = el('div', 'tbody');
    var lead = el('div', 'tlead');
    lead.appendChild(el('div', 'tname', (t.emoji ? t.emoji + ' ' : '') + (t.title || '')));
    lead.appendChild(el('div', 'tstat ' + kind, tileLabel(t, kind)));
    body.appendChild(lead);

    var tx = el('div', 'tx');
    var since = parseIso(t.since);
    addLine(tx, 'сейчас', t.now ? t.now + (since ? ' с ' + fmtTime(since) : '') : '');
    addLine(tx, 'дальше', t.next);
    addLine(tx, 'от тебя', t.waiting);
    if (tx.firstChild) { body.appendChild(tx); }
    btn.appendChild(body);

    var id = String(t.id || '');
    btn.addEventListener('click', function () { openDetail(id); });
    return btn;
  }

  function buildTiles(b) {
    var grid = el('div', 'grid');
    var items = Array.isArray(b.items) ? b.items : [];
    items.forEach(function (t) {
      if (t && typeof t === 'object') { grid.appendChild(buildTile(t)); }
    });
    return grid;
  }

  function buildDetail(t) {
    var kind = KINDS.indexOf(t.kind) >= 0 ? t.kind : 'none';
    var card = el('section', 'card detail');
    if (!hasNativeBack()) {
      var back = el('button', 'back', '‹ Назад');
      back.type = 'button';
      back.addEventListener('click', goBack);
      card.appendChild(back);
    }
    card.appendChild(el('div', 'dtitle', (t.emoji ? t.emoji + ' ' : '') + (t.title || '')));
    card.appendChild(el('div', 'tstat ' + kind, tileLabel(t, kind)));

    var dl = el('dl', 'dl');
    var since = parseIso(t.since);
    if (t.now) { addRow(dl, 'сейчас', t.now + (since ? ' с ' + fmtTime(since) : '')); }
    if (t.next) { addRow(dl, 'дальше', t.next); }
    if (t.waiting) { addRow(dl, 'от тебя', t.waiting); }
    if (dl.firstChild) { card.appendChild(dl); }
    else { card.appendChild(el('p', 'muted', 'Подробностей пока нет.')); }

    var upd = parseIso(t.updated_at);
    if (upd) { card.appendChild(el('div', 'dupd', 'обновлено ' + fmtTime(upd) + ' ' + fmtDate(upd))); }
    return card;
  }

  function buildBars(b) {
    var card = el('section', 'card');
    if (typeof b.title === 'string' && b.title) { card.appendChild(el('div', 'btitle', b.title)); }
    var items = Array.isArray(b.items) ? b.items : [];
    items.forEach(function (it) {
      if (!it || typeof it !== 'object') { return; }
      var val = Number(it.value) || 0;
      var max = Number(it.max) > 0 ? Number(it.max) : 0;
      var pct = max > 0 ? Math.max(0, Math.min(100, val / max * 100)) : 0;

      var row = el('div', 'bar-row');
      var top = el('div', 'bar-top');
      top.appendChild(el('span', 'bar-label', it.label === null || it.label === undefined ? '' : it.label));
      top.appendChild(el('span', 'bar-val', max > 0 ? val + ' / ' + max : String(val)));
      row.appendChild(top);

      var track = el('div', 'bar-track');
      var fill = el('div', 'bar-fill');
      fill.style.width = pct.toFixed(1) + '%';
      if (typeof it.color === 'string' && HEX_RE.test(it.color)) { fill.style.background = it.color; }
      track.appendChild(fill);
      row.appendChild(track);
      card.appendChild(row);
    });
    return card;
  }

  function buildFooter(b) {
    return el('div', 'foot', b.text);
  }

  function buildBlock(b) {
    if (!b || typeof b !== 'object') { return null; }
    switch (b.type) {
      case 'tasks': return buildTasks(b);
      case 'notes': return buildNotes(b);
      case 'tiles': return buildTiles(b);
      case 'bars': return buildBars(b);
      case 'footer': return buildFooter(b);
      default: return null;
    }
  }

  /* ---------- queue kanban: Очередь -> В работе -> Готово, above «Задачи сегодня» ---------- */

  var kb = { doneOpen: false, scrollX: null, expandedKey: null, confirmDelete: null, seq: 0, stepUi: {}, stepScroll: {} };
  var kbSeen = {};
  var KB_DONE_LIMIT = 5;
  var KB_DESC_MAX = 600, KB_TITLE_MAX = 200, KB_STEP_MAX = 30, KB_STEP_TITLE_MAX = 160;
  var KB_STEPS_FULL_MAX = 8, KB_STEPS_NEXT = 3, KB_BAR_SEGS_MAX = 12;
  var KB_NOTE_MAX = 300, KB_RESULT_MAX = 300, KB_LINK_MAX = 2000;

  function kbObjs(list) {
    return Array.isArray(list) ? list.filter(function (x) { return x && typeof x === 'object'; }) : [];
  }

  function kbText(v) { return (v === null || v === undefined) ? '' : String(v); }

  function msOf(value) {
    var d = parseIso(value);
    return d ? d.getTime() : null;
  }

  function kbRes(r) {
    if (r === 'browser') { return { cls: 'browser', text: 'браузер' }; }
    if (r === 'render') { return { cls: 'render', text: 'рендер' }; }
    return null;
  }

  function runTimeText(since, eta, now) {
    var parts = [];
    if (since !== null) { parts.push('идёт ' + Math.max(0, Math.floor((now - since) / 60000)) + ' мин'); }
    if (eta !== null) {
      if (eta > now) { parts.push('ещё ~' + Math.max(1, Math.ceil((eta - now) / 60000)) + ' мин'); }
      else { parts.push('дольше плана'); }
    }
    return parts.join(' · ');
  }

  function safeLink(v) {
    if (typeof v !== 'string') { return null; }
    return /^https?:\/\/\S+$/i.test(v) ? v : null;
  }

  function linkNode(url) {
    var a = el('a', 'kb-link', 'открыть');
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    a.addEventListener('click', function (e) {
      if (TG && typeof TG.openLink === 'function') {
        try { e.preventDefault(); TG.openLink(url); } catch (err) { /* plain link fallback */ }
      }
    });
    return a;
  }

  function kbClip(v, max) {
    var s = kbText(v);
    return s.length > max ? s.slice(0, max - 1) + '…' : s;
  }

  function kbStepWord(n) {
    var m10 = n % 10, m100 = n % 100;
    if (m10 === 1 && m100 !== 11) { return 'шаг'; }
    if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) { return 'шага'; }
    return 'шагов';
  }

  /* Stable across 60 s refreshes: item id when present, else column + position. */
  function kbKey(x, cls, i) {
    var id = kbClip(x.id, 80);
    return id ? 'id:' + id : cls + '#' + i;
  }

  /* steps = [{title_ru,state,note_ru,done_at}]; the current step is only marked for running items. */
  function kbSteps(x, running) {
    var list = kbObjs(x.steps).slice(0, KB_STEP_MAX).map(function (s) {
      var state = (s.state === 'done' || s.state === 'failed') ? s.state : 'pending';
      var d = parseIso(s.done_at);
      return {
        title: kbClip(s.title_ru, KB_STEP_TITLE_MAX),
        state: state,
        note: kbClip(s.note_ru, KB_NOTE_MAX),
        time: d ? fmtTime(d) : ''
      };
    });
    var cur = -1;
    if (running) {
      var sc = x.step_current;
      if (typeof sc === 'number' && isFinite(sc) && sc >= 1 && sc <= list.length) {
        cur = Math.floor(sc) - 1;
      } else {
        for (var i = 0; i < list.length; i++) {
          if (list[i].state !== 'done') { cur = i; break; }
        }
      }
    }
    var done = list.filter(function (s) { return s.state === 'done'; }).length;
    return { list: list, done: done, cur: cur };
  }

  /* Per-card toggles of the steps list, keyed by card key (id-based, so they survive refreshes). */
  function kbStepUi(key) {
    if (!kb.stepUi[key]) { kb.stepUi[key] = { done: false, rest: false, all: false }; }
    return kb.stepUi[key];
  }

  function kbBarMark(cls, i, total) {
    var m = el('span', cls);
    m.style.left = (i / total * 100).toFixed(2) + '%';
    m.style.width = Math.max(100 / total, 1).toFixed(2) + '%';
    return m;
  }

  /* More than 12 steps: one continuous bar by percentage, with marks for failed and current step. */
  function kbBarContinuous(st) {
    var total = st.list.length;
    var bar = el('span', 'kb-bar kb-bar-c' + (st.done === total ? ' all' : ''));
    bar.setAttribute('aria-hidden', 'true');
    var fill = el('span', 'kb-bar-fill');
    fill.style.width = (st.done / total * 100).toFixed(1) + '%';
    bar.appendChild(fill);
    st.list.forEach(function (s, i) {
      if (s.state === 'failed') { bar.appendChild(kbBarMark('kb-bar-fail', i, total)); }
    });
    if (st.cur >= 0 && st.list[st.cur].state !== 'done') { bar.appendChild(kbBarMark('kb-bar-cur', st.cur, total)); }
    return bar;
  }

  function kbProgress(st) {
    var total = st.list.length;
    var wrap = el('span', 'kb-prog');
    wrap.appendChild(el('span', 'kb-prog-t', st.done + '/' + total + ' ' + kbStepWord(total)));
    if (total > KB_BAR_SEGS_MAX) {
      wrap.appendChild(kbBarContinuous(st));
      return wrap;
    }
    var bar = el('span', 'kb-bar' + (st.done === total ? ' all' : ''));
    bar.setAttribute('aria-hidden', 'true');
    st.list.forEach(function (s, i) {
      var seg = 'pending';
      if (s.state === 'done') { seg = 'done'; }
      else if (s.state === 'failed') { seg = 'fail'; }
      else if (i === st.cur) { seg = 'cur'; }
      bar.appendChild(el('span', 'kb-seg ' + seg));
    });
    wrap.appendChild(bar);
    return wrap;
  }

  function kbStepRow(s, i, cur) {
    var cls = s.state === 'done' ? 'done' : (s.state === 'failed' ? 'fail' : (i === cur ? 'cur' : 'pending'));
    var icon = cls === 'done' ? '✓' : (cls === 'fail' ? '✗' : (cls === 'cur' ? '●' : '○'));
    var li = el('li', 'kb-step ' + cls);
    li.appendChild(el('span', 'sic', icon));
    var sb = el('span', 'sbody');
    var line = el('span', 'sline');
    line.appendChild(el('span', 'st', s.title));
    if (s.time) { line.appendChild(el('span', 'stime', s.time)); }
    sb.appendChild(line);
    if (s.note) { sb.appendChild(el('span', 'snote', s.note)); }
    li.appendChild(sb);
    return li;
  }

  function kbStepBtn(cls, text, key, field, paintFn) {
    var b = el('button', 'kb-steps-btn ' + cls, text);
    b.type = 'button';
    b.addEventListener('click', function () {
      var u = kbStepUi(key);
      u[field] = !u[field];
      paintFn();
    });
    return b;
  }

  /* Up to 8 steps: full list as before. More: done collapsed to one line, current + next 3 pending + failed
   * always visible, the rest behind «ещё K шагов», full list behind «показать все шаги» (scrollable, max 60vh). */
  function kbStepsBlock(st, key) {
    var total = st.list.length;
    var wrap = el('div', 'kb-steps-wrap');
    if (total <= KB_STEPS_FULL_MAX) {
      var ol0 = el('ol', 'kb-steps');
      ol0.setAttribute('aria-label', 'Шаги');
      st.list.forEach(function (s, i) { ol0.appendChild(kbStepRow(s, i, st.cur)); });
      wrap.appendChild(ol0);
      return wrap;
    }
    var ui = kbStepUi(key);
    var nextSet = {};
    var picked = 0;
    for (var k = st.cur >= 0 ? st.cur + 1 : 0; k < total && picked < KB_STEPS_NEXT; k++) {
      if (st.list[k].state === 'pending') { nextSet[k] = true; picked++; }
    }
    var hidden = 0;
    var scroll = el('div', 'kb-steps-scroll');
    scroll.setAttribute('data-key', key);
    scroll.addEventListener('scroll', function () { kb.stepScroll[key] = scroll.scrollTop; });
    var ol = el('ol', 'kb-steps');
    ol.setAttribute('aria-label', 'Шаги');
    st.list.forEach(function (s, i) {
      var shown = ui.all || s.state === 'failed' || i === st.cur ||
        (s.state === 'done' ? ui.done : (nextSet[i] || ui.rest));
      if (shown) { ol.appendChild(kbStepRow(s, i, st.cur)); }
      else if (s.state !== 'done') { hidden++; }
    });
    var doneCount = st.done;
    if (!ui.all && doneCount > 0) {
      wrap.appendChild(kbStepBtn('done', '✓ выполнено ' + doneCount + ' из ' + total + (ui.done ? ' ▴' : ' ▾'),
        key, 'done', paintAgain));
    }
    scroll.appendChild(ol);
    wrap.appendChild(scroll);
    if (!ui.all) {
      var pendingCount = st.list.filter(function (s) { return s.state === 'pending'; }).length;
      var restCount = pendingCount - Object.keys(nextSet).length;
      if (!ui.rest && hidden > 0) {
        wrap.appendChild(kbStepBtn('more', 'ещё ' + hidden + ' ' + kbStepWord(hidden) + ' ▾', key, 'rest', paintAgain));
      } else if (ui.rest && restCount > 0) {
        wrap.appendChild(kbStepBtn('more', 'свернуть ещё ▴', key, 'rest', paintAgain));
      }
    }
    wrap.appendChild(kbStepBtn('all', ui.all ? 'свернуть шаги ▴' : 'показать все шаги ▾', key, 'all', paintAgain));
    return wrap;
  }

  function paintAgain() { paint(); }

  function kbMeta(x) {
    var meta = el('span', 'kb-meta');
    if (typeof x.dept === 'string' && x.dept) { meta.appendChild(el('span', 'chip', x.dept)); }
    var r = kbRes(x.resource);
    if (r) { meta.appendChild(el('span', 'badge ' + r.cls, r.text)); }
    return meta;
  }

  function kbRunRow(x, now) {
    var since = msOf(x.since);
    var eta = msOf(x.eta);
    var row = el('span', 'kb-time');
    row.appendChild(el('span', 'pulse'));
    var t = el('span', 'q-time', runTimeText(since, eta, now));
    if (since !== null) { t.setAttribute('data-since', String(since)); }
    if (eta !== null) { t.setAttribute('data-eta', String(eta)); }
    row.appendChild(t);
    return row;
  }

  function kbDoneRow(x) {
    var failed = x.state === 'failed';
    var row = el('span', 'kb-time');
    row.appendChild(el('span', 'mark', failed ? '✗' : '✓'));
    var d = parseIso(x.done_at);
    row.appendChild(document.createTextNode(d ? fmtTime(d) : ''));
    return row;
  }

  function kbResultNodes(x) {
    var out = [];
    var res = kbClip(x.result_ru, KB_RESULT_MAX);
    if (res) { out.push(el('div', 'kb-result', res)); }
    var link = safeLink(x.link);
    if (link && link.length <= KB_LINK_MAX) { out.push(linkNode(link)); }
    return out;
  }

  /* ---------- kanban moves: deep link into the bot chat ----------
   * Buttons and long-press drag send the same deep link. State changes only after the next snapshot. */
  function kbBot() {
    var b = view.snap && view.snap.bot;
    return (typeof b === 'string' && BOT_RE.test(b)) ? b : '';
  }

  function kbPayload(action, id) {
    if (typeof id !== 'string' || !KB_ID_RE.test(id)) { return ''; }
    var p = 'move_' + action + '_' + id;
    return p.length <= KB_PAYLOAD_MAX ? p : '';
  }

  var toastEl = null;
  var toastTimer = 0;
  function showToast(text) {
    if (!toastEl) {
      toastEl = el('div', 'kb-toast', '');
      toastEl.setAttribute('role', 'status');
      document.body.appendChild(toastEl);
    }
    toastEl.textContent = text;
    toastEl.classList.add('show');
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(function () { toastEl.classList.remove('show'); }, 2500);
  }

  function kbSend(payload) {
    var bot = kbBot();
    if (!bot || !payload) { return false; }
    var url = 'https://t.me/' + bot + '?start=' + payload;
    var opened = false;
    if (TG && typeof TG.openTelegramLink === 'function') {
      try { TG.openTelegramLink(url); opened = true; } catch (e) { opened = false; }
    }
    if (!opened) { window.open(url, '_blank', 'noopener'); }
    showToast('Отправлено боту…');
    return true;
  }

  /* Pending chip bookkeeping: id -> {to, at}. Cleared when the snapshot shows the item in the target column. */
  function kbPendingPrune(q) {
    var where = {};
    kbObjs(q.queued).forEach(function (x) { if (typeof x.id === 'string') { where[x.id] = 'queue'; } });
    kbObjs(q.running).forEach(function (x) { if (typeof x.id === 'string') { where[x.id] = 'run'; } });
    var now = Date.now();
    Object.keys(kbPending).forEach(function (id) {
      var p = kbPending[id];
      if (where[id] === p.to || (now - p.at > KB_PENDING_MS) || !(id in where)) { delete kbPending[id]; }
    });
  }

  /* Delete: allowed for queued, running and failed done items; the deep link must fit KB_PAYLOAD_MAX. */
  function kbCanDelete(x, o) {
    if (!kbBot() || typeof x.id !== 'string' || !KB_ID_RE.test(x.id)) { return false; }
    if (!(o.col === 'queue' || o.col === 'run' || (o.done && x.state === 'failed'))) { return false; }
    return kbPayload('delete', x.id) !== '';
  }

  /* Inline confirm row at the very bottom of the expanded card. Tap «Удалить» only swaps the row; sending needs «Да, удалить». */
  function kbDeleteRow(x, o) {
    var row = el('div', 'kb-del-row');
    if (kb.confirmDelete !== o.key) {
      var ask = el('button', 'kb-del', 'Удалить');
      ask.type = 'button';
      ask.setAttribute('data-act', 'delete-ask');
      ask.addEventListener('click', function (e) {
        e.stopPropagation();
        kb.confirmDelete = o.key;
        paint();
      });
      row.appendChild(ask);
      return row;
    }
    var short = kbClip(x.title_ru, 40);
    var msg = 'Удалить задачу? «' + short + '». Её можно будет восстановить через ассистента.';
    if (o.running) { msg += ' Задача сейчас выполняется — ассистент будет уведомлён.'; }
    row.appendChild(el('div', 'kb-del-text', msg));
    var btns = el('div', 'kb-del-btns');
    var yes = el('button', 'kb-act danger', 'Да, удалить');
    yes.type = 'button';
    yes.setAttribute('data-act', 'delete');
    yes.addEventListener('click', function (e) {
      e.stopPropagation();
      if (kbSend(kbPayload('delete', x.id))) {
        kb.confirmDelete = null;
        kb.expandedKey = null;
        showToast('Удаление отправлено…');
        paint();
      }
    });
    var no = el('button', 'kb-act', 'Отмена');
    no.type = 'button';
    no.setAttribute('data-act', 'delete-cancel');
    no.addEventListener('click', function (e) {
      e.stopPropagation();
      kb.confirmDelete = null;
      paint();
    });
    btns.appendChild(yes);
    btns.appendChild(no);
    row.appendChild(btns);
    return row;
  }

  function kbActions(x, o) {
    if (!kbBot() || typeof x.id !== 'string' || !KB_ID_RE.test(x.id)) { return null; }
    var specs = [];
    if (o.col === 'queue') {
      specs.push({ action: 'run', label: '▶ В работу', cls: 'primary', off: false });
      specs.push({ action: 'up', label: '↑', cls: 'mini', off: o.index === 0 });
      specs.push({ action: 'down', label: '↓', cls: 'mini', off: o.index === o.count - 1 });
    } else if (o.col === 'run') {
      specs.push({ action: 'queue', label: '⏸ В очередь', cls: 'primary', off: false });
    } else {
      return null;
    }
    var row = el('div', 'kb-actions');
    specs.forEach(function (sp) {
      var b = el('button', 'kb-act ' + sp.cls, sp.label);
      b.type = 'button';
      b.disabled = sp.off;
      b.setAttribute('data-act', sp.action);
      b.addEventListener('click', function (e) {
        e.stopPropagation();
        kbSend(kbPayload(sp.action, x.id));
      });
      row.appendChild(b);
    });
    return row;
  }

  function kbDragTarget(col, x, y) {
    var node = document.elementFromPoint(x, y);
    var colEl = node && node.closest ? node.closest('.kb-col') : null;
    if (!colEl) { return ''; }
    var to = colEl.getAttribute('data-col');
    if (to === 'done' || to === col) { return ''; }
    return to;
  }

  function kbDragMove(e) {
    var d = kbDrag;
    if (!d || e.pointerId !== d.pid) { return; }
    var dx = e.clientX - d.sx;
    var dy = e.clientY - d.sy;
    d.card.style.transform = 'translate(' + dx + 'px,' + dy + 'px) scale(1.03)';
    var wrap = d.card.closest('.kb-cols');
    if (wrap) {
      var r = wrap.getBoundingClientRect();
      if (e.clientX > r.right - 40) { wrap.scrollLeft += 10; }
      else if (e.clientX < r.left + 40) { wrap.scrollLeft -= 10; }
    }
    var to = kbDragTarget(d.col, e.clientX, e.clientY);
    d.target = to;
    Array.prototype.forEach.call(document.querySelectorAll('.kb-col.drop'), function (c) { c.classList.remove('drop'); });
    if (to) {
      var colNode = document.querySelector('.kb-col[data-col="' + to + '"]');
      if (colNode) { colNode.classList.add('drop'); }
    }
  }

  function kbDragEnd(e, cancelled) {
    var d = kbDrag;
    if (!d || (e && e.pointerId !== d.pid)) { return; }
    window.removeEventListener('pointermove', kbDragMove);
    window.removeEventListener('pointerup', kbDragUp);
    window.removeEventListener('pointercancel', kbDragCancel);
    window.removeEventListener('touchmove', kbBlockScroll);
    kbDrag = null;
    document.body.classList.remove('kb-dragging');
    Array.prototype.forEach.call(document.querySelectorAll('.kb-col.drop'), function (c) { c.classList.remove('drop'); });
    d.card.classList.remove('lifted');
    d.card.style.transform = '';
    kbNoClickUntil = Date.now() + 400;
    if (cancelled || !d.target) { return; }
    var payload = kbPayload(d.col === 'queue' ? 'run' : 'queue', d.id);
    if (kbSend(payload)) {
      kbPending[d.id] = { to: d.target, at: Date.now() };
      paint();
    }
  }
  function kbDragUp(e) { kbDragEnd(e, false); }
  function kbDragCancel(e) { kbDragEnd(e, true); }
  function kbBlockScroll(e) { if (kbDrag && e.cancelable) { e.preventDefault(); } }

  function kbLift(card, x, col, pid, sx, sy) {
    kbDrag = { card: card, id: x.id, col: col, pid: pid, sx: sx, sy: sy, target: '' };
    card.classList.add('lifted');
    document.body.classList.add('kb-dragging');
    window.addEventListener('pointermove', kbDragMove);
    window.addEventListener('pointerup', kbDragUp);
    window.addEventListener('pointercancel', kbDragCancel);
    window.addEventListener('touchmove', kbBlockScroll, { passive: false });
  }

  /* Long press (KB_HOLD_MS) on a queued/running card starts a drag. Short touches and vertical scroll are untouched. */
  function kbDragBind(card, x, col) {
    var hold = { timer: 0, sx: 0, sy: 0, pid: null };
    function clearHold() { if (hold.timer) { window.clearTimeout(hold.timer); hold.timer = 0; } }
    card.addEventListener('pointerdown', function (e) {
      if (kbDrag || (e.button !== undefined && e.button > 0)) { return; }
      if (e.target && e.target.closest && e.target.closest('button')) { return; }
      hold.sx = e.clientX; hold.sy = e.clientY; hold.pid = e.pointerId;
      clearHold();
      hold.timer = window.setTimeout(function () {
        hold.timer = 0;
        kbLift(card, x, col, hold.pid, hold.sx, hold.sy);
      }, KB_HOLD_MS);
    });
    card.addEventListener('pointermove', function (e) {
      if (hold.timer && (Math.abs(e.clientX - hold.sx) > 8 || Math.abs(e.clientY - hold.sy) > 8)) { clearHold(); }
    });
    card.addEventListener('pointerup', clearHold);
    card.addEventListener('pointercancel', clearHold);
  }

  /* Swallow the click that a finished drag would produce on the card head. */
  document.addEventListener('click', function (e) {
    if (Date.now() < kbNoClickUntil) { e.stopPropagation(); e.preventDefault(); }
  }, true);

  /* Report card. Collapsed: title, chips, description, step progress, current step, time.
   * Tap/Enter/Space on the head toggles the card in place (only one card open, kept in kb.expandedKey).
   * Cards with neither steps nor description have no toggle and look as before. */
  function kbItemCard(x, o) {
    var st = kbSteps(x, o.running);
    var desc = kbClip(x.desc_ru, KB_DESC_MAX);
    var canDelete = kbCanDelete(x, o);
    /* canDelete also makes the card expandable: the delete row lives in the expanded detail. */
    var expandable = desc !== '' || st.list.length > 0 || canDelete;
    var open = expandable && kb.expandedKey === o.key;
    if (typeof o.key === 'string') { kbSeen[o.key] = true; }
    var card = el('div', 'kb-card ' + o.cls);

    var head = el(expandable ? 'button' : 'div', 'kb-hit');
    if (expandable) { head.type = 'button'; }
    head.appendChild(el('span', 'kb-title', kbClip(x.title_ru, KB_TITLE_MAX)));
    var meta = kbMeta(x);
    if (meta.firstChild) { head.appendChild(meta); }
    if (desc && !open) { head.appendChild(el('span', 'kb-desc', desc)); }
    if (st.list.length) { head.appendChild(kbProgress(st)); }
    if (o.running && st.cur >= 0 && st.list[st.cur].state !== 'done') {
      var now = el('span', 'kb-now');
      now.appendChild(el('b', null, 'сейчас: '));
      now.appendChild(document.createTextNode(st.list[st.cur].title));
      head.appendChild(now);
    }
    head.appendChild(o.timeRow);

    var pend = (typeof x.id === 'string' && kbPending[x.id] && kbPending[x.id].to !== o.col) ? kbPending[x.id] : null;
    var pendNode = pend ? el('span', 'kb-pend', 'ждём подтверждения') : null;
    var actions = (!o.done) ? kbActions(x, o) : null;
    if (actions && o.col) { kbDragBind(card, x, o.col); }

    if (!expandable) {
      card.appendChild(head);
      if (pendNode) { card.appendChild(pendNode); }
      if (o.done) { kbResultNodes(x).forEach(function (n) { card.appendChild(n); }); }
      if (actions) { card.appendChild(actions); }
      return card;
    }

    var bodyId = 'kb-body-' + (++kb.seq);
    head.setAttribute('aria-expanded', open ? 'true' : 'false');
    head.setAttribute('aria-controls', bodyId);
    head.appendChild(el('span', 'kb-hint', open ? 'свернуть ▴' : 'подробнее ▾'));
    head.addEventListener('click', function () {
      kb.expandedKey = open ? null : o.key;
      kb.confirmDelete = null;
      paint();
    });
    card.appendChild(head);
    if (pendNode) { card.appendChild(pendNode); }

    var body = el('div', 'kb-body');
    body.id = bodyId;
    body.hidden = !open;
    if (desc) { body.appendChild(el('div', 'kb-desc-full', desc)); }
    if (st.list.length) { body.appendChild(kbStepsBlock(st, o.key)); }
    if (o.done) { kbResultNodes(x).forEach(function (n) { body.appendChild(n); }); }
    card.appendChild(body);
    if (actions) { card.appendChild(actions); }
    if (canDelete && open) { card.appendChild(kbDeleteRow(x, o)); }
    return card;
  }

  function kbColumn(key, title, count, nodes) {
    var col = el('div', 'kb-col');
    col.setAttribute('data-col', key);
    var h = el('div', 'kb-h');
    h.appendChild(el('span', 'kb-name', title));
    h.appendChild(el('span', 'kb-count', String(count)));
    col.appendChild(h);
    if (!nodes.length) { col.appendChild(el('div', 'kb-empty', 'Пусто')); }
    nodes.forEach(function (n) { col.appendChild(n); });
    return col;
  }

  function buildKanban(q, now) {
    var running = kbObjs(q.running);
    var queued = kbObjs(q.queued).map(function (x, i) {
      return { x: x, n: (typeof x.order === 'number' && isFinite(x.order)) ? x.order : i + 1 };
    });
    queued.sort(function (a, b) { return a.n - b.n; });
    var done = kbObjs(q.done);
    kbPendingPrune(q);
    kbSeen = {};

    var card = el('section', 'card kb');
    var tabs = el('nav', 'seg kb-tabs');
    tabs.setAttribute('role', 'tablist');
    var names = [['Очередь', queued.length], ['В работе', running.length], ['Готово', done.length]];
    names.forEach(function (nm, i) {
      var btn = el('button', 'seg-btn' + (i === 1 ? ' on' : ''), nm[0] + ' ' + nm[1]);
      btn.type = 'button';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('data-idx', String(i));
      btn.setAttribute('aria-selected', i === 1 ? 'true' : 'false');
      tabs.appendChild(btn);
    });

    var qNodes = queued.map(function (it, i) {
      return kbItemCard(it.x, {
        cls: 'queued', key: kbKey(it.x, 'queued', i), running: false, done: false,
        timeRow: el('span', 'kb-time', '№' + it.n), col: 'queue', index: i, count: queued.length
      });
    });
    var rNodes = running.map(function (x, i) {
      return kbItemCard(x, { cls: 'run', key: kbKey(x, 'run', i), running: true, done: false, timeRow: kbRunRow(x, now), col: 'run' });
    });

    var shown = kb.doneOpen ? done : done.slice(0, KB_DONE_LIMIT);
    var dNodes = shown.map(function (x, i) {
      var failed = x.state === 'failed';
      return kbItemCard(x, {
        cls: 'done ' + (failed ? 'fail' : 'ok'), key: kbKey(x, 'done', i), running: false, done: true,
        timeRow: kbDoneRow(x)
      });
    });
    if (done.length > KB_DONE_LIMIT) {
      var more = el('button', 'kb-more',
        kb.doneOpen ? 'свернуть' : 'показать все (' + done.length + ')');
      more.type = 'button';
      more.addEventListener('click', function () { kb.doneOpen = !kb.doneOpen; paint(); });
      dNodes.push(more);
    }

    var wrap = el('div', 'kb-cols');
    wrap.appendChild(kbColumn('queue', 'Очередь', queued.length, qNodes));
    wrap.appendChild(kbColumn('run', 'В работе', running.length, rNodes));
    wrap.appendChild(kbColumn('done', 'Готово', done.length, dNodes));
    /* Item left the snapshot while the confirm was open: drop the confirm so it cannot fire on a stale card. */
    if (kb.confirmDelete && !kbSeen[kb.confirmDelete]) { kb.confirmDelete = null; }

    card.appendChild(tabs);
    card.appendChild(wrap);
    return card;
  }

  /* Call after the kanban is in the DOM: restores scroll, syncs tabs, wires swipe and tap. */
  function kbSetup(card) {
    var wrap = card.querySelector('.kb-cols');
    var tabs = card.querySelectorAll('.kb-tabs .seg-btn');
    var cols = wrap.querySelectorAll('.kb-col');
    /* Column i's scroll position that puts its left edge flush with the scrollport's left edge. */
    function colAt(i) {
      return cols[i].getBoundingClientRect().left - wrap.getBoundingClientRect().left + wrap.scrollLeft;
    }
    function activeIdx() {
      var step = cols.length > 1 ? colAt(1) - colAt(0) : 0;
      var i = step > 0 ? Math.round(wrap.scrollLeft / step) : 0;
      return Math.max(0, Math.min(cols.length - 1, i));
    }
    function markTab(i) {
      Array.prototype.forEach.call(tabs, function (b, k) {
        b.className = 'seg-btn' + (k === i ? ' on' : '');
        b.setAttribute('aria-selected', k === i ? 'true' : 'false');
      });
    }
    wrap.scrollLeft = kb.scrollX === null ? colAt(1) : kb.scrollX;
    markTab(activeIdx());
    wrap.addEventListener('scroll', function () {
      kb.scrollX = wrap.scrollLeft;
      markTab(activeIdx());
    });
    Array.prototype.forEach.call(tabs, function (b) {
      b.addEventListener('click', function () {
        var i = Number(b.getAttribute('data-idx'));
        markTab(i);
        if (typeof wrap.scrollTo === 'function') {
          wrap.scrollTo({ left: colAt(i), behavior: 'smooth' });
        } else {
          wrap.scrollLeft = colAt(i);
        }
      });
    });
  }

  /* Running timers follow the client clock; called every 30 s, no re-render. */
  function tickQueue() {
    var now = Date.now();
    Array.prototype.forEach.call(els.view.querySelectorAll('.q-time'), function (node) {
      var s = node.getAttribute('data-since');
      var e = node.getAttribute('data-eta');
      node.textContent = runTimeText(s === null ? null : Number(s), e === null ? null : Number(e), now);
    });
  }

  function findTile(tab, id) {
    if (!tab || !Array.isArray(tab.blocks)) { return null; }
    for (var i = 0; i < tab.blocks.length; i++) {
      var b = tab.blocks[i];
      if (!b || b.type !== 'tiles' || !Array.isArray(b.items)) { continue; }
      for (var j = 0; j < b.items.length; j++) {
        var t = b.items[j];
        if (t && typeof t === 'object' && String(t.id || '') === id) { return t; }
      }
    }
    return null;
  }

  /* ---------- navigation ---------- */

  /* Native Telegram BackButton only where the client supports it (WebApp 6.1+); otherwise an in-page link. */
  function hasNativeBack() {
    if (!TG || !TG.BackButton) { return false; }
    if (typeof TG.isVersionAtLeast === 'function') {
      try { return TG.isVersionAtLeast('6.1'); } catch (e) { return false; }
    }
    return false;
  }

  function setBackButton(on) {
    if (hasNativeBack()) {
      try {
        if (on) { TG.BackButton.show(); } else { TG.BackButton.hide(); }
      } catch (e) { /* ignore */ }
    }
  }

  function buildTabBar(tabs, inDetail) {
    clear(els.tabs);
    els.tabs.hidden = inDetail || tabs.length < 2;
    if (els.tabs.hidden) { return; }
    tabs.forEach(function (tab, i) {
      var btn = el('button', 'seg-btn' + (i === view.tab ? ' on' : ''), (tab && (tab.title || tab.id)) || '');
      btn.type = 'button';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', i === view.tab ? 'true' : 'false');
      btn.addEventListener('click', function () {
        view.tab = i;
        paint();
      });
      els.tabs.appendChild(btn);
    });
  }

  function paint() {
    var snap = view.snap;
    if (!snap) { return; }
    var tabs = Array.isArray(snap.tabs) ? snap.tabs : [];
    if (view.tab >= tabs.length) { view.tab = 0; }
    var tab = tabs[view.tab];

    var inDetail = view.detailId !== null;
    var tile = inDetail ? findTile(tab, view.detailId) : null;
    if (inDetail && !tile) {
      view.detailId = null;
      inDetail = false;
    }

    buildTabBar(tabs, inDetail);
    setBackButton(inDetail);
    clear(els.view);

    if (inDetail) {
      els.view.appendChild(buildDetail(tile));
    } else if (!tab) {
      els.view.appendChild(el('div', 'msg', 'Пока нет данных'));
    } else {
      var blocks = Array.isArray(tab.blocks) ? tab.blocks : [];
      var kbNode = (snap.queue && typeof snap.queue === 'object') ? buildKanban(snap.queue, Date.now()) : null;
      var placed = !kbNode;
      blocks.forEach(function (b) {
        if (!placed && b && b.type === 'tasks') {
          els.view.appendChild(kbNode);
          placed = true;
        }
        var node = buildBlock(b);
        if (node) { els.view.appendChild(node); }
      });
      if (!placed) { els.view.insertBefore(kbNode, els.view.firstChild); }
      var kbCard = els.view.querySelector('.kb');
      if (kbCard) { kbSetup(kbCard); }
      Array.prototype.forEach.call(els.view.querySelectorAll('.kb-steps-scroll'), function (node) {
        var sv = kb.stepScroll[node.getAttribute('data-key') || ''];
        if (sv) { node.scrollTop = sv; }
      });
    }
  }

  function openDetail(id) {
    view.detailId = id;
    paint();
    window.scrollTo(0, 0);
  }

  function goBack() {
    view.detailId = null;
    paint();
    window.scrollTo(0, 0);
  }

  function showMessage(text) {
    view.snap = null;
    view.detailId = null;
    els.banner.hidden = true;
    els.upd.textContent = '';
    els.tabs.hidden = true;
    setBackButton(false);
    clear(els.view);
    els.view.appendChild(el('div', 'msg', text));
  }

  /* fresh=false: same ciphertext as shown, only header and banner refresh (no kanban repaint). */
  function render(snap, offline, source, fresh) {
    view.snap = snap;
    view.offline = !!offline;
    view.source = source || '';

    var title = (typeof snap.title === 'string' && snap.title) ? snap.title : 'Дашборд';
    els.title.textContent = title;
    document.title = title;

    var gen = parseIso(snap.generated_at);
    var mark = (view.offline || !view.source) ? '' : ' · ' + view.source;
    els.upd.textContent = gen ? 'обновлено ' + fmtTime(gen) + mark : '';

    var notes = [];
    if (view.offline) { notes.push('Нет связи, показываю последний снимок'); }
    if (gen && Date.now() - gen.getTime() > STALE_MS) {
      notes.push('снимок от ' + fmtTime(gen) + ' ' + fmtDate(gen) + ', ПК может быть выключен');
    }
    els.banner.textContent = notes.join(' · ');
    els.banner.hidden = notes.length === 0;

    if (fresh !== false) { paint(); }
  }

  function handleError(e) {
    var code = e && e.code;
    if (code === 'fetch' && lastGood) { lastCt = ''; render(lastGood, true, '', true); return; }
    if (code === 'fetch') { showMessage('Нет связи с сервером. Попробуй позже.'); return; }
    if (code === 'nodata') { lastGood = null; lastCt = ''; showMessage('Снимок ещё не опубликован.'); return; }
    if (code === 'decrypt' || code === 'badkey') { lastGood = null; lastCt = ''; showMessage('Ключ не подходит'); return; }
    if (code === 'nosubtle') { showMessage('Этот браузер не умеет расшифровывать снимок.'); return; }
    showMessage('Снимок не читается');
  }

  async function load() {
    if (loading) { return; }
    loading = true;
    lastLoadAt = Date.now();
    try {
      await workerCfgReady;
      var key = readKey();
      if (!key) {
        lastGood = null;
        lastCt = '';
        showMessage('Открой дашборд по ссылке из бота');
        return;
      }
      if (!KEY_RE.test(key)) {
        lastGood = null;
        lastCt = '';
        showMessage('Ключ не подходит');
        return;
      }
      var got = await loadSnapshot(key);
      var fresh = got.ct !== lastCt || view.offline || view.source !== got.source || !view.snap;
      lastGood = got.snap;
      lastCt = got.ct;
      render(got.snap, false, got.source, fresh);
    } catch (e) {
      handleError(e);
    } finally {
      loading = false;
    }
  }

  /* Poll: 3 s when a Worker is configured and the last good source was live (Worker), else 30 s (GitHub-only, or Worker failed over to GitHub so raw is not hammered). Only while visible; load() itself skips when a fetch is in flight. */
  function pollTick() {
    if (document.visibilityState !== 'visible') { return; }
    var every = (workerUrl && view.source !== 'github') ? WORKER_REFRESH_MS : REFRESH_MS;
    if (Date.now() - lastLoadAt >= every) { load(); }
  }

  /* ---------- Telegram init ---------- */

  function stripInitParamsEk() {
    try {
      var raw = window.sessionStorage.getItem('initParams');
      if (!raw) { return; }
      var obj = JSON.parse(raw);
      if (obj && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, 'ek')) {
        delete obj.ek;
        window.sessionStorage.setItem('initParams', JSON.stringify(obj));
      }
    } catch (e) {
      /* not JSON or storage blocked */
    }
  }

  function init() {
    if (TG) {
      try { TG.ready(); } catch (e) { /* ignore */ }
      try { TG.expand(); } catch (e) { /* ignore */ }
      try { if (typeof TG.disableVerticalSwipes === 'function' && TG.isVersionAtLeast && TG.isVersionAtLeast('7.7')) { TG.disableVerticalSwipes(); } } catch (e) { /* ignore */ }
      stripInitParamsEk();
      if (typeof TG.onEvent === 'function') {
        TG.onEvent('themeChanged', applyTheme);
        TG.onEvent('activated', function () { load(); });
        TG.onEvent('visibilitychange', function (p) {
          if (!p || p.isVisible) { load(); }
        });
      }
      if (hasNativeBack() && typeof TG.BackButton.onClick === 'function') {
        TG.BackButton.onClick(goBack);
      }
    }

    applyTheme();
    if (window.matchMedia) {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      if (mq.addEventListener) { mq.addEventListener('change', applyTheme); }
    }

    document.addEventListener('visibilitychange', function () {
      if (document.visibilityState === 'visible') { load(); checkBuild(); }
    });
    workerCfgReady = tryWorkerConfig(false);
    window.setInterval(pollTick, 1000);
    window.setInterval(tickQueue, 30 * 1000);

    showMessage('Загружаю…');
    load();
    checkBuild();
  }

  init();
})();
