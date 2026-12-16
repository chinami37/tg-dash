/* ELNERA mini-app: boot-time key capture.
 * Loaded first, synchronously, before the Telegram SDK, so the SDK never sees ek in location.hash.
 * Never logs the key. */
(function () {
  'use strict';

  var DEFAULT_DASH = 'marketing';
  var DASH_RE = /^[a-z][a-z0-9_]{1,31}$/;
  var KEY_RE = /^[A-Za-z0-9_-]{43}$/;
  var boot = { dash: DEFAULT_DASH, theme: null };

  function safeDecode(value) {
    try {
      return decodeURIComponent(value);
    } catch (e) {
      return '';
    }
  }

  try {
    var raw = (window.location.hash || '').replace(/^#/, '');
    var parts = raw ? raw.split('&') : [];
    var kept = [];
    var ek = null;
    var dash = null;
    var theme = null;

    for (var i = 0; i < parts.length; i++) {
      var part = parts[i];
      if (part === '') {
        continue;
      }
      var eq = part.indexOf('=');
      var name = eq === -1 ? part : part.slice(0, eq);
      var value = eq === -1 ? '' : part.slice(eq + 1);

      if (name === 'ek') {
        if (ek === null) {
          ek = value;
        }
        continue;
      }
      if (name === 'd') {
        dash = safeDecode(value);
      } else if (name === 'th') {
        theme = safeDecode(value);
      }
      kept.push(part);
    }

    if (dash === null || !DASH_RE.test(dash)) {
      dash = DEFAULT_DASH;
    }

    if (ek !== null) {
      if (KEY_RE.test(ek)) {
        try {
          window.localStorage.setItem('elnera.dash.key.' + dash, ek);
        } catch (e) {
          /* storage blocked: the page shows the "open from bot" screen */
        }
      }
      try {
        var url = window.location.pathname + window.location.search +
          (kept.length ? '#' + kept.join('&') : '');
        window.history.replaceState(window.history.state, '', url);
      } catch (e) {
        /* ignore */
      }
    }

    boot.dash = dash;
    boot.theme = (theme === 'light' || theme === 'dark') ? theme : null;
  } catch (e) {
    /* keep defaults */
  }

  window.ELNERA_BOOT = boot;
})();
