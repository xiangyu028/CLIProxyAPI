package api

import (
	"bytes"
)

const managementDeviceOSMarker = `data-cpa-device-os-ui="1"`

const managementDeviceOSInjectedScript = `<script data-cpa-device-os-ui="1">
(function () {
  if (window.__cpaDeviceOSUIInstalled) return;
  window.__cpaDeviceOSUIInstalled = true;

  var STORAGE_KEY = 'cpa_anthropic_oauth_device_os';
  var DEFAULT_DEVICE_OS = 'MacOS';
  var OPTIONS = [
    { value: 'MacOS', label: 'MacOS', hint: '保存为 claude-macos-<hash>-<email>.json，仅路由 MacOS 客户端（与其他同账号设备凭证共存且共享配额冷却）' },
    { value: 'Windows', label: 'Windows', hint: '保存为 claude-windows-<hash>-<email>.json，仅路由 Windows 客户端（与其他同账号设备凭证共存且共享配额冷却）' },
    { value: 'Linux', label: 'Linux', hint: '保存为 claude-linux-<hash>-<email>.json，仅路由 Linux 客户端（与其他同账号设备凭证共存且共享配额冷却）' }
  ];

  var authFileDeviceMap = Object.create(null);
  var lastAuthHeader = '';
  var activeAnthropicState = '';
  var lastSyncedState = '';
  var lastSyncedDeviceOS = null;

  function normalizeSelectedDeviceOS(val) {
    for (var i = 0; i < OPTIONS.length; i++) {
      if (OPTIONS[i].value === val) return val;
    }
    return DEFAULT_DEVICE_OS;
  }

  function getSelectedDeviceOS() {
    try {
      return normalizeSelectedDeviceOS(localStorage.getItem(STORAGE_KEY));
    } catch (_) {
      return DEFAULT_DEVICE_OS;
    }
  }

  function setSelectedDeviceOS(val) {
    val = normalizeSelectedDeviceOS(val);
    try {
      localStorage.setItem(STORAGE_KEY, val);
    } catch (_) {}
    document.querySelectorAll('[data-cpa-device-os-picker="1"]').forEach(syncPickerUI);
    syncActiveSessionDeviceOS(val);
  }

  function optionFor(val) {
    for (var i = 0; i < OPTIONS.length; i++) {
      if (OPTIONS[i].value === val) return OPTIONS[i];
    }
    return OPTIONS[0];
  }

  function extractStateFromModal(modal) {
    if (!modal) return '';
    try {
      var nodes = modal.querySelectorAll('[title*="state="], a[href*="state="]');
      for (var i = 0; i < nodes.length; i++) {
        var raw = nodes[i].getAttribute('title') || nodes[i].getAttribute('href') || '';
        if (raw.indexOf('claude.ai/oauth/authorize') === -1) continue;
        var u = new URL(raw);
        var st = u.searchParams.get('state');
        if (st) return st;
      }
    } catch (_) {}
    return '';
  }

  function currentModalState() {
    var pickers = document.querySelectorAll('[data-cpa-device-os-picker="1"]');
    for (var i = 0; i < pickers.length; i++) {
      var st = extractStateFromModal(pickers[i].parentElement);
      if (st) return st;
    }
    return activeAnthropicState;
  }

  function setPickerStatus(text, isErr) {
    document.querySelectorAll('[data-cpa-device-os-picker="1"] .cpa-dos-status').forEach(function (el) {
      el.textContent = text || '';
      el.style.color = isErr ? '#dc2626' : '#16a34a';
    });
  }

  function syncActiveSessionDeviceOS(val) {
    var st = currentModalState();
    if (!st || !lastAuthHeader) return;
    if (st === lastSyncedState && val === lastSyncedDeviceOS) return;
    var reqBody = JSON.stringify({ state: st, device_os: val });
    setPickerStatus('同步中…', false);
    origFetch.call(window, '/v8/management/oauth/session-device-os', {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': lastAuthHeader
      },
      body: reqBody
    }).then(function (resp) {
      if (resp.ok) {
        lastSyncedState = st;
        lastSyncedDeviceOS = val;
        setPickerStatus('✓ 当前会话已绑定: ' + val, false);
      } else {
        setPickerStatus('会话同步失败 (' + resp.status + ')', true);
      }
    }).catch(function () {
      setPickerStatus('会话同步失败', true);
    });
  }

  function isAnthropicAuthURLPath(urlStr) {
    if (!urlStr) return false;
    try {
      var u = new URL(urlStr, window.location.origin);
      var p = u.pathname || '';
      if (p.endsWith('/anthropic-auth-url')) return true;
      if (p.endsWith('/oauth/auth-url')) {
        var prov = (u.searchParams.get('provider') || '').toLowerCase();
        if (prov === 'anthropic' || prov === 'claude') return true;
      }
      return false;
    } catch (_) {
      return false;
    }
  }

  function isTargetedRecoveryQuery(u) {
    return !!(u.searchParams.get('name') || u.searchParams.get('auth_index') || u.searchParams.get('target_auth_id') || u.searchParams.get('auth_id'));
  }

  function appendDeviceOSToURL(urlStr) {
    var sel = getSelectedDeviceOS();
    if (!sel) return urlStr;
    try {
      var u = new URL(urlStr, window.location.origin);
      if (isTargetedRecoveryQuery(u)) return urlStr;
      if (!u.searchParams.has('device_os') && !u.searchParams.has('device-os')) {
        u.searchParams.set('device_os', sel);
      }
      if (/^https?:\/\//i.test(urlStr)) return u.toString();
      return u.pathname + u.search + u.hash;
    } catch (_) {
      return urlStr;
    }
  }

  function maybeInjectDeviceOSIntoPostBody(urlStr, body) {
    var sel = getSelectedDeviceOS();
    if (!sel || typeof body !== 'string') return body;
    try {
      var u = new URL(urlStr, window.location.origin);
      if (!(u.pathname || '').endsWith('/oauth/auth-url')) return body;
      if (isTargetedRecoveryQuery(u)) return body;
      var parsed = JSON.parse(body);
      if (!parsed || typeof parsed !== 'object') return body;
      var prov = String(parsed.provider || u.searchParams.get('provider') || '').toLowerCase();
      if (prov !== 'anthropic' && prov !== 'claude') return body;
      if (parsed.name || parsed.auth_index || parsed.target_auth_id || parsed.auth_id) return body;
      if (!parsed.device_os && !parsed['device-os']) {
        parsed.device_os = sel;
        return JSON.stringify(parsed);
      }
    } catch (_) {}
    return body;
  }

  function ingestResponseText(urlStr, text) {
    if (!urlStr || !text) return;
    try {
      var u = new URL(urlStr, window.location.origin);
      var p = u.pathname || '';
      if (isAnthropicAuthURLPath(urlStr) || p.endsWith('/oauth/auth-url')) {
        var authResp = JSON.parse(text);
        if (authResp && authResp.state && typeof authResp.url === 'string' && authResp.url.indexOf('claude.ai/oauth/authorize') !== -1) {
          activeAnthropicState = authResp.state;
          lastSyncedState = authResp.state;
          lastSyncedDeviceOS = authResp.device_os || '';
          scheduleMount();
        }
        return;
      }
      if (p.endsWith('/auth-files') || p.endsWith('/credentials')) {
        var parsed = JSON.parse(text);
        var files = Array.isArray(parsed && parsed.files) ? parsed.files : (Array.isArray(parsed && parsed.credentials) ? parsed.credentials : []);
        var changed = false;
        for (var i = 0; i < files.length; i++) {
          var f = files[i];
          if (!f || !f.name) continue;
          var dos = f.device_os || '';
          if (!dos && /^claude-(macos|windows|linux)-/i.test(f.name)) {
            var m = f.name.match(/^claude-(macos|windows|linux)-/i);
            if (m) dos = m[1].toLowerCase() === 'macos' ? 'MacOS' : (m[1].toLowerCase() === 'windows' ? 'Windows' : 'Linux');
          }
          if (dos && authFileDeviceMap[f.name] !== dos) {
            authFileDeviceMap[f.name] = dos;
            changed = true;
          }
        }
        if (changed) scheduleMount();
      }
    } catch (_) {}
  }

  var origFetch = typeof window.fetch === 'function' ? window.fetch.bind(window) : null;

  // Patch XMLHttpRequest (used by axios in management.html)
  var origOpen = XMLHttpRequest.prototype.open;
  var origSetHeader = XMLHttpRequest.prototype.setRequestHeader;
  var origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (method, url) {
    this.__cpaMethod = String(method || 'GET').toUpperCase();
    var targetURL = typeof url === 'string' ? url : String(url || '');
    if (this.__cpaMethod === 'GET' && isAnthropicAuthURLPath(targetURL)) {
      targetURL = appendDeviceOSToURL(targetURL);
    }
    this.__cpaURL = targetURL;
    var args = Array.prototype.slice.call(arguments);
    args[1] = targetURL;
    return origOpen.apply(this, args);
  };
  XMLHttpRequest.prototype.setRequestHeader = function (name, value) {
    if (String(name || '').toLowerCase() === 'authorization' && value) {
      lastAuthHeader = String(value);
    }
    return origSetHeader.apply(this, arguments);
  };
  XMLHttpRequest.prototype.send = function (body) {
    var xhr = this;
    if (xhr.__cpaMethod === 'POST' && typeof body === 'string') {
      body = maybeInjectDeviceOSIntoPostBody(xhr.__cpaURL, body);
    }
    if (xhr.__cpaURL && (xhr.__cpaURL.indexOf('/oauth/auth-url') !== -1 || xhr.__cpaURL.indexOf('/anthropic-auth-url') !== -1 || xhr.__cpaURL.indexOf('/auth-files') !== -1 || xhr.__cpaURL.indexOf('/credentials') !== -1)) {
      xhr.addEventListener('load', function () {
        if (xhr.status >= 200 && xhr.status < 300 && typeof xhr.responseText === 'string') {
          ingestResponseText(xhr.__cpaURL, xhr.responseText);
        }
      });
    }
    return origSend.call(this, body);
  };

  if (origFetch) {
    window.fetch = function (input, init) {
      var reqURL = typeof input === 'string' ? input : (input && input.url ? input.url : '');
      var method = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
      if (init && init.headers) {
        try {
          var hdrs = new Headers(init.headers);
          var authHdr = hdrs.get('authorization');
          if (authHdr) lastAuthHeader = authHdr;
        } catch (_) {}
      }
      var nextInput = input;
      var nextInit = init;
      if (method === 'GET' && isAnthropicAuthURLPath(reqURL) && typeof input === 'string') {
        nextInput = appendDeviceOSToURL(reqURL);
      } else if (method === 'POST' && nextInit && typeof nextInit.body === 'string') {
        var newBody = maybeInjectDeviceOSIntoPostBody(reqURL, nextInit.body);
        if (newBody !== nextInit.body) {
          nextInit = Object.assign({}, nextInit, { body: newBody });
        }
      }
      var p = origFetch(nextInput, nextInit);
      if (reqURL && (reqURL.indexOf('/oauth/auth-url') !== -1 || reqURL.indexOf('/anthropic-auth-url') !== -1 || reqURL.indexOf('/auth-files') !== -1 || reqURL.indexOf('/credentials') !== -1)) {
        p.then(function (resp) {
          try {
            if (resp && resp.ok) {
              resp.clone().text().then(function (txt) { ingestResponseText(reqURL, txt); }).catch(function () {});
            }
          } catch (_) {}
        }).catch(function () {});
      }
      return p;
    };
  }

  function ensureStyles() {
    if (document.getElementById('cpa-device-os-style')) return;
    var style = document.createElement('style');
    style.id = 'cpa-device-os-style';
    style.textContent = [
      '.cpa-dos-box{margin:0 0 16px;padding:12px 14px;border-radius:12px;border:1px solid rgba(128,128,128,.22);background:rgba(128,128,128,.05);font-size:12px;line-height:1.45;}',
      '.cpa-dos-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;flex-wrap:wrap;}',
      '.cpa-dos-title{font-weight:600;font-size:13px;}',
      '.cpa-dos-status{font-size:11px;font-weight:500;}',
      '.cpa-dos-pills{display:flex;flex-wrap:wrap;gap:6px;}',
      '.cpa-dos-pill{appearance:none;border:1px solid rgba(128,128,128,.3);background:transparent;color:inherit;border-radius:999px;padding:4px 11px;font-size:12px;font-weight:500;cursor:pointer;transition:all .15s ease;}',
      '.cpa-dos-pill:hover{border-color:#d97706;}',
      '.cpa-dos-pill[aria-pressed="true"]{background:#d97706;border-color:#d97706;color:#fff;}',
      '.cpa-dos-hint{margin-top:8px;opacity:.75;font-size:11px;word-break:break-word;}',
      '.cpa-dos-badge{display:inline-flex;align-items:center;margin-left:6px;padding:1px 7px;border-radius:999px;font-size:11px;font-weight:600;background:rgba(217,119,6,.16);color:#d97706;border:1px solid rgba(217,119,6,.35);vertical-align:middle;}'
    ].join('');
    document.head.appendChild(style);
  }

  function syncPickerUI(box) {
    var sel = getSelectedDeviceOS();
    box.querySelectorAll('.cpa-dos-pill').forEach(function (btn) {
      btn.setAttribute('aria-pressed', btn.getAttribute('data-val') === sel ? 'true' : 'false');
    });
    var hintEl = box.querySelector('.cpa-dos-hint');
    if (hintEl) hintEl.textContent = optionFor(sel).hint;
  }

  function buildPickerElement() {
    ensureStyles();
    var box = document.createElement('div');
    box.className = 'cpa-dos-box';
    box.setAttribute('data-cpa-device-os-picker', '1');

    var head = document.createElement('div');
    head.className = 'cpa-dos-head';
    var title = document.createElement('span');
    title.className = 'cpa-dos-title';
    title.textContent = 'Device OS 绑定';
    var status = document.createElement('span');
    status.className = 'cpa-dos-status';
    head.appendChild(title);
    head.appendChild(status);
    box.appendChild(head);

    var pills = document.createElement('div');
    pills.className = 'cpa-dos-pills';
    OPTIONS.forEach(function (opt) {
      var btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'cpa-dos-pill';
      btn.setAttribute('data-val', opt.value);
      btn.textContent = opt.label;
      btn.addEventListener('click', function (ev) {
        ev.preventDefault();
        ev.stopPropagation();
        setSelectedDeviceOS(opt.value);
      });
      pills.appendChild(btn);
    });
    box.appendChild(pills);

    var hint = document.createElement('div');
    hint.className = 'cpa-dos-hint';
    box.appendChild(hint);

    syncPickerUI(box);
    return box;
  }

  function mountInAnthropicModal() {
    // Locate the Anthropic OAuth modal by finding the exact "Anthropic OAuth" heading
    var candidates = document.querySelectorAll('h1, h2, h3, h4, div, span');
    for (var i = 0; i < candidates.length; i++) {
      var el = candidates[i];
      if (el.childElementCount > 0) continue;
      if ((el.textContent || '').trim() !== 'Anthropic OAuth') continue;
      // Walk up until we find the modal container that holds the <ol> steps list
      var container = el.parentElement;
      var ol = null;
      for (var depth = 0; container && depth < 8; depth++, container = container.parentElement) {
        ol = container.querySelector('ol');
        if (ol) break;
      }
      if (!container || !ol || !ol.parentNode) continue;
      if (!container.querySelector('[data-cpa-device-os-picker="1"]')) {
        var picker = buildPickerElement();
        ol.parentNode.insertBefore(picker, ol);
      }
      // If modal already has a live OAuth state, ensure backend session matches selected device
      var st = extractStateFromModal(container) || activeAnthropicState;
      var sel = getSelectedDeviceOS();
      if (st && st !== lastSyncedState) {
        if (sel) {
          syncActiveSessionDeviceOS(sel);
        } else {
          lastSyncedState = st;
          lastSyncedDeviceOS = '';
        }
      } else if (st && sel) {
        setPickerStatus('✓ 当前会话已绑定: ' + sel, false);
      }
    }
  }

  function mountAuthFileBadges() {
    var names = Object.keys(authFileDeviceMap);
    if (!names.length) return;
    ensureStyles();
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null);
    var node;
    while ((node = walker.nextNode())) {
      var txt = (node.nodeValue || '').trim();
      if (!txt || !authFileDeviceMap[txt]) continue;
      var parent = node.parentElement;
      if (!parent || parent.getAttribute('data-cpa-dos-badged') === txt) continue;
      if (parent.closest('[data-cpa-device-os-picker="1"]')) continue;
      parent.setAttribute('data-cpa-dos-badged', txt);
      var badge = document.createElement('span');
      badge.className = 'cpa-dos-badge';
      badge.textContent = authFileDeviceMap[txt];
      badge.title = 'device_os: ' + authFileDeviceMap[txt];
      parent.appendChild(badge);
    }
  }

  var scheduled = false;
  function scheduleMount() {
    if (scheduled) return;
    scheduled = true;
    window.requestAnimationFrame(function () {
      scheduled = false;
      mountInAnthropicModal();
      mountAuthFileBadges();
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scheduleMount);
  } else {
    scheduleMount();
  }

  var observer = new MutationObserver(scheduleMount);
  function startObserver() {
    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true });
      scheduleMount();
    } else {
      window.setTimeout(startObserver, 50);
    }
  }
  startObserver();
})();
</script>`

// injectManagementDeviceOSUI appends the native Device OS selector enhancement
// into management.html right before </body> (idempotent if already present).
// NOTE: Do NOT index into bytes.ToLower(html) — UTF-8 case folding changes byte
// lengths for certain multi-byte code points (e.g. U+0130, U+212A), which would
// shift the byte offset into an earlier tag such as <style>.
func injectManagementDeviceOSUI(html []byte) []byte {
	if bytes.Contains(html, []byte(managementDeviceOSMarker)) {
		return html
	}
	script := []byte(managementDeviceOSInjectedScript)
	idx := bytes.LastIndex(html, []byte("</body>"))
	if idx < 0 {
		idx = bytes.LastIndex(html, []byte("</BODY>"))
	}
	if idx >= 0 {
		out := make([]byte, 0, len(html)+len(script)+1)
		out = append(out, html[:idx]...)
		out = append(out, '\n')
		out = append(out, script...)
		out = append(out, html[idx:]...)
		return out
	}
	out := make([]byte, 0, len(html)+len(script)+1)
	out = append(out, html...)
	out = append(out, '\n')
	out = append(out, script...)
	return out
}
