// Caslink — application JavaScript
// Runs without any bundler. No CDN dependencies.

(function () {
  'use strict';

  function appPath(path) {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return path;
    var baseMeta = document.querySelector('meta[name="base-url"]');
    var base = baseMeta ? baseMeta.getAttribute('content') || '' : '';
    base = base.replace(/\/$/, '');
    var target = String(path);
    if (base && (target === base || target.indexOf(base + '/') === 0)) return target;
    return base + '/' + target.replace(/^\/+/, '');
  }

  function metaContent(name) {
    var meta = document.querySelector('meta[name="' + name + '"]');
    return meta ? meta.getAttribute('content') || '' : '';
  }

  function submitters(form) {
    return Array.prototype.filter.call(form.elements, function (control) {
      return (control.tagName === 'BUTTON' || control.tagName === 'INPUT') && control.type === 'submit';
    });
  }

  function setBusy(form, busy) {
    submitters(form).forEach(function (button) {
      var isInput = button.tagName === 'INPUT';
      if (busy) {
        if (!button.__caslinkSubmitState) {
          button.__caslinkSubmitState = {
            value: isInput ? button.value : '',
            children: isInput ? null : Array.prototype.map.call(button.childNodes, function (node) { return node.cloneNode(true); }),
            ariaBusy: button.getAttribute('aria-busy'),
            ariaDisabled: button.getAttribute('aria-disabled'),
            minWidth: button.style.minWidth
          };
          var width = button.getBoundingClientRect().width;
          if (width > 0) button.style.minWidth = width + 'px';
        }
        button.setAttribute('aria-busy', 'true');
        button.setAttribute('aria-disabled', 'true');
        if (button.dataset.loadingText) {
          if (isInput) {
            button.value = button.dataset.loadingText;
          } else {
            button.textContent = button.dataset.loadingText;
          }
        }
      } else {
        var state = button.__caslinkSubmitState;
        if (!state) return;
        if (isInput) {
          button.value = state.value;
        } else if (state.children) {
          while (button.firstChild) button.removeChild(button.firstChild);
          state.children.forEach(function (node) { button.appendChild(node.cloneNode(true)); });
        }
        if (state.ariaBusy === null) button.removeAttribute('aria-busy');
        else button.setAttribute('aria-busy', state.ariaBusy);
        if (state.ariaDisabled === null) button.removeAttribute('aria-disabled');
        else button.setAttribute('aria-disabled', state.ariaDisabled);
        button.style.minWidth = state.minWidth;
        delete button.__caslinkSubmitState;
      }
    });
    if (busy) form.dataset.submitting = 'true';
    else delete form.dataset.submitting;
  }

  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form || form.tagName !== 'FORM') return;
    var method = form.method.toLowerCase();
    if (method === 'dialog' || (method !== 'get' && method !== 'post')) return;
    if (form.hasAttribute('data-confirm') && !form.hasAttribute('data-confirmed')) return;
    if (form.dataset.submitting) {
      event.preventDefault();
      return;
    }
    setBusy(form, true);
  }, true);

  window.addEventListener('pageshow', function (event) {
    if (!event.persisted) return;
    document.querySelectorAll('form[data-submitting]').forEach(function (form) {
      setBusy(form, false);
    });
  });

  function showSessionExpiredDialog() {
    var dialog = document.getElementById('session-expired-dialog');
    if (!dialog || dialog.open) return;
    if (typeof dialog.showModal === 'function') {
      dialog.showModal();
      var loginLink = dialog.querySelector('[data-session-expired-login]');
      if (loginLink) loginLink.focus();
      return;
    }
    var login = dialog.querySelector('[data-session-expired-login]');
    if (login) window.location.assign(login.href);
  }

  function requestUsesBearer(input, init) {
    var headers = init && init.headers;
    if (!headers && window.Request && input instanceof window.Request) headers = input.headers;
    var authorization = '';
    if (window.Headers && headers instanceof window.Headers) authorization = headers.get('Authorization') || '';
    else if (headers && typeof headers === 'object') authorization = headers.Authorization || headers.authorization || '';
    return /^Bearer\s/i.test(authorization);
  }

  document.addEventListener('DOMContentLoaded', function () {
    if (new URLSearchParams(window.location.search).get('session_expired') === '1') showSessionExpiredDialog();
    var dialog = document.getElementById('session-expired-dialog');
    if (dialog) dialog.addEventListener('cancel', function (event) { event.preventDefault(); });
  });

  function updateNavigationMode() {
    var root = document.documentElement;
    var navigation = document.querySelector('.site-header .nav-links');
    if (!navigation || window.innerWidth < 768) {
      root.classList.remove('nav-collapsed');
      return;
    }
    root.classList.toggle('nav-collapsed', navigation.scrollWidth > navigation.clientWidth);
  }

  document.addEventListener('DOMContentLoaded', updateNavigationMode);
  window.addEventListener('resize', updateNavigationMode);

  var toastQueue = [];
  var activeToasts = [];
  var toastLimit = 5;
  var toastSequence = 0;

  function toastDuration(type, container) {
    if (type === 'error') return 0;
    var attribute = type === 'warning' ? 'data-toast-warning-duration' : 'data-toast-duration';
    var fallback = type === 'warning' ? 5 : 3;
    var seconds = Number(container.getAttribute(attribute));
    return Number.isFinite(seconds) && seconds > 0 ? seconds * 1000 : fallback * 1000;
  }

  function dismissToast(id) {
    var index = activeToasts.findIndex(function (entry) { return entry.id === id; });
    if (index < 0) {
      var queued = toastQueue.findIndex(function (entry) { return entry.id === id; });
      if (queued >= 0) toastQueue.splice(queued, 1);
      return;
    }
    var entry = activeToasts[index];
    activeToasts.splice(index, 1);
    if (entry.timer) window.clearTimeout(entry.timer);
    entry.element.classList.add('toast-removing');
    window.setTimeout(function () { entry.element.remove(); }, 200);
    renderToastQueue();
  }

  function renderToastQueue() {
    var container = document.getElementById('toast-container');
    if (!container) return;
    while (activeToasts.length < toastLimit && toastQueue.length) {
      var entry = toastQueue.shift();
      activeToasts.unshift(entry);
      container.prepend(entry.element);
      startToastTimer(entry);
    }
  }

  function startToastTimer(entry) {
    if (!entry || entry.remaining <= 0 || entry.paused) return;
    entry.startedAt = Date.now();
    entry.timer = window.setTimeout(function () { dismissToast(entry.id); }, entry.remaining);
  }

  function showToast(message, type) {
    type = ['success', 'error', 'warning', 'info'].indexOf(type) >= 0 ? type : 'info';
    var container = document.getElementById('toast-container');
    if (!container) return '';
    var id = 'toast-' + (++toastSequence);
    var toast = document.createElement('div');
    toast.className = 'toast toast-' + type;
    toast.setAttribute('role', type === 'error' ? 'alert' : 'status');
    toast.setAttribute('aria-live', type === 'error' ? 'assertive' : 'polite');
    var icon = document.createElement('span');
    icon.className = 'toast-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = ({ success: '✓', error: '✕', warning: '⚠', info: 'ℹ' })[type];
    var text = document.createElement('span');
    text.className = 'toast-message';
    text.textContent = String(message);
    var close = document.createElement('button');
    close.className = 'toast-close';
    close.type = 'button';
    close.setAttribute('aria-label', container.getAttribute('data-toast-close-label') || 'Dismiss');
    close.textContent = '×';
    var progress = document.createElement('span');
    progress.className = 'toast-progress';
    progress.setAttribute('aria-hidden', 'true');
    toast.append(icon, text, close, progress);
    var entry = { id: id, element: toast, remaining: toastDuration(type, container), timer: null, startedAt: 0, paused: false };
    close.addEventListener('click', function (event) { event.stopPropagation(); dismissToast(id); });
    toast.addEventListener('click', function () { dismissToast(id); });
    toast.addEventListener('mouseenter', function () {
      if (!entry.timer) return;
      window.clearTimeout(entry.timer);
      entry.timer = null;
      entry.remaining = Math.max(0, entry.remaining - (Date.now() - entry.startedAt));
      entry.paused = true;
    });
    toast.addEventListener('mouseleave', function () {
      entry.paused = false;
      startToastTimer(entry);
    });
    toastQueue.push(entry);
    renderToastQueue();
    return id;
  }

  function dismissAllToasts() {
    toastQueue = [];
    activeToasts.slice().forEach(function (entry) { dismissToast(entry.id); });
  }

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && activeToasts.length) dismissToast(activeToasts[0].id);
  });
  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;

  function offlineStrings() {
    var indicator = document.getElementById('offline-indicator');
    return {
      title: indicator && indicator.getAttribute('data-offline-title') || 'Offline',
      heading: indicator && indicator.getAttribute('data-offline-heading') || 'You are offline',
      message: indicator && indicator.getAttribute('data-offline-message') || 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
      reload: indicator && indicator.getAttribute('data-offline-reload') || 'Try again'
    };
  }

  function showBootRecoveryError() {
    var strings = offlineStrings();
    document.title = strings.title;
    document.body.className = 'page-offline';
    document.body.replaceChildren();
    var main = document.createElement('main');
    var heading = document.createElement('h1');
    var message = document.createElement('p');
    var link = document.createElement('a');
    heading.textContent = strings.heading;
    message.textContent = strings.message;
    link.className = 'btn btn-primary';
    link.href = appPath('/');
    link.textContent = strings.reload;
    main.append(heading, message, link);
    document.body.append(main);
  }

  function recoverStalledBoot() {
    var recovered;
    try {
      recovered = sessionStorage.getItem('caslink_recovered') === '1';
    } catch (e) {
      showBootRecoveryError();
      return;
    }
    if (recovered) {
      showBootRecoveryError();
      return;
    }
    try {
      sessionStorage.setItem('caslink_recovered', '1');
    } catch (e) {
      showBootRecoveryError();
      return;
    }
    var cleanup = [];
    if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
      cleanup.push(navigator.serviceWorker.getRegistrations().then(function (registrations) {
        return Promise.all(registrations.map(function (registration) { return registration.unregister(); }));
      }));
    }
    if (window.caches && window.caches.keys) {
      cleanup.push(window.caches.keys().then(function (names) {
        return Promise.all(names.map(function (name) { return window.caches.delete(name); }));
      }));
    }
    Promise.race([
      Promise.all(cleanup),
      new Promise(function (resolve) { window.setTimeout(resolve, 1000); })
    ]).then(function () { window.location.reload(); }, function () { window.location.reload(); });
  }

  var bootRecoveryTimer = window.setTimeout(recoverStalledBoot, 10000);
  function markInitialRenderComplete() {
    window.clearTimeout(bootRecoveryTimer);
    try { sessionStorage.removeItem('caslink_recovered'); } catch (e) {}
  }
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', markInitialRenderComplete, { once: true });
  } else {
    markInitialRenderComplete();
  }

  // The checkbox-driven drawers work without JavaScript; Escape is an enhancement.
  document.addEventListener('keydown', function (event) {
    if (event.key !== 'Escape') return;
    var toggle = document.querySelector('.nav-toggle:checked, .admin-nav-toggle:checked');
    if (toggle) {
      toggle.checked = false;
      toggle.dispatchEvent(new Event('change', { bubbles: true }));
      toggle.focus();
      return;
    }
    var dropdown = document.querySelector('.header-dropdown[open]');
    if (dropdown) {
      dropdown.open = false;
      var summary = dropdown.querySelector(':scope > summary');
      if (summary) summary.focus();
    }
  });

  // ---- CSRF injection for fetch() ------------------------------------

  function getCSRFToken() {
    // 1. Try <meta name="csrf-token"> (server-rendered)
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) return meta.getAttribute('content');
    // 2. Try cookie
    var match = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : '';
  }

  // Patch global fetch to add CSRF header on same-origin state-mutating calls.
  var _origFetch = window.fetch;
  var pwaBuildRequestsPending = 0;
  window.fetch = function (input, init) {
    init = Object.assign({}, init || {});
    if (window.Request && input instanceof window.Request) {
      if (!init.method) init.method = input.method;
      if (!init.signal) init.signal = input.signal;
      if (!init.headers) init.headers = new Headers(input.headers);
    }
    var bearerRequest = requestUsesBearer(input, init);
    var method = (init.method || 'GET').toUpperCase();
    var safeMethods = ['GET', 'HEAD', 'OPTIONS', 'TRACE'];

    if (safeMethods.indexOf(method) === -1) {
      // Only inject if not already set and not a Bearer-auth call.
      init.headers = init.headers || {};
      var headers = init.headers;
      var hasAuth = false;
      if (headers instanceof Headers) {
        hasAuth = headers.has('Authorization');
        if (!hasAuth && !headers.has('X-CSRF-Token')) {
          headers.set('X-CSRF-Token', getCSRFToken());
        }
      } else if (typeof headers === 'object') {
        hasAuth = !!(headers['Authorization'] || headers['authorization']);
        if (!hasAuth && !headers['X-CSRF-Token']) {
          headers['X-CSRF-Token'] = getCSRFToken();
        }
      }
    }
    var priorSignal = init.signal;
    var sameOriginRequest = isSameOriginRequest(input);
    var buildRequestFinished = false;
    if (sameOriginRequest) pwaBuildRequestsPending++;
    function finishBuildRequest() {
      if (!sameOriginRequest || buildRequestFinished) return;
      buildRequestFinished = true;
      pwaBuildRequestsPending = Math.max(0, pwaBuildRequestsPending - 1);
      if (pwaBuildRequestsPending !== 0 || !pwaBuildChangePending || pwaSensitiveActionPending) return;
      var pending = pwaBuildChangePending;
      pwaBuildChangePending = null;
      checkBuild(pending.response);
    }
    var retryableMethod = safeMethods.indexOf(method) !== -1;
    var replayableBody = !(init.body && typeof init.body.getReader === 'function') &&
      !(window.Request && input instanceof window.Request && input.body && !retryableMethod);
    var requestTemplate = null;
    if (window.Request && input instanceof window.Request && replayableBody) {
      try { requestTemplate = input.clone(); } catch (error) { return Promise.reject(error); }
    }

    function fetchAttempt(attempt) {
      var requestInit = Object.assign({}, init);
      var controller = window.AbortController ? new AbortController() : null;
      var priorAbort = null;
      var timeout = null;
      var timedOut = false;
      if (controller) {
        if (priorSignal) {
          priorAbort = function () { controller.abort(); };
          if (priorSignal.aborted) controller.abort();
          else priorSignal.addEventListener('abort', priorAbort, { once: true });
        }
        requestInit.signal = controller.signal;
        timeout = window.setTimeout(function () {
          timedOut = true;
          controller.abort();
        }, 30000);
      }

      function cleanup() {
        if (timeout) window.clearTimeout(timeout);
        if (priorSignal && priorAbort) priorSignal.removeEventListener('abort', priorAbort);
      }

      function retry(delay) {
        cleanup();
        setServerReconnectState('request', true);
        return waitForReconnect(delay, priorSignal).then(function () {
          return fetchAttempt(attempt + 1);
        });
      }

      var requestInput = requestTemplate ? requestTemplate.clone() : input;
      var networkRequest = _origFetch.call(window, requestInput, requestInit).catch(function (error) {
        cleanup();
        if (!sameOriginRequest || (priorSignal && priorSignal.aborted)) throw error;
        setServerReconnectState('request', true);
        if (retryableMethod && (timedOut || error.name === 'TypeError' || error.name === 'AbortError')) {
          return waitForReconnect(reconnectDelay(attempt, ''), priorSignal).then(function () {
            return fetchAttempt(attempt + 1);
          });
        }
        throw error;
      });

      return networkRequest.then(function (response) {
        var sameOriginResponse = isSameOriginResponse(response);
        var restartStatus = response.status === 502 || response.status === 503 || response.status === 504;
        // The server sets this marker before maintenance-mode requests reach their handlers.
        var maintenanceRejectedRequest = response.status === 503 && response.headers && response.headers.get('X-Maintenance-Mode') === 'true';
        if (sameOriginResponse && restartStatus && (retryableMethod || (maintenanceRejectedRequest && replayableBody))) {
          return retry(reconnectDelay(attempt, response.headers && response.headers.get('Retry-After')));
        }
        cleanup();
        if (!bearerRequest && response.headers && response.headers.get('X-Caslink-Session-Expired') === 'true') {
          showSessionExpiredDialog();
        }
        if (sameOriginResponse) {
          setServerReconnectState('request', restartStatus);
          watchBuildAfterResponse(response, finishBuildRequest);
        } else {
          finishBuildRequest();
        }
        return response;
      }, function (error) {
        finishBuildRequest();
        throw error;
      });
    }

    return fetchAttempt(0);
  };

  function reconnectDelay(attempt, retryAfter) {
    var base = Math.min(30000, 1000 * Math.pow(2, Math.min(attempt, 5)));
    var jittered = Math.min(30000, base + Math.random() * Math.min(5000, base / 2));
    var maxRetryAfter = 15 * 60 * 1000;
    var serverDelay = 0;
    if (retryAfter) {
      var seconds = Number(retryAfter);
      if (/^\d+$/.test(retryAfter) && Number.isFinite(seconds)) {
        serverDelay = Math.min(maxRetryAfter, seconds * 1000);
      } else {
        var retryAt = Date.parse(retryAfter);
        serverDelay = Number.isFinite(retryAt) ? Math.min(maxRetryAfter, Math.max(0, retryAt - Date.now())) : 0;
      }
    }
    return Math.max(jittered, serverDelay);
  }

  function waitForReconnect(delay, signal) {
    return new Promise(function (resolve, reject) {
      var deadline = Date.now() + delay;
      var timer = null;
      function cleanup() {
        if (timer) window.clearTimeout(timer);
        if (signal) signal.removeEventListener('abort', abort);
      }
      function abort() {
        cleanup();
        var error = new Error('The request was aborted');
        error.name = 'AbortError';
        reject(error);
      }
      function wait() {
        var remaining = deadline - Date.now();
        if (remaining <= 0) {
          cleanup();
          resolve();
          return;
        }
        timer = window.setTimeout(wait, Math.min(remaining, 2147483647));
      }
      if (signal) {
        if (signal.aborted) {
          abort();
          return;
        }
        signal.addEventListener('abort', abort, { once: true });
      }
      wait();
    });
  }

  function watchBuildAfterResponse(response, finishRequest) {
    var reloadTimer = null;
    var checked = false;
    function scheduleCheck() {
      if (reloadTimer) window.clearTimeout(reloadTimer);
      reloadTimer = window.setTimeout(function () {
        reloadTimer = null;
        if (checked) return;
        checked = true;
        if (finishRequest) finishRequest();
        checkBuild(response);
      }, 0);
    }
    ['json', 'text', 'blob', 'arrayBuffer', 'formData'].forEach(function (reader) {
      if (typeof response[reader] !== 'function') return;
      var original = response[reader].bind(response);
      response[reader] = function () {
        if (reloadTimer) window.clearTimeout(reloadTimer);
        return original.apply(null, arguments).then(function (value) {
          var data = value && (value.data || value);
          if (reader === 'json' && data && (data.token || data.secret || data.recovery_keys_saved_required || data.recovery_keys)) {
            holdPWAUpdate();
          }
          scheduleCheck();
          return value;
        }, function (error) {
          scheduleCheck();
          throw error;
        });
      };
    });
    if (response.body && typeof response.body.getReader === 'function') {
      var body = response.body;
      var originalGetReader = body.getReader.bind(body);
      var eventStream = /text\/event-stream/i.test(response.headers.get('Content-Type') || '');
      var eventStreamDecoder = eventStream && window.TextDecoder ? new TextDecoder() : null;
      var eventStreamState = { buffer: '', pendingCR: false, hasData: false };
      body.getReader = function () {
        if (reloadTimer) {
          window.clearTimeout(reloadTimer);
          reloadTimer = null;
        }
        var reader = originalGetReader.apply(null, arguments);
        var originalRead = reader.read.bind(reader);
        reader.read = function () {
          return originalRead.apply(reader, arguments).then(function (result) {
            if (result.done || eventStreamDecoder && hasCompletedEventStreamAction(result.value, eventStreamDecoder, eventStreamState)) scheduleCheck();
            return result;
          }, function (error) {
            scheduleCheck();
            throw error;
          });
        };
        var originalCancel = reader.cancel.bind(reader);
        reader.cancel = function (reason) {
          return originalCancel(reason).then(function (value) {
            scheduleCheck();
            return value;
          }, function (error) {
            scheduleCheck();
            throw error;
          });
        };
        var originalReleaseLock = reader.releaseLock.bind(reader);
        reader.releaseLock = function () {
          originalReleaseLock();
          scheduleCheck();
        };
        return reader;
      };
    }
    if (!response.body || typeof response.body.getReader !== 'function') {
      scheduleCheck();
    }
  }

  function hasCompletedEventStreamAction(chunk, decoder, state) {
    if (!chunk) return false;
    var text = decoder.decode(chunk, { stream: true });
    if (state.pendingCR) {
      text = '\r' + text;
      state.pendingCR = false;
    }
    if (text.endsWith('\r')) {
      state.pendingCR = true;
      text = text.slice(0, -1);
    }
    var lines = (state.buffer + text.replace(/\r\n|\r/g, '\n')).split('\n');
    state.buffer = lines.pop() || '';
    var completedAction = false;
    lines.forEach(function (line) {
      if (line === '') {
        if (state.hasData) completedAction = true;
        state.hasData = false;
      } else if (line.charAt(0) !== ':' && (line === 'data' || line.indexOf('data:') === 0)) {
        state.hasData = true;
      }
    });
    return completedAction;
  }

  // ---- Copy-to-clipboard buttons ------------------------------------

  function visibleCopyText(element) {
    if (!element) return '';
    var values = element.matches('.copy-value') ? [element] : Array.from(element.querySelectorAll('.copy-value'));
    return values.map(function (value) { return value.textContent.trim(); }).filter(Boolean).join('\n');
  }

  function decodeBase64URL(value) {
    var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    while (base64.length % 4) base64 += '=';
    return Uint8Array.from(atob(base64), function (character) { return character.charCodeAt(0); });
  }

  function encodeBase64URL(value) {
    return btoa(String.fromCharCode.apply(null, new Uint8Array(value)))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function renderRecoveryKeyValues(container, keys) {
    container.replaceChildren();
    keys.forEach(function (key, index) {
      var value = document.createElement('code');
      value.className = 'copy-value';
      value.textContent = (index + 1) + '. ' + key;
      container.appendChild(value);
      container.appendChild(document.createTextNode('\n'));
    });
  }

  document.addEventListener('click', function (event) {
    var btn = event.target.closest('[data-js-copy]');
    if (!btn) return;
    var target = btn.getAttribute('aria-controls');
    var targetElement = target ? document.getElementById(target) : btn.previousElementSibling;
    var text = btn.hasAttribute('data-copy') ? btn.getAttribute('data-copy') : visibleCopyText(targetElement);
    if (!text || !navigator.clipboard) return;

    navigator.clipboard.writeText(text).then(function () {
      var icon = btn.querySelector('.copy-icon');
      var label = btn.querySelector('.copy-text');
      var copied = btn.getAttribute('data-copied-label');
      if (icon) {
        icon.dataset.copyOriginal = icon.textContent;
        icon.textContent = '✓';
      }
      if (label) {
        label.dataset.copyOriginal = label.textContent;
        label.textContent = copied;
      } else {
        btn.dataset.copyOriginal = btn.textContent;
        btn.textContent = copied;
      }
      btn.setAttribute('aria-live', 'polite');
      btn.classList.add('is-copied');
      window.setTimeout(function () {
        if (icon && icon.dataset.copyOriginal) icon.textContent = icon.dataset.copyOriginal;
        if (label && label.dataset.copyOriginal) label.textContent = label.dataset.copyOriginal;
        if (!label && btn.dataset.copyOriginal) btn.textContent = btn.dataset.copyOriginal;
        btn.classList.remove('is-copied');
      }, 2000);
    }).catch(function () {});
  });

  // ---- Confirm-before-submit forms -----------------------------------
  // Progressive enhancement only: without JS the form just submits
  // directly (server still enforces the action), per AI.md PART 16.
  // A single shared native <dialog> replaces window.confirm() so we never
  // use browser-default JS UI (frontend-rules: never alert/confirm/prompt);
  // <dialog>.showModal() also gives focus trap, Escape, backdrop, and
  // focus-return for free, and only ever shows one modal at a time.

  var confirmDialog = null;

  function buildConfirmDialog() {
    var dlg = document.createElement('dialog');
    dlg.className = 'modal';
    dlg.setAttribute('role', 'dialog');
    dlg.setAttribute('aria-modal', 'true');
    dlg.setAttribute('aria-labelledby', 'modal-confirm-msg');
    var form = document.createElement('form');
    form.method = 'dialog';
    form.className = 'modal-body';
    var message = document.createElement('p');
    message.id = 'modal-confirm-msg';
    var actions = document.createElement('div');
    actions.className = 'modal-actions';
    var cancel = document.createElement('button');
    cancel.type = 'submit';
    cancel.value = 'cancel';
    cancel.className = 'btn btn-secondary btn-sm';
    cancel.textContent = metaContent('confirm-cancel-label');
    var confirm = document.createElement('button');
    confirm.type = 'submit';
    confirm.value = 'confirm';
    confirm.className = 'btn btn-danger btn-sm';
    confirm.setAttribute('data-confirm-ok', '');
    confirm.textContent = metaContent('confirm-ok-label');
    actions.appendChild(cancel);
    actions.appendChild(confirm);
    form.appendChild(message);
    form.appendChild(actions);
    dlg.appendChild(form);
    document.body.appendChild(dlg);
    return dlg;
  }

  function askConfirm(message, onConfirm) {
    if (!confirmDialog) {
      confirmDialog = buildConfirmDialog();
    }
    if (typeof confirmDialog.showModal !== 'function') {
      // Very old engine without <dialog>: submit rather than block the user
      // (the server still authorizes the action either way).
      onConfirm();
      return;
    }
    confirmDialog.querySelector('.modal-confirm-msg').textContent =
      message || metaContent('confirm-default-message');
    var okBtn = confirmDialog.querySelector('[data-confirm-ok]');

    function onClose() {
      confirmDialog.removeEventListener('close', onClose);
      if (confirmDialog.returnValue === 'confirm') {
        onConfirm();
      }
    }
    confirmDialog.addEventListener('close', onClose);
    confirmDialog.returnValue = 'cancel';
    confirmDialog.showModal();
    if (okBtn) {
      okBtn.focus();
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('form[data-confirm]').forEach(function (form) {
      form.addEventListener('submit', function (e) {
        if (form.hasAttribute('data-confirmed')) {
          form.removeAttribute('data-confirmed');
          return;
        }
        e.preventDefault();
        askConfirm(form.getAttribute('data-confirm'), function () {
          form.setAttribute('data-confirmed', '');
          if (typeof form.requestSubmit === 'function') {
            form.requestSubmit();
          } else {
            form.submit();
          }
        });
      });
    });
  });

  // ---- Flash message auto-dismiss -----------------------------------

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('.alert[data-autohide]').forEach(function (el) {
      var delay = parseInt(el.getAttribute('data-autohide') || '4000', 10);
      setTimeout(function () {
        el.style.transition = 'opacity .4s';
        el.style.opacity = '0';
        setTimeout(function () { el.remove(); }, 400);
      }, delay);
    });
  });

  // ---- PWA lifecycle, install, offline, and update recovery ----------

  var deferredInstallPrompt = null;
  var pwaUpdateRegistration = null;
  var pwaUpdateAccepted = false;
  var pwaPendingNavigationUpdate = false;
  var pwaReloadStarted = false;
  var pwaSensitiveActionPending = false;
  var pwaBuildChangePending = null;

  function holdPWAUpdate() {
    pwaSensitiveActionPending = true;
  }

  function releasePWAUpdate() {
    pwaSensitiveActionPending = false;
    if (!pwaBuildChangePending) return;
    var pending = pwaBuildChangePending;
    pwaBuildChangePending = null;
    checkBuild(pending.response);
  }

  function pwaFormsAreDirty() {
    return Array.prototype.some.call(document.querySelectorAll('form'), function (form) {
      if (!form.dataset.pwaInitial) {
        form.dataset.pwaInitial = pwaFormState(form);
      }
      return form.dataset.pwaInitial !== pwaFormState(form);
    });
  }

  function pwaFormState(form) {
    return Array.prototype.map.call(form.elements, function (field) {
      if (!field.name || field.disabled || /^(submit|button|reset|file)$/i.test(field.type)) return '';
      if (/^(checkbox|radio)$/i.test(field.type)) return field.name + '=' + (field.checked ? '1' : '0');
      return field.name + '=' + field.value;
    }).join('&');
  }

  function acceptPWAUpdate() {
    if (pwaReloadStarted || !pwaUpdateRegistration) return;
    pwaUpdateAccepted = true;
    var waiting = pwaUpdateRegistration.waiting;
    if (waiting) {
      waiting.postMessage({ type: 'SKIP_WAITING' });
      window.setTimeout(function () {
        if (!pwaReloadStarted) reloadAfterPWAUpdate();
      }, 5000);
    } else {
      reloadAfterPWAUpdate();
    }
  }

  function reloadAfterPWAUpdate() {
    if (pwaReloadStarted) return;
    pwaReloadStarted = true;
    try { sessionStorage.setItem('caslink_recovered', '1'); } catch (e) {}
    window.location.reload();
  }

  function isInstalledApp() {
    return !!(window.matchMedia && window.matchMedia('(display-mode: standalone)').matches) || window.navigator.standalone === true;
  }

  function showOrActivatePWAUpdate(registration) {
    if (isInstalledApp()) {
      showPWAUpdate(registration);
      return;
    }
    if (registration.waiting) registration.waiting.postMessage({ type: 'SKIP_WAITING' });
  }

  function showPWAUpdate(registration) {
    pwaUpdateRegistration = registration;
    var banner = document.getElementById('pwa-update');
    var button = document.getElementById('pwa-update-accept');
    if (!banner || !button) return;
    banner.hidden = false;
    if (!button.dataset.pwaBound) {
      button.dataset.pwaBound = '1';
      button.addEventListener('click', function () {
        if (pwaFormsAreDirty()) {
          button.disabled = true;
          button.textContent = button.getAttribute('data-wait-label') || button.textContent;
          pwaPendingNavigationUpdate = true;
          try { sessionStorage.setItem('caslink_update_accepted', '1'); } catch (e) {}
          document.querySelectorAll('form').forEach(function (form) {
            form.addEventListener('submit', function (submitEvent) {
              window.setTimeout(function () {
                if (submitEvent.defaultPrevented && !pwaFormsAreDirty()) {
                  pwaPendingNavigationUpdate = false;
                  try { sessionStorage.removeItem('caslink_update_accepted'); } catch (e) {}
                  acceptPWAUpdate();
                }
              }, 0);
            }, { once: true });
          });
          return;
        }
        acceptPWAUpdate();
      });
    }
  }

  function removeServiceWorkers() {
    var manifest = document.querySelector('link[rel="manifest"]');
    var appNamePromise = manifest
      ? window.fetch(manifest.href, { cache: 'no-store' }).then(function (response) {
        if (!response.ok) return '';
        return response.json().then(function (value) {
          return value && typeof value.name === 'string' ? value.name : '';
        });
      }).catch(function () { return ''; })
      : Promise.resolve('');
    var appScope = new URL(appPath('/'), window.location.href).href;
    var unregisterPromise = navigator.serviceWorker.getRegistrations().then(function (registrations) {
      return Promise.all(registrations.filter(function (registration) {
        return registration.scope === appScope;
      }).map(function (registration) { return registration.unregister(); }));
    }).catch(function () { return []; });
    return Promise.all([appNamePromise, unregisterPromise]).then(function (results) {
      var appName = results[0];
      if (!appName || !window.caches || !window.caches.keys) return;
      return window.caches.keys().then(function (names) {
        return Promise.all(names.filter(function (name) {
          return name.indexOf(appName + '-') === 0;
        }).map(function (name) { return window.caches.delete(name); }));
      });
    }).catch(function () {});
  }

  function shareOfflineText() {
    var indicator = document.getElementById('offline-indicator');
    if (!navigator.serviceWorker || !navigator.serviceWorker.controller) return;
    if (navigator.onLine) {
      var variant = document.querySelector('meta[name="offline-variant"]');
      if (variant && variant.content) {
        navigator.serviceWorker.controller.postMessage({ type: 'OFFLINE_VARIANT', variant: variant.content });
      }
    }
    if (!indicator) return;
    navigator.serviceWorker.controller.postMessage({
      type: 'OFFLINE_TEXT',
      strings: {
        lang: document.documentElement.lang || 'en',
        dir: document.documentElement.dir === 'rtl' ? 'rtl' : 'ltr',
        title: indicator.getAttribute('data-offline-title') || '',
        heading: indicator.getAttribute('data-offline-heading') || '',
        message: indicator.getAttribute('data-offline-message') || '',
        unavailable_title: indicator.getAttribute('data-offline-unavailable-title') || '',
        unavailable_heading: indicator.getAttribute('data-offline-unavailable-heading') || '',
        unavailable_message: indicator.getAttribute('data-offline-unavailable-message') || '',
        reload: indicator.getAttribute('data-offline-reload') || ''
      }
    });
  }

  function activateSavedPWAUpdate(registration) {
    var accepted = false;
    try { accepted = sessionStorage.getItem('caslink_update_accepted') === '1'; } catch (e) {}
    if (!accepted || !registration.waiting) return false;
    try { sessionStorage.removeItem('caslink_update_accepted'); } catch (e) {}
    registration.waiting.postMessage({ type: 'SKIP_WAITING' });
    return true;
  }

  function updateOfflineState() {
    var indicator = document.getElementById('offline-indicator');
    if (!indicator) return;
    indicator.hidden = navigator.onLine;
    if (!navigator.onLine) shareOfflineText();
  }

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('form').forEach(function (form) {
      form.dataset.pwaInitial = pwaFormState(form);
    });
  });
  ['input', 'change'].forEach(function (eventName) {
    document.addEventListener(eventName, function () {
      if (!pwaPendingNavigationUpdate || pwaFormsAreDirty()) return;
      pwaPendingNavigationUpdate = false;
      try { sessionStorage.removeItem('caslink_update_accepted'); } catch (e) {}
      acceptPWAUpdate();
    });
  });

  function checkBuild(response) {
    if (!response || !response.headers || !response.headers.get) return;
    var running = response.headers.get('X-Build');
    var pageStamp = document.querySelector('meta[name="build-stamp"]');
    if (!running || !pageStamp || !pageStamp.content || running === pageStamp.content) return;
    var recovered = false;
    try { recovered = sessionStorage.getItem('caslink_recovered') === '1'; } catch (e) {}
    if (recovered) return;
    if (pwaBuildRequestsPending > 0) {
      pwaBuildChangePending = { response: response };
      return;
    }
    if (pwaSensitiveActionPending || document.querySelector('input[name="acknowledgement_id"]')) {
      pwaBuildChangePending = { response: response };
      return;
    }
    if (pwaFormsAreDirty()) {
      showPWAUpdate({ waiting: null });
      return;
    }
    try { sessionStorage.setItem('caslink_recovered', '1'); } catch (e) {}
    window.location.reload();
  }

  function isSameOriginResponse(response) {
    if (!response || !response.url) return false;
    try {
      var responseURL = new URL(response.url, window.location.href);
      return responseURL.origin === window.location.origin;
    } catch (error) {
      return false;
    }
  }

  function isSameOriginRequest(input) {
    try {
      var requestURL = input && typeof input === 'object' && 'url' in input ? input.url : input;
      return new URL(requestURL, window.location.href).origin === window.location.origin;
    } catch (error) {
      return false;
    }
  }

  var serverReconnectSources = Object.create(null);

  function setServerReconnectState(source, reconnecting) {
    var banner = document.getElementById('server-reconnecting');
    if (!banner) return;
    serverReconnectSources[source] = reconnecting;
    banner.hidden = !Object.keys(serverReconnectSources).some(function (key) {
      return serverReconnectSources[key];
    });
  }

  window.addEventListener('load', function () {
    try { sessionStorage.removeItem('caslink_recovered'); } catch (e) {}
  }, { once: true });

  var pwaInstallButton = document.querySelector('[data-install-action]');
  if (pwaInstallButton) {
    pwaInstallButton.addEventListener('click', function () {
      if (deferredInstallPrompt) {
        deferredInstallPrompt.prompt();
        deferredInstallPrompt.userChoice.then(function () {
          deferredInstallPrompt = null;
          pwaInstallButton.hidden = true;
        }).catch(function () { deferredInstallPrompt = null; });
      }
    });
    window.addEventListener('beforeinstallprompt', function (event) {
      event.preventDefault();
      deferredInstallPrompt = event;
      pwaInstallButton.hidden = false;
    });
    window.addEventListener('appinstalled', function () {
      deferredInstallPrompt = null;
      pwaInstallButton.hidden = true;
    });
  }

  window.addEventListener('offline', updateOfflineState);
  window.addEventListener('online', updateOfflineState);
  updateOfflineState();
  if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', function () {
      var workerRequired = document.querySelector('meta[name="service-worker"][content="required"]') !== null;
      if (!isInstalledApp() && !workerRequired) {
        removeServiceWorkers();
        return;
      }
      navigator.serviceWorker.addEventListener('controllerchange', function () {
        shareOfflineText();
        if (pwaUpdateAccepted) reloadAfterPWAUpdate();
      });
      var appRoot = appPath('/');
      navigator.serviceWorker.register(appPath('/sw.js'), { scope: appRoot, updateViaCache: 'none' }).then(function (registration) {
        pwaUpdateRegistration = registration;
        shareOfflineText();
        if (registration.waiting && navigator.serviceWorker.controller) {
          try { sessionStorage.removeItem('caslink_update_accepted'); } catch (e) {}
          pwaUpdateAccepted = true;
          registration.waiting.postMessage({ type: 'SKIP_WAITING' });
        }
        var checkForPWAUpdate = function () { registration.update().catch(function () {}); };
        checkForPWAUpdate();
        document.addEventListener('visibilitychange', function () {
          if (document.visibilityState === 'visible') checkForPWAUpdate();
        });
        window.addEventListener('online', checkForPWAUpdate);
        window.setInterval(checkForPWAUpdate, 60 * 60 * 1000);
        registration.addEventListener('updatefound', function () {
          var installing = registration.installing;
          if (!installing) return;
          installing.addEventListener('statechange', function () {
            if (installing.state === 'installed' && navigator.serviceWorker.controller) {
              if (!activateSavedPWAUpdate(registration)) showOrActivatePWAUpdate(registration);
            }
          });
        });
      }).catch(function () {});
    }, { once: true });
  }

  // ---- Theme selection buttons (users/settings) ----------------------
  // Replaces the former inline onclick handlers; applies the theme live
  // with no page reload (seamless switching per AI.md PART 16).

  function applyTheme(theme) {
    if (!['dark', 'light', 'auto'].includes(theme)) return;
    var root = document.documentElement;
    root.dataset.theme = theme;
    root.classList.remove('theme-dark', 'theme-light', 'theme-auto');
    root.classList.add('theme-' + theme);
  }

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-theme-set]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        applyTheme(btn.getAttribute('data-theme-set'));
      });
    });
  });

  // ---- Language selector auto-submit ---------------------------------
  // Replaces the former inline onchange="this.form.submit()".

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-autosubmit]').forEach(function (el) {
      el.addEventListener('change', function () {
        if (!el.form) return;
        if (typeof el.form.requestSubmit === 'function') el.form.requestSubmit();
        else el.form.submit();
      });
    });
  });

  // ---- Org slug auto-generation (orgs/new) ---------------------------
  // Replaces the former inline autoSlug() script block.

  document.addEventListener('DOMContentLoaded', function () {
    var source = document.querySelector('[data-slug-source]');
    var slug = document.getElementById('slug');
    if (!source || !slug) return;
    source.addEventListener('input', function () {
      if (!slug.dataset.edited) {
        slug.value = source.value.toLowerCase()
          .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
      }
    });
    slug.addEventListener('input', function () { slug.dataset.edited = 'true'; });
  });

  // ---- Recovery keys (users/security/recovery-keys) ------------------
  document.addEventListener('DOMContentLoaded', function () {
    var confirmed = document.getElementById('confirmed');
    var continueBtn = document.getElementById('continue-btn');
    if (confirmed && continueBtn) {
      confirmed.addEventListener('change', function () {
        continueBtn.disabled = !confirmed.checked;
      });
    }
  });

  // ---- Cookie consent banner (PART 12) -------------------------------
  // Progressive enhancement only: without JS the Accept/Decline buttons are
  // plain form POSTs to /server/consent that set the cookie and redirect
  // back. With JS we submit in the background and remove the banner without
  // a reload. The window.fetch patch above adds no CSRF header on this
  // route (the server registers it without CSRF), and credentials must be
  // included so Set-Cookie sticks.

  document.addEventListener('DOMContentLoaded', function () {
    var wizard = document.querySelector('[data-setup-wizard]');
    if (!wizard) return;
    wizard.hidden = false;

    var apiBase = wizard.getAttribute('data-api-base');
    var adminPath = wizard.getAttribute('data-admin-path');
    var loadingLabel = wizard.getAttribute('data-loading-label');
    var requestFailedLabel = wizard.getAttribute('data-request-failed-label');
    var tokenInvalidLabel = wizard.getAttribute('data-token-invalid-label');
    var completeLabel = wizard.getAttribute('data-complete-label');
    var passwordMinimum = parseInt(wizard.getAttribute('data-password-min'), 10) || 8;
    var errorBox = wizard.querySelector('[data-setup-error]');
    var statusBox = wizard.querySelector('[data-setup-status]');
    var adminToken = '';
    var totpStarted = false;
    var totpVerified = false;
    var totpEnabled = false;
    var steps = Array.prototype.slice.call(wizard.querySelectorAll('[data-setup-step]'));
    var progress = wizard.querySelectorAll('.setup-progress li');

    var passwordInput = wizard.querySelector('#setup-password');
    var passwordConfirm = wizard.querySelector('#setup-confirm');
    var passwordAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    var generatedPassword = '';
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      var passwordLength = Math.max(24, passwordMinimum);
      var randomPassword = new Uint8Array(passwordLength);
      window.crypto.getRandomValues(randomPassword);
      generatedPassword = 'Aa1!';
      for (var passwordIndex = 4; passwordIndex < randomPassword.length; passwordIndex += 1) {
        generatedPassword += passwordAlphabet[randomPassword[passwordIndex] & 63];
      }
      passwordInput.value = generatedPassword;
      passwordConfirm.value = generatedPassword;
      passwordInput.type = 'text';
    }
    passwordInput.addEventListener('input', function () {
      if (passwordConfirm.value === generatedPassword) passwordConfirm.value = passwordInput.value;
      generatedPassword = passwordInput.value;
    });

    function showStep(number) {
      steps.forEach(function (step) {
        step.hidden = step.getAttribute('data-setup-step') !== String(number);
      });
      Array.prototype.forEach.call(progress, function (item, index) {
        if (index + 1 === number) item.setAttribute('aria-current', 'step');
        else item.removeAttribute('aria-current');
      });
      errorBox.hidden = true;
      statusBox.hidden = true;
      steps[number - 1].querySelector('input, button, select').focus();
    }

    function request(path, payload) {
      return fetch(apiBase + path, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload || {})
      }).then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (body) {
          if (!response.ok) throw new Error(body.error || body.message || requestFailedLabel);
          return body.data || body;
        });
      });
    }

    function profileTOTPRequest(action, payload) {
      var username = wizard.querySelector('#setup-username').value;
      var profileAction = action === 'recovery-keys/ack' ? action : 'totp/' + action;
      var profileURL = apiBase.replace(/\/setup$/, '') + '/' + encodeURIComponent(username) + '/profile/security/' + profileAction;
      return fetch(profileURL, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + adminToken },
        body: JSON.stringify(payload || {})
      }).then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (body) {
          if (!response.ok) throw new Error(body.message || body.error || requestFailedLabel);
          return body.data || body;
        });
      });
    }

    function run(button, action) {
      var submitForm = button.form && button.type === 'submit';
      var originalAriaLabel = button.getAttribute('aria-label');
      if (!submitForm) button.disabled = true;
      button.setAttribute('data-loading', 'true');
      button.setAttribute('aria-label', loadingLabel);
      errorBox.hidden = true;
      action().catch(function (err) {
        errorBox.textContent = err.message || requestFailedLabel;
        errorBox.hidden = false;
      }).finally(function () {
        if (submitForm) setBusy(button.form, false);
        else button.disabled = false;
        button.removeAttribute('data-loading');
        if (originalAriaLabel === null) button.removeAttribute('aria-label');
        else button.setAttribute('aria-label', originalAriaLabel);
      });
    }

    wizard.querySelector('[data-setup-action="verify"]').addEventListener('submit', function (event) {
      event.preventDefault();
      var form = event.currentTarget;
      var button = form.querySelector('button[type="submit"]');
      run(button, function () {
        return fetch(apiBase + '/verify', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: form.elements.token.value })
        }).then(function (response) {
          return response.json().catch(function () { return {}; }).then(function (body) {
            if (!response.ok) throw new Error(body.error || body.message || tokenInvalidLabel);
            form.hidden = true;
            wizard.querySelector('[data-setup-action="account"]').hidden = false;
            wizard.querySelector('#setup-username').focus();
          });
        });
      });
    });

    wizard.querySelector('[data-setup-action="account"]').addEventListener('submit', function (event) {
      event.preventDefault();
      var form = event.currentTarget;
      var button = form.querySelector('button[type="submit"]');
      run(button, function () {
        return request('/account', {
          username: form.elements.username.value,
          email: form.elements.email.value,
          password: form.elements.password.value,
          confirm_password: form.elements.confirm_password.value
        }).then(function () {
          return request('/token').then(function (data) {
            adminToken = data.token;
            wizard.querySelector('[data-setup-api-token]').textContent = adminToken;
            showStep(2);
          });
        });
      });
    });

    wizard.querySelector('[data-setup-next]').addEventListener('click', function () {
      releasePWAUpdate();
      showStep(3);
    });

    wizard.querySelector('[data-setup-action="config"]').addEventListener('submit', function (event) {
      event.preventDefault();
      var form = event.currentTarget;
      var button = form.querySelector('button[type="submit"]');
      run(button, function () {
        return request('/config', {
          app_name: form.elements.app_name.value,
          public_origin: form.elements.public_origin.value,
          mode: form.elements.mode.value,
        }).then(function () { showStep(4); });
      });
    });

    var securityButton = wizard.querySelector('[data-setup-action="security"]');
    var totpChoice = wizard.querySelector('#setup-enable-2fa');
    var totpPanel = wizard.querySelector('[data-setup-totp-enrollment]');
    var recoveryPanel = wizard.querySelector('[data-setup-recovery-keys]');
    var recoveryAck = wizard.querySelector('#setup-recovery-keys-saved');
    var recoveryList = wizard.querySelector('[data-setup-recovery-key-list]');
    var totpAcknowledgementID = '';

    totpChoice.addEventListener('change', function () {
      if (!totpStarted) totpPanel.hidden = true;
    });

    wizard.querySelector('[data-setup-totp-verify]').addEventListener('submit', function (event) {
      event.preventDefault();
      var form = event.currentTarget;
      var button = form.querySelector('button[type="submit"]');
      run(button, function () {
        return profileTOTPRequest('verify', { code: form.elements.code.value }).then(function (data) {
          totpAcknowledgementID = data.acknowledgement_id || '';
          if (!totpAcknowledgementID) throw new Error(requestFailedLabel);
          totpVerified = true;
          form.hidden = true;
          recoveryList.textContent = '';
          (data.recovery_keys || []).forEach(function (key) {
            var item = document.createElement('li');
            var code = document.createElement('code');
            code.textContent = key;
            item.appendChild(code);
            recoveryList.appendChild(item);
          });
          recoveryPanel.hidden = false;
          securityButton.hidden = false;
          securityButton.disabled = true;
          recoveryAck.focus();
        });
      });
    });

    recoveryAck.addEventListener('change', function () {
      securityButton.disabled = !recoveryAck.checked;
    });

    securityButton.addEventListener('click', function (event) {
      var button = event.currentTarget;
      run(button, function () {
        var saveSettings = function (enabled) {
          return request('/security', {
            backup_encryption_password: wizard.querySelector('#setup-backup-password').value,
            enable_2fa: enabled
          }).then(function () {
            totpEnabled = enabled;
            showStep(5);
          });
        };
        if (totpChoice.value !== 'true') return saveSettings(false);
        if (!totpStarted) {
          var username = wizard.querySelector('#setup-username').value;
          return profileTOTPRequest('setup', { current_password: passwordInput.value }).then(function (data) {
            wizard.querySelector('#setup-totp-secret').textContent = data.secret || '';
            var payload = wizard.querySelector('[data-setup-totp-payload]');
            payload.href = data.qr_payload || '';
            payload.textContent = data.qr_payload || '';
            totpStarted = true;
            totpChoice.disabled = true;
            totpPanel.hidden = false;
            button.hidden = true;
            wizard.querySelector('#setup-totp-code').focus();
            return username;
          });
        }
        if (!totpVerified || !recoveryAck.checked) throw new Error(requestFailedLabel);
        return profileTOTPRequest('recovery-keys/ack', { acknowledgement_id: totpAcknowledgementID, acknowledged: true }).then(function () {
          return saveSettings(true).then(function () {
            releasePWAUpdate();
          });
        });
      });
    });

    wizard.querySelector('[data-setup-action="services"]').addEventListener('click', function (event) {
      run(event.currentTarget, function () {
        return request('/services', {
          https_enabled: wizard.querySelector('#setup-enable-https').value === 'true',
          letsencrypt_enabled: wizard.querySelector('#setup-letsencrypt-enabled').checked,
          letsencrypt_email: wizard.querySelector('#setup-certificate-email').value,
          letsencrypt_challenge: wizard.querySelector('#setup-certificate-challenge').value,
          letsencrypt_staging: wizard.querySelector('#setup-certificate-staging').checked
        }).then(function () { showStep(6); });
      });
    });

    wizard.querySelector('[data-setup-action="complete"]').addEventListener('click', function (event) {
      run(event.currentTarget, function () {
        return request('/complete').then(function (data) {
          statusBox.textContent = completeLabel;
          statusBox.hidden = false;
          window.location.assign(data.login_path || appPath('/auth/login'));
        });
      });
    });
  });

  document.addEventListener('DOMContentLoaded', function () {
    var banner = document.getElementById('cookie-consent');
    if (!banner) return;
    banner.querySelectorAll('form').forEach(function (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var usePlainSubmit = false;
        window.fetch(form.action, {
          method: 'POST',
          credentials: 'same-origin',
          body: new FormData(form)
        }).then(function (response) {
          if (!response.ok) throw new Error('Consent request failed');
          banner.remove();
        }).catch(function () {
          // On failure fall back to the plain navigation submit.
          usePlainSubmit = true;
        }).finally(function () {
          setBusy(form, false);
          if (usePlainSubmit) form.submit();
        });
      });
    });
  });

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-notification-live]').forEach(startNotificationLiveUpdates);
  });

  function startNotificationLiveUpdates(center) {
    var socketPath = center.getAttribute('data-notification-socket');
    var historyPath = center.getAttribute('data-notification-history');
    if (!socketPath || !historyPath) return;

    var socket = null;
    var reconnectTimer = null;
    var reconnectDelay = 1000;
    var stopped = false;
    var countPattern = center.getAttribute('data-notification-count-pattern') || '';
    var datetimeLayout = center.getAttribute('data-notification-datetime-layout') || '';
    var datetimeZone = center.getAttribute('data-notification-timezone') || '';
    var dateLayout = center.getAttribute('data-notification-date-layout') || '';
    var timeLayout = center.getAttribute('data-notification-time-layout') || '';
    var datePreference = center.getAttribute('data-notification-date-format') || 'auto';
    var timePreference = center.getAttribute('data-notification-time-format') || 'auto';
    function isSocketOpen() {
      return !!(window.WebSocket && socket && socket.readyState === window.WebSocket.OPEN);
    }

    function isSocketActive() {
      return !!(window.WebSocket && socket && (socket.readyState === window.WebSocket.OPEN || socket.readyState === window.WebSocket.CONNECTING));
    }

    function updateUnreadCount(count) {
      count = Number(count);
      if (!Number.isSafeInteger(count) || count < 0) return;
      var target = center.querySelector('[data-notification-unread-count]');
      if (!target) return;
      if (countPattern.indexOf('__COUNT__') !== -1) {
        target.textContent = countPattern.replace('__COUNT__', String(count));
      } else {
        target.textContent = target.textContent.replace(/\d+/, String(count));
      }
    }

    function formatNotificationTime(date) {
      var language = document.documentElement.lang || 'en';
      var dateLayouts = { 'YYYY-MM-DD': '2006-01-02', 'MM/DD/YYYY': '01/02/2006', 'DD/MM/YYYY': '02/01/2006' };
      var timeLayouts = { '24h': '15:04', '12h': '3:04 PM' };
      var selectedDateLayout = datePreference === 'auto' || !datePreference ? dateLayout : dateLayouts[datePreference];
      var selectedTimeLayout = timePreference === 'auto' || !timePreference ? timeLayout : timeLayouts[timePreference];
      var layout = datePreference === 'auto' && timePreference === 'auto'
        ? (datetimeLayout || [dateLayout, timeLayout].filter(Boolean).join(' '))
        : (selectedDateLayout || dateLayout) + ' ' + (selectedTimeLayout || timeLayout);
      if (!layout.trim()) return '';
      var options = { timeZone: datetimeZone || undefined };
      var parts = new Intl.DateTimeFormat('en-US', Object.assign({}, options, {
        year: 'numeric', month: '2-digit', day: '2-digit', hour: 'numeric',
        minute: '2-digit', second: '2-digit', hourCycle: 'h12', timeZoneName: 'short'
      })).formatToParts(date).reduce(function (result, part) {
        result[part.type] = part.value;
        return result;
      }, {});
      var longMonth = new Intl.DateTimeFormat('en-US', Object.assign({}, options, { month: 'long' }))
        .formatToParts(date).filter(function (part) { return part.type === 'month'; })[0];
      var shortMonth = new Intl.DateTimeFormat('en-US', Object.assign({}, options, { month: 'short' }))
        .formatToParts(date).filter(function (part) { return part.type === 'month'; })[0];
      var longWeekday = new Intl.DateTimeFormat('en-US', Object.assign({}, options, { weekday: 'long' }))
        .formatToParts(date).filter(function (part) { return part.type === 'weekday'; })[0];
      var shortWeekday = new Intl.DateTimeFormat('en-US', Object.assign({}, options, { weekday: 'short' }))
        .formatToParts(date).filter(function (part) { return part.type === 'weekday'; })[0];
      var dayPeriod = new Intl.DateTimeFormat(language, Object.assign({}, options, {
        hour: 'numeric', hourCycle: 'h12'
      })).formatToParts(date).filter(function (part) { return part.type === 'dayPeriod'; })[0];
      var replacements = {
        'January': longMonth ? longMonth.value : parts.month,
        'Jan': shortMonth ? shortMonth.value : parts.month,
        'Monday': longWeekday ? longWeekday.value : '',
        'Mon': shortWeekday ? shortWeekday.value : '',
        '2006': parts.year,
        '06': parts.year.slice(-2),
        '01': parts.month,
        '02': parts.day,
        '2': String(Number(parts.day)),
        '15': new Intl.DateTimeFormat('en-US', Object.assign({}, options, { hour: '2-digit', hourCycle: 'h23' })).format(date),
        '03': String(Number(parts.hour)).padStart(2, '0'),
        '3': String(Number(parts.hour)),
        '04': parts.minute,
        '4': String(Number(parts.minute)),
        '05': parts.second,
        '5': String(Number(parts.second)),
        'PM': dayPeriod ? dayPeriod.value : parts.dayPeriod,
        'MST': parts.timeZoneName || ''
      };
      var text = layout.replace(/January|Monday|2006|MST|Jan|Mon|06|01|02|15|03|04|05|PM|2|3|4|5/g, function (token) {
        return replacements[token] || token;
      });
      var localeDigits = Array.from({ length: 10 }, function (_, digit) {
        return new Intl.NumberFormat(language, { useGrouping: false }).format(digit);
      });
      text = text.replace(/[0-9]/g, function (digit) { return localeDigits[Number(digit)]; });
      return text;
    }

    function syncNotificationHistory() {
      var controller = window.AbortController ? new AbortController() : null;
      var timeout = controller ? window.setTimeout(function () { controller.abort(); }, 30000) : null;
      window.fetch(historyPath, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { Accept: 'application/json' },
        signal: controller ? controller.signal : undefined
      }).then(function (response) {
        if (!response.ok) return null;
        return response.json();
      }).then(function (envelope) {
        var data = envelope && envelope.data;
        if (!data || !Array.isArray(data.items)) return;
        data.items.slice().reverse().forEach(function (item) {
          if (findNotification(item.id)) {
            if (item.read) markReadLocally(item.id);
            return;
          }
          appendNotification({
            id: item.id,
            level: item.type,
            title: item.title,
            body: item.message,
            link: item.link,
            created_at: item.created_at,
            read: item.read
          });
        });
        updateUnreadCount(data.unread_count);
      }).catch(function () {}).finally(function () {
        if (timeout) window.clearTimeout(timeout);
      });
    }

    function notificationList() {
      var list = center.querySelector('[data-notification-items]');
      if (list) return list;
      list = document.createElement('ol');
      list.className = 'hub-list';
      list.setAttribute('aria-label', center.getAttribute('aria-label') || '');
      list.setAttribute('data-notification-items', '');
      var empty = center.querySelector('[data-notification-empty]');
      if (empty) empty.remove();
      center.appendChild(list);
      return list;
    }

    function appendNotification(notification) {
      if (!notification || typeof notification.id !== 'string' || typeof notification.title !== 'string') return;
      var list = notificationList();
      if (findNotification(notification.id)) return;

      var item = document.createElement('li');
      item.className = 'hub-item';
      var isRead = notification.read === true;
      item.setAttribute('data-read', isRead ? 'true' : 'false');
      item.setAttribute('data-notification-id', notification.id);
      var stack = document.createElement('div');
      stack.className = 'stack';
      var heading = document.createElement('div');
      var type = document.createElement('span');
      type.className = 'badge badge-neutral';
      var level = typeof notification.level === 'string' ? notification.level : '';
      type.textContent = center.getAttribute('data-notification-level-' + level) || level;
      var notificationLink = safeNotificationLink(notification.link);
      var title = document.createElement(notificationLink ? 'a' : 'strong');
      title.className = 'hub-title';
      if (notificationLink) title.href = notificationLink;
      title.textContent = notification.title;
      heading.append(type, document.createTextNode(' '), title);
      if (!isRead) {
        var unread = document.createElement('span');
        unread.className = 'badge badge-error';
        unread.setAttribute('role', 'img');
        unread.setAttribute('aria-label', (center.getAttribute('data-notification-count-pattern') || '').replace('__COUNT__', '1'));
        heading.appendChild(unread);
      }
      stack.appendChild(heading);
      if (typeof notification.body === 'string' && notification.body !== '') {
        var body = document.createElement('p');
        body.className = 'hub-desc';
        body.textContent = notification.body;
        stack.appendChild(body);
      }
      if (typeof notification.created_at === 'string') {
        var date = new Date(notification.created_at);
        if (!Number.isNaN(date.getTime())) {
          var time = document.createElement('time');
          time.className = 'text-muted';
          time.dateTime = date.toISOString();
          time.textContent = formatNotificationTime(date);
          stack.appendChild(time);
        }
      }
      item.appendChild(stack);
      if (!isRead) {
        var form = document.createElement('form');
        form.method = 'POST';
        var actionBase = center.getAttribute('data-notification-read-action') || '';
        form.action = center.hasAttribute('data-notification-read-action-has-id')
          ? actionBase + encodeURIComponent(notification.id) + '/read'
          : actionBase;
        var csrf = document.createElement('input');
        csrf.type = 'hidden';
        csrf.name = 'csrf_token';
        csrf.value = center.getAttribute('data-notification-csrf') || '';
        var action = document.createElement('input');
        action.type = 'hidden';
        action.name = 'action';
        action.value = 'mark_read';
        var id = document.createElement('input');
        id.type = 'hidden';
        id.name = 'notification_id';
        id.value = notification.id;
        var button = document.createElement('button');
        button.className = 'btn btn-secondary btn-sm';
        button.type = 'submit';
        button.textContent = center.getAttribute('data-notification-read-label') || '';
        form.append(csrf, action, id, button);
        item.appendChild(form);
      }
      list.prepend(item);
    }

    function markReadLocally(id) {
      var item = findNotification(id);
      if (!item) return;
      item.setAttribute('data-read', 'true');
      item.querySelectorAll('.badge-error, form').forEach(function (element) { element.remove(); });
    }

    function applyReadAllLocally() {
      center.querySelectorAll('[data-notification-id]').forEach(function (item) {
        item.setAttribute('data-read', 'true');
        item.querySelectorAll('.badge-error, form').forEach(function (element) { element.remove(); });
      });
      var readAll = center.querySelector('input[name="action"][value="mark_all_read"]');
      if (readAll) readAll.closest('form').remove();
    }

    function findNotification(id) {
      var items = center.querySelectorAll('[data-notification-id]');
      for (var i = 0; i < items.length; i += 1) {
        if (items[i].getAttribute('data-notification-id') === id) return items[i];
      }
      return null;
    }

    function safeNotificationLink(link) {
      if (typeof link !== 'string' || link.charAt(0) !== '/' || link.charAt(1) === '/' || /[\\\u0000-\u001f\u007f]/.test(link)) return '';
      try {
        var target = new URL(link, window.location.origin);
        if (target.origin !== window.location.origin || target.pathname.slice(0, 2) === '//') return '';
        return target.pathname + target.search + target.hash;
      } catch (error) {
        return '';
      }
    }

    function scheduleReconnect() {
      if (stopped || reconnectTimer) return;
      var delay = Math.max(1000, Math.min(30000, reconnectDelay));
      var jittered = Math.min(30000, Math.round(delay * (0.8 + Math.random() * 0.4)));
      reconnectDelay = Math.min(30000, delay * 2);
      reconnectTimer = window.setTimeout(function () {
        reconnectTimer = null;
        connect();
      }, jittered);
    }

    function connect() {
      if (stopped || isSocketActive()) return;
      var target = new URL(socketPath, window.location.href);
      target.protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      if (target.origin !== window.location.origin.replace(/^http/, 'ws')) return;
      try {
        socket = new WebSocket(target.href);
      } catch (error) {
        scheduleReconnect();
        return;
      }
      socket.addEventListener('open', function () {
        reconnectDelay = 1000;
        setServerReconnectState('notification-websocket', false);
        syncNotificationHistory();
      });
      socket.addEventListener('message', function (event) {
        var message;
        try { message = JSON.parse(event.data); } catch (error) { return; }
        if (!message || typeof message.type !== 'string') return;
        if (message.type === 'notification') {
          appendNotification(message);
        } else if (message.type === 'unread_count') {
          updateUnreadCount(message.count);
        } else if (message.type === 'ping' && isSocketOpen()) {
          socket.send(JSON.stringify({ type: 'pong' }));
        }
      });
      socket.addEventListener('close', function () {
        socket = null;
        if (!stopped) setServerReconnectState('notification-websocket', true);
        scheduleReconnect();
      });
      socket.addEventListener('error', function () {
        if (socket && socket.readyState !== window.WebSocket.CLOSED) socket.close();
      });
    }

    center.addEventListener('submit', function (event) {
      if (!isSocketOpen()) return;
      var form = event.target.closest('form');
      if (!form) return;
      var action = form.querySelector('input[name="action"]');
      if (!action) return;
      if (action.value === 'mark_read' && !form.querySelector('input[name="redirect"]')) {
        var id = form.querySelector('input[name="notification_id"]');
        if (!id || !id.value) return;
        event.preventDefault();
        socket.send(JSON.stringify({ type: 'read', id: id.value }));
        markReadLocally(id.value);
        setBusy(form, false);
      } else if (action.value === 'mark_all_read') {
        event.preventDefault();
        socket.send(JSON.stringify({ type: 'read_all' }));
        applyReadAllLocally();
        setBusy(form, false);
      }
    });

    window.addEventListener('pagehide', function () {
      stopped = true;
      setServerReconnectState('notification-websocket', false);
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (socket) socket.close(1000, 'page hidden');
    }, { once: true });

    if (window.WebSocket) connect();
  }

  var healthRefresh = document.querySelector('.auto-refresh');
  if (healthRefresh) {
    var healthCountdown = document.getElementById('countdown');
    var healthRefreshButton = healthRefresh.querySelector('[data-health-auto-refresh]');
    if (healthCountdown && healthRefreshButton) {
      var healthRemaining = 30;
      var healthPaused = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
      var healthInterval = null;
      var healthPauseLabel = healthRefreshButton.getAttribute('data-pause-label') || '';
      var healthResumeLabel = healthRefreshButton.getAttribute('data-resume-label') || '';
      healthRefresh.removeAttribute('hidden');

      function renderHealthRefreshState() {
        healthRefreshButton.setAttribute('aria-pressed', healthPaused ? 'true' : 'false');
        healthRefreshButton.textContent = healthPaused ? healthResumeLabel : healthPauseLabel;
        healthCountdown.textContent = String(healthRemaining);
      }

      function stopHealthRefresh() {
        if (healthInterval !== null) window.clearInterval(healthInterval);
        healthInterval = null;
      }

      function startHealthRefresh() {
        stopHealthRefresh();
        healthInterval = window.setInterval(function () {
          if (healthRemaining <= 1) {
            stopHealthRefresh();
            window.location.reload();
            return;
          }
          healthRemaining -= 1;
          healthCountdown.textContent = String(healthRemaining);
        }, 1000);
      }

      renderHealthRefreshState();
      if (!healthPaused) startHealthRefresh();
      healthRefreshButton.addEventListener('click', function () {
        healthPaused = !healthPaused;
        if (healthPaused) {
          stopHealthRefresh();
        } else {
          healthRemaining = 30;
          startHealthRefresh();
        }
        renderHealthRefreshState();
      });
    }
  }

  window.CaslinkApp = Object.freeze({
    appPath: appPath,
    visibleCopyText: visibleCopyText,
    setBusy: setBusy,
    holdPWAUpdate: holdPWAUpdate,
    releasePWAUpdate: releasePWAUpdate,
    renderRecoveryKeyValues: renderRecoveryKeyValues,
    decodeBase64URL: decodeBase64URL,
    encodeBase64URL: encodeBase64URL
  });

})();
