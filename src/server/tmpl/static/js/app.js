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
  window.fetch = function (input, init) {
    init = Object.assign({}, init || {});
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
    var controller = window.AbortController ? new AbortController() : null;
    var priorSignal = init.signal;
    var priorAbort = null;
    var timeout = null;
    if (controller) {
      if (priorSignal) {
        priorAbort = function () { controller.abort(); };
        if (priorSignal.aborted) controller.abort();
        else priorSignal.addEventListener('abort', priorAbort, { once: true });
      }
      init.signal = controller.signal;
      timeout = window.setTimeout(function () { controller.abort(); }, 30000);
    }
    return _origFetch.call(window, input, init).then(function (response) {
      if (!bearerRequest && response.headers && response.headers.get('X-Caslink-Session-Expired') === 'true') {
        showSessionExpiredDialog();
      }
      checkBuild(response);
      return response;
    }).finally(function () {
      if (timeout) window.clearTimeout(timeout);
      if (priorSignal && priorAbort) priorSignal.removeEventListener('abort', priorAbort);
    });
  };

  // ---- Copy-to-clipboard buttons ------------------------------------

  function visibleCopyText(element) {
    if (!element) return '';
    var values = element.matches('.copy-value') ? [element] : Array.from(element.querySelectorAll('.copy-value'));
    return values.map(function (value) { return value.textContent.trim(); }).filter(Boolean).join('\n');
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

  document.addEventListener('click', function (event) {
    var btn = event.target.closest('[data-js-download-text]');
    if (!btn) return;
    var target = document.getElementById(btn.getAttribute('aria-controls'));
    var text = visibleCopyText(target);
    if (!text) return;
    var url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain;charset=utf-8' }));
    var link = document.createElement('a');
    link.href = url;
    link.download = 'caslink-recovery-keys.txt';
    link.click();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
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
    if (pwaFormsAreDirty()) {
      showPWAUpdate({ waiting: null });
      return;
    }
    try { sessionStorage.setItem('caslink_recovered', '1'); } catch (e) {}
    window.location.reload();
  }

  function startBuildMonitor() {
    var reconnectBanner = document.getElementById('server-reconnecting');
    var delay = 1000;
    function poll() {
      var controller = window.AbortController ? new AbortController() : null;
      var timeout = controller ? window.setTimeout(function () { controller.abort(); }, 30000) : null;
      window.fetch(appPath('/server/healthz'), { cache: 'no-store', signal: controller ? controller.signal : undefined })
        .then(function (response) {
          if (timeout) window.clearTimeout(timeout);
          if (reconnectBanner) reconnectBanner.hidden = true;
          if (!response.ok) {
            var retryAfter = response.headers.get('Retry-After');
            var error = new Error('Server is restarting');
            if (retryAfter) {
              var seconds = Number(retryAfter);
              var retryDate = Date.parse(retryAfter);
              error.retryAfter = Number.isFinite(seconds) ? Math.max(1, seconds) * 1000 : (Number.isFinite(retryDate) ? Math.max(1000, retryDate - Date.now()) : 1000);
            }
            throw error;
          }
          delay = 1000;
          window.setTimeout(poll, 30000);
        })
        .catch(function (error) {
          if (timeout) window.clearTimeout(timeout);
          if (reconnectBanner) reconnectBanner.hidden = false;
          var retry = error && error.retryAfter;
          var wait = retry || Math.min(30000, delay) * (0.8 + Math.random() * 0.4);
          delay = Math.min(30000, delay * 2);
          window.setTimeout(poll, wait);
        });
    }
    window.setTimeout(poll, 30000);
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
  window.addEventListener('load', startBuildMonitor, { once: true });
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

  // ---- Passkey registration (users/security/passkeys) ----------------
  // Replaces the former inline WebAuthn <script>. Uses fixed endpoints and
  // no template data, so it lives entirely in this external file.

  document.addEventListener('DOMContentLoaded', function () {
    var adminPasskeyForm = document.getElementById('admin-passkey-form');
    if (adminPasskeyForm) {
      var adminPasskeySection = document.getElementById('admin-passkey-section');
      var adminPasskeyStatus = document.getElementById('admin-passkey-status');
      var adminPasskeyButton = document.getElementById('admin-passkey-register');
      var adminRecovery = document.getElementById('admin-recovery-keys');
      var adminRecoveryValues = document.getElementById('admin-recovery-key-values');
      var adminRecoveryConfirm = document.getElementById('admin-recovery-confirm');

      function decodeAdminPasskey(value) {
        var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
        while (base64.length % 4) base64 += '=';
        return Uint8Array.from(atob(base64), function (character) { return character.charCodeAt(0); });
      }

      function encodeAdminPasskey(value) {
        return btoa(String.fromCharCode.apply(null, new Uint8Array(value)))
          .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      }

      adminPasskeyForm.addEventListener('submit', async function (event) {
        event.preventDefault();
        try {
          if (!window.PublicKeyCredential || !navigator.credentials) throw new Error(adminPasskeySection.getAttribute('data-unsupported-label'));
          var setup = await fetch(adminPasskeySection.getAttribute('data-setup-url'), {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': adminPasskeySection.getAttribute('data-csrf-token') },
            body: JSON.stringify({ current_password: document.getElementById('current-password').value })
          });
          var setupEnvelope = await setup.json();
          if (!setup.ok || !setupEnvelope.ok) throw new Error(setupEnvelope.message || adminPasskeySection.getAttribute('data-error-label'));
          var options = setupEnvelope.data.options;
          options.publicKey.challenge = decodeAdminPasskey(options.publicKey.challenge);
          options.publicKey.user.id = decodeAdminPasskey(options.publicKey.user.id);
          options.publicKey.excludeCredentials = (options.publicKey.excludeCredentials || []).map(function (credential) {
            return Object.assign({}, credential, { id: decodeAdminPasskey(credential.id) });
          });
          var credential = await navigator.credentials.create(options);
          if (!credential) throw new Error(adminPasskeySection.getAttribute('data-error-label'));
          var attestation = {
            id: credential.id,
            rawId: encodeAdminPasskey(credential.rawId),
            type: credential.type,
            response: {
              attestationObject: encodeAdminPasskey(credential.response.attestationObject),
              clientDataJSON: encodeAdminPasskey(credential.response.clientDataJSON)
            },
            clientExtensionResults: credential.getClientExtensionResults()
          };
          var name = document.getElementById('passkey-name').value.trim() || adminPasskeySection.getAttribute('data-passkey-default-name');
          var registered = await fetch(adminPasskeySection.getAttribute('data-register-url'), {
            method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ csrf_token: adminPasskeySection.getAttribute('data-csrf-token'), challenge_id: setupEnvelope.data.challenge_id, credential: JSON.stringify(attestation), name: name })
          });
          var registerEnvelope = await registered.json();
          if (!registered.ok || !registerEnvelope.ok) throw new Error(registerEnvelope.message || adminPasskeySection.getAttribute('data-error-label'));
          if (registerEnvelope.data.recovery_keys) {
            var adminAcknowledgementID = registerEnvelope.data.acknowledgement_id;
            if (!adminAcknowledgementID) throw new Error(registerEnvelope.message || adminPasskeySection.getAttribute('data-confirm-error-label'));
            renderRecoveryKeyValues(adminRecoveryValues, registerEnvelope.data.recovery_keys);
            adminRecovery.hidden = false;
            adminPasskeyStatus.textContent = '';
            setBusy(adminPasskeyForm, false);
            adminPasskeyButton.disabled = true;
            adminRecoveryConfirm.focus();
            adminRecoveryConfirm.addEventListener('change', async function () {
              if (!adminRecoveryConfirm.checked) return;
              adminRecoveryConfirm.disabled = true;
              try {
                var confirmed = await fetch(adminPasskeySection.getAttribute('data-confirm-url'), {
                  method: 'POST', credentials: 'same-origin',
                  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                  body: new URLSearchParams({ csrf_token: adminPasskeySection.getAttribute('data-csrf-token'), acknowledgement_id: adminAcknowledgementID, acknowledged: 'true' })
                });
                var confirmationEnvelope = await confirmed.json();
                if (!confirmed.ok || !confirmationEnvelope.ok) throw new Error(confirmationEnvelope.message || adminPasskeySection.getAttribute('data-confirm-error-label'));
                window.location.reload();
              } catch (error) {
                adminRecoveryConfirm.checked = false;
                adminRecoveryConfirm.disabled = false;
                adminPasskeyStatus.textContent = error.message || adminPasskeySection.getAttribute('data-confirm-error-label');
              }
            });
            return;
          }
          adminPasskeyStatus.textContent = adminPasskeySection.getAttribute('data-success-label');
          window.location.reload();
        } catch (error) {
          adminPasskeyStatus.textContent = error.message || adminPasskeySection.getAttribute('data-error-label');
          setBusy(adminPasskeyForm, false);
        }
      });
    }

    var registerBtn = document.getElementById('register-btn');
    if (!registerBtn) return;
    var registerSection = document.getElementById('register-section');
    var passkeyRecovery = document.getElementById('passkey-recovery-keys');
    var passkeyRecoveryValues = document.getElementById('passkey-recovery-values');
    var passkeyRecoveryConfirm = document.getElementById('passkey-recovery-confirm');
    var passkeyActivate = document.getElementById('passkey-activate');

    function showStatus(type, msg) {
      var el = document.getElementById('register-status');
      el.className = 'alert alert-' + (type === 'error' ? 'error' : 'success');
      el.textContent = msg;
      el.hidden = false;
    }

    if (!window.PublicKeyCredential) {
      registerBtn.disabled = true;
      showStatus('error', registerSection.getAttribute('data-passkey-unsupported-label') || '');
      return;
    }

    function bufferDecode(value) {
      return Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/')), function (c) { return c.charCodeAt(0); });
    }

    function bufferEncode(value) {
      return btoa(String.fromCharCode.apply(null, new Uint8Array(value)))
        .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    registerBtn.addEventListener('click', function () {
      var name = document.getElementById('passkey-name').value.trim() || registerSection.getAttribute('data-passkey-default-name') || '';
      var currentPassword = document.getElementById('passkey-current-password').value;
      var btn = this;
      btn.disabled = true;
      btn.textContent = registerSection.getAttribute('data-passkey-waiting-label') || '';

      fetch(appPath('/users/passkeys/begin-register'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: currentPassword }),
        credentials: 'same-origin'
      })
      .then(function (r) { return r.json(); })
      .then(function (body) {
        if (!body.ok) throw new Error(body.message || body.error);
        var opts = body.data;
        opts.publicKey.challenge = bufferDecode(opts.publicKey.challenge);
        opts.publicKey.user.id = bufferDecode(opts.publicKey.user.id);
        if (opts.publicKey.excludeCredentials) {
          opts.publicKey.excludeCredentials = opts.publicKey.excludeCredentials.map(function (c) {
            return { id: bufferDecode(c.id), type: c.type, transports: c.transports };
          });
        }
        return navigator.credentials.create(opts);
      })
      .then(function (cred) {
        var body = {
          id: cred.id,
          rawId: bufferEncode(cred.rawId),
          type: cred.type,
          response: {
            attestationObject: bufferEncode(cred.response.attestationObject),
            clientDataJSON: bufferEncode(cred.response.clientDataJSON)
          }
        };
        return fetch(appPath('/users/passkeys/finish-register') + '?name=' + encodeURIComponent(name), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'same-origin',
          body: JSON.stringify(body)
        });
      })
      .then(function (r) { return r.json(); })
      .then(function (body) {
        if (!body.ok) throw new Error(body.message || body.error);
        if (body.data && body.data.recovery_keys_saved_required) {
          var acknowledgementID = body.data.acknowledgement_id;
          if (!acknowledgementID) throw new Error(body.message || registerSection.getAttribute('data-confirm-error-label'));
          renderRecoveryKeyValues(passkeyRecoveryValues, body.data.recovery_keys);
          passkeyRecovery.hidden = false;
          registerBtn.hidden = true;
          passkeyRecoveryConfirm.addEventListener('change', function () {
            passkeyActivate.disabled = !passkeyRecoveryConfirm.checked;
          });
          passkeyActivate.addEventListener('click', function () {
            passkeyActivate.disabled = true;
            fetch(registerSection.getAttribute('data-confirm-url'), {
              method: 'POST', credentials: 'same-origin',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
              body: new URLSearchParams({ csrf_token: registerSection.getAttribute('data-csrf-token'), acknowledgement_id: acknowledgementID, acknowledged: 'true' })
            })
            .then(function (response) { return response.json().then(function (data) { return { response: response, data: data }; }); })
            .then(function (result) {
              if (!result.response.ok || !result.data.ok) throw new Error(result.data.message || registerSection.getAttribute('data-passkey-failure-label'));
              showStatus('success', registerSection.getAttribute('data-passkey-success-label') || '');
              window.location.reload();
            })
            .catch(function (error) {
              showStatus('error', error.message || registerSection.getAttribute('data-passkey-failure-label') || '');
              passkeyActivate.disabled = false;
            });
          }, { once: true });
          return;
        }
        showStatus('success', registerSection.getAttribute('data-passkey-success-label') || '');
        setTimeout(function () { window.location.reload(); }, 1200);
      })
      .catch(function (err) {
        showStatus('error', err.message || registerSection.getAttribute('data-passkey-failure-label') || '');
        btn.disabled = false;
        btn.textContent = registerSection.getAttribute('data-passkey-register-label') || '';
      });
    });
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
      showStep(3);
    });

    wizard.querySelector('[data-setup-action="config"]').addEventListener('submit', function (event) {
      event.preventDefault();
      var form = event.currentTarget;
      var button = form.querySelector('button[type="submit"]');
      run(button, function () {
        return request('/config', {
          app_name: form.elements.app_name.value,
          domain: form.elements.domain.value,
          mode: form.elements.mode.value,
          timezone: form.elements.timezone.value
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
          return saveSettings(true);
        });
      });
    });

    wizard.querySelector('[data-setup-action="services"]').addEventListener('click', function (event) {
      run(event.currentTarget, function () {
        return request('/services', {
          multi_user: wizard.querySelector('#setup-multi-user').checked,
          https_enabled: wizard.querySelector('#setup-enable-https').value === 'true',
          certificate_source: wizard.querySelector('#setup-certificate-source').value,
          certificate_email: wizard.querySelector('#setup-certificate-email').value,
          certificate_challenge: wizard.querySelector('#setup-certificate-challenge').value,
          certificate_staging: wizard.querySelector('#setup-certificate-staging').checked,
          certificate_path: wizard.querySelector('#setup-certificate-path').value,
          private_key_path: wizard.querySelector('#setup-private-key-path').value
        }).then(function () { showStep(6); });
      });
    });

    wizard.querySelector('[data-setup-action="complete"]').addEventListener('click', function (event) {
      run(event.currentTarget, function () {
        return request('/complete').then(function (data) {
          statusBox.textContent = completeLabel;
          statusBox.hidden = false;
          window.location.assign(appPath(data.admin_path || adminPath));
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
    document.querySelectorAll('[data-passkey-login]').forEach(function (button) {
      button.addEventListener('click', async function () {
        var error = document.querySelector('[data-passkey-error]');
        var identifierField = document.querySelector('#identifier');
        button.disabled = true;
        try {
          if (!window.PublicKeyCredential || !navigator.credentials) throw new Error(button.getAttribute('data-unsupported-label'));
          var challengeRequest = {};
          if (identifierField) {
            if (!identifierField.value.trim()) {
              identifierField.focus();
              identifierField.reportValidity();
              button.disabled = false;
              return;
            }
            challengeRequest.identifier = identifierField.value.trim();
          }
          var challenge = await fetch(appPath('/server/auth/passkey/challenge'), {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(challengeRequest)
          });
          var envelope = await challenge.json();
          if (!challenge.ok || !envelope.ok) throw new Error(envelope.message || button.getAttribute('data-error-label'));
          var options = envelope.data.options;
          function decodeBase64URL(value) {
            var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
            while (base64.length % 4) base64 += '=';
            return Uint8Array.from(atob(base64), function (character) { return character.charCodeAt(0); });
          }
          function encodeBase64URL(value) {
            return btoa(String.fromCharCode.apply(null, new Uint8Array(value)))
              .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
          }
          options.publicKey.challenge = decodeBase64URL(options.publicKey.challenge);
          options.publicKey.allowCredentials = (options.publicKey.allowCredentials || []).map(function (credential) {
            return Object.assign({}, credential, { id: decodeBase64URL(credential.id) });
          });
          var credential = await navigator.credentials.get(options);
          if (!credential) throw new Error(button.getAttribute('data-error-label'));
          var assertion = {
            id: credential.id,
            rawId: encodeBase64URL(credential.rawId),
            type: credential.type,
            response: {
              authenticatorData: encodeBase64URL(credential.response.authenticatorData),
              clientDataJSON: encodeBase64URL(credential.response.clientDataJSON),
              signature: encodeBase64URL(credential.response.signature),
              userHandle: credential.response.userHandle ? encodeBase64URL(credential.response.userHandle) : null
            },
            clientExtensionResults: credential.getClientExtensionResults()
          };
          var verified = await fetch(appPath('/server/auth/passkey/verify'), {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(assertion)
          });
          if (verified.redirected) {
            window.location.assign(verified.url);
            return;
          }
          var result = await verified.json();
          throw new Error(result.message || button.getAttribute('data-error-label'));
        } catch (cause) {
          error.textContent = cause.message || button.getAttribute('data-error-label');
          button.disabled = false;
        }
      });
    });
  });

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-notification-live]').forEach(startNotificationLiveUpdates);
  });

  function startNotificationLiveUpdates(center) {
    var socketPath = center.getAttribute('data-notification-socket');
    var pollPath = center.getAttribute('data-notification-poll');
    if (!socketPath || !pollPath) return;

    var socket = null;
    var reconnectTimer = null;
    var pollTimer = null;
    var reconnectDelay = 1000;
    var stopped = false;
    var countPattern = center.getAttribute('data-notification-count-pattern') || '';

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
      item.setAttribute('data-read', 'false');
      item.setAttribute('data-notification-id', notification.id);
      var stack = document.createElement('div');
      stack.className = 'stack';
      var heading = document.createElement('div');
      var type = document.createElement('span');
      type.className = 'badge badge-neutral';
      var level = typeof notification.level === 'string' ? notification.level : '';
      type.textContent = center.getAttribute('data-notification-level-' + level) || level;
      var title = document.createElement('strong');
      title.className = 'hub-title';
      title.textContent = notification.title;
      var unread = document.createElement('span');
      unread.className = 'badge badge-error';
      unread.setAttribute('aria-label', center.getAttribute('data-notification-read-label') || '');
      heading.append(type, document.createTextNode(' '), title, unread);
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
          time.textContent = date.toLocaleString();
          stack.appendChild(time);
        }
      }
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
      item.append(stack, form);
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

    function pollHistory() {
      if (stopped || isSocketOpen()) return;
      window.fetch(pollPath, {
        method: 'GET',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { Accept: 'text/html' }
      }).then(function (response) {
        if (!response.ok) return null;
        return response.text();
      }).then(function (html) {
        if (!html || stopped || isSocketOpen()) return;
        var parsed = new DOMParser().parseFromString(html, 'text/html');
        var freshCenter = parsed.querySelector('[data-notification-live]');
        if (!freshCenter) return;
        center.replaceChildren.apply(center, Array.from(freshCenter.childNodes));
        countPattern = freshCenter.getAttribute('data-notification-count-pattern') || countPattern;
      }).catch(function () {});
    }

    function startPolling() {
      pollHistory();
      if (!pollTimer) pollTimer = window.setInterval(pollHistory, 20000);
    }

    function stopPolling() {
      if (pollTimer) window.clearInterval(pollTimer);
      pollTimer = null;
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
        startPolling();
        scheduleReconnect();
        return;
      }
      socket.addEventListener('open', function () {
        reconnectDelay = 1000;
        stopPolling();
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
        startPolling();
        scheduleReconnect();
      });
      socket.addEventListener('error', function () {
        if (socket && socket.readyState !== WebSocket.CLOSED) socket.close();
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
      stopPolling();
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (socket) socket.close(1000, 'page hidden');
    }, { once: true });

    startPolling();
    if (window.WebSocket) connect();
  }

})();
