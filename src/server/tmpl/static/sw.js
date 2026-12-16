// Caslink's service worker is an enhancement; all actions still work online
// without a controlling worker or JavaScript.
const BUILD_STAMP = __BUILD_STAMP__;
const APP_NAME = __APP_NAME__;
const CACHE_PREFIX = __CACHE_PREFIX__;
const CACHE_NAME = CACHE_PREFIX + BUILD_STAMP;
const STRINGS_CACHE = __STRINGS_CACHE__;
const STRINGS_KEY = '/offline-strings.json';
const BASE_PATH = new URL(self.registration.scope).pathname.replace(/\/$/, '');
const NAV_TIMEOUT_MS = 8000;
const VARIANT_KEY = appPath('/__offline/current-variant');
function appPath(path) {
  return BASE_PATH + '/' + String(path).replace(/^\/+/, '');
}
const PRECACHE_ASSETS = [
  appPath('/static/css/common.css?v=' + BUILD_STAMP),
  appPath('/static/css/components.css?v=' + BUILD_STAMP),
  appPath('/static/css/public.css?v=' + BUILD_STAMP),
  appPath('/static/js/app.js?v=' + BUILD_STAMP),
  appPath('/static/icons/icon-192.png?v=' + BUILD_STAMP),
  appPath('/static/icons/icon-512.png?v=' + BUILD_STAMP),
  appPath('/static/icons/icon-maskable-192.png?v=' + BUILD_STAMP),
  appPath('/static/icons/icon-maskable-512.png?v=' + BUILD_STAMP)
];

function withTimeout(promise, timeout) {
  return new Promise(function (resolve, reject) {
    var timer = setTimeout(function () { reject(new Error('Navigation timeout')); }, timeout);
    promise.then(function (value) {
      clearTimeout(timer);
      resolve(value);
    }, function (error) {
      clearTimeout(timer);
      reject(error);
    });
  });
}

async function fetchNavigation(request) {
  var deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await withTimeout(fetch(request), NAV_TIMEOUT_MS);
  } catch (error) {
    var remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return withTimeout(fetch(request), remaining);
  }
}

function validVariant(value) {
  return /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(value);
}

function offlineKey(variant, url) {
  var keyURL = new URL(appPath('/__offline/' + variant + url.pathname + url.search), self.location.origin);
  return new Request(keyURL);
}

async function deleteOfflineCopies(cache, url) {
  var wanted = url.pathname + url.search;
  var keys = await cache.keys();
  for (var index = 0; index < keys.length; index += 1) {
    var keyURL = new URL(keys[index].url);
    var prefix = appPath('/__offline/');
    if (keyURL.pathname.indexOf(prefix) !== 0) continue;
    var suffix = keyURL.pathname.slice(prefix.length);
    var separator = suffix.indexOf('/');
    if (separator > 0 && suffix.slice(separator) + keyURL.search === wanted) {
      await cache.delete(keys[index]);
    }
  }
}

async function currentVariant(cache) {
  var saved = await cache.match(VARIANT_KEY);
  return saved ? saved.text() : '';
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, function (character) {
    return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[character];
  });
}

async function offlineFallbackResponse(url) {
  var strings = {
    lang: 'en',
    dir: 'ltr',
    title: 'Offline',
    heading: 'You are offline',
    message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
    unavailable_title: 'Unavailable',
    unavailable_heading: 'This page could not be loaded',
    unavailable_message: 'The site did not respond. It may be restarting; this page tries again automatically.',
    reload: 'Try again'
  };
  try {
    var cache = await caches.open(STRINGS_CACHE);
    var saved = await cache.match(STRINGS_KEY);
    if (saved) {
      strings = Object.assign({}, strings, await saved.json());
    }
  } catch (error) {}
  var offline = self.navigator.onLine === false;
  var title = offline ? strings.title : strings.unavailable_title;
  var heading = offline ? strings.heading : strings.unavailable_heading;
  var message = offline ? strings.message : strings.unavailable_message;
  var target = url ? url.pathname + url.search : appPath('/');
  var documentText = '<!doctype html><html lang="' + escapeHTML(strings.lang) + '" dir="' + (strings.dir === 'rtl' ? 'rtl' : 'ltr') + '"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<meta name="color-scheme" content="dark light"><meta http-equiv="refresh" content="10">' +
    '<meta name="theme-color" content="#282a36"><link rel="stylesheet" href="' + appPath('/static/css/common.css?v=' + BUILD_STAMP) + '"><link rel="stylesheet" href="' + appPath('/static/css/components.css?v=' + BUILD_STAMP) + '"><link rel="stylesheet" href="' + appPath('/static/css/public.css?v=' + BUILD_STAMP) + '"><title>' + escapeHTML(title || APP_NAME) +
    '</title></head><body class="page-offline">' +
    '<main><h1>' + escapeHTML(heading || APP_NAME) + '</h1><p role="status">' + escapeHTML(message) +
    '</p><p><a class="btn btn-primary" href="' + escapeHTML(target) + '">' + escapeHTML(strings.reload) + '</a></p></main></body></html>';
  return new Response(documentText, {
    status: 503,
    headers: {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'}
  });
}

self.addEventListener('install', function (event) {
  event.waitUntil(caches.open(CACHE_NAME).then(function (cache) {
    return cache.addAll(PRECACHE_ASSETS);
  }));
});

self.addEventListener('activate', function (event) {
  event.waitUntil(caches.keys().then(function (keys) {
    return Promise.all(keys.filter(function (key) {
      return key.indexOf(CACHE_PREFIX) === 0 && key !== CACHE_NAME;
    }).map(function (key) { return caches.delete(key); }));
  }).then(function () { return self.clients.claim(); }));
});

self.addEventListener('message', function (event) {
  var message = event.data || {};
  if (message.type === 'SKIP_WAITING') {
    self.skipWaiting();
    return;
  }
  if (message.type === 'OFFLINE_TEXT' && message.strings && typeof message.strings === 'object') {
    event.waitUntil(caches.open(STRINGS_CACHE).then(function (cache) {
      return cache.put(STRINGS_KEY, new Response(JSON.stringify(message.strings), {
        headers: {'Content-Type': 'application/json'}
      }));
    }));
    return;
  }
  if (message.type === 'OFFLINE_VARIANT' && validVariant(message.variant || '')) {
    event.waitUntil(caches.open(CACHE_NAME).then(function (cache) {
      return cache.put(VARIANT_KEY, new Response(message.variant));
    }));
  }
});

self.addEventListener('push', function (event) {
  var payload = {};
  try {
    if (event.data) payload = event.data.json() || {};
  } catch (error) {
    if (event.data) payload.body = event.data.text();
  }
  var target = appPath('/');
  try {
    var candidate = new URL(payload.url || appPath('/'), self.location.origin);
    if (candidate.origin === self.location.origin) {
      var prefix = appPath('/');
      var pathname = candidate.pathname;
      if (BASE_PATH && pathname.indexOf(prefix) !== 0) pathname = appPath(pathname);
      target = pathname + candidate.search + candidate.hash;
    }
  } catch (error) {}
  var actions = Array.isArray(payload.actions) ? payload.actions.filter(function (action) {
    return action && typeof action.action === 'string' && typeof action.title === 'string';
  }).slice(0, 2) : [];
  event.waitUntil(self.registration.showNotification(
    typeof payload.title === 'string' && payload.title ? payload.title : APP_NAME,
    {
      body: typeof payload.body === 'string' ? payload.body : 'New notification',
      icon: appPath('/static/icons/icon-192.png?v=' + BUILD_STAMP),
      badge: appPath('/static/icons/badge-72.png?v=' + BUILD_STAMP),
      data: {url: target},
      actions: actions
    }
  ));
});

self.addEventListener('notificationclick', function (event) {
  event.notification.close();
  var target = appPath('/');
  try {
    var candidate = new URL((event.notification.data || {}).url || appPath('/'), self.location.origin);
    if (candidate.origin === self.location.origin) {
      var pathname = candidate.pathname;
      var prefix = appPath('/');
      if (BASE_PATH && pathname.indexOf(prefix) !== 0) pathname = appPath(pathname);
      candidate.pathname = pathname;
      target = candidate.href;
    }
  } catch (error) {}
  event.waitUntil(self.clients.matchAll({type: 'window', includeUncontrolled: true}).then(function (windowClients) {
    for (var index = 0; index < windowClients.length; index += 1) {
      var client = windowClients[index];
      if (client.url === target && 'focus' in client) return client.focus();
    }
    return self.clients.openWindow(target);
  }));
});

self.addEventListener('fetch', function (event) {
  var request = event.request;
  var url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (url.pathname.indexOf(appPath('/api/')) === 0) return;

  if (request.mode === 'navigate') {
    event.respondWith(fetchNavigation(request).then(function (response) {
      var variant = response.headers.get('X-Offline-Variant') || '';
      if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public' && validVariant(variant)) {
        var copy = response.clone();
        caches.open(CACHE_NAME).then(function (cache) { return cache.put(offlineKey(variant, url), copy); }).catch(function () {});
      } else {
        caches.open(CACHE_NAME).then(function (cache) { return deleteOfflineCopies(cache, url); }).catch(function () {});
      }
      return response;
    }).catch(async function () {
      try {
        var cache = await caches.open(CACHE_NAME);
        var variant = await currentVariant(cache);
        var cached = variant && validVariant(variant) ? await cache.match(offlineKey(variant, url)) : null;
        return cached || await offlineFallbackResponse(url);
      } catch (error) {
        return offlineFallbackResponse(url);
      }
    }).catch(function () {
      return offlineFallbackResponse(url);
    }));
    return;
  }

  if (url.pathname.indexOf(appPath('/static/')) === 0) {
    event.respondWith(caches.match(request).then(function (cached) {
      if (cached) return cached;
      return fetch(request).then(function (response) {
        if (response.ok && !response.redirected) {
          var copy = response.clone();
          caches.open(CACHE_NAME).then(function (cache) { return cache.put(request, copy); }).catch(function () {});
        }
        return response;
      });
    }).catch(function () {
      return new Response('', {status: 504, statusText: 'Gateway Timeout'});
    }));
    return;
  }

  event.respondWith(fetch(request).catch(function () {
    return new Response('', {status: 504, statusText: 'Gateway Timeout'});
  }));
});
