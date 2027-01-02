(function () {
  'use strict';

  var app = window.CaslinkApp;
  if (!app || typeof app.visibleCopyText !== 'function') return;

  document.addEventListener('click', function (event) {
    var target = event.target instanceof Element ? event.target : null;
    var button = target && target.closest('[data-js-download-text]');
    if (!button) return;

    var values = document.getElementById(button.getAttribute('aria-controls'));
    var text = app.visibleCopyText(values);
    if (!text) return;

    var url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain;charset=utf-8' }));
    var link = document.createElement('a');
    link.href = url;
    link.download = 'caslink-recovery-keys.txt';
    link.click();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });
})();
