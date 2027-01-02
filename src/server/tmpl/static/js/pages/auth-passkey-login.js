(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    document.querySelectorAll('[data-passkey-login]').forEach(function (button) {
      button.addEventListener('click', async function () {
        var app = window.CaslinkApp;
        var error = document.querySelector('[data-passkey-error]');
        var csrfToken = button.getAttribute('data-csrf-token');
        var originalLabel = button.textContent;
        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
        button.textContent = button.getAttribute('data-waiting-label');
        error.hidden = true;
        try {
          if (!window.PublicKeyCredential || !navigator.credentials) throw new Error(button.getAttribute('data-unsupported-label'));
          var challenge = await fetch(app.appPath('/server/auth/passkey/challenge'), {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken }, body: '{}'
          });
          var envelope = await challenge.json();
          if (!challenge.ok || !envelope.ok) throw new Error(envelope.message || button.getAttribute('data-error-label'));
          var options = envelope.data.options;
          options.publicKey.challenge = app.decodeBase64URL(options.publicKey.challenge);
          options.publicKey.allowCredentials = (options.publicKey.allowCredentials || []).map(function (credential) {
            return Object.assign({}, credential, { id: app.decodeBase64URL(credential.id) });
          });
          var credential = await navigator.credentials.get(options);
          if (!credential) throw new Error(button.getAttribute('data-error-label'));
          var assertion = {
            id: credential.id,
            rawId: app.encodeBase64URL(credential.rawId),
            type: credential.type,
            response: {
              authenticatorData: app.encodeBase64URL(credential.response.authenticatorData),
              clientDataJSON: app.encodeBase64URL(credential.response.clientDataJSON),
              signature: app.encodeBase64URL(credential.response.signature),
              userHandle: credential.response.userHandle ? app.encodeBase64URL(credential.response.userHandle) : null
            },
            clientExtensionResults: credential.getClientExtensionResults()
          };
          var verified = await fetch(app.appPath('/server/auth/passkey/verify'), {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrfToken },
            body: JSON.stringify({ challenge_id: envelope.data.challenge_id, credential: assertion })
          });
          if (verified.redirected) {
            window.location.assign(verified.url);
            return;
          }
          var result = await verified.json();
          var redirect = result.data && result.data.redirect ? result.data.redirect : result.redirect;
          if (verified.ok && redirect) {
            window.location.assign(redirect);
            return;
          }
          throw new Error(result.message || button.getAttribute('data-error-label'));
        } catch (cause) {
          error.textContent = cause.message || button.getAttribute('data-error-label');
          error.hidden = false;
          error.focus();
          button.textContent = originalLabel;
          button.removeAttribute('aria-busy');
          button.disabled = false;
        }
      });
    });
  });
})();
