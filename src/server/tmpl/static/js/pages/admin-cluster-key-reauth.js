(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    var section = document.getElementById('cluster-api-key-reauth');
    if (!section) return;
    var app = window.CaslinkApp;
    section.querySelectorAll('[data-cluster-api-key-form]').forEach(function (form) {
      var button = form.querySelector('[data-cluster-api-key-passkey]');
      var status = form.querySelector('[data-cluster-api-key-status]');
      var challengeField = form.elements.namedItem('reauth_challenge_id');
      var assertionField = form.elements.namedItem('reauth_assertion');
      if (!button || !status || !challengeField || !assertionField) return;
      button.hidden = false;
      button.addEventListener('click', async function () {
        button.disabled = true;
        status.textContent = section.getAttribute('data-waiting-label');
        try {
          if (!window.PublicKeyCredential || !navigator.credentials || !app) {
            throw new Error(section.getAttribute('data-unsupported-label'));
          }
          var response = await fetch(section.getAttribute('data-reauth-url'), {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
              'Content-Type': 'application/json',
              'X-CSRF-Token': section.getAttribute('data-csrf-token')
            },
            body: '{}'
          });
          var envelope = await response.json();
          if (!response.ok || envelope.ok === false) {
            throw new Error(envelope.message || section.getAttribute('data-error-label'));
          }
          var data = envelope.data || envelope;
          var options = data.public_key;
          options.challenge = app.decodeBase64URL(options.challenge);
          options.allowCredentials = (options.allowCredentials || []).map(function (credential) {
            return Object.assign({}, credential, { id: app.decodeBase64URL(credential.id) });
          });
          var credential = await navigator.credentials.get({ publicKey: options });
          if (!credential) throw new Error(section.getAttribute('data-error-label'));
          challengeField.value = data.challenge_id;
          assertionField.value = JSON.stringify({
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
          });
          form.requestSubmit();
        } catch (error) {
          status.textContent = error.message || section.getAttribute('data-error-label');
          button.disabled = false;
        }
      });
    });
  });
})();
