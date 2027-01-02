(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    var section = document.getElementById('operator-token-reauth');
    var form = document.getElementById('operator-token-regenerate-form');
    var button = document.querySelector('[data-operator-token-passkey]');
    var status = document.getElementById('operator-token-passkey-status');
    var challengeField = form && form.elements.namedItem('reauth_challenge_id');
    var assertionField = form && form.elements.namedItem('reauth_assertion');
    if (!section || !form || !button || !status || !challengeField || !assertionField) return;

    var app = window.CaslinkApp;
    button.hidden = false;
    button.addEventListener('click', async function () {
      button.disabled = true;
      status.textContent = section.getAttribute('data-waiting-label');
      try {
        if (!window.PublicKeyCredential || !navigator.credentials) {
          throw new Error(section.getAttribute('data-unsupported-label'));
        }
        var challengeResponse = await fetch(section.getAttribute('data-reauth-url'), {
          method: 'POST',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': section.getAttribute('data-csrf-token')
          },
          body: '{}'
        });
        var challengeEnvelope = await challengeResponse.json();
        if (!challengeResponse.ok || challengeEnvelope.ok === false) {
          throw new Error(challengeEnvelope.message || section.getAttribute('data-error-label'));
        }
        var challengeData = challengeEnvelope.data || challengeEnvelope;
        var options = challengeData.public_key;
        options.challenge = app.decodeBase64URL(options.challenge);
        options.allowCredentials = (options.allowCredentials || []).map(function (credential) {
          return Object.assign({}, credential, { id: app.decodeBase64URL(credential.id) });
        });
        var credential = await navigator.credentials.get({ publicKey: options });
        if (!credential) throw new Error(section.getAttribute('data-error-label'));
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
        challengeField.value = challengeData.challenge_id;
        assertionField.value = JSON.stringify(assertion);
        form.requestSubmit();
      } catch (error) {
        status.textContent = error.message || section.getAttribute('data-error-label');
        button.disabled = false;
      }
    });
  });
})();
