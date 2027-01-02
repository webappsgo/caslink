(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    var registerButton = document.getElementById('register-btn');
    var section = document.getElementById('register-section');
    if (!registerButton || !section) return;

    var app = window.CaslinkApp;
    var recovery = document.getElementById('passkey-recovery-keys');
    var recoveryValues = document.getElementById('passkey-recovery-values');
    var recoveryConfirm = document.getElementById('passkey-recovery-confirm');
    var activateButton = document.getElementById('passkey-activate');

    function showStatus(type, message) {
      var element = document.getElementById('register-status');
      element.className = 'alert alert-' + (type === 'error' ? 'error' : 'success');
      element.textContent = message;
      element.hidden = false;
    }

        if (!window.PublicKeyCredential || !navigator.credentials || typeof PublicKeyCredential.parseCreationOptionsFromJSON !== 'function') {
      registerButton.disabled = true;
      showStatus('error', section.getAttribute('data-passkey-unsupported-label') || '');
      return;
    }

    registerButton.addEventListener('click', function () {
      app.holdPWAUpdate();
      var name = document.getElementById('passkey-name').value.trim() || section.getAttribute('data-passkey-default-name') || '';
      var currentPassword = document.getElementById('passkey-current-password').value;
      var button = this;
      button.disabled = true;
      button.textContent = section.getAttribute('data-passkey-waiting-label') || '';

      fetch(section.getAttribute('data-start-url'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': section.getAttribute('data-csrf-token') },
        body: JSON.stringify({ current_password: currentPassword }),
        credentials: 'same-origin'
      })
      .then(function (response) { return response.json(); })
      .then(function (body) {
        if (!body.ok) throw new Error(body.message || body.error);
        var options = body.data.options;
        var challengeID = body.data.challenge_id;
        var publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        return navigator.credentials.create({ publicKey: publicKey }).then(function (credential) {
          return { credential: credential, challenge_id: challengeID };
        });
      })
      .then(function (ceremony) {
        var credential = ceremony.credential;
        var requestBody = {
          challenge_id: ceremony.challenge_id,
          name: name,
          id: credential.id,
          rawId: app.encodeBase64URL(credential.rawId),
          type: credential.type,
          response: {
            attestationObject: app.encodeBase64URL(credential.response.attestationObject),
            clientDataJSON: app.encodeBase64URL(credential.response.clientDataJSON)
          }
        };
        return fetch(section.getAttribute('data-complete-url'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': section.getAttribute('data-csrf-token') },
          credentials: 'same-origin',
          body: JSON.stringify({ challenge_id: requestBody.challenge_id, name: requestBody.name, credential: {
            id: requestBody.id,
            rawId: requestBody.rawId,
            type: requestBody.type,
            response: requestBody.response
          } })
        });
      })
      .then(function (response) { return response.json(); })
      .then(function (body) {
        if (!body.ok) throw new Error(body.message || body.error);
        if (body.data && body.data.acknowledgement_id) {
          var acknowledgementID = body.data.acknowledgement_id;
          if (!acknowledgementID) throw new Error(body.message || section.getAttribute('data-confirm-error-label'));
          app.renderRecoveryKeyValues(recoveryValues, body.data.recovery_keys);
          recovery.hidden = false;
          registerButton.hidden = true;
          recoveryConfirm.addEventListener('change', function () {
            activateButton.disabled = !recoveryConfirm.checked;
          });
          document.getElementById('passkey-acknowledgement-id').value = acknowledgementID;
          return;
        }
        showStatus('success', section.getAttribute('data-passkey-success-label') || '');
        app.releasePWAUpdate();
        window.setTimeout(function () { window.location.reload(); }, 1200);
      })
      .catch(function (error) {
        showStatus('error', error.message || section.getAttribute('data-passkey-failure-label') || '');
        button.disabled = false;
        button.textContent = section.getAttribute('data-passkey-register-label') || '';
        app.releasePWAUpdate();
      });
    });
  });
})();
