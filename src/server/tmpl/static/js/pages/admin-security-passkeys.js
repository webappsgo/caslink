(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', function () {
    var form = document.getElementById('admin-passkey-form');
    var section = document.getElementById('admin-passkey-section');
    if (!form || !section) return;

    var app = window.CaslinkApp;
    var status = document.getElementById('admin-passkey-status');
    var button = document.getElementById('admin-passkey-register');
    var recovery = document.getElementById('admin-recovery-keys');
    var recoveryValues = document.getElementById('admin-recovery-key-values');
    var recoveryConfirm = document.getElementById('admin-recovery-confirm');

    form.addEventListener('submit', async function (event) {
      event.preventDefault();
      app.holdPWAUpdate();
      try {
        if (!window.PublicKeyCredential || !navigator.credentials || typeof PublicKeyCredential.parseCreationOptionsFromJSON !== 'function') throw new Error(section.getAttribute('data-unsupported-label'));
        var setup = await fetch(section.getAttribute('data-setup-url'), {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': section.getAttribute('data-csrf-token') },
          body: JSON.stringify({ current_password: document.getElementById('current-password').value })
        });
        var setupEnvelope = await setup.json();
        if (!setup.ok || !setupEnvelope.ok) throw new Error(setupEnvelope.message || section.getAttribute('data-error-label'));
        var options = setupEnvelope.data.options;
        var publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        var credential = await navigator.credentials.create({ publicKey: publicKey });
        if (!credential) throw new Error(section.getAttribute('data-error-label'));
        var attestation = {
          id: credential.id,
          rawId: app.encodeBase64URL(credential.rawId),
          type: credential.type,
          response: {
            attestationObject: app.encodeBase64URL(credential.response.attestationObject),
            clientDataJSON: app.encodeBase64URL(credential.response.clientDataJSON)
          },
          clientExtensionResults: credential.getClientExtensionResults()
        };
        var name = document.getElementById('passkey-name').value.trim() || section.getAttribute('data-passkey-default-name');
        var registered = await fetch(section.getAttribute('data-register-url'), {
          method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ csrf_token: section.getAttribute('data-csrf-token'), challenge_id: setupEnvelope.data.challenge_id, credential: JSON.stringify(attestation), name: name })
        });
        var registerEnvelope = await registered.json();
        if (!registered.ok || !registerEnvelope.ok) throw new Error(registerEnvelope.message || section.getAttribute('data-error-label'));
        if (registerEnvelope.data.recovery_keys) {
          var acknowledgementID = registerEnvelope.data.acknowledgement_id;
          if (!acknowledgementID) throw new Error(registerEnvelope.message || section.getAttribute('data-confirm-error-label'));
          app.renderRecoveryKeyValues(recoveryValues, registerEnvelope.data.recovery_keys);
          recovery.hidden = false;
          status.textContent = '';
          app.setBusy(form, false);
          button.disabled = true;
          recoveryConfirm.focus();
          recoveryConfirm.addEventListener('change', async function () {
            if (!recoveryConfirm.checked) return;
            recoveryConfirm.disabled = true;
            try {
              var confirmed = await fetch(section.getAttribute('data-confirm-url'), {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: new URLSearchParams({ csrf_token: section.getAttribute('data-csrf-token'), acknowledgement_id: acknowledgementID, acknowledged: 'true' })
              });
              var confirmationEnvelope = await confirmed.json();
              if (!confirmed.ok || !confirmationEnvelope.ok) throw new Error(confirmationEnvelope.message || section.getAttribute('data-confirm-error-label'));
              app.releasePWAUpdate();
              window.location.reload();
            } catch (error) {
              recoveryConfirm.checked = false;
              recoveryConfirm.disabled = false;
              status.textContent = error.message || section.getAttribute('data-confirm-error-label');
            }
          });
          return;
        }
        status.textContent = section.getAttribute('data-success-label');
        app.releasePWAUpdate();
        window.location.reload();
      } catch (error) {
        status.textContent = error.message || section.getAttribute('data-error-label');
        app.setBusy(form, false);
        app.releasePWAUpdate();
      }
    });
  });
})();
