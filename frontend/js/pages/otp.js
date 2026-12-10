document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && window.NidsAuth.isLoggedIn()) {
    window.location.href = 'overview.html';
    return;
  }

  var pending = window.NidsAuth ? window.NidsAuth.getPendingOtp() : null;
  var otpSessionToken = pending && (pending.otpSessionToken || pending.tempToken);
  if (!otpSessionToken) {
    var missingError = document.getElementById('otp-error');
    var missingErrorText = document.getElementById('otp-error-text');
    var missingForm = document.getElementById('otpForm');
    if (missingErrorText) {
      missingErrorText.textContent = 'The sign-in challenge is missing or expired. Return to sign in and try again.';
    }
    if (missingError) {
      missingError.classList.remove('hidden');
      missingError.classList.add('flex');
    }
    if (missingForm) missingForm.classList.add('hidden');
    return;
  }

  var email = (pending && pending.email) || (pending && pending.user && pending.user.email) || '';
  var sub = document.getElementById('otp-subtitle');
  if (sub) {
    sub.textContent = pending.setup
      ? 'Scan this QR code once with Google Authenticator to enroll' + (email ? ' ' + email : '') +
        ', then enter a fresh 6-digit code at every sign-in.'
      : 'Enter the current 6-digit code from Google Authenticator' + (email ? ' for ' + email : '') +
        '. A fresh code is required every sign-in; the QR code is only for initial setup.';
  }

  var setupBox = document.getElementById('otp-setup-box');
  var setupQrImg = document.getElementById('otp-qr-img');
  var setupSecret = document.getElementById('otp-setup-secret');
  var setupUri = document.getElementById('otp-setup-uri');
  var copySecretBtn = document.getElementById('copySecretBtn');
  if (pending && pending.setup && pending.setup.secret && setupBox) {
    setupBox.classList.remove('hidden');
    var qrFallback = document.getElementById('otp-qr-fallback');
    if (setupQrImg) {
      setupQrImg.addEventListener('error', function () {
        setupQrImg.classList.add('hidden');
        if (qrFallback) qrFallback.classList.remove('hidden');
      });
      if (pending.setup.qrDataUri) {
        setupQrImg.src = pending.setup.qrDataUri;
      } else {
        setupQrImg.classList.add('hidden');
        if (qrFallback) qrFallback.classList.remove('hidden');
      }
    }
    if (setupSecret) setupSecret.textContent = pending.setup.secret;
    if (setupUri) setupUri.textContent = pending.setup.otpUri || '';
    if (copySecretBtn) {
      copySecretBtn.addEventListener('click', function () {
        if (navigator.clipboard) {
          navigator.clipboard.writeText(pending.setup.secret).then(function () {
            copySecretBtn.textContent = 'Copied!';
            setTimeout(function () { copySecretBtn.textContent = 'Copy'; }, 1500);
          });
        }
      });
    }
  }

  var form = document.getElementById('otpForm');
  var codeInput = document.getElementById('otp-code');
  var errBox = document.getElementById('otp-error');
  var errText = document.getElementById('otp-error-text');
  var submitBtn = document.getElementById('otpSubmitBtn');
  var btnText = document.getElementById('otpBtnText');
  var backLink = document.getElementById('otp-back-link');

  if (codeInput) codeInput.focus();

  if (backLink) {
    backLink.addEventListener('click', function () {
      if (window.NidsAuth) window.NidsAuth.clearPendingOtp();
    });
  }

  function showErr(msg) {
    if (errText) errText.textContent = msg;
    if (errBox) {
      errBox.classList.remove('hidden');
      errBox.classList.add('flex');
    }
  }

  if (form) {
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      if (errBox) errBox.classList.add('hidden');

      var code = codeInput ? codeInput.value.replace(/\s+/g, '') : '';
      if (!/^\d{6}$/.test(code)) {
        showErr('Please enter a valid 6-digit numeric code.');
        return;
      }

      if (submitBtn) submitBtn.disabled = true;
      if (btnText) btnText.textContent = 'Verifying...';

      var res = await window.NidsApi.verifyOtp(otpSessionToken, code);

      if (submitBtn) submitBtn.disabled = false;
      if (btnText) btnText.textContent = 'Verify and continue';

      if (!res || !res.ok) {
        showErr((res && res.error) || 'Invalid 6-digit verification code.');
        return;
      }

      if (!window.NidsAuth.setSession(res.data.token, res.data.user, res.data.expiresAt)) {
        showErr('Verification succeeded, but the browser could not save the session. Enable site storage and sign in again.');
        return;
      }
      if (res.data.user && res.data.user.mustChangePassword) {
        window.location.href = 'profile.html?mustChangePassword=1';
        return;
      }
      window.location.href = window.NidsAuth.homeUrl();
    });
  }
});
