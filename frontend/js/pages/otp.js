document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && window.NidsAuth.isLoggedIn()) {
    window.location.href = 'overview.html';
    return;
  }

  var pending = window.NidsAuth ? window.NidsAuth.getPendingOtp() : null;
  var otpSessionToken = pending && (pending.otpSessionToken || pending.tempToken);
  if (!otpSessionToken) {
    window.location.href = '../index.html#signin';
    return;
  }

  var email = (pending && pending.email) || (pending && pending.user && pending.user.email) || '';
  var sub = document.getElementById('otp-subtitle');
  if (sub && email) {
    sub.textContent = 'Enter the 6-digit authenticator code for ' + email + '.';
  }

  var setupBox = document.getElementById('otp-setup-box');
  var setupQrImg = document.getElementById('otp-qr-img');
  var setupSecret = document.getElementById('otp-setup-secret');
  var setupUri = document.getElementById('otp-setup-uri');
  var copySecretBtn = document.getElementById('copySecretBtn');
  if (pending && pending.setup && pending.setup.secret && setupBox) {
    setupBox.classList.remove('hidden');
    if (setupQrImg && pending.setup.qrDataUri) setupQrImg.src = pending.setup.qrDataUri;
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

      window.NidsAuth.setSession(res.data.token, res.data.user, res.data.expiresAt);
      window.location.href = window.NidsAuth.homeUrl();
    });
  }
});
