document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && window.NidsAuth.isLoggedIn()) {
    window.location.replace(window.NidsAuth.homeUrl());
    return;
  }

  if (window.NidsAuth && window.NidsUI) {
    var flash = window.NidsAuth.consumeFlashToast();
    if (flash && flash.msg) {
      window.NidsUI.showToast(flash.msg, flash.type || 'info');
    }
  }

  var loginForm = document.getElementById('loginForm');
  var usernameInput = document.getElementById('username');
  var passwordInput = document.getElementById('password');
  var togglePasswordBtn = document.getElementById('togglePasswordBtn');
  var submitBtn = document.getElementById('submitBtn');
  var btnSpinner = document.getElementById('btnSpinner');
  var btnText = document.getElementById('btnText');
  var alertError = document.getElementById('alert-error');
  var alertErrorText = document.getElementById('alert-error-text');
  var alertLocked = document.getElementById('alert-locked');

  var failedAttempts = 0;
  var lockoutTimer = null;

  function togglePasswordVisibility() {
    if (!passwordInput || !togglePasswordBtn) return;
    var showing = passwordInput.type === 'text';
    passwordInput.type = showing ? 'password' : 'text';
    togglePasswordBtn.textContent = showing ? 'Show' : 'Hide';
    togglePasswordBtn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
  }

  function clearFeedback() {
    if (alertError) alertError.classList.add('hidden');
    if (alertLocked) alertLocked.classList.add('hidden');
    if (usernameInput) usernameInput.classList.remove('border-[#B42318]');
    if (passwordInput) passwordInput.classList.remove('border-[#B42318]');
  }

  function setLoading(loading) {
    if (btnSpinner) btnSpinner.classList.toggle('hidden', !loading);
    if (btnText) btnText.textContent = loading ? 'Signing in...' : 'Sign in';
    if (submitBtn) submitBtn.disabled = loading;
  }

  function showError(msg) {
    clearFeedback();
    if (alertError) {
      if (alertErrorText) alertErrorText.textContent = msg;
      alertError.classList.remove('hidden');
      alertError.classList.add('flex');
    }
    if (usernameInput) usernameInput.classList.add('border-[#B42318]');
    if (passwordInput) passwordInput.classList.add('border-[#B42318]');
  }

  function startLockout(seconds) {
    clearFeedback();
    var remaining = seconds;
    if (submitBtn) submitBtn.disabled = true;
    if (usernameInput) usernameInput.disabled = true;
    if (passwordInput) passwordInput.disabled = true;

    function updateLockedText() {
      var countdown = document.getElementById('lock-countdown');
      if (countdown) countdown.textContent = String(remaining);
      if (alertLocked) {
        alertLocked.classList.remove('hidden');
        alertLocked.classList.add('flex');
      }
    }

    updateLockedText();
    window.clearInterval(lockoutTimer);
    lockoutTimer = window.setInterval(function () {
      remaining -= 1;
      if (remaining <= 0) {
        window.clearInterval(lockoutTimer);
        failedAttempts = 0;
        if (alertLocked) alertLocked.classList.add('hidden');
        if (submitBtn) submitBtn.disabled = false;
        if (usernameInput) usernameInput.disabled = false;
        if (passwordInput) passwordInput.disabled = false;
      } else {
        updateLockedText();
      }
    }, 1000);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    clearFeedback();

    var email = usernameInput ? usernameInput.value.trim() : '';
    var password = passwordInput ? passwordInput.value : '';

    if (!email || !password) {
      showError('Please enter both your email address and password.');
      return;
    }

    setLoading(true);
    var res = await window.NidsApi.login(email, password);
    setLoading(false);

    if (!res || !res.ok) {
      showError((res && res.error) || 'Invalid credentials');
      return;
    }

    if (res.data && (res.data.otpSessionToken || res.data.otpRequired)) {
      var otpTok = res.data.otpSessionToken || res.data.tempToken;
      var emailAddr = res.data.email || (res.data.user && res.data.user.email) || email;
      var pendingSaved = window.NidsAuth.setPendingOtp(
        otpTok,
        emailAddr,
        res.data.setup || null,
        res.data.otpExpiresIn || 600
      );
      if (!pendingSaved) {
        showError('Your browser could not save the sign-in challenge. Enable site storage for localhost and try again.');
        return;
      }
      window.location.href = 'otp.html';
      return;
    }

    if (!window.NidsAuth.setSession(res.data.token, res.data.user, res.data.expiresAt)) {
      showError('Your browser could not save the sign-in session. Enable site storage for localhost and try again.');
      return;
    }
    window.location.href = window.NidsAuth.homeUrl();
  }

  if (togglePasswordBtn) togglePasswordBtn.addEventListener('click', togglePasswordVisibility);
  if (loginForm) loginForm.addEventListener('submit', handleSubmit);
});
