document.addEventListener('DOMContentLoaded', function () {
  var form = document.getElementById('forgot-form');
  var emailInput = document.getElementById('fp-email');
  var emailError = document.getElementById('fp-email-error');
  var confirmBanner = document.getElementById('confirm-banner');
  var submitBtn = document.getElementById('fp-submit-btn');
  var btnText = document.getElementById('fp-btn-text');
  var resendRow = document.getElementById('resend-row');
  var resendBtn = document.getElementById('fp-resend-btn');
  var countdownEl = document.getElementById('resend-countdown');
  var resetLink = document.getElementById('fp-reset-link');

  var cooldownTimer = null;

  function isValidEmail(val) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(val);
  }

  function startCooldown(seconds) {
    var left = seconds;
    if (resendRow) resendRow.classList.remove('hidden');
    if (resendBtn) resendBtn.disabled = true;

    function render() {
      if (countdownEl) countdownEl.textContent = left > 0 ? '(' + left + 's)' : '';
    }
    render();
    window.clearInterval(cooldownTimer);
    cooldownTimer = window.setInterval(function () {
      left -= 1;
      if (left <= 0) {
        window.clearInterval(cooldownTimer);
        if (resendBtn) resendBtn.disabled = false;
      }
      render();
    }, 1000);
  }

  async function sendReset() {
    if (emailError) emailError.classList.add('hidden');
    var email = emailInput ? emailInput.value.trim() : '';

    if (!isValidEmail(email)) {
      if (emailError) {
        emailError.textContent = 'Please enter a valid email address.';
        emailError.classList.remove('hidden');
      }
      return;
    }

    if (submitBtn) submitBtn.disabled = true;
    if (btnText) btnText.textContent = 'Sending...';

    try {
      var res = await window.NidsApi.forgotPassword(email);
      if (!res || !res.ok) throw new Error((res && res.error) || 'Unable to send a reset link.');
      if (resetLink && res.data && res.data.resetUrl) {
        resetLink.href = res.data.resetUrl;
        resetLink.classList.add('nids-btn-secondary');
        resetLink.classList.remove('hidden');
      }
    } catch (error) {
      if (emailError) {
        emailError.textContent = error.message || 'Unable to send a reset link. Please try again.';
        emailError.classList.remove('hidden');
      }
    } finally {
      if (submitBtn) submitBtn.disabled = false;
      if (btnText) btnText.textContent = 'Send reset link';
      if (confirmBanner) {
        confirmBanner.classList.remove('hidden');
        confirmBanner.classList.add('flex');
      }
      startCooldown(30);
    }
  }

  if (form) {
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      sendReset();
    });
  }

  if (resendBtn) {
    resendBtn.addEventListener('click', function () {
      sendReset();
    });
  }
});
