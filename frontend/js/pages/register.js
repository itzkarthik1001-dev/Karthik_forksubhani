/**
 * Operator Onboarding & Registration page logic (js/pages/register.js)
 * Validates password complexity and persists new Analyst account via NidsApi.registerAccount().
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && window.NidsAuth.isLoggedIn()) {
    window.location.replace(window.NidsAuth.homeUrl());
    return;
  }

  var form = document.getElementById('registerForm');
  var nameInput = document.getElementById('reg-name');
  var emailInput = document.getElementById('reg-email');
  var shiftInput = document.getElementById('reg-shift');
  var pwInput = document.getElementById('reg-password');
  var cfInput = document.getElementById('reg-confirm');
  var toggleBtn = document.getElementById('reg-toggle-pw');
  var strengthLabel = document.getElementById('reg-strength-label');
  var matchHint = document.getElementById('reg-match-hint');
  var errBox = document.getElementById('reg-error');
  var errText = document.getElementById('reg-error-text');
  var submitBtn = document.getElementById('reg-submit-btn');
  var btnText = document.getElementById('reg-btn-text');

  if (toggleBtn && pwInput) {
    toggleBtn.addEventListener('click', function () {
      var show = pwInput.type === 'password';
      pwInput.type = show ? 'text' : 'password';
      if (cfInput) cfInput.type = show ? 'text' : 'password';
      toggleBtn.textContent = show ? 'Hide' : 'Show';
    });
  }

  function evalPassword(pw) {
    return {
      len: pw.length >= 8,
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      num: /\d/.test(pw),
    };
  }

  function updateStrength() {
    var pw = pwInput ? pwInput.value : '';
    var cf = cfInput ? cfInput.value : '';
    var r = evalPassword(pw);
    var score = (r.len ? 1 : 0) + (r.upper ? 1 : 0) + (r.lower ? 1 : 0) + (r.num ? 1 : 0);

    if (strengthLabel) {
      if (!pw) {
        strengthLabel.textContent = '—';
        strengthLabel.className = 'font-semibold text-[#475467]';
      } else if (score <= 2) {
        strengthLabel.textContent = 'Weak';
        strengthLabel.className = 'font-semibold text-[#B42318]';
      } else if (score === 3) {
        strengthLabel.textContent = 'Fair';
        strengthLabel.className = 'font-semibold text-[#B54708]';
      } else {
        strengthLabel.textContent = 'Strong';
        strengthLabel.className = 'font-semibold text-[#027A48]';
      }
    }

    if (matchHint) {
      if (!cf) {
        matchHint.classList.add('hidden');
      } else if (pw === cf) {
        matchHint.textContent = 'Passwords match.';
        matchHint.className = 'text-[12px] mt-1 text-[#027A48] font-medium';
      } else {
        matchHint.textContent = 'Passwords do not match.';
        matchHint.className = 'text-[12px] mt-1 text-[#B42318] font-medium';
      }
    }
  }

  if (pwInput) pwInput.addEventListener('input', updateStrength);
  if (cfInput) cfInput.addEventListener('input', updateStrength);

  function showError(msg) {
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

      var name = nameInput ? nameInput.value.trim() : '';
      var email = emailInput ? emailInput.value.trim() : '';
      var shift = shiftInput ? shiftInput.value : '';
      var pw = pwInput ? pwInput.value : '';
      var cf = cfInput ? cfInput.value : '';

      if (!name) return showError('Please enter your display name.');
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return showError('Please enter a valid email address.');

      var r = evalPassword(pw);
      if (!r.len || !r.upper || !r.lower || !r.num) {
        return showError('Password must be at least 8 characters with uppercase, lowercase, and a number.');
      }
      if (pw !== cf) return showError('Passwords do not match.');

      if (submitBtn) submitBtn.disabled = true;
      if (btnText) btnText.textContent = 'Creating account...';

      var res = await window.NidsApi.registerAccount({
        name: name,
        email: email,
        password: pw,
        shift: shift,
      });

      if (submitBtn) submitBtn.disabled = false;
      if (btnText) btnText.textContent = 'Create Analyst Account';

      if (!res || !res.ok) {
        return showError((res && res.error) || 'Unable to register account.');
      }

      if (window.NidsAuth) {
        window.NidsAuth.setFlashToast('Account created for ' + email + '. Sign in to verify OTP.', 'success');
      }
      window.location.href = 'login.html';
    });
  }
});
