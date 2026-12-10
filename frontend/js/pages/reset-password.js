document.addEventListener('DOMContentLoaded', async function () {
  var params = new URLSearchParams(window.location.search);
  var token = params.get('token') || '';

  var loadingEl = document.getElementById('rp-loading');
  var invalidEl = document.getElementById('rp-invalid');
  var invalidMsg = document.getElementById('rp-invalid-msg');
  var formWrap = document.getElementById('rp-form-wrap');

  var form = document.getElementById('reset-form');
  var pwInput = document.getElementById('rp-password');
  var cfInput = document.getElementById('rp-confirm');
  var toggle1 = document.getElementById('rp-toggle-1');
  var toggle2 = document.getElementById('rp-toggle-2');
  var strengthLabel = document.getElementById('rp-strength-label');
  var rulesList = document.getElementById('rp-rules');
  var matchHint = document.getElementById('rp-match-hint');
  var errBox = document.getElementById('rp-error');
  var errText = document.getElementById('rp-error-text');
  var submitBtn = document.getElementById('rp-submit-btn');

  // Validate token on load
  var check = await window.NidsApi.validateResetToken(token);
  if (loadingEl) loadingEl.classList.add('hidden');

  if (!check || !check.ok || !check.data || !check.data.valid) {
    if (invalidMsg) invalidMsg.textContent = (check && check.error) || 'This password reset link is invalid or has expired.';
    if (invalidEl) invalidEl.classList.remove('hidden');
    return;
  }

  if (formWrap) formWrap.classList.remove('hidden');

  function wireToggle(btn, input) {
    if (!btn || !input) return;
    btn.addEventListener('click', function () {
      var showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.textContent = showing ? 'Show' : 'Hide';
    });
  }
  wireToggle(toggle1, pwInput);
  wireToggle(toggle2, cfInput);

  function evalPassword(pw) {
    return {
      len: pw.length >= 8,
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      num: /\d/.test(pw),
    };
  }

  function updateHints() {
    var pw = pwInput ? pwInput.value : '';
    var cf = cfInput ? cfInput.value : '';
    var r = evalPassword(pw);
    var score = (r.len ? 1 : 0) + (r.upper ? 1 : 0) + (r.lower ? 1 : 0) + (r.num ? 1 : 0);

    if (rulesList) {
      Object.keys(r).forEach(function (key) {
        var li = rulesList.querySelector('[data-rule="' + key + '"]');
        if (li) {
          li.className = r[key] ? 'text-[#027A48] font-medium' : 'text-[#475467]';
        }
      });
    }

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

  if (pwInput) pwInput.addEventListener('input', updateHints);
  if (cfInput) cfInput.addEventListener('input', updateHints);

  if (form) {
    form.addEventListener('submit', async function (e) {
      e.preventDefault();
      if (errBox) errBox.classList.add('hidden');

      var pw = pwInput ? pwInput.value : '';
      var cf = cfInput ? cfInput.value : '';
      var r = evalPassword(pw);

      if (!r.len || !r.upper || !r.lower || !r.num) {
        if (errText) errText.textContent = 'Password must be at least 8 characters and include uppercase, lowercase, and a number.';
        if (errBox) { errBox.classList.remove('hidden'); errBox.classList.add('flex'); }
        return;
      }
      if (pw !== cf) {
        if (errText) errText.textContent = 'Passwords do not match.';
        if (errBox) { errBox.classList.remove('hidden'); errBox.classList.add('flex'); }
        return;
      }

      if (submitBtn) submitBtn.disabled = true;
      var res = await window.NidsApi.resetPassword(token, pw);
      if (submitBtn) submitBtn.disabled = false;

      if (!res || !res.ok) {
        if (errText) errText.textContent = (res && res.error) || 'Unable to reset password.';
        if (errBox) { errBox.classList.remove('hidden'); errBox.classList.add('flex'); }
        return;
      }

      if (window.NidsAuth) {
        window.NidsAuth.setFlashToast('Password updated successfully. Please sign in.', 'success');
      }
      window.location.replace('../index.html#signin');
    });
  }
});
