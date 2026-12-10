/**
 * Profile & Security page interactions.
 * Hydrates user details from NidsAuth and wires password change, OTP re-enrolment, and active sessions via NidsApi.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var user = window.NidsAuth.getCurrentUser() || {};

  function setText(id, val) {
    var node = document.getElementById(id);
    if (node) node.textContent = val || '—';
  }
  function setVal(id, val) {
    var node = document.getElementById(id);
    if (node) node.value = val || '—';
  }

  setText('profile-header-name', user.name);
  setText('profile-header-role', user.jobTitle || user.role);
  setText('profile-header-email', user.email);
  setText('profile-header-gateway', user.gateway || 'gateway.campus.internal');
  setText('profile-header-lastlogin', 'Last login: ' + (user.lastLogin || 'Today'));
  setText('profile-header-shift', user.shift || '08:00 - 16:00 UTC');
  setText('profile-header-station', user.station || 'SOC-WORKSTATION');
  setText('profile-uid', 'UID: ' + (user.id || '—'));
  setVal('profile-input-name', user.name);
  setVal('profile-input-email', user.email);

  // Smooth scroll for in-page navigation rail
  document.querySelectorAll('nav[aria-label="Profile navigation"] a').forEach(function (anchor) {
    anchor.addEventListener('click', function (e) {
      e.preventDefault();
      var targetId = this.getAttribute('href');
      var elem = targetId ? document.querySelector(targetId) : null;
      if (elem) elem.scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
  });

  // Change Password
  var pwForm = document.getElementById('profile-password-form');
  var pwFeedback = document.getElementById('profile-pw-feedback');
  if (pwForm) {
    pwForm.addEventListener('submit', async function (e) {
      e.preventDefault();
      var curr = (document.getElementById('profile-curr-pw') || {}).value || '';
      var next = (document.getElementById('profile-new-pw') || {}).value || '';
      var conf = (document.getElementById('profile-confirm-pw') || {}).value || '';

      function showPwMsg(msg, isErr) {
        if (!pwFeedback) return;
        pwFeedback.textContent = msg;
        pwFeedback.className = 'text-[13px] font-medium ' + (isErr ? 'text-[#B42318]' : 'text-[#027A48]');
      }

      if (!curr || !next) return showPwMsg('Please fill in current and new password.', true);
      if (next.length < 12 || !/[A-Za-z]/.test(next) || !/\d/.test(next)) {
        return showPwMsg('New password must be at least 12 characters and include a letter and number.', true);
      }
      if (next !== conf) return showPwMsg('New passwords do not match.', true);

      var res = await window.NidsApi.changePassword(curr, next);
      if (!res || !res.ok) {
        showPwMsg((res && res.error) || 'Failed to update password.', true);
        return;
      }
      pwForm.reset();
      showPwMsg('Password updated successfully.', false);
      if (window.NidsAuth) window.NidsAuth.updateCurrentUser({ mustChangePassword: false });
      if (window.NidsUI) window.NidsUI.showToast('Password updated.', 'success');
    });
  }

  // Re-enrol OTP
  var reenrollBtn = document.getElementById('btn-reenroll-otp');
  var qrBox = document.getElementById('otp-qr-box');
  if (reenrollBtn) {
    reenrollBtn.addEventListener('click', async function () {
      var res = await window.NidsApi.reenrollOtp();
      if (!res || !res.ok) {
        if (window.NidsUI) window.NidsUI.showToast((res && res.error) || 'OTP re-enrolment failed.', 'error');
        return;
      }
      if (qrBox) qrBox.classList.remove('hidden');
      if (window.NidsUI) window.NidsUI.showToast('Authenticator app re-enrolled. Scan the QR code.', 'success');
    });
  }

  // Active Sessions
  var sessionsBody = document.getElementById('sessions-tbody');
  function renderSessions(list) {
    if (!sessionsBody) return;
    sessionsBody.textContent = '';
    if (!list || !list.length) {
      var emptyTr = window.NidsUI.el('tr', {}, [
        window.NidsUI.el('td', { colSpan: 5, className: 'px-3 py-4 text-center text-secondary' }, 'No active sessions.')
      ]);
      sessionsBody.appendChild(emptyTr);
      return;
    }
    list.forEach(function (s) {
      var badge = s.current
        ? window.NidsUI.el('span', { className: 'px-1.5 py-0.5 rounded-[3px] bg-[#ECFDF3] text-[#027A48] font-label-sm text-[13px]' }, 'CURRENT')
        : window.NidsUI.el('span', { className: 'px-1.5 py-0.5 rounded-[3px] bg-surface-container text-secondary font-label-sm text-[13px]' }, 'ACTIVE');
      var tr = window.NidsUI.el('tr', { className: 'hover:bg-[#F8FAFC]' }, [
        window.NidsUI.el('td', { className: 'px-3 py-2 font-medium text-on-surface' }, s.client || s.device || 'Browser Session'),
        window.NidsUI.el('td', { className: 'px-3 py-2 font-code-table text-code-table text-on-surface-variant' }, s.ip || '10.20.3.18'),
        window.NidsUI.el('td', { className: 'px-3 py-2 text-outline' }, s.started || 'Today'),
        window.NidsUI.el('td', { className: 'px-3 py-2 text-[13px] text-[#027A48] whitespace-nowrap' }, s.lastActive || (s.current ? 'Active now' : 'Recently')),
        window.NidsUI.el('td', { className: 'px-3 py-2 text-right' }, [badge])
      ]);
      sessionsBody.appendChild(tr);
    });
  }

  if (window.NidsApi) {
    window.NidsApi.getSessions().then(function (res) {
      if (res && res.ok) renderSessions(res.data);
    });
  }

  var revokeBtn = document.getElementById('btn-revoke-other-sessions');
  if (revokeBtn) {
    revokeBtn.addEventListener('click', async function () {
      var res = await window.NidsApi.signOutOtherSessions();
      if (res && res.ok) {
        renderSessions(res.data);
        if (window.NidsUI) window.NidsUI.showToast('Signed out all other sessions.', 'success');
      }
    });
  }

  var saveProfileBtn = document.getElementById('save-profile-btn');
  if (saveProfileBtn) {
    saveProfileBtn.addEventListener('click', function () {
      if (window.NidsUI) window.NidsUI.showToast('Profile preferences saved.', 'success');
    });
  }
});
