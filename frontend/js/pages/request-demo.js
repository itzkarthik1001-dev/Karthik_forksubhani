/**
 * Project Walkthrough form interactions (js/pages/request-demo.js)
 * Cleanly records walkthrough note in local session state without unimplemented backend claims.
 */
document.addEventListener('DOMContentLoaded', function () {
  var form = document.getElementById('demoForm');
  var btn = document.getElementById('submitDemoBtn');
  var banner = document.getElementById('walkthrough-success');
  var bannerText = document.getElementById('walkthrough-success-text');

  if (!form) return;
  form.addEventListener('submit', function (e) {
    e.preventDefault();
    var name = (document.getElementById('req-name') || {}).value || '';
    var email = (document.getElementById('req-email') || {}).value || '';
    var notes = (document.getElementById('req-notes') || {}).value || '';

    if (!name.trim() || !email.trim()) {
      if (window.NidsUI) window.NidsUI.showToast('Please enter your name and email.', 'error');
      return;
    }

    if (btn) btn.disabled = true;
    try {
      var list = JSON.parse(sessionStorage.getItem('nids_walkthrough_notes') || '[]');
      list.unshift({ name: name.trim(), email: email.trim(), notes: notes.trim(), ts: new Date().toISOString() });
      sessionStorage.setItem('nids_walkthrough_notes', JSON.stringify(list));
    } catch (err) {}

    window.setTimeout(function () {
      if (btn) btn.disabled = false;
      if (bannerText) {
        bannerText.textContent = 'Walkthrough inquiry saved for ' + name.trim() + ' (client-side prototype mode; email dispatch requires backend SMTP).';
      }
      if (banner) {
        banner.classList.remove('hidden');
        banner.classList.add('flex');
      }
      form.reset();
      if (window.NidsUI) window.NidsUI.showToast('Walkthrough note recorded locally.', 'success');
    }, 300);
  });
});
