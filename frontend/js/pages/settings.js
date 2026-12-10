/**
 * System Settings page interactions.
 * Wires NidsAuth admin guard, NidsApi.getSettings / saveSettings, notice dismissal, slider sync, and defaults reset.
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAdmin()) return;

  (window.NidsApi ? window.NidsApi.getSettings() : Promise.resolve(null)).then((s) => {
    const medInput = document.getElementById('input-thresh-med');
    if (medInput && s && s.mediumThreshold != null) {
      medInput.value = String(s.mediumThreshold);
    }
    if (s && s.replaySpeed != null) {
      window.setSlider(s.replaySpeed);
    }
  });
});

window.saveSettings = function () {
  const noticeSaved = document.getElementById('notice-saved');
  const noticeWarning = document.getElementById('notice-warning');
  const medInput = document.getElementById('input-thresh-med');
  const slider = document.getElementById('speed-slider');

  const medVal = medInput ? parseFloat(medInput.value) : 0.45;
  if (isNaN(medVal) || medVal < 0.1 || medVal > 0.75) {
    if (noticeWarning) noticeWarning.classList.remove('hidden');
    if (noticeSaved) noticeSaved.classList.add('hidden');
    return;
  }

  const payload = {
    mediumThreshold: medVal,
    replaySpeed: slider ? Number(slider.value) : 20,
  };

  (window.NidsApi ? window.NidsApi.saveSettings(payload) : Promise.resolve()).then(() => {
    if (noticeSaved) noticeSaved.classList.remove('hidden');
    if (noticeWarning) noticeWarning.classList.add('hidden');
    if (window.NidsUI) window.NidsUI.showToast('Settings saved.');
  });
};

window.dismissNotice = function (id) {
  const el = document.getElementById(id);
  if (el) el.classList.add('hidden');
};

window.setSlider = function (val) {
  const slider = document.getElementById('speed-slider');
  const display = document.getElementById('speed-display');
  if (slider && display) {
    slider.value = val;
    display.innerText = val + ' flows/sec';
  }
};

window.resetDefaults = function () {
  window.setSlider(20);
  const medInput = document.getElementById('input-thresh-med');
  if (medInput) medInput.value = '0.45';
  window.dismissNotice('notice-saved');
  window.dismissNotice('notice-warning');
  if (window.NidsUI) window.NidsUI.showToast('Settings reset to defaults.');
};
