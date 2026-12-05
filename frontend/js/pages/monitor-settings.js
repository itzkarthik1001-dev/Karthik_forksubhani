/**
 * Monitor Settings page (Admin only).
 * Fetches GET /api/v1/interfaces fresh on every page load & refresh (never stores IP in browser).
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var adminOnlyCard = document.getElementById('ms-admin-only-card');
  var mainWrap = document.getElementById('ms-main-form-wrap');

  if (!isAdmin) {
    if (adminOnlyCard) adminOnlyCard.classList.remove('hidden');
    if (mainWrap) mainWrap.classList.add('hidden');
    return;
  }
  if (mainWrap) mainWrap.classList.remove('hidden');

  var ifaceSelect = document.getElementById('ms-interface');
  var ifaceDetails = document.getElementById('ms-iface-details');
  var medInput = document.getElementById('th-medium');
  var highInput = document.getElementById('th-high');
  var errMed = document.getElementById('err-th-medium');
  var errHigh = document.getElementById('err-th-high');
  var saveBtn = document.getElementById('ms-save-btn');
  var errBanner = document.getElementById('ms-error-banner');
  var errText = document.getElementById('ms-error-text');

  var interfacesList = [];

  function showBanner(msg) {
    if (!errBanner || !errText) return;
    if (msg) {
      errText.textContent = msg;
      errBanner.classList.remove('hidden');
    } else {
      errBanner.classList.add('hidden');
    }
  }

  function renderSelectedDetails(name) {
    if (!ifaceDetails) return;
    var item = interfacesList.find(function (i) { return i.name === name; });
    if (!item) {
      ifaceDetails.textContent = 'No matching live interface selected.';
      return;
    }
    ifaceDetails.textContent = '';
    ifaceDetails.appendChild(el('div', { className: 'grid grid-cols-1 sm:grid-cols-2 gap-2' }, [
      el('div', {}, [el('strong', { text: 'Name: ' }), el('span', { text: item.name })]),
      el('div', {}, [el('strong', { text: 'IPv4: ' }), el('span', { className: 'nids-mono', text: item.IPv4 || item.ip || '—' })]),
      el('div', {}, [el('strong', { text: 'MAC: ' }), el('span', { className: 'nids-mono', text: item.MAC || '—' })]),
      el('div', {}, [el('strong', { text: 'Status: ' }), el('span', { text: (item.is_up ? 'Up' : 'Down') + (item.is_wifi ? ' · Wi-Fi' : '') })]),
    ]));
  }

  function renderInterfaces(list, selectedName) {
    interfacesList = list || [];
    if (!ifaceSelect) return;
    ifaceSelect.textContent = '';
    interfacesList.forEach(function (item) {
      var ipVal = item.IPv4 || item.ip || 'no IP';
      var label = item.name + ' – ' + ipVal + ' (' + (item.is_up ? 'Up' : 'Down') + (item.is_wifi ? ', Wi-Fi' : '') + ')';
      var opt = el('option', { value: item.name, text: label });
      if (item.name === selectedName) opt.selected = true;
      ifaceSelect.appendChild(opt);
    });
    renderSelectedDetails(ifaceSelect.value);
  }

  function validateThresholds() {
    var m = Number(medInput.value);
    var h = Number(highInput.value);
    var mMsg = '';
    var hMsg = '';
    if (isNaN(m) || m <= 0 || m >= 1) mMsg = 'Medium threshold must be > 0 and < 1.';
    if (isNaN(h) || h <= 0 || h > 1) hMsg = 'High threshold must be > 0 and <= 1.';
    if (!mMsg && !hMsg && m >= h) hMsg = 'High threshold must be strictly greater than Medium threshold.';
    if (errMed) { errMed.textContent = mMsg; errMed.classList.toggle('hidden', !mMsg); }
    if (errHigh) { errHigh.textContent = hMsg; errHigh.classList.toggle('hidden', !hMsg); }
    return !mMsg && !hMsg;
  }

  function loadFresh() {
    showBanner(null);
    Promise.all([
      window.NidsApi.getMonitorInterfaces(),
      window.NidsApi.getMonitorSettings(),
    ]).then(function (results) {
      var ifRes = results[0];
      var setRes = results[1];
      if (!ifRes || !ifRes.ok) {
        showBanner((ifRes && ifRes.error) || 'Failed to load live interfaces.');
        return;
      }
      if (!setRes || !setRes.ok) {
        showBanner((setRes && setRes.error) || 'Failed to load monitor settings.');
        renderInterfaces(ifRes.data, '');
        return;
      }
      var s = setRes.data;
      renderInterfaces(ifRes.data, s.interface);
      if (medInput) medInput.value = String(s.medium_threshold != null ? s.medium_threshold : 0.30);
      if (highInput) highInput.value = String(s.high_threshold != null ? s.high_threshold : 0.60);
    });
  }

  if (ifaceSelect) {
    ifaceSelect.addEventListener('change', function () {
      var chosen = ifaceSelect.value;
      renderSelectedDetails(chosen);
      window.NidsApi.selectMonitorInterface(chosen).then(function (res) {
        if (!res || !res.ok) {
          showBanner((res && res.error) || 'Failed to select interface.');
          return;
        }
        window.NidsUI.showToast('Selected interface: ' + res.data.name + ' (' + res.data.IPv4 + ')', 'success');
        loadFresh();
      });
    });
  }

  document.getElementById('ms-refresh-ifaces').addEventListener('click', function () {
    loadFresh();
    window.NidsUI.showToast('Refreshed live OS interfaces.', 'info');
  });

  document.getElementById('ms-reset-thresholds').addEventListener('click', function () {
    medInput.value = '0.30';
    highInput.value = '0.60';
    validateThresholds();
  });

  saveBtn.addEventListener('click', function () {
    if (!validateThresholds()) return;
    window.NidsApi.saveMonitorSettings({
      interface: ifaceSelect.value,
      medium_threshold: Number(medInput.value),
      high_threshold: Number(highInput.value),
    }).then(function (res) {
      if (!res || !res.ok) {
        showBanner((res && res.error) || 'Failed to save settings.');
        return;
      }
      showBanner(null);
      window.NidsUI.showToast('Settings saved.', 'success');
      loadFresh();
    });
  });

  loadFresh();
});
