/**
 * Sensor Fleet & Network Tap Topology page interactions.
 * Loads sensors via NidsApi.getSensors and supports Admin-only capture Start/Stop via NidsApi.toggleCapture.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = window.NidsAuth && window.NidsAuth.isAdmin();

  function loadSensors() {
    if (!window.NidsApi) return;
    window.NidsApi.getSensors().then(function (res) {
      if (!res || !res.ok || !Array.isArray(res.data)) return;
      var online = res.data.filter(function (s) { return s.status === 'Online'; }).length;
      var headerSpan = document.querySelector('.font-code-md.text-code-md.text-on-surface');
      if (headerSpan) {
        headerSpan.textContent = 'Cluster: ' + online + '/' + res.data.length + ' Nodes Online (Sample data)';
      }
    });
  }

  // Wire top action buttons (Refresh Telemetry, Diagnostic Log, Add Sensor Node)
  document.querySelectorAll('main button').forEach(function (btn) {
    var txt = (btn.textContent || '').trim();
    if (txt.indexOf('Refresh Telemetry') !== -1) {
      btn.addEventListener('click', function () {
        loadSensors();
        if (window.NidsUI) window.NidsUI.showToast('Sensor telemetry refreshed (Sample data).', 'info');
      });
    } else if (txt.indexOf('Cluster Diagnostic Log') !== -1) {
      btn.addEventListener('click', function () {
        if (window.NidsUI) window.NidsUI.showToast('Diagnostic log stream is simulated in mock mode.', 'info');
      });
    } else if (txt.indexOf('Add Sensor Node') !== -1) {
      btn.addEventListener('click', function () {
        if (!isAdmin) {
          if (window.NidsUI) window.NidsUI.showToast('Not authorised: Administrator access required to add sensors.', 'error');
          return;
        }
        if (window.NidsUI) window.NidsUI.showToast('Sensor provisioning requires backend deployment.', 'info');
      });
    } else if (txt.indexOf('Start') !== -1 || txt.indexOf('Stop') !== -1 || txt.indexOf('Capture') !== -1) {
      btn.addEventListener('click', function () {
        if (!isAdmin) {
          if (window.NidsUI) window.NidsUI.showToast('Not authorised: Only Administrators can start/stop capture.', 'error');
          return;
        }
        var starting = txt.indexOf('Start') !== -1;
        window.NidsApi.toggleCapture('SEN-01', starting).then(function (r) {
          if (r && r.ok && window.NidsUI) {
            window.NidsUI.showToast('Capture ' + (starting ? 'started' : 'stopped') + ' on SEN-01.', 'success');
          }
        });
      });
    }
  });

  loadSensors();
});
