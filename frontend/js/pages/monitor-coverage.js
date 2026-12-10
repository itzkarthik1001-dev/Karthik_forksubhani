/**
 * Monitor Coverage & Service Health page.
 * Displays service diagnostics, visible host summary, observation gaps, and placement help.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var useMock = !!(window.NidsConfig && window.NidsConfig.USE_MOCK);
  var simBanner = document.getElementById('cov-sim-banner');
  if (simBanner) simBanner.classList.toggle('hidden', !useMock);

  function setText(id, txt) {
    var node = document.getElementById(id);
    if (node) node.textContent = txt;
  }

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    var h = String(Math.floor(s / 3600)).padStart(2, '0');
    var m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    var rem = String(s % 60).padStart(2, '0');
    return h + ':' + m + ':' + rem;
  }

  function visBadge(vis) {
    if (vis === 'Visible') return el('span', { className: 'nids-badge nids-badge-low', text: 'Visible' });
    if (vis === 'Not seen recently') return el('span', { className: 'nids-badge nids-badge-medium', text: 'Not seen recently' });
    return el('span', { className: 'nids-badge nids-badge-info', text: 'Not visible' });
  }

  function loadCoverage() {
    window.NidsApi.getMonitorCoverage().then(function (res) {
      if (!res || !res.ok || !res.data) {
        window.NidsUI.showToast((res && res.error) || 'Failed to load coverage.', 'error');
        return;
      }
      var d = res.data;
      var svc = d.service || {};

      var statePill = document.getElementById('cov-state-pill');
      if (statePill) {
        var st = svc.state || 'stopped';
        statePill.textContent = st === 'monitoring' ? 'Monitoring' : (st === 'error' ? 'Error' : 'Stopped');
        statePill.className = st === 'monitoring'
          ? 'nids-status-pill nids-status-pill--monitoring'
          : (st === 'error' ? 'nids-status-pill nids-status-pill--error' : 'nids-status-pill');
      }

      setText('cov-uptime', formatDuration(svc.uptime_s));
      setText('cov-heartbeat', svc.heartbeat_age_s != null ? (svc.heartbeat_age_s + ' s ago') : 'No heartbeat yet');
      setText('cov-packets', Number(svc.packets_seen || 0).toLocaleString('en-US'));
      setText('cov-dropped', Number(svc.packets_dropped || 0).toLocaleString('en-US'));
      setText('cov-open-flows', Number(svc.open_flows || 0).toLocaleString('en-US'));
      setText('cov-queue', Number(svc.queue_length || 0).toLocaleString('en-US'));
      setText('cov-db-ok', svc.database_ok ? 'OK' : 'Unavailable');
      setText('cov-last-error', svc.last_error || 'None');

      setText('cov-visibility-summary', d.visibility_summary || 'No visible hosts recorded yet.');

      var tbody = document.getElementById('cov-hosts-tbody');
      if (tbody) {
        tbody.textContent = '';
        (d.hosts || []).forEach(function (h) {
          tbody.appendChild(el('tr', {}, [
            el('td', { className: 'nids-mono font-medium', text: h.ip || '—' }),
            el('td', { text: h.label + (h.is_monitor ? ' (Monitor)' : '') }),
            el('td', { className: 'nids-mono text-[#475467]', text: h.last_seen ? h.last_seen.replace('T', ' ').slice(0, 19) : 'Never' }),
            el('td', { className: 'text-right nids-kpi-num', text: Number(h.packets_seen || 0).toLocaleString('en-US') }),
            el('td', {}, [visBadge(h.visibility)]),
          ]));
        });
      }

      var gapsEl = document.getElementById('cov-gaps-list');
      if (gapsEl) {
        gapsEl.textContent = '';
        var gaps = d.gaps || [];
        if (!gaps.length) {
          gapsEl.appendChild(el('p', { className: 'text-[#64748B]', text: 'No observation gaps or dropped-packet warnings recorded.' }));
        } else {
          gaps.forEach(function (g) {
            gapsEl.appendChild(el('div', { className: 'p-3 rounded-[4px] border border-[#E4E7EC] bg-[#F8FAFC]' }, [
              el('div', { className: 'flex flex-wrap items-center justify-between gap-2' }, [
                el('span', { className: 'font-semibold text-[#101828]', text: g.reason || 'Observation gap' }),
                el('span', { className: 'nids-mono text-[12px] text-[#64748B]', text: (g.started_at || '').replace('T', ' ').slice(0, 19) }),
              ]),
              el('p', { className: 'text-[13px] text-[#475467] mt-1', text: g.explanation || '' }),
              g.expected_flow ? el('p', { className: 'nids-mono text-[12px] text-[#64748B] mt-1', text: 'Expected: ' + g.expected_flow }) : null,
            ]));
          });
        }
      }
    });
  }

  var helpBtn = document.getElementById('cov-help-toggle');
  var helpBody = document.getElementById('cov-help-body');
  if (helpBtn && helpBody) {
    helpBtn.addEventListener('click', function () {
      var opening = helpBody.classList.contains('hidden');
      helpBody.classList.toggle('hidden', !opening);
      helpBtn.setAttribute('aria-expanded', String(opening));
      helpBtn.textContent = opening ? 'Hide explanation' : 'Show explanation';
    });
  }

  var refreshBtn = document.getElementById('cov-refresh-btn');
  if (refreshBtn) refreshBtn.addEventListener('click', loadCoverage);

  loadCoverage();
});
