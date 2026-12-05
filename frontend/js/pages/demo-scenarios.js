/**
 * Safe Demo Scenarios page (Admin only).
 * Runs simulated scenarios via NidsApi.runDemoScenario(id) and displays results.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var adminOnlyCard = document.getElementById('demo-admin-only-card');
  var mainWrap = document.getElementById('demo-main-wrap');

  if (!isAdmin) {
    if (adminOnlyCard) adminOnlyCard.classList.remove('hidden');
    if (mainWrap) mainWrap.classList.add('hidden');
    return;
  }
  if (mainWrap) mainWrap.classList.remove('hidden');

  var SCENARIOS = [
    {
      id: '1',
      name: '1. Normal traffic (System C → System B)',
      description: 'Simulates normal completed HTTP browsing from System C (192.168.1.30) to Web Server System B (192.168.1.20).',
      expected: 'Expected result: No alert generated.',
      alertsHref: 'alerts.html',
    },
    {
      id: '2',
      name: '2. Suspicious pattern (System A → System B)',
      description: 'Simulates 42 new connections in 10 s with 38 incomplete handshakes from System A (192.168.1.10) to System B (192.168.1.20).',
      expected: 'Expected result: Rule-based alert with source 192.168.1.10 and destination 192.168.1.20.',
      alertsHref: 'alerts.html',
    },
    {
      id: '3',
      name: '3. False-positive check (heavy completed requests)',
      description: 'Simulates legitimate heavy traffic from System C where all 28 TCP requests complete cleanly.',
      expected: 'Expected result: Informational / Needs investigation at most, never labelled malicious.',
      alertsHref: 'alerts.html?priority=Informational',
    },
    {
      id: '4',
      name: '4. Priority demonstration',
      description: 'Runs four simulated events with varying evidence strength, repeats, and destination importance.',
      expected: 'Expected result: Distinct Low, Medium, High, and Critical priorities.',
      alertsHref: 'alerts.html',
    },
    {
      id: '5',
      name: '5. Visibility limitation',
      description: 'Simulates traffic between two hosts on an unmirrored switch port that System D cannot see.',
      expected: 'Expected result: "Traffic not visible" recorded in Coverage with no invented source IP.',
      alertsHref: 'monitor-coverage.html',
    },
  ];

  var grid = document.getElementById('demo-cards-grid');

  function renderCards() {
    if (!grid) return;
    grid.textContent = '';

    SCENARIOS.forEach(function (sc) {
      var statusBadge = el('span', { className: 'nids-badge nids-badge-info', text: 'Ready' });
      var runBtn = el('button', { type: 'button', className: 'nids-btn-primary nids-btn-sm' }, 'Run scenario');
      var linkEl = el('a', { href: sc.alertsHref, className: 'text-[13px] font-medium text-[#1D4ED8] hover:underline' }, sc.id === '5' ? 'Open Monitor Coverage' : 'Open resulting alerts');
      var resultBox = el('div', { className: 'hidden mt-3 p-3 rounded-[4px] bg-[#F8FAFC] border border-[#E4E7EC] space-y-1 text-[13px]' });

      runBtn.addEventListener('click', function () {
        runBtn.disabled = true;
        statusBadge.textContent = 'Running...';
        statusBadge.className = 'nids-badge nids-badge-medium';

        window.NidsApi.runDemoScenario(sc.id).then(function (res) {
          runBtn.disabled = false;
          if (!res || !res.ok || !res.data) {
            statusBadge.textContent = 'Error';
            statusBadge.className = 'nids-badge nids-badge-high';
            window.NidsUI.showToast((res && res.error) || 'Scenario failed.', 'error');
            return;
          }

          var d = res.data;
          statusBadge.textContent = 'Completed';
          statusBadge.className = 'nids-badge nids-badge-low';

          if (d.alert_id) {
            linkEl.href = 'alert-detail.html?id=' + encodeURIComponent(d.alert_id);
          } else {
            linkEl.href = sc.alertsHref;
          }

          resultBox.textContent = '';
          resultBox.classList.remove('hidden');
          resultBox.appendChild(el('div', { className: 'flex flex-wrap items-center gap-2' }, [
            el('span', { className: 'nids-label-sim', text: 'Simulation' }),
            el('span', { className: 'font-semibold text-[#101828]', text: 'Alert ID: ' + (d.alert_id || 'None') }),
            el('span', { className: 'text-[#475467]', text: 'Priority: ' + (d.priority || 'None') }),
          ]));
          resultBox.appendChild(el('p', { className: 'text-[#475467]', text: d.explanation || '' }));

          window.NidsUI.showToast('Simulated scenario ' + sc.id + ' completed.', 'success');
        }).catch(function () {
          runBtn.disabled = false;
          statusBadge.textContent = 'Error';
          statusBadge.className = 'nids-badge nids-badge-high';
        });
      });

      var card = el('section', { className: 'nids-card p-4 flex flex-col justify-between' }, [
        el('div', { className: 'space-y-2' }, [
          el('div', { className: 'flex flex-wrap items-center justify-between gap-2' }, [
            el('h2', { className: 'text-[15px] font-semibold text-[#101828]', text: sc.name }),
            el('div', { className: 'flex items-center gap-1.5' }, [
              el('span', { className: 'nids-label-sim', text: 'Simulation' }),
              statusBadge,
            ]),
          ]),
          el('p', { className: 'text-[13px] text-[#475467]', text: sc.description }),
          el('p', { className: 'text-[12px] font-medium text-[#1F2937]', text: sc.expected }),
          resultBox,
        ]),
        el('div', { className: 'mt-4 pt-3 border-t border-[#E4E7EC] flex flex-wrap items-center justify-between gap-2' }, [
          runBtn,
          linkEl,
        ]),
      ]);

      grid.appendChild(card);
    });
  }

  var resetBtn = document.getElementById('demo-reset-btn');
  if (resetBtn) {
    resetBtn.addEventListener('click', function () {
      window.NidsApi.resetDemoData().then(function (res) {
        if (res && res.ok) {
          renderCards();
          window.NidsUI.showToast('Demo data reset.', 'info');
        } else {
          window.NidsUI.showToast((res && res.error) || 'Could not reset demo data.', 'error');
        }
      });
    });
  }

  renderCards();
});
