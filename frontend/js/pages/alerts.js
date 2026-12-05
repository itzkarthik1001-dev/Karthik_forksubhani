/**
 * Alerts Queue page (real backend API only, zero mock data, no Quarantine action).
 * Sorted High to Low by API (priority_score DESC, confidence DESC, row_number ASC).
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var el = window.NidsUI.el;
  var searchInput = document.getElementById('alerts-search-input');
  var typeSelect = document.getElementById('alerts-filter-type');
  var prioritySelect = document.getElementById('alerts-filter-priority');
  var statusSelect = document.getElementById('alerts-filter-status');
  var clearFiltersBtn = document.getElementById('alerts-clear-filters');
  var pageSizeSelect = document.getElementById('alerts-page-size');
  var tbody = document.querySelector('#view-default tbody');
  var viewDefault = document.getElementById('view-default');
  var viewSkeleton = document.getElementById('view-skeleton');
  var viewEmpty = document.getElementById('view-empty');
  var emptyTitle = document.getElementById('alerts-empty-title');
  var emptyDesc = document.getElementById('alerts-empty-desc');
  var totalBadge = document.getElementById('alerts-total-badge');
  var summaryPills = document.getElementById('alerts-summary-pills');
  var showingStart = document.getElementById('alerts-showing-start');
  var showingEnd = document.getElementById('alerts-showing-end');
  var showingTotal = document.getElementById('alerts-showing-total');
  var paginationWrap = document.getElementById('alerts-pagination');
  var detBanner = document.getElementById('alerts-detector-banner');
  var errBanner = document.getElementById('alerts-error-banner');
  var errText = document.getElementById('alerts-error-text');

  var currentPage = 1;
  var pageSize = 20;

  function showState(st) {
    if (viewDefault) viewDefault.classList.toggle('hidden', st !== 'default');
    if (viewSkeleton) viewSkeleton.classList.toggle('hidden', st !== 'skeleton');
    if (viewEmpty) viewEmpty.classList.toggle('hidden', st !== 'empty');
  }

  function prioBadge(p) {
    var cls = 'nids-badge nids-badge-low';
    if (p === 'High') cls = 'nids-badge nids-badge-high';
    else if (p === 'Medium') cls = 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: p || 'Low' });
  }

  function statusBadge(st) {
    var cls = 'nids-badge nids-badge-info';
    if (st === 'Confirmed') cls = 'nids-badge nids-badge-high';
    else if (st === 'False Positive') cls = 'nids-badge nids-badge-low';
    return el('span', { className: cls, text: st || 'Unreviewed' });
  }

  function loadAlerts() {
    showState('skeleton');
    if (errBanner) errBanner.classList.add('hidden');

    var params = {
      page: currentPage,
      perPage: pageSize,
      priority: prioritySelect ? prioritySelect.value : 'all',
      attack_type: typeSelect ? typeSelect.value : 'all',
      status: statusSelect ? statusSelect.value : 'all',
      search: searchInput ? searchInput.value.trim() : '',
    };

    Promise.all([
      window.NidsApi.getAlerts(params),
      window.NidsApi.getPrioritySummary(),
    ]).then(function (results) {
      var res = results[0];
      var sumRes = results[1];

      if (!res || !res.ok || !res.data) {
        if (errBanner && errText) {
          errText.textContent = (res && res.error) || 'Failed to load alerts from backend.';
          errBanner.classList.remove('hidden');
        }
        showState('empty');
        return;
      }

      var data = res.data;
      var items = Array.isArray(data.alerts) ? data.alerts : [];
      var total = Number(data.total || 0);
      var detStatus = data.detector_status || 'no_detector_loaded';

      if (detBanner) detBanner.classList.toggle('hidden', detStatus === 'loaded');
      if (totalBadge) totalBadge.textContent = total.toLocaleString('en-US') + ' alert' + (total === 1 ? '' : 's');

      if (sumRes && sumRes.ok && sumRes.data && summaryPills) {
        var sd = sumRes.data;
        summaryPills.textContent = 'High: ' + sd.High + ' · Medium: ' + sd.Medium + ' · Low: ' + sd.Low + ' · Allowed Normal: ' + sd.allowed;
      }

      if (!items.length) {
        if (emptyTitle && emptyDesc) {
          if (detStatus === 'no_detector_loaded' && total === 0) {
            emptyTitle.textContent = 'no_detector_loaded';
            emptyDesc.textContent = 'No trained model artifact is loaded in backend/models/. Zero alerts created.';
          } else {
            emptyTitle.textContent = 'No alerts match these filters';
            emptyDesc.textContent = 'Adjust filters or wait for live traffic alerts.';
          }
        }
        if (showingStart) showingStart.textContent = '0';
        if (showingEnd) showingEnd.textContent = '0';
        if (showingTotal) showingTotal.textContent = '0';
        if (paginationWrap) paginationWrap.textContent = '';
        showState('empty');
        return;
      }

      tbody.textContent = '';
      items.forEach(function (a) {
        var confirmBtn = el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-primary',
          onClick: function (e) {
            e.stopPropagation();
            window.NidsApi.reviewAlert(a.id, 'Confirm', '').then(function (r) {
              if (r && r.ok) {
                window.NidsUI.showToast('Alert #' + a.id + ' confirmed.', 'success');
                loadAlerts();
              }
            });
          },
        }, 'Confirm');

        var fpBtn = el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-secondary',
          onClick: function (e) {
            e.stopPropagation();
            window.NidsApi.reviewAlert(a.id, 'FalsePositive', '').then(function (r) {
              if (r && r.ok) {
                window.NidsUI.showToast('Alert #' + a.id + ' marked False Positive.', 'success');
                loadAlerts();
              }
            });
          },
        }, 'False Positive');

        tbody.appendChild(el('tr', {
          className: 'hover:bg-[#F9FAFB] cursor-pointer',
          onClick: function () { window.location.href = 'alert-detail.html?id=' + encodeURIComponent(a.id); },
        }, [
          el('td', {}, [prioBadge(a.priority)]),
          el('td', { className: 'text-right nids-mono font-semibold', text: Number(a.priority_score || 0).toFixed(4) }),
          el('td', { className: 'nids-mono text-[#475467]', text: (a.created_at || '').replace('T', ' ').slice(0, 19) }),
          el('td', { className: 'nids-mono font-medium', text: a.source_ip || '—' }),
          el('td', { className: 'nids-mono', text: a.dest_ip || '—' }),
          el('td', { text: a.protocol || 'TCP' }),
          el('td', { className: 'font-semibold', text: a.attack_type }),
          el('td', { className: 'text-right nids-kpi-num', text: (Number(a.confidence || 0) * 100).toFixed(1) + '%' }),
          el('td', {}, [statusBadge(a.status)]),
          el('td', { className: 'text-right' }, [
            el('div', { className: 'inline-flex items-center gap-1' }, [confirmBtn, fpBtn]),
          ]),
        ]));
      });

      var startIdx = (currentPage - 1) * pageSize + 1;
      var endIdx = Math.min(total, startIdx + items.length - 1);
      if (showingStart) showingStart.textContent = String(startIdx);
      if (showingEnd) showingEnd.textContent = String(endIdx);
      if (showingTotal) showingTotal.textContent = total.toLocaleString('en-US');

      var totalPages = Math.max(1, Math.ceil(total / pageSize));
      if (paginationWrap) {
        paginationWrap.textContent = '';
        paginationWrap.appendChild(el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-secondary',
          disabled: currentPage <= 1,
          onClick: function () { currentPage -= 1; loadAlerts(); },
        }, 'Previous'));
        paginationWrap.appendChild(el('span', { className: 'px-2 text-[13px]', text: currentPage + ' / ' + totalPages }));
        paginationWrap.appendChild(el('button', {
          type: 'button',
          className: 'nids-btn-sm nids-btn-secondary',
          disabled: currentPage >= totalPages,
          onClick: function () { currentPage += 1; loadAlerts(); },
        }, 'Next'));
      }

      showState('default');
    });
  }

  if (searchInput) searchInput.addEventListener('input', function () { currentPage = 1; loadAlerts(); });
  if (typeSelect) typeSelect.addEventListener('change', function () { currentPage = 1; loadAlerts(); });
  if (prioritySelect) prioritySelect.addEventListener('change', function () { currentPage = 1; loadAlerts(); });
  if (statusSelect) statusSelect.addEventListener('change', function () { currentPage = 1; loadAlerts(); });
  if (pageSizeSelect) pageSizeSelect.addEventListener('change', function () { pageSize = Number(pageSizeSelect.value) || 20; currentPage = 1; loadAlerts(); });
  if (clearFiltersBtn) clearFiltersBtn.addEventListener('click', function () {
    if (searchInput) searchInput.value = '';
    if (typeSelect) typeSelect.value = 'all';
    if (prioritySelect) prioritySelect.value = 'all';
    if (statusSelect) statusSelect.value = 'all';
    currentPage = 1;
    loadAlerts();
  });

  var urlStatus = new URLSearchParams(window.location.search).get('status');
  if (urlStatus && statusSelect) statusSelect.value = urlStatus;

  loadAlerts();
});
