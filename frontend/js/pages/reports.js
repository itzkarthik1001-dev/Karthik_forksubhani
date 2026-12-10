/**
 * Reports & Compliance page — wired to NidsApi.
 * All numbers labelled "Sample data". Download gated by canDownloadReports().
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  /* ── Modal helpers ──────────────────────────────────────────────── */
  const genModal     = document.getElementById('generateReportModal');
  const openGenBtn   = document.getElementById('openGenerateModal');
  const closeGenBtn  = document.getElementById('closeGenerateModal');
  const cancelGenBtn = document.getElementById('cancelGenerateBtn');
  const confirmGenBtn = document.getElementById('confirmGenerateBtn');

  function openModal()  { if (genModal) { genModal.classList.remove('hidden'); genModal.classList.add('flex'); } }
  function closeModal() { if (genModal) { genModal.classList.add('hidden');    genModal.classList.remove('flex'); } }

  if (openGenBtn)   openGenBtn.addEventListener('click', openModal);
  if (closeGenBtn)  closeGenBtn.addEventListener('click', closeModal);
  if (cancelGenBtn) cancelGenBtn.addEventListener('click', closeModal);
  if (genModal)     genModal.addEventListener('click', (e) => { if (e.target === genModal) closeModal(); });

  /* ── Generate report ────────────────────────────────────────────── */
  if (confirmGenBtn) {
    confirmGenBtn.addEventListener('click', async () => {
      confirmGenBtn.disabled = true;
      confirmGenBtn.classList.add('opacity-80', 'pointer-events-none');
      confirmGenBtn.textContent = 'Generating…';

      const typeEl  = document.getElementById('report-type');
      const fmtEl   = document.getElementById('report-format');
      const rangeEl = document.getElementById('report-date-range');
      const params  = {
        type:      typeEl  ? typeEl.value  : 'WEEKLY',
        format:    fmtEl   ? fmtEl.value   : 'PDF',
        dateRange: rangeEl ? rangeEl.value : '7d',
      };

      try {
        const result = await window.NidsApi.generateReport(params);
        confirmGenBtn.textContent = 'Generated!';
        if (window.NidsUI) window.NidsUI.showToast('Report "' + (result.name || params.type) + '" generated (Sample data).');
        setTimeout(() => {
          closeModal();
          confirmGenBtn.textContent = 'Generate Report';
          confirmGenBtn.disabled = false;
          confirmGenBtn.classList.remove('opacity-80', 'pointer-events-none');
          loadReports(); // refresh table
        }, 900);
      } catch (err) {
        confirmGenBtn.textContent = 'Error — retry';
        confirmGenBtn.disabled = false;
        confirmGenBtn.classList.remove('opacity-80', 'pointer-events-none');
      }
    });
  }

  /* ── Load report list ───────────────────────────────────────────── */
  async function loadReports() {
    if (!window.NidsApi) return;
    try {
      const reports = await window.NidsApi.getReports();
      renderReportsTable(reports || []);
    } catch (_) { /* keep static HTML fallback */ }
  }

  function renderReportsTable(reports) {
    const tbody = document.getElementById('reports-tbody');
    if (!tbody || !reports.length) return;

    const canDl = window.NidsAuth && window.NidsAuth.canDownloadReports
      ? window.NidsAuth.canDownloadReports()
      : false;

    tbody.innerHTML = '';
    reports.forEach((r) => {
      const tr = document.createElement('tr');
      tr.className = 'hover:bg-surface-container-low transition-colors bg-surface-container-lowest';

      const dlBtn = canDl
        ? `<button class="p-1 hover:bg-surface-container rounded text-primary hover:text-on-primary-container"
              title="Download Document" type="button" data-report-id="${r.id}" data-report-fmt="${r.format || 'PDF'}">
            <svg style="width:16px;height:16px" class="nids-icon" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"
              aria-hidden="true"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4"/>
              <polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
           </button>`
        : `<span class="text-xs text-tertiary" title="Download restricted">—</span>`;

      tr.innerHTML = `
        <td class="px-4 py-2.5 font-medium text-on-surface">${escTxt(r.title || r.name)}</td>
        <td class="px-3 py-2.5">
          <span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-surface-container text-on-surface-variant font-label-sm text-label-sm">
            ${escTxt(r.type || 'REPORT')}
          </span>
        </td>
        <td class="px-3 py-2.5 text-[13px] text-tertiary whitespace-nowrap">${escTxt((r.createdAt || '—').replace('T', ' ').slice(0, 19))}</td>
        <td class="px-3 py-2.5">
          <span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-surface-container-high text-primary text-[12px] font-semibold">
            ${escTxt(r.format || 'PDF')}
          </span>
        </td>
        <td class="px-3 py-2.5 text-[13px] text-right text-tertiary whitespace-nowrap">${escTxt(r.size || '—')}</td>
        <td class="px-4 py-2.5 text-on-surface-variant text-[13px]">${escTxt(r.range || r.scope || '—')}</td>
        <td class="px-3 py-2.5 text-tertiary" id="report-author-${escTxt(r.id)}">${escTxt(r.createdBy || '—')}</td>
        <td class="px-4 py-2.5 text-right">
          <div class="inline-flex items-center gap-1.5">${dlBtn}</div>
        </td>`;
      tbody.appendChild(tr);
    });

    // Bind download buttons
    tbody.querySelectorAll('[data-report-id]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const rid = btn.dataset.reportId;
        const fmt = btn.dataset.reportFmt || 'PDF';
        try {
          await window.NidsApi.downloadReport(rid, fmt);
          if (window.NidsUI) window.NidsUI.showToast('Download started (Sample data).');
        } catch (err) {
          if (window.NidsUI) window.NidsUI.showToast(err.message || 'Download failed.');
        }
      });
    });
  }

  function escTxt(v) {
    if (v == null) return '';
    return String(v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  loadReports();
});
