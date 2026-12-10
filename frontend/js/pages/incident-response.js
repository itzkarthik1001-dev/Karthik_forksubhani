/**
 * Incident Response & Playbooks page interactions.
 * Handles directive filtering, modals (quarantine & custom rule), and rule actions.
 */
(function initIncidentResponse() {
  const searchInput = document.getElementById('table-search-input');
  const searchClearBtn = document.getElementById('search-clear-btn');
  const typeFilter = document.getElementById('rule-type-filter');
  const statusFilter = document.getElementById('status-filter');
  const tbody = document.getElementById('directives-tbody');
  const activeCountBadge = document.getElementById('active-count-badge');
  const refreshBtn = document.getElementById('refresh-table-btn');

  const emergencyModal = document.getElementById('emergency-modal');
  const openEmergencyBtn = document.getElementById('open-emergency-modal');
  const ruleModal = document.getElementById('rule-modal');
  const openRuleBtn = document.getElementById('open-rule-modal');

  if (!tbody) return;

  function filterTable() {
    const query = (searchInput ? searchInput.value : '').trim().toLowerCase();
    const selectedType = typeFilter ? typeFilter.value : 'ALL';
    const selectedStatus = statusFilter ? statusFilter.value : 'ALL';

    if (searchClearBtn) {
      searchClearBtn.classList.toggle('hidden', query.length === 0);
    }

    const rows = tbody.querySelectorAll('tr');
    let visibleCount = 0;

    rows.forEach((row) => {
      const ruleId = (row.getAttribute('data-rule') || '').toLowerCase();
      const ip = (row.getAttribute('data-ip') || '').toLowerCase();
      const type = row.getAttribute('data-type') || '';
      const status = row.getAttribute('data-status') || '';
      const textContent = row.innerText.toLowerCase();

      const matchesSearch = !query || ruleId.includes(query) || ip.includes(query) || textContent.includes(query);
      const matchesType = selectedType === 'ALL' || type === selectedType;
      const matchesStatus = selectedStatus === 'ALL' || status === selectedStatus;

      if (matchesSearch && matchesType && matchesStatus) {
        row.style.display = '';
        visibleCount++;
      } else {
        row.style.display = 'none';
      }
    });

    if (activeCountBadge) {
      activeCountBadge.innerText = `${visibleCount} Rules Displayed`;
    }
  }

  if (searchInput) searchInput.addEventListener('input', filterTable);
  if (typeFilter) typeFilter.addEventListener('change', filterTable);
  if (statusFilter) statusFilter.addEventListener('change', filterTable);

  if (searchClearBtn) {
    searchClearBtn.addEventListener('click', () => {
      searchInput.value = '';
      filterTable();
      searchInput.focus();
    });
  }

  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      refreshBtn.classList.add('animate-spin');
      setTimeout(() => {
        refreshBtn.classList.remove('animate-spin');
        showToast('Directives refreshed from gateway.', 'primary');
      }, 600);
    });
  }

  if (openEmergencyBtn && emergencyModal) {
    openEmergencyBtn.addEventListener('click', () => {
      emergencyModal.classList.remove('hidden');
    });
  }

  if (openRuleBtn && ruleModal) {
    openRuleBtn.addEventListener('click', () => {
      ruleModal.classList.remove('hidden');
    });
  }

  document.querySelectorAll('.close-emergency-modal').forEach((btn) => {
    btn.addEventListener('click', () => emergencyModal && emergencyModal.classList.add('hidden'));
  });

  document.querySelectorAll('.close-rule-modal').forEach((btn) => {
    btn.addEventListener('click', () => ruleModal && ruleModal.classList.add('hidden'));
  });

  const confirmQuarantineBtn = document.getElementById('confirm-quarantine-btn');
  if (confirmQuarantineBtn) {
    confirmQuarantineBtn.addEventListener('click', () => {
      const target = document.getElementById('quarantine-target').value;
      const ack = document.getElementById('quarantine-ack').checked;
      if (!target) {
        showToast('Please specify a target CIDR or Host IP.', 'error');
        return;
      }
      if (!ack) {
        showToast('Confirmation checkbox is required.', 'error');
        return;
      }
      if (emergencyModal) emergencyModal.classList.add('hidden');
      showToast(`Emergency Quarantine deployed for ${target}.`, 'error');
    });
  }

  const confirmCreateRuleBtn = document.getElementById('confirm-create-rule-btn');
  if (confirmCreateRuleBtn) {
    confirmCreateRuleBtn.addEventListener('click', () => {
      const ip = document.getElementById('new-rule-ip').value;
      const vector = document.getElementById('new-rule-vector').value;
      const engine = document.getElementById('new-rule-engine').value;
      const ttl = document.getElementById('new-rule-ttl').value;

      if (!ip) {
        showToast('Please specify a valid Target IP.', 'error');
        return;
      }

      const newId = 'FW-RULE-' + Math.floor(8842 + Math.random() * 50);
      const tr = document.createElement('tr');
      tr.className = 'hover:bg-surface-container-low/70 transition-colors';
      tr.setAttribute('data-rule', newId);
      tr.setAttribute('data-ip', ip);
      tr.setAttribute('data-type', engine);
      tr.setAttribute('data-status', 'Enforcing');

      tr.innerHTML = `
        <td class="px-3.5 py-2 font-code-table text-code-table font-semibold text-primary">${newId}</td>
        <td class="px-3 py-2 font-code-table text-code-table">
          <span class="px-1.5 py-0.5 rounded-[3px] bg-surface-container-high text-on-surface font-semibold">${ip}</span>
        </td>
        <td class="px-3 py-2">
          <div class="flex items-center gap-1.5">
            <span class="w-1.5 h-1.5 rounded-full bg-primary"></span>
            <span class="font-medium text-on-surface">${vector || 'Manual Synthetic Policy'}</span>
          </div>
        </td>
        <td class="px-3 py-2 font-code-sm text-code-sm text-on-surface">
          <span class="text-primary font-semibold">DROP INGRESS</span> (eth0)
        </td>
        <td class="px-3 py-2 font-body-sm text-body-sm">
          <span class="px-1.5 py-0.5 rounded-[3px] bg-surface-container text-[12px] text-on-surface-variant">${engine} Engine</span>
        </td>
        <td class="px-3 py-2 font-code-sm text-code-sm text-on-surface-variant">
          <span class="text-on-surface font-medium">${ttl}</span> remaining
        </td>
        <td class="px-3 py-2 text-center">
          <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] font-label-sm text-label-sm font-semibold bg-surface-container-high text-primary border border-outline-variant">
            <span class="w-1.5 h-1.5 rounded-full bg-primary"></span>
            Enforcing
          </span>
        </td>
        <td class="px-3 py-2 text-[13px] text-on-surface-variant whitespace-nowrap">Analyst 01 (SOC)</td>
        <td class="px-3.5 py-2 text-right">
          <div class="inline-flex items-center gap-1">
            <button type="button" onclick="inspectRule('${newId}')" class="h-6 px-2 rounded-[3px] border border-outline-variant bg-surface-container-lowest text-on-surface hover:bg-surface-container-low font-label-sm text-label-sm font-medium transition-colors">Inspect</button>
            <button type="button" onclick="extendRule('${newId}')" class="h-6 px-2 rounded-[3px] border border-outline-variant bg-surface-container-lowest text-on-surface-variant hover:text-on-surface hover:bg-surface-container-low font-label-sm text-label-sm font-medium transition-colors">Extend</button>
            <button type="button" onclick="revokeRule('${newId}')" class="h-6 px-2 rounded-[3px] border border-error/30 text-error bg-error-container hover:bg-error/20 font-label-sm text-label-sm font-medium transition-colors">Revoke</button>
          </div>
        </td>
      `;

      tbody.insertBefore(tr, tbody.firstChild);
      if (ruleModal) ruleModal.classList.add('hidden');
      filterTable();
      showToast(`Directive ${newId} synchronized across edge firewalls.`, 'primary');
    });
  }

  window.revokeRule = function (ruleId) {
    if (confirm(`Revoke directive ${ruleId} and issue rollback across border firewalls?`)) {
      const row = document.querySelector(`tr[data-rule="${ruleId}"]`);
      if (row) {
        row.remove();
        filterTable();
        showToast(`Rule ${ruleId} removed from active list (simulated).`, 'primary');
      }
    }
  };

  window.extendRule = function (ruleId) {
    showToast(`Rule ${ruleId} extended for +4 hours.`, 'primary');
  };

  window.approveRule = function (ruleId) {
    const row = document.querySelector(`tr[data-rule="${ruleId}"]`);
    if (row) {
      row.setAttribute('data-status', 'Enforcing');
      const statusCell = row.children[6];
      statusCell.innerHTML = `
        <span class="inline-flex items-center gap-1 px-2 py-0.5 rounded-[3px] font-label-sm text-label-sm font-semibold bg-surface-container-high text-primary border border-outline-variant">
          <span class="w-1.5 h-1.5 rounded-full bg-primary"></span>
          Enforcing
        </span>
      `;
      filterTable();
      showToast(`Quarantine for ${ruleId} approved and active.`, 'primary');
    }
  };

  window.inspectRule = function (ruleId) {
    showToast(`Inspector pinned to ${ruleId}. Bytecode reloaded.`, 'primary');
  };

  window.copyHexDump = function () {
    showToast('Bytecode disassembly copied to clipboard.', 'primary');
  };

  function showToast(message, type) {
    const toastContainer = document.getElementById('toast-container');
    if (!toastContainer) return;
    const toast = document.createElement('div');
    toast.className = `pointer-events-auto flex items-center gap-2 px-3 py-2 rounded-[4px] shadow-md border font-body-sm text-body-sm transition-all duration-200 transform translate-y-2 opacity-0 ${
      type === 'error'
        ? 'bg-error-container text-on-error-container border-error/30'
        : 'bg-surface-container-lowest text-on-surface border-outline-variant'
    }`;

    toast.innerHTML = `
      ${window.NidsUI ? window.NidsUI.icon(type === "error" ? "error" : "check_circle", "16px") : ""}
      <span>${message}</span>
    `;

    toastContainer.appendChild(toast);
    requestAnimationFrame(() => {
      toast.classList.remove('translate-y-2', 'opacity-0');
    });

    setTimeout(() => {
      toast.classList.add('opacity-0', 'translate-y-2');
      setTimeout(() => toast.remove(), 250);
    }, 3200);
  }
})();
