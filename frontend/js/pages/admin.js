/**
 * Users & Audit page — wired to NidsApi. Admin-only.
 * All mock numbers labelled "Sample data".
 */
document.addEventListener('DOMContentLoaded', () => {
  if (window.NidsAuth && !window.NidsAuth.requireAdmin()) return;

  let currentTargetUser = '';
  let currentMfaResetUserId = '';
  let currentMfaResetName = '';

  /* ── Utilities ──────────────────────────────────────────────────── */
  function showToast(msg) {
    if (window.NidsUI) window.NidsUI.showToast(msg);
  }

  function escTxt(v) {
    if (v == null) return '';
    return String(v)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  /* ── Tab switching ──────────────────────────────────────────────── */
  const usersTabBtn  = document.getElementById('nav-tab-users');
  const auditTabBtn  = document.getElementById('nav-tab-audit');
  const usersContent = document.getElementById('tab-users-content');
  const auditContent = document.getElementById('tab-audit-content');

  function switchMainTab(tab) {
    if (!usersContent || !auditContent || !usersTabBtn || !auditTabBtn) return;
    const isUsers = tab === 'users';
    usersContent.classList.toggle('hidden', !isUsers);
    auditContent.classList.toggle('hidden', isUsers);
    usersTabBtn.className = isUsers
      ? 'pb-3 border-b-2 border-[#1D4ED8] font-title-md text-title-md text-on-surface transition-colors flex items-center gap-2'
      : 'pb-3 border-b-2 border-transparent font-title-md text-title-md text-secondary hover:text-on-surface transition-colors flex items-center gap-2';
    auditTabBtn.className = !isUsers
      ? 'pb-3 border-b-2 border-[#1D4ED8] font-title-md text-title-md text-on-surface transition-colors flex items-center gap-2'
      : 'pb-3 border-b-2 border-transparent font-title-md text-title-md text-secondary hover:text-on-surface transition-colors flex items-center gap-2';
  }

  document.querySelectorAll('[data-admin-tab]').forEach((btn) => {
    btn.addEventListener('click', () => switchMainTab(btn.dataset.adminTab));
  });

  /* ── Add-User drawer ────────────────────────────────────────────── */
  function openDrawer()  { switchMainTab('users'); const d = document.getElementById('drawer-add-user'); if (d) d.classList.remove('hidden'); }
  function closeDrawer() { const d = document.getElementById('drawer-add-user'); if (d) d.classList.add('hidden'); }

  document.querySelectorAll('[data-open-drawer]').forEach((btn) => btn.addEventListener('click', openDrawer));
  document.querySelectorAll('[data-close-drawer]').forEach((el) => el.addEventListener('click', closeDrawer));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeDrawer(); closeDisableModal(); } });

  /* ── Disable-User modal ─────────────────────────────────────────── */
  function promptDisableUser(username) {
    currentTargetUser = username;
    const label = document.getElementById('disable-target-name');
    if (label) label.textContent = username;
    const modal = document.getElementById('modal-disable-user');
    if (modal) modal.classList.remove('hidden');
  }
  function closeDisableModal() {
    const modal = document.getElementById('modal-disable-user');
    if (modal) modal.classList.add('hidden');
  }

  document.querySelectorAll('[data-close-disable-modal]').forEach((el) => el.addEventListener('click', closeDisableModal));

  const btnConfirmDisable = document.getElementById('btn-confirm-disable');
  if (btnConfirmDisable) {
    btnConfirmDisable.addEventListener('click', async () => {
      closeDisableModal();
      showToast('User ' + currentTargetUser + ' disabled (Sample data).');
      await loadUsers();
    });
  }

  function openResetMfaModal(userId, name) {
    currentMfaResetUserId = userId;
    currentMfaResetName = name || userId;
    const label = document.getElementById('reset-mfa-target-name');
    if (label) label.textContent = currentMfaResetName;
    const modal = document.getElementById('modal-reset-mfa');
    if (modal) modal.classList.remove('hidden');
  }
  function closeResetMfaModal() {
    const modal = document.getElementById('modal-reset-mfa');
    if (modal) modal.classList.add('hidden');
  }
  document.querySelectorAll('[data-close-reset-mfa]').forEach((el) => el.addEventListener('click', closeResetMfaModal));
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeResetMfaModal(); });

  const btnConfirmResetMfa = document.getElementById('btn-confirm-reset-mfa');
  if (btnConfirmResetMfa) {
    btnConfirmResetMfa.addEventListener('click', async () => {
      const reasonInput = document.getElementById('reset-mfa-reason');
      const passwordInput = document.getElementById('reset-mfa-password');
      const reason = reasonInput ? reasonInput.value.trim() : '';
      const currentPassword = passwordInput ? passwordInput.value : '';
      const reasonError = document.getElementById('reset-mfa-reason-error');
      const passwordError = document.getElementById('reset-mfa-password-error');
      if (reasonError) { reasonError.textContent = ''; reasonError.classList.add('hidden'); }
      if (passwordError) { passwordError.textContent = ''; passwordError.classList.add('hidden'); }
      let invalid = false;
      if (!reason) {
        if (reasonError) { reasonError.textContent = 'A reset reason is required.'; reasonError.classList.remove('hidden'); }
        invalid = true;
      }
      if (!currentPassword) {
        if (passwordError) { passwordError.textContent = 'Your administrator password is required.'; passwordError.classList.remove('hidden'); }
        invalid = true;
      }
      if (invalid) return;

      const res = await window.NidsApi.resetUserMfa(currentMfaResetUserId, {
        reason: reason,
        currentPassword: currentPassword,
      });
      if (!res || !res.ok) {
        showToast((res && res.error) || 'Could not reset MFA.');
        return;
      }
      closeResetMfaModal();
      if (reasonInput) reasonInput.value = '';
      if (passwordInput) passwordInput.value = '';
      showToast('MFA reset for ' + currentMfaResetName + '. The user must enroll again.');
      await loadUsers();
      await loadAuditLog();
    });
  }

  /* ── Password toggle ────────────────────────────────────────────── */
  const btnTogglePwd = document.getElementById('btn-toggle-form-pwd');
  if (btnTogglePwd) {
    btnTogglePwd.addEventListener('click', () => {
      const p = document.getElementById('form-password');
      if (p) p.type = p.type === 'password' ? 'text' : 'password';
    });
  }

  /* ── Add-User form submit ───────────────────────────────────────── */
  const addUserForm = document.getElementById('add-user-form');
  if (addUserForm) {
    addUserForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fullname = (document.getElementById('form-fullname')?.value || '').trim();
      const email = (document.getElementById('form-email')?.value || '').trim();
      const role = document.getElementById('form-role')?.value || 'Analyst';
      const passwordInput = document.getElementById('form-password');
      const password = passwordInput ? passwordInput.value : '';

      const fields = [
        ['form-fullname', fullname ? '' : 'Full name is required.', 'Full name'],
        ['form-email', email ? '' : 'Email is required.', 'Email'],
        ['form-role', role === 'Admin' || role === 'Analyst' ? '' : 'Select a valid role.', 'Role'],
        ['form-password', password ? '' : 'A temporary password is required.', 'Temporary password'],
      ];
      let hasError = false;
      fields.forEach(function (entry) {
        const input = document.getElementById(entry[0]);
        const error = document.getElementById(entry[0] + '-error');
        if (input) input.classList.toggle('border-[#B42318]', !!entry[1]);
        if (error) {
          error.textContent = entry[1];
          error.classList.toggle('hidden', !entry[1]);
        }
        if (entry[1]) hasError = true;
      });
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        const input = document.getElementById('form-email');
        const error = document.getElementById('form-email-error');
        if (input) input.classList.add('border-[#B42318]');
        if (error) {
          error.textContent = 'Enter a valid email address.';
          error.classList.remove('hidden');
        }
        hasError = true;
      }
      if (password && (password.length < 12 || !/[A-Za-z]/.test(password) || !/\d/.test(password))) {
        const input = document.getElementById('form-password');
        const error = document.getElementById('form-password-error');
        if (input) input.classList.add('border-[#B42318]');
        if (error) {
          error.textContent = 'Password must be at least 12 characters and include a letter and number.';
          error.classList.remove('hidden');
        }
        hasError = true;
      }
      if (hasError) return;

      try {
        const payload = {
          name: fullname,
          email: email,
          password: password,
          role: role,
        };
        const res = await window.NidsApi.createUser(payload);
        if (!res || !res.ok) {
          if (res.fieldErrors) {
            Object.keys(res.fieldErrors).forEach(function (key) {
              const id = key === 'name' ? 'form-fullname' : ('form-' + key);
              const input = document.getElementById(id);
              const error = document.getElementById(id + '-error');
              if (input) input.classList.add('border-[#B42318]');
              if (error) {
                error.textContent = res.fieldErrors[key];
                error.classList.remove('hidden');
              }
            });
          }
          showToast((res && res.error) || 'Could not create user.');
          return;
        }
        closeDrawer();
        addUserForm.reset();
        showToast('Account ' + fullname + ' created.');
        await loadUsers();
        await loadAuditLog();
      } catch (_) {
        showToast('Could not create user. Please try again.');
      }
    });
  }

  /* ── User search / filter ───────────────────────────────────────── */
  function filterUserTable() {
    const q = (document.getElementById('user-search-input')?.value || '').toLowerCase();
    let visible = 0;
    document.querySelectorAll('#user-rows-body tr').forEach((row) => {
      const show = row.innerText.toLowerCase().includes(q);
      row.style.display = show ? '' : 'none';
      if (show) visible++;
    });
    const empty = document.getElementById('users-empty-state');
    if (empty) empty.classList.toggle('hidden', visible !== 0);
  }

  function resetUserFilter() {
    const s = document.getElementById('user-search-input');
    if (s) s.value = '';
    filterUserTable();
  }

  document.getElementById('user-search-input')?.addEventListener('keyup', filterUserTable);
  document.getElementById('btn-reset-user-filter')?.addEventListener('click', resetUserFilter);

  /* ── Render users table ─────────────────────────────────────────── */
  function roleBadge(role) {
    if (role === 'Admin') return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#F4F3FF] text-[#5B21B6] font-label-sm text-label-sm">Admin</span>';
    return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#EFF6FF] text-[#1D4ED8] font-label-sm text-label-sm">Analyst</span>';
  }
  function statusBadge(status) {
    if (status === 'Active') return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#ECFDF5] text-[#065F46] font-label-sm text-label-sm">Active</span>';
    return '<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] bg-[#FEF3F2] text-[#B42318] font-label-sm text-label-sm">Inactive</span>';
  }

  async function loadUsers() {
    if (!window.NidsApi) return;
    const tbody = document.getElementById('user-rows-body');
    const countBadge = document.getElementById('tab-users-count');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-6 text-center text-tertiary">Loading…</td></tr>';
    try {
      const res = await window.NidsApi.getUsers();
      const users = (res && res.ok && Array.isArray(res.data)) ? res.data : [];
      if (countBadge) countBadge.textContent = String(users.length);
      const footerCount = document.getElementById('users-footer-count');
      if (footerCount) footerCount.textContent = 'Displaying ' + users.length + ' managed principal record' + (users.length === 1 ? '' : 's');
      tbody.innerHTML = '';
      users.forEach((u) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface-container-low transition-colors';
        tr.dataset.username = u.username || u.email || '';
        tr.innerHTML = `
          <td class="px-4 py-3">
            <div class="flex items-center gap-2.5">
              <div class="w-7 h-7 rounded-full bg-primary-container flex items-center justify-center text-on-primary font-semibold text-[11px] select-none shrink-0">
                ${escTxt((u.name || u.username || '?')[0].toUpperCase())}
              </div>
              <div class="flex flex-col leading-tight">
                <span class="text-on-surface font-medium">${escTxt(u.name || u.username)}</span>
                <span class="text-tertiary text-[12px]">${escTxt(u.email)}</span>
              </div>
            </div>
          </td>
          <td class="px-3 py-3">${roleBadge(u.role)}</td>
          <td class="px-3 py-3">${statusBadge(u.status || 'Active')}</td>
          <td class="px-3 py-3 text-[13px] text-tertiary">${escTxt(u.lastLogin || '—')}</td>
          <td class="px-3 py-3 text-[13px] text-tertiary">${escTxt(u.mfa || (u.mfaEnabled ? 'OTP' : 'Disabled'))}</td>
          <td class="px-4 py-3 text-right">
            <div class="inline-flex items-center gap-1">
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="edit" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Edit</button>
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-on-surface-variant" data-user-action="reset" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Reset pwd</button>
              <button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#1D4ED8]" data-user-action="reset-mfa" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Reset MFA</button>
              ${u.status === 'Inactive'
                ? `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#027A48]" data-user-action="enable" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Enable</button>`
                : `<button class="px-2 py-1 text-xs rounded hover:bg-surface-container text-[#B42318]" data-user-action="disable" data-userid="${escTxt(u.id)}" data-username="${escTxt(u.name || u.email)}">Disable</button>`
              }
            </div>
          </td>`;
        tbody.appendChild(tr);
      });

      // Wire action buttons
      tbody.querySelectorAll('[data-user-action]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          const action   = btn.dataset.userAction;
          const userId   = btn.dataset.userid || '';
          const username = btn.dataset.username || '';
          if (action === 'edit') {
            showToast('Editing user ' + username + ' (Sample data).');
          } else if (action === 'reset') {
            await window.NidsApi.resetUserPassword(userId);
            showToast('Password reset link issued for ' + username + '.');
            loadAuditLog();
          } else if (action === 'reset-mfa') {
            openResetMfaModal(userId, username);
          } else if (action === 'disable') {
            await window.NidsApi.updateUser(userId, { status: 'Inactive' });
            showToast('User ' + username + ' disabled.');
            await loadUsers();
            await loadAuditLog();
          } else if (action === 'enable') {
            await window.NidsApi.updateUser(userId, { status: 'Active' });
            showToast('User ' + username + ' re-enabled.');
            await loadUsers();
            await loadAuditLog();
          }
        });
      });

      filterUserTable();
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="6" class="px-4 py-6 text-center text-tertiary">Could not load users.</td></tr>';
    }
  }

  /* ── Render audit log table ─────────────────────────────────────── */
  function auditSeverityBadge(severity) {
    const cls = {
      High:   'bg-[#FEF3F2] text-[#B42318]',
      Medium: 'bg-[#FFFAEB] text-[#92400E]',
      Low:    'bg-[#ECFDF5] text-[#065F46]',
    }[severity] || 'bg-surface-container text-on-surface-variant';
    return `<span class="inline-flex items-center px-1.5 py-0.5 rounded-[3px] font-label-sm text-label-sm ${cls}">${escTxt(severity || 'Info')}</span>`;
  }

  async function loadAuditLog(filters) {
    if (!window.NidsApi) return;
    const tbody = document.getElementById('audit-table-body');
    const countBadge = document.getElementById('tab-audit-count');
    if (!tbody) return;
    tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-tertiary">Loading…</td></tr>';
    try {
      const res = await window.NidsApi.getAuditLogs(filters || {});
      const logs = (res && res.ok && Array.isArray(res.data)) ? res.data : [];
      if (countBadge && (!filters || (!filters.action && !filters.user))) {
        countBadge.textContent = String(logs.length);
      }
      tbody.innerHTML = '';
      logs.forEach((entry) => {
        const tr = document.createElement('tr');
        tr.className = 'hover:bg-surface-container-low transition-colors';
        tr.innerHTML = `
          <td class="px-4 py-2.5 text-[13px] text-tertiary whitespace-nowrap">${escTxt((entry.timestamp || '—').replace('T', ' ').slice(0, 19))}</td>
          <td class="px-3 py-2.5 text-on-surface font-medium whitespace-nowrap">${escTxt(entry.user || entry.actor || '—')}</td>
          <td class="px-3 py-2.5 text-on-surface-variant">${escTxt(entry.action || '—')} ${entry.target ? '<span class="font-mono-custom text-[12px] text-tertiary">(' + escTxt(entry.target) + ')</span>' : ''}</td>
          <td class="px-3 py-2.5">${auditSeverityBadge(entry.severity)}</td>
          <td class="px-4 py-2.5 font-mono-custom text-[13px] text-tertiary whitespace-nowrap">${escTxt(entry.ip || '—')}</td>`;
        tbody.appendChild(tr);
      });
      if (logs.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-8 text-center text-tertiary">No audit entries match the current filter.</td></tr>';
      }
    } catch (_) {
      tbody.innerHTML = '<tr><td colspan="5" class="px-4 py-6 text-center text-tertiary">Could not load audit log.</td></tr>';
    }
  }

  /* ── Audit filters ──────────────────────────────────────────────── */
  const auditFilterAction = document.getElementById('audit-filter-action');
  const auditFilterUser   = document.getElementById('audit-filter-user');

  function applyAuditFilters() {
    const action = auditFilterAction ? auditFilterAction.value : 'ALL';
    const user   = auditFilterUser   ? auditFilterUser.value   : 'ALL';
    loadAuditLog({ action: action !== 'ALL' ? action : undefined, user: user !== 'ALL' ? user : undefined });
  }
  if (auditFilterAction) auditFilterAction.addEventListener('change', applyAuditFilters);
  if (auditFilterUser)   auditFilterUser.addEventListener('change', applyAuditFilters);

  /* ── Export buttons ─────────────────────────────────────────────── */
  document.getElementById('btn-export-audit')?.addEventListener('click', () => showToast('Audit log CSV exported (Sample data).'));
  document.getElementById('btn-export-users')?.addEventListener('click', () => showToast('User list CSV exported (Sample data).'));

  /* ── Initial load ───────────────────────────────────────────────── */
  loadUsers();
  loadAuditLog();
});
