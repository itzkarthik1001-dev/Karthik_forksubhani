/**
 * NIDS Shared Shell Hydration:
 * - Enforces auth & admin sidebar visibility
 * - Populates user name, role badge (blue Analyst / purple Admin), job title, gateway
 * - Loads live badge counts (Alerts count, Notification bell count) from NidsApi
 * - Wires mobile drawer, active nav, logout, notifications, and flash toasts
 */
document.addEventListener('DOMContentLoaded', function () {
  var sidebar = document.getElementById('nids-sidebar');
  var backdrop = document.getElementById('nids-sidebar-backdrop');
  var menuToggle = document.getElementById('mobile-menu-toggle');

  function closeSidebar() {
    if (sidebar) sidebar.classList.remove('is-open');
    if (backdrop) backdrop.classList.remove('is-visible');
  }

  if (menuToggle && sidebar) {
    menuToggle.addEventListener('click', function () {
      var opening = !sidebar.classList.contains('is-open');
      sidebar.classList.toggle('is-open', opening);
      if (backdrop) backdrop.classList.toggle('is-visible', opening);
    });
  }
  if (backdrop) backdrop.addEventListener('click', closeSidebar);

  // Highlight active sidebar item from body[data-page]
  var currentPage = document.body.dataset.page;
  if (currentPage) {
    document.querySelectorAll('[data-nav-page]').forEach(function (link) {
      var isMatch = link.dataset.navPage === currentPage;
      link.classList.toggle('is-active', isMatch);
      if (isMatch) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    });
  }

  // Show any flash toast queued before redirect
  if (window.NidsAuth && window.NidsUI) {
    var flash = window.NidsAuth.consumeFlashToast();
    if (flash && flash.msg) {
      window.NidsUI.showToast(flash.msg, flash.type || 'info');
    }
  }

  // Hydrate authenticated shell
  var isAppShell = !!sidebar;
  if (isAppShell && window.NidsAuth) {
    if (!window.NidsAuth.isLoggedIn()) {
      // Allow access-denied and not-found to render if reached without session, otherwise requireAuth
      if (currentPage !== 'access-denied' && currentPage !== 'not-found') {
        window.NidsAuth.requireAuth();
        return;
      }
    } else if (currentPage !== 'access-denied' && currentPage !== 'not-found' && window.NidsApi && typeof window.NidsApi.getMe === 'function') {
      window.NidsApi.getMe();
    }

    var user = window.NidsAuth.getCurrentUser();
    var isAdmin = !!(user && user.role === 'Admin');

    // 1. Sidebar title ("Admin Console" vs "Analyst Console")
    var brandSub = sidebar.querySelector('.nids-sidebar-brand span:last-child');
    if (brandSub) {
      brandSub.textContent = isAdmin ? 'Admin Console' : 'Analyst Console';
    }

    // 2. Hide Administration section & admin-only links for non-admins
    if (!isAdmin) {
      document.querySelectorAll('[data-admin-section], [data-nav-page="admin"], [data-nav-page="settings"]').forEach(function (el) {
        el.classList.add('hidden');
      });
      // Also hide the divider right before Administration
      var adminSec = document.querySelector('[data-admin-section]');
      if (adminSec && adminSec.previousElementSibling && adminSec.previousElementSibling.classList.contains('border-t')) {
        adminSec.previousElementSibling.classList.add('hidden');
      }
    }

    // 3. Populate user identity in sidebar footer & topbar
    if (user) {
      var sbName = document.getElementById('sidebar-user-name');
      var sbRole = document.getElementById('sidebar-user-role');
      var tbName = document.getElementById('topbar-user-name');
      var tbRole = document.getElementById('topbar-user-role');

      if (sbName) sbName.textContent = user.name || '—';
      if (sbRole) {
        sbRole.textContent = isAdmin ? 'Administrator' : 'Analyst';
        sbRole.className = isAdmin ? 'nids-badge-admin text-[11px]' : 'nids-badge-analyst text-[11px]';
      }
      if (tbName) tbName.textContent = user.name || '—';
      if (tbRole) {
        tbRole.textContent = (isAdmin ? 'Administrator' : 'Analyst') + (user.jobTitle ? ' · ' + user.jobTitle : '');
        tbRole.className = isAdmin
          ? 'inline-block px-1.5 py-0.5 rounded-[3px] text-[11px] font-semibold bg-[#F5F3FF] text-[#6D28D9] border border-[#DDD6FE] mt-1'
          : 'inline-block px-1.5 py-0.5 rounded-[3px] text-[11px] font-semibold bg-[#EFF6FF] text-[#1D4ED8] border border-[#BFDBFE] mt-1';
      }

      // Gateway name in topbar
      var gwBox = document.querySelector('.nids-topbar-gateway span.font-medium');
      if (gwBox && user.gateway) {
        gwBox.textContent = user.gateway.replace(/\s*\([^)]*\)$/, '');
      }
    }

    // 4. Load live badge counts from NidsApi.getAlertSummary() (single source of truth)
    function applyBadgeCount(count) {
      var n = Math.max(0, Number(count || 0));
      var label = n > 99 ? '99+' : String(n);
      var alertsEl = document.getElementById('sidebar-alerts-count');
      var notifEl = document.getElementById('topbar-notif-count');
      if (alertsEl) {
        alertsEl.textContent = label;
        alertsEl.classList.toggle('hidden', n === 0);
      }
      if (notifEl) {
        notifEl.textContent = label;
        notifEl.classList.toggle('hidden', n === 0);
        notifEl.classList.toggle('flex', n > 0);
      }
    }

    function refreshCounts() {
      if (!window.NidsApi) return;
      var fn = typeof window.NidsApi.getAlertSummary === 'function'
        ? window.NidsApi.getAlertSummary()
        : window.NidsApi.getBadgeCounts();
      Promise.resolve(fn).then(function (res) {
        if (!res || !res.ok || !res.data) return;
        var count = res.data.unreviewed !== undefined ? res.data.unreviewed : res.data.alertsCount;
        applyBadgeCount(count);
      }).catch(function (error) {
        console.error('Unable to load alert counts:', error);
      });
    }

    refreshCounts();
    window.addEventListener('nids:alerts-updated', refreshCounts);
    window.NidsMain = { refreshCounts: refreshCounts };
  }

  // Shared logout buttons
  document.querySelectorAll('[data-logout-btn]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      if (window.NidsAuth) window.NidsAuth.logout();
      else window.location.replace('../index.html#signin');
    });
  });

  // Shared history back buttons
  document.querySelectorAll('[data-history-back]').forEach(function (btn) {
    btn.addEventListener('click', function () { window.history.back(); });
  });

  // Bell button: navigate directly to Alerts filtered to Unreviewed
  document.querySelectorAll('[data-notifications-btn]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      window.location.href = 'alerts.html?status=Unreviewed';
    });
  });

  if (window.NidsCharts) {
    window.NidsCharts.init();
  }
});

// Prevent browser Back button (bfcache) from showing authenticated pages after logout
window.addEventListener('pageshow', function (event) {
  var sidebar = document.getElementById('nids-sidebar');
  var currentPage = document.body ? document.body.dataset.page : '';
  if (sidebar && window.NidsAuth && currentPage !== 'access-denied' && currentPage !== 'not-found') {
    if (!window.NidsAuth.isLoggedIn() || event.persisted && !window.NidsAuth.isLoggedIn()) {
      window.location.replace('../index.html#signin');
    }
  }
});
