/**
 * NIDS Shared Shell Renderer (js/shell.js)
 * Renders the single shared sidebar and 64px topbar template across all app pages
 * synchronously before first paint, using sessionStorage + NidsConfig to avoid
 * username blinking or layout shift.
 */
(function () {
  'use strict';

  var PAGE_TITLES = {
    'overview': 'Overview',
    'live-monitoring': 'Live Monitoring',
    'monitor-coverage': 'Monitor Coverage',
    'alerts': 'Alerts',
    'alert-detail': 'Alert Detail',
    'incident-response': 'Incident Response',
    'analyse-file': 'Analyse File',
    'models': 'Models',
    'sensor-fleet': 'Sensor Fleet',
    'reports': 'Reports & Compliance',
    'admin': 'Users & Audit',
    'monitor-settings': 'Monitor Settings',
    'demo-scenarios': 'Demo Scenarios',
    'settings': 'Settings',
    'profile': 'Profile & Security',
    'access-denied': 'Access Denied',
    'not-found': 'Not Found',
  };

  function getSessionUser() {
    if (window.__NIDS_USER__) return window.__NIDS_USER__;
    try {
      var raw = sessionStorage.getItem('nids_user');
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  }

  function esc(v) {
    return String(v == null ? '' : v)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderShell() {
    var body = document.body;
    if (!body) return;
    var page = body.dataset.page || '';
    var user = getSessionUser();
    var isAdmin = !!(user && user.role === 'Admin');
    var consoleTitle = isAdmin ? 'Admin Console' : 'Analyst Console';
    var userName = (user && user.name) || '—';
    var roleLabel = isAdmin ? 'Administrator' : 'Analyst';
    var roleJob = user && user.jobTitle ? roleLabel + ' · ' + user.jobTitle : roleLabel;

    var cfg = window.NidsConfig || {};
    var gwName = (user && user.gateway)
      ? user.gateway.replace(/\s*\([^)]*\)$/, '')
      : (cfg.GATEWAY_NAME || 'Campus Border Gateway');
    var gwIface = cfg.GATEWAY_INTERFACE || 'eth0';
    var pageTitle = PAGE_TITLES[page] || (document.title || 'NIDS').replace(/^NIDS\s*-\s*/, '');

    var navItems = [
      { id: 'overview', href: 'overview.html', label: 'Overview', icon: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>' },
      { id: 'live-monitoring', href: 'live-monitoring.html', label: 'Live Monitoring', icon: '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>' },
      { id: 'monitor-coverage', href: 'monitor-coverage.html', label: 'Monitor Coverage', icon: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><line x1="12" y1="12" x2="18" y2="6"/>' },
      { id: 'alerts', href: 'alerts.html', label: 'Alerts', badge: '<span class="hidden px-1.5 py-0.5 rounded-[3px] text-[12px] font-semibold bg-[#FEF3F2] text-[#B42318] border border-[#FECDCA] leading-none" id="sidebar-alerts-count" aria-live="polite">0</span>', icon: '<path d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/>' },
      { id: 'incident-response', href: 'incident-response.html', label: 'Incident Response', icon: '<path d="M12 2l10 10h-3v8H5v-8H2L12 2z"/><path d="M12 10v4m0 2h.01"/>' },
      { id: 'analyse-file', href: 'analyse-file.html', label: 'Analyse File', icon: '<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><polyline points="9 15 12 12 15 15"/>' },
      { id: 'models', href: 'models.html', label: 'Models', icon: '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>' },
      { id: 'sensor-fleet', href: 'sensor-fleet.html', label: 'Sensor Fleet', icon: '<circle cx="12" cy="12" r="2"/><path d="M16.24 7.76a6 6 0 010 8.49m-8.48-.01a6 6 0 010-8.49m11.31-2.82a10 10 0 010 14.14m-14.14 0a10 10 0 010-14.14"/>' },
      { id: 'reports', href: 'reports.html', label: 'Reports &amp; Compliance', icon: '<path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>' },
    ];

    var adminItems = [
      { id: 'monitor-settings', href: 'monitor-settings.html', label: 'Monitor Settings', icon: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/>' },
      { id: 'demo-scenarios', href: 'demo-scenarios.html', label: 'Demo Scenarios', icon: '<polygon points="5 3 19 12 5 21 5 3"/>' },
      { id: 'admin', href: 'admin.html', label: 'Users &amp; Audit', icon: '<path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/>' },
      { id: 'settings', href: 'settings.html', label: 'Settings', icon: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z"/>' },
    ];

    function buildLink(item) {
      var active = item.id === page || (page === 'alert-detail' && item.id === 'alerts');
      return '<a class="nids-nav-item' + (active ? ' is-active' : '') + '" data-nav-page="' + item.id + '" href="' + item.href + '"' + (active ? ' aria-current="page"' : '') + '>' +
        '<div class="flex items-center gap-2.5 min-w-0">' +
        '<svg style="width:18px;height:18px;flex-shrink:0" class="nids-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + item.icon + '</svg>' +
        '<span class="truncate">' + item.label + '</span>' +
        '</div>' + (item.badge || '') + '</a>';
    }

    var sidebarEl = document.getElementById('nids-sidebar');
    if (sidebarEl) {
      var adminHtml = isAdmin
        ? '<div class="my-2 border-t border-[#1E3A5F]"></div>' +
          '<div class="px-3 pb-1 pt-1" data-admin-section><span class="text-[11px] font-semibold tracking-[0.06em] uppercase text-[#94A3B8]">Administration</span></div>' +
          adminItems.map(buildLink).join('')
        : '<div class="my-2 border-t border-[#1E3A5F]"></div>';

      var brandHref = (window.NidsAuth && typeof window.NidsAuth.homeUrl === 'function')
        ? window.NidsAuth.homeUrl()
        : (user ? 'overview.html' : '../index.html');

      sidebarEl.innerHTML =
        '<div class="flex flex-col">' +
          '<a href="' + brandHref + '" class="nids-sidebar-brand no-underline hover:bg-[#17335A]/60 transition-colors" id="sidebar-brand-link" data-home-link>' +
            '<div class="nids-logo-badge"><img src="../assets/icons/nids-logo.svg" width="18" height="18" alt="NIDS Logo" /></div>' +
            '<div class="flex flex-col leading-tight min-w-0">' +
              '<span class="text-[14px] font-semibold text-white tracking-wide">NIDS</span>' +
              '<span class="text-[12px] text-[#98A2B3] tracking-normal truncate">' + esc(consoleTitle) + '</span>' +
            '</div>' +
          '</a>' +
          '<div class="px-2 py-3">' +
            '<nav class="flex flex-col gap-1" aria-label="Primary Navigation">' +
              navItems.map(buildLink).join('') +
              adminHtml +
              buildLink({ id: 'profile', href: 'profile.html', label: 'Profile &amp; Security', icon: '<path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 013 3L7 19l-4 1 1-4L16.5 3.5z"/>' }) +
            '</nav>' +
          '</div>' +
        '</div>' +
        '<div class="nids-sidebar-footer">' +
          '<div class="flex items-center justify-between mb-2">' +
            '<div class="flex items-center gap-2.5 min-w-0">' +
              '<div class="w-8 h-8 rounded-full bg-[#1E3A5F] border border-[#2C4A73] flex items-center justify-center text-white shrink-0">' +
                '<svg style="width:18px;height:18px" class="nids-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>' +
              '</div>' +
              '<div class="flex flex-col min-w-0 gap-1">' +
                '<span class="text-[13px] text-white font-medium leading-none truncate" id="sidebar-user-name">' + esc(userName) + '</span>' +
                '<div><span class="' + (isAdmin ? 'nids-badge-admin' : 'nids-badge-analyst') + ' text-[11px]" id="sidebar-user-role">' + esc(roleLabel) + '</span></div>' +
              '</div>' +
            '</div>' +
          '</div>' +
          '<div class="flex items-center justify-between pt-1">' +
            '<span class="text-[12px] text-[#94A3B8]">App Engine</span>' +
            '<span class="text-[12px] text-[#94A3B8]">v1.0</span>' +
          '</div>' +
        '</div>';
    }

    var topbarEl = document.querySelector('.nids-topbar');
    if (topbarEl) {
      var roleBadgeCls = isAdmin
        ? 'inline-flex items-center px-1.5 py-0.5 rounded-[3px] text-[11px] font-semibold bg-[#F5F3FF] text-[#6D28D9] border border-[#DDD6FE] leading-none whitespace-nowrap'
        : 'inline-flex items-center px-1.5 py-0.5 rounded-[3px] text-[11px] font-semibold bg-[#EFF6FF] text-[#1D4ED8] border border-[#BFDBFE] leading-none whitespace-nowrap';

      topbarEl.innerHTML =
        '<div class="flex items-center gap-3 min-w-0">' +
          '<button id="mobile-menu-toggle" type="button" aria-label="Toggle navigation menu" class="nids-mobile-menu-btn w-8 h-8 items-center justify-center rounded-[4px] border border-[#D9DEE5] bg-white text-[#475467] hover:bg-[#F2F4F7] shrink-0">' +
            '<svg style="width:20px;height:20px" class="nids-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>' +
          '</button>' +
          '<h1 class="text-[16px] font-semibold text-[#101828] tracking-tight whitespace-nowrap">' + esc(pageTitle) + '</h1>' +
          '<span class="text-[#D9DEE5] nids-topbar-gateway">|</span>' +
          '<div class="nids-topbar-gateway flex items-center gap-2 text-[13px] text-[#475467] bg-[#F2F4F7] border border-[#E4E7EC] px-2.5 py-1 rounded-[4px] whitespace-nowrap">' +
            '<svg style="width:15px;height:15px;flex-shrink:0" class="nids-icon text-[#475467]" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="14" width="20" height="6" rx="2"/><line x1="6" y1="10" x2="6" y2="14"/><line x1="12" y1="6" x2="12" y2="14"/><line x1="18" y1="10" x2="18" y2="14"/></svg>' +
            '<span class="font-medium text-[#101828]">' + esc(gwName) + '</span>' +
            '<span class="text-[#64748B]">(' + esc(gwIface) + ')</span>' +
          '</div>' +
        '</div>' +
        '<div class="flex items-center gap-4 shrink-0 overflow-visible">' +
          '<a href="live-monitoring.html" id="topbar-monitoring-pill" class="nids-topbar-monitoring hidden items-center gap-2 px-2.5 py-1 rounded-[4px] bg-[#ECFDF3] border border-[#A7F3D0] text-[#027A48] whitespace-nowrap no-underline">' +
            '<span id="topbar-monitoring-dot" class="w-2 h-2 rounded-full bg-[#027A48] shrink-0"></span>' +
            '<span id="topbar-monitoring-text" class="text-[13px] font-semibold">Monitoring: Active</span>' +
          '</a>' +
          '<div class="relative overflow-visible shrink-0">' +
            '<button type="button" data-notifications-btn aria-label="Notifications" class="w-9 h-9 flex items-center justify-center rounded-[4px] border border-[#D9DEE5] bg-white text-[#475467] hover:bg-[#F2F4F7] hover:text-[#101828] transition-colors">' +
              '<svg style="width:18px;height:18px" class="nids-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 8A6 6 0 006 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 01-3.46 0"/></svg>' +
            '</button>' +
            '<span class="absolute -top-1.5 -right-1.5 hidden h-4 min-w-[16px] px-1 items-center justify-center rounded-[3px] bg-[#B42318] text-white text-[11px] font-semibold leading-none pointer-events-none" id="topbar-notif-count">0</span>' +
          '</div>' +
          '<div class="h-6 w-px bg-[#D9DEE5] nids-topbar-user-info"></div>' +
          '<div class="flex items-center gap-3">' +
            '<div class="nids-topbar-user-info flex flex-col items-end justify-center gap-1">' +
              '<span class="text-[13px] text-[#101828] font-medium leading-none whitespace-nowrap" id="topbar-user-name">' + esc(userName) + '</span>' +
              '<span class="' + roleBadgeCls + '" id="topbar-user-role">' + esc(roleJob) + '</span>' +
            '</div>' +
            '<button type="button" data-logout-btn class="text-[13px] text-[#475467] hover:text-[#101828] px-2.5 py-1.5 rounded-[4px] hover:bg-[#F2F4F7] transition-colors flex items-center gap-1.5 font-medium whitespace-nowrap">' +
              '<svg style="width:16px;height:16px;flex-shrink:0" class="nids-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>' +
              '<span>Logout</span>' +
            '</button>' +
          '</div>' +
        '</div>';
    }

    document.documentElement.classList.remove('nids-preload');
  }

  function updateTopbarMonitorStatus() {
    var pill = document.getElementById('topbar-monitoring-pill');
    var dot = document.getElementById('topbar-monitoring-dot');
    var txt = document.getElementById('topbar-monitoring-text');
    if (!pill || !dot || !txt || !window.NidsApi || typeof window.NidsApi.getMonitorStatus !== 'function') return;
    if (window.NidsAuth && !window.NidsAuth.isLoggedIn()) return;

    window.NidsApi.getMonitorStatus().then(function (res) {
      if (!res || !res.ok || !res.data) {
        var error = res && res.error ? String(res.error) : '';
        var statusMatch = error.match(/\bHTTP\s+(\d{3})\b/i);
        var statusCode = statusMatch ? Number(statusMatch[1]) : null;
        if (statusCode === 401) {
          pill.className = 'nids-topbar-monitoring hidden';
          return;
        }
        pill.className = 'nids-topbar-monitoring inline-flex items-center gap-2 px-2.5 py-1 rounded-[4px] bg-[#FEF3F2] border border-[#FECDCA] text-[#B42318] whitespace-nowrap no-underline';
        dot.className = 'w-2 h-2 rounded-full bg-[#B42318] shrink-0';
        txt.textContent = statusCode === 403
          ? 'Monitor status access denied'
          : statusCode
            ? 'Monitor status error (HTTP ' + statusCode + ')'
            : 'Monitor status unavailable';
        return;
      }
      var st = res.data;
      var mState = st.state || st.monitoring || 'stopped';
      if (mState === 'running') {
        pill.className = 'nids-topbar-monitoring inline-flex items-center gap-2 px-2.5 py-1 rounded-[4px] bg-[#ECFDF3] border border-[#A7F3D0] text-[#027A48] whitespace-nowrap no-underline';
        dot.className = 'w-2 h-2 rounded-full bg-[#027A48] shrink-0';
        txt.textContent = 'Monitoring: Active';
      } else if (mState === 'error') {
        pill.className = 'nids-topbar-monitoring inline-flex items-center gap-2 px-2.5 py-1 rounded-[4px] bg-[#FEF3F2] border border-[#FECDCA] text-[#B42318] whitespace-nowrap no-underline';
        dot.className = 'w-2 h-2 rounded-full bg-[#B42318] shrink-0';
        txt.textContent = 'Monitoring error';
      } else {
        pill.className = 'nids-topbar-monitoring hidden';
      }
    });
  }

  window.NidsShell = { render: renderShell, updateMonitorStatus: updateTopbarMonitorStatus };
  if (document.readyState === 'loading') {
    renderShell();
  }
  document.addEventListener('DOMContentLoaded', updateTopbarMonitorStatus);
  window.addEventListener('nids:monitor-updated', updateTopbarMonitorStatus);
})();
