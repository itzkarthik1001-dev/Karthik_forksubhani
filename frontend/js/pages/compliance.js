/**
 * Privacy & Responsible Use page interactions (js/pages/compliance.js)
 * Powers interactive RBAC Clearance Matrix and live runtime state verification.
 */
document.addEventListener('DOMContentLoaded', function () {
  var RBAC_PERMS = {
    analyst: [
      { label: 'Overview & Live Alerts Queue', allowed: true, note: 'Read & review status' },
      { label: 'Confirm Attack / Mark False Positive', allowed: true, note: 'Logged to audit trail' },
      { label: 'Upload 41-Column CSV Dataset', allowed: true, note: 'Up to 20 MB validation' },
      { label: 'Delete / Revoke Alerts & Rules', allowed: false, note: 'Blocked (Admin Only)' },
      { label: 'Users & Audit Console (admin.html)', allowed: false, note: 'Redirects to 403 Denied' },
      { label: 'System Settings & Capture Control', allowed: false, note: 'Blocked (Admin Only)' }
    ],
    admin: [
      { label: 'Overview & System Health Widgets', allowed: true, note: 'Admin Console badge' },
      { label: 'Confirm, Quarantine & Revoke Events', allowed: true, note: 'Reason prompt required' },
      { label: 'Upload CSV & Switch Active Model', allowed: true, note: 'Audited MODEL_SWITCH' },
      { label: 'User Provisioning & MFA / PW Reset', allowed: true, note: 'Full admin.html access' },
      { label: 'Append-Only Audit Log Inspection', allowed: true, note: 'Filter by actor/action' },
      { label: 'Gateway & Alert Threshold Settings', allowed: true, note: 'Full settings.html access' }
    ]
  };

  var rbacBtns = Array.prototype.slice.call(document.querySelectorAll('[data-rbac-role]'));
  var rbacGrid = document.getElementById('rbac-matrix-grid');

  function renderRbac(role) {
    rbacBtns.forEach(function (b) {
      b.classList.toggle('is-active', b.dataset.rbacRole === role);
    });
    if (!rbacGrid) return;
    rbacGrid.textContent = '';

    (RBAC_PERMS[role] || []).forEach(function (item) {
      var card = document.createElement('div');
      card.className = item.allowed ? 'pub-rbac-allow-card' : 'pub-rbac-deny-card';

      var top = document.createElement('div');
      top.className = 'flex items-center justify-between gap-2';
      var title = document.createElement('span');
      title.className = 'font-semibold text-[#0f2540]';
      title.textContent = item.label;
      var tag = document.createElement('span');
      tag.className = item.allowed ? 'pub-badge-allow' : 'pub-badge-deny';
      tag.textContent = item.allowed ? 'ALLOW' : 'DENY';

      top.appendChild(title);
      top.appendChild(tag);

      var note = document.createElement('div');
      note.className = 'font-mono text-[11px] text-[#475467] mt-1';
      note.textContent = item.note;

      card.appendChild(top);
      card.appendChild(note);
      rbacGrid.appendChild(card);
    });

    if (window.NidsSpatialBackdrop) {
      window.NidsSpatialBackdrop.setFocusNode(role === 'admin' ? 'auth' : 'core');
    }
  }

  rbacBtns.forEach(function (b) {
    b.addEventListener('click', function () {
      renderRbac(b.dataset.rbacRole || 'analyst');
    });
  });
  renderRbac('analyst');

  // Runtime Browser Security & Session Hygiene Check
  var modeEl = document.getElementById('insp-mode');
  var authEl = document.getElementById('insp-auth');
  var ttlEl = document.getElementById('insp-ttl');
  var verifyBtn = document.getElementById('verify-button');
  var box = document.getElementById('verification-box');

  function runStateCheck() {
    var cfg = window.NidsConfig || {};
    var isMock = cfg.USE_MOCK !== false;
    var loggedIn = !!(window.NidsAuth && window.NidsAuth.isLoggedIn());
    var user = loggedIn && window.NidsAuth.getCurrentUser ? window.NidsAuth.getCurrentUser() : null;
    var ttlMin = Math.round(((cfg.SESSION_TTL_MS || 1800000) / 60000));

    if (modeEl) modeEl.textContent = isMock ? 'Mock JSON (USE_MOCK: true)' : 'Live API (' + (cfg.API_BASE_URL || '/api/v1') + ')';
    if (authEl) authEl.textContent = loggedIn && user ? ('Authenticated (' + user.role + ')') : 'Anonymous / Unauthenticated';
    if (ttlEl) ttlEl.textContent = ttlMin + ' minutes (sessionStorage)';

    if (!box) return;
    box.textContent = '';

    var mockRaw = '';
    try { mockRaw = sessionStorage.getItem('nids_mock_state_v2') || ''; } catch (e) {}

    var lines = [
      'CHECK TIMESTAMP : ' + new Date().toISOString(),
      'STORAGE SCOPE   : sessionStorage only (0 persistent auth cookies)',
      'MOCK STATE SIZE : ' + (mockRaw ? (Math.round(mockRaw.length / 1024) + ' KB cached in tab') : 'Not initialized yet (loads on first login/view)'),
      'DATASET BOUNDARY: Public NSL-KDD benchmark (41 statistical flow features, zero packet payload PII)',
      'CERTIFICATION   : Academic prototype — no regulatory compliance certification claimed'
    ];

    lines.forEach(function (line, idx) {
      var div = document.createElement('div');
      div.className = idx === 0 ? 'font-semibold text-[#0f2540]' : 'text-[#475467]';
      div.textContent = line;
      box.appendChild(div);
    });
  }

  if (verifyBtn) verifyBtn.addEventListener('click', runStateCheck);
  runStateCheck();
});
