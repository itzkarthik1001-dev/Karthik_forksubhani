/**
 * NIDS Auth - session management, expiry auto-logout, and role guards.
 * Stores session token in memory + sessionStorage.
 */
(function () {
  'use strict';

  var TOKEN_KEY = 'nids_token';
  var USER_KEY = 'nids_user';
  var EXPIRY_KEY = 'nids_expires_at';
  var PENDING_OTP_KEY = 'nids_pending_otp';
  var FLASH_TOAST_KEY = 'nids_flash_toast';

  var memToken = null;
  var memUser = null;
  var memExpiry = 0;

  function _get(key) {
    try { return sessionStorage.getItem(key); } catch (e) { return null; }
  }
  function _set(key, val) {
    try {
      sessionStorage.setItem(key, val);
      return true;
    } catch (e) {
      return false;
    }
  }
  function _del(key) {
    try { sessionStorage.removeItem(key); } catch (e) {}
  }

  function _checkExpiry() {
    var exp = memExpiry || Number(_get(EXPIRY_KEY) || 0);
    if (exp && Date.now() > exp) {
      window.NidsAuth.clearSession();
      return true;
    }
    return false;
  }

  function _ttlMs() {
    return (window.NidsConfig && window.NidsConfig.SESSION_TTL_MS) || (30 * 60 * 1000);
  }

  window.NidsAuth = {
    isLoggedIn: function () {
      if (_checkExpiry()) return false;
      var tok = memToken || _get(TOKEN_KEY);
      return !!tok;
    },

    getToken: function () {
      if (_checkExpiry()) return null;
      return memToken || _get(TOKEN_KEY);
    },

    getCurrentUser: function () {
      if (_checkExpiry()) return null;
      if (memUser) return memUser;
      var raw = _get(USER_KEY);
      if (raw) {
        try {
          memUser = JSON.parse(raw);
          return memUser;
        } catch (e) {}
      }
      return null;
    },

    getRole: function () {
      var u = this.getCurrentUser();
      return (u && u.role) || 'Analyst';
    },

    isAdmin: function () {
      return this.getRole() === 'Admin';
    },

    isAnalyst: function () {
      return this.getRole() === 'Analyst';
    },

    canDownloadReports: function () {
      var u = this.getCurrentUser();
      if (!u) return false;
      return u.role === 'Admin' || !!u.canDownloadReports;
    },

    getUserName: function () {
      var u = this.getCurrentUser();
      return (u && u.name) || '—';
    },

    setSession: function (token, user, expiresAt) {
      var exp = expiresAt || (Date.now() + _ttlMs());
      memToken = token;
      memUser = user || {};
      memExpiry = exp;
      var tokenSaved = _set(TOKEN_KEY, token);
      var userSaved = _set(USER_KEY, JSON.stringify(memUser));
      var expirySaved = _set(EXPIRY_KEY, String(exp));
      _del(PENDING_OTP_KEY);
      return tokenSaved && userSaved && expirySaved;
    },

    updateCurrentUser: function (patch) {
      var cur = this.getCurrentUser();
      if (!cur) return;
      var updated = Object.assign({}, cur, patch);
      memUser = updated;
      _set(USER_KEY, JSON.stringify(updated));
    },

    touchSession: function () {
      if (!this.isLoggedIn()) return;
      var exp = Date.now() + _ttlMs();
      memExpiry = exp;
      _set(EXPIRY_KEY, String(exp));
    },

    clearSession: function () {
      memToken = null;
      memUser = null;
      memExpiry = 0;
      _del(TOKEN_KEY);
      _del(USER_KEY);
      _del(EXPIRY_KEY);
      _del(PENDING_OTP_KEY);
    },

    setPendingOtp: function (otpSessionToken, email, setup, expiresInSeconds) {
      var expiresAt = Date.now() + (Number(expiresInSeconds || 600) * 1000);
      return _set(PENDING_OTP_KEY, JSON.stringify({
        otpSessionToken: otpSessionToken,
        email: email,
        setup: setup || null,
        expiresAt: expiresAt,
      }));
    },

    getPendingOtp: function () {
      var raw = _get(PENDING_OTP_KEY);
      if (!raw) return null;
      try {
        var pending = JSON.parse(raw);
        if (pending.expiresAt && Date.now() > Number(pending.expiresAt)) {
          _del(PENDING_OTP_KEY);
          return null;
        }
        return pending;
      } catch (e) {
        _del(PENDING_OTP_KEY);
        return null;
      }
    },

    clearPendingOtp: function () {
      _del(PENDING_OTP_KEY);
    },

    setFlashToast: function (msg, type) {
      _set(FLASH_TOAST_KEY, JSON.stringify({ msg: msg, type: type || 'info' }));
    },

    consumeFlashToast: function () {
      var raw = _get(FLASH_TOAST_KEY);
      if (!raw) return null;
      _del(FLASH_TOAST_KEY);
      try { return JSON.parse(raw); } catch (e) { return null; }
    },

    goToLogin: function () {
      var inPages = (window.location.pathname || '').indexOf('/pages/') !== -1;
      window.location.href = inPages ? '../index.html#signin' : 'index.html#signin';
    },

    goToOverview: function () {
      var inPages = (window.location.pathname || '').indexOf('/pages/') !== -1;
      window.location.href = inPages ? 'overview.html' : 'pages/overview.html';
    },

    homeUrl: function () {
      var inPages = (window.location.pathname || '').indexOf('/pages/') !== -1;
      if (this.isLoggedIn()) return inPages ? 'overview.html' : 'pages/overview.html';
      return inPages ? '../index.html' : 'index.html';
    },

    requireAuth: function () {
      if (!this.isLoggedIn()) {
        this.setFlashToast('Session expired or missing. Please sign in.', 'info');
        this.goToLogin();
        return false;
      }
      this.touchSession();
      return true;
    },

    requireAdmin: function () {
      if (!this.requireAuth()) return false;
      if (!this.isAdmin()) {
        this.setFlashToast('Not authorised: Administrator access required.', 'error');
        window.location.href = 'access-denied.html';
        return false;
      }
      return true;
    },

    logout: function () {
      var inPages = (window.location.pathname || '').indexOf('/pages/') !== -1;
      var target = inPages ? '../index.html#signin' : 'index.html#signin';
      var done = function () {
        window.NidsAuth.clearSession();
        window.NidsAuth.setFlashToast('You have been signed out.', 'info');
        window.location.replace(target);
      };
      if (window.NidsApi && typeof window.NidsApi.logout === 'function' && (memToken || _get(TOKEN_KEY))) {
        window.NidsApi.logout().then(done, done);
      } else {
        done();
      }
    },
  };

  document.querySelectorAll('[data-home-link]').forEach(function (link) {
    link.href = window.NidsAuth.homeUrl();
  });

  // Auto-logout check every 15s while a tab is open
  setInterval(function () {
    var path = window.location.pathname || '';
    var isPublic = /\/(login|otp|forgot-password|reset-password|index|architecture|capabilities|compliance|ml-models|request-demo)\.html$/.test(path) || path.endsWith('/frontend/') || path.endsWith('/NIDS/');
    if (!isPublic && (_get(TOKEN_KEY) || memToken) && _checkExpiry()) {
      window.NidsAuth.setFlashToast('Your session expired. Please sign in again.', 'info');
      window.NidsAuth.goToLogin();
    }
  }, 15000);
})();
