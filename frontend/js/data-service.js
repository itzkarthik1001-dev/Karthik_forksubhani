/**
 * NIDS Data Service - single access layer for all data.
 * When NidsConfig.USE_MOCK is true, returns data from NidsMock with a small delay.
 * When false, makes real fetch() calls to NidsConfig.API_BASE_URL.
 */
(function () {
  'use strict';

  var MOCK_DELAY_MS = 300;
  var cfg = function () { return window.NidsConfig || { USE_MOCK: true, API_BASE_URL: '/api/v1' }; };
  var mock = function () { return window.NidsMock || {}; };
  var api = function () { return window.NidsApi || { baseUrl: '/api/v1', endpoints: {} }; };

  function delay(data) {
    return new Promise(function (resolve) {
      setTimeout(function () { resolve(data); }, MOCK_DELAY_MS);
    });
  }

  function authHeaders() {
    var token = sessionStorage.getItem('nids_token');
    return { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + (token || '') };
  }

  function apiFetch(method, path, body) {
    var url = cfg().API_BASE_URL + path;
    var opts = { method: method, headers: authHeaders() };
    if (body) opts.body = JSON.stringify(body);
    return fetch(url, opts).then(function (r) {
      if (!r.ok) throw new Error('API ' + r.status + ': ' + r.statusText);
      return r.json();
    });
  }

  window.NidsData = {

    /* ── Auth ── */
    login: function (email, password) {
      if (cfg().USE_MOCK) {
        var creds = mock().credentials || [];
        var idLower = String(email || '').trim().toLowerCase();
        var match = creds.find(function (c) {
          var shortName = c.email.split('@')[0].toLowerCase();
          var alias = shortName;
          return (c.email.toLowerCase() === idLower || shortName === idLower || alias === idLower) && c.password === password;
        });
        if (match) return delay({ token: 'mock-jwt-' + Date.now(), user: Object.assign({}, mock().currentUser, { email: match.email, role: match.role, name: match.role === 'Admin' ? 'System Admin' : mock().currentUser.name }) });
        return delay(null);
      }
      return apiFetch('POST', api().endpoints.login || '/auth/login', { email: email, password: password });
    },

    logout: function () {
      if (cfg().USE_MOCK) return delay({ ok: true });
      return apiFetch('POST', api().endpoints.logout || '/auth/logout');
    },

    getMe: function () {
      if (cfg().USE_MOCK) return delay(Object.assign({}, mock().currentUser));
      return apiFetch('GET', api().endpoints.me || '/auth/me');
    },

    /* ── Alerts ── */
    getAlerts: function (filters) {
      if (cfg().USE_MOCK) {
        var data = (mock().alerts || []).slice();
        if (filters) {
          if (filters.type && filters.type !== 'ALL') data = data.filter(function (a) { return a.attack_type === filters.type; });
          if (filters.status && filters.status !== 'ALL') data = data.filter(function (a) { return a.status === filters.status; });
          if (filters.search) {
            var q = filters.search.toLowerCase();
            data = data.filter(function (a) { return a.id.toLowerCase().includes(q) || a.src_ip.includes(q) || a.dst_ip.includes(q); });
          }
        }
        return delay(data);
      }
      var qs = filters ? '?' + new URLSearchParams(filters).toString() : '';
      return apiFetch('GET', (api().endpoints.alerts || '/alerts') + qs);
    },

    getAlert: function (id) {
      if (cfg().USE_MOCK) {
        var found = (mock().alerts || []).find(function (a) { return a.id === id; });
        return delay(found || null);
      }
      var ep = api().endpoints.alertDetail;
      var path = typeof ep === 'function' ? ep(id) : '/alerts/' + id;
      return apiFetch('GET', path);
    },

    reviewAlert: function (id, decision) {
      if (cfg().USE_MOCK) {
        var alert = (mock().alerts || []).find(function (a) { return a.id === id; });
        if (alert) alert.status = decision === 'confirm' ? 'Confirmed' : 'False Positive';
        return delay({ ok: true, status: alert ? alert.status : 'Unknown' });
      }
      var ep = api().endpoints.alertReview;
      var path = typeof ep === 'function' ? ep(id) : '/alerts/' + id + '/review';
      return apiFetch('POST', path, { decision: decision });
    },

    /* ── Stats ── */
    getStatsSummary: function () {
      if (cfg().USE_MOCK) return delay(Object.assign({}, mock().statsSummary));
      return apiFetch('GET', api().endpoints.statsSummary || '/stats/summary');
    },

    getStatsTimeseries: function (range) {
      if (cfg().USE_MOCK) return delay((mock().statsTimeseries || []).slice());
      return apiFetch('GET', (api().endpoints.statsTimeseries || '/stats/timeseries') + '?range=' + (range || '12h'));
    },

    /* ── File Analysis ── */
    analyseFile: function (file, task, model, withExplanations) {
      if (cfg().USE_MOCK) {
        return delay({
          filename: file.name,
          rows: 5,
          task: task || 'binary',
          model: model || 'Random Forest',
          note: 'Sample classification (model not connected yet)',
          results: [
            { row: 1, prediction: 'Normal', confidence: 0.98 },
            { row: 2, prediction: 'DoS', confidence: 0.94 },
            { row: 3, prediction: 'Probe', confidence: 0.91 },
            { row: 4, prediction: 'R2L', confidence: 0.87 },
            { row: 5, prediction: 'U2R', confidence: 0.72 },
          ],
        });
      }
      var fd = new FormData();
      fd.append('file', file);
      if (task) fd.append('task', task);
      if (model) fd.append('model', model);
      if (withExplanations) fd.append('explain', '1');
      var url = cfg().API_BASE_URL + (api().endpoints.analyseFile || '/analyse/file');
      return fetch(url, { method: 'POST', headers: { 'Authorization': 'Bearer ' + (sessionStorage.getItem('nids_token') || '') }, body: fd })
        .then(function (r) { if (!r.ok) throw new Error('API ' + r.status); return r.json(); });
    },

    /* ── Models ── */
    getModels: function (scope) {
      if (cfg().USE_MOCK) {
        var data = (mock().models || []).slice();
        if (scope) data = data.filter(function (m) { return m.scope === scope; });
        return delay(data);
      }
      var qs = scope ? '?scope=' + scope : '';
      return apiFetch('GET', (api().endpoints.models || '/models') + qs);
    },

    /* ── Sensors ── */
    getSensors: function () {
      if (cfg().USE_MOCK) return delay((mock().sensors || []).slice());
      return apiFetch('GET', api().endpoints.sensors || '/sensors');
    },

    /* ── Reports ── */
    getReports: function () {
      if (cfg().USE_MOCK) return delay((mock().reports || []).slice());
      return apiFetch('GET', api().endpoints.reports || '/reports');
    },

    /* ── Users & Audit ── */
    getUsers: function () {
      if (cfg().USE_MOCK) return delay((mock().users || []).slice());
      return apiFetch('GET', api().endpoints.adminUsers || '/admin/users');
    },

    getAudit: function () {
      if (cfg().USE_MOCK) return delay((mock().auditLog || []).slice());
      return apiFetch('GET', api().endpoints.adminAudit || '/admin/audit');
    },

    /* ── Settings ── */
    getSettings: function () {
      if (cfg().USE_MOCK) return delay(Object.assign({}, mock().settings));
      return apiFetch('GET', api().endpoints.settings || '/settings');
    },

    saveSettings: function (data) {
      if (cfg().USE_MOCK) {
        Object.assign(mock().settings, data);
        return delay({ ok: true });
      }
      return apiFetch('PUT', api().endpoints.settings || '/settings', data);
    },

    /* ── Profile ── */
    getProfile: function () {
      if (cfg().USE_MOCK) return delay(Object.assign({}, mock().profile));
      return apiFetch('GET', api().endpoints.profile || '/auth/profile');
    },

    /* ── Replay ── */
    startReplay: function () {
      if (cfg().USE_MOCK) return delay({ ok: true, message: 'NSL-KDD replay started (simulated)' });
      return apiFetch('POST', api().endpoints.replayStart || '/replay/start');
    },

    stopReplay: function () {
      if (cfg().USE_MOCK) return delay({ ok: true, message: 'Replay stopped (simulated)' });
      return apiFetch('POST', api().endpoints.replayStop || '/replay/stop');
    },

    /* ── Incident Response (placeholder for future) ── */
    getIncidents: function () {
      if (cfg().USE_MOCK) return delay([]);
      return apiFetch('GET', api().endpoints.incidentResponse || '/incidents');
    },
  };
})();
