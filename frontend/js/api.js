/**
 * NIDS Data Access Layer (js/api.js)
 *
 * ALL pages get data ONLY through window.NidsApi.
 * Flip USE_MOCK to false and set API_BASE_URL in config.js (or here) to switch
 * from js/mock/*.json to the Flask backend.
 *
 * Every method returns Promise<{ ok: true, data } | { ok: false, error }>.
 */
(function () {
  'use strict';

  var USE_MOCK = true;
  var API_BASE_URL = '/api/v1';
  var MOCK_DELAY_MS = 180;
  var STORE_KEY = 'nids_mock_state_v2';

  function getConfig() {
    var c = window.NidsConfig || {};
    return {
      USE_MOCK: typeof c.USE_MOCK === 'boolean' ? c.USE_MOCK : USE_MOCK,
      API_BASE_URL: c.API_BASE_URL || API_BASE_URL,
    };
  }

  function ok(data) { return { ok: true, data: data }; }
  function fail(msg, fieldErrors) {
    var result = { ok: false, error: msg || 'Request failed.' };
    if (fieldErrors) result.fieldErrors = fieldErrors;
    return result;
  }

  function wait(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms || MOCK_DELAY_MS); });
  }

  function authHeaders() {
    var tok = window.NidsAuth ? window.NidsAuth.getToken() : sessionStorage.getItem('nids_token');
    var h = { 'Content-Type': 'application/json' };
    if (tok) h['Authorization'] = 'Bearer ' + tok;
    return h;
  }

  function realFetch(method, path, body, isFormData) {
    var url = getConfig().API_BASE_URL.replace(/\/$/, '') + path;
    var opts = { method: method, headers: authHeaders() };
    if (isFormData) {
      delete opts.headers['Content-Type'];
      opts.body = body;
    } else if (body !== undefined) {
      opts.body = JSON.stringify(body);
    }
    return fetch(url, opts)
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (payload) {
          if (!r.ok) {
            var detail = payload.error || payload.message || r.statusText || 'Request failed';
            if (r.status === 401 && path.indexOf('/auth/login') !== 0 && path.indexOf('/auth/otp/') !== 0 && path.indexOf('/auth/forgot-password') !== 0 && path.indexOf('/auth/validate-reset-token') !== 0 && path.indexOf('/auth/reset-password') !== 0) {
              if (window.NidsAuth) {
                window.NidsAuth.clearSession();
                window.NidsAuth.setFlashToast(detail, 'info');
                window.NidsAuth.goToLogin();
              }
            }
            return fail(
              'HTTP ' + r.status + ' at ' + url + ': ' + detail,
              payload.fieldErrors || null
            );
          }
          return ok(payload.data !== undefined ? payload.data : payload);
        });
      })
      .catch(function (err) {
        var msg = (err && err.message) ? err.message : 'Connection refused or network error';
        return fail('Failed to reach ' + url + ' (' + msg + ')');
      });
  }

  /* ── Mock JSON loader with sessionStorage state persistence ── */
  var memoryStore = null;

  function getMockPath(filename) {
    var p = (window.location && window.location.pathname) || '';
    return p.indexOf('/pages/') !== -1 ? ('../js/mock/' + filename) : ('js/mock/' + filename);
  }

  function loadJson(filename) {
    return fetch(getMockPath(filename))
      .then(function (r) {
        if (!r.ok) throw new Error('Failed to load ' + filename);
        return r.json();
      })
      .catch(function () {
        // Fallback when opened via file:// where browser blocks fetch()
        var m = window.NidsMock || {};
        if (filename === 'users.json') return { mockOtp: '123456', users: m.users || [] };
        if (filename === 'alerts.json') return { alerts: m.alerts || [] };
        if (filename === 'models.json') return m.modelsData || { activeModelId: 'ensemble', models: m.models || [], confusionMatrix5Class: { labels: [], matrix: [] } };
        if (filename === 'sensors.json') return { sensors: (m.systemData && m.systemData.sensors) || [] };
        if (filename === 'incidents.json') return { incidents: (m.systemData && m.systemData.incidents) || [] };
        if (filename === 'rules.json') return { rules: (m.systemData && m.systemData.rules) || [] };
        if (filename === 'audit.json') return { audit: (m.systemData && m.systemData.audit) || [] };
        if (filename === 'reports.json') return { reports: (m.systemData && m.systemData.reports) || [] };
        if (filename === 'tokens.json') return { tokens: [] };
        if (filename === 'sessions.json') return { sessions: [] };
        if (filename === 'monitor.json') return defaultMonitorDoc();
        if (filename === 'system.json') return m.systemData || { sensors: [], incidents: [], rules: [], audit: [], reports: [] };
        return {};
      });
  }

  function defaultMonitorDoc() {
    return {
      interfaces: [
        { name: 'Ethernet', friendly_name: 'Ethernet – Lab Monitor', ip: '192.168.1.40', state: 'Up' },
        { name: 'eth0', friendly_name: 'Campus Border (eth0)', ip: '10.0.1.40', state: 'Up' },
        { name: 'Loopback', friendly_name: 'Loopback (Local)', ip: '127.0.0.1', state: 'Up' },
      ],
      settings: {
        interface: 'Ethernet',
        interface_ip: '192.168.1.40',
        mode: 'simulation',
        pcap_file: '',
        placement: 'mirror',
        thresholds: {
          new_connections_10s: 20,
          distinct_ports_10s: 10,
          incomplete_ratio: 70,
          baseline_multiple: 4,
          repeat_windows: 2,
        },
        baseline: {
          status: 'Not learned',
          learning_minutes: 5,
          started_at: null,
          normal_connections_10s: 3,
          normal_bytes_per_sec: 12500,
        },
        retention: { flow_days: 7, alert_days: 30 },
        known_hosts: [
          { id: 'HOST-01', label: 'Test Source (System A)', ip: '192.168.1.10', role: 'Other', allowed_ports: '80, 443', is_monitor: false, last_seen: null, packets_seen: 0 },
          { id: 'HOST-02', label: 'Web Server (System B)', ip: '192.168.1.20', role: 'Web server', allowed_ports: '80, 443, 22', is_monitor: false, last_seen: null, packets_seen: 0 },
          { id: 'HOST-03', label: 'Normal User (System C)', ip: '192.168.1.30', role: 'Normal user', allowed_ports: '80, 443, 53', is_monitor: false, last_seen: null, packets_seen: 0 },
          { id: 'HOST-04', label: 'Monitor Node (System D)', ip: '192.168.1.40', role: 'Monitor', allowed_ports: '5000', is_monitor: true, last_seen: null, packets_seen: 0 },
        ],
      },
      gaps: [
        {
          id: 'GAP-001',
          started_at: new Date().toISOString(),
          ended_at: null,
          reason: 'Initial startup',
          expected_flow: 'Lab subnet traffic',
          explanation: 'Monitoring starts in Stopped state until an administrator clicks Start Monitoring.',
        },
      ],
    };
  }

  function normalizeAlert(a) {
    if (!a) return a;
    var copy = Object.assign({}, a);
    copy.priority = copy.priority_label || (typeof copy.priority === 'string' ? copy.priority : 'Medium');
    copy.priority_label = copy.priority;
    copy.review_status = copy.review_status || copy.status || 'Unreviewed';
    copy.status = copy.review_status;
    copy.protocol = String(copy.protocol || copy.protocol_type || 'TCP').toUpperCase();
    copy.protocol_type = copy.protocol.toLowerCase();
    copy.detection_method = copy.detection_method || (copy.model ? 'future_ml' : 'rule');
    copy.category = copy.category || copy.attack_type || copy.attackType || 'Suspicious activity';
    copy.attack_type = copy.attack_type || copy.category;
    copy.source = copy.source || 'simulation';
    copy.evidence = copy.evidence || (copy.attack_type ? (copy.attack_type + ' pattern matched (' + (copy.rule || copy.subtype || 'rule') + ')') : 'Rule threshold exceeded');
    copy.severity = copy.severity || (copy.priority === 'Critical' || copy.priority === 'High' ? 'High' : (copy.priority === 'Low' ? 'Low' : 'Medium'));
    copy.times_seen = Number(copy.times_seen || 1);
    copy.first_seen = copy.first_seen || copy.timestamp;
    copy.last_seen = copy.last_seen || copy.timestamp;
    return copy;
  }

  function ensureMonitorBucket(s) {
    if (!s.monitor) {
      var def = defaultMonitorDoc();
      s.monitor = {
        interfaces: def.interfaces,
        settings: def.settings,
        gaps: def.gaps,
        status: {
          state: 'stopped',
          interface: def.settings.interface,
          interface_ip: def.settings.interface_ip,
          mode: 'simulation',
          pcap_file: '',
          started_at: null,
          uptime_s: 0,
          packets: 0,
          flows: 0,
          normal_flows: 0,
          needs_investigation: 0,
          suspicious_flows: 0,
          alerts: 0,
          dropped: 0,
          last_heartbeat: null,
          last_error: null,
          source: 'simulation',
        },
        flows: [],
        flowSeq: 9000,
        alertSeq: 1,
        tickCount: 0,
        aConnAccum: 0,
      };
    }
    return s.monitor;
  }

  function ensureMockState() {
    if (memoryStore) return Promise.resolve(memoryStore);
    try {
      var saved = sessionStorage.getItem(STORE_KEY);
      if (saved) {
        memoryStore = JSON.parse(saved);
        return Promise.resolve(memoryStore);
      }
    } catch (e) {}

    return Promise.all([
      loadJson('users.json'),
      loadJson('alerts.json'),
      loadJson('models.json'),
      loadJson('sensors.json'),
      loadJson('incidents.json'),
      loadJson('rules.json'),
      loadJson('audit.json'),
      loadJson('reports.json'),
      loadJson('tokens.json'),
      loadJson('sessions.json'),
      loadJson('monitor.json'),
    ]).then(function (parts) {
      var usersDoc = parts[0] || {};
      var alertsDoc = parts[1] || {};
      var modelsDoc = parts[2] || {};
      var sensorsDoc = parts[3] || {};
      var incidentsDoc = parts[4] || {};
      var rulesDoc = parts[5] || {};
      var auditDoc = parts[6] || {};
      var reportsDoc = parts[7] || {};
      var tokensDoc = parts[8] || {};
      var sessionsDoc = parts[9] || {};
      var monitorDoc = parts[10] && parts[10].settings ? parts[10] : defaultMonitorDoc();

      memoryStore = {
        mockOtp: usersDoc.mockOtp || '123456',
        users: usersDoc.users || [],
        alerts: alertsDoc.alerts || [],
        modelsData: modelsDoc,
        sensors: sensorsDoc.sensors || [],
        incidents: incidentsDoc.incidents || [],
        rules: rulesDoc.rules || [],
        audit: auditDoc.audit || [],
        reports: reportsDoc.reports || [],
        tokens: tokensDoc.tokens || [],
        resetTokens: {},
        monitor: {
          interfaces: monitorDoc.interfaces || defaultMonitorDoc().interfaces,
          settings: monitorDoc.settings || defaultMonitorDoc().settings,
          gaps: monitorDoc.gaps || defaultMonitorDoc().gaps,
          status: {
            state: 'stopped',
            interface: (monitorDoc.settings && monitorDoc.settings.interface) || 'Ethernet',
            interface_ip: (monitorDoc.settings && monitorDoc.settings.interface_ip) || '192.168.1.40',
            mode: 'simulation',
            pcap_file: '',
            started_at: null,
            uptime_s: 0,
            packets: 0,
            flows: 0,
            normal_flows: 0,
            needs_investigation: 0,
            suspicious_flows: 0,
            alerts: 0,
            dropped: 0,
            last_heartbeat: null,
            last_error: null,
            source: 'simulation',
          },
          flows: [],
          flowSeq: 9000,
          alertSeq: 1,
          tickCount: 0,
          aConnAccum: 0,
        },
        settings: {
          gatewayName: 'Campus Border Gateway',
          interfaceName: 'eth0',
          autoQuarantineHigh: false,
          retentionDays: 30,
          alertThreshold: 0.75,
        },
        sessions: sessionsDoc.sessions || [
          { id: 'SES-01', device: 'Windows · Edge Browser', ip: '10.0.2.14', started: 'Today', current: true, lastActive: 'Active now' },
        ],
      };
      saveMockState();
      return memoryStore;
    });
  }

  function saveMockState() {
    if (!memoryStore) return;
    try { sessionStorage.setItem(STORE_KEY, JSON.stringify(memoryStore)); } catch (e) {}
  }

  function addAuditEntry(state, action, target, details) {
    var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
    state.audit.unshift({
      id: 'AUD-' + (900 + state.audit.length + 1),
      timestamp: new Date().toISOString(),
      actor: u ? u.name : 'System',
      role: u ? u.role : 'System',
      action: action,
      target: target,
      details: details || '',
    });
  }

  function dispatchAlertUpdate() {
    window.dispatchEvent(new CustomEvent('nids:alerts-updated'));
  }

  function sanitizeUser(u) {
    if (!u) return null;
    var copy = Object.assign({}, u);
    delete copy.password;
    return copy;
  }

  window.NidsApi = {
    endpoints: {
      login: '/auth/login',
      verifyOtp: '/auth/otp/verify',
      forgotPassword: '/auth/forgot-password',
      resetPassword: '/auth/reset-password',
      logout: '/auth/logout',
      me: '/auth/me',
      alerts: '/alerts',
      statsSummary: '/stats/summary',
      analyseFile: '/analyse/file',
      models: '/models',
      sensors: '/sensors',
      incidents: '/incidents',
      rules: '/rules',
      reports: '/reports',
      users: '/admin/users',
      audit: '/admin/audit',
      settings: '/settings',
      monitorInterfaces: '/monitor/interfaces',
      monitorStart: '/monitor/start',
      monitorStop: '/monitor/stop',
      monitorStatus: '/monitor/status',
      monitorFlows: '/monitor/flows',
      monitorCoverage: '/monitor/coverage',
      monitorStream: '/monitor/stream',
      monitorSettings: '/monitor/settings',
      monitorBaseline: '/monitor/baseline',
    },

    /* ── Auth & Recovery ── */
    login: function (email, password) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/login', { email: email, password: password });
      return wait().then(ensureMockState).then(function (s) {
        var q = String(email || '').trim().toLowerCase();
        var user = s.users.find(function (u) {
          var prefix = u.email.split('@')[0].toLowerCase();
          return (u.email.toLowerCase() === q || prefix === q) && u.password === password;
        });
        if (!user) return fail('Incorrect email or password.');
        if (user.status === 'Disabled') return fail('This account has been disabled. Contact an administrator.');
        return ok({ otpRequired: true, tempToken: 'otp-tmp-' + Date.now(), user: sanitizeUser(user) });
      });
    },

    verifyOtp: function (otpSessionToken, otp) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/otp/verify', { otpSessionToken: otpSessionToken, otp: otp });
      return wait().then(ensureMockState).then(function (s) {
        if (!tempToken) return fail('Session expired. Please sign in again.');
        if (String(code || '').trim() !== String(s.mockOtp)) {
          return fail('Invalid 6-digit verification code.');
        }
        var pending = window.NidsAuth ? window.NidsAuth.getPendingOtp() : null;
        var user = pending && pending.user ? pending.user : null;
        if (!user) return fail('Login session not found. Please sign in again.');
        // Update lastLogin on stored user
        var stored = s.users.find(function (u) { return u.id === user.id; });
        if (stored) {
          stored.lastLogin = new Date().toISOString();
          user = sanitizeUser(stored);
          saveMockState();
        }
        return ok({
          token: 'mock-jwt-' + Date.now(),
          expiresAt: Date.now() + ((window.NidsConfig && window.NidsConfig.SESSION_TTL_MS) || 1800000),
          user: user,
        });
      });
    },

    forgotPassword: function (email) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/forgot-password', { email: email });
      return wait().then(ensureMockState).then(function (s) {
        var q = String(email || '').trim().toLowerCase();
        s.resetTokens = s.resetTokens || {};
        Object.keys(s.resetTokens).forEach(function (token) {
          if (s.resetTokens[token].email === q) delete s.resetTokens[token];
        });
        var token = 'rst-' + Math.random().toString(36).slice(2, 10);
        s.resetTokens[token] = { email: q, expiresAt: Date.now() + 15 * 60 * 1000 };
        saveMockState();
        return ok({
          message: 'If an account exists for this email, a reset link has been sent.',
          resetUrl: 'reset-password.html?token=' + encodeURIComponent(token),
        });
      });
    },

    validateResetToken: function (token) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/validate-reset-token', { token: token });
      return wait(100).then(ensureMockState).then(function (s) {
        if (!token) return fail('Missing reset token.');
        s.resetTokens = s.resetTokens || {};
        var rec = s.resetTokens[token];
        if (!rec) return fail('This reset link is invalid or has expired.');
        if (Date.now() >= rec.expiresAt) {
          delete s.resetTokens[token];
          saveMockState();
          return fail('This reset link has expired.');
        }
        return ok({ valid: true });
      });
    },

    resetPassword: function (token, newPassword) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/reset-password', { token: token, password: newPassword });
      return wait().then(ensureMockState).then(function (s) {
        s.resetTokens = s.resetTokens || {};
        var rec = s.resetTokens[token];
        if (!rec) return fail('This reset link is invalid or has expired.');
        if (Date.now() >= rec.expiresAt) {
          delete s.resetTokens[token];
          saveMockState();
          return fail('This reset link has expired.');
        }
        var user = s.users.find(function (u) { return u.email.toLowerCase() === rec.email; });
        if (user) user.password = newPassword;
        delete s.resetTokens[token];
        saveMockState();
        return ok({ message: 'Password updated successfully.' });
      });
    },

    getBadgeCounts: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/stats/badges');
      return this.getAlertSummary().then(function (res) {
        if (!res || !res.ok) return res;
        return ok({ alertsCount: res.data.unreviewed, notificationsCount: res.data.unreviewed });
      });
    },

    getStatsTimeseries: function (range) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/stats/timeseries?range=' + encodeURIComponent(range || '24h'));
      return ok({ range: range || '24h', buckets: [] });
    },

    getAlertSummary: function (range) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/stats/summary?range=' + encodeURIComponent(range || '24h'));
      return wait(120).then(ensureMockState).then(function (s) {
        var all = s.alerts || [];
        var unreviewed = all.filter(function (a) { return a.status === 'Unreviewed'; }).length;

        var scoped = all;
        var rangeMs = {
          '15m': 15 * 60 * 1000,
          '1h': 60 * 60 * 1000,
          '24h': 24 * 60 * 60 * 1000,
          '7d': 7 * 24 * 60 * 60 * 1000,
        }[range];
        if (rangeMs && all.length) {
          var maxTs = all.reduce(function (m, a) {
            var t = Date.parse(a.timestamp || '') || 0;
            return t > m ? t : m;
          }, 0);
          if (maxTs) {
            scoped = all.filter(function (a) {
              var t = Date.parse(a.timestamp || '') || 0;
              return t > 0 && (maxTs - t) <= rangeMs;
            });
          }
        }

        var attacks = scoped.filter(function (a) {
          return (a.attack_type || a.attackType) !== 'Normal';
        }).length;
        var highPriority = scoped.filter(function (a) {
          return (a.priority_label || a.priority) === 'High';
        }).length;
        var avgConf = scoped.length
          ? scoped.reduce(function (acc, a) { return acc + Number(a.confidence || 0); }, 0) / scoped.length
          : 0;
        var byClass = { Normal: 0, DoS: 0, Probe: 0, R2L: 0, U2R: 0 };
        scoped.forEach(function (a) {
          var type = a.attack_type || a.attackType;
          if (byClass[type] !== undefined) byClass[type] += 1;
        });

        var sensors = s.sensors || [];
        var sensorsOnline = sensors.filter(function (x) { return x.status === 'Online'; }).length;
        var users = s.users || [];
        var activeUsers = users.filter(function (u) { return u.status === 'Active'; }).length;

        return ok({
          isSampleData: true,
          unreviewed: unreviewed,
          highPriority: highPriority,
          attacks: attacks,
          total: scoped.length,
          avgConfidence: Number(avgConf.toFixed(4)),
          totalFlows: scoped.length,
          byClass: byClass,
          sensorsOnline: sensorsOnline,
          sensorsTotal: sensors.length,
          activeUsers: activeUsers,
          recentAudit: (s.audit || []).slice(0, 6),
        });
      });
    },

    /* ── Overview ── */
    getOverview: function (range) {
      return this.getAlertSummary(range);
    },

    /* ── Alerts & Priority (Real API only) ── */
    getHealth: function () {
      return realFetch('GET', '/health');
    },

    getPrioritySummary: function () {
      return realFetch('GET', '/priority/summary');
    },

    getAlerts: function (filters) {
      var qs = filters ? '?' + new URLSearchParams(filters).toString() : '';
      return realFetch('GET', '/alerts' + qs);
    },

    getAlert: function (id) {
      return realFetch('GET', '/alerts/' + encodeURIComponent(id));
    },

    getExplanation: function (alertId) {
      return realFetch('GET', '/alerts/' + encodeURIComponent(alertId));
    },

    reviewAlert: function (id, action, note) {
      return realFetch('POST', '/alerts/' + encodeURIComponent(id) + '/review', { action: action, note: note || '' })
        .then(function (res) {
          if (res && res.ok) dispatchAlertUpdate();
          return res;
        });
    },

    quarantineAlert: function (id, reason) {
      if (!getConfig().USE_MOCK) {
        return realFetch('POST', '/alerts/' + encodeURIComponent(id) + '/quarantine', { reason: reason })
          .then(function (res) {
            if (res && res.ok) dispatchAlertUpdate();
            return res;
          });
      }
      return wait().then(ensureMockState).then(function (s) {
        if (!reason || !String(reason).trim()) return fail('A reason is required for Emergency Quarantine.');
        var found = s.alerts.find(function (a) { return a.id === id; });
        if (!found) return fail('Alert not found.');
        found.status = 'Quarantined';
        addAuditEntry(s, 'EMERGENCY_QUARANTINE', id, reason.trim());
        saveMockState();
        dispatchAlertUpdate();
        return ok(Object.assign({}, found));
      });
    },

    revokeAlert: function (id, reason) {
      if (!getConfig().USE_MOCK) {
        return realFetch('DELETE', '/alerts/' + encodeURIComponent(id), { reason: reason })
          .then(function (res) {
            if (res && res.ok) dispatchAlertUpdate();
            return res;
          });
      }
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        if (!reason || !String(reason).trim()) return fail('A reason is required to revoke an event.');
        var idx = s.alerts.findIndex(function (a) { return a.id === id; });
        if (idx === -1) return fail('Alert not found.');
        s.alerts.splice(idx, 1);
        addAuditEntry(s, 'ALERT_REVOKE', id, reason.trim());
        saveMockState();
        dispatchAlertUpdate();
        return ok({ revoked: id });
      });
    },

    /* ── Mitigation Rules ── */
    getRules: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/rules');
      return wait().then(ensureMockState).then(function (s) { return ok(s.rules.slice()); });
    },

    createRule: function (rule) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/rules', rule);
      return wait().then(ensureMockState).then(function (s) {
        var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        var item = {
          id: 'RULE-' + String(s.rules.length + 1).padStart(2, '0'),
          name: rule.name,
          pattern: rule.pattern,
          action: rule.action,
          createdBy: u ? u.name : 'Unknown',
          createdAt: new Date().toISOString(),
        };
        s.rules.unshift(item);
        addAuditEntry(s, 'RULE_CREATE', item.id, item.name);
        saveMockState();
        return ok(item);
      });
    },

    updateRule: function (id, patch) {
      if (!getConfig().USE_MOCK) return realFetch('PATCH', '/rules/' + encodeURIComponent(id), patch);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var r = s.rules.find(function (x) { return x.id === id; });
        if (!r) return fail('Rule not found.');
        Object.assign(r, patch);
        addAuditEntry(s, 'RULE_UPDATE', id, r.name);
        saveMockState();
        return ok(Object.assign({}, r));
      });
    },

    deleteRule: function (id) {
      if (!getConfig().USE_MOCK) return realFetch('DELETE', '/rules/' + encodeURIComponent(id));
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        var idx = s.rules.findIndex(function (x) { return x.id === id; });
        if (idx === -1) return fail('Rule not found.');
        s.rules.splice(idx, 1);
        addAuditEntry(s, 'RULE_DELETE', id, 'Deleted mitigation rule');
        saveMockState();
        return ok({ deleted: id });
      });
    },

    /* ── Incidents ── */
    getIncidents: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/incidents');
      return wait().then(ensureMockState).then(function (s) { return ok(s.incidents.slice()); });
    },

    updateIncident: function (id, status, note) {
      if (!getConfig().USE_MOCK) return realFetch('PATCH', '/incidents/' + encodeURIComponent(id), { status: status, note: note });
      return wait().then(ensureMockState).then(function (s) {
        var inc = s.incidents.find(function (x) { return x.id === id; });
        if (!inc) return fail('Incident not found.');
        var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        if (status) inc.status = status;
        inc.timeline.push({
          time: new Date().toISOString().slice(11, 19),
          actor: u ? u.name : 'Analyst',
          note: note || ('Moved to ' + inc.status),
        });
        addAuditEntry(s, 'INCIDENT_UPDATE', id, 'Status: ' + inc.status);
        saveMockState();
        return ok(Object.assign({}, inc));
      });
    },

    /* ── Analyse File ── */
    analyseFile: function (file, task, model, withExplanations) {
      if (!getConfig().USE_MOCK) {
        var fd = new FormData();
        fd.append('file', file);
        fd.append('task', task);
        fd.append('model', model);
        fd.append('explanations', String(!!withExplanations));
        return realFetch('POST', '/analyse/file', fd, true);
      }
      return wait(450).then(function () {
        var rows = [
          { row: 1, protocol: 'tcp', service: 'http', src_bytes: 1032, predicted: task === 'binary' ? 'Attack' : 'DoS', confidence: 0.97, topFeature: 'src_bytes (+0.34)' },
          { row: 2, protocol: 'tcp', service: 'http', src_bytes: 215, predicted: 'Normal', confidence: 0.99, topFeature: 'dst_bytes (-0.12)' },
          { row: 3, protocol: 'icmp', service: 'eco_i', src_bytes: 18, predicted: task === 'binary' ? 'Attack' : 'Probe', confidence: 0.94, topFeature: 'dst_host_count (+0.31)' },
          { row: 4, protocol: 'tcp', service: 'telnet', src_bytes: 412, predicted: task === 'binary' ? 'Attack' : 'R2L', confidence: 0.90, topFeature: 'num_failed_logins (+0.29)' },
          { row: 5, protocol: 'tcp', service: 'smtp', src_bytes: 1480, predicted: task === 'binary' ? 'Attack' : 'U2R', confidence: 0.79, topFeature: 'root_shell (+0.42)' },
        ];
        var counts = {};
        rows.forEach(function (r) { counts[r.predicted] = (counts[r.predicted] || 0) + 1; });
        return ok({
          isSampleData: true,
          filename: file.name,
          task: task,
          model: model,
          withExplanations: !!withExplanations,
          totalRows: rows.length,
          counts: counts,
          predictions: rows,
        });
      });
    },

    /* ── Models ── */
    getModels: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/models');
      return wait().then(ensureMockState).then(function (s) { return ok(Object.assign({}, s.modelsData)); });
    },

    setActiveModel: function (modelId) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/models/active', { modelId: modelId });
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        s.modelsData.activeModelId = modelId;
        addAuditEntry(s, 'MODEL_SWITCH', modelId, 'Activated model ' + modelId);
        saveMockState();
        return ok({ activeModelId: modelId });
      });
    },

    /* ── Sensors & Capture ── */
    getSensors: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/sensors');
      return wait().then(ensureMockState).then(function (s) { return ok(s.sensors.slice()); });
    },

    toggleCapture: function (sensorId, start) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/capture/' + (start ? 'start' : 'stop'), { sensorId: sensorId });
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised: Admin role required.');
        addAuditEntry(s, start ? 'CAPTURE_START' : 'CAPTURE_STOP', sensorId || 'eth0', (start ? 'Started' : 'Stopped') + ' packet capture');
        saveMockState();
        return ok({ running: !!start, sensorId: sensorId });
      });
    },

    /* ── Reports & Compliance ── */
    getReports: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/reports');
      return wait().then(ensureMockState).then(function (s) { return ok(s.reports.slice()); });
    },

    generateReport: function (params) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/reports', params);
      return wait().then(ensureMockState).then(function (s) {
        var u = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        var rpt = {
          id: 'RPT-' + (300 + s.reports.length + 1),
          title: params.title || (params.type + ' (' + params.range + ')'),
          type: params.type || 'Threat Summary',
          range: params.range || 'Last 30 days',
          createdAt: new Date().toISOString(),
          createdBy: u ? u.name : 'Analyst',
        };
        s.reports.unshift(rpt);
        addAuditEntry(s, 'REPORT_GENERATE', rpt.id, rpt.title);
        saveMockState();
        return ok(rpt);
      });
    },

    downloadReport: function (reportId, format) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/reports/' + encodeURIComponent(reportId) + '/download?format=' + encodeURIComponent(format));
      return wait(120).then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.canDownloadReports()) {
          return fail('Not authorised: report download access has not been granted for your account.');
        }
        addAuditEntry(s, 'REPORT_DOWNLOAD', reportId, 'Exported ' + (format || 'CSV'));
        saveMockState();
        return ok({ filename: reportId + '.' + (format || 'csv').toLowerCase(), content: 'id,timestamp,attack_type,src_ip,dst_ip,confidence\nALT-1042,2026-11-27T11:38:22Z,DoS,192.168.14.82,10.0.1.5,0.97\n' });
      });
    },

    /* ── Users & Audit (Admin only) ── */
    getUsers: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/admin/users');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        return ok(s.users.map(sanitizeUser));
      });
    },

    createUser: function (payload) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/admin/users', payload);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        if (!payload || typeof payload.password !== 'string' || payload.password === '') {
          return fail('Temporary password is required.', { password: 'Temporary password is required.' });
        }
        if (s.users.some(function (u) { return u.email.toLowerCase() === String(payload.email).toLowerCase(); })) {
          return fail('A user with this email already exists.');
        }
        var u = {
          id: 'usr-' + String(s.users.length + 1).padStart(3, '0'),
          name: payload.name,
          email: payload.email,
          password: payload.password,
          role: payload.role === 'Admin' ? 'Admin' : 'Analyst',
          jobTitle: payload.jobTitle || (payload.role === 'Admin' ? 'NIDS Administrator' : 'SOC Security Analyst'),
          shift: payload.shift || 'Day Shift (08:00–16:00 UTC)',
          station: payload.station || 'SOC-WORKSTATION',
          gateway: 'Campus Border Gateway (eth0)',
          status: 'Active',
          mfaEnabled: true,
          mfaConfirmed: false,
          mustChangePassword: true,
          canDownloadReports: payload.role === 'Admin' ? true : !!payload.canDownloadReports,
          lastLogin: null,
        };
        s.users.push(u);
        addAuditEntry(s, 'USER_CREATE', u.email, 'Role: ' + u.role);
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    /* Public self-registration (prototype onboarding; creates Analyst account in mock mode) */
    registerAccount: function (payload) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/register', payload);
      return wait().then(ensureMockState).then(function (s) {
        var email = String((payload && payload.email) || '').trim().toLowerCase();
        var name = String((payload && payload.name) || '').trim();
        var password = String((payload && payload.password) || '');
        if (!name || !email || !password) return fail('All required fields must be filled.');
        if (s.users.some(function (u) { return u.email.toLowerCase() === email; })) {
          return fail('An account with this email already exists.');
        }
        var u = {
          id: 'usr-' + String(s.users.length + 1).padStart(3, '0'),
          name: name,
          username: email.split('@')[0],
          email: email,
          password: password,
          role: 'Analyst',
          jobTitle: payload.jobTitle || 'SOC Security Analyst',
          shift: payload.shift || 'Day Shift (08:00–16:00 UTC)',
          station: 'SOC-ANALYST-' + String(s.users.length + 1).padStart(2, '0'),
          gateway: 'Campus Border Gateway (eth0)',
          status: 'Active',
          mfaEnabled: true,
          mfa: 'OTP',
          canDownloadReports: false,
          lastLogin: null,
        };
        s.users.push(u);
        addAuditEntry(s, 'USER_REGISTER', u.email, 'Self-registered Analyst onboarding');
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    updateUser: function (id, patch) {
      if (!getConfig().USE_MOCK) return realFetch('PATCH', '/admin/users/' + encodeURIComponent(id), patch);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var u = s.users.find(function (x) { return x.id === id; });
        if (!u) return fail('User not found.');
        Object.assign(u, patch);
        addAuditEntry(s, 'USER_UPDATE', u.email, JSON.stringify(patch));
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    resetUserPassword: function (id) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/admin/users/' + encodeURIComponent(id) + '/reset-password');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var u = s.users.find(function (x) { return x.id === id; });
        if (!u) return fail('User not found.');
        addAuditEntry(s, 'USER_PASSWORD_RESET', u.email, 'Admin triggered password reset');
        saveMockState();
        return ok({ message: 'Password reset link issued for ' + u.email });
      });
    },

    resetUserMfa: function (id, payload) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/admin/users/' + encodeURIComponent(id) + '/reset-mfa', payload || {});
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var u = s.users.find(function (x) { return x.id === id; });
        if (!u) return fail('User not found.');
        u.mfaEnabled = false;
        addAuditEntry(s, 'USER_MFA_RESET', u.email, 'Admin reset authenticator MFA');
        saveMockState();
        return ok(sanitizeUser(u));
      });
    },

    getAuditLogs: function (filters) {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/admin/audit');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        var list = s.audit.slice();
        if (filters && filters.search) {
          var q = filters.search.toLowerCase();
          list = list.filter(function (a) {
            return a.actor.toLowerCase().includes(q) || a.action.toLowerCase().includes(q) || a.target.toLowerCase().includes(q) || a.details.toLowerCase().includes(q);
          });
        }
        if (filters && filters.action && filters.action !== 'all' && filters.action !== 'ALL') {
          list = list.filter(function (a) { return a.action === filters.action; });
        }
        if (filters && filters.user && filters.user !== 'all' && filters.user !== 'ALL') {
          list = list.filter(function (a) { return a.actor === filters.user || a.user === filters.user; });
        }
        return ok(list);
      });
    },

    getTokens: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/auth/tokens');
      return wait(100).then(ensureMockState).then(function (s) { return ok((s.tokens || []).slice()); });
    },

    /* ── Settings (Admin only) ── */
    getSettings: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/settings');
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        return ok(Object.assign({}, s.settings));
      });
    },

    saveSettings: function (patch) {
      if (!getConfig().USE_MOCK) return realFetch('PUT', '/settings', patch);
      return wait().then(ensureMockState).then(function (s) {
        if (!window.NidsAuth || !window.NidsAuth.isAdmin()) return fail('Not authorised.');
        Object.assign(s.settings, patch);
        addAuditEntry(s, 'SETTINGS_UPDATE', 'system', 'Updated system settings');
        saveMockState();
        return ok(Object.assign({}, s.settings));
      });
    },

    /* ── Profile & Security ── */
    changePassword: function (currentPassword, newPassword) {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/change-password', { currentPassword: currentPassword, newPassword: newPassword });
      return wait().then(ensureMockState).then(function (s) {
        var cur = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        if (!cur) return fail('Not authenticated.');
        var u = s.users.find(function (x) { return x.id === cur.id; });
        if (!u || u.password !== currentPassword) return fail('Current password is incorrect.');
        u.password = newPassword;
        addAuditEntry(s, 'PASSWORD_CHANGE', u.email, 'User changed own password');
        saveMockState();
        return ok({ message: 'Password updated.' });
      });
    },

    reenrollOtp: function () {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/otp/reenroll');
      return wait().then(ensureMockState).then(function (s) {
        var cur = window.NidsAuth ? window.NidsAuth.getCurrentUser() : null;
        if (!cur) return fail('Not authenticated.');
        var u = s.users.find(function (x) { return x.id === cur.id; });
        if (u) u.mfaEnabled = true;
        if (window.NidsAuth) window.NidsAuth.updateCurrentUser({ mfaEnabled: true });
        addAuditEntry(s, 'OTP_REENROLL', cur.email, 'Re-enrolled authenticator app');
        saveMockState();
        return ok({ mfaEnabled: true, otpUri: 'otpauth://totp/NIDS:' + cur.email + '?secret=JBSWY3DPEHPK3PXP&issuer=NIDS' });
      });
    },

    getSessions: function () {
      if (!getConfig().USE_MOCK) return realFetch('GET', '/auth/sessions');
      return wait(100).then(ensureMockState).then(function (s) { return ok(s.sessions.slice()); });
    },

    signOutOtherSessions: function () {
      if (!getConfig().USE_MOCK) return realFetch('POST', '/auth/sessions/revoke-others');
      return wait().then(ensureMockState).then(function (s) {
        s.sessions = s.sessions.filter(function (x) { return x.current; });
        addAuditEntry(s, 'SESSIONS_REVOKED', 'self', 'Signed out all other active sessions');
        saveMockState();
        return ok(s.sessions.slice());
      });
    },

    /* ── Live Network Monitoring (Real Backend Only) ── */
    getMonitorInterfaces: function () {
      return realFetch('GET', '/interfaces');
    },

    selectMonitorInterface: function (ifaceName) {
      return realFetch('POST', '/monitor/interface', { interface: ifaceName }).then(function (res) {
        if (res && res.ok) window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: res.data }));
        return res;
      });
    },

    startMonitoring: function (opts) {
      var payload = opts || {};
      return realFetch('POST', '/monitor/start', payload).then(function (res) {
        if (res && res.ok) window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: res.data }));
        return res;
      });
    },

    stopMonitoring: function () {
      return realFetch('POST', '/monitor/stop', {}).then(function (res) {
        if (res && res.ok) window.dispatchEvent(new CustomEvent('nids:monitor-updated', { detail: res.data }));
        return res;
      });
    },

    getMonitorStatus: function () {
      return realFetch('GET', '/monitor/status');
    },

    getMonitorCoverage: function () {
      return realFetch('GET', '/monitor/coverage');
    },

    getMonitorFlows: function (opts) {
      var limit = (opts && opts.limit) || 100;
      return realFetch('GET', '/monitor/flows?limit=' + encodeURIComponent(limit));
    },

    monitorStreamUrl: function () {
      var base = (getConfig().API_BASE_URL || '/api/v1').replace(/\/$/, '');
      var tok = window.NidsAuth ? window.NidsAuth.getToken() : sessionStorage.getItem('nids_token');
      return base + '/monitor/stream' + (tok ? ('?token=' + encodeURIComponent(tok)) : '');
    },

    openMonitorStream: function (handlers) {
      var cb = handlers || {};
      var closed = false;
      var pollTimer = null;
      var es = null;

      function emitConn(modeLabel) {
        if (cb.onConnectionChange) cb.onConnectionChange(modeLabel);
      }

      function startPolling() {
        if (closed || pollTimer) return;
        emitConn('polling');
        var pollMs = (window.NidsConfig && window.NidsConfig.MONITOR_POLL_MS) || 2000;
        pollTimer = setInterval(function () {
          if (closed) return;
          window.NidsApi.getMonitorStatus().then(function (r) {
            if (r && r.ok && cb.onStatus) cb.onStatus(r.data);
            else if (r && !r.ok && cb.onError) cb.onError(r.error);
          });
          window.NidsApi.getMonitorFlows({ limit: 100 }).then(function (r) {
            if (r && r.ok && cb.onFlows) cb.onFlows(r.data, true);
          });
        }, pollMs);
      }

      if (typeof window.EventSource === 'function') {
        try {
          es = new EventSource(this.monitorStreamUrl());
          es.addEventListener('open', function () { emitConn('sse'); });
          es.addEventListener('status', function (ev) {
            emitConn('sse');
            try { if (cb.onStatus) cb.onStatus(JSON.parse(ev.data)); } catch (e) {}
          });
          es.addEventListener('flows', function (ev) {
            try { if (cb.onFlows) cb.onFlows(JSON.parse(ev.data), false); } catch (e) {}
          });
          es.addEventListener('alert', function (ev) {
            try { if (cb.onAlert) cb.onAlert(JSON.parse(ev.data)); } catch (e) {}
          });
          es.addEventListener('heartbeat', function (ev) {
            try { if (cb.onHeartbeat) cb.onHeartbeat(JSON.parse(ev.data)); } catch (e) {}
          });
          es.onerror = function () {
            if (es) { es.close(); es = null; }
            startPolling();
          };
        } catch (e) {
          startPolling();
        }
      } else {
        startPolling();
      }

      return {
        close: function () {
          closed = true;
          if (es) { es.close(); es = null; }
          if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        },
      };
    },

    getMonitorSettings: function () {
      return realFetch('GET', '/monitor/settings');
    },

    saveMonitorSettings: function (patch) {
      return realFetch('PUT', '/monitor/settings', patch);
    },
  };
})();
