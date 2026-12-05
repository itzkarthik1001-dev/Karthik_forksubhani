/**
 * Overview Dashboard page interactions.
 * Loads overview KPIs, recent alerts, and role-specific widgets via window.NidsApi.
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = window.NidsAuth && window.NidsAuth.isAdmin();
  var analystWidget = document.getElementById('role-widget-analyst');
  var adminWidget = document.getElementById('role-widget-admin');
  if (analystWidget) analystWidget.classList.toggle('hidden', isAdmin);
  if (adminWidget) adminWidget.classList.toggle('hidden', !isAdmin);

  var defaultView = document.getElementById('stateDefault');
  var loadingView = document.getElementById('stateLoading');
  var emptyView = document.getElementById('stateEmpty');
  var tbody = document.getElementById('overview-alerts-tbody');
  var currentRange = '24h';

  function showView(state) {
    if (defaultView) defaultView.classList.toggle('hidden', state !== 'default');
    if (loadingView) loadingView.classList.toggle('hidden', state !== 'loading');
    if (emptyView) emptyView.classList.toggle('hidden', state !== 'empty');
  }

  function prioBadge(prio) {
    var cls = 'nids-badge-low';
    if (prio === 'High') cls = 'nids-badge-high';
    else if (prio === 'Medium') cls = 'nids-badge-medium';
    return window.NidsUI.el('span', { className: cls }, prio || 'Low');
  }

  function renderAlerts(alerts) {
    if (!tbody) return;
    tbody.textContent = '';
    alerts.slice(0, 6).forEach(function (a) {
      var srcIp = a.src_ip || a.srcIp || '—';
      var dstIp = a.dst_ip || a.dstIp || '—';
      var atype = a.attack_type || a.attackType || 'Unknown';
      var prioLabel = a.priority_label || (typeof a.priority === 'string' ? a.priority : 'Low');
      var tr = window.NidsUI.el('tr', {
        className: 'cursor-pointer hover:bg-[#F8FAFC] transition-colors',
        onClick: function () {
          window.location.href = 'alert-detail.html?id=' + encodeURIComponent(a.id);
        },
      }, [
        window.NidsUI.el('td', { className: 'px-4 text-[13px] text-[#475467] whitespace-nowrap' }, (a.timestamp || '').replace('T', ' ').slice(0, 19) || '—'),
        window.NidsUI.el('td', { className: 'px-4 font-mono text-[13px] text-[#101828]' }, srcIp),
        window.NidsUI.el('td', { className: 'px-4 font-mono text-[13px] text-[#101828]' }, dstIp),
        window.NidsUI.el('td', { className: 'px-4 text-[#101828] font-medium' }, atype + (a.subtype ? ' (' + a.subtype + ')' : '')),
        window.NidsUI.el('td', { className: 'px-4' }, [prioBadge(prioLabel)]),
        window.NidsUI.el('td', { className: 'px-4 text-[13px] font-medium text-right text-[#101828]' }, ((Number(a.confidence || 0) * 100).toFixed(1)) + '%'),
      ]);
      tbody.appendChild(tr);
    });
  }

  function renderTrafficChart(buckets) {
    var svg = document.getElementById('overview-traffic-svg');
    var emptyMsg = document.getElementById('overview-traffic-empty');
    var meanEl = document.getElementById('overview-traffic-mean');
    if (!svg) return;
    svg.textContent = '';

    var list = Array.isArray(buckets) ? buckets : [];
    var hasNonZero = list.some(function (b) { return (Number(b.normal || 0) + Number(b.attack || 0)) > 0; });
    if (!list.length || !hasNonZero) {
      svg.classList.add('hidden');
      if (emptyMsg) emptyMsg.classList.remove('hidden');
      if (meanEl) meanEl.textContent = 'No traffic recorded in this range yet';
      return;
    }

    svg.classList.remove('hidden');
    if (emptyMsg) emptyMsg.classList.add('hidden');

    var ns = 'http://www.w3.org/2000/svg';
    var maxVal = 4;
    var sumNormal = 0;
    var sumAttack = 0;
    list.forEach(function (b) {
      var n = Number(b.normal || 0);
      var a = Number(b.attack || 0);
      sumNormal += n;
      sumAttack += a;
      if (n > maxVal) maxVal = n;
      if (a > maxVal) maxVal = a;
    });
    maxVal = Math.ceil(maxVal * 1.15);

    var left = 45;
    var right = 725;
    var top = 20;
    var bottom = 180;
    var plotW = right - left;
    var plotH = bottom - top;

    [0, 0.25, 0.5, 0.75, 1].forEach(function (frac) {
      var y = bottom - frac * plotH;
      var line = document.createElementNS(ns, 'line');
      line.setAttribute('x1', String(left));
      line.setAttribute('x2', String(right));
      line.setAttribute('y1', String(y));
      line.setAttribute('y2', String(y));
      line.setAttribute('stroke', '#E5E7EB');
      line.setAttribute('stroke-width', '1');
      svg.appendChild(line);

      var txt = document.createElementNS(ns, 'text');
      txt.setAttribute('x', '38');
      txt.setAttribute('y', String(y + 4));
      txt.setAttribute('text-anchor', 'end');
      txt.setAttribute('class', 'text-[12px] fill-[#64748B]');
      txt.textContent = Math.round(maxVal * frac).toLocaleString();
      svg.appendChild(txt);
    });

    var normalPts = [];
    var attackPts = [];
    list.forEach(function (b, idx) {
      var x = list.length === 1 ? (left + plotW / 2) : (left + (idx / (list.length - 1)) * plotW);
      var yn = bottom - (Number(b.normal || 0) / maxVal) * plotH;
      var ya = bottom - (Number(b.attack || 0) / maxVal) * plotH;
      normalPts.push(x.toFixed(1) + ',' + yn.toFixed(1));
      attackPts.push(x.toFixed(1) + ',' + ya.toFixed(1));
    });

    var polyN = document.createElementNS(ns, 'polyline');
    polyN.setAttribute('fill', 'none');
    polyN.setAttribute('stroke', '#94A3B8');
    polyN.setAttribute('stroke-width', '1.8');
    polyN.setAttribute('points', normalPts.join(' '));
    svg.appendChild(polyN);

    var polyA = document.createElementNS(ns, 'polyline');
    polyA.setAttribute('fill', 'none');
    polyA.setAttribute('stroke', '#C2410C');
    polyA.setAttribute('stroke-width', '1.8');
    polyA.setAttribute('points', attackPts.join(' '));
    svg.appendChild(polyA);

    var step = Math.max(1, Math.floor(list.length / 5));
    for (var i = 0; i < list.length; i += step) {
      var lx = list.length === 1 ? (left + plotW / 2) : (left + (i / (list.length - 1)) * plotW);
      var ltxt = document.createElementNS(ns, 'text');
      ltxt.setAttribute('x', lx.toFixed(1));
      ltxt.setAttribute('y', '200');
      ltxt.setAttribute('text-anchor', 'middle');
      ltxt.setAttribute('class', 'text-[12px] fill-[#64748B]');
      ltxt.textContent = list[i].label || '';
      svg.appendChild(ltxt);
    }

    if (meanEl) {
      meanEl.textContent = 'Mean: ' + Math.round(sumNormal / list.length) + ' normal / ' + Math.round(sumAttack / list.length) + ' attack per bucket';
    }
  }

  function loadOverview(range) {
    currentRange = range || currentRange;
    showView('loading');
    Promise.all([
      window.NidsApi.getAlertSummary(currentRange),
      window.NidsApi.getAlerts({}),
      typeof window.NidsApi.getStatsTimeseries === 'function' ? window.NidsApi.getStatsTimeseries(currentRange) : Promise.resolve({ ok: false }),
    ]).then(function (results) {
      var ovRes = results[0];
      var alRes = results[1];
      var tsRes = results[2];
      renderTrafficChart(tsRes && tsRes.ok && tsRes.data ? tsRes.data.buckets : []);
      if (ovRes && ovRes.ok && ovRes.data) {
        var d = ovRes.data;
        var setText = function (id, txt) {
          var node = document.getElementById(id);
          if (node) node.textContent = txt;
        };
        setText('kpi-total-flows', Number(d.totalFlows || 0).toLocaleString());
        setText('kpi-attacks', Number(d.attacks || 0).toLocaleString());
        setText('kpi-high-alerts', Number(d.highPriority || 0).toLocaleString());
        setText('kpi-unreviewed', Number(d.unreviewed || 0) + ' unreviewed');
        setText('kpi-avg-conf', d.attacks ? ((Number(d.avgConfidence || 0) * 100).toFixed(1) + '%') : '—');
        setText('analyst-queue-summary', Number(d.unreviewed || 0) + ' unreviewed alert(s), ' + Number(d.highPriority || 0) + ' high-priority alert(s) in the selected range.');
        var attacksByTypeTotal = Number(d.attacks || 0);
        setText('overview-attacks-by-type-total', 'N=' + attacksByTypeTotal.toLocaleString());
        var shares = [];
        ['DoS', 'Probe', 'R2L', 'U2R'].forEach(function (type) {
          var count = Number((d.byClass && d.byClass[type]) || 0);
          var percentage = attacksByTypeTotal ? count / attacksByTypeTotal * 100 : 0;
          var valueNode = document.querySelector('[data-overview-class-value="' + type + '"]');
          var barNode = document.querySelector('[data-overview-class-bar="' + type + '"]');
          if (valueNode) valueNode.textContent = count.toLocaleString();
          if (barNode) barNode.style.width = percentage.toFixed(1) + '%';
          shares.push(type + ' ' + Math.round(percentage) + '%');
        });
        setText('overview-attacks-by-type-share', shares.join(' · '));
        setText('admin-sensors-health', 'Interface: ' + (d.monitoring === 'running' ? 'Active capture' : 'Idle'));
        setText('admin-users-count', 'Users: ' + (d.activeUsers || 0) + ' active');
        if (d.recentAudit && d.recentAudit[0]) {
          setText('admin-latest-audit', d.recentAudit[0].action + ' · ' + d.recentAudit[0].actor);
        }
      }
      var alerts = alRes && alRes.ok && Array.isArray(alRes.data) ? alRes.data : [];
      var footerEl = document.getElementById('overview-events-footer');
      if (footerEl) {
        footerEl.textContent = alerts.length
          ? ('Showing ' + Math.min(6, alerts.length) + ' of ' + alerts.length + ' recorded alert(s)')
          : 'No network activity recorded yet.';
      }
      if (!alerts.length) {
        showView('empty');
      } else {
        renderAlerts(alerts);
        showView('default');
      }
    }).catch(function () {
      showView('empty');
    });
  }

  document.querySelectorAll('[data-time-range]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('[data-time-range]').forEach(function (b) {
        b.className = 'px-3 py-1 text-[13px] font-medium text-[#4B5563] hover:text-[#1F2937] hover:bg-[#F2F4F7] rounded-[4px] transition-colors';
      });
      btn.className = 'px-3 py-1 text-[13px] font-medium bg-[#1D4ED8] text-white rounded-[4px] shadow-sm';
      loadOverview(btn.dataset.timeRange);
    });
  });

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    var h = String(Math.floor(s / 3600)).padStart(2, '0');
    var m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    var rem = String(s % 60).padStart(2, '0');
    return h + ':' + m + ':' + rem;
  }

  function loadMonitorCard() {
    if (!window.NidsApi || typeof window.NidsApi.getMonitorStatus !== 'function') return;
    window.NidsApi.getMonitorStatus().then(function (res) {
      if (!res || !res.ok || !res.data) return;
      var st = res.data;
      var pill = document.getElementById('ov-mon-status-pill');
      var srcBadge = document.getElementById('ov-mon-source-badge');
      var ifaceEl = document.getElementById('ov-mon-iface');
      var durEl = document.getElementById('ov-mon-duration');
      var alEl = document.getElementById('ov-mon-alerts');

      if (pill) {
        var mState = st.state || st.monitoring || 'stopped';
        if (mState === 'running') {
          pill.textContent = 'Monitoring is active';
          pill.className = 'nids-status-pill nids-status-pill--monitoring';
        } else if (mState === 'error') {
          pill.textContent = 'Error';
          pill.className = 'nids-status-pill nids-status-pill--error';
        } else {
          pill.textContent = 'Idle';
          pill.className = 'nids-status-pill';
        }
      }
      if (srcBadge) {
        var det = st.detector_status || 'no_detector_loaded';
        srcBadge.textContent = det === 'loaded' ? 'ML + Rules' : 'Rule-based';
        srcBadge.className = det === 'loaded' ? 'nids-label-live' : 'nids-badge nids-badge-info';
      }
      if (ifaceEl) ifaceEl.textContent = (st.interface || 'None') + (st.interface_ip ? (' (' + st.interface_ip + ')') : '');
      if (durEl) durEl.textContent = (st.state === 'running') ? formatDuration(st.uptime_s) : '00:00:00';
      if (alEl) alEl.textContent = Number(st.alerts || 0).toLocaleString('en-US');
    });
  }

  loadOverview('24h');
  loadMonitorCard();

  window.addEventListener('nids:alerts-updated', function () {
    loadOverview(currentRange);
  });
  window.addEventListener('nids:monitor-updated', loadMonitorCard);
  window.addEventListener('pageshow', function (event) {
    if (event.persisted) {
      loadOverview(currentRange);
      loadMonitorCard();
    }
  });
});
