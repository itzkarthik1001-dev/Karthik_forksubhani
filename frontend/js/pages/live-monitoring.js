/**
 * Live Network Monitoring page logic (real backend only, zero mock/simulation).
 * Displays component-specific API errors, real detector status (no_detector_loaded),
 * and real capture scope (local_host_only | network_visible).
 */
document.addEventListener('DOMContentLoaded', function () {
  if (window.NidsAuth && !window.NidsAuth.requireAuth()) return;

  var isAdmin = !!(window.NidsAuth && window.NidsAuth.isAdmin());
  var el = window.NidsUI.el;

  var detectorBanner = document.getElementById('mon-detector-banner');
  var detectorBannerText = document.getElementById('mon-detector-banner-text');
  var alertBanner = document.getElementById('mon-alert-banner');
  var alertBannerText = document.getElementById('mon-alert-banner-text');
  var skeletonEl = document.getElementById('mon-loading-skeleton');
  var mainEl = document.getElementById('mon-main-content');

  var statusPill = document.getElementById('mon-status-pill');
  var statusIcon = document.getElementById('mon-status-icon');
  var statusText = document.getElementById('mon-status-text');
  var ifaceText = document.getElementById('mon-iface-text');
  var settingsLink = document.getElementById('mon-settings-link');
  var scopeBadge = document.getElementById('mon-scope-badge');
  var detectorBadge = document.getElementById('mon-detector-badge');

  var adminControls = document.getElementById('mon-admin-controls');
  var analystNote = document.getElementById('mon-analyst-note');
  var startBtn = document.getElementById('mon-start-btn');
  var stopBtn = document.getElementById('mon-stop-btn');
  var uptimeEl = document.getElementById('mon-uptime');
  var lastUpdateEl = document.getElementById('mon-last-update');
  var connDot = document.getElementById('mon-conn-dot');
  var connText = document.getElementById('mon-conn-text');
  var apiStatus = document.getElementById('mon-api-status');
  var liveStatus = document.getElementById('mon-live-status');
  var modelStatus = document.getElementById('mon-model-status');
  var alertSummary = document.getElementById('mon-alert-summary');
  var alertPanel = document.getElementById('mon-alert-panel');
  var alertPanelBody = document.getElementById('mon-alert-panel-body');
  var alertCollapseBtn = document.getElementById('mon-alert-collapse-btn');

  var pauseBtn = document.getElementById('mon-pause-btn');
  var filterIp = document.getElementById('flow-filter-ip');
  var filterProto = document.getElementById('flow-filter-proto');
  var flowsTbody = document.getElementById('mon-flows-tbody');
  var flowsEmpty = document.getElementById('mon-flows-empty');
  var flowsCountLabel = document.getElementById('mon-flows-count-label');

  var feedList = document.getElementById('mon-feed-list');
  var feedEmpty = document.getElementById('mon-feed-empty');

  if (adminControls) adminControls.classList.toggle('hidden', !isAdmin);
  if (analystNote) analystNote.classList.toggle('hidden', isAdmin);
  if (settingsLink) settingsLink.classList.toggle('hidden', !isAdmin);

  var currentStatus = null;
  var flowsBuffer = [];
  var alertsFeed = [];
  var tablePaused = false;
  var waitingAction = false;
  var streamHandle = null;
  var captureError = null;
  var apiError = null;
  var monitorStatusError = null;

  if (alertCollapseBtn) {
    alertCollapseBtn.addEventListener('click', function () {
      var collapsed = alertPanel ? alertPanel.classList.toggle('nids-alert-panel--collapsed') : false;
      var columns = alertPanel ? alertPanel.parentElement : null;
      if (columns) columns.classList.toggle('nids-mon-columns--alerts-collapsed', collapsed);
      alertCollapseBtn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
      alertCollapseBtn.textContent = collapsed ? 'Expand' : 'Collapse';
      alertCollapseBtn.title = collapsed ? 'Expand alerts' : 'Collapse alerts';
    });
  }

  function formatDuration(sec) {
    var s = Math.max(0, Math.floor(Number(sec || 0)));
    var h = String(Math.floor(s / 3600)).padStart(2, '0');
    var m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    var rem = String(s % 60).padStart(2, '0');
    return h + ':' + m + ':' + rem;
  }

  function formatTimeOnly(iso) {
    if (!iso) return '—';
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso).slice(11, 19) || '—';
    return String(d.getHours()).padStart(2, '0') + ':' +
      String(d.getMinutes()).padStart(2, '0') + ':' +
      String(d.getSeconds()).padStart(2, '0');
  }

  function priorityBadge(prio) {
    var p = prio || 'Low';
    var cls = 'nids-badge nids-badge-low';
    if (p === 'High') cls = 'nids-badge nids-badge-high';
    else if (p === 'Medium') cls = 'nids-badge nids-badge-medium';
    return el('span', { className: cls, text: p });
  }

  function setButtonLoading(btn, isLoading, label) {
    if (!btn) return;
    btn.textContent = '';
    if (isLoading) btn.appendChild(el('span', { className: 'nids-btn-spinner', 'aria-hidden': 'true' }));
    btn.appendChild(el('span', { text: label }));
  }

  function showErrorBanner(msg) {
    if (!alertBanner || !alertBannerText) return;
    if (msg) {
      var cleanMsg = String(msg).replace(/https?:\/\/[^\s)]+/gi, 'the backend API');
      alertBannerText.textContent = cleanMsg;
      alertBanner.classList.remove('hidden');
    } else {
      alertBanner.classList.add('hidden');
    }
  }

  function updateServiceBanner() {
    if (captureError) {
      showErrorBanner('Capture: ' + captureError);
    } else if (apiError) {
      showErrorBanner('Backend health check: ' + apiError);
    } else if (monitorStatusError) {
      showErrorBanner('Monitor status: ' + monitorStatusError);
    } else {
      showErrorBanner(null);
    }
  }

  function renderStatus(st) {
    if (!st) return;
    currentStatus = st;
    monitorStatusError = null;
    var state = st.state || st.monitoring || 'stopped';
    var detStatus = st.detector_status || 'no_detector_loaded';
    var isRunning = state === 'running' || state === 'no_detector_loaded' || state === 'starting';

    var pillLabel = 'Idle';
    var pillCls = 'nids-status-pill';
    var iconSym = '■';
    if (state === 'running') {
      pillLabel = 'Monitoring is active';
      pillCls = 'nids-status-pill nids-status-pill--monitoring';
      iconSym = '●';
    } else if (state === 'error') {
      pillLabel = 'Capture error';
      pillCls = 'nids-status-pill nids-status-pill--error';
      iconSym = '✕';
    } else if (state === 'stopped') {
      pillLabel = 'Idle';
    }

    if (statusPill) statusPill.className = pillCls;
    if (statusIcon) statusIcon.textContent = iconSym;
    if (statusText) statusText.textContent = pillLabel;

    if (ifaceText) {
      var ipPart = st.interface_ip ? (' – ' + st.interface_ip) : '';
      ifaceText.textContent = (st.interface || 'None') + ipPart;
    }

    if (scopeBadge) {
      scopeBadge.textContent = st.scope === 'network_visible' ? 'Visibility: Network SPAN' : 'Visibility: Local host';
      scopeBadge.className = st.scope === 'network_visible' ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-info';
    }

    if (detectorBadge) {
      detectorBadge.textContent = st.live_detection_mode === 'shadow_parallel'
        ? 'Live: rule + ML comparison'
        : (detStatus === 'loaded' ? 'Engine: ML + Rules' : 'Engine: Rule-based');
      detectorBadge.className = st.live_detection_mode === 'shadow_parallel'
        ? 'nids-badge nids-badge-info'
        : (detStatus === 'loaded' ? 'nids-badge nids-badge-low' : 'nids-badge nids-badge-info');
    }

    if (modelStatus) {
      var shadowModels = st.shadow_models || {};
      var names = ['random-forest', 'xgboost', 'lstm', 'transformer'];
      var availableCount = names.filter(function (id) {
        return shadowModels[id] && shadowModels[id].status === 'available';
      }).length;
      modelStatus.textContent = 'Models: ' + availableCount + '/4 available';
      modelStatus.className = availableCount > 0 ? 'nids-status-tag nids-status-tag--ok' : 'nids-status-tag nids-status-tag--warn';
    }

    if (detectorBanner) {
      var isShadowMode = st.live_detection_mode === 'shadow_parallel';
      detectorBanner.classList.toggle('hidden', !isShadowMode && detStatus === 'loaded');
      if (isShadowMode && detectorBannerText) {
        var shadowModels = st.shadow_models || {};
        var modelNames = [
          ['random-forest', 'Random Forest'],
          ['xgboost', 'XGBoost'],
          ['lstm', 'LSTM'],
          ['transformer', 'Transformer']
        ];
        var readiness = modelNames.map(function (entry) {
          var model = shadowModels[entry[0]];
          if (!model || model.status !== 'available') {
            return entry[1] + ': Unavailable' + (model && model.reason ? ' (' + model.reason + ')' : '');
          }
          return entry[1] + ': Available';
        });
        detectorBannerText.textContent = (st.live_model_warning || 'Live ML results are experimental.') +
          ' Readiness — ' + readiness.join('; ') +
          '. Each score is model-specific and scores are not averaged or compared. Monitoring is passive; traffic is not blocked.';
      }
    }

    if (state === 'error' && st.last_error) {
      captureError = st.last_error;
    } else {
      captureError = null;
    }
    updateServiceBanner();

    if (startBtn && !waitingAction) {
      startBtn.disabled = isRunning;
      setButtonLoading(startBtn, false, 'Start Monitoring');
    }
    if (stopBtn && !waitingAction) {
      stopBtn.disabled = !isRunning;
      setButtonLoading(stopBtn, false, 'Stop Monitoring');
    }

    if (uptimeEl) uptimeEl.textContent = isRunning ? formatDuration(st.uptime_s) : '00:00:00';
    if (lastUpdateEl) lastUpdateEl.textContent = st.last_heartbeat ? formatTimeOnly(st.last_heartbeat) : '—';

    var setNum = function (id, val) {
      var node = document.getElementById(id);
      if (node) node.textContent = Number(val || 0).toLocaleString('en-US');
    };
    setNum('kpi-mon-packets', st.packets);
    setNum('kpi-mon-flows', st.flows);
    setNum('kpi-mon-allowed', st.allowed_flows);
    setNum('kpi-mon-alerts', st.alerts);
  }

  function renderFlowsTable() {
    if (!flowsTbody) return;
    var q = (filterIp ? filterIp.value : '').trim().toLowerCase();
    var fPr = filterProto ? filterProto.value : 'all';

    var filtered = flowsBuffer.filter(function (f) {
      if (fPr !== 'all' && String(f.protocol || '').toUpperCase() !== fPr) return false;
      if (q) {
        var matchIp = String(f.src_ip || '').toLowerCase().includes(q) || String(f.dst_ip || '').toLowerCase().includes(q);
        if (!matchIp) return false;
      }
      return true;
    });

    flowsTbody.textContent = '';
    if (flowsCountLabel) flowsCountLabel.textContent = filtered.length + ' / 100 rows';
    if (flowsEmpty) flowsEmpty.classList.toggle('hidden', filtered.length > 0);

    filtered.forEach(function (f) {
      var results = f.detector_results || {};
      function detectorShort(result) {
        if (!result) return 'Unavailable';
        if (result.status !== 'available') return result.status === 'failed' ? 'Failed' : 'Unavailable';
        if (result.matched_rule) return 'Rule alert';
        if (result.experimental) {
          return 'Prediction: ' + (result.predicted_category || result.category || result.label || 'Unknown') +
            ' · Uncertain / experimental';
        }
        return result.decision || result.label || 'Unknown';
      }
      function detectorDetails(result) {
        if (!result) return 'No result was returned.';
        if (result.status !== 'available') {
          return (result.status === 'failed' ? 'Failed: ' : 'Unavailable: ') +
            (result.reason || 'No trained checkpoint or usable result.');
        }
        var lines = [];
        if (result.experimental) {
          lines.push('Predicted category: ' +
            (result.predicted_category || result.category || result.label || 'Unknown'));
          lines.push('Decision: ' + (result.decision || 'Uncertain / experimental'));
        } else {
          lines.push(result.decision || result.label || 'Result unavailable');
          if (result.category) lines.push('Category: ' + result.category);
        }
        if (result.score && result.score.value !== undefined && result.score.value !== null) {
          lines.push((result.score.name || 'Score') + ': ' + (Number(result.score.value) * 100).toFixed(1) + '%');
        }
        if (result.class_scores && typeof result.class_scores === 'object') {
          var scoreOrder = Array.isArray(result.class_order)
            ? result.class_order
            : Object.keys(result.class_scores);
          lines.push('Class scores: ' + scoreOrder.map(function (className) {
            return className + ' ' + (Number(result.class_scores[className]) * 100).toFixed(1) + '%';
          }).join(' · '));
        }
        if (result.source_feature_values) {
          lines.push('Live source features: ' + JSON.stringify(result.source_feature_values));
        }
        if (result.model_input_features) {
          lines.push('Values passed to model: ' + JSON.stringify(result.model_input_features));
        }
        if (result.matched_rule) {
          lines.push('Matched rule: ' + result.matched_rule.name + ' (' + result.matched_rule.id + ')');
          if (result.severity) lines.push('Severity: ' + result.severity);
          if (result.explanation) lines.push(result.explanation);
          if (result.counting_window) lines.push(result.counting_window);
        } else if (result.decision === 'Normal' && result.matched_rule === null) {
          lines.push('No rule matched.');
        }
        if (result.bundle) lines.push('Bundle: ' + result.bundle);
        if (result.score_explanation) lines.push(result.score_explanation);
        if (result.experimental) {
          lines.push(result.threshold_validated === false
            ? 'Uncertain / experimental: no live-validated decision threshold; this output is passive.'
            : 'Experimental live-candidate result');
        }
        return lines.join('\n');
      }
      function detectorCell(result) {
        var shortText = detectorShort(result);
        var detailsText = detectorDetails(result);
        var details = el('details', { className: 'nids-detector-details' });
        details.appendChild(el('summary', { text: shortText }));
        details.appendChild(el('div', { className: 'nids-detector-details-body', text: detailsText }));
        return details;
      }
      var consolidated = f.consolidated_result || {};
      var consolidatedDetails = [
        consolidated.reason || 'No consolidated explanation was returned.',
        'Available: ' + Number(consolidated.available_detector_count || 0) +
          ', unavailable: ' + Number(consolidated.unavailable_detector_count || 0) +
          ', failed: ' + Number(consolidated.failed_detector_count || 0),
      ];
      if (consolidated.passive_candidate_count) {
        consolidatedDetails.push(
          'Passive experimental candidates: ' + Number(consolidated.passive_candidate_count)
        );
      }
      if (consolidated.category) consolidatedDetails.push('Category: ' + consolidated.category);
      if (Array.isArray(consolidated.unavailable_detectors) && consolidated.unavailable_detectors.length) {
        consolidatedDetails.push('Unavailable detectors: ' + consolidated.unavailable_detectors.join(', '));
      }
      if (Array.isArray(consolidated.failed_detectors) && consolidated.failed_detectors.length) {
        consolidatedDetails.push('Failed detectors: ' + consolidated.failed_detectors.join(', '));
      }
      (consolidated.disagreements || []).forEach(function (item) {
        consolidatedDetails.push(item.summary);
      });
      if (consolidated.ml_score_policy_explanation) {
        consolidatedDetails.push(consolidated.ml_score_policy_explanation);
      }
      var consolidatedDetailsEl = el('details', { className: 'nids-detector-details' });
      consolidatedDetailsEl.appendChild(el('summary', { text: consolidated.decision || 'Detection unavailable' }));
      consolidatedDetailsEl.appendChild(el('div', {
        className: 'nids-detector-details-body',
        text: consolidatedDetails.join('\n'),
      }));
      flowsTbody.appendChild(el('tr', { className: 'nids-flow-row-quiet' }, [
        el('td', { className: 'nids-mono whitespace-nowrap', text: formatTimeOnly(f.time) }),
        el('td', { className: 'nids-mono whitespace-nowrap font-medium text-[#101828]', text: f.src_ip || '—' }),
        el('td', { className: 'nids-mono whitespace-nowrap text-[#101828]', text: f.dst_ip || '—' }),
        el('td', { className: 'whitespace-nowrap', text: String(f.protocol || 'TCP').toUpperCase() }),
        el('td', { className: 'nids-mono whitespace-nowrap', text: (f.src_port || 0) + ' → ' + (f.dst_port || 0) }),
        el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.packets || 0).toLocaleString('en-US') }),
        el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.bytes || 0).toLocaleString('en-US') }),
        el('td', { className: 'text-right nids-kpi-num whitespace-nowrap', text: Number(f.duration_s || 0).toFixed(2) + ' s' }),
        el('td', { className: 'nids-mono whitespace-nowrap', text: (f.service || '-') + ' / ' + (f.flag || '-') }),
        el('td', { className: 'nids-detector-cell' }, [detectorCell(results['rule-engine'])]),
        el('td', { className: 'nids-detector-cell' }, [detectorCell(results['random-forest'])]),
        el('td', { className: 'nids-detector-cell' }, [detectorCell(results.xgboost)]),
        el('td', { className: 'nids-detector-cell' }, [detectorCell(results.lstm)]),
        el('td', { className: 'nids-detector-cell' }, [detectorCell(results.transformer)]),
        el('td', { className: 'nids-detector-cell nids-consolidated-cell' }, [consolidatedDetailsEl]),
      ]));
    });
  }

  function renderAlertFeed() {
    if (!feedList) return;
    feedList.textContent = '';
    if (alertSummary) {
      var highCount = alertsFeed.filter(function (a) { return a.priority === 'High' || a.priority === 'Critical'; }).length;
      alertSummary.textContent = alertsFeed.length + ' alert' + (alertsFeed.length === 1 ? '' : 's') +
        (highCount ? ' · ' + highCount + ' high/critical' : ' · no high/critical') +
        ' · newest first';
    }
    if (feedEmpty) {
      feedEmpty.textContent = 'No alerts recorded.';
      feedEmpty.classList.toggle('hidden', alertsFeed.length > 0);
    }
    var groups = [];
    var groupByKey = {};
    alertsFeed.forEach(function (a) {
      var ruleKey = String(a.rule || a.subtype || a.attack_type || a.category || 'Unknown');
      var key = [
        ruleKey,
        String(a.priority || a.priority_label || 'Low'),
        String(a.attack_type || a.category || 'Unknown'),
        String(a.source_ip || ''),
        String(a.dest_ip || ''),
      ].join('|');
      if (!groupByKey[key]) {
        var group = { key: key, alerts: [] };
        groupByKey[key] = group;
        groups.push(group);
      }
      groupByKey[key].alerts.push(a);
    });

    groups.forEach(function (group) {
      var newest = group.alerts[0];
      var count = group.alerts.length;
      var card = el('details', { className: 'nids-feed-item nids-feed-item--compact' });
      card.appendChild(el('summary', { className: 'nids-feed-summary' }, [
        el('span', { className: 'nids-feed-summary-main', text:
          (count > 1 ? count + '× · ' : '') + formatTimeOnly(newest.timestamp) +
          ' · ' + (newest.priority || newest.priority_label || 'Low') +
          ' · ' + (newest.attack_type || newest.category || 'Unknown')
        }),
        el('span', { className: 'nids-feed-summary-route', text:
          (newest.source_ip || '—') + ' → ' + (newest.dest_ip || '—') +
          ' · ' + (newest.status || newest.review_status || 'Unreviewed')
        }),
      ]));

      var originals = el('div', { className: 'nids-feed-details' });
      group.alerts.forEach(function (a) {
        var detailLines = [
          'Alert ID: ' + (a.id || '—'),
          'Time: ' + (a.timestamp || a.first_seen || '—'),
          'Severity: ' + (a.priority || a.priority_label || 'Low'),
          'Category: ' + (a.attack_type || a.category || 'Unknown'),
          'Source: ' + (a.source_ip || '—') + (a.src_port ? ':' + a.src_port : ''),
          'Destination: ' + (a.dest_ip || '—') + (a.dst_port ? ':' + a.dst_port : ''),
          'Protocol: ' + (a.protocol || 'TCP'),
          'Review status: ' + (a.status || a.review_status || 'Unreviewed'),
          'Rule: ' + (a.rule || a.subtype || '—'),
          'Confidence: ' + (Number(a.confidence || 0) * 100).toFixed(1) + '%',
          'Evidence: ' + (a.evidence || 'No evidence summary was provided.'),
        ];
        if (a.recommended_steps) {
          detailLines.push('Recommended steps: ' +
            (Array.isArray(a.recommended_steps) ? a.recommended_steps.join('; ') : String(a.recommended_steps)));
        }
        originals.appendChild(el('div', {
          className: 'nids-feed-original',
          text: detailLines.join('\n'),
        }));
        if (a.id) {
          originals.appendChild(el('a', {
            className: 'nids-feed-details-link',
            href: 'alert-detail.html?id=' + encodeURIComponent(a.id),
            text: 'Open alert ' + a.id,
          }));
        }
      });
      card.appendChild(originals);
      feedList.appendChild(card);
    });
  }

  function handleFlows(batch, replaceAll) {
    if (!Array.isArray(batch)) return;
    if (replaceAll) {
      flowsBuffer = batch.slice(0, 100);
    } else {
      batch.slice().reverse().forEach(function (f) {
        if (!flowsBuffer.some(function (x) { return x.id === f.id; })) flowsBuffer.unshift(f);
      });
      if (flowsBuffer.length > 100) flowsBuffer.length = 100;
    }
    if (!tablePaused) renderFlowsTable();
  }

  if (startBtn) {
    startBtn.addEventListener('click', function () {
      if (!isAdmin || !currentStatus) return;
      var ifaceLabel = (currentStatus.interface || 'Selected interface') + (currentStatus.interface_ip ? (' (' + currentStatus.interface_ip + ')') : '');
      window.NidsUI.openModal({
        title: 'Start Live Monitoring',
        body: 'Capture real packet headers on ' + ifaceLabel + '?',
        confirmLabel: 'Start Monitoring',
        onConfirm: function () {
          waitingAction = true;
          startBtn.disabled = true;
          setButtonLoading(startBtn, true, 'Starting...');
          window.NidsApi.startMonitoring({ interface: currentStatus.interface }).then(function (res) {
            waitingAction = false;
            if (!res || !res.ok) {
              captureError = (res && res.error) || 'Could not start monitoring.';
              updateServiceBanner();
              window.NidsUI.showToast(captureError, 'error');
              renderStatus(currentStatus);
              return;
            }
            flowsBuffer = [];
            renderFlowsTable();
            renderStatus(res.data);
            window.NidsUI.showToast('Monitoring started on ' + res.data.interface, 'success');
          });
        },
      });
    });
  }

  if (stopBtn) {
    stopBtn.addEventListener('click', function () {
      if (!isAdmin) return;
      waitingAction = true;
      stopBtn.disabled = true;
      setButtonLoading(stopBtn, true, 'Stopping...');
      window.NidsApi.stopMonitoring().then(function (res) {
        waitingAction = false;
        if (!res || !res.ok) {
          captureError = (res && res.error) || 'Could not stop monitoring.';
          updateServiceBanner();
          renderStatus(currentStatus);
          return;
        }
        renderStatus(res.data);
        window.NidsUI.showToast('Monitoring stopped.', 'info');
      });
    });
  }

  if (pauseBtn) {
    pauseBtn.addEventListener('click', function () {
      tablePaused = !tablePaused;
      pauseBtn.textContent = tablePaused ? 'Resume table' : 'Pause table';
      if (!tablePaused) renderFlowsTable();
    });
  }
  if (filterIp) filterIp.addEventListener('input', renderFlowsTable);
  if (filterProto) filterProto.addEventListener('change', renderFlowsTable);

  Promise.all([
    window.NidsApi.getHealth(),
    window.NidsApi.getMonitorStatus(),
    window.NidsApi.getMonitorFlows({ limit: 100 }),
    window.NidsApi.getAlerts({ page: 1, perPage: 20 }),
  ]).then(function (results) {
    if (skeletonEl) skeletonEl.classList.add('hidden');
    if (mainEl) mainEl.classList.remove('hidden');

    var healthRes = results[0];
    var stRes = results[1];
    var flRes = results[2];
    var alRes = results[3];

    if (!healthRes || !healthRes.ok) {
      apiError = (healthRes && healthRes.error) || 'API did not respond.';
      if (connDot) connDot.className = 'w-2 h-2 rounded-full bg-[#B42318]';
      if (apiStatus) {
        apiStatus.textContent = 'API: Failed';
        apiStatus.className = 'nids-status-tag nids-status-tag--warn';
      }
    } else {
      apiError = null;
      if (apiStatus) {
        apiStatus.textContent = 'API: Healthy';
        apiStatus.className = 'nids-status-tag nids-status-tag--ok';
      }
    }

    if (stRes && stRes.ok && stRes.data) {
      renderStatus(stRes.data);
    } else if (stRes && !stRes.ok) {
      var statusError = stRes.error || 'Request failed.';
      if (!/\bHTTP\s+401\b/i.test(statusError)) {
        monitorStatusError = /\bHTTP\s+403\b/i.test(statusError)
          ? 'Access denied (HTTP 403).'
          : statusError;
      }
    }

    if (flRes && flRes.ok && Array.isArray(flRes.data)) {
      handleFlows(flRes.data, true);
    } else {
      renderFlowsTable();
    }

    if (alRes && alRes.ok && alRes.data) {
      alertsFeed = Array.isArray(alRes.data.alerts) ? alRes.data.alerts : [];
    }
    renderAlertFeed();
    updateServiceBanner();

    streamHandle = window.NidsApi.openMonitorStream({
      onConnectionChange: function (mode) {
        if (!connText || !connDot) return;
        connText.textContent = mode === 'polling'
          ? 'Live updates: Polling every 2 s'
          : 'Live updates: Connected';
        connDot.className = mode === 'polling' ? 'w-2 h-2 rounded-full bg-[#B54708]' : 'w-2 h-2 rounded-full bg-[#027A48]';
        if (liveStatus) liveStatus.className = mode === 'polling'
          ? 'nids-status-tag nids-status-tag--warn'
          : 'nids-status-tag nids-status-tag--ok';
        updateServiceBanner();
      },
      onStatus: function (st) { renderStatus(st); },
      onFlows: function (batch, replaceAll) { handleFlows(batch, replaceAll); },
      onAlert: function (al) {
        if (!al || !al.id) return;
        alertsFeed.unshift(al);
        if (alertsFeed.length > 25) alertsFeed.length = 25;
        renderAlertFeed();
      },
      onError: function (errMsg) {
        monitorStatusError = /\bHTTP\s+401\b/i.test(errMsg || '')
          ? null
          : /\bHTTP\s+403\b/i.test(errMsg || '')
            ? 'Access denied (HTTP 403).'
            : (errMsg || 'Polling status request failed.');
        updateServiceBanner();
      },
    });
  });

  function cleanup() {
    if (streamHandle && typeof streamHandle.close === 'function') {
      streamHandle.close();
      streamHandle = null;
    }
  }
  window.addEventListener('beforeunload', cleanup);
  window.addEventListener('pagehide', cleanup);
});
