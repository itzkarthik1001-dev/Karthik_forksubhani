/**
 * Platform Capabilities Interactive Visual Storyboard (js/pages/capabilities.js)
 * Powers the 8-stage animated NIDS capability walkthrough, live telemetry waveform canvas,
 * interactive SHAP triage feedback, and Severity-Weighted Priority Calculator.
 */
document.addEventListener('DOMContentLoaded', function () {
  var STEPS = [
    {
      code: 'CAPABILITY 01 // NETWORK MONITORING',
      title: 'Continuous Flow & Optical Replay Ingestion',
      status: 'Simulated Replay',
      statusCls: 'pub-status-mock',
      desc: 'Monitors campus perimeter routes or replays NSL-KDD Test+ traffic frames at configurable speeds without stalling production forwarding.',
      metric: '248.6 kpps // Passive TAP Bus',
      threat: false,
      mlIdx: 0
    },
    {
      code: 'CAPABILITY 02 // TRAFFIC ANALYSIS',
      title: '64-Byte Header Truncation & 41-Feature Windows',
      status: 'Vector Pipeline',
      statusCls: 'pub-status-live',
      desc: 'Aggregates 2-second sliding windows to extract protocol, service, flag, byte counts, and host error statistics.',
      metric: '41 NSL-KDD Statistical Features',
      threat: false,
      mlIdx: 1
    },
    {
      code: 'CAPABILITY 03 // CSV DATASET ANALYSIS',
      title: 'Batch 41-Column CSV Validation (<= 20 MB)',
      status: 'UI Validator Active',
      statusCls: 'pub-status-live',
      desc: 'Validates uploaded NSL-KDD CSV files for schema completeness and prepares per-record predictions across binary or 5-class modes.',
      metric: 'Schema Checked · 5 Sample Batches',
      threat: false,
      mlIdx: 1
    },
    {
      code: 'CAPABILITY 04 // ATTACK CLASSIFICATION',
      title: 'Multi-Class & Binary Threat Categorization',
      status: 'Mock Benchmarks',
      statusCls: 'pub-status-mock',
      desc: 'Separates Normal traffic from DoS, Probe, R2L, and U2R intrusion vectors using Random Forest, XGBoost, LSTM, or Transformer models.',
      metric: '5 Traffic Classes // Calibrated',
      threat: true,
      mlIdx: 2
    },
    {
      code: 'CAPABILITY 05 // ALERT GENERATION',
      title: 'Severity-Weighted Priority Queue Routing',
      status: 'Active Formula',
      statusCls: 'pub-status-live',
      desc: 'Computes priority = severity_weight * confidence to surface critical incidents immediately and update unified unreviewed counts.',
      metric: 'Score >= 1.80 -> High Priority',
      threat: true,
      mlIdx: 2
    },
    {
      code: 'CAPABILITY 06 // EXPLAINABLE AI',
      title: 'TreeSHAP & DeepLIFT Per-Alert Attribution',
      status: 'XAI Drivers Visible',
      statusCls: 'pub-status-mock',
      desc: 'Quantifies positive and negative feature contributions (e.g. syn_ack_ratio, serror_rate) so analysts verify why a flow triggered.',
      metric: 'Top Feature Drivers Highlighted',
      threat: true,
      mlIdx: 3
    },
    {
      code: 'CAPABILITY 07 // ANALYST REVIEW',
      title: 'Human-in-the-Loop Triage & Audit Trail',
      status: 'Interactive',
      statusCls: 'pub-status-live',
      desc: 'Operators confirm true attacks or mark false positives with full audit logging; administrators can quarantine or revoke containment rules.',
      metric: 'Audit Logged · Role Guarded',
      threat: false,
      mlIdx: 3
    },
    {
      code: 'CAPABILITY 08 // DASHBOARD INSIGHTS',
      title: 'Single-Source Live Console Synchronization',
      status: 'Synced Counts',
      statusCls: 'pub-status-live',
      desc: 'Sidebar alert badge, header notification bell, and Overview KPI cards refresh immediately from getAlertSummary() on every review.',
      metric: '0 Reloads Required',
      threat: false,
      mlIdx: 0
    }
  ];

  var SCENARIOS = {
    dos: {
      cls: 'DoS',
      conf: '97.2%',
      verdict: 'DoS // PRIORITY 2.43',
      verdictBg: 'rgba(220, 38, 38, 0.25)',
      verdictFg: '#fca5a5',
      spikeFreq: 0.92,
      vectors: [
        { k: 'PROTOCOL', v: 'TCP / http' },
        { k: 'FLAG / SERROR', v: 'S0 / 1.00' },
        { k: 'SRC_BYTES', v: '1,032 B' },
        { k: 'DST_HOST_SRV', v: '255' }
      ],
      shap: [
        { name: 'syn_ack_ratio (0.98)', val: '+0.44', pct: 92, color: '#ef4444' },
        { name: 'dst_host_srv_count (255)', val: '+0.31', pct: 74, color: '#ef4444' },
        { name: 'serror_rate (1.00)', val: '+0.18', pct: 52, color: '#f59e0b' }
      ]
    },
    probe: {
      cls: 'Probe',
      conf: '95.4%',
      verdict: 'PROBE // PRIORITY 1.34',
      verdictBg: 'rgba(217, 119, 6, 0.28)',
      verdictFg: '#fcd34d',
      spikeFreq: 0.65,
      vectors: [
        { k: 'PROTOCOL', v: 'ICMP / eco_i' },
        { k: 'DURATION', v: '0.001 s' },
        { k: 'DST_HOST_CNT', v: '255' },
        { k: 'SAME_SRV_RATE', v: '0.08' }
      ],
      shap: [
        { name: 'dst_host_count (255)', val: '+0.39', pct: 86, color: '#f59e0b' },
        { name: 'dst_host_srv_count (1)', val: '+0.27', pct: 66, color: '#38bdf8' },
        { name: 'duration (0.001s)', val: '+0.16', pct: 44, color: '#38bdf8' }
      ]
    },
    r2l: {
      cls: 'R2L',
      conf: '91.8%',
      verdict: 'R2L // PRIORITY 2.02',
      verdictBg: 'rgba(220, 38, 38, 0.25)',
      verdictFg: '#fca5a5',
      spikeFreq: 0.78,
      vectors: [
        { k: 'SERVICE', v: 'telnet / ssh' },
        { k: 'FAILED_LOGINS', v: '4 retries' },
        { k: 'LOGGED_IN', v: '0 (False)' },
        { k: 'HOT_INDICATORS', v: '2' }
      ],
      shap: [
        { name: 'num_failed_logins (4)', val: '+0.36', pct: 84, color: '#ef4444' },
        { name: 'logged_in (0)', val: '+0.29', pct: 70, color: '#ef4444' },
        { name: 'src_bytes (412B)', val: '+0.14', pct: 42, color: '#38bdf8' }
      ]
    },
    csv: {
      cls: 'Batch (5 rows)',
      conf: '96.0% avg',
      verdict: 'CSV VALID // 41 COLS',
      verdictBg: 'rgba(5, 150, 105, 0.28)',
      verdictFg: '#6ee7b7',
      spikeFreq: 0.42,
      vectors: [
        { k: 'FILE_FORMAT', v: '.csv (UTF-8)' },
        { k: 'COLUMNS', v: '41 Validated' },
        { k: 'NORMAL / DOS', v: '1 / 1 rows' },
        { k: 'PROBE/R2L/U2R', v: '1 / 1 / 1' }
      ],
      shap: [
        { name: 'schema_columns_41', val: 'PASS', pct: 100, color: '#10b981' },
        { name: 'file_size_under_20mb', val: 'PASS', pct: 95, color: '#10b981' },
        { name: 'xai_explanations', val: 'READY', pct: 88, color: '#38bdf8' }
      ]
    }
  };

  var curStep = 0;
  var curScen = 'dos';
  var queueCount = 142;
  var autoTimer = null;

  var stepBtns = Array.prototype.slice.call(document.querySelectorAll('[data-cap-step]'));
  var scenBtns = Array.prototype.slice.call(document.querySelectorAll('[data-cap-scen]'));

  function renderStoryboard() {
    var st = STEPS[curStep];
    var sc = SCENARIOS[curScen];

    stepBtns.forEach(function (b, idx) {
      b.classList.toggle('is-active', idx === curStep);
    });
    scenBtns.forEach(function (b) {
      b.classList.toggle('is-active', b.dataset.capScen === curScen);
    });

    document.getElementById('cap-step-code').textContent = st.code;
    document.getElementById('cap-step-title').textContent = st.title;
    document.getElementById('cap-step-desc').textContent = st.desc;
    document.getElementById('cap-canvas-metric').textContent = st.metric;
    var badge = document.getElementById('cap-step-status');
    badge.textContent = st.status;
    badge.className = 'pub-status-badge ' + st.statusCls;

    var strip = document.getElementById('cap-vector-strip');
    if (strip) {
      strip.textContent = '';
      sc.vectors.forEach(function (item) {
        var box = document.createElement('div');
        box.className = 'bg-white border border-[#e2e8f0] rounded-[6px] p-2.5';
        var k = document.createElement('div');
        k.className = 'font-mono text-[10px] text-[#64748b]';
        k.textContent = item.k;
        var v = document.createElement('div');
        v.className = 'font-mono text-[12.5px] font-semibold text-[#0f2540] mt-0.5 truncate';
        v.textContent = item.v;
        box.appendChild(k);
        box.appendChild(v);
        strip.appendChild(box);
      });
    }

    var vBadge = document.getElementById('cap-verdict-badge');
    vBadge.textContent = sc.verdict;
    vBadge.className = 'px-2.5 py-0.5 rounded-full font-mono text-[11px] font-semibold';
    vBadge.style.backgroundColor = sc.verdictBg;
    vBadge.style.color = sc.verdictFg;
    document.getElementById('cap-out-class').textContent = sc.cls;
    document.getElementById('cap-out-conf').textContent = sc.conf;
    document.getElementById('cap-out-queue').textContent = queueCount + ' Unrev.';

    var shapWrap = document.getElementById('cap-shap-bars');
    if (shapWrap) {
      shapWrap.textContent = '';
      sc.shap.forEach(function (bar) {
        var row = document.createElement('div');
        var head = document.createElement('div');
        head.className = 'flex justify-between font-mono text-[11.5px] text-[#e2e8f0] mb-1';
        var l = document.createElement('span'); l.textContent = bar.name;
        var r = document.createElement('span'); r.textContent = bar.val;
        head.appendChild(l); head.appendChild(r);

        var track = document.createElement('div');
        track.style.height = '8px';
        track.style.backgroundColor = '#17335a';
        track.style.borderRadius = '9999px';
        track.style.overflow = 'hidden';
        var fill = document.createElement('div');
        fill.style.height = '100%';
        fill.style.borderRadius = '9999px';
        fill.style.transition = 'width 0.4s ease';
        fill.style.width = bar.pct + '%';
        fill.style.backgroundColor = bar.color;
        track.appendChild(fill);

        row.appendChild(head);
        row.appendChild(track);
        shapWrap.appendChild(row);
      });
    }

    if (window.NidsSpatialBackdrop) {
      window.NidsSpatialBackdrop.setThreatMode(st.threat);
      window.NidsSpatialBackdrop.setMlStage(st.mlIdx);
    }
  }

  stepBtns.forEach(function (b) {
    b.addEventListener('click', function () {
      curStep = Number(b.dataset.capStep) || 0;
      renderStoryboard();
    });
  });

  scenBtns.forEach(function (b) {
    b.addEventListener('click', function () {
      curScen = b.dataset.capScen || 'dos';
      document.getElementById('cap-review-status').textContent = 'Unreviewed';
      renderStoryboard();
    });
  });

  var confirmBtn = document.getElementById('cap-btn-confirm');
  var fpBtn = document.getElementById('cap-btn-fp');
  function handleDemoReview(label) {
    var stEl = document.getElementById('cap-review-status');
    if (stEl) stEl.textContent = label;
    queueCount = Math.max(0, queueCount - 1);
    document.getElementById('cap-out-queue').textContent = queueCount + ' Unrev.';
    curStep = 7;
    renderStoryboard();
  }
  if (confirmBtn) confirmBtn.addEventListener('click', function () { handleDemoReview('Confirmed Attack'); });
  if (fpBtn) fpBtn.addEventListener('click', function () { handleDemoReview('False Positive'); });

  var playBtn = document.getElementById('cap-autoplay-btn');
  if (playBtn) {
    playBtn.addEventListener('click', function () {
      if (autoTimer) {
        window.clearInterval(autoTimer);
        autoTimer = null;
        playBtn.querySelector('span').textContent = 'Play 8-Stage Walkthrough';
        return;
      }
      playBtn.querySelector('span').textContent = 'Pause Walkthrough';
      autoTimer = window.setInterval(function () {
        curStep = (curStep + 1) % STEPS.length;
        renderStoryboard();
      }, 2200);
    });
  }

  // Animated High-DPI Telemetry Waveform Canvas
  var canvas = document.getElementById('cap-telemetry-canvas');
  var ctx = canvas ? canvas.getContext('2d') : null;
  var wavePhase = 0;
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function drawTelemetry() {
    if (!ctx) return;
    window.requestAnimationFrame(drawTelemetry);
    if (!reduce) wavePhase += 0.045;

    var w = canvas.width;
    var h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    // Grid lines
    ctx.strokeStyle = '#eef2f6';
    ctx.lineWidth = 1;
    for (var y = 30; y < h; y += 35) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }

    // Normal baseline flow curve (Blue)
    ctx.beginPath();
    for (var x = 0; x <= w; x += 8) {
      var ny = h * 0.62 + Math.sin(x * 0.025 + wavePhase) * 14 + Math.cos(x * 0.012) * 7;
      if (x === 0) ctx.moveTo(x, ny); else ctx.lineTo(x, ny);
    }
    ctx.strokeStyle = '#1d4ed8';
    ctx.lineWidth = 2.2;
    ctx.stroke();

    // Intrusion burst curve (Amber / Crimson depending on scenario & stage)
    var amp = (SCENARIOS[curScen].spikeFreq || 0.6) * (STEPS[curStep].threat ? 42 : 22);
    ctx.beginPath();
    for (var x2 = 0; x2 <= w; x2 += 8) {
      var spike = Math.max(0, Math.sin(x2 * 0.045 - wavePhase * 1.6)) * amp;
      var ay = h * 0.80 - spike;
      if (x2 === 0) ctx.moveTo(x2, ay); else ctx.lineTo(x2, ay);
    }
    ctx.strokeStyle = STEPS[curStep].threat ? '#dc2626' : '#38bdf8';
    ctx.lineWidth = 2.4;
    ctx.stroke();
  }
  if (ctx) window.requestAnimationFrame(drawTelemetry);

  // Priority formula sandbox: priority = severity_weight * confidence
  var classSel = document.getElementById('calc-class');
  var confRange = document.getElementById('calc-conf');
  var confLabel = document.getElementById('calc-conf-val');
  var weightOut = document.getElementById('calc-weight-out');
  var confOut = document.getElementById('calc-conf-out');
  var scoreOut = document.getElementById('calc-score-out');
  var badgeOut = document.getElementById('calc-badge');
  var routingOut = document.getElementById('calc-routing');

  function updateCalculator() {
    if (!classSel || !confRange) return;
    var parts = String(classSel.value || '2.5|DoS').split('|');
    var weight = parseFloat(parts[0]) || 1.0;
    var cat = parts[1] || 'DoS';
    var confPct = parseInt(confRange.value, 10) || 90;
    var conf = confPct / 100;
    var score = weight * conf;

    if (confLabel) confLabel.textContent = confPct + '%';
    if (weightOut) weightOut.textContent = weight.toFixed(2);
    if (confOut) confOut.textContent = conf.toFixed(2);
    if (scoreOut) scoreOut.textContent = score.toFixed(2);

    if (badgeOut && routingOut) {
      if (score >= 1.8) {
        badgeOut.className = 'nids-badge nids-badge-high';
        badgeOut.textContent = 'High Priority';
        routingOut.textContent = cat + ' prioritized at top of Analyst Alerts queue.';
      } else if (score >= 0.85) {
        badgeOut.className = 'nids-badge nids-badge-medium';
        badgeOut.textContent = 'Medium Priority';
        routingOut.textContent = cat + ' queued as Medium priority with SHAP attribution.';
      } else {
        badgeOut.className = 'nids-badge nids-badge-low';
        badgeOut.textContent = 'Low Priority';
        routingOut.textContent = cat + ' logged without urgent escalation.';
      }
    }
  }

  if (classSel) classSel.addEventListener('change', updateCalculator);
  if (confRange) confRange.addEventListener('input', updateCalculator);

  updateCalculator();
  renderStoryboard();
});
