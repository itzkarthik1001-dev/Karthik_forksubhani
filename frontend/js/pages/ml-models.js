/**
 * Detection & ML Models page interactions (js/pages/ml-models.js)
 * Powers the 6-stage animated ML pipeline, visual benchmark charts,
 * 5x5 confusion matrix from ../js/mock/models.json, and interactive SHAP importance explorer.
 */
document.addEventListener('DOMContentLoaded', function () {
  var PIPELINE = [
    {
      badge: 'STAGE 01 // BENCHMARK DATASET',
      title: 'NSL-KDD Dataset (41 Connection Features, 5 Classes)',
      desc: 'Standard intrusion benchmark improving upon KDD\'99 by removing redundant duplicates, spanning Normal flows and 4 attack families: DoS, Probe, R2L, and U2R.',
      stats: [{ k: 'FEATURES', v: '41 Fields' }, { k: 'CLASSES', v: '5 Families' }],
      mlIdx: 0
    },
    {
      badge: 'STAGE 02 // DATA PREPROCESSING',
      title: 'Categorical Encoding, Cleaning & Feature Scaling',
      desc: 'Encodes nominal fields (protocol_type, service, flag) and standardizes skewed byte-count and duration distributions before model ingestion.',
      stats: [{ k: 'NOMINAL FIELDS', v: '3 Encoded' }, { k: 'MISSING POLICY', v: 'Validated' }],
      mlIdx: 0
    },
    {
      badge: 'STAGE 03 // FEATURE SELECTION',
      title: 'High-Signal Connection & Host-Window Vectors',
      desc: 'Preserves high-discriminative indicators such as serror_rate, dst_host_srv_count, src_bytes, syn_ack_ratio, and failed_logins.',
      stats: [{ k: 'WINDOW', v: '2-Sec Flow' }, { k: 'NOISE DROP', v: 'Low-Var Filter' }],
      mlIdx: 1
    },
    {
      badge: 'STAGE 04 // TRAINING & INFERENCE',
      title: 'Random Forest & XGBoost (+ Experimental LSTM / Transformer)',
      desc: 'Evaluates fast tabular tree ensembles suited for standard laptop CPU hardware alongside optional deep-learning architectures for comparative study.',
      stats: [{ k: 'PRIMARY', v: 'RF + XGBoost' }, { k: 'EXPERIMENTAL', v: 'LSTM / Transf.' }],
      mlIdx: 2
    },
    {
      badge: 'STAGE 05 // MODEL EVALUATION',
      title: 'Precision, Recall, Macro F1 & Confusion Matrix Validation',
      desc: 'Tracks both per-class and macro-averaged F1 scores alongside False Positive Rate (FPR) to catch rare R2L/U2R attacks without alert fatigue.',
      stats: [{ k: 'TASKS', v: 'Binary + 5-Cls' }, { k: 'METRIC FOCUS', v: 'Macro F1 / FPR' }],
      mlIdx: 2
    },
    {
      badge: 'STAGE 06 // EXPLAINABILITY & CLASSIFICATION',
      title: 'TreeSHAP / DeepLIFT Drivers + Priority Classification',
      desc: 'Maps predicted probabilities into actionable severity tiers and attaches signed feature contributions so SOC analysts understand every alert.',
      stats: [{ k: 'TREE XAI', v: 'TreeSHAP' }, { k: 'DL XAI', v: 'DeepLIFT' }],
      mlIdx: 3
    }
  ];

  var SHAP_PROFILES = {
    dos: [
      { feat: 'syn_ack_ratio (Half-open SYN bursts)', val: '+0.44', pct: 94, col: '#dc2626' },
      { feat: 'serror_rate (SYN connection errors)', val: '+0.33', pct: 76, col: '#dc2626' },
      { feat: 'count (Connections to same host)', val: '+0.26', pct: 62, col: '#1d4ed8' },
      { feat: 'dst_host_srv_count (Same service rate)', val: '+0.19', pct: 46, col: '#38bdf8' }
    ],
    probe: [
      { feat: 'dst_host_srv_count (Sequential port sweep)', val: '+0.39', pct: 90, col: '#d97706' },
      { feat: 'dst_host_diff_srv_rate (Service spread)', val: '+0.31', pct: 74, col: '#1d4ed8' },
      { feat: 'duration (Sub-millisecond probe)', val: '+0.22', pct: 54, col: '#38bdf8' },
      { feat: 'rerror_rate (REJ port flags)', val: '+0.16', pct: 40, col: '#d97706' }
    ],
    r2l: [
      { feat: 'num_failed_logins (Auth retry spikes)', val: '+0.38', pct: 88, col: '#dc2626' },
      { feat: 'logged_in (Unauthenticated attempts)', val: '+0.28', pct: 68, col: '#1d4ed8' },
      { feat: 'hot (Sensitive directory hits)', val: '+0.21', pct: 52, col: '#d97706' },
      { feat: 'src_bytes (Small credential payload)', val: '+0.14', pct: 36, col: '#38bdf8' }
    ],
    u2r: [
      { feat: 'root_shell (Privilege escalation flag)', val: '+0.46', pct: 96, col: '#dc2626' },
      { feat: 'num_root (Root access attempts)', val: '+0.34', pct: 78, col: '#dc2626' },
      { feat: 'num_file_creations (Payload drop)', val: '+0.23', pct: 56, col: '#d97706' },
      { feat: 'su_attempted (Switch-user command)', val: '+0.18', pct: 44, col: '#1d4ed8' }
    ]
  };

  var pipeBtns = Array.prototype.slice.call(document.querySelectorAll('[data-ml-pipe]'));
  var pipeIdx = 0;
  var playTimer = null;

  function renderPipeStage(idx) {
    pipeIdx = idx;
    var st = PIPELINE[idx];
    if (!st) return;

    pipeBtns.forEach(function (b, i) { b.classList.toggle('is-active', i === idx); });
    document.getElementById('ml-pipe-badge').textContent = st.badge;
    document.getElementById('ml-pipe-title').textContent = st.title;
    document.getElementById('ml-pipe-desc').textContent = st.desc;

    var statsWrap = document.getElementById('ml-pipe-stats');
    if (statsWrap) {
      statsWrap.textContent = '';
      st.stats.forEach(function (item) {
        var box = document.createElement('div');
        box.className = 'bg-white border border-[#e2e8f0] rounded-[6px] p-3 text-center';
        var k = document.createElement('div');
        k.className = 'font-mono text-[10.5px] text-[#64748b]';
        k.textContent = item.k;
        var v = document.createElement('div');
        v.className = 'font-mono text-[14px] font-bold text-[#0f2540] mt-0.5';
        v.textContent = item.v;
        box.appendChild(k); box.appendChild(v);
        statsWrap.appendChild(box);
      });
    }

    if (window.NidsSpatialBackdrop) {
      window.NidsSpatialBackdrop.setMlStage(st.mlIdx);
    }
  }

  pipeBtns.forEach(function (b) {
    b.addEventListener('click', function () {
      renderPipeStage(Number(b.dataset.mlPipe) || 0);
    });
  });

  var playBtn = document.getElementById('ml-play-btn');
  if (playBtn) {
    playBtn.addEventListener('click', function () {
      if (playTimer) {
        window.clearInterval(playTimer);
        playTimer = null;
        playBtn.querySelector('span').textContent = 'Animate 6-Stage ML Pipeline';
        return;
      }
      playBtn.querySelector('span').textContent = 'Pause ML Pipeline';
      playTimer = window.setInterval(function () {
        pipeIdx = (pipeIdx + 1) % PIPELINE.length;
        renderPipeStage(pipeIdx);
      }, 2100);
    });
  }
  renderPipeStage(0);

  // SHAP Importance Explorer
  var shapBtns = Array.prototype.slice.call(document.querySelectorAll('[data-shap-class]'));
  var shapContainer = document.getElementById('pub-shap-importance');

  function renderShapClass(clsKey) {
    shapBtns.forEach(function (b) { b.classList.toggle('is-active', b.dataset.shapClass === clsKey); });
    if (!shapContainer) return;
    shapContainer.textContent = '';

    (SHAP_PROFILES[clsKey] || []).forEach(function (item) {
      var wrap = document.createElement('div');
      var head = document.createElement('div');
      head.className = 'flex justify-between font-mono text-[11.5px] text-[#0f2540] mb-1';
      var l = document.createElement('span'); l.textContent = item.feat;
      var r = document.createElement('span'); r.className = 'font-semibold'; r.textContent = item.val + ' SHAP';
      head.appendChild(l); head.appendChild(r);

      var track = document.createElement('div');
      track.className = 'pub-bar-track';
      var fill = document.createElement('div');
      fill.style.height = '100%';
      fill.style.borderRadius = '9999px';
      fill.style.transition = 'width 0.4s ease';
      fill.style.width = item.pct + '%';
      fill.style.backgroundColor = item.col;
      track.appendChild(fill);

      wrap.appendChild(head);
      wrap.appendChild(track);
      shapContainer.appendChild(wrap);
    });
  }

  shapBtns.forEach(function (b) {
    b.addEventListener('click', function () { renderShapClass(b.dataset.shapClass || 'dos'); });
  });
  renderShapClass('dos');

  // Models Metrics Table, Visual Comparison Chart & Confusion Matrix from models.json
  var tbody = document.getElementById('pub-models-tbody');
  var chartWrap = document.getElementById('pub-models-chart');
  var cmWrap = document.getElementById('pub-cm-grid');
  var scopeBtns = Array.prototype.slice.call(document.querySelectorAll('[data-model-scope]'));
  var currentScope = 'multiclass';
  var cachedDoc = null;

  var EXPLAINER_MAP = {
    rf: 'TreeSHAP (Primary)',
    xgboost: 'TreeSHAP (Primary)',
    lstm: 'DeepLIFT (Future Exp.)',
    transformer: 'DeepLIFT (Future Exp.)',
    ensemble: 'TreeSHAP + DeepLIFT'
  };

  function renderModelsChart() {
    if (!chartWrap || !cachedDoc || !Array.isArray(cachedDoc.models)) return;
    chartWrap.textContent = '';

    cachedDoc.models.forEach(function (m) {
      var stats = (currentScope === 'binary' ? m.binary : m.multiclass) || {};
      var acc = Number(stats.accuracy || 0);
      var f1 = Number(stats.f1 || 0);

      var card = document.createElement('div');
      card.className = 'bg-[#f8fafc] border border-[#e2e8f0] rounded-[8px] p-3.5 space-y-2';

      var head = document.createElement('div');
      head.className = 'font-semibold text-[13px] text-[#0f2540] truncate';
      head.textContent = m.name;

      function barRow(lbl, val, col) {
        var r = document.createElement('div');
        var txt = document.createElement('div');
        txt.className = 'flex justify-between font-mono text-[11px] text-[#475467] mb-0.5';
        var s1 = document.createElement('span'); s1.textContent = lbl;
        var s2 = document.createElement('span'); s2.className = 'font-semibold text-[#0f2540]'; s2.textContent = val.toFixed(1) + '%';
        txt.appendChild(s1); txt.appendChild(s2);
        var tr = document.createElement('div');
        tr.className = 'pub-bar-track-sm';
        var fl = document.createElement('div');
        fl.style.height = '100%';
        fl.style.borderRadius = '9999px';
        fl.style.transition = 'width 0.4s ease';
        fl.style.width = Math.min(100, val) + '%';
        fl.style.backgroundColor = col;
        tr.appendChild(fl);
        r.appendChild(txt); r.appendChild(tr);
        return r;
      }

      card.appendChild(head);
      card.appendChild(barRow('Accuracy', acc, '#1d4ed8'));
      card.appendChild(barRow('Macro F1', f1, '#059669'));
      chartWrap.appendChild(card);
    });
  }

  function renderModelsTable() {
    if (!tbody || !cachedDoc || !Array.isArray(cachedDoc.models)) return;
    tbody.textContent = '';

    cachedDoc.models.forEach(function (m) {
      var stats = (currentScope === 'binary' ? m.binary : m.multiclass) || {};
      var tr = document.createElement('tr');
      tr.className = 'hover:bg-[#f8fafc] transition-colors';

      function td(text, cls) {
        var cell = document.createElement('td');
        cell.className = cls || 'text-[#334155]';
        cell.textContent = text;
        return cell;
      }

      var nameCell = document.createElement('td');
      nameCell.className = 'font-semibold text-[#0f2540]';
      nameCell.textContent = m.name;
      if (m.id === 'lstm' || m.id === 'transformer') {
        var exp = document.createElement('span');
        exp.className = 'pub-tag-exp';
        exp.textContent = 'Experimental';
        nameCell.appendChild(exp);
      } else if (m.id === cachedDoc.activeModelId) {
        var tag = document.createElement('span');
        tag.className = 'pub-tag-default';
        tag.textContent = 'Default';
        nameCell.appendChild(tag);
      }

      tr.appendChild(nameCell);
      tr.appendChild(td(m.version || '—', 'text-[#475467]'));
      tr.appendChild(td(EXPLAINER_MAP[m.id] || 'SHAP', 'font-mono text-[12px] text-[#1d4ed8]'));
      tr.appendChild(td((stats.accuracy != null ? stats.accuracy.toFixed(1) + '%' : 'Pending'), 'text-right font-mono font-semibold text-[#0f2540]'));
      tr.appendChild(td((stats.precision != null ? stats.precision.toFixed(1) + '%' : 'Pending'), 'text-right font-mono'));
      tr.appendChild(td((stats.recall != null ? stats.recall.toFixed(1) + '%' : 'Pending'), 'text-right font-mono'));
      tr.appendChild(td((stats.f1 != null ? stats.f1.toFixed(1) + '%' : 'Pending'), 'text-right font-mono font-semibold text-[#0f2540]'));
      tr.appendChild(td((stats.fpr != null ? stats.fpr.toFixed(1) + '%' : 'Pending'), 'text-right font-mono text-[#64748b]'));
      tbody.appendChild(tr);
    });
  }

  function renderConfusionMatrix() {
    if (!cmWrap || !cachedDoc || !cachedDoc.confusionMatrix5Class) return;
    var cm = cachedDoc.confusionMatrix5Class;
    var labels = cm.labels || [];
    var matrix = cm.matrix || [];
    cmWrap.textContent = '';

    var table = document.createElement('table');
    table.className = 'w-full text-[12px]';
    table.style.borderCollapse = 'separate';
    table.style.borderSpacing = '4px';

    var thead = document.createElement('thead');
    var headRow = document.createElement('tr');
    var corner = document.createElement('th');
    corner.className = 'text-left text-[11px] font-mono text-[#64748b] p-1';
    corner.textContent = 'Actual \\ Pred';
    headRow.appendChild(corner);
    labels.forEach(function (lbl) {
      var th = document.createElement('th');
      th.className = 'text-center text-[11px] font-mono font-semibold text-[#0f2540] p-1';
      th.textContent = lbl;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tb = document.createElement('tbody');
    matrix.forEach(function (row, rIdx) {
      var tr = document.createElement('tr');
      var rowHead = document.createElement('th');
      rowHead.className = 'text-left text-[11px] font-mono font-semibold text-[#0f2540] p-1.5';
      rowHead.textContent = labels[rIdx] || '';
      tr.appendChild(rowHead);

      var rowMax = Math.max.apply(null, row) || 1;
      row.forEach(function (val, cIdx) {
        var td = document.createElement('td');
        var isDiag = rIdx === cIdx;
        var alpha = isDiag ? 0.18 : Math.min(0.14, (val / rowMax) * 0.25);
        td.className = 'cm-cell';
        td.style.backgroundColor = isDiag
          ? 'rgba(29, 78, 216, 0.12)'
          : (val > 0 ? 'rgba(217, 119, 6, ' + alpha.toFixed(2) + ')' : '#ffffff');
        td.style.color = isDiag ? '#0f2540' : '#475467';
        td.textContent = Number(val).toLocaleString();
        tr.appendChild(td);
      });
      tb.appendChild(tr);
    });
    table.appendChild(tb);
    cmWrap.appendChild(table);
  }

  scopeBtns.forEach(function (btn) {
    btn.addEventListener('click', function () {
      currentScope = btn.dataset.modelScope || 'multiclass';
      scopeBtns.forEach(function (b) { b.classList.toggle('is-active', b === btn); });
      renderModelsChart();
      renderModelsTable();
      if (window.NidsSpatialBackdrop) {
        window.NidsSpatialBackdrop.setMlStage(currentScope === 'binary' ? 1 : 3);
      }
    });
  });

  fetch('../js/mock/models.json')
    .then(function (r) { return r.json(); })
    .then(function (doc) {
      cachedDoc = doc;
      renderModelsChart();
      renderModelsTable();
      renderConfusionMatrix();
    })
    .catch(function () {
      if (tbody) {
        tbody.innerHTML = '<tr><td colspan="8" class="text-center py-6 text-[#64748b]">Benchmark JSON unavailable via file://; run via local HTTP server to load js/mock/models.json.</td></tr>';
      }
    });
});
