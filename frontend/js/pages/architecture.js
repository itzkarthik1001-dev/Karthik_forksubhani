/**
 * System Architecture 11-Stage Interactive Pipeline (js/pages/architecture.js)
 * Powers node selection, sequential 11-stage trace playback, 3D focus sync, and API contract tabs.
 */
document.addEventListener('DOMContentLoaded', function () {
  var ORDER = [
    'input', 'preprocess', 'extraction', 'validation',
    'detection', 'classify', 'xai', 'alertgen',
    'api', 'database', 'authlayer', 'dashboard'
  ];

  var ARCH_NODES = {
    input: {
      tag: 'STAGE 01 // DATASET & TRAFFIC INPUT',
      status: 'Mock Simulated',
      statusCls: 'pub-status-mock',
      title: 'Dataset / Traffic Input',
      desc: 'Accepts offline NSL-KDD Test+ replay streams or analyst-uploaded batch CSV traffic logs (up to 20 MB). Live network NIC packet capture is reserved for future deployment.',
      inSchema: 'NSL-KDD CSV records / Simulated replay stream',
      outSchema: 'Raw connection tuple stream',
      files: ['frontend/pages/analyse-file.html', 'frontend/pages/overview.html'],
      focus3D: 'wan'
    },
    preprocess: {
      tag: 'STAGE 02 // DATA SANITIZATION',
      status: 'Backend Pending',
      statusCls: 'pub-status-planned',
      title: 'Preprocessing & Normalization',
      desc: 'Cleans missing fields, applies one-hot / ordinal encoding to categorical flags (protocol_type, service, flag), and scales numeric features to fit trained classifier ranges.',
      inSchema: 'Raw string + numeric flow attributes',
      outSchema: 'Encoded numeric tensor matrix',
      files: ['frontend/docs/API_CONTRACT.md'],
      focus3D: 'tap'
    },
    extraction: {
      tag: 'STAGE 03 // VECTORIZATION',
      status: 'Mock Represented',
      statusCls: 'pub-status-mock',
      title: '41-Feature Extraction',
      desc: 'Builds the canonical 41 NSL-KDD traffic features spanning basic attributes (duration, bytes), content indicators (failed_logins), and time/host window rates.',
      inSchema: 'Normalized flow records',
      outSchema: '41-dimension feature vector x ∈ R^41',
      files: ['frontend/js/mock/alerts.json'],
      focus3D: 'tap'
    },
    validation: {
      tag: 'STAGE 04 // SCHEMA GATE',
      status: 'Implemented in UI',
      statusCls: 'pub-status-live',
      title: 'Feature Validation',
      desc: 'Client-side guard checks .csv file type, 20 MB ceiling, and 41-column header compliance before dispatching multipart uploads to the backend inference endpoint.',
      inSchema: 'Uploaded CSV header + row batch',
      outSchema: 'Validated batch payload or 400 error feedback',
      files: ['frontend/js/pages/analyse-file.js'],
      focus3D: 'app'
    },
    detection: {
      tag: 'STAGE 05 // MODEL SCORING',
      status: 'Mock Sample / Backend Pending',
      statusCls: 'pub-status-planned',
      title: 'ML Detection Engine',
      desc: 'Evaluates validated vectors across Random Forest and XGBoost classifiers, with LSTM and Transformer evaluated as planned/experimental deep-learning comparisons.',
      inSchema: 'Validated 41-feature vector batch',
      outSchema: 'Class probability distribution P(y | x)',
      files: ['frontend/js/mock/models.json', 'frontend/pages/models.html'],
      focus3D: 'core',
      mlIdx: 2
    },
    classify: {
      tag: 'STAGE 06 // TAXONOMY',
      status: 'Mock Sample',
      statusCls: 'pub-status-mock',
      title: 'Attack Classification',
      desc: 'Maps inference output into either Binary (Normal vs Attack) or 5-Class (Normal, DoS, Probe, R2L, U2R) traffic verdicts with calibrated confidence scores.',
      inSchema: 'Class probabilities P(Normal..U2R)',
      outSchema: 'Predicted label + confidence ∈ [0, 1]',
      files: ['frontend/js/api.js', 'frontend/js/mock/alerts.json'],
      focus3D: 'core',
      mlIdx: 2
    },
    xai: {
      tag: 'STAGE 07 // EXPLAINABLE AI',
      status: 'Mock XAI Drivers',
      statusCls: 'pub-status-mock',
      title: 'Explainability (TreeSHAP & DeepLIFT)',
      desc: 'Computes additive feature attributions (SHAP values for tree ensembles, DeepLIFT for neural architectures) explaining exactly why a flow was flagged.',
      inSchema: 'Model decision + input feature vector',
      outSchema: 'Ranked top contributing features + signed delta',
      files: ['frontend/pages/alert-detail.html', 'frontend/js/pages/alert-detail.js'],
      focus3D: 'core',
      mlIdx: 3
    },
    alertgen: {
      tag: 'STAGE 08 // PRIORITIZATION',
      status: 'Implemented Formula',
      statusCls: 'pub-status-live',
      title: 'Alert Generation & Priority Scoring',
      desc: 'Computes priority = severity_weight * confidence to separate High, Medium, and Low alerts and feeds single-source unreviewed counters via getAlertSummary().',
      inSchema: 'Classification label + confidence + severity_weight',
      outSchema: 'Structured Alert object (ALT-XXXX)',
      files: ['frontend/js/api.js', 'frontend/js/pages/alerts.js'],
      focus3D: 'soc'
    },
    api: {
      tag: 'STAGE 09 // TRANSPORT LAYER',
      status: 'Client Router Active',
      statusCls: 'pub-status-live',
      title: 'Backend API (/api/v1 & NidsApi)',
      desc: 'Single unified NidsApi service layer in js/api.js. Runs offline against js/mock/*.json when USE_MOCK=true and switches cleanly to Flask REST when USE_MOCK=false.',
      inSchema: 'JSON / FormData + Bearer JWT token',
      outSchema: 'Normalized { ok, data | error } response',
      files: ['frontend/js/api.js', 'frontend/js/config.js', 'frontend/docs/API_CONTRACT.md'],
      focus3D: 'soc'
    },
    database: {
      tag: 'STAGE 10 // PERSISTENCE',
      status: 'Mock JSON / SQL Pending',
      statusCls: 'pub-status-planned',
      title: 'Database & Mock State Store',
      desc: 'Currently persisted in browser sessionStorage (nids_mock_state_v2) seeded from js/mock/*.json (200 alerts, 6 users, 60 audit logs). Planned for SQL/Postgres in Flask backend.',
      inSchema: 'Alert mutations, audit logs, users, settings',
      outSchema: 'Indexed queryable tables',
      files: ['frontend/js/mock/alerts.json', 'frontend/js/mock/audit.json', 'frontend/js/mock/users.json'],
      focus3D: 'vault'
    },
    authlayer: {
      tag: 'SECURITY GATE // ACCESS CONTROL',
      status: 'Implemented (Client)',
      statusCls: 'pub-status-live',
      title: 'OTP & Role-Based Access Guard',
      desc: 'Enforces password + 6-digit OTP login, 30-min session TTL, Admin vs Analyst navigation rules in shell.js, and route blocking via access-denied.html.',
      inSchema: 'Session token + role claim',
      outSchema: 'Authorized console view or 403 redirect',
      files: ['frontend/js/auth.js', 'frontend/js/shell.js', 'frontend/pages/otp.html'],
      focus3D: 'auth'
    },
    dashboard: {
      tag: 'STAGE 11 // OPERATOR WORKSPACE',
      status: 'Implemented',
      statusCls: 'pub-status-live',
      title: 'Unified NIDS Operator Dashboard',
      desc: '19 role-aware console views covering Overview KPIs, paginated Alerts queue, Alert Detail XAI, Batch CSV Analysis, Model Metrics, Sensors, Incidents, and Admin Audit.',
      inSchema: 'Normalized responses from NidsApi',
      outSchema: 'Interactive triage & audit actions',
      files: ['frontend/pages/overview.html', 'frontend/pages/alerts.html', 'frontend/pages/admin.html'],
      focus3D: 'core'
    }
  };

  var API_GROUPS = {
    auth: [
      { method: 'POST', path: '/auth/login', desc: 'Validate email + password and issue temp OTP session token' },
      { method: 'POST', path: '/auth/otp/verify', desc: 'Verify 6-digit TOTP code and return session token + user object' },
      { method: 'POST', path: '/auth/register', desc: 'Create Analyst account (simulated in mock state)' },
      { method: 'POST', path: '/auth/forgot-password', desc: 'Neutral reset trigger issuing expiring token' },
      { method: 'GET / POST', path: '/auth/sessions', desc: 'List active sessions & revoke other devices' },
      { method: 'POST', path: '/auth/otp/reenroll', desc: 'Generate otpauth://totp URI for authenticator enrolment' }
    ],
    alerts: [
      { method: 'GET', path: '/stats/summary', desc: 'Single-source summary: unreviewed, highPriority, attacks, total' },
      { method: 'GET', path: '/alerts', desc: 'Filterable, sortable NSL-KDD alert list' },
      { method: 'GET', path: '/alerts/:id', desc: 'Single alert detail + TreeSHAP / DeepLIFT attributions' },
      { method: 'POST', path: '/alerts/:id/review', desc: 'Mark Confirmed / False Positive / Revoke and update counts' }
    ],
    ml: [
      { method: 'POST', path: '/analyse/file', desc: 'Upload 41-col NSL-KDD CSV (<= 20 MB) for inference' },
      { method: 'GET', path: '/models', desc: 'Retrieve Random Forest, XGBoost, LSTM, Transformer & Ensemble benchmarks' },
      { method: 'POST', path: '/models/active', desc: 'Admin-only active detection model switch + audit entry' },
      { method: 'POST', path: '/replay/start', desc: 'Start/stop simulated NSL-KDD Test+ stream replay' }
    ],
    admin: [
      { method: 'GET / POST', path: '/admin/users', desc: 'Admin-only list & create analyst/admin accounts' },
      { method: 'PATCH', path: '/admin/users/:id', desc: 'Enable/disable accounts or reset MFA / passwords' },
      { method: 'GET', path: '/admin/audit', desc: 'Searchable append-only audit log' },
      { method: 'GET / PUT', path: '/settings', desc: 'Gateway configuration, thresholds, and retention policy' }
    ]
  };

  var archBtns = Array.prototype.slice.call(document.querySelectorAll('[data-arch-node]'));
  var curIdx = 0;
  var traceTimer = null;

  function selectArchNode(key) {
    var d = ARCH_NODES[key];
    if (!d) return;
    curIdx = Math.max(0, ORDER.indexOf(key));

    archBtns.forEach(function (g) {
      g.classList.toggle('is-selected', g.dataset.archNode === key);
    });

    document.getElementById('arch-insp-tag').textContent = d.tag;
    var st = document.getElementById('arch-insp-status');
    st.textContent = d.status;
    st.className = 'pub-status-badge ' + d.statusCls;
    document.getElementById('arch-insp-title').textContent = d.title;
    document.getElementById('arch-insp-desc').textContent = d.desc;
    document.getElementById('arch-insp-in').textContent = d.inSchema;
    document.getElementById('arch-insp-out').textContent = d.outSchema;

    var filesWrap = document.getElementById('arch-insp-files');
    filesWrap.textContent = '';
    d.files.forEach(function (f) {
      var chip = document.createElement('span');
      chip.className = 'px-2 py-0.5 bg-white border border-[#d9dee5] rounded font-mono text-[11px] text-[#0f2540]';
      chip.textContent = f;
      filesWrap.appendChild(chip);
    });

    if (window.NidsSpatialBackdrop) {
      window.NidsSpatialBackdrop.setFocusNode(d.focus3D || 'core');
      if (typeof d.mlIdx === 'number') window.NidsSpatialBackdrop.setMlStage(d.mlIdx);
    }
  }

  archBtns.forEach(function (g) {
    g.addEventListener('click', function () {
      selectArchNode(g.dataset.archNode);
    });
  });

  var prevBtn = document.getElementById('arch-prev-btn');
  var nextBtn = document.getElementById('arch-next-btn');
  var traceBtn = document.getElementById('arch-trace-btn');

  if (prevBtn) {
    prevBtn.addEventListener('click', function () {
      curIdx = (curIdx - 1 + ORDER.length) % ORDER.length;
      selectArchNode(ORDER[curIdx]);
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', function () {
      curIdx = (curIdx + 1) % ORDER.length;
      selectArchNode(ORDER[curIdx]);
    });
  }
  if (traceBtn) {
    traceBtn.addEventListener('click', function () {
      if (traceTimer) {
        window.clearInterval(traceTimer);
        traceTimer = null;
        traceBtn.querySelector('span').textContent = 'Animate 11-Stage Data Trace';
        return;
      }
      traceBtn.querySelector('span').textContent = 'Pause Data Trace';
      traceTimer = window.setInterval(function () {
        curIdx = (curIdx + 1) % ORDER.length;
        selectArchNode(ORDER[curIdx]);
      }, 1700);
    });
  }

  var apiTabBtns = Array.prototype.slice.call(document.querySelectorAll('[data-api-tab]'));
  var apiList = document.getElementById('arch-api-list');

  function renderApiGroup(key) {
    var items = API_GROUPS[key] || [];
    apiTabBtns.forEach(function (b) { b.classList.toggle('is-active', b.dataset.apiTab === key); });
    if (!apiList) return;
    apiList.textContent = '';
    items.forEach(function (ep) {
      var card = document.createElement('div');
      card.className = 'p-3.5 rounded-[6px] bg-[#f8fafc] border border-[#e2e8f0] flex flex-col gap-1';
      var top = document.createElement('div');
      top.className = 'flex items-center gap-2';
      var m = document.createElement('span');
      m.className = 'pub-method-pill';
      m.textContent = ep.method;
      var p = document.createElement('code');
      p.className = 'font-mono text-[12.5px] font-semibold text-[#1d4ed8]';
      p.textContent = ep.path;
      top.appendChild(m); top.appendChild(p);
      var desc = document.createElement('p');
      desc.className = 'text-[13px] text-[#475467]';
      desc.textContent = ep.desc;
      card.appendChild(top); card.appendChild(desc);
      apiList.appendChild(card);
    });
  }

  apiTabBtns.forEach(function (b) {
    b.addEventListener('click', function () { renderApiGroup(b.dataset.apiTab); });
  });

  renderApiGroup('auth');
  selectArchNode('input');
});
