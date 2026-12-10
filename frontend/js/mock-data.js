/**
 * NIDS Mock Data - single source of all sample/prototype data.
 * When USE_MOCK is true, data-service.js returns values from here.
 * When the Flask backend is ready, this file is no longer loaded.
 */
window.NidsMock = {

  /* ── Current user ── */
  currentUser: {
    id: 'usr-002',
    name: 'Analyst 01',
    email: 'analyst01@campus.edu',
    role: 'Analyst',
    avatar: null,
    lastLogin: '2026-11-26T09:14:00Z',
  },

  /* ── Alerts ── */
  alerts: [
    {
      id: 'ALT-1042', timestamp: '2026-11-26T11:38:22Z',
      src_ip: '192.168.14.82', src_port: 54210, dst_ip: '10.0.1.5', dst_port: 80,
      protocol: 'TCP', service: 'http', flag: 'SF',
      attack_type: 'DoS', confidence: 0.97, severity_weight: 3,
      priority: 2.91, priority_label: 'High', status: 'Open',
      model: 'Random Forest', explanation_method: 'TreeSHAP',
      explanation: [
        { feature: 'src_bytes', value: 1032, contribution: 0.34 },
        { feature: 'count', value: 511, contribution: 0.22 },
        { feature: 'serror_rate', value: 1.0, contribution: 0.18 },
        { feature: 'dst_host_srv_count', value: 255, contribution: 0.11 },
        { feature: 'duration', value: 0, contribution: 0.08 },
      ],
    },
    {
      id: 'ALT-1041', timestamp: '2026-11-26T11:36:05Z',
      src_ip: '10.42.8.119', src_port: 44821, dst_ip: '10.0.1.12', dst_port: 23,
      protocol: 'TCP', service: 'telnet', flag: 'SF',
      attack_type: 'R2L', confidence: 0.91, severity_weight: 2,
      priority: 1.82, priority_label: 'Medium', status: 'Open',
      model: 'XGBoost', explanation_method: 'TreeSHAP',
      explanation: [
        { feature: 'num_failed_logins', value: 4, contribution: 0.29 },
        { feature: 'logged_in', value: 0, contribution: 0.21 },
        { feature: 'hot', value: 2, contribution: 0.14 },
        { feature: 'dst_host_same_srv_rate', value: 0.06, contribution: 0.12 },
      ],
    },
    {
      id: 'ALT-1040', timestamp: '2026-11-26T11:32:14Z',
      src_ip: '172.16.4.205', src_port: 60012, dst_ip: '10.0.1.1', dst_port: 0,
      protocol: 'ICMP', service: 'eco_i', flag: 'SF',
      attack_type: 'Probe', confidence: 0.95, severity_weight: 1,
      priority: 0.95, priority_label: 'Low', status: 'Reviewed',
      model: 'LSTM', explanation_method: 'DeepLIFT',
      explanation: [
        { feature: 'dst_host_count', value: 255, contribution: 0.31 },
        { feature: 'dst_host_srv_count', value: 1, contribution: 0.23 },
        { feature: 'count', value: 511, contribution: 0.15 },
      ],
    },
    {
      id: 'ALT-1039', timestamp: '2026-11-26T11:28:51Z',
      src_ip: '192.168.1.44', src_port: 38112, dst_ip: '10.0.1.5', dst_port: 80,
      protocol: 'TCP', service: 'http', flag: 'SF',
      attack_type: 'Normal', confidence: 0.99, severity_weight: 0,
      priority: 0, priority_label: 'Normal', status: 'Closed',
      model: 'Random Forest', explanation_method: 'TreeSHAP',
      explanation: [
        { feature: 'src_bytes', value: 215, contribution: -0.12 },
        { feature: 'dst_bytes', value: 8240, contribution: -0.09 },
      ],
    },
    {
      id: 'ALT-1038', timestamp: '2026-11-26T11:24:33Z',
      src_ip: '10.42.8.55', src_port: 51009, dst_ip: '10.0.1.3', dst_port: 25,
      protocol: 'TCP', service: 'smtp', flag: 'SF',
      attack_type: 'U2R', confidence: 0.78, severity_weight: 3,
      priority: 2.34, priority_label: 'High', status: 'Open',
      model: 'Transformer', explanation_method: 'DeepLIFT',
      explanation: [
        { feature: 'root_shell', value: 1, contribution: 0.42 },
        { feature: 'num_shells', value: 1, contribution: 0.19 },
        { feature: 'su_attempted', value: 1, contribution: 0.15 },
      ],
    },
    {
      id: 'ALT-1037', timestamp: '2026-11-26T11:19:12Z',
      src_ip: '192.168.14.100', src_port: 62345, dst_ip: '10.0.1.5', dst_port: 80,
      protocol: 'TCP', service: 'http', flag: 'S0',
      attack_type: 'DoS', confidence: 0.94, severity_weight: 3,
      priority: 2.82, priority_label: 'High', status: 'Open',
      model: 'XGBoost', explanation_method: 'TreeSHAP',
      explanation: [
        { feature: 'serror_rate', value: 1.0, contribution: 0.38 },
        { feature: 'srv_serror_rate', value: 1.0, contribution: 0.26 },
        { feature: 'count', value: 500, contribution: 0.14 },
      ],
    },
  ],

  /* ── Stats summary ── */
  statsSummary: {
    totalFlows: 48426,
    alertsActive: 14,
    normalPct: 97.1,
    dosPct: 1.8,
    probePct: 0.7,
    r2lPct: 0.3,
    u2rPct: 0.1,
    modelsOnline: 4,
    avgInferenceMs: 'Pending',
  },

  /* ── Stats timeseries (last 12 hours, hourly) ── */
  statsTimeseries: Array.from({ length: 12 }, (_, i) => ({
    hour: `${String(i).padStart(2, '0')}:00`,
    flows: 3800 + Math.floor(Math.random() * 500),
    alerts: Math.floor(Math.random() * 5),
  })),

  /* ── Models ── */
  models: [
    {
      id: 'rf', name: 'Random Forest', type: 'ML', scope: '5-class',
      accuracy: null, precision_macro: null, recall_macro: null, f1_macro: null, fpr: null,
      per_class: null, confusion_matrix: null, training_time: null, prediction_time: null,
      status: 'Loaded', explanation_method: 'TreeSHAP',
    },
    {
      id: 'xgb', name: 'XGBoost', type: 'ML', scope: '5-class',
      accuracy: null, precision_macro: null, recall_macro: null, f1_macro: null, fpr: null,
      per_class: null, confusion_matrix: null, training_time: null, prediction_time: null,
      status: 'Loaded', explanation_method: 'TreeSHAP',
    },
    {
      id: 'lstm', name: 'LSTM', type: 'Deep Learning', scope: '5-class',
      accuracy: null, precision_macro: null, recall_macro: null, f1_macro: null, fpr: null,
      per_class: null, confusion_matrix: null, training_time: null, prediction_time: null,
      status: 'Loaded', explanation_method: 'DeepLIFT',
    },
    {
      id: 'transformer', name: 'Transformer', type: 'Deep Learning', scope: '5-class',
      accuracy: null, precision_macro: null, recall_macro: null, f1_macro: null, fpr: null,
      per_class: null, confusion_matrix: null, training_time: null, prediction_time: null,
      status: 'Loaded', explanation_method: 'DeepLIFT',
    },
  ],

  /* ── Sensors / capture nodes ── */
  sensors: [
    {
      id: 'sensor-01', name: 'Local Capture Interface',
      type: 'Live', interface: 'eth0', status: 'Simulated',
      description: 'Scapy-based packet capture on the local network interface.',
    },
    {
      id: 'sensor-02', name: 'NSL-KDD Replay Source',
      type: 'Replay', interface: 'file', status: 'Simulated',
      description: 'Replays the NSL-KDD test set for demonstration and evaluation.',
    },
  ],

  /* ── Users ── */
  users: [
    { id: 'usr-001', name: 'Administrator', email: 'admin@campus.edu', role: 'Admin', status: 'Active', lastActive: '2026-11-26T10:05:00Z' },
    { id: 'usr-002', name: 'Analyst 01', email: 'analyst01@campus.edu', role: 'Analyst', status: 'Active', lastActive: '2026-11-26T11:38:00Z' },
    { id: 'usr-003', name: 'Analyst 02', email: 'analyst02@campus.edu', role: 'Analyst', status: 'Active', lastActive: '2026-11-25T16:22:00Z' },
  ],

  /* ── Audit log ── */
  auditLog: [
    { id: 'aud-001', timestamp: '2026-11-26T11:38:00Z', user: 'Analyst 01', action: 'Reviewed alert ALT-1040', category: 'Alert' },
    { id: 'aud-002', timestamp: '2026-11-26T10:05:00Z', user: 'Administrator', action: 'Updated detection threshold', category: 'Settings' },
    { id: 'aud-003', timestamp: '2026-11-25T16:22:00Z', user: 'Analyst 02', action: 'Exported weekly report', category: 'Report' },
    { id: 'aud-004', timestamp: '2026-11-25T09:30:00Z', user: 'Administrator', action: 'Added user Analyst 02', category: 'User' },
    { id: 'aud-005', timestamp: '2026-11-24T14:11:00Z', user: 'Analyst 01', action: 'Started NSL-KDD replay', category: 'Replay' },
  ],

  /* ── Reports ── */
  reports: [
    { id: 'rpt-001', title: 'Weekly Alert Summary', type: 'Scheduled', generatedAt: '2026-11-25T00:00:00Z', status: 'Complete', format: 'PDF' },
    { id: 'rpt-002', title: 'Model Performance Report', type: 'On-demand', generatedAt: '2026-11-24T14:30:00Z', status: 'Complete', format: 'PDF' },
    { id: 'rpt-003', title: 'Traffic Analysis - November', type: 'Scheduled', generatedAt: '2026-11-01T00:00:00Z', status: 'Complete', format: 'CSV' },
  ],

  /* ── Settings ── */
  settings: {
    detectionThresholdMedium: 0.45,
    detectionThresholdHigh: 0.80,
    captureInterface: 'eth0',
    replaySpeed: 20,
    alertRetentionDays: 90,
    notificationsEnabled: true,
  },

  /* ── Profile ── */
  profile: {
    name: 'Analyst 01',
    email: 'analyst01@campus.edu',
    role: 'Analyst',
    mfaEnabled: false,
    notificationPrefs: { email: true, dashboard: true },
  },

  /* ── NSL-KDD feature names (for validation in Analyse File) ── */
  nslKddFeatures: [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes', 'land',
    'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
  ],

  /* ── Sample NSL-KDD CSV (5 rows for download) ── */
  sampleCsv() {
    const header = this.nslKddFeatures.join(',');
    const rows = [
      '0,tcp,http,SF,215,8240,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,8,8,0.0,0.0,0.0,0.0,1.0,0.0,0.0,9,9,1.0,0.0,0.11,0.0,0.0,0.0,0.0,0.0',
      '0,tcp,http,S0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,511,511,1.0,1.0,0.0,0.0,0.0,0.0,0.0,255,1,0.0,0.06,1.0,0.0,1.0,1.0,0.0,0.0',
      '0,icmp,eco_i,SF,8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,511,511,0.0,0.0,0.0,0.0,1.0,0.0,0.0,255,1,0.0,1.0,0.0,0.0,0.0,0.0,0.0,0.0',
      '0,tcp,telnet,SF,1032,0,0,0,0,2,4,0,0,0,0,0,0,0,0,0,0,0,1,1,0.0,0.0,0.0,0.0,1.0,0.0,0.0,2,1,1.0,0.0,0.5,0.0,0.0,0.0,0.0,0.0',
      '321,tcp,smtp,SF,2340,480,0,0,0,0,0,1,0,1,1,1,0,1,0,0,0,0,1,1,0.0,0.0,0.0,0.0,1.0,0.0,0.0,1,1,1.0,0.0,1.0,0.0,0.0,0.0,0.0,0.0',
    ];
    return header + '\n' + rows.join('\n') + '\n';
  },
};
