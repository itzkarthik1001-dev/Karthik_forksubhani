/**
 * Runtime configuration for NIDS frontend.
 * Connected to the Flask backend on http://127.0.0.1:5000/api/v1 for real Npcap capture.
 * Set USE_MOCK: true to return to offline browser simulation mode.
 */
window.NidsConfig = {
  SITE_NAME: 'NIDS',
  SITE_FULL_NAME: 'Network Intrusion Detection and Traffic Analysis',
  GATEWAY_NAME: 'Campus Border Gateway',
  GATEWAY_INTERFACE: 'Auto',
  USE_MOCK: false,
  API_BASE_URL: 'http://127.0.0.1:5000/api/v1',
  SESSION_TTL_MS: 30 * 60 * 1000, // 30 minutes
  MONITOR_POLL_MS: 2000,
};
