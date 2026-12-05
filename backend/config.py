"""Runtime configuration for the NIDS Flask backend."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parent
MOCK_DATA_DIR = REPO_ROOT / "frontend" / "js" / "mock"
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("NIDS_DB_PATH", str(DATA_DIR / "nids.db")))
NIDS_ENV = os.environ.get("NIDS_ENV", "production").strip().lower()

_INSECURE_DEFAULT_SECRET = "nids-dev-secret-change-in-production"
SECRET_KEY = os.environ.get("NIDS_SECRET_KEY", "").strip()

SESSION_IDLE_SECONDS = int(os.environ.get("NIDS_SESSION_IDLE_SECONDS", 1800))
SESSION_MAX_SECONDS = int(os.environ.get("NIDS_SESSION_MAX_SECONDS", 43200))
OTP_SESSION_SECONDS = int(os.environ.get("NIDS_OTP_SESSION_SECONDS", 120))
TOTP_VALID_WINDOW = int(os.environ.get("NIDS_TOTP_VALID_WINDOW", 4))
LOCKOUT_THRESHOLD = int(os.environ.get("NIDS_LOCKOUT_THRESHOLD", 5))
LOCKOUT_SECONDS = int(os.environ.get("NIDS_LOCKOUT_SECONDS", 900))
IP_RATE_LIMIT = int(os.environ.get("NIDS_IP_RATE_LIMIT", 20))
IP_RATE_WINDOW_SECONDS = int(os.environ.get("NIDS_IP_RATE_WINDOW_SECONDS", 900))
RESET_TOKEN_SECONDS = int(os.environ.get("NIDS_RESET_TOKEN_SECONDS", 1800))

CORS_ORIGINS = [
    origin.strip()
    for origin in os.environ.get(
        "NIDS_CORS_ORIGINS",
        "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:5500,http://localhost:5500,http://127.0.0.1:8080,http://localhost:8080",
    ).split(",")
    if origin.strip()
]

SMTP_HOST = os.environ.get("NIDS_SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("NIDS_SMTP_PORT", 587))
SMTP_USER = os.environ.get("NIDS_SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("NIDS_SMTP_PASSWORD", "").strip()
SMTP_FROM = os.environ.get("NIDS_SMTP_FROM", "noreply@nids.local").strip()


def validate_config() -> None:
    """Ensure required security configuration is present and safe."""
    global SECRET_KEY
    key = SECRET_KEY or os.environ.get("NIDS_SECRET_KEY", "").strip()
    if not key or key == _INSECURE_DEFAULT_SECRET:
        raise RuntimeError(
            "NIDS_SECRET_KEY environment variable is required and must not be the insecure default."
        )
    SECRET_KEY = key

DEFAULT_MONITOR_SETTINGS = {
    "interface": "",  # Empty = auto-detect active Wi-Fi / Ethernet interface
    "interface_ip": "",
    "mode": "live",  # "live" | "pcap" | "simulation"
    "pcap_file": "",
    "placement": "mirror",  # "mirror" | "server" | "single_host"
    "thresholds": {
        "new_connections_10s": 20,
        "distinct_ports_10s": 10,
        "incomplete_ratio": 0.70,
        "baseline_multiple": 4.0,
        "repeat_windows": 2,
    },
    "baseline": {
        "status": "Not learned",  # "Not learned" | "Learning" | "Ready"
        "learning_minutes": 5,
        "started_at": None,
        "normal_connections_10s": 3,
        "normal_bytes_per_sec": 12500,
    },
    "retention": {
        "flow_days": 7,
        "alert_days": 30,
    },
}

DEFAULT_KNOWN_HOSTS = [
    {
        "id": "HOST-01",
        "label": "Test Source (System A)",
        "ip": "192.168.1.10",
        "role": "Other",
        "allowed_ports": "80, 443",
        "is_monitor": False,
    },
    {
        "id": "HOST-02",
        "label": "Web Server (System B)",
        "ip": "192.168.1.20",
        "role": "Web server",
        "allowed_ports": "80, 443, 22",
        "is_monitor": False,
    },
    {
        "id": "HOST-03",
        "label": "Normal User (System C)",
        "ip": "192.168.1.30",
        "role": "Normal user",
        "allowed_ports": "80, 443, 53",
        "is_monitor": False,
    },
    {
        "id": "HOST-04",
        "label": "Monitor Node (System D)",
        "ip": "192.168.1.40",
        "role": "Monitor",
        "allowed_ports": "5000",
        "is_monitor": True,
    },
]
