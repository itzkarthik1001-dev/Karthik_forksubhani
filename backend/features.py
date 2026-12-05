"""NSL-KDD 41-feature extraction from live packet-header flows (backend/features.py)."""

import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

NSL_KDD_FEATURE_NAMES: List[str] = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

PORT_SERVICE_MAP: Dict[int, str] = {
    20: "ftp_data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain_u",
    80: "http",
    110: "pop_3",
    143: "imap4",
    443: "http_443",
    445: "private",
    3389: "remote_job",
}


def map_port_to_service(dst_port: int, protocol: str) -> str:
    proto = str(protocol or "TCP").lower()
    if proto == "icmp":
        return "eco_i"
    return PORT_SERVICE_MAP.get(int(dst_port or 0), "other" if int(dst_port or 0) > 1024 else "private")


def map_tcp_flag(protocol: str, tcp_flags: Optional[Dict[str, int]]) -> str:
    proto = str(protocol or "TCP").lower()
    if proto != "tcp":
        return "SF"
    flags = tcp_flags or {}
    syn = int(flags.get("SYN", 0))
    ack = int(flags.get("ACK", 0))
    rst = int(flags.get("RST", 0))
    fin = int(flags.get("FIN", 0))
    if syn > 0 and ack == 0 and rst == 0:
        return "S0"
    if rst > 0 and ack == 0:
        return "REJ"
    if rst > 0 and syn > 0:
        return "RSTR"
    if fin > 0 and ack > 0:
        return "SF"
    if ack > 0:
        return "SF"
    return "OTH"


class FlowFeatureExtractor:
    """Computes the 41 NSL-KDD features for each flow using 2s and 100-flow sliding windows."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._recent_2s: Deque[Dict[str, Any]] = deque()
        self._host_100: Deque[Dict[str, Any]] = deque(maxlen=100)

    def reset(self) -> None:
        with self._lock:
            self._recent_2s.clear()
            self._host_100.clear()

    def extract(self, flow: Dict[str, Any], now_ts: Optional[float] = None) -> Dict[str, Any]:
        """Return a dict containing all 41 NSL-KDD features for the given flow."""
        with self._lock:
            ts = float(now_ts if now_ts is not None else time.time())
            src_ip = str(flow.get("src_ip", "0.0.0.0"))
            dst_ip = str(flow.get("dst_ip", "0.0.0.0"))
            src_port = int(flow.get("src_port", 0))
            dst_port = int(flow.get("dst_port", 0))
            protocol_type = str(flow.get("protocol", "TCP")).lower()
            service = flow.get("service") or map_port_to_service(dst_port, protocol_type)
            flag = flow.get("flag") or map_tcp_flag(protocol_type, flow.get("tcp_flags"))
            duration = round(float(flow.get("duration_s", flow.get("duration", 0.0))), 4)
            src_bytes = max(0, int(flow.get("src_bytes", flow.get("bytes", 0))))
            dst_bytes = max(0, int(flow.get("dst_bytes", 0)))
            land = 1 if (src_ip == dst_ip and src_port == dst_port and src_ip != "0.0.0.0") else 0

            record = {
                "ts": ts,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "service": service,
                "flag": flag,
                "is_serror": flag in ("S0", "S1", "S2", "S3"),
                "is_rerror": flag in ("REJ", "RSTO", "RSTR"),
            }

            cutoff = ts - 2.0
            while self._recent_2s and self._recent_2s[0]["ts"] < cutoff:
                self._recent_2s.popleft()
            self._recent_2s.append(record)
            self._host_100.append(record)

            # Time-based (2s) window stats
            same_dst = [r for r in self._recent_2s if r["dst_ip"] == dst_ip]
            same_srv = [r for r in self._recent_2s if r["service"] == service]
            count = len(same_dst)
            srv_count = len(same_srv)

            serror_rate = round(sum(1 for r in same_dst if r["is_serror"]) / max(1, count), 4)
            srv_serror_rate = round(sum(1 for r in same_srv if r["is_serror"]) / max(1, srv_count), 4)
            rerror_rate = round(sum(1 for r in same_dst if r["is_rerror"]) / max(1, count), 4)
            srv_rerror_rate = round(sum(1 for r in same_srv if r["is_rerror"]) / max(1, srv_count), 4)
            same_srv_rate = round(sum(1 for r in same_dst if r["service"] == service) / max(1, count), 4)
            diff_srv_rate = round(1.0 - same_srv_rate, 4) if count else 0.0
            srv_diff_host_rate = round(
                sum(1 for r in same_srv if r["dst_ip"] != dst_ip) / max(1, srv_count), 4
            )

            # Host-based (last 100) window stats
            dh_all = [r for r in self._host_100 if r["dst_ip"] == dst_ip]
            dh_srv = [r for r in dh_all if r["service"] == service]
            dst_host_count = len(dh_all)
            dst_host_srv_count = len(dh_srv)

            dst_host_same_srv_rate = round(dst_host_srv_count / max(1, dst_host_count), 4)
            dst_host_diff_srv_rate = round(1.0 - dst_host_same_srv_rate, 4) if dst_host_count else 0.0
            dst_host_same_src_port_rate = round(
                sum(1 for r in dh_all if r["src_port"] == src_port) / max(1, dst_host_count), 4
            )
            dst_host_srv_diff_host_rate = round(
                sum(1 for r in dh_srv if r["src_ip"] != src_ip) / max(1, dst_host_srv_count), 4
            )
            dst_host_serror_rate = round(
                sum(1 for r in dh_all if r["is_serror"]) / max(1, dst_host_count), 4
            )
            dst_host_srv_serror_rate = round(
                sum(1 for r in dh_srv if r["is_serror"]) / max(1, dst_host_srv_count), 4
            )
            dst_host_rerror_rate = round(
                sum(1 for r in dh_all if r["is_rerror"]) / max(1, dst_host_count), 4
            )
            dst_host_srv_rerror_rate = round(
                sum(1 for r in dh_srv if r["is_rerror"]) / max(1, dst_host_srv_count), 4
            )

            return {
                "duration": duration,
                "protocol_type": protocol_type,
                "service": service,
                "flag": flag,
                "src_bytes": src_bytes,
                "dst_bytes": dst_bytes,
                "land": land,
                "wrong_fragment": int(flow.get("wrong_fragment", 0)),
                "urgent": int(flow.get("urgent", 0)),
                "hot": 0,
                "num_failed_logins": 0,
                "logged_in": 0,
                "num_compromised": 0,
                "root_shell": 0,
                "su_attempted": 0,
                "num_root": 0,
                "num_file_creations": 0,
                "num_shells": 0,
                "num_access_files": 0,
                "num_outbound_cmds": 0,
                "is_host_login": 0,
                "is_guest_login": 0,
                "count": count,
                "srv_count": srv_count,
                "serror_rate": serror_rate,
                "srv_serror_rate": srv_serror_rate,
                "rerror_rate": rerror_rate,
                "srv_rerror_rate": srv_rerror_rate,
                "same_srv_rate": same_srv_rate,
                "diff_srv_rate": diff_srv_rate,
                "srv_diff_host_rate": srv_diff_host_rate,
                "dst_host_count": dst_host_count,
                "dst_host_srv_count": dst_host_srv_count,
                "dst_host_same_srv_rate": dst_host_same_srv_rate,
                "dst_host_diff_srv_rate": dst_host_diff_srv_rate,
                "dst_host_same_src_port_rate": dst_host_same_src_port_rate,
                "dst_host_srv_diff_host_rate": dst_host_srv_diff_host_rate,
                "dst_host_serror_rate": dst_host_serror_rate,
                "dst_host_srv_serror_rate": dst_host_srv_serror_rate,
                "dst_host_rerror_rate": dst_host_rerror_rate,
                "dst_host_srv_rerror_rate": dst_host_srv_rerror_rate,
            }
