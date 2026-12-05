"""Explainable rule-based flow detection engine for NIDS."""

import json
import threading
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

import db


SENSITIVE_PORTS = {21, 22, 23, 3389, 445, 5900}

PRIORITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}


class RuleDetectionEngine:
    """Evaluates packet-header flow summaries with transparent thresholds and baselines.

    - Normal traffic is classified as 'normal' and never persisted as an alert.
    - Monitor's own IP (System D) is never reported as a suspicious source.
    - Repeated detections in a rolling window increment times_seen instead of flooding alerts.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._conn_events: Dict[Tuple[str, str], Deque[Tuple[float, bool]]] = defaultdict(deque)
        self._port_events: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self._byte_events: Dict[Tuple[str, str], Deque[Tuple[float, int]]] = defaultdict(deque)
        self._repeat_hits: Dict[Tuple[str, str, str], int] = defaultdict(int)
        self._active_alert_map: Dict[Tuple[str, str, str], str] = {}
        self._flow_seq = 9000
        self._alert_seq = 0

    def reset(self) -> None:
        with self._lock:
            self._conn_events.clear()
            self._port_events.clear()
            self._byte_events.clear()
            self._repeat_hits.clear()
            self._active_alert_map.clear()

    def _next_flow_id(self) -> str:
        self._flow_seq += 1
        return f"F-{self._flow_seq}"

    def _next_alert_id(self, conn) -> str:
        if self._alert_seq == 0:
            rows = conn.execute("SELECT id FROM alerts WHERE id LIKE 'MON-%'").fetchall()
            max_num = 0
            for r in rows:
                try:
                    max_num = max(max_num, int(r["id"].split("-")[1]))
                except Exception:
                    pass
            self._alert_seq = max_num
        self._alert_seq += 1
        return f"MON-{self._alert_seq:04d}"

    def _prune_window(self, dq: Deque, now_ts: float, window_s: float = 10.0) -> None:
        cutoff = now_ts - window_s
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    @staticmethod
    def _score_to_priority(points: float) -> str:
        if points >= 9.0:
            return "Critical"
        if points >= 6.5:
            return "High"
        if points >= 4.0:
            return "Medium"
        if points >= 2.0:
            return "Low"
        return "Informational"

    def evaluate_flow(
        self,
        raw_flow: Dict[str, Any],
        settings: Dict[str, Any],
        known_hosts: List[Dict[str, Any]],
        force_rule: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Classify a flow and persist an alert ONLY if suspicious or needs_investigation."""
        with self._lock:
            now_ts = time.time()
            now_iso = raw_flow.get("time") or db.utc_now_iso()
            src_ip = str(raw_flow.get("src_ip", "0.0.0.0"))
            dst_ip = str(raw_flow.get("dst_ip", "0.0.0.0"))
            src_port = int(raw_flow.get("src_port", 0))
            dst_port = int(raw_flow.get("dst_port", 0))
            protocol = str(raw_flow.get("protocol", "TCP")).upper()
            packets = max(1, int(raw_flow.get("packets", 1)))
            byte_count = max(0, int(raw_flow.get("bytes", 64)))
            duration_s = round(float(raw_flow.get("duration_s", 0.0)), 2)
            completed = bool(raw_flow.get("completed", True))
            tcp_flags = raw_flow.get("tcp_flags") or {"SYN": 1, "ACK": 1 if completed else 0}
            source = str(raw_flow.get("source", "live"))
            is_demo = bool(raw_flow.get("is_demo", False))
            repeat_count = max(1, int(raw_flow.get("batch_connections", 1)))

            monitor_ips: Set[str] = {
                h["ip"] for h in known_hosts if h.get("is_monitor") or str(h.get("role", "")).lower() == "monitor"
            }
            host_by_ip = {h["ip"]: h for h in known_hosts}
            dst_host = host_by_ip.get(dst_ip, {})
            dst_is_server = str(dst_host.get("role", "")).lower() == "web server"

            flow_id = raw_flow.get("id") or self._next_flow_id()

            # Rule 0: Never mark the monitor node (System D) as a suspicious source.
            if src_ip in monitor_ips:
                flow_record = {
                    "id": flow_id,
                    "time": now_iso,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "packets": packets,
                    "bytes": byte_count,
                    "duration_s": duration_s,
                    "status": "normal",
                    "alert_id": None,
                    "source": source,
                }
                return {"flow": flow_record, "alert": None, "alert_action": "none"}

            thresholds = settings.get("thresholds", {})
            baseline = settings.get("baseline", {})
            conn_thresh = max(1, int(thresholds.get("new_connections_10s", 20)))
            ports_thresh = max(1, int(thresholds.get("distinct_ports_10s", 10)))
            inc_thresh = float(thresholds.get("incomplete_ratio", 0.70))
            if inc_thresh > 1.0:
                inc_thresh = inc_thresh / 100.0
            base_mult = max(1.0, float(thresholds.get("baseline_multiple", 4.0)))
            repeat_needed = max(1, int(thresholds.get("repeat_windows", 2)))
            base_conns = max(1, int(baseline.get("normal_connections_10s", 3)))
            base_bps = max(500, int(baseline.get("normal_bytes_per_sec", 12500)))

            # Update rolling 10-second windows
            pair_key = (src_ip, dst_ip)
            conn_dq = self._conn_events[pair_key]
            port_dq = self._port_events[src_ip]
            byte_dq = self._byte_events[pair_key]

            for _ in range(repeat_count):
                conn_dq.append((now_ts, completed))
                port_dq.append((now_ts, dst_port))
            byte_dq.append((now_ts, byte_count))

            self._prune_window(conn_dq, now_ts, 10.0)
            self._prune_window(port_dq, now_ts, 10.0)
            self._prune_window(byte_dq, now_ts, 10.0)

            total_conns_10s = len(conn_dq)
            incomplete_conns = sum(1 for _, ok_flag in conn_dq if not ok_flag)
            inc_ratio = round(incomplete_conns / max(1, total_conns_10s), 2)
            distinct_ports = len({p for _, p in port_dq if p > 0})
            bytes_10s = sum(b for _, b in byte_dq)
            bps = round(bytes_10s / 10.0, 1)
            rate_multiple = round(bps / max(1, base_bps), 2)

            matched_rule = None
            category = "Normal"
            attack_type = "Normal"
            status = "normal"
            evidence = ""
            evidence_items: List[Dict[str, Any]] = []
            confidence = 0.0
            severity = "Low"
            sev_weight = 1.0
            steps: List[str] = []

            # Evaluate explainable rules
            if force_rule == "burst_new_connections" or (
                total_conns_10s >= conn_thresh and inc_ratio >= inc_thresh
            ):
                hit_key = ("burst_new_connections", src_ip, dst_ip)
                self._repeat_hits[hit_key] += 1
                matched_rule = "burst_new_connections"
                category = "Connection burst"
                attack_type = "DoS"
                status = "suspicious" if self._repeat_hits[hit_key] >= repeat_needed or force_rule else "needs_investigation"
                evidence = (
                    f"{total_conns_10s} new connections in 10 s, {incomplete_conns} incomplete "
                    f"({int(inc_ratio * 100)}% incomplete)"
                )
                evidence_items = [
                    {
                        "metric": "new_connections_10s",
                        "observed": total_conns_10s,
                        "threshold": conn_thresh,
                        "baseline": base_conns,
                    },
                    {
                        "metric": "incomplete_ratio",
                        "observed": inc_ratio,
                        "threshold": inc_thresh,
                        "baseline": 0.05,
                    },
                ]
                confidence = min(0.98, round(0.65 + (inc_ratio * 0.28), 2))
                severity = "High" if total_conns_10s >= conn_thresh * 2 else "Medium"
                sev_weight = 3.0 if severity == "High" else 2.0
                steps = [
                    f"Check whether {src_ip} is running an authorized load test or scanner.",
                    f"Inspect incomplete SYN/half-open connection state towards {dst_ip}:{dst_port}.",
                    "If unauthorized, apply rate-limiting or isolate the source host.",
                ]

            elif force_rule == "port_sweep" or distinct_ports >= ports_thresh:
                hit_key = ("port_sweep", src_ip, dst_ip)
                self._repeat_hits[hit_key] += 1
                matched_rule = "port_sweep"
                category = "Port scan"
                attack_type = "Probe"
                status = "suspicious"
                evidence = f"{distinct_ports} distinct destination ports probed in 10 s"
                evidence_items = [
                    {
                        "metric": "distinct_ports_10s",
                        "observed": distinct_ports,
                        "threshold": ports_thresh,
                        "baseline": 2,
                    }
                ]
                confidence = min(0.95, round(0.68 + min(0.25, distinct_ports / (ports_thresh * 3)), 2))
                severity = "Medium"
                sev_weight = 2.0
                steps = [
                    f"Confirm if {src_ip} is an authorized inventory or vulnerability scanner.",
                    f"Review which ports on {dst_ip} responded vs refused connections.",
                    "Confirm or mark as false positive in the review panel.",
                ]

            elif force_rule == "sensitive_port_probe" or (
                dst_port in SENSITIVE_PORTS and not completed and total_conns_10s >= max(4, conn_thresh // 4)
            ):
                matched_rule = "sensitive_port_probe"
                category = "Repeated failed remote login"
                attack_type = "R2L"
                status = "suspicious"
                evidence = f"{incomplete_conns} failed/incomplete attempts to sensitive port {dst_port} in 10 s"
                evidence_items = [
                    {
                        "metric": "failed_sensitive_port_10s",
                        "observed": incomplete_conns,
                        "threshold": max(4, conn_thresh // 4),
                        "baseline": 0,
                    }
                ]
                confidence = 0.82
                severity = "High"
                sev_weight = 3.0
                steps = [
                    f"Inspect authentication logs on {dst_ip} for port {dst_port}.",
                    f"Verify if {src_ip} has administrative access to {dst_ip}.",
                ]

            elif force_rule == "heavy_completed_check" or (
                completed and (total_conns_10s >= conn_thresh or rate_multiple >= base_mult)
            ):
                # Legitimate heavy completed requests: never mark malicious automatically; at most "needs_investigation"
                if force_rule == "heavy_completed_check" or rate_multiple >= base_mult:
                    matched_rule = "traffic_rate_spike"
                    category = "Elevated traffic volume"
                    attack_type = "Anomaly"
                    status = "needs_investigation"
                    evidence = (
                        f"Traffic rate {rate_multiple}x over baseline with completed handshakes "
                        f"({total_conns_10s} completed connections in 10 s)"
                    )
                    evidence_items = [
                        {
                            "metric": "baseline_rate_multiple",
                            "observed": rate_multiple,
                            "threshold": base_mult,
                            "baseline": 1.0,
                        },
                        {
                            "metric": "incomplete_ratio",
                            "observed": inc_ratio,
                            "threshold": inc_thresh,
                            "baseline": 0.05,
                        },
                    ]
                    confidence = 0.54
                    severity = "Low"
                    sev_weight = 1.0
                    steps = [
                        "Verify if this is normal bulk download or legitimate user activity.",
                        "Because connections completed normally, consider marking as False Positive if expected.",
                    ]

            if not matched_rule:
                flow_record = {
                    "id": flow_id,
                    "time": now_iso,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "packets": packets,
                    "bytes": byte_count,
                    "duration_s": duration_s,
                    "status": "normal",
                    "alert_id": None,
                    "source": source,
                }
                return {"flow": flow_record, "alert": None, "alert_action": "none"}

            # Compute distinct Priority score & transparent breakdown
            alert_key = (matched_rule, src_ip, dst_ip)
            conn = db.get_connection()
            try:
                existing_id = self._active_alert_map.get(alert_key)
                existing_row = None
                if existing_id:
                    existing_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (existing_id,)).fetchone()
                if existing_row is None:
                    existing_row = conn.execute(
                        """
                        SELECT * FROM alerts
                        WHERE rule = ? AND src_ip = ? AND dst_ip = ? AND is_demo = ?
                          AND review_status = 'Unreviewed'
                        ORDER BY timestamp DESC LIMIT 1
                        """,
                        (matched_rule, src_ip, dst_ip, 1 if is_demo else 0),
                    ).fetchone()

                times_seen = (existing_row["times_seen"] + 1) if existing_row else 1
                evidence_pts = round(min(3.5, confidence * 3.5), 1)
                repeat_pts = min(2.0, round(0.5 * (times_seen - 1), 1))
                dest_pts = 1.5 if dst_is_server else 0.5
                corr_pts = 1.0 if (status == "suspicious" and times_seen >= 2) else 0.0
                total_pts = round(sev_weight + evidence_pts + repeat_pts + dest_pts + corr_pts, 1)

                # Explicit priority override support for demo scenarios
                priority_label = raw_flow.get("force_priority") or (
                    "Informational" if status == "needs_investigation" and total_pts < 4.0 else self._score_to_priority(total_pts)
                )
                priority_reasons = [
                    {"factor": "Severity weight", "points": sev_weight},
                    {"factor": "Evidence strength", "points": evidence_pts},
                    {"factor": "Repeat occurrences", "points": repeat_pts},
                    {"factor": "Destination importance", "points": dest_pts},
                    {"factor": "Correlated events", "points": corr_pts},
                ]
                traffic_stats = {
                    "packets": packets + (json.loads(existing_row["traffic_stats_json"] or "{}").get("packets", 0) if existing_row else 0),
                    "bytes": byte_count + (json.loads(existing_row["traffic_stats_json"] or "{}").get("bytes", 0) if existing_row else 0),
                    "duration_s": duration_s,
                    "rate_bps": bps,
                    "tcp_flags": tcp_flags,
                }

                if existing_row:
                    alert_id = existing_row["id"]
                    self._active_alert_map[alert_key] = alert_id
                    conn.execute(
                        """
                        UPDATE alerts
                        SET times_seen = ?, last_seen = ?, evidence = ?, evidence_items_json = ?,
                            traffic_stats_json = ?, confidence = ?, severity = ?, severity_weight = ?,
                            priority_score = ?, priority = ?, priority_reasons_json = ?
                        WHERE id = ?
                        """,
                        (
                            times_seen,
                            now_iso,
                            evidence,
                            json.dumps(evidence_items),
                            json.dumps(traffic_stats),
                            confidence,
                            severity,
                            sev_weight,
                            total_pts,
                            priority_label,
                            json.dumps(priority_reasons),
                            alert_id,
                        ),
                    )
                    conn.commit()
                    updated_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                    alert_dict = db.row_to_alert_dict(updated_row)
                    alert_action = "updated"
                else:
                    alert_id = self._next_alert_id(conn)
                    self._active_alert_map[alert_key] = alert_id
                    service_map = {80: "http", 443: "https", 22: "ssh", 23: "telnet", 53: "dns", 21: "ftp"}
                    service = service_map.get(dst_port, protocol.lower())
                    flag_label = "S0" if not completed else "SF"
                    conn.execute(
                        """
                        INSERT INTO alerts (
                            id, timestamp, src_ip, src_port, dst_ip, dst_port, protocol, service, flag,
                            category, attack_type, subtype, rule, rule_version, detection_method,
                            evidence, evidence_items_json, traffic_stats_json, confidence, severity,
                            severity_weight, priority_score, priority, priority_reasons_json,
                            recommended_steps_json, explanation_method, explanation_json,
                            times_seen, first_seen, last_seen, review_status, source, is_demo
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            alert_id,
                            now_iso,
                            src_ip,
                            src_port,
                            dst_ip,
                            dst_port,
                            protocol,
                            service,
                            flag_label,
                            category,
                            attack_type,
                            matched_rule,
                            matched_rule,
                            "1.0",
                            "rule",
                            evidence,
                            json.dumps(evidence_items),
                            json.dumps(traffic_stats),
                            confidence,
                            severity,
                            sev_weight,
                            total_pts,
                            priority_label,
                            json.dumps(priority_reasons),
                            json.dumps(steps),
                            "Rule-based",
                            json.dumps([]),
                            1,
                            now_iso,
                            now_iso,
                            "Unreviewed",
                            source,
                            1 if is_demo else 0,
                        ),
                    )
                    conn.commit()
                    new_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                    alert_dict = db.row_to_alert_dict(new_row)
                    alert_action = "created"
            finally:
                conn.close()

            flow_record = {
                "id": flow_id,
                "time": now_iso,
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": protocol,
                "packets": packets,
                "bytes": byte_count,
                "duration_s": duration_s,
                "status": status,
                "alert_id": alert_dict["id"],
                "source": source,
            }
            return {"flow": flow_record, "alert": alert_dict, "alert_action": alert_action}
