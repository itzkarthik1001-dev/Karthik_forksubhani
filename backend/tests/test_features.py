"""Unit tests for 41-feature extraction in backend/features.py."""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from features import FlowFeatureExtractor, NSL_KDD_FEATURE_NAMES, map_port_to_service, map_tcp_flag  # noqa: E402


def test_41_features_present():
    ext = FlowFeatureExtractor()
    feats = ext.extract(
        {
            "src_ip": "192.168.13.50",
            "dst_ip": "192.168.13.113",
            "src_port": 51234,
            "dst_port": 80,
            "protocol": "TCP",
            "bytes": 1200,
            "duration_s": 0.5,
            "tcp_flags": {"SYN": 1, "ACK": 1, "FIN": 1},
        },
        now_ts=1000.0,
    )
    assert len(NSL_KDD_FEATURE_NAMES) == 41
    for name in NSL_KDD_FEATURE_NAMES:
        assert name in feats
    assert feats["protocol_type"] == "tcp"
    assert feats["service"] == "http"
    assert feats["flag"] == "SF"
    assert feats["src_bytes"] == 1200


def test_syn_only_maps_to_s0_and_updates_serror_rate():
    ext = FlowFeatureExtractor()
    for i in range(4):
        feats = ext.extract(
            {
                "src_ip": "192.168.13.99",
                "dst_ip": "192.168.13.113",
                "src_port": 40000 + i,
                "dst_port": 80 + i,
                "protocol": "TCP",
                "bytes": 60,
                "tcp_flags": {"SYN": 1, "ACK": 0},
            },
            now_ts=2000.0 + i * 0.1,
        )
    assert feats["flag"] == "S0"
    assert feats["count"] == 4
    assert feats["serror_rate"] == 1.0
    assert feats["dst_host_count"] == 4


def test_port_and_flag_helpers():
    assert map_port_to_service(443, "TCP") == "http_443"
    assert map_port_to_service(0, "ICMP") == "eco_i"
    assert map_tcp_flag("TCP", {"SYN": 1, "ACK": 0}) == "S0"
    assert map_tcp_flag("TCP", {"RST": 1, "ACK": 0}) == "REJ"
    assert map_tcp_flag("UDP", {}) == "SF"
