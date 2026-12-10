"""Real-traffic live network monitoring service (backend/monitor_service.py).

Pipeline per captured flow window:
  Scapy packet headers -> 5-tuple flow grouping -> features.FlowFeatureExtractor (41 features)
  -> rule engine plus passive experimental model candidates -> rule-only consolidated result
  -> priority.create_alerts() for matched rule alerts -> SQLite alerts table.

Zero mock data, zero simulated traffic, zero fabricated predictions.
"""

import ipaddress
import logging
import math
import queue
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import db
import priority
from detector import Detector
from features import FlowFeatureExtractor

try:
    import psutil  # type: ignore
except Exception:
    psutil = None

try:
    from scapy.all import IP, ICMP, TCP, UDP, conf, sniff  # type: ignore
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False
    conf = None

logger = logging.getLogger(__name__)
SHADOW_MODEL_IDS = ("random-forest", "xgboost", "lstm", "transformer")
LIVE_CANDIDATE_CLASSES = ("DoS", "Normal", "Probe", "R2L", "U2R")
LIVE_CANDIDATE_ROOT = Path(__file__).resolve().parent / "ml" / "live_candidate"
LIVE_CANDIDATE_ARTIFACTS = LIVE_CANDIDATE_ROOT / "artifacts"
LIVE_CANDIDATE_RESULTS = LIVE_CANDIDATE_ROOT / "results"
LIVE_MODEL_EXPERIMENTAL_NOTE = (
    "Experimental: trained on NSL-KDD using only protocol_type and land; held-out results are weak "
    "and no live decision threshold is validated."
)


def _is_broadcast_or_multicast(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_multicast or ip_obj.is_unspecified or ip_str == "255.255.255.255" or ip_str.endswith(".255")
    except ValueError:
        return True


class MonitorService:
    """Manages real Scapy capture, live interface detection, scope measurement, and SSE."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._detector = Detector()
        self.shadow_parallel_enabled = True
        self._shadow_detectors: Dict[str, Any] = {}
        self._shadow_detector_paths: Optional[Tuple[Path, Path]] = None
        self._extractor = FlowFeatureExtractor()
        self._refresh_shadow_detectors(force=True)

        self._state = "stopped"  # stopped | starting | running | stopping | error | no_detector_loaded
        self._interface = ""
        self._capture_device = ""
        self._started_at: Optional[str] = None
        self._started_mono: Optional[float] = None
        self._last_heartbeat: Optional[str] = None
        self._last_error: Optional[str] = None
        self._scope = "local_host_only"

        self._packets = 0
        self._flows = 0
        self._alerts_created = 0
        self._allowed_flows = 0
        self._dropped = 0
        self._row_seq = 0

        self._recent_flows: Deque[Dict[str, Any]] = deque(maxlen=100)
        self._subscribers: List[queue.Queue] = []
        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

    def list_interfaces(self) -> List[Dict[str, Any]]:
        """Re-detect all network interfaces and live IPv4/MAC addresses from OS on every call."""
        interfaces: List[Dict[str, Any]] = []
        ps_stats: Dict[str, Any] = {}
        ps_ipv4: Dict[str, str] = {}
        ps_mac: Dict[str, str] = {}

        if psutil is not None:
            try:
                ps_stats = psutil.net_if_stats()
                af_link = getattr(psutil, "AF_LINK", None)
                for name, addr_list in psutil.net_if_addrs().items():
                    for addr in addr_list:
                        if addr.family == socket.AF_INET and addr.address:
                            if name not in ps_ipv4 or ps_ipv4[name].startswith("127."):
                                ps_ipv4[name] = addr.address
                        elif af_link is not None and addr.family == af_link and addr.address:
                            ps_mac[name] = addr.address
            except Exception:
                pass

        scapy_by_name: Dict[str, Dict[str, str]] = {}
        if SCAPY_AVAILABLE and conf is not None:
            try:
                # Reload Scapy's Windows interface cache so IP changes appear without restarting server.
                conf.ifaces.reload()
                for dev_key, iface_obj in getattr(conf.ifaces, "items", lambda: [])():
                    name = getattr(iface_obj, "name", "") or str(dev_key)
                    desc = getattr(iface_obj, "description", "") or name
                    dev_name = getattr(iface_obj, "network_name", "") or str(dev_key)
                    mac = getattr(iface_obj, "mac", "") or ""
                    ip = getattr(iface_obj, "ip", "") or ""
                    scapy_by_name[name] = {
                        "description": desc,
                        "device_name": dev_name,
                        "mac": mac,
                        "ip": ip,
                    }
            except Exception:
                pass

        all_names = set(ps_ipv4.keys()) | set(scapy_by_name.keys())
        for name in all_names:
            sc = scapy_by_name.get(name, {})
            # Prefer psutil live OS IPv4 over any cached Scapy field
            ipv4 = ps_ipv4.get(name) or sc.get("ip") or ""
            if not ipv4 or ipv4 == "0.0.0.0":
                continue
            st = ps_stats.get(name)
            is_up = bool(st.isup) if st is not None else True
            desc = sc.get("description") or name
            mac = ps_mac.get(name) or sc.get("mac") or ""
            is_wifi = ("wi-fi" in name.lower()) or ("wifi" in name.lower()) or ("wireless" in desc.lower())
            interfaces.append(
                {
                    "name": name,
                    "description": desc,
                    "friendly_name": f"{name} — {desc}" if desc and desc != name else name,
                    "IPv4": ipv4,
                    "ip": ipv4,
                    "MAC": mac,
                    "is_up": is_up,
                    "state": "Up" if is_up else "Down",
                    "is_wifi": is_wifi,
                    "device_name": sc.get("device_name") or name,
                }
            )

        def _rank(item: Dict[str, Any]) -> Tuple[int, int, int, int, str]:
            lbl = item["name"].lower()
            is_virtual = 1 if any(k in (lbl + " " + item["description"].lower()) for k in ("vmware", "virtualbox", "host-only", "vpn", "bluetooth", "loopback")) else 0
            return (
                0 if item["is_up"] else 1,
                1 if item["IPv4"].startswith("127.") else 0,
                is_virtual,
                0 if (item["is_wifi"] or lbl.startswith("ethernet")) else 1,
                lbl,
            )

        interfaces.sort(key=_rank)
        return interfaces

    def _resolve_interface(self, requested: Optional[str] = None) -> Optional[Dict[str, Any]]:
        ifaces = self.list_interfaces()
        if not ifaces:
            return None
        if requested:
            for item in ifaces:
                if item["name"] == requested or item["device_name"] == requested:
                    return item
            return None
        conn = db.get_connection()
        try:
            saved = db.get_setting(conn, "monitor_interface", "")
        finally:
            conn.close()
        if saved:
            for item in ifaces:
                if item["name"] == saved:
                    return item
        return ifaces[0]

    def set_interface(self, iface_name: str) -> Tuple[bool, Any]:
        if not iface_name:
            return False, "Interface name is required."
        matched = self._resolve_interface(iface_name)
        if not matched:
            return False, f"Interface '{iface_name}' not found in live OS interfaces."
        with self._lock:
            self._interface = matched["name"]
            self._capture_device = matched["device_name"]
        conn = db.get_connection()
        try:
            db.set_setting(conn, "monitor_interface", matched["name"])
            conn.execute("UPDATE monitor_state SET interface = ? WHERE id = 1", (matched["name"],))
            conn.commit()
        finally:
            conn.close()
        return True, matched

    def get_status(self) -> Dict[str, Any]:
        self._detector.reload()
        detector_status = self._detector.status()
        with self._lock:
            shadow_models = self.get_shadow_model_status()
            matched = self._resolve_interface(self._interface or None)
            iface_name = matched["name"] if matched else (self._interface or "")
            iface_ip = matched["IPv4"] if matched else ""
            uptime_s = int(time.monotonic() - self._started_mono) if (self._state == "running" and self._started_mono) else 0
            effective_state = self._state
            return {
                "state": effective_state,
                "monitoring": effective_state,
                "detector_status": detector_status,
                "detector_artifact": self._detector.artifact_name(),
                "live_detection_mode": "shadow_parallel" if self.shadow_parallel_enabled else "single_engine",
                "shadow_models": shadow_models,
                "live_model_experimental": True,
                "live_model_warning": LIVE_MODEL_EXPERIMENTAL_NOTE,
                "detector_counts": {
                    "available": 1 + sum(1 for item in shadow_models.values() if item["status"] == "available"),
                    "unavailable": sum(1 for item in shadow_models.values() if item["status"] == "unavailable"),
                    "failed": sum(1 for item in shadow_models.values() if item["status"] == "failed"),
                },
                "interface": iface_name,
                "interface_ip": iface_ip,
                "scope": self._scope,
                "started_at": self._started_at,
                "uptime_s": uptime_s,
                "packets": self._packets,
                "flows": self._flows,
                "alerts": self._alerts_created,
                "allowed_flows": self._allowed_flows,
                "dropped": self._dropped,
                "last_heartbeat": self._last_heartbeat,
                "last_error": self._last_error,
            }

    def _refresh_shadow_detectors(self, force: bool = False) -> None:
        paths = (LIVE_CANDIDATE_ARTIFACTS, LIVE_CANDIDATE_RESULTS)
        if not force and self._shadow_detector_paths == paths:
            return
        self._shadow_detectors = {}
        pre_path = LIVE_CANDIDATE_ARTIFACTS / "preprocess.joblib"
        if not pre_path.is_file():
            for model_id in SHADOW_MODEL_IDS:
                self._shadow_detectors[model_id] = {
                    "status": "unavailable",
                    "reason": "Live candidate preprocessing artifact is missing.",
                    "feature_names": [],
                    "input_feature_count": None,
                    "feature_count_source": None,
                    "feature_metadata_reason": "Preprocessing artifact is missing.",
                }
            self._shadow_detector_paths = paths
            return

        try:
            import joblib
            pre = joblib.load(pre_path)
        except Exception as exc:
            for model_id in SHADOW_MODEL_IDS:
                self._shadow_detectors[model_id] = {
                    "status": "failed",
                    "reason": f"{type(exc).__name__}: {exc}"[:240],
                    "feature_names": [],
                    "input_feature_count": None,
                    "feature_count_source": None,
                    "feature_metadata_reason": "Could not load preprocessing metadata.",
                }
            self._shadow_detector_paths = paths
            return

        from ml.live_candidate import LIVE_CANDIDATE_FEATURE_NAMES, transform_live_candidate

        try:
            feature_names = [str(name) for name in pre["feature_names"]]
        except (KeyError, TypeError):
            feature_names = []
        if feature_names != LIVE_CANDIDATE_FEATURE_NAMES:
            reason = (
                "Preprocessing expects source features "
                f"{feature_names}; live-candidate flows provide {LIVE_CANDIDATE_FEATURE_NAMES}."
            )
            for model_id in SHADOW_MODEL_IDS:
                self._shadow_detectors[model_id] = {
                    "status": "failed",
                    "reason": reason,
                    "feature_names": feature_names,
                    "input_feature_count": None,
                    "feature_count_source": None,
                    "feature_metadata_reason": reason,
                }
            self._shadow_detector_paths = paths
            return

        label_encoder = pre.get("label_encoder")
        class_order = [str(label) for label in getattr(label_encoder, "classes_", [])]
        saved_class_order = [str(label) for label in pre.get("class_order", class_order)]
        if class_order != saved_class_order or class_order != list(LIVE_CANDIDATE_CLASSES):
            reason = (
                "Saved label encoder class order is invalid or does not match the "
                f"five-class model contract: {class_order}."
            )
            for model_id in SHADOW_MODEL_IDS:
                self._shadow_detectors[model_id] = {
                    "status": "failed",
                    "reason": reason,
                    "feature_names": feature_names,
                    "input_feature_count": None,
                    "feature_count_source": None,
                    "feature_metadata_reason": reason,
                }
            self._shadow_detector_paths = paths
            return

        import pandas as pd

        probe = transform_live_candidate(
            pd.DataFrame([{"protocol_type": "tcp", "land": 0}]),
            pre,
        )
        try:
            model_feature_names = [
                str(name) for name in pre["protocol_encoder"].get_feature_names_out(["protocol_type"])
            ] + ["land_scaled"]
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            reason = f"Could not verify transformed model feature names: {type(exc).__name__}: {exc}"[:240]
            for model_id in SHADOW_MODEL_IDS:
                self._shadow_detectors[model_id] = {
                    "status": "failed",
                    "reason": reason,
                    "feature_names": feature_names,
                    "model_feature_names": [],
                    "class_order": class_order,
                    "input_feature_count": int(probe.shape[1]),
                    "feature_count_source": "fitted preprocessing output width",
                    "feature_metadata_reason": reason,
                }
            self._shadow_detector_paths = paths
            return
        if len(model_feature_names) != int(probe.shape[1]):
            reason = "Transformed feature names do not match preprocessing output width."
            for model_id in SHADOW_MODEL_IDS:
                self._shadow_detectors[model_id] = {
                    "status": "failed",
                    "reason": reason,
                    "feature_names": feature_names,
                    "model_feature_names": model_feature_names,
                    "class_order": class_order,
                    "input_feature_count": int(probe.shape[1]),
                    "feature_count_source": "fitted preprocessing output width",
                    "feature_metadata_reason": reason,
                }
            self._shadow_detector_paths = paths
            return
        input_feature_count = None
        feature_metadata_reason = None
        try:
            protocol_encoder = pre["protocol_encoder"]
            numeric_features = pre["numeric_features"]
            input_feature_count = (
                len(protocol_encoder.get_feature_names_out()) + len(numeric_features)
            )
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            feature_metadata_reason = f"{type(exc).__name__}: {exc}"[:240]
        if input_feature_count is None:
            input_feature_count = int(probe.shape[1])
            feature_metadata_reason = feature_metadata_reason or "Width inferred from fitted preprocessing output."

        filenames = {
            "random-forest": ("random_forest", "model.joblib"),
            "xgboost": ("xgboost", "model.joblib"),
            "lstm": ("lstm", "model.pt"),
            "transformer": ("transformer", "model.pt"),
        }
        for model_id, (folder, filename) in filenames.items():
            artifact = LIVE_CANDIDATE_ARTIFACTS / folder / filename
            if not artifact.is_file():
                self._shadow_detectors[model_id] = {
                    "status": "unavailable",
                    "reason": "Matching live_candidate artifact is missing.",
                    "feature_names": feature_names,
                    "model_feature_names": model_feature_names,
                    "class_order": class_order,
                    "input_feature_count": input_feature_count,
                    "feature_count_source": "fitted preprocessing output width",
                    "feature_metadata_reason": feature_metadata_reason,
                }
                continue
            try:
                if filename.endswith(".joblib"):
                    model = joblib.load(artifact)
                    artifact_feature_count = getattr(model, "n_features_in_", None)
                    model_class_indices = [int(value) for value in getattr(model, "classes_", [])]
                    if model_class_indices != list(range(len(class_order))):
                        raise ValueError(
                            "Model output classes do not match the saved label encoder indices."
                        )
                else:
                    import torch
                    from ml.models.deep_common import device
                    if model_id == "lstm":
                        from ml.models.lstm_model import LSTMNet
                        from ml.models.deep_common import TorchClassifier
                        ckpt = torch.load(artifact, map_location=device())
                        net = LSTMNet(ckpt["n_classes"], **ckpt["params"])
                        artifact_feature_count = None
                    else:
                        from ml.models.transformer_model import TabTransformer
                        from ml.models.deep_common import TorchClassifier
                        ckpt = torch.load(artifact, map_location=device())
                        net = TabTransformer(ckpt["n_features"], ckpt["n_classes"], **ckpt["params"])
                        artifact_feature_count = ckpt["n_features"]
                    if int(ckpt["n_classes"]) != len(class_order):
                        raise ValueError("Deep model output width does not match the saved label encoder.")
                    checkpoint_class_order = ckpt.get("class_order")
                    if checkpoint_class_order is not None and [
                        str(label) for label in checkpoint_class_order
                    ] != class_order:
                        raise ValueError("Deep model class order does not match the saved label encoder.")
                    net.load_state_dict(ckpt["state_dict"])
                    model = TorchClassifier(net)
                artifact_feature_count = (
                    int(artifact_feature_count) if artifact_feature_count is not None else None
                )
                if (
                    artifact_feature_count is not None
                    and input_feature_count is not None
                    and artifact_feature_count != input_feature_count
                ):
                    raise ValueError(
                        f"Model artifact expects {artifact_feature_count} inputs; "
                        f"fitted preprocessing produces {input_feature_count}."
                    )
                probe_probabilities = model.predict_proba(probe)
                if len(probe_probabilities) != 1:
                    raise ValueError("Model did not return one probability row for one flow.")
                probe_scores = [float(score) for score in probe_probabilities[0]]
                if len(probe_scores) != len(class_order) or any(
                    not math.isfinite(score) or score < 0.0 or score > 1.0
                    for score in probe_scores
                ) or not math.isclose(sum(probe_scores), 1.0, rel_tol=1e-4, abs_tol=1e-4):
                    raise ValueError("Model returned invalid probabilities for the candidate feature schema.")
                self._shadow_detectors[model_id] = {
                    "status": "available",
                    "model": model,
                    "pre": pre,
                    "artifact": str(artifact),
                    "reason": "",
                    "feature_names": feature_names,
                    "model_feature_names": model_feature_names,
                    "class_order": class_order,
                    "input_feature_count": (
                        artifact_feature_count
                        if artifact_feature_count is not None
                        else input_feature_count
                    ),
                    "feature_count_source": (
                        "model artifact metadata"
                        if artifact_feature_count is not None
                        else "fitted preprocessing; LSTM checkpoint does not declare a fixed feature count"
                        if model_id == "lstm"
                        else "fitted preprocessing output width"
                    ),
                    "feature_metadata_reason": feature_metadata_reason,
                }
            except Exception as exc:
                self._shadow_detectors[model_id] = {
                    "status": "failed",
                    "reason": f"{type(exc).__name__}: {exc}"[:240],
                    "feature_names": feature_names,
                    "model_feature_names": model_feature_names,
                    "class_order": class_order,
                    "input_feature_count": input_feature_count,
                    "feature_count_source": "fitted preprocessing output width",
                    "feature_metadata_reason": feature_metadata_reason,
                }
        self._shadow_detector_paths = paths

    def get_shadow_model_status(self) -> Dict[str, Dict[str, Any]]:
        if not self.shadow_parallel_enabled:
            return {
                model_id: {
                    "status": "unavailable",
                    "artifact": "",
                    "reason": "Passive comparison is disabled by configuration.",
                    "experimental": True,
                    "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                    "bundle": "live_candidate",
                    "physical_path": str(LIVE_CANDIDATE_ARTIFACTS),
                    "feature_names": [],
                    "model_feature_names": [],
                    "class_order": [],
                    "input_feature_count": None,
                    "feature_count_source": None,
                    "feature_metadata_reason": None,
                }
                for model_id in SHADOW_MODEL_IDS
            }
        statuses = {}
        for model_id, model in self._shadow_detectors.items():
            if isinstance(model, dict):
                statuses[model_id] = {
                    "status": model.get("status", "unavailable"),
                    "artifact": model.get("artifact", ""),
                    "reason": model.get("reason", "") or "",
                    "experimental": True,
                    "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                    "bundle": "live_candidate",
                    "physical_path": str(LIVE_CANDIDATE_ARTIFACTS),
                    "feature_names": model.get("feature_names", []),
                    "model_feature_names": model.get("model_feature_names", []),
                    "class_order": model.get("class_order", []),
                    "input_feature_count": model.get("input_feature_count"),
                    "feature_count_source": model.get("feature_count_source"),
                    "feature_metadata_reason": model.get("feature_metadata_reason"),
                }
            else:
                statuses[model_id] = {
                    "status": model.load_status(),
                    "artifact": model.artifact_name() or "",
                    "reason": model.load_reason() or "",
                    "experimental": True,
                    "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                    "bundle": "live_candidate",
                    "physical_path": str(LIVE_CANDIDATE_ARTIFACTS),
                    "feature_names": [],
                    "model_feature_names": [],
                    "class_order": [],
                    "input_feature_count": None,
                    "feature_count_source": None,
                    "feature_metadata_reason": "Metadata is not exposed by this detector type.",
                }
        return statuses

    def _predict_shadow_models(self, features: Dict[str, Any], flow_id: str) -> Dict[str, Dict[str, Any]]:
        results: Dict[str, Dict[str, Any]] = {}
        for model_id, model in self._shadow_detectors.items():
            if not isinstance(model, dict):
                if not model.is_loaded():
                    load_status = model.load_status()
                    results[model_id] = {
                        "status": "failed" if load_status == "failed" else "unavailable",
                        "reason": model.load_reason() or "No trained checkpoint is available.",
                        "experimental": True,
                        "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                        "bundle": "live_candidate",
                    }
                    continue
                try:
                    pred = model.predict(features)
                    label = str(pred.get("label", "")).strip()
                    if not label:
                        raise ValueError("Detector returned no predicted label.")
                    if label not in LIVE_CANDIDATE_CLASSES:
                        raise ValueError(f"Detector returned an unknown five-class label: {label}.")
                    confidence = pred.get("confidence")
                    score = None
                    if confidence is not None:
                        confidence_value = float(confidence)
                        if not math.isfinite(confidence_value) or not 0.0 <= confidence_value <= 1.0:
                            raise ValueError("Detector returned an invalid confidence score.")
                        score = {"name": "confidence", "value": confidence_value}
                    class_scores = pred.get("probabilities")
                    if not isinstance(class_scores, dict) or set(class_scores) != set(LIVE_CANDIDATE_CLASSES):
                        raise ValueError("Detector did not return scores for all five candidate classes.")
                    class_scores = {
                        class_name: float(class_scores[class_name])
                        for class_name in LIVE_CANDIDATE_CLASSES
                    }
                    if any(
                        not math.isfinite(value) or value < 0.0 or value > 1.0
                        for value in class_scores.values()
                    ) or not math.isclose(sum(class_scores.values()), 1.0, rel_tol=1e-4, abs_tol=1e-4):
                        raise ValueError("Detector returned invalid five-class probabilities.")
                    score_label = max(class_scores, key=class_scores.__getitem__)
                    if score_label != label:
                        raise ValueError("Detector label does not match its highest-scoring class.")
                    results[model_id] = {
                        "status": "available",
                        "label": label,
                        "predicted_category": label,
                        "decision": "Uncertain / experimental",
                        "category": label,
                        "score": score,
                        "class_scores": class_scores,
                        "class_order": list(LIVE_CANDIDATE_CLASSES),
                        "source_feature_values": dict(features),
                        "model_input_features": dict(features),
                        "threshold_validated": False,
                        "experimental": True,
                        "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                        "bundle": "live_candidate",
                    }
                except Exception as exc:
                    results[model_id] = {
                        "status": "failed",
                        "reason": f"{type(exc).__name__}: {exc}"[:240],
                        "experimental": True,
                        "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                        "bundle": "live_candidate",
                    }
                continue
            load_status = model.get("status", "unavailable")
            if load_status != "available":
                results[model_id] = {
                    "status": "failed" if load_status == "failed" else "unavailable",
                    "reason": model.get("reason") or "No trained live_candidate checkpoint is available.",
                    "experimental": True,
                    "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                    "bundle": "live_candidate",
                }
                continue
            try:
                import pandas as pd
                from ml.live_candidate import transform_live_candidate
                pre = model["pre"]
                label_encoder = pre["label_encoder"]
                class_order = [str(label) for label in label_encoder.classes_]
                if class_order != model["class_order"]:
                    raise ValueError("Saved label encoder class order changed after model loading.")
                missing_features = [
                    name for name in model["feature_names"] if name not in features
                ]
                if missing_features:
                    raise ValueError(f"Live flow is missing candidate features: {missing_features}")
                source_features = {
                    "protocol_type": features["protocol_type"],
                    "land": features["land"],
                }
                X = transform_live_candidate(pd.DataFrame([{
                    **source_features,
                }]), pre)
                probabilities = model["model"].predict_proba(X)
                if len(probabilities) != 1:
                    raise ValueError("Model did not return one probability row for one flow.")
                probs = [float(score) for score in probabilities[0]]
                if len(probs) != len(class_order) or any(
                    not math.isfinite(score) or score < 0.0 or score > 1.0 for score in probs
                ) or not math.isclose(sum(probs), 1.0, rel_tol=1e-4, abs_tol=1e-4):
                    raise ValueError("Model returned invalid probabilities for this live flow.")
                best_idx = max(range(len(probs)), key=probs.__getitem__)
                label = str(label_encoder.inverse_transform([best_idx])[0])
                confidence_value = float(probs[best_idx])
                model_input_features = {
                    name: float(value) for name, value in zip(model["model_feature_names"], X[0])
                }
                results[model_id] = {
                    "status": "available",
                    "label": label,
                    "predicted_category": label,
                    "decision": "Uncertain / experimental",
                    "category": label,
                    "score": {"name": "top class score (not thresholded)", "value": confidence_value},
                    "class_scores": {
                        class_name: round(float(score), 6)
                        for class_name, score in zip(class_order, probs)
                    },
                    "class_order": class_order,
                    "source_feature_values": source_features,
                    "model_input_features": model_input_features,
                    "threshold_validated": False,
                    "experimental": True,
                    "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                    "bundle": "live_candidate",
                    "feature_names": model["feature_names"],
                    "model_feature_names": model["model_feature_names"],
                    "score_explanation": "Class scores are model-specific probabilities; no live-validated decision threshold is available.",
                }
            except Exception as exc:
                logger.exception("Shadow model %s failed for %s", model_id, flow_id)
                results[model_id] = {
                    "status": "failed",
                    "reason": f"{type(exc).__name__}: {exc}"[:240],
                    "experimental": True,
                    "note": LIVE_MODEL_EXPERIMENTAL_NOTE,
                }
        return results

    @staticmethod
    def _rule_result(rule_prediction: Dict[str, Any]) -> Dict[str, Any]:
        matched_rule = rule_prediction.get("matched_rule")
        label = str(rule_prediction["label"])
        severity = "Informational"
        if matched_rule:
            severity_by_id = {
                "dos_syn_failure_volume": "High",
                "probe_service_scan": "Medium",
                "r2l_remote_login_attempts": "High",
            }
            severity = severity_by_id.get(matched_rule.get("id"), "Medium")
        return {
            "status": "available",
            "decision": "Rule alert" if matched_rule else "Normal",
            "label": label,
            "category": label if label.casefold() != "normal" else None,
            "score": {
                "name": "rule confidence",
                "value": float(rule_prediction["confidence"]),
            },
            "matched_rule": matched_rule,
            "severity": severity if matched_rule else None,
            "explanation": matched_rule.get("description") if matched_rule else "No rule matched.",
            "counting_window": "Rules use 1.5-second capture batches; the feature extractor also maintains a 2-second window and a 100-flow host window.",
            "experimental": False,
        }

    @staticmethod
    def _consolidate_detector_results(
        detector_results: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        available = {
            name: result for name, result in detector_results.items()
            if result.get("status") == "available"
        }
        unavailable = [
            name for name, result in detector_results.items()
            if result.get("status") == "unavailable"
        ]
        failed = [
            name for name, result in detector_results.items()
            if result.get("status") == "failed"
        ]
        passive_candidates = {
            name: result for name, result in detector_results.items()
            if name != "rule-engine" and result.get("experimental")
        }
        rule_result = detector_results.get("rule-engine", {})

        if rule_result.get("status") == "available" and rule_result.get("matched_rule"):
            decision = "Rule alert"
            reason = f"Matched rule: {rule_result['matched_rule']['name']}."
            category = rule_result.get("category")
            policy = "rule_match"
        elif rule_result.get("status") == "available" and not rule_result.get("matched_rule"):
            decision = "No alert — rules only"
            reason = "No rule matched; experimental ML candidates are passive and do not affect alerts."
            category = None
            policy = "rules_only"
        elif not available:
            decision = "Detection unavailable"
            reason = "No ML model ran and no usable rule-engine result was available."
            category = None
            policy = "no_detector_available"
        else:
            decision = "Detection unavailable"
            reason = "No usable detector result was available for this flow."
            category = None
            policy = "no_detector_available"

        return {
            "decision": decision,
            "reason": reason,
            "policy": policy,
            "category": category,
            "available_detector_count": len(available),
            "unavailable_detector_count": len(unavailable),
            "failed_detector_count": len(failed),
            "unavailable_detectors": unavailable,
            "failed_detectors": failed,
            "passive_candidate_count": len(passive_candidates),
            "available_ml_count": 0,
            "attacking_ml_count": 0,
            "disagreements": [],
        }

    def get_flows(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            lim = max(1, min(100, int(limit or 100)))
            return list(self._recent_flows)[:lim]

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast(self, event_name: str, data: Any) -> None:
        with self._lock:
            dead: List[queue.Queue] = []
            for q in self._subscribers:
                try:
                    q.put_nowait((event_name, data))
                except queue.Full:
                    dead.append(q)
            for q in dead:
                if q in self._subscribers:
                    self._subscribers.remove(q)

    def start(self, interface: Optional[str] = None) -> Tuple[bool, Any]:
        if not SCAPY_AVAILABLE:
            return False, "Scapy/Npcap is not available in this Python environment."

        matched = self._resolve_interface(interface)
        if not matched:
            return False, f"Capture interface '{interface}' was not found."

        with self._lock:
            if self._state in ("running", "starting", "no_detector_loaded"):
                return False, "Monitoring is already running."

            self._refresh_shadow_detectors(force=True)
            self._detector.reload()
            self._extractor.reset()
            self._interface = matched["name"]
            self._capture_device = matched["device_name"]
            self._started_at = db.utc_now_iso()
            self._started_mono = time.monotonic()
            self._last_heartbeat = self._started_at
            self._last_error = None
            self._scope = "local_host_only"
            self._packets = 0
            self._flows = 0
            self._alerts_created = 0
            self._allowed_flows = 0
            self._dropped = 0
            self._row_seq = 0
            self._recent_flows.clear()
            self._stop_event.clear()

            self._state = "running"

            conn = db.get_connection()
            try:
                db.set_setting(conn, "monitor_interface", self._interface)
                conn.execute(
                    "UPDATE monitor_state SET interface = ?, status = ?, scope = ?, started_at = ? WHERE id = 1",
                    (self._interface, self._state, self._scope, self._started_at),
                )
                conn.commit()
            finally:
                conn.close()

            self._worker_thread = threading.Thread(
                target=self._run_live_capture_loop,
                args=(matched["IPv4"],),
                name="nids-live-capture",
                daemon=True,
            )
            self._worker_thread.start()
            status = self.get_status()
            self._broadcast("status", status)
            return True, status

    def stop(self) -> Tuple[bool, Any]:
        with self._lock:
            if self._state == "stopped":
                return True, self.get_status()
            self._state = "stopping"
            self._stop_event.set()
            worker = self._worker_thread

        if worker and worker.is_alive():
            worker.join(timeout=3.0)

        with self._lock:
            self._state = "stopped"
            conn = db.get_connection()
            try:
                conn.execute("UPDATE monitor_state SET status = 'stopped' WHERE id = 1")
                conn.commit()
            finally:
                conn.close()
            status = self.get_status()
            self._broadcast("status", status)
            return True, status

    def process_flow_batch(self, raw_flows: List[Dict[str, Any]], local_ip: str = "") -> Dict[str, Any]:
        """Run rule and available ML detectors, then expose a transparent consolidated flow result."""
        if not raw_flows:
            return {"alerts": [], "allowed_count": 0}

        self._refresh_shadow_detectors()
        detector_loaded = self._detector.is_loaded()
        predictions: List[Dict[str, Any]] = []
        emitted_flows: List[Dict[str, Any]] = []
        saw_non_local = False
        allowed_count = 0

        for rf in raw_flows:
            src_ip = str(rf.get("src_ip", ""))
            dst_ip = str(rf.get("dst_ip", ""))
            if local_ip and src_ip != local_ip and dst_ip != local_ip:
                if not _is_broadcast_or_multicast(src_ip) and not _is_broadcast_or_multicast(dst_ip):
                    saw_non_local = True

            feats = self._extractor.extract(rf)
            self._row_seq += 1
            flow_entry = {
                "id": f"F-{self._row_seq}",
                "time": rf.get("flow_start") or db.utc_now_iso(),
                "src_ip": src_ip,
                "src_port": int(rf.get("src_port", 0)),
                "dst_ip": dst_ip,
                "dst_port": int(rf.get("dst_port", 0)),
                "protocol": str(rf.get("protocol", "TCP")).upper(),
                "packets": int(rf.get("packets", 1)),
                "bytes": int(rf.get("bytes", 0)),
                "duration_s": float(rf.get("duration_s", 0.0)),
                "service": feats["service"],
                "flag": feats["flag"],
                "prediction": None,
                "detector_status": self._detector.status(),
            }

            if self.shadow_parallel_enabled:
                try:
                    rule_pred = self._evaluate_rule_based(flow_entry, feats)
                    rule_result = self._rule_result(rule_pred)
                except Exception as exc:
                    logger.exception("Rule engine failed for %s", flow_entry["id"])
                    rule_pred = None
                    rule_result = {
                        "status": "failed",
                        "reason": f"{type(exc).__name__}: {exc}"[:240],
                        "experimental": False,
                    }

                model_results = self._predict_shadow_models(feats, flow_entry["id"])
                detector_results = {"rule-engine": rule_result, **model_results}
                flow_entry["detector_results"] = detector_results
                flow_entry["consolidated_result"] = self._consolidate_detector_results(detector_results)
                flow_entry["prediction"] = rule_pred["label"] if rule_pred else None
                flow_entry["detection_method"] = "Rule-based"
                flow_entry["shadow_predictions"] = {
                    model_id: {
                        "status": "loaded" if result.get("status") == "available" else (
                            "error" if result.get("status") == "failed" else "unavailable"
                        ),
                        "label": result.get("label"),
                        "confidence": (result.get("score") or {}).get("value"),
                        "error": result.get("reason"),
                    }
                    for model_id, result in model_results.items()
                    if model_id in ("random-forest", "xgboost")
                }
                if rule_pred and rule_pred["matched_rule"]:
                    predictions.append(
                        {
                            "row_number": self._row_seq,
                            "label": rule_pred["label"],
                            "confidence": rule_pred["confidence"],
                            "top_features": rule_pred["top_features"],
                            "source_ip": src_ip,
                            "dest_ip": dst_ip,
                            "src_port": flow_entry["src_port"],
                            "dst_port": flow_entry["dst_port"],
                            "protocol": flow_entry["protocol"],
                            "flow_start": flow_entry["time"],
                        }
                    )
                elif rule_pred:
                    allowed_count += 1
            elif detector_loaded:
                pred = self._detector.predict(feats)
                flow_entry["prediction"] = pred["label"]
                flow_entry["detection_method"] = "ML"
                predictions.append(
                    {
                        "row_number": self._row_seq,
                        "label": pred["label"],
                        "confidence": pred["confidence"],
                        "top_features": pred.get("top_features", []),
                        "source_ip": src_ip,
                        "dest_ip": dst_ip,
                        "src_port": flow_entry["src_port"],
                        "dst_port": flow_entry["dst_port"],
                        "protocol": flow_entry["protocol"],
                        "flow_start": flow_entry["time"],
                    }
                )
            else:
                rule_pred = self._evaluate_rule_based(flow_entry, feats)
                flow_entry["prediction"] = rule_pred["label"]
                flow_entry["detection_method"] = "Rule-based"
                if rule_pred["label"] != "Normal":
                    predictions.append(
                        {
                            "row_number": self._row_seq,
                            "label": rule_pred["label"],
                            "confidence": rule_pred["confidence"],
                            "top_features": rule_pred["top_features"],
                            "source_ip": src_ip,
                            "dest_ip": dst_ip,
                            "src_port": flow_entry["src_port"],
                            "dst_port": flow_entry["dst_port"],
                            "protocol": flow_entry["protocol"],
                            "flow_start": flow_entry["time"],
                        }
                    )
                else:
                    allowed_count += 1

            emitted_flows.append(flow_entry)

        created_alerts: List[Dict[str, Any]] = []

        if predictions:
            conn = db.get_connection()
            try:
                med, high = db.get_thresholds(conn)
                res = priority.create_alerts(predictions, med, high)
                allowed_count += res["allowed_count"]
                if allowed_count:
                    db.increment_allowed_count(conn, allowed_count)
                if res["alerts"]:
                    ids = db.insert_alerts(conn, res["alerts"])
                    for aid in ids:
                        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (aid,)).fetchone()
                        if row:
                            created_alerts.append(db.row_to_alert_dict(row))
                conn.commit()
            finally:
                conn.close()
        elif allowed_count:
            conn = db.get_connection()
            try:
                db.increment_allowed_count(conn, allowed_count)
                conn.commit()
            finally:
                conn.close()

        with self._lock:
            if saw_non_local:
                self._scope = "network_visible"
            for fl in emitted_flows:
                self._packets += fl["packets"]
                self._flows += 1
                self._recent_flows.appendleft(fl)
            self._alerts_created += len(created_alerts)
            self._allowed_flows += allowed_count
            self._last_heartbeat = db.utc_now_iso()
            if saw_non_local:
                conn = db.get_connection()
                try:
                    conn.execute("UPDATE monitor_state SET scope = 'network_visible' WHERE id = 1")
                    conn.commit()
                finally:
                    conn.close()
            status_snap = self.get_status()

        self._broadcast("flows", emitted_flows)
        for al in created_alerts:
            self._broadcast("alert", al)
        self._broadcast("status", status_snap)
        self._broadcast("heartbeat", {"timestamp": status_snap["last_heartbeat"], "state": status_snap["state"]})
        return {"alerts": created_alerts, "allowed_count": allowed_count}

    def _run_live_capture_loop(self, local_ip: str) -> None:
        flow_buckets: Dict[Tuple[str, int, str, int, str], Dict[str, Any]] = {}
        bucket_lock = threading.Lock()
        sniff_iface = self._capture_device or self._interface

        def handle_packet(pkt) -> None:
            if not pkt.haslayer(IP):
                return
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            proto = "OTHER"
            sport = 0
            dport = 0
            syn_inc = 0
            ack_inc = 0
            rst_inc = 0
            fin_inc = 0

            if pkt.haslayer(TCP):
                proto = "TCP"
                tcp = pkt[TCP]
                sport = int(tcp.sport)
                dport = int(tcp.dport)
                fs = str(tcp.flags)
                if "S" in fs and "A" not in fs:
                    syn_inc = 1
                if "A" in fs:
                    ack_inc = 1
                if "R" in fs:
                    rst_inc = 1
                if "F" in fs:
                    fin_inc = 1
            elif pkt.haslayer(UDP):
                proto = "UDP"
                udp = pkt[UDP]
                sport = int(udp.sport)
                dport = int(udp.dport)
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            if src_ip == "127.0.0.1" and dst_ip == "127.0.0.1" and ({sport, dport} & {5000, 8000}):
                return

            now_t = time.time()
            key = (src_ip, sport, dst_ip, dport, proto)
            with bucket_lock:
                entry = flow_buckets.get(key)
                if entry is None:
                    flow_buckets[key] = {
                        "src_ip": src_ip,
                        "src_port": sport,
                        "dst_ip": dst_ip,
                        "dst_port": dport,
                        "protocol": proto,
                        "packets": 1,
                        "bytes": len(pkt),
                        "first_t": now_t,
                        "last_t": now_t,
                        "flow_start": db.utc_now_iso(),
                        "tcp_flags": {"SYN": syn_inc, "ACK": ack_inc, "RST": rst_inc, "FIN": fin_inc},
                    }
                else:
                    entry["packets"] += 1
                    entry["bytes"] += len(pkt)
                    entry["last_t"] = now_t
                    entry["tcp_flags"]["SYN"] += syn_inc
                    entry["tcp_flags"]["ACK"] += ack_inc
                    entry["tcp_flags"]["RST"] += rst_inc
                    entry["tcp_flags"]["FIN"] += fin_inc

        try:
            while not self._stop_event.is_set():
                sniff(
                    iface=sniff_iface,
                    prn=handle_packet,
                    store=False,
                    timeout=1.5,
                    stop_filter=lambda _: self._stop_event.is_set(),
                )
                with bucket_lock:
                    raw_entries = list(flow_buckets.values())
                    flow_buckets.clear()

                batch = [
                    {
                        "src_ip": e["src_ip"],
                        "src_port": e["src_port"],
                        "dst_ip": e["dst_ip"],
                        "dst_port": e["dst_port"],
                        "protocol": e["protocol"],
                        "packets": e["packets"],
                        "bytes": e["bytes"],
                        "duration_s": round(max(0.0, e["last_t"] - e["first_t"]), 2),
                        "flow_start": e["flow_start"],
                        "tcp_flags": e["tcp_flags"],
                    }
                    for e in raw_entries
                ]
                if batch:
                    self.process_flow_batch(batch, local_ip=local_ip)
                else:
                    with self._lock:
                        self._last_heartbeat = db.utc_now_iso()
                        snap = self.get_status()
                    self._broadcast("heartbeat", {"timestamp": snap["last_heartbeat"], "state": snap["state"]})
        except PermissionError as exc:
            with self._lock:
                self._state = "error"
                self._last_error = f"Packet capture permission denied on {self._interface}: {exc}. Run backend as Administrator."
                self._broadcast("status", self.get_status())
        except Exception as exc:
            with self._lock:
                self._state = "error"
                self._last_error = f"Live capture failed on {self._interface}: {exc}. Ensure Npcap is installed and run as Administrator."
                self._broadcast("status", self.get_status())

    @staticmethod
    def _evaluate_rule_based(flow: Dict[str, Any], feats: Dict[str, Any]) -> Dict[str, Any]:
        """Explainable threshold rules used independently of unfinished ML models."""
        packets = int(flow.get("packets", 0))
        dport = int(flow.get("dst_port", 0))
        flag = str(feats.get("flag", "SF"))
        serror = float(feats.get("serror_rate", 0.0))
        count = int(feats.get("count", 0))
        dst_srv_count = int(feats.get("dst_host_srv_count", 0))

        if (flag == "S0" or serror >= 0.8) and packets >= 20:
            return {
                "label": "DoS",
                "confidence": 0.85,
                "matched_rule": {
                    "id": "dos_syn_failure_volume",
                    "name": "High-volume failed or SYN-only flow",
                    "description": "S0 or serror_rate >= 0.8 with at least 20 packets.",
                },
                "top_features": [
                    {"feature": "serror_rate", "value": serror, "contribution": 0.45},
                    {"feature": "packets", "value": packets, "contribution": 0.30},
                ],
            }
        if dst_srv_count >= 15 or int(feats.get("srv_count", 0)) >= 20 and float(feats.get("diff_srv_rate", 0.0)) >= 0.5:
            return {
                "label": "Probe",
                "confidence": 0.78,
                "matched_rule": {
                    "id": "probe_service_scan",
                    "name": "Repeated multi-service activity",
                    "description": "High destination-service count, or high service count with diff_srv_rate >= 0.5.",
                },
                "top_features": [
                    {"feature": "dst_host_srv_count", "value": dst_srv_count, "contribution": 0.40},
                    {"feature": "diff_srv_rate", "value": feats.get("diff_srv_rate", 0.0), "contribution": 0.25},
                ],
            }
        if dport in (21, 22, 23, 3389) and count >= 10:
            return {
                "label": "R2L",
                "confidence": 0.75,
                "matched_rule": {
                    "id": "r2l_remote_login_attempts",
                    "name": "Repeated remote-login activity",
                    "description": "Remote-login destination port with count >= 10.",
                },
                "top_features": [
                    {"feature": "count", "value": count, "contribution": 0.42},
                    {"feature": "dst_port", "value": dport, "contribution": 0.28},
                ],
            }
        return {
            "label": "Normal",
            "confidence": 0.90,
            "matched_rule": None,
            "top_features": [],
        }

    def get_coverage(self) -> Dict[str, Any]:
        """Return real interface, service health, and visibility diagnostics."""
        st = self.get_status()
        ifaces = self.list_interfaces()
        db_ok = True
        try:
            conn = db.get_connection()
            conn.execute("SELECT 1").fetchone()
            conn.close()
        except Exception:
            db_ok = False

        hosts = [
            {
                "ip": i.get("IPv4") or "—",
                "label": i.get("name") or "Interface",
                "is_monitor": i.get("name") == st.get("interface"),
                "last_seen": st.get("last_heartbeat"),
                "packets_seen": st.get("packets", 0) if i.get("name") == st.get("interface") else 0,
                "visibility": "Visible" if (st.get("state") == "running" and i.get("name") == st.get("interface") and st.get("packets", 0) > 0) else ("Not seen recently" if i.get("up") else "Not visible"),
            }
            for i in ifaces
        ]

        scope = st.get("scope", "local_host_only")
        vis_summary = (
            "Spanning/mirror traffic from external hosts is visible on this interface."
            if scope == "network_visible"
            else "Local host traffic only. Ordinary switched routers do not mirror other devices' traffic without SPAN/port mirroring or a network TAP."
        )
        return {
            "service": {
                "state": "monitoring" if st.get("state") == "running" else st.get("state", "stopped"),
                "uptime_s": st.get("uptime_s", 0),
                "heartbeat_age_s": 0 if st.get("last_heartbeat") else None,
                "packets_seen": st.get("packets", 0),
                "packets_dropped": st.get("dropped", 0),
                "open_flows": len(self._recent_flows),
                "queue_length": len(self._subscribers),
                "database_ok": db_ok,
                "last_error": st.get("last_error"),
            },
            "visibility_summary": vis_summary,
            "hosts": hosts,
            "gaps": [],
        }


monitor_service = MonitorService()
