"""Diagnostic check for Scapy + Npcap live packet capture on Windows."""

import os
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import db  # noqa: E402
from monitor_service import SCAPY_AVAILABLE, MonitorService  # noqa: E402


def main() -> int:
    print("=== NIDS Live Capture Check ===")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Scapy available: {SCAPY_AVAILABLE}")

    npcap_dir = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "Npcap"
    print(f"Npcap folder present ({npcap_dir}): {npcap_dir.exists()}")

    if not SCAPY_AVAILABLE:
        print("\n[ERROR] Scapy is not installed. Run: pip install -r requirements.txt")
        return 1

    from scapy.all import conf, sniff  # type: ignore

    print(f"Scapy use_pcap: {getattr(conf, 'use_pcap', False)}")
    db.init_db()
    svc = MonitorService()
    ifaces = svc.list_interfaces()
    print(f"\nDetected interfaces ({len(ifaces)}):")
    for idx, item in enumerate(ifaces, start=1):
        print(f"  {idx}. {item['name']} | IP: {item['ip']} | State: {item['state']} | Device: {item.get('device_name')}")

    target = svc._default_interface()
    sniff_dev = target.get("device_name") or target["name"]
    print(f"\nTesting 2-second header sniff on: {target['name']} ({target['ip']}) ...")
    count = 0

    def _on_pkt(_):
        nonlocal count
        count += 1

    try:
        sniff(iface=sniff_dev, prn=_on_pkt, store=False, timeout=2.0)
        print(f"[OK] Captured {count} packet(s) in 2 seconds. Live capture is ready!")
        return 0
    except Exception as exc:
        print(f"[FAIL] Sniff failed: {exc}")
        print("Tip: Run PowerShell as Administrator and ensure Npcap is installed with WinPcap API-compatible mode.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
