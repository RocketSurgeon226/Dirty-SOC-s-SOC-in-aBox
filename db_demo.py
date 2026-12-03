"""Build a fresh user-testing database: one alert card per category, through the real pipeline.

Run it from the repo root before each reviewer (needs only: pip install flask pyyaml):

    python db_demo.py                # rebuild the cards, then start the dashboard
    open http://localhost:8080       # Ctrl+C in the terminal stops it

Every run deletes the old copy and rebuilds it, so each reviewer starts with the same 6 open
cards, timed "a few minutes ago," and no device names or "Got it" presses from the last
reviewer. No Pi, Suricata or network traffic is needed. Use --no-serve to only rebuild.
"""

import argparse
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path


def build_devices(now):
    """Made-up household devices. The last one has no name, so it shows as unrecognized."""
    from analysis.models import Device
    start = now - timedelta(days=30)
    return [
        Device(mac="02:00:00:00:00:21", ip="192.168.1.21", friendly_name="Mom's laptop", vendor="Dell", first_seen=start),
        Device(mac="02:00:00:00:00:22", ip="192.168.1.22", friendly_name="Dad's phone", vendor="Apple", first_seen=start),
        Device(mac="02:00:00:00:00:25", ip="192.168.1.25", friendly_name="Office PC", vendor="HP", first_seen=start),
        Device(mac="02:00:00:00:00:31", ip="192.168.1.31", friendly_name="Living room TV", vendor="Samsung", first_seen=start),
        Device(mac="02:00:00:00:00:41", ip="192.168.1.41", friendly_name="Kids' tablet", vendor="Amazon", first_seen=start),
        Device(mac="02:00:00:00:00:57", ip="192.168.1.57", vendor="Espressif", first_seen=now - timedelta(minutes=20)),
    ]


def build_alerts(now):
    """One alert per category: 2 high, 3 medium, 1 low once severity scoring runs."""
    from analysis.models import Alert, AlertSource, Category
    python = AlertSource.PYTHON

    def ago(minutes):
        return now - timedelta(minutes=minutes)

    return [
        Alert(category=Category.MALICIOUS_CONTACT, source=python, timestamp=ago(4),
              src_ip="192.168.1.21", dest_ip="203.0.113.50", device_mac="02:00:00:00:00:21",
              signature="Threat-intelligence indicator match",
              details={"home_ip": "192.168.1.21", "remote_ip": "203.0.113.50",
                       "indicator_type": "domain", "indicator": "free-downloads.example"}),
        Alert(category=Category.PLAINTEXT_CREDENTIALS, source=python, timestamp=ago(9),
              src_ip="192.168.1.22", dest_ip="198.51.100.20", dest_port=80, proto="TCP",
              device_mac="02:00:00:00:00:22", signature="SOCBOX Plaintext login form POST",
              details={"home_ip": "192.168.1.22", "remote_ip": "198.51.100.20",
                       "hostname": "login.example.com"}),
        Alert(category=Category.PORT_SCAN, source=python, timestamp=ago(15),
              src_ip="192.168.1.25", dest_ip="192.168.1.31", proto="TCP",
              device_mac="02:00:00:00:00:25", signature="SOCBOX Port scan - TCP SYN sweep",
              details={"direction": "internal", "home_ip": "192.168.1.25"}),
        Alert(category=Category.NEW_DEVICE, source=python, timestamp=ago(20),
              src_ip="192.168.1.57", device_mac="02:00:00:00:00:57",
              signature="New home device discovered",
              details={"home_ip": "192.168.1.57", "hostname": None, "detection_source": "dhcp"}),
        Alert(category=Category.OUTBOUND_VOLUME, source=python, timestamp=ago(27),
              src_ip="192.168.1.31", device_mac="02:00:00:00:00:31",
              details={"direction": "outbound", "home_ip": "192.168.1.31",
                       "recent_bytes": 480_000_000, "recent_minutes": 5,
                       "baseline_bytes": 3_000_000, "ratio": 160.0}),
        Alert(category=Category.TRACKER_DNS, source=python, timestamp=ago(33),
              src_ip="192.168.1.41", device_mac="02:00:00:00:00:41",
              signature="Frequent tracking-domain lookups",
              details={"home_ip": "192.168.1.41", "domain": "ads.tracker.example",
                       "query_count": 64, "window_minutes": 5}),
    ]


def remove_old(db_path, repo_root):
    """Delete the old database, its SQLite side files, and the names and "Got it" presses
    the dashboard saved for the last reviewer."""
    old = [Path(str(db_path) + suffix) for suffix in ("", "-wal", "-shm")]
    old += [repo_root / "dashboard" / "device_names.json", repo_root / "dashboard" / "acknowledged.json"]
    for path in old:
        if path.exists():
            path.unlink()


def serve(repo_root, port):
    """Start the dashboard and keep its "Watching" status green.

    The dashboard says "not watching" when its traffic log hasn't changed for 15 minutes.
    There's no real traffic here, so this touches a stand-in log file once a minute.
    """
    eve = repo_root / "data" / "test_eve.json"
    eve.touch()
    app = subprocess.Popen([sys.executable, str(repo_root / "dashboard" / "app.py"),
                            "--eve", str(eve), "--host", "127.0.0.1", "--port", str(port)])
    print(f"Dashboard: http://localhost:{port}   (Ctrl+C to stop)")
    while app.poll() is None:
        eve.touch()
        time.sleep(60)


def main():
    repo_root = Path(__file__).resolve().parent
    sys.path.insert(0, str(repo_root))
    from analysis.config import Settings
    from analysis.main import Pipeline
    from analysis.models import utcnow
    from analysis.storage.db import Database

    p = argparse.ArgumentParser(description="Build a fresh user-testing database")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--no-serve", action="store_true", help="rebuild the cards but don't start the dashboard")
    args = p.parse_args()

    db_path = repo_root / "data" / "soc_in_a_box.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    remove_old(db_path, repo_root)

    settings = Settings()
    db = Database(db_path)
    pipeline = Pipeline(settings, db)
    now = utcnow()
    for device in build_devices(now):
        db.upsert_device(device)
    for alert in build_alerts(now):
        pipeline.handle_alert(alert)

    cards = db.list_cards()
    db.close()
    print(f"Built {db_path} with {len(cards)} cards:")
    for card in cards:
        print(f"  {card.severity.value:<6} {card.category.value:<22} {card.device_name}")
    if not args.no_serve:
        serve(repo_root, args.port)


if __name__ == "__main__":
    main()
