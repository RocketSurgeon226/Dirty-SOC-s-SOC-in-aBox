#!/usr/bin/env python3
"""SOC in a Box: record supervised detection trials on the Raspberry Pi.

From /opt/soc-in-a-box use: python3 tests/traffic/remote_trials.py
Choose 'check' first. Capture uses tcpdump, GNU timeout, and sudo -n.
Use 'sudo -v' separately before recording. Run the script as your normal user.
Evidence defaults to ~/socbox-trials. Use the same folder for the whole run.
Only record an agreed test window and the dedicated test device (by MAC).
Choose a capture duration long enough for the team's example. The dashboard
may take longer to update; the script lets you check again after capture.
Each backup covers at most 25,000 packets and may end before a high-volume trial.
The script reads the live database and never changes alerts or settings.
It does not generate test traffic. A teammate or a lab operator supplies it.
"""

import argparse
import csv
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timezone

CATEGORIES = ("plaintext_credentials", "new_device", "tracker_dns", "port_scan",
              "malicious_contact", "outbound_volume")
FIELDS = ("category", "trial", "started_utc", "status", "card_id", "expected",
          "observed", "card_seen_utc", "alert_seconds", "pcap", "capture_status", "revision", "test_mac")


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="seconds")


def snapshot(database):
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as conn:
        rows = conn.execute("SELECT alert_id, category, device_name, description, count FROM cards")
        return {row[0]: row[1:] for row in rows}


def records(folder):
    return [json.loads(p.read_text()) for p in sorted(folder.glob("*/trial.json"))]


def save(folder, rec):
    data = folder / "trial.json"
    tmp = folder / "trial.tmp"
    tmp.write_text(json.dumps(rec, indent=2) + "\n")
    tmp.replace(data)


def report(folder):
    rows = records(folder)
    dest = folder / "results.csv"
    tmp = folder / "results.tmp"
    with tmp.open("w", newline="") as f:
        writer = csv.DictWriter(f, FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    tmp.replace(dest)
    for category in CATEGORIES:
        batch = [r for r in rows if r["category"] == category]
        passes = sum(r["status"] == "pass" for r in batch)
        scored = sum(r["status"] in ("pass", "miss") for r in batch)
        pending = len(batch) - scored
        verdict = ("PASS" if passes >= 9 else "BELOW TARGET") if scored == 10 else "incomplete"
        print(f"{category:23} {passes} correct / {scored} scored; {pending} to review; {verdict}")
    print("Trial log:", dest)


def checked_mac(value):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("Use the lab device MAC in the form aa:bb:cc:dd:ee:ff.")
    return value.lower()


def capture(folder, interface, mac, seconds, rec, database):
    path = folder / "traffic.pcap"
    packet_limit = 25000
    command = ["sudo", "-n", "timeout", "-s", "INT", "-k", "5", str(seconds),
               "tcpdump", "-U", "-i", interface, "-s", "0", "-c", str(packet_limit), "-w", "-",
               "ether", "host", mac]
    log = folder / "capture.log"
    with path.open("xb") as out, subprocess.Popen(command, stdout=out, stderr=subprocess.PIPE,
                                                  text=True, env={**os.environ, "LC_ALL": "C"}) as proc, log.open("w") as err:
        ready = False
        import threading
        stop = threading.Event()
        def monitor():
            while not stop.is_set():
                try:
                    for key in snapshot(database):
                        if key not in rec["before_counts"] and key not in rec["first_seen"]:
                            rec["first_seen"][key] = time.time()
                except sqlite3.Error:
                    pass
                stop.wait(0.25)
        watcher = None
        for line in proc.stderr:
            err.write(line)
            err.flush()
            if "listening on" in line and not ready:
                ready = True
                rec["stimulus_cue"] = time.time()
                watcher = threading.Thread(target=monitor, daemon=True)
                watcher.start()
                print(f"Recording now. Have the lab operator start the example. Capture runs for up to {seconds}s.", flush=True)
        code = proc.wait()
        stop.set()
        if watcher is not None:
            watcher.join()
    if not ready or code not in (0, 124):
        return "error (see capture.log)"
    if path.stat().st_size <= 24:
        return "empty"
    check = subprocess.run(["tcpdump", "-nr", str(path), "-c", "1"], capture_output=True)
    if check.returncode or not check.stdout.strip():
        return "unreadable or empty"
    if code == 0:
        return "saved (capture ended early; check packet count in capture.log)"
    return "saved"


def score(folder, rec, database, baseline):
    while True:
        after = snapshot(database)
        fresh = {k: v for k, v in after.items() if k not in baseline}
        changed = {k: v for k, v in after.items() if k in baseline and v[-1] > baseline[k]}
        for kind, cards in (("NEW", fresh), ("MERGED", changed)):
            for key, (cat, device, desc, count) in cards.items():
                print(f"  {kind} {key} | {cat} | {device} | {desc} | count {count}")
        print("Check the dashboard, including Show minor notes. Confirm device, time and wording.")
        choice = input("New matching card ID, or [r]efresh / [m]iss / [q]uit pending: ").strip()
        if choice == "r":
            continue
        if choice == "q":
            return
        if choice == "m":
            note = input("What appeared or was missing? ").strip()
            if not note:
                continue
            rec.update(status="miss", observed=note)
        elif choice in fresh and fresh[choice][0] == rec["category"]:
            label = fresh[choice]
            seen = rec.get("first_seen", {}).get(choice)
            cue = rec.get("stimulus_cue")
            elapsed = round(seen - cue, 3) if seen is not None and cue is not None else None
            if rec["category"] == "port_scan" and elapsed is None:
                print("Timing unavailable; leave pending or record a miss if confirmed.")
                continue
            verdict = "miss" if rec["category"] == "port_scan" and elapsed >= 60 else "pass"
            rec.update(status=verdict, card_id=choice, observed=f"{label[1]} | {label[2]}",
                       card_seen_utc=utc(seen) if seen is not None else "", alert_seconds=elapsed)
        else:
            print("Choose a new card in the expected category. Use miss for a wrong or merged card.")
            continue
        save(folder, rec)
        return


def run(args):
    rows = records(args.output)
    print("Choose a category:", ", ".join(CATEGORIES))
    category = input("Category: ").strip()
    if category not in CATEGORIES:
        raise ValueError("Choose a category from the list.")
    batch = [r for r in rows if r["category"] == category]
    if any(r["status"] == "pending" for r in batch):
        raise ValueError("Review your pending trial first. Choose 'resume' in the menu.")
    trial = 1 + sum(r["status"] in ("pass", "miss") for r in batch)
    if trial > 10:
        raise ValueError("This category has ten scored trials.")
    mac = checked_mac(input("Dedicated lab device MAC for this trial: ").strip())
    expected = input("Expected card and device (include scan direction if relevant): ").strip()
    if not expected:
        raise ValueError("Enter the expected result before recording.")
    seconds = int(input("Capture length in seconds [120]: ").strip() or 120)
    if seconds < 5 or seconds > 3600:
        raise ValueError("Choose 5 to 3600 seconds.")
    if input("Is the lab operator ready? Type ready: ").strip().lower() != "ready":
        return
    last = [r for r in rows if r["status"] != "no stimulus"]
    # Measure from the end of the previous capture (conservative for long examples).
    next_time = max((r.get("capture_end", r["start_time"]) + 2 * 60 for r in last), default=0)
    if category == "outbound_volume":
        next_time = max(next_time, max((r.get("capture_end", r["start_time"]) + 3600 for r in last
                                        if r["category"] == category), default=0))
    if time.time() < next_time:
        raise ValueError("Next eligible start (UTC): " + utc(next_time))
    if not all(shutil.which(x) for x in ("sudo", "timeout", "tcpdump")):
        raise ValueError("Capture requires sudo, tcpdump and GNU timeout on the Pi.")
    baseline = {key: row[-1] for key, row in snapshot(args.db).items()}
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], text=True, capture_output=True)
    start = time.time()
    folder = args.output / f"{int(start)}_{category}_{trial:02d}"
    folder.mkdir()
    rec = dict(category=category, trial=trial, start_time=start, started_utc=utc(start),
               expected=expected, status="pending", card_id="", observed="",
               pcap=str(folder / "traffic.pcap"), capture_status="unfinished",
               revision=rev.stdout.strip() or "unknown", test_mac=mac,
               before_counts=baseline, first_seen={})
    save(folder, rec)
    rec["capture_status"] = capture(folder, args.interface, mac, seconds, rec, args.db)
    rec["capture_end"] = time.time()
    save(folder, rec)
    print("Packet capture:", rec["capture_status"])
    review(folder, rec, args.db)


def review(folder, rec, database):
    sent = input("Did the planned stimulus actually run? yes / no / unsure: ").strip().lower()
    if sent == "no":
        if input("Confirm no stimulus was sent (type confirm): ").strip() == "confirm":
            rec.update(status="no stimulus", observed="Operator confirmed the example never ran.")
            save(folder, rec)
        return
    if sent != "yes":
        print("Kept pending until the operator confirms whether the stimulus ran.")
        return
    if input("Can you identify this trial's time and device? Type yes to score: ").strip() == "yes":
        score(folder, rec, database, rec["before_counts"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("data/soc_in_a_box.db"))
    parser.add_argument("--interface", default="eth0")
    parser.add_argument("--output", type=Path, default=Path.home() / "socbox-trials")
    args = parser.parse_args()
    os.umask(0o077)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / ".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("A recorder already has this output folder open.")
        while True:
            action = input("Choose check / record / resume / summary / quit: ").strip().lower()
            try:
                if action == "quit":
                    return
                if action == "check":
                    print("Live database:", args.db.resolve(), "| cards:", len(snapshot(args.db)))
                    print("Capture interface:", args.interface,
                          "| present:", (Path("/sys/class/net") / args.interface).exists())
                    print("Tools:", {x: shutil.which(x) for x in ("tcpdump", "timeout", "sudo")})
                elif action == "record":
                    run(args)
                    report(args.output)
                elif action == "resume":
                    for path in sorted(args.output.glob("*/trial.json")):
                        rec = json.loads(path.read_text())
                        if rec["status"] == "pending":
                            print("Pending:", rec["started_utc"], rec["expected"])
                            review(path.parent, rec, args.db)
                    report(args.output)
                elif action == "summary":
                    report(args.output)
            except (OSError, ValueError, sqlite3.Error) as e:
                print("Recorder:", e)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nSession ended. Use resume to review an interrupted trial.")
