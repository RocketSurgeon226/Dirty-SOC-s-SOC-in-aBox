# False-positive baseline: Nov 19–26, 2026

**Window:** Thu, Nov 19, 4:22 PM CST to Thu, Nov 26, 4:22 PM CST (7 days)
**Network:** Adam's apartment. The switch mirrors the PC port and the Wi-Fi access point to the Pi. The apartment was mostly empty that week, so this measures always-on devices, not a busy household.
**Setup:** No rule tuning during the week. Hourly ET Open rule updates ran normally (53,577 rules at the start, 53,611 at the end). The URLhaus malicious domain and IP lists were frozen at Oct 21. abuse.ch retired both download links (HTTP 410), and the hourly refresh failed every run after that, so the malicious-contact detector used Oct 21 lists all week. That doesn't change this result, since a clean network shouldn't produce malicious-contact cards.
**Proposal target:** fewer than 5 unexplained alerts per day after tuning.

## Result

10 cards in 7 days, all medium. All 10 were explained, so there were **0 unexplained cards a day**.
`analysis/count_cards.py`: 10 cards, 578 alerts including repeats folded into those cards.

| Day (CST) | Cards | Explained | Unexplained | Cause |
|---|---|---|---|---|
| Thu, Nov 19 (from 4:22 PM) | 3 | 3 | 0 | Adam's PC, outbound volume ×2 (lab-note screenshot uploads). Fire TV, outbound volume ×1. |
| Fri, Nov 20 | 6 | 6 | 0 | Fire TV: outbound volume ×3 (YouTube streaming) and port scan ×1 (Jellyfin app). Pi: outbound volume ×2 (Pi Connect remote session). |
| Sat, Nov 21 | 0 | 0 | 0 | |
| Sun, Nov 22 | 1 | 1 | 0 | Pi: outbound volume ×1 (Pi Connect remote session). |
| Mon, Nov 23 to Thu, Nov 26 | 0 | 0 | 0 | |
| **Total** | **10** | **10** | **0** | |

By category: outbound volume 9, port scan 1. There were no tracker DNS, new device, plaintext credential, or malicious contact cards.

## How each card was explained

- **Fire TV (5 cards).** It first showed as "Unrecognized device." It was identified through Adam's OPNsense firewall/router DHCP leases and its DNS lookups, which were Amazon, Fire TV apps and YouTube.
  - The outbound cards came from about 172 MB sent to a YouTube server on Nov 20. Those are the acknowledgments a TV sends back while streaming video for hours.
  - The port-scan card was a burst of SYNs to a single port (Jellyfin, 8096) from Adam's Jellyfin app.
- **Pi (3 cards).** It sent 20–94 MB in 5 minutes, compared with about 50 KB normally. About 115 MB went to `turn3.raspberrypi.com`, the relay for Pi Connect screen sharing, during Adam's remote check-ins.
- **Adam's PC (2 cards).** It sent 11–15 MB in 5 minutes, 6–9× its usual rate, while Adam was documenting the baseline start. The raw log for that day had already rotated out, so this explanation comes from Adam's recollection.

## Tuning from this baseline

| Rule | Owner | Problem | Fix |
|---|---|---|---|
| Port scan (`sensor/suricata/rules/port_scan.rules`) | Adam | Counts 30 SYNs in 10 s to any port, so app bursts to one service look like scans. A slow `nmap -T2` scan stayed under the threshold. | Skip common home-service ports. Add a slow-sweep rule (100 SYNs in 60 s). |
| Outbound volume | Brady | The ratio alone fires on streaming acknowledgments and on small uploads (11 MB). | Skip download-heavy devices (`bytes_toserver` vs `bytes_toclient`). Add a minimum size. |
| Tracker DNS | Caleb | No cards at more than 20 lookups in 5 minutes all week. | Set the threshold using this baseline's data. |
| URLhaus feed (`threat_intel/feeds.yaml`) | Caleb | Both download links return 410 Gone since about Oct 21, so the lists are stale and nothing warned anyone. | Switch to the authenticated abuse.ch downloads (free Auth-Key, kept out of the repo). Add a warning when the lists are more than 2 days old. |

After tuning, a short re-run (2–3 days) will give the "after tuning" number.

## Sensor health over the week

| | Start (Nov 19) | End (Nov 27) |
|---|---|---|
| Last boot | Nov 17, 2:35 PM | Nov 17, 2:35 PM (no reboots) |
| Devices | 22 | 22 |
| Disk | 13% | 13% |
| Undervoltage events since boot | 7,463 | 15,721 (about 42 an hour) |

The Pi needs the official 27 W supply. The undervoltage didn't stop capture, but `throttled=0x50000` shows the Pi slowed itself down at some point.

The all-time card total fell from 96 to 86 because cards older than 30 days are deleted (`retention.days: 30`). The baseline cards will be purged in late December, so the end-of-baseline database backup is the record.

## Files

- `daily/2026-11-19.txt` to `daily/2026-11-26.txt`: Suricata alert signatures counted per day from the rotated `eve.json.1`. The Nov 19 file covers 4:22 PM to midnight.
- `snapshot-start.txt`, `snapshot-end.txt`: sensor state at the start and end.
- Raw `eve.json` logs and the database backup are kept off the repo because they contain household traffic.
