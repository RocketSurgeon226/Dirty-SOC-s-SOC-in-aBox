#!/usr/bin/env bash
# Owner: Caleb — Refresh ET Open via suricata-update and authenticated URLhaus
# Python indicator lists via update_feeds.sh. URLhaus is not installed as rules.
# URLHAUS_AUTH_KEY is loaded from /etc/soc-in-a-box/urlhaus.env.
# Hourly schedule intentionally unchanged pending live-reload testing.
# Usage: sudo ./threat_intel/install_feed_timer.sh
set -euo pipefail

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "Run with sudo: sudo $0" >&2
        exit 1
    fi
}

install_units() {
    local root="$1"
    cat > /etc/systemd/system/socbox-feeds.service <<UNIT
[Unit]
Description=SOC-in-a-Box threat intel refresh
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
EnvironmentFile=-/etc/soc-in-a-box/urlhaus.env
ExecStart=/usr/bin/env suricata-update --reload-command "systemctl kill -s USR2 suricata.service"
ExecStart=${root}/threat_intel/update_feeds.sh ${root}
UNIT

    cat > /etc/systemd/system/socbox-feeds.timer <<'UNIT'
[Unit]
Description=Run SOC-in-a-Box threat intel refresh hourly

[Timer]
OnBootSec=5min
OnCalendar=hourly
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    systemctl daemon-reload
}

main() {
    require_root
    local root
    root="$(cd "$(dirname "$0")/.." && pwd)"
    install_units "$root"
    systemctl enable --now socbox-feeds.timer
    systemctl list-timers socbox-feeds.timer
}
main "$@"
