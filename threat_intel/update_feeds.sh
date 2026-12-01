#!/usr/bin/env bash
# Owner: Caleb — Download authenticated URLhaus exports and build Python reputation lists.
set -euo pipefail
ROOT="$(cd "${1:-$(dirname "$0")/..}" && pwd)"
TI="$ROOT/threat_intel"
FEEDS="$TI/feeds.yaml"
mkdir -p "$TI"
command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }
command -v awk >/dev/null || { echo "awk is required" >&2; exit 1; }
[[ -s "$FEEDS" ]] || { echo "Missing feed configuration: $FEEDS" >&2; exit 1; }
[[ -n "${URLHAUS_AUTH_KEY:-}" ]] || {
  echo "URLHAUS_AUTH_KEY is not set. Configure it in /etc/soc-in-a-box/urlhaus.env." >&2
  exit 1
}
# Avoid accidentally treating a malformed key as part of a URL.
[[ "$URLHAUS_AUTH_KEY" =~ ^[A-Za-z0-9_-]+$ ]] || { echo "URLHAUS_AUTH_KEY contains unexpected characters" >&2; exit 1; }
feed_file() { awk -v key="$1:" '$1 == key {print $2; exit}' "$FEEDS"; }
DOMAIN_FILE="$(feed_file urlhaus_domains)"
URL_FILE="$(feed_file urlhaus_urls)"
[[ -n "$DOMAIN_FILE" && -n "$URL_FILE" ]] || { echo "Missing URLhaus export filename in $FEEDS" >&2; exit 1; }
BASE="https://urlhaus-api.abuse.ch/v2/files/exports/$URLHAUS_AUTH_KEY"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fetch() { curl --fail --location --silent --show-error --max-time 180 "$1" -o "$2"; }
valid_text_export() {
  local f="$1"
  [[ -s "$f" ]] || { echo "Refusing empty URLhaus export: $f" >&2; return 1; }
  if grep -Eqi '<html|<!doctype html|access denied|unauthorized|invalid auth|not found|error 4[0-9][0-9]' "$f"; then
    echo "Downloaded URLhaus content looks like an error page: $f" >&2
    return 1
  fi
}

# Current abuse.ch authenticated file-export API. Auth-Key is embedded only in
# the request URL and never written to feeds.yaml, logs, or generated files.
fetch "$BASE/$DOMAIN_FILE" "$TMP/urlhaus-hosts.txt"
fetch "$BASE/$URL_FILE" "$TMP/urlhaus-urls.txt"
valid_text_export "$TMP/urlhaus-hosts.txt"
valid_text_export "$TMP/urlhaus-urls.txt"

# Normalize Windows CRLF exports before parsing
sed -i 's/\r$//' "$TMP/urlhaus-hosts.txt" "$TMP/urlhaus-urls.txt

# Hostfile format: IP hostname [aliases]. Keep only domain names.
awk ' /^[[:space:]]*#/ {next} NF >= 2 {for (i=2; i<=NF; i++) {d=tolower($i); if (d !~ /^localhost$/ && d !~ /^[0-9.]+$/ && d !~ /^\[/ && d ~ /^[a-z0-9._-]+$/) print d}}' \
  "$TMP/urlhaus-hosts.txt" | sed 's/\.$//' | sort -u > "$TMP/malicious_domains.txt"
[[ -s "$TMP/malicious_domains.txt" ]] || { echo "URLhaus domain export was empty/invalid; keeping previous lists" >&2; exit 1; }

# Plain-text export is one URL per line. Extract IPv4 literals only; an empty
# IP list is acceptable when no listed malware URL uses a raw IPv4 host.
if ! grep -Eo '^https?://[0-9]{1,3}(\.[0-9]{1,3}){3}' "$TMP/urlhaus-urls.txt" \
    | sed -E 's#^https?://##' \
    | awk -F. 'NF == 4 && $1 <= 255 && $2 <= 255 && $3 <= 255 && $4 <= 255' \
    | sort -u > "$TMP/malicious_ips.txt"; then
  :
fi

# Install only after both authenticated exports and the required domain list pass.
chmod 644 "$TMP/malicious_domains.txt" "$TMP/malicious_ips.txt"
mv "$TMP/malicious_domains.txt" "$TI/malicious_domains.txt"
mv "$TMP/malicious_ips.txt" "$TI/malicious_ips.txt"
# Dashboard freshness is based on this timestamp, written only after both files install.
python3 - "$TI/feed_status.json" <<'PY'
import json, os, sys, tempfile
from datetime import datetime, timezone
path = sys.argv[1]
data = {"urlhaus_last_success": datetime.now(timezone.utc).isoformat(), "feeds": ["malicious_domains.txt", "malicious_ips.txt"]}
fd, tmp = tempfile.mkstemp(prefix="feed-status-", dir=os.path.dirname(path), text=True)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
finally:
    if os.path.exists(tmp): os.unlink(tmp)
PY
chmod 644 "$TI/feed_status.json"
echo "Updated URLhaus indicators: $(wc -l < "$TI/malicious_domains.txt") domains, $(wc -l < "$TI/malicious_ips.txt") raw IPv4 addresses."
