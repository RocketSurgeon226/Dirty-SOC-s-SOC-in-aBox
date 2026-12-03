"""Owner: Aron — Flask app: serves pages and the alerts/devices/health API.

Run it (from the repo root):

    python3 dashboard/app.py                # real data: Brady's analysis service, else Suricata's eve.json
    python3 dashboard/app.py --demo         # fake data, works on any computer
    python3 dashboard/app.py --check        # report what the analysis-service connection found

Then open http://localhost:8080  (the host and port come from config/settings.yaml when it loads).

Pages:   /  (home)   /devices  (every device, rename)   /history  (handled alerts)   /setup  (name new devices)
         /privacy  (what we see)   /settings  (display settings, about this box, how to set it up)
API:     GET /api/state (everything)    GET /api/alerts   GET /api/devices   GET /api/health   GET /api/about
         POST /api/devices/<mac>/name   POST /api/devices/<mac>/skip
         POST /api/cards/<id>/ack ("Got it")   POST /api/cards/<id>/unack ("Not fixed yet")
         POST /api/cards/<id>/normal ("This is normal for this device")
         POST /api/mutes/remove {"device_key", "category"} (undo that, from the Devices page)
"""

import argparse
import os
import sys

from flask import Flask, jsonify, render_template, request, url_for

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import analysis_bridge as bridge  # noqa: E402  (needs HERE on the path first)
import dashboard_state as state  # noqa: E402

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4096  # names are tiny; refuse anything bigger
app.config["DEMO"] = os.environ.get("SOC_DEMO") == "1"
app.config["EVE_PATH"] = os.environ.get("SOC_EVE") or "/var/log/suricata/eve.json"


@app.context_processor
def versioned_static():
    """static_url('js/app.js') adds the file's change time, so browsers fetch a new copy after an edit."""
    def static_url(filename):
        try:
            v = int(os.path.getmtime(os.path.join(app.static_folder, filename)))
        except OSError:
            v = 0
        return url_for("static", filename=filename, v=v)
    return {"static_url": static_url}


def current_state():
    return state.build_state(app.config["DEMO"], app.config["EVE_PATH"])


# --- Pages --------------------------------------------------------------------

@app.get("/")
def index():
    return render_template("index.html")


@app.get("/devices")
def devices():
    return render_template("devices.html")


@app.get("/history")
def history():
    return render_template("history.html")


@app.get("/setup")
def setup():
    return render_template("setup.html")


@app.get("/privacy")
def privacy():
    return render_template("privacy.html")


@app.get("/settings")
def settings_page():
    return render_template("settings.html")


# --- Data ---------------------------------------------------------------------

@app.get("/api/state")
def api_state():
    return jsonify(current_state())


@app.get("/api/alerts")
def api_alerts():
    return jsonify(current_state()["alerts"])


@app.get("/api/devices")
def api_devices():
    return jsonify(current_state()["devices"])


@app.get("/api/health")
def api_health():
    return jsonify(current_state()["health"])


@app.get("/api/about")
def api_about():
    """Read-only facts about this box for the Settings page. Never includes the API key itself."""
    s = None if app.config["DEMO"] else bridge.settings()
    return jsonify({
        "demo": app.config["DEMO"],
        "settings_loaded": s is not None,
        "alerts_kept_days": s.retention.days if s else 30,
        "log_kept_days": 7,
        "ai_wording": ("on" if s.llm.usable else "no_key" if s.llm.enabled else "off") if s else "off",
        "port": s.dashboard.port if s else 8080,
    })


# --- Actions ------------------------------------------------------------------

@app.post("/api/devices/<mac>/name")
def api_name_device(mac):
    if not state.valid_mac(mac):
        return jsonify({"error": "not found"}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Bad request"}), 400
    saved, error = state.set_device_name(mac, data.get("name"), data.get("icon"))
    if error:
        return jsonify({"error": error}), 400
    return jsonify(saved)


@app.post("/api/devices/<mac>/skip")
def api_skip_device(mac):
    if not state.valid_mac(mac):
        return jsonify({"error": "not found"}), 404
    return jsonify(state.skip_device(mac))


@app.post("/api/cards/<alert_id>/ack")
def api_acknowledge(alert_id):
    """The household pressed "Got it" on a card."""
    return set_acknowledged(alert_id, True)


@app.post("/api/cards/<alert_id>/unack")
def api_unacknowledge(alert_id):
    """The household pressed "Not fixed yet" on a handled card (or Undo after "Got it")."""
    return set_acknowledged(alert_id, False)


@app.post("/api/cards/<alert_id>/normal")
def api_mark_normal(alert_id):
    """The household said this alert is normal for this device: stop showing it."""
    if not valid_alert_id(alert_id):
        return jsonify({"error": "not found"}), 404
    try:
        ok = state.mark_normal(alert_id)
    except Exception as e:
        print("mark_normal failed: %s" % e)
        return jsonify({"error": "Couldn't save that"}), 500
    return jsonify({"ok": bool(ok)}), (200 if ok else 404)


@app.post("/api/mutes/remove")
def api_unmute():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("device_key"), str) \
            or not isinstance(data.get("category"), str) or len(data["device_key"]) > 64:
        return jsonify({"error": "Bad request"}), 400
    ok = state.unmute(data["device_key"], data["category"])
    return jsonify({"ok": bool(ok)}), (200 if ok else 404)


def valid_alert_id(alert_id):
    return alert_id.replace("-", "").replace("_", "").replace(":", "").isalnum() and len(alert_id) <= 64


def set_acknowledged(alert_id, acknowledged):
    if not valid_alert_id(alert_id):
        return jsonify({"error": "not found"}), 404
    try:
        ok = state.set_acknowledged(alert_id, acknowledged, app.config["DEMO"], app.config["EVE_PATH"])
    except Exception as e:
        print("set_acknowledged failed: %s" % e)
        return jsonify({"error": "Couldn't save that"}), 500
    return jsonify({"ok": bool(ok)}), (200 if ok else 404)


@app.after_request
def no_cache_for_api(response):
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# --- Command line -------------------------------------------------------------

def main():
    p = argparse.ArgumentParser(description="SOC-In-a-Box dashboard")
    p.add_argument("--demo", action="store_true", help="use fake data (no Pi or Suricata needed)")
    p.add_argument("--check", action="store_true", help="report what the analysis-service connection found, then exit")
    p.add_argument("--eve", default=None, help="path to Suricata eve.json (default: from the settings)")
    p.add_argument("--host", default=None, help="address to listen on (default: from the settings, else all interfaces)")
    p.add_argument("--port", type=int, default=None, help="port (default: from the settings, else 8080)")
    args = p.parse_args()

    if args.check:
        print(bridge.check_report())
        return

    s = None
    if not args.demo:
        s = bridge.settings()
        if s is None:
            print("Note: analysis settings not loaded (%s); using defaults." % bridge._settings_cache.get("error"))
        try:
            bridge.start()
        except Exception as e:
            print("analysis_bridge.start() failed: %s" % e)

    app.config["DEMO"] = args.demo
    app.config["EVE_PATH"] = args.eve or (str(s.paths.eve_json) if s else app.config["EVE_PATH"])
    host = args.host or (s.dashboard.host if s else "0.0.0.0")
    port = args.port or (s.dashboard.port if s else 8080)
    print("Serving on http://%s:%d  (%s)" % (host, port, "DEMO data" if args.demo else "Suricata log " + app.config["EVE_PATH"]))
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    main()
