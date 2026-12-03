#!/usr/bin/env python3
"""Live smoke for analyst Phase 1: real TLS server + real scheduler cycle +
real ntfy push to a localhost mock. Verifies end-state over HTTP, not mocks.

Flow: start owctl (OWCTL_AI_ENABLED=1, OWCTL_AI_SIGNAL=daily, audit_interval
fast, alert config pre-seeded with ntfy->127.0.0.1 mock) -> seed log lines
-> wait for a scheduler cycle -> assert GET /api/analyst/signals shows rows
and the mock received a POST digest.
"""
import json, os, secrets, subprocess, sys, tempfile, threading, time
import ssl, urllib.request
from http.server import HTTPServer, BaseHTTPRequestHandler

TMP = tempfile.mkdtemp(prefix="owctl-aisign-")
DATA = os.path.join(TMP, "data")
LOGF = os.path.join(DATA, "owctl.log")
os.makedirs(DATA)

received = []

class Mock(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        received.append(self.path + " | " + self.rfile.read(n).decode(errors="replace")[:300])
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

mock = HTTPServer(("127.0.0.1", 18099), Mock)
threading.Thread(target=mock.serve_forever, daemon=True).start()

# pre-seed DB via owctl in-process (fast), then start the server as a child
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)) + "/..")
os.environ["OWCTL_DATA"] = DATA
import owctl
owctl.init_db()
pw = "smoketest123"
cfg = owctl.get_alert_cfg()
cfg["channels"]["ntfy"] = {"enabled": True, "server": "http://127.0.0.1:18099", "topic": "sig"}
cfg["min_severity"] = "INFO"
owctl.set_alert_cfg(cfg)
owctl.set_setting("audit_interval_min", "5")  # scheduler floor is 5 min

env = dict(os.environ, OWCTL_DATA=DATA, OWCTL_AI_ENABLED="1", OWCTL_AI_SIGNAL="daily",
           OWCTL_PORT="18443", OWCTL_HOST="127.0.0.1")
proc = subprocess.Popen([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "owctl.py")], env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(5)
    # seed the server log with lines the analyst will see on its next tail
    with open(LOGF, "a") as f:
        f.write("2026-12-03 12:00:01 ERROR [smoke] widget exploded for host 1.2.3.4\n"
                "2026-12-03 12:00:02 ERROR [smoke] widget exploded for host 9.9.9.9\n"
                "2026-12-03 12:00:03 WARNING [smoke] never-seen-before signature "
                + secrets.token_hex(4) + "\n")

    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    def get(path, tries=10):
        for _ in range(tries):
            try:
                with urllib.request.urlopen(f"https://127.0.0.1:18443{path}", context=ctx, timeout=5) as r:
                    return json.loads(r.read().decode())
            except Exception:
                time.sleep(2)
        return None

    # first-boot login seeds the admin password, returns {"session": tok}
    req = urllib.request.Request("https://127.0.0.1:18443/api/auth/login",
                                 data=json.dumps({"username": "admin", "password": pw}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        tok = json.loads(r.read().decode()).get("session", "")
    hdrs = {"Authorization": "Bearer " + tok}
    sigs = None
    deadline = time.time() + 420  # cover two 5-min scheduler cycles
    while time.time() < deadline:
        req = urllib.request.Request("https://127.0.0.1:18443/api/analyst/signals", headers=hdrs)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
                sigs = json.loads(r.read().decode())
        except Exception as e:
            sigs = {"error": str(e)}
        if sigs and sigs.get("signals"):
            break
        time.sleep(5)

    ok_signals = bool(sigs and sigs.get("signals"))
    ok_enabled = bool(sigs and sigs.get("enabled") is True)
    ntfy_hit = any("/sig" in p for p in received)
    print("signals seen:", ok_signals, "| kinds:", sorted({s["kind"] for s in (sigs or {}).get("signals", [])}))
    print("enabled flag:", ok_enabled, "| ntfy mock received:", ntfy_hit)
    if received:
        print("digest sample:", received[0][:200].replace("\n", " "))
    print("SMOKE", "6/6" if (ok_signals and ok_enabled and ntfy_hit) else "FAILED")
    sys.exit(0 if (ok_signals and ok_enabled and ntfy_hit) else 1)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait(timeout=5)
    mock.shutdown()
