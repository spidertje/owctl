#!/usr/bin/env python3
"""Live smoke for the AI analyst (Phases 1+2): real TLS server + real scheduler
cycles + real ntfy push to a localhost mock + stub OpenAI model endpoint.
Verifies end-state over HTTP, not mocks.

Flow: start owctl (OWCTL_AI_ENABLED=1, OWCTL_AI_SIGNAL=daily, ntfy->mock) ->
login -> PUT /api/analyst/config (stub model, daily pass) -> seed log lines ->
wait for scheduler cycles -> assert signals, ntfy digest, config round-trip,
LAN-only refusal, probe, model-pass finding WITH resolvable evidence, AI push,
verdict POST.
"""
import json, os, re, secrets, subprocess, sys, tempfile, threading, time
import ssl, urllib.request
from http.server import HTTPServer, BaseHTTPRequestHandler

TMP = tempfile.mkdtemp(prefix="owctl-ai2-")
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

model_calls = []

class ModelMock(BaseHTTPRequestHandler):
    """Stub OpenAI-compatible endpoint: /v1/models probe + deterministic
    /v1/chat/completions that cites the FIRST evidence id from the prompt."""
    def do_GET(self):
        body = json.dumps({"data": [{"id": "stub-1"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(n).decode(errors="replace") or "{}")
        model_calls.append(payload)
        msgs = payload.get("messages", [])
        if "storyteller" in (msgs[0].get("content", "") if msgs else ""):
            body = json.dumps({"choices": [{"message": {"content":
                            "Weekly narrative: stub sees repeated widget signatures and one "
                            "resolved port conflict; fleet otherwise quiet."}}],
                               "usage": {"total_tokens": 120}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(body)
            return
        user = msgs[-1].get("content", "[]")
        ids = [int(x) for x in re.findall(r'"id":\s*(\d+)', user)]
        reply = {"findings": [{"title": "Smoke: correlated error signatures",
                               "body": "stub model: repeated widget-explosion signatures",
                               "severity": "HIGH", "confidence": 0.9,
                               "evidence": ids[:1] or [1]}]}
        body = json.dumps({"choices": [{"message": {"content": json.dumps(reply)}}],
                           "usage": {"total_tokens": 500}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass

modelmock = HTTPServer(("127.0.0.1", 18098), ModelMock)
threading.Thread(target=modelmock.serve_forever, daemon=True).start()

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
                        stdout=subprocess.DEVNULL, stderr=open(os.path.join(DATA, "server.log"), "ab"))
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

    def call(method, path, body):
        req = urllib.request.Request(f"https://127.0.0.1:18443{path}", method=method,
                                     data=json.dumps(body).encode(),
                                     headers=dict(hdrs, **{"Content-Type": "application/json"}))
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return json.loads(r.read().decode())

    # Phase 2 config BEFORE the first scheduler cycle: stub model, daily pass
    put = call("PUT", "/api/analyst/config",
               {"enabled": True, "base_url": "http://127.0.0.1:18098/v1",
                "api_key": "", "model_fast": "stub-1", "model_deep": "",
                "pass_schedule": "daily", "budget_tokens_day": 200000,
                "min_alert_confidence": 0.7})
    ok_put = put.get("ok") is True and put["config"]["pass_schedule"] == "daily"
    # public URL must be refused (LAN-only pin, over the real API)
    try:
        call("PUT", "/api/analyst/config", {"base_url": "http://8.8.8.8:1/v1"})
        ok_lan_refused = False
    except urllib.error.HTTPError as e:
        ok_lan_refused = e.code == 400
    req = urllib.request.Request("https://127.0.0.1:18443/api/analyst/config", headers=hdrs)
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        cg = json.loads(r.read().decode())
    ok_cfg_get = cg.get("env_enabled") is True and "api_key" not in cg["config"]
    probe = call("POST", "/api/analyst/config/test", {})
    ok_probe = probe.get("ok") is True and "stub-1" in (probe.get("models") or [])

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

    # the model pass runs in the SAME scheduler cycle right after the S1 tick
    findings = None
    f_deadline = time.time() + 120
    while time.time() < f_deadline:
        try:
            req = urllib.request.Request("https://127.0.0.1:18443/api/analyst/findings", headers=hdrs)
            with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
                findings = json.loads(r.read().decode())
        except Exception:
            findings = None
        if findings and findings.get("findings"):
            break
        time.sleep(5)
    f0 = (findings or {}).get("findings") or [{}]
    ok_finding = bool(f0) and f0[0].get("model") == "stub-1" and f0[0].get("severity") == "HIGH"
    ok_evidence = bool(f0[0].get("evidence_rows"))
    saw_evidence_ids = bool(model_calls) and '"id":' in (model_calls[-1].get("messages") or [{}])[-1].get("content", "")
    ok_ai_push = any("owctl AI" in p for p in received)
    if not ok_finding:
        # triage dump: what did the pass see / fail with?
        print("DIAG findings:", json.dumps(findings)[:300])
        print("DIAG cfg:", json.dumps(get("/api/analyst/config") or {})[:400])
        try:
            with open(os.path.join(DATA, "server.log"), "r", errors="replace") as fh:
                tail = fh.read()[-1500:]
            print("DIAG server tail:", tail.replace("\n", " | "))
        except OSError:
            pass
    ok_verdict = False
    try:
        ver = call("POST", "/api/analyst/finding/verdict", {"id": f0[0].get("id", 0), "verdict": "noise"})
        ok_verdict = ver.get("ok") is True
    except urllib.error.HTTPError as e:
        ok_verdict = False
        print("DIAG verdict HTTP", e.code)

    # Phase 3: story pass runs right after the findings pass in the same cycle;
    # the verdict above must show up in the measured-precision stats.
    stats = None
    s_deadline = time.time() + 60
    while time.time() < s_deadline:
        try:
            req = urllib.request.Request("https://127.0.0.1:18443/api/analyst/stats", headers=hdrs)
            with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
                stats = json.loads(r.read().decode())
        except Exception:
            stats = None
        if stats and stats.get("latest_story"):
            break
        time.sleep(5)
    ok_story = bool(stats and stats.get("latest_story")
                    and "Weekly narrative" in stats["latest_story"].get("text", ""))
    ok_precision = bool(stats and stats.get("stats", {}).get("noise", 0) >= 1
                        and stats["stats"].get("useful") == 0)

    checks = [("signals", ok_signals), ("enabled flag", ok_enabled), ("ntfy digest", ntfy_hit),
              ("config PUT round-trip", ok_put), ("public URL refused 400", ok_lan_refused),
              ("config GET masked+gated", ok_cfg_get), ("model probe", ok_probe),
              ("model saw digest evidence ids", saw_evidence_ids),
              ("model-pass finding stored", ok_finding), ("finding evidence resolves", ok_evidence),
              ("AI finding pushed to ntfy", ok_ai_push), ("verdict POST", ok_verdict),
              ("story pass stored + escaped", ok_story), ("measured precision from verdict", ok_precision)]
    npass = sum(1 for _, ok in checks if ok)
    print("model calls stubbed:", len(model_calls), "| ntfy pushes:", len(received))
    for label, ok in checks:
        print(("PASS" if ok else "FAIL"), label)
    print("SMOKE", f"{npass}/{len(checks)}")
    sys.exit(0 if npass == len(checks) else 1)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait(timeout=5)
    mock.shutdown()
    modelmock.shutdown()
