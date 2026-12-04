#!/usr/bin/env python3
"""checks_analyst.py — Phase 1 of docs/AI-ANALYSER.md (deterministic S1 digest).

Pins:
1. normalize_sig stability (IPs/numbers/quoted values collapse).
2. offline_burst / zscore pure decisions.
3. Server-log tail: incremental cursor, dedup, re-fire only on new lines,
   rotation/truncate reset (offset > size restarts).
4. log_entries source: cursor, new-signals emitted once.
5. offline_burst source fires on an out-of-band device.
6. Cadence + alert_log bookkeeping for the digest push (no channels ->
   sent False but alert_log still gets the INFO row).
7. Master gate: OWCTL_AI_ENABLED unset -> tick skips entirely.
"""

import os, sys, tempfile
from pathlib import Path
from datetime import datetime, timezone, timedelta

tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = os.path.join(tmp, "data")
os.environ.setdefault("OWCTL_ALLOW_OPEN", "1")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import owctl  # noqa: E402

owctl.init_db()

PASS = FAIL = 0

def check(label, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {label}")
    else:
        FAIL += 1
        print(f"FAIL {label} :: {detail}")

def signals(kind=None):
    w = "WHERE kind=?" if kind else ""
    p = (kind,) if kind else ()
    return owctl.q(f"SELECT * FROM ai_digest {w} ORDER BY id", p)

# ── 1. normalize_sig ───────────────────────────────────────────────────────
a = owctl.normalize_sig("SSH connect to 192.168.30.1:22 timed out")
b = owctl.normalize_sig("SSH connect to 10.0.0.7:22 timed out")
check("sig collapses IPs/numbers", a == b, f"{a!r} vs {b!r}")
c = owctl.normalize_sig("proto='dhcpv6' for iface wan6 attempt 4")
d = owctl.normalize_sig('proto="dhcp6" for iface wan6 attempt 9')
check("sig collapses quoted values", c == d, f"{c!r} vs {d!r}")
check("sig distinguishes different text",
      owctl.normalize_sig("disk full") != owctl.normalize_sig("disk missing"))

# ── 2. pure decisions ──────────────────────────────────────────────────────
check("offline_burst fires on outlier", owctl.offline_burst([0]*14, 5))
check("offline_burst quiet on normal", not owctl.offline_burst([0]*14, 1))
check("offline_burst needs min_count", not owctl.offline_burst([0]*14, 2))
check("zscore empty stats -> 0", owctl.zscore([], 3) == 0.0)
check("zscore std=0 guarded", abs(owctl.zscore([0]*7, 3) - 3.0) < 1e-9)

# ── 3. server-log tail cursor ─────────────────────────────────────────────
logfile = os.path.join(tmp, "srv.log")
with open(logfile, "w") as f:
    f.write("2026-12-03 01:00:00 ERROR [owctl] widget failed for host 1.2.3.4\n"
            "2026-12-03 01:00:05 ERROR [owctl] widget failed for host 5.6.7.8\n"
            "2026-12-03 01:00:07 INFO [owctl] nothing to see\n")
_real_log_path = owctl.LOG_PATH
owctl.LOG_PATH = logfile

r1 = owctl.analyst_cycle()
ns = signals("new_signature")
check("new_signature emitted once per unique sig (dup lines deduped)",
      len(ns) == 1 and ns[0]["count"] == 2, f"{len(ns)} rows: {[s['sig'] for s in ns]}")
r2 = owctl.analyst_cycle()
check("cursor: second pass sees nothing new", r2["signals"] == 0, str(r2))
with open(logfile, "a") as f:
    f.write("2026-12-03 01:00:09 WARNING [owctl] brand new signature zzz\n")
r3 = owctl.analyst_cycle()
check("tail: appended line processed only once", r3["signals"] == 1
      and signals("new_signature")[-1]["sig"].find("zzz") >= 0, str(r3))
# rotation/truncate: shrink the file -> offset reset, no crash
with open(logfile, "w") as f:
    f.write("2026-12-03 01:00:11 ERROR [owctl] after rotate\n")
r4 = owctl.analyst_cycle()
check("truncated log restarts cleanly", r4["signals"] >= 1, str(r4))
owctl.LOG_PATH = _real_log_path

# ── 4. log_entries source ─────────────────────────────────────────────────
owctl.execute("INSERT INTO log_entries(ts,device_id,device_name,facility,severity,message) "
              "VALUES(?,?,?,?,?,?)",
              (owctl.now(), None, "devA", "daemon", "err", "flash write error on block #4"))
r5 = owctl.analyst_cycle()
check("log_entries err row fires new_signature",
      any("flash write error" in s["message"] for s in signals("new_signature")), str(r5))
r6 = owctl.analyst_cycle()
check("log_entries cursor: no re-fire", r6["signals"] == 0, str(r6))

# ── 5. offline_burst source ───────────────────────────────────────────────
owctl.execute("INSERT INTO devices(name,host,access) VALUES(?,?,?)", ("an-dev", "10.9.9.9", "ssh"))
did = owctl.q("SELECT id FROM devices WHERE host='10.9.9.9'")[0]["id"]
now = datetime.now(timezone.utc)
for i in range(5):
    t = (now - timedelta(minutes=10 * (i + 1))).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    owctl.execute("INSERT INTO offline_events(device_id,device_name,went_offline) VALUES(?,?,?)",
                  (did, "an-dev", t))
r7 = owctl.analyst_cycle()
ob = signals("offline_burst")
check("offline_burst fires on 5-in-24h vs quiet baseline",
      any(s["device_id"] == did for s in ob), f"signals={r7} rows={[(s['device_id'], s['message']) for s in ob]}")

# ── 6. cadence + alert_log bookkeeping (no channels configured) ───────────
os.environ["OWCTL_AI_ENABLED"] = "1"
os.environ["OWCTL_AI_SIGNAL"] = "daily"
owctl.set_setting("analyst_digest_last_ts", "0")
tick = owctl.analyst_signal_tick()
al = owctl.q("SELECT * FROM alert_log WHERE rule_id='analyst-digest'")
check("tick pushes digest on cadence (logged even with no channels)",
      len(al) == 1 and al[0]["severity"] == "INFO", str(tick))
check("digest body made it into alert_log", "signal" in (al[0]["message"] if al else "").lower(),
      al[0]["message"] if al else "no row")
# second tick same day: cadence gate keeps it silent
tick2 = owctl.analyst_signal_tick()
al2 = owctl.q("SELECT * FROM alert_log WHERE rule_id='analyst-digest'")
check("cadence gate: no second digest same day", len(al2) == 1, str(tick2))

# ── 7. master gate ────────────────────────────────────────────────────────
os.environ["OWCTL_AI_ENABLED"] = "0"
gate = owctl.analyst_signal_tick()
check("disabled -> tick skips", gate.get("skipped") is not None or gate == {}, str(gate))

# ── 8. Phase 2: model config validation ──────────────────────────────────
v = owctl.validate_analyst_cfg({"base_url": "http://127.0.0.1:3001/v1",
                                "model_fast": "m", "pass_schedule": "daily"})
check("loopback base_url accepted", v["base_url"] == "http://127.0.0.1:3001/v1")
try:
    owctl.validate_analyst_cfg({"base_url": "http://8.8.8.8:1234/v1"})
    check("public base_url refused (LAN-only pin)", False, "no exception")
except ValueError:
    check("public base_url refused (LAN-only pin)", True)
os.environ["OWCTL_AI_ALLOW_CLOUD"] = "1"
try:
    owctl.validate_analyst_cfg({"base_url": "http://8.8.8.8:1234/v1"})
    check("OWCTL_AI_ALLOW_CLOUD=1 permits public base_url", True)
except ValueError:
    check("OWCTL_AI_ALLOW_CLOUD=1 permits public base_url", False)
del os.environ["OWCTL_AI_ALLOW_CLOUD"]
for bad, why in (("ftp://127.0.0.1/x", "scheme"), ("http://", "no host")):
    try:
        owctl.validate_analyst_cfg({"base_url": bad})
        check(f"base_url {why} refused", False, bad)
    except ValueError:
        check(f"base_url {why} refused", True)
try:
    owctl.validate_analyst_cfg({"pass_schedule": "hourly"})
    check("bad pass_schedule refused", False)
except ValueError:
    check("bad pass_schedule refused", True)
v = owctl.validate_analyst_cfg({"budget_tokens_day": 5, "min_alert_confidence": 9})
check("budget clamped to floor", v["budget_tokens_day"] == 1000)
check("confidence clamped to 1.0", v["min_alert_confidence"] == 1.0)

# api_key round-trip: set, then PUT with empty key keeps stored key; GET never leaks
# (since the at-rest encryption commit, the raw row holds only enc.v1. — assert
# via the decrypted view, which is exactly what the model client receives)
owctl.set_analyst_cfg({"api_key": "sekret-123"})
owctl.set_analyst_cfg({"model_fast": "m2"})
check("empty-key PUT keeps stored api_key", owctl.analyst_cfg()["api_key"] == "sekret-123",
      owctl.get_setting("analyst_cfg", ""))
pub = owctl.analyst_cfg_public() if hasattr(owctl, "analyst_cfg_public") else \
    __import__("owctl.analyst", fromlist=["x"]).analyst_cfg_public()
check("public config never contains api_key", "api_key" not in pub and pub.get("api_key_set") is True)

# ── 9. citation gate (pure) ───────────────────────────────────────────────
kept, dropped = owctl.validate_model_findings(
    {"findings": [
        {"title": "ok", "body": "b", "severity": "high", "confidence": 0.8, "evidence": [1]},
        {"title": "fabricated", "body": "b", "severity": "HIGH", "confidence": 0.9, "evidence": [999]},
        {"title": "uncited", "body": "b", "severity": "HIGH", "confidence": 0.9},
        {"title": "bad sev", "body": "b", "severity": "EXTREME", "confidence": 0.9, "evidence": [1]},
        {"title": "no conf", "body": "b", "severity": "LOW", "evidence": [1]},
        {"title": "str ids", "body": "b", "severity": "LOW", "confidence": 0.5, "evidence": ["1"]},
    ]}, {1, 2})
check("cited finding kept", len(kept) == 1 and kept[0]["severity"] == "HIGH")
check("fabricated/uncited/bad-schema findings discarded (never downgraded)", dropped == 5, str(dropped))
many = {"findings": [{"title": f"t{i}", "body": "b", "severity": "LOW",
                      "confidence": 0.5, "evidence": [1]} for i in range(9)]}
kept9, dropped9 = owctl.validate_model_findings(many, {1})
check("max 5 findings per pass", len(kept9) == 5 and dropped9 == 4)
an = __import__("owctl.analyst", fromlist=["x"])
check("_extract_json survives prose fences",
      an._extract_json('Sure! ```json\n{"findings": []}\n``` done') == {"findings": []})
check("_extract_json refuses garbage", an._extract_json("no json here") is None)

# ── 10. end-to-end model pass against a stub OpenAI server ────────────────
import http.server, json as _json, threading

_digest_ids = []
for i in range(2):
    owctl.execute("INSERT INTO ai_digest(ts,source,device_id,device_name,kind,sig,message,count,meta) "
                  "VALUES(?,?,?,?,?,?,?,?,?)",
                  (owctl.now(), "analyst", None, "fleet", "new_signature", f"s{i}", f"signal {i}", 1, "{}"))
    _digest_ids.append(owctl.q("SELECT MAX(id) m FROM ai_digest")[0]["m"])

_reply = {"findings": [
    {"title": "Real signal cluster", "body": "two new signatures in one night",
     "severity": "HIGH", "confidence": 0.9, "evidence": _digest_ids},
    {"title": "Hallucinated", "body": "made up", "severity": "CRITICAL",
     "confidence": 0.99, "evidence": [999999]},
]}

class _Stub(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = _json.dumps({"choices": [{"message": {"content": _json.dumps(_reply)}}],
                            "usage": {"total_tokens": 123}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

_srv = http.server.HTTPServer(("127.0.0.1", 0), _Stub)
_port = _srv.server_address[1]
threading.Thread(target=_srv.serve_forever, daemon=True).start()

os.environ["OWCTL_AI_ENABLED"] = "1"
owctl.set_analyst_cfg({"base_url": f"http://127.0.0.1:{_port}/v1",
                       "model_fast": "stub-model", "pass_schedule": "daily"})
owctl.set_setting("analyst_ai_last_ts", "0")
owctl.set_setting(an._tokens_key(), "0")
res = owctl.analyst_ai_tick()
_srv.shutdown()
check("tick ran model pass", res.get("inserted") == 1, str(res))
check("citation gate dropped the fabricated finding in-line", res.get("dropped") == 1, str(res))
check("tokens metered from usage field", an.tokens_used_today() == 123, str(an.tokens_used_today()))
rows = owctl.q("SELECT * FROM ai_findings ORDER BY id")
check("finding stored with evidence + model name",
      len(rows) == 1 and rows[0]["model"] == "stub-model" and _json.loads(rows[0]["evidence"]) == _digest_ids,
      str(rows))
al_ai = owctl.q("SELECT * FROM alert_log WHERE rule_id='analyst-ai'")
check("HIGH + conf>=threshold pushed to alert_log", len(al_ai) == 1 and al_ai[0]["severity"] == "HIGH", str(al_ai))

# cadence slot burned once; rerun -> cadence skip
res2 = owctl.analyst_ai_tick()
check("cadence gate on AI pass (no second run same day)", res2.get("skipped") == "cadence", str(res2))

# dedup: same title within 7 days -> not re-inserted
owctl.set_setting("analyst_ai_last_ts", "0")
_srv2 = http.server.HTTPServer(("127.0.0.1", 0), _Stub)
threading.Thread(target=_srv2.serve_forever, daemon=True).start()
owctl.set_analyst_cfg({"base_url": f"http://127.0.0.1:{_srv2.server_address[1]}/v1",
                       "model_fast": "stub-model", "pass_schedule": "daily"})
res3 = owctl.analyst_ai_tick()
_srv2.shutdown()
check("dedup_key blocks re-report within 7 days",
      res3.get("dupes") == 1 and res3.get("inserted") == 0
      and owctl.q("SELECT COUNT(*) n FROM ai_findings")[0]["n"] == 1, str(res3))

# budget gate: usage already over budget -> skip before any model call
owctl.set_setting("analyst_ai_last_ts", "0")
owctl.set_setting(an._tokens_key(), "999999")
owctl.set_analyst_cfg({"base_url": f"http://127.0.0.1:{_srv2.server_address[1]}/v1",
                       "model_fast": "stub-model", "pass_schedule": "daily",
                       "budget_tokens_day": 1000})
res4 = owctl.analyst_ai_tick()
check("token budget gates the pass", res4.get("skipped") == "token budget", str(res4))
owctl.set_analyst_cfg({"pass_schedule": "never"})
check("pass_schedule=never disables", owctl.analyst_ai_tick().get("skipped") == "pass not configured")

# ── 11. route-level surface (starlette TestClient, OWCTL_ALLOW_OPEN=1) ────
from starlette.testclient import TestClient
tc = TestClient(owctl.app)
fid = owctl.q("SELECT id FROM ai_findings ORDER BY id LIMIT 1")[0]["id"]
r = tc.post("/api/analyst/finding/verdict", json={"id": fid, "verdict": "noise"})
# NB owctl.execute returns lastrowid, not rowcount — the route must exist-check
check("verdict route updates an existing finding", r.status_code == 200 and r.json().get("ok") is True,
      f"{r.status_code} {r.text[:120]}")
check("verdict persisted",
      owctl.q("SELECT verdict FROM ai_findings WHERE id=?", (fid,))[0]["verdict"] == "noise")
check("verdict route 404s on unknown id",
      tc.post("/api/analyst/finding/verdict", json={"id": 999999, "verdict": "useful"}).status_code == 404)
check("verdict route 400s on bad verdict",
      tc.post("/api/analyst/finding/verdict", json={"id": fid, "verdict": "meh"}).status_code == 400)
rg = tc.get("/api/analyst/findings")
check("findings route embeds evidence_rows",
      rg.status_code == 200 and rg.json()["findings"] and rg.json()["findings"][0].get("evidence_rows"),
      rg.text[:200])

# ── 12. api_key encrypted at rest (device-cred machinery, enc.v1.) ────────
import json as _json12
_FULL = {"enabled": True, "base_url": "http://127.0.0.1:9/v1", "model_fast": "m1",
         "model_deep": "", "pass_schedule": "never", "budget_tokens_day": 50000,
         "min_alert_confidence": 0.7}
owctl.set_analyst_cfg(dict(_FULL, api_key="sv-k1"))
_raw = lambda: owctl.get_setting("analyst_cfg", "")
check("PUT stores api_key NOT plaintext", "sv-k1" not in _raw() and "enc.v1." in _raw(), _raw()[:80])
check("api_key decrypts back for the client", owctl.analyst_cfg()["api_key"] == "sv-k1")
owctl.set_analyst_cfg(dict(_FULL, api_key=""))
check("blank PUT keeps the stored (encrypted) key",
      "sv-k1" not in _raw() and owctl.analyst_cfg()["api_key"] == "sv-k1")
owctl.set_setting("analyst_cfg", _json12.dumps(dict(_FULL, api_key="legacy-k9")))
check("legacy plaintext self-migrates on first read",
      owctl.analyst_cfg()["api_key"] == "legacy-k9"
      and "legacy-k9" not in _raw() and "enc.v1." in _raw())
check("PUT response still exposes no api_key",
      "api_key" not in owctl.analyst_cfg_public() and owctl.analyst_cfg_public()["api_key_set"])

# ── 13. Phase 3: precision gate, story pass, stats ────────────────────────
check("suppression decision pure (2 noise / 0 useful)", an._key_suppressed({"useful": 0, "noise": 2}) is True)
check("suppression decision pure (2 noise / 1 useful)", an._key_suppressed({"useful": 1, "noise": 2}) is False)
check("suppression decision pure (1 noise)", an._key_suppressed({"useful": 0, "noise": 1}) is False)
check("suppression decision pure (3 noise / 1 useful)", an._key_suppressed({"useful": 1, "noise": 3}) is True)

# seed two OLD 'noise'-judged rows for the §10 stub's title AND age the live
# §10 row out of the 7-day dedup window — so what stops the re-insert is the
# verdict gate, not dedup (the real production flow: window expires, model
# re-proposes, the owner's earlier 'noise' verdicts suppress it)
_old_ts = "2020-01-01 00:00:00"
owctl.execute("UPDATE ai_findings SET ts=? WHERE dedup_key='real signal cluster'", (_old_ts,))
for _ in range(2):
    owctl.execute("INSERT INTO ai_findings(ts,device_id,device_name,severity,title,"
                  "body,evidence,confidence,model,dedup_key,verdict) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (_old_ts, None, "fleet", "HIGH", "Real signal cluster", "old",
                   "[]", 0.9, "stub-model", "real signal cluster", "noise"))
owctl.set_setting("analyst_ai_last_ts", "0")
owctl.set_setting(an._tokens_key(), "0")
_srv3 = http.server.HTTPServer(("127.0.0.1", 0), _Stub)
threading.Thread(target=_srv3.serve_forever, daemon=True).start()
owctl.set_analyst_cfg({"base_url": f"http://127.0.0.1:{_srv3.server_address[1]}/v1",
                       "model_fast": "stub-model", "model_deep": "stub-deep",
                       "pass_schedule": "daily", "story_schedule": "weekly",
                       "budget_tokens_day": 50000})
res5 = owctl.analyst_ai_tick()
_srv3.shutdown()
check("verdict-suppressed key: kept but not inserted",
      res5.get("suppressed") == 1 and res5.get("inserted") == 0, str(res5))

# precision measured from verdicts
prec = owctl.analyst_precision()
check("precision counts useful+noise and flags the suppressed key",
      prec["noise"] >= 2 and "real signal cluster" in prec["suppressed"]
      and isinstance(prec["precision"], float) and 0.0 <= prec["precision"] <= 1.0, str(prec))

# story pass: plain-text reply, prefers model_deep
class _StubTxt(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = _json.dumps({"choices": [{"message": {"content":
                        "Fleet quiet; AP-1 drops correlate with client renewals."}}],
                            "usage": {"total_tokens": 77}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

_srv4 = http.server.HTTPServer(("127.0.0.1", 0), _StubTxt)
threading.Thread(target=_srv4.serve_forever, daemon=True).start()
owctl.set_analyst_cfg({"base_url": f"http://127.0.0.1:{_srv4.server_address[1]}/v1",
                       "model_fast": "stub-model", "model_deep": "stub-deep",
                       "pass_schedule": "never", "story_schedule": "weekly",
                       "budget_tokens_day": 50000})
sres = owctl.analyst_story_tick()
_srv4.shutdown()
check("story pass stored", sres.get("stored") is True, str(sres))
stor = owctl.q("SELECT * FROM ai_stories")
check("story used model_deep and kept the text",
      len(stor) == 1 and stor[0]["model"] == "stub-deep" and "AP-1" in stor[0]["text"], str(stor))
al_st = owctl.q("SELECT * FROM alert_log WHERE rule_id='analyst-story'")
check("story pushed as INFO analyst-story", len(al_st) == 1 and al_st[0]["severity"] == "INFO", str(al_st))
check("story cadence gate", owctl.analyst_story_tick().get("skipped") == "cadence")
owctl.set_analyst_cfg({"story_schedule": "never", "base_url": "http://127.0.0.1:1/v1",
                       "model_fast": "stub-model"})
check("story_schedule=never disables", owctl.analyst_story_tick().get("skipped") == "story not configured")

sroute = tc.get("/api/analyst/stats")
check("stats route: stats + latest story",
      sroute.status_code == 200 and "precision" in sroute.json()["stats"]
      and sroute.json()["latest_story"], str(sroute.text[:160]))

# ── surface ───────────────────────────────────────────────────────────────
check("hasattr owctl.analyst_* attached",
      all(hasattr(owctl, n) for n in ("analyst_signal_tick", "analyst_cycle", "normalize_sig")))

print(f"\n{PASS}/{PASS+FAIL} checks passed")
sys.exit(1 if FAIL else 0)
