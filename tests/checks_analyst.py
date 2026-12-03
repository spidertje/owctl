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

# ── surface ───────────────────────────────────────────────────────────────
check("hasattr owctl.analyst_* attached",
      all(hasattr(owctl, n) for n in ("analyst_signal_tick", "analyst_cycle", "normalize_sig")))

print(f"\n{PASS}/{PASS+FAIL} checks passed")
sys.exit(1 if FAIL else 0)
