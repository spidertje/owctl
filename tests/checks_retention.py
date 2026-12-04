#!/usr/bin/env python3
"""checks_retention.py — _prune_retention() coverage regression.

Guards the audit fix that extended pruning from 5 tables to 11
(and now 13 with bandwidth_samples + device_logs).

Two failure modes this pins down:
1. offline_events has NO ts column (it uses went_offline) — the original
   extension used `WHERE ts < ?` for every table and the OperationalError
   aborted the whole prune via the outer try/except.
2. One table's hiccup must not abort the remaining tables' pruning.

Seeds old + fresh rows in every covered table, runs the real
_prune_retention(), asserts old rows are gone and fresh rows survive.
"""

import os, sys, tempfile
from pathlib import Path

# import owctl with a temp OWCTL_DATA so we never touch the real DB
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


OLD = "2020-01-01 00:00:00"
FRESH = owctl.now()

owctl.execute("INSERT INTO log_entries(ts, device_id, device_name, facility, severity, message) VALUES(?,?,?,?,?,?)",
              (OLD, None, "x", "f", "info", "old-log"))
owctl.execute("INSERT INTO log_entries(ts, device_id, device_name, facility, severity, message) VALUES(?,?,?,?,?,?)",
              (FRESH, None, "x", "f", "info", "fresh-log"))
owctl.execute("INSERT INTO traffic_samples(device_id, ts, iface, rx_bytes, tx_bytes) VALUES(?,?,?,?,?)",
              (None, OLD, "eth0", 1, 1))
owctl.execute("INSERT INTO alert_log(ts, device, severity, rule_id, message, channels) VALUES(?,?,?,?,?,?)",
              (OLD, "x", "HIGH", "r", "old-alert", ""))
owctl.execute("INSERT INTO alert_log(ts, device, severity, rule_id, message, channels) VALUES(?,?,?,?,?,?)",
              (FRESH, "x", "HIGH", "r", "fresh-alert", ""))
owctl.execute("INSERT INTO config_hashes(device_id, ts, hash) VALUES(?,?,?)", (None, OLD, "h1"))
owctl.execute("INSERT INTO backups(ts, device_id, device_name, kind, path, size) VALUES(?,?,?,?,?,?)",
              (OLD, None, "x", "config", "/nonexistent/old.tar", 1))
owctl.execute("INSERT INTO backups(ts, device_id, device_name, kind, path, size) VALUES(?,?,?,?,?,?)",
              (FRESH, None, "x", "config", "/nonexistent/fresh.tar", 1))
owctl.execute("INSERT INTO offline_events(device_id, device_name, went_offline, went_online, offline_seconds) VALUES(?,?,?,?,?)",
              (None, "x", OLD, OLD, 10))
owctl.execute("INSERT INTO offline_events(device_id, device_name, went_offline, went_online, offline_seconds) VALUES(?,?,?,?,?)",
              (None, "x", FRESH, FRESH, 5))
# New tables: bandwidth_samples and device_logs
owctl.execute("INSERT INTO bandwidth_samples(ts, device_id, key, bytes_total, packets) VALUES(?,?,?,?,?)",
              (OLD, None, "testkey", 100, 5))
owctl.execute("INSERT INTO bandwidth_samples(ts, device_id, key, bytes_total, packets) VALUES(?,?,?,?,?)",
              (FRESH, None, "testkey2", 200, 10))
owctl.execute("INSERT INTO device_logs(ts, device_id, msg) VALUES(?,?,?)",
              (OLD, None, "old-log"))
owctl.execute("INSERT INTO device_logs(ts, device_id, msg) VALUES(?,?,?)",
              (FRESH, None, "fresh-log"))


def count(table, cond="1=1", params=()):
    return owctl.q(f"SELECT COUNT(*) c FROM {table} WHERE {cond}", params)[0]["c"]


res = owctl._prune_retention()
check("prune returns ok", isinstance(res, dict) and res.get("ok") is True, str(res))
check("keep_days covers 17 tables", len(res.get("keep_days", {})) == 17, str(res.get("keep_days")))
check("analyst tables retained", "ai_digest" in res.get("keep_days", {}) and "seen_signatures" in res.get("keep_days", {}))
check("ai_stories retained", "ai_stories" in res.get("keep_days", {}))

check("log_entries: old pruned, fresh kept",
      count("log_entries", "message='old-log'") == 0 and count("log_entries", "message='fresh-log'") == 1)
check("traffic_samples: old pruned", count("traffic_samples", "ts=?", (OLD,)) == 0)
check("alert_log: old pruned, fresh kept",
      count("alert_log", "message='old-alert'") == 0 and count("alert_log", "message='fresh-alert'") == 1)
check("config_hashes: old pruned", count("config_hashes", "hash='h1'") == 0)
check("backups rows: old pruned, fresh kept (row-only)",
      count("backups", "path='/nonexistent/old.tar'") == 0 and count("backups", "path='/nonexistent/fresh.tar'") == 1)
check("offline_events: old pruned via went_offline, fresh kept",
      count("offline_events", "went_offline=?", (OLD,)) == 0
      and count("offline_events", "went_offline=?", (FRESH,)) == 1)
# New table checks
check("bandwidth_samples: old pruned", count("bandwidth_samples", "ts=? AND key='testkey'", (OLD,)) == 0)
check("bandwidth_samples: fresh kept", count("bandwidth_samples", "ts=? AND key='testkey2'", (FRESH,)) == 1)
check("device_logs: old pruned", count("device_logs", "msg='old-log'") == 0)
check("device_logs: fresh kept", count("device_logs", "msg='fresh-log'") == 1)

# sessions TTL janitor: expired token purged, live token untouched
import time as _t
owctl.execute("INSERT INTO sessions(token, user_id, created, exp) VALUES(?,?,?,?)",
              ("tok-expired", 1, _t.time() - 200000, _t.time() - 1000))
owctl.execute("INSERT INTO sessions(token, user_id, created, exp) VALUES(?,?,?,?)",
              ("tok-live", 1, _t.time(), _t.time() + 86400))
owctl._prune_retention()
check("sessions: expired token purged", count("sessions", "token='tok-expired'") == 0)
check("sessions: live token kept", count("sessions", "token='tok-live'") == 1)

print(f"\n=== SUMMARY ===\n{PASS}/{PASS + FAIL} checks passed")
sys.exit(0 if FAIL == 0 else 1)
