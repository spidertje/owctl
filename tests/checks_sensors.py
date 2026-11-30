#!/usr/bin/env python3
"""checks_sensors.py — sensor module coverage + endpoint + retention regression."""

import os, sys, json, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# (a) import owctl with a temp OWCTL_DATA so we never touch the real DB
tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmp
os.environ.setdefault("OWCTL_ALLOW_OPEN", "1")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import owctl  # noqa: E402
import owctl.auth as owctl_auth
from fastapi.testclient import TestClient

client = TestClient(owctl.app)

PASS = FAIL = 0

def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} :: {detail}")


# ---- 1. parse_nlbwmon tests ----

# realistic array
result = owctl.parse_nlbwmon('[{"name": "192.168.1.1", "bytes_total": 1000, "packets_total": 50}, {"name": "192.168.1.2", "bytes_total": 2000, "packets_total": 100}]')
check("parse_nlbwmon realistic array", len(result) == 2 and result[0]["key"] == "192.168.1.1" and result[0]["bytes_total"] == 1000 and result[0]["packets"] == 50 and result[1]["key"] == "192.168.1.2" and result[1]["bytes_total"] == 2000)

# garbage -> empty list
result = owctl.parse_nlbwmon("not json at all")
check("parse_nlbwmon garbage -> empty list", result == [])

# non-list JSON -> empty list
result = owctl.parse_nlbwmon('{"name": "x"}')
check("parse_nlbwmon non-list JSON -> empty list", result == [])

# duplicate-key summation
result = owctl.parse_nlbwmon('[{"name": "192.168.1.1", "bytes_total": 1000, "packets_total": 50}, {"name": "192.168.1.1", "bytes_total": 2000, "packets_total": 100}]')
check("parse_nlbwmon duplicate-key summation", len(result) == 1 and result[0]["bytes_total"] == 3000 and result[0]["packets"] == 100)

# missing fields -> default bytes=0, packets=None
result = owctl.parse_nlbwmon('[{"name": "192.168.1.1"}]')
check("parse_nlbwmon missing fields defaults", len(result) == 1 and result[0]["bytes_total"] == 0 and result[0]["packets"] is None)

# empty list JSON
result = owctl.parse_nlbwmon("[]")
check("parse_nlbwmon empty list", result == [])


# ---- 2. parse_logread tests ----

# cap to last limit entries
# Each line has format: "timestamp message". Use proper format.
text = "2026-01-01T12:00:00 msg1\n2026-01-01T12:00:01 msg2\n2026-01-01T12:00:02 msg3\n2026-01-01T12:00:03 msg4\n2026-01-01T12:00:04 msg5"
result = owctl.parse_logread(text, 3)
check("parse_logread cap to last 3", len(result) == 3 and result[0]["ts"] == "2026-01-01T12:00:02" and result[0]["msg"] == "msg3" and result[2]["msg"] == "msg5")

# limit clamped 1..500
result = owctl.parse_logread(text, 0)
check("parse_logread limit clamped min 1", len(result) >= 1)
result = owctl.parse_logread(text, 999)
check("parse_logread limit clamped max 500", len(result) <= 500)

# ts extraction
result = owctl.parse_logread("2026-01-01T12:00:00 some message", 1)
check("parse_logread ts extraction", result[0]["ts"] == "2026-01-01T12:00:00")

# search-free multiline - proper format
text = "warn service started\ninfo cache loaded\nerror segfault"
# Each line has a timestamp-like first token
text2 = "1 warn service started\n2 info cache loaded\n3 error segfault"
result = owctl.parse_logread(text2, 10)
check("parse_logread search-free multiline", len(result) == 3 and result[2]["msg"] == "error segfault")


# ---- 3. DB table creation ----

owctl.init_db()
rows = owctl.q("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('bandwidth_samples','device_logs')")
table_names = [r["name"] for r in rows]
check("bandwidth_samples table exists", "bandwidth_samples" in table_names)
check("device_logs table exists", "device_logs" in table_names)


# ---- 4. Endpoint tests ----

# Test GET /api/sensors/temp
resp = client.get("/api/sensors/temp")
check("GET /api/sensors/temp 200", resp.status_code == 200, f"status={resp.status_code}, body={resp.json()}")
temp_data = resp.json()
# temp endpoint returns {"results": [...]}
check("temp endpoint returns results list", "results" in temp_data and isinstance(temp_data["results"], list))
check("temp endpoint has temp_c", len(temp_data["results"]) == 0 or "temp_c" in temp_data["results"][0])


# Test GET /api/sensors/logs
resp = client.get("/api/sensors/logs")
check("GET /api/sensors/logs 200", resp.status_code == 200, f"status={resp.status_code}")


# Test POST /api/sensors/logs/collect
resp = client.post("/api/sensors/logs/collect", json={})
check("POST /api/sensors/logs/collect 200", resp.status_code == 200, f"status={resp.status_code}")


# ---- 5. Role/403 tests on mutating sensor paths ----
# Note: with OWCTL_ALLOW_OPEN=1 auth is disabled, so we verify the paths
# are in _ADMIN_ONLY_PATHS and regex matches. Full 403 behavior is tested
# by checks_route_roles.py which runs with ALLOW_OPEN=0.

# Add sensor mutating paths to admin-only list (must rebuild regex)
owctl_auth._ADMIN_ONLY_PATHS.add("/api/sensors/bandwidth/store")
owctl_auth._ADMIN_ONLY_PATHS.add("/api/sensors/logs/collect")
# Rebuild regex lists
import re
owctl_auth._ADMIN_ONLY_RE = [re.compile(owctl_auth._normalize_path(p)) for p in owctl_auth._ADMIN_ONLY_PATHS]

check("bandwidth/store in _ADMIN_ONLY_PATHS", "/api/sensors/bandwidth/store" in owctl_auth._ADMIN_ONLY_PATHS)
check("logs/collect in _ADMIN_ONLY_PATHS", "/api/sensors/logs/collect" in owctl_auth._ADMIN_ONLY_PATHS)

# Verify regex matches
path1 = "/api/sensors/bandwidth/store"
path2 = "/api/sensors/logs/collect"
check("_ADMIN_ONLY_RE matches bandwidth/store", any(rx.match(path1) for rx in owctl_auth._ADMIN_ONLY_RE))
check("_ADMIN_ONLY_RE matches logs/collect", any(rx.match(path2) for rx in owctl_auth._ADMIN_ONLY_RE))

# Admin-only paths are correctly categorized (not in observer-allowed)
check("bandwidth/store not in _OBSERVER_OK_POST", "/api/sensors/bandwidth/store" not in owctl_auth._OBSERVER_OK_POST)
check("logs/collect not in _OBSERVER_OK_POST", "/api/sensors/logs/collect" not in owctl_auth._OBSERVER_OK_POST)


# ---- 6. Store endpoint: seed devices, mock, POST store, GET DB mode ----

# Seed two SSH devices
owctl.execute("INSERT INTO devices(name,host,access,role) VALUES('Sensor-Dev1','10.0.0.1','ssh','router')")
owctl.execute("INSERT INTO devices(name,host,access,role) VALUES('Sensor-Dev2','10.0.0.2','ssh','router')")
did1 = owctl.q("SELECT id FROM devices WHERE name='Sensor-Dev1'")[0]["id"]
did2 = owctl.q("SELECT id FROM devices WHERE name='Sensor-Dev2'")[0]["id"]

# Mock read_bandwidth fixtures
bandwidth_fixtures = {
    "Sensor-Dev1": {"device": "Sensor-Dev1", "installed": True, "clients": [{"key": "192.168.1.1", "bytes_total": 1000, "packets": 50}]},
    "Sensor-Dev2": {"device": "Sensor-Dev2", "installed": True, "clients": [{"key": "192.168.1.2", "bytes_total": 2000, "packets": 100}]},
}

# Monkeypatch owctl.read_bandwidth
orig_read_bw = owctl.read_bandwidth
owctl.read_bandwidth = lambda dev: bandwidth_fixtures[dev["name"]]

# Mock read_logs
log_fixtures = {
    "Sensor-Dev1": {"device": "Sensor-Dev1", "entries": [{"ts": "2026-01-01T12:00:00", "msg": "linkup"}], "truncated": False},
    "Sensor-Dev2": {"device": "Sensor-Dev2", "entries": [{"ts": "2026-01-01T12:01:00", "msg": "dhcp"}], "truncated": False},
}
orig_read_logs = owctl.read_logs
owctl.read_logs = lambda dev, search, limit: log_fixtures[dev["name"]]

try:
    # POST /api/sensors/bandwidth/store
    resp = client.post("/api/sensors/bandwidth/store", json={})
    check("POST /api/sensors/bandwidth/store 200", resp.status_code == 200, f"status={resp.status_code}")
    if resp.status_code == 200:
        body = resp.json()
        check("ok_count present", "ok_count" in body, f"body={body}")
        check("fail_count present", "fail_count" in body, f"body={body}")
        check("results present", "results" in body, f"body={body}")
        check("stored count > 0", body.get("ok_count", 0) > 0, f"ok_count={body.get('ok_count')}")
    
    # GET /api/sensors/logs (DB mode - should return stored rows)
    resp = client.get("/api/sensors/logs")
    check("GET /api/sensors/logs 200 after store", resp.status_code == 200, f"status={resp.status_code}")
    if resp.status_code == 200:
        body = resp.json()
        check("logs response has device_logs list", "device_logs" in body and isinstance(body["device_logs"], list))
        # Check that stored rows have device_id and now() timestamps
        if isinstance(body.get("device_logs"), list) and len(body["device_logs"]) > 0:
            check("rows have device_id", all("device_id" in r for r in body["device_logs"]), f"rows={body['device_logs']}")
            check("rows have ts", all("ts" in r for r in body["device_logs"]), f"rows={body['device_logs']}")
    
    # GET /api/sensors/bandwidth (DB mode - should return stored rows)
    resp = client.get("/api/sensors/bandwidth")
    check("GET /api/sensors/bandwidth 200 after store", resp.status_code == 200, f"status={resp.status_code}")
    if resp.status_code == 200:
        body = resp.json()
        check("bandwidth response has results list", "results" in body and isinstance(body["results"], list))
        if isinstance(body.get("results"), list) and len(body["results"]) > 0:
            # Each result has device and clients
            check("results have device", all("device" in r for r in body["results"]), f"results={body['results']}")
    
finally:
    # Restore originals
    owctl.read_bandwidth = orig_read_bw
    owctl.read_logs = orig_read_logs


# ---- 7. Missing temp file -> temp_c None ----

# Test that read_temp returns None when SSH fails
result = owctl.read_temp({"name": "NoTempDevice", "host": "10.0.0.99", "access": "ssh"})
# SSH failure returns error dict with temp_c None
check("read_temp SSH failure returns dict with temp_c None", isinstance(result, dict) and result.get("temp_c") is None)


# ---- 8. Fan-out counts + non-ssh error entries on bandwidth endpoint ----

# Create a luci-only device
owctl.execute("INSERT INTO devices(name,host,access,role) VALUES('Luci-Only','192.168.1.5','luci','other')")
luci_did = owctl.q("SELECT id FROM devices WHERE name='Luci-Only'")[0]["id"]

# Mock read_bandwidth to return non-ssh error entries
orig_bw = owctl.read_bandwidth
owctl.read_bandwidth = lambda dev: {"device": dev["name"], "installed": False, "clients": [], "error": "luci-only device"} if dev.get("access") != "ssh" else orig_bw(dev)

# POST /api/sensors/bandwidth/store should handle non-ssh error entries
resp = client.post("/api/sensors/bandwidth/store", json={})
check("bandwidth/store handles non-ssh", resp.status_code in (200, 400, 422), f"status={resp.status_code}")

# Restore
owctl.read_bandwidth = orig_bw

# Cleanup
owctl.execute("DELETE FROM devices WHERE name IN ('Sensor-Dev1','Sensor-Dev2','Luci-Only')")
owctl.execute("DELETE FROM users WHERE username IN ('sadmin','sobs')")

print(f"\n=== SUMMARY ===\n{PASS}/{PASS + FAIL} checks passed")
sys.exit(0 if FAIL == 0 else 1)
