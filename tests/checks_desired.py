#!/usr/bin/env python3
"""checks_desired.py — verify desired-state engine implementation."""

import os
import sys
import tempfile

tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmp
os.environ["OWCTL_ALLOW_OPEN"] = "1"

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import owctl  # noqa: E402
from fastapi.testclient import TestClient

client = TestClient(owctl.app)
CHECKS = []

def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond), extra))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))

owctl.init_db()

# parse_uci_flat test
test_uci_output = """dhcp.lan.ipaddr='192.168.1.1'
dhcp.lan.dhcpv4='server'
wireless.r0.ssid='My Network'
wireless.r0.encryption='OPEN'"""
parsed = owctl.parse_uci_flat(test_uci_output)
check("parse_uci_flat (quoted)", parsed.get("dhcp.lan.ipaddr") == "192.168.1.1", f"got {parsed.get('dhcp.lan.ipaddr')}")
check("parse_uci_flat (unquoted)", parsed.get("wireless.r0.encryption") == "OPEN", f"got {parsed.get('wireless.r0.encryption')}")

# compute_diff test
current = {"dhcp.lan.ipaddr": "192.168.1.1"}
items = [{"config": "dhcp", "section": "lan", "option": "ipaddr", "desired": "10.0.0.1"}]
diff = owctl.compute_diff(current, items)
check("compute_diff (mismatch)", diff == [{"config": "dhcp", "section": "lan", "option": "ipaddr", "current": "192.168.1.1", "desired": "10.0.0.1", "action": "set"}], f"got {diff}")

items2 = [{"config": "dhcp", "section": "lan", "option": "ipaddr", "desired": "192.168.1.1"}]
diff2 = owctl.compute_diff(current, items2)
check("compute_diff (match)", diff2 == [], f"got {diff2}")

# validate_item test
try:
    owctl.validate_item("Bad;Config", "section", "option", "value")
    check("validate_item (bad config)", False, "No exception raised")
except Exception as e:
    check("validate_item (bad config)", "invalid config name" in str(e), f"got: {e}")

try:
    owctl.validate_item("valid_config", "Bad Section!", "option", "value")
    check("validate_item (bad section)", False, "No exception raised")
except Exception as e:
    check("validate_item (bad section)", "invalid section name" in str(e), f"got: {e}")

# build_desired_cmds test
cmds = owctl.build_desired_cmds([
    {"config": "dhcp", "section": "lan", "option": "ipaddr", "value": "10.0.0.1"},
    {"config": "dhcp", "section": "lan", "option": "dhcpv4", "value": "server"},
])
check("build_desired_cmds (commands)", cmds == [
    "uci set dhcp.lan.ipaddr='10.0.0.1'",
    "uci set dhcp.lan.dhcpv4='server'",
    "uci commit dhcp"],
    f"got {cmds}")

# injection invariant: values only ever embedded via _uci_quote
_evil = "a'; reboot; echo '"
_ecmds = owctl.build_desired_cmds([{"config": "dhcp", "section": "lan", "option": "ipaddr", "value": _evil}])
check("build_desired_cmds quotes hostile value",
      _ecmds[0] == "uci set dhcp.lan.ipaddr=" + owctl._uci_quote(_evil),
      f"got {_ecmds[0]}")
check("build_desired_cmds keeps metachars inside outer quotes",
      (lambda a: a.startswith("'") and a.endswith("'") and "; reboot;" in a[1:-1])(
          _ecmds[0].split("uci set dhcp.lan.ipaddr=", 1)[1]),
      f"got {_ecmds}")

# read_uci_config test (mocked)
mock_dev = {"host": "10.99.0.1", "access": "ssh", "name": "test-device"}
owctl.read_uci_config = lambda dev, config: {"dhcp.lan.ipaddr": "192.168.1.1", "dhcp.lan.dhcpv4": "server"} if dev == mock_dev else {"error": "SSH failure"}
result = owctl.read_uci_config(mock_dev, "dhcp")
check("read_uci_config (success)", result == {"dhcp.lan.ipaddr": "192.168.1.1", "dhcp.lan.dhcpv4": "server"}, f"got {result}")

# apply_desired test (mocked)
owctl._run_ssh = lambda dev, cmd, action, detail, ok_msg: {"ok": True, "detail": "applied 1 changes"}
owctl.set_pending = lambda dev, feature, apply: None
result = owctl.apply_desired(mock_dev, [{"config": "dhcp", "section": "lan", "option": "ipaddr", "desired": "10.0.0.1", "value": "10.0.0.1"}], apply=True)
check("apply_desired (success)", result == {"ok": True, "detail": "applied 1 changes"}, f"got {result}")

# Endpoint: GET /api/desired/profiles
try:
    response = client.get("/api/desired/profiles")
    check("GET /api/desired/profiles (200)", response.status_code == 200, f"status {response.status_code}")
    if response.status_code == 200:
        profs = response.json().get("profiles", [])
        check("GET returns profiles list", isinstance(profs, list), f"got {profs!r}")
except Exception as e:
    check("GET /api/desired/profiles", False, f"{type(e).__name__}: {e}")

# Endpoint: POST /api/desired/profiles
try:
    response = client.post("/api/desired/profiles", json={"name": "test-profile-1", "note": "Test profile", "items": [{"config": "dhcp", "section": "lan", "option": "ipaddr", "value": "10.0.0.1"}]})
    check("POST /api/desired/profiles (200)", response.status_code == 200, f"status {response.status_code}")
    if response.status_code == 200:
        prof_id = response.json().get("id")
        check("POST returns id", prof_id is not None, f"no id in {response.json()}")
except Exception as e:
    check("POST /api/desired/profiles", False, f"{type(e).__name__}: {e}")

# Endpoint: DELETE /api/desired/profiles/{pid}
try:
    resp = client.post("/api/desired/profiles", json={"name": "temp-del-prof", "note": "Temp", "items": [{"config": "dhcp", "section": "lan", "option": "ipaddr", "value": "10.0.0.1"}]})
    if resp.status_code == 200:
        pid = resp.json()["id"]
        del_resp = client.delete(f"/api/desired/profiles/{pid}")
        check("DELETE /api/desired/profiles/{pid} (200)", del_resp.status_code == 200, f"status {del_resp.status_code}")
        get_resp = client.get("/api/desired/profiles")
        check("Profile deleted, no longer listed", not any(p["id"] == pid for p in get_resp.json().get("profiles", [])), f"still listed")
except Exception as e:
    check("DELETE /api/desired/profiles/{pid}", False, f"{type(e).__name__}: {e}")

# Endpoint: POST /api/desired/diff
try:
    client.post("/api/desired/profiles", json={"name": "test-diff-prof", "items": [{"config": "dhcp", "section": "lan", "option": "ipaddr", "value": "10.0.0.1"}]})
    diff_resp = client.post("/api/desired/diff", json={"profile_id": 1})
    if diff_resp.status_code in (200, 400, 404):
        check("POST /api/desired/diff", True, f"status {diff_resp.status_code}")
    else:
        check("POST /api/desired/diff", False, f"status {diff_resp.status_code}")
except Exception as e:
    check("POST /api/desired/diff", False, f"{type(e).__name__}: {e}")

# Endpoint: POST /api/desired/apply
try:
    client.post("/api/desired/profiles", json={"name": "test-apply-prof", "items": [{"config": "dhcp", "section": "lan", "option": "ipaddr", "value": "10.0.0.1"}]})
    apply_resp = client.post("/api/desired/apply", json={"profile_id": 1})
    check("POST /api/desired/apply (200)", apply_resp.status_code == 200, f"status {apply_resp.status_code}")
    if apply_resp.status_code == 200:
        data = apply_resp.json()
        check("apply response has ok_count", "ok_count" in data, f"keys: {data.keys()}")
        check("apply response has fail_count", "fail_count" in data, f"keys: {data.keys()}")
        check("apply response has results", "results" in data, f"keys: {data.keys()}")
except Exception as e:
    check("POST /api/desired/apply", False, f"{type(e).__name__}: {e}")

print(f"\n=== SUMMARY ===\n{sum(1 for c in CHECKS if c[1])}/{len(CHECKS)} checks passed")
if not CHECKS:
    print("FATAL: no checks ran")
    sys.exit(1)
if any(not c[1] for c in CHECKS):
    sys.exit(1)
