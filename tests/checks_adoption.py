#!/usr/bin/env python3
"""checks_adoption.py — zero-touch adoption (guided enroll of newly discovered OpenWrt boxes)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# (a) import owctl with a temp OWCTL_DATA so we never touch the real DB
tmp = "/tmp/owctl-adoption-test-" + str(os.getpid())
os.environ["OWCTL_DATA"] = tmp
os.makedirs(tmp, exist_ok=True)
os.environ["OWCTL_ALLOW_OPEN"] = "1"

import importlib
import owctl
importlib.reload(owctl)
from starlette.testclient import TestClient

client = TestClient(owctl.app)

CHECKS = []


def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond), extra))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))


owctl.init_db()

# ---- seed devices table with some known hosts ----
owctl.execute("INSERT INTO devices(name,host,role,access,added_at) VALUES('seed1','10.0.0.1','ssh','router',?)", (owctl.now(),))
owctl.execute("INSERT INTO devices(name,host,role,access,added_at) VALUES('seed2','10.0.0.2','ssh','ap',?)", (owctl.now(),))
print("Seeded devices table with 2 known hosts")


# ---- 1. test list_candidates excludes already-known hosts ----
# Monkeypatch run_sweep to return synthetic output matching the real return shape
# run_sweep returns: {"requested": N, "found": M, "openwrt": [...], "candidates": [host_dicts]}
fake_sweep = {
    "requested": 10,
    "found": 5,
    "openwrt": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"],
    "candidates": [
        {"host": "10.0.0.1", "ports": [22], "hints": ["ssh:OpenWrt"], "likely_openwrt": True},
        {"host": "10.0.0.2", "ports": [22], "hints": ["ssh:OpenWrt"], "likely_openwrt": True},
        {"host": "10.0.0.3", "ports": [22], "hints": ["ssh:OpenWrt"], "likely_openwrt": True},
        {"host": "10.0.0.4", "ports": [22, 80], "hints": ["ssh:OpenWrt", "http:OpenWrt"], "likely_openwrt": True},
        {"host": "10.0.0.5", "ports": [22], "hints": ["ssh:OpenWrt"], "likely_openwrt": True},
    ],
}

original_run_sweep = owctl.run_sweep
owctl.run_sweep = lambda spec: fake_sweep

result = owctl.list_candidates()
check("list_candidates found hosts", isinstance(result, dict))
check("list_candidates has found key", "found" in result)
check("list_candidates has candidates key", "candidates" in result)
check("list_candidates has known key", "known" in result)
# The 2 known hosts (10.0.0.1, 10.0.0.2) should be excluded from candidates
check("list_candidates excludes known hosts",
      len(result["candidates"]) == 3 and "10.0.0.1" not in result["candidates"]
      and "10.0.0.2" not in result["candidates"],
      f"got {len(result['candidates'])} candidates: {result['candidates']}")
check("list_candidates known count is 2", result["known"] == 2, f"got known={result['known']}")
# The found list should include all 5
check("list_candidates found has 5 hosts", len(result["found"]) == 5, f"got {len(result['found'])} found")

owctl.run_sweep = original_run_sweep


# ---- 2. test enroll: 400 on bad host ----
bad_result = owctl.enroll_device("10.0.0.999", "", "router", "root", None)
check("enroll bad host returns ok False", bad_result["ok"] == False)
# Check that the first step is validate_host failure
steps = bad_result.get("steps", [])
check("enroll bad host step 0 is validate_host", steps[0]["step"] == "validate_host")
check("enroll bad host step 0 ok False", steps[0]["ok"] == False)


# ---- 3. test enroll: 400 bad role ----
bad_role_result = owctl.enroll_device("10.0.0.1", "", "firewall", "root", None)
check("enroll bad role returns ok False", bad_role_result["ok"] == False)
bad_role_steps = bad_role_result.get("steps", [])
check("enroll bad role step is validate_role", bad_role_steps[0]["step"] == "validate_role")
check("enroll bad role step ok False", bad_role_steps[0]["ok"] == False)


# ---- 4. test enroll: 409 duplicate host ----
dup_result = owctl.enroll_device("10.0.0.1", "", "ap", "root", None)
check("enroll duplicate host returns ok False", dup_result["ok"] == False)
dup_steps = dup_result.get("steps", [])
check("enroll duplicate step is duplicate_host", dup_steps[0]["step"] == "duplicate_host")
check("enroll duplicate step error mentions registered", "already registered" in dup_steps[0].get("error", ""))


# ---- 5. test successful enroll with monkeypatched helpers ----
# Monkeypatch run_sweep, and also monkeypatch the SSH helpers
original_sweep = owctl.run_sweep
original_check_device = owctl.check_device
original_do_backup = owctl.do_backup
original_key_pub_line = owctl._key_pub_line
original_ensure_server_key = owctl.ensure_server_key
original_enrich_device_error = owctl.enrich_device_error
original_ssh_connect = owctl._ssh_connect
original_exec_capture = owctl._exec_capture

# Monkeypatched key-pub-line (returns a dummy key)
def mock_key_pub_line():
    return "ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAQE= test-key"
owctl._key_pub_line = mock_key_pub_line

# Monkeypatched ensure_server_key (returns a dummy path)
def mock_ensure_server_key():
    return "/tmp/test_key.pub"
owctl.ensure_server_key = mock_ensure_server_key

# Monkeypatched check_device (always succeeds)
def mock_check_device(dev):
    return {"ok": True}
owctl.check_device = mock_check_device

# Monkeypatched do_backup (always succeeds, returns a path)
def mock_do_backup(dev):
    return "/tmp/backup-" + dev["name"] + ".conf"
owctl.do_backup = mock_do_backup

# Monkeypatched _ssh_connect (returns a mock SSH client)
import tempfile
mock_ssh_control_dir = tempfile.mkdtemp()

def mock_ssh_connect(dev):
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return client
owctl._ssh_connect = mock_ssh_connect

# Monkeypatched _exec_capture (succeeds)
mock_exec_output = ("", "", 0)
def mock_exec_capture(*args, **kwargs):
    return mock_exec_output
owctl._exec_capture = mock_exec_capture

# Now test successful enroll
success_result = owctl.enroll_device("10.0.0.3", "", "ap", "root", None)
check("successful enroll ok True", success_result["ok"] == True)
check("successful enroll device present", success_result.get("device") is not None)
check("successful enroll device host is 10.0.0.3",
      success_result.get("device", {}).get("host") == "10.0.0.3")
check("successful enroll device name has openwrt- prefix",
      success_result.get("device", {}).get("name", "").startswith("openwrt-"))

steps = success_result.get("steps", [])
check("successful enroll has 5 steps", len(steps) == 5,
      f"got {len(steps)} steps: {[(s['step'], s['ok']) for s in steps]}")
check("step 0 insert_device ok", steps[0]["step"] == "insert_device" and steps[0]["ok"] == True)
check("step 1 push_ssh_key ok", steps[1]["step"] == "push_ssh_key" and steps[1]["ok"] == True)
check("step 2 run_check ok", steps[2]["step"] == "run_check" and steps[2]["ok"] == True)
check("step 3 take_backup ok", steps[3]["step"] == "take_backup" and steps[3]["ok"] == True)

# Verify device row in DB
dev_rows = owctl.q("SELECT * FROM devices WHERE host='10.0.0.3'")
check("device row present in DB", len(dev_rows) > 0)
if dev_rows:
    dev = dev_rows[0]
    check("device access is ssh", dev["access"] == "ssh")
    check("device tags are adopted", dev["tags"] == "adopted")
    check("device role is ap", dev["role"] == "ap")


# ---- 6. test key-push helper raising -> ok True, error recorded, later steps still attempted ----
# Reset mocks for this test
def mock_key_pub_line_raising():
    raise RuntimeError("key push failed")
owctl._key_pub_line = mock_key_pub_line_raising

# Monkeypatched ensure_server_key
def mock_ensure_server_key_always():
    return "/tmp/test_key.pub"
owctl.ensure_server_key = mock_ensure_server_key_always

# Monkeypatched _ssh_connect
def mock_ssh_connect_always(dev):
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return client
owctl._ssh_connect = mock_ssh_connect_always

# Monkeypatched _exec_capture (fails with status=1)
def mock_exec_capture_failing(*args, **kwargs):
    return ("error output", "error output", 1)  # status=1 means failure
owctl._exec_capture = mock_exec_capture_failing

# Monkeypatched check_device (succeeds even if key-push failed)
def mock_check_device_always(dev):
    return {"ok": True}
owctl.check_device = mock_check_device_always

# Monkeypatched do_backup (succeeds)
def mock_do_backup_always(dev):
    return "/tmp/backup-" + dev["name"] + ".conf"
owctl.do_backup = mock_do_backup_always

# Test: key-push raises but later steps still run
key_fail_result = owctl.enroll_device("10.0.0.5", "", "router", "root", None)
key_fail_steps = key_fail_result.get("steps", [])
check("key-push enroll: ok True despite key-push error", key_fail_result["ok"] == True)
check("key-push enroll: step 1 (push_ssh_key) has error recorded",
      key_fail_steps[1]["ok"] == False)
check("key-push enroll: later steps still attempted",
      all(s["ok"] == True for s in key_fail_steps[2:]),
      f"steps after push: {[(s['step'], s['ok']) for s in key_fail_steps[2:]]}")
check("key-push enroll: device still enrolled",
      key_fail_result.get("device") is not None)


# ---- 7. test observer 403 on POST /api/adoption/enroll ----
os.environ["OWCTL_ALLOW_OPEN"] = "0"  # role enforcement requires auth ON
owctl.init_db()
owctl.execute("INSERT INTO users(username,password_hash,role,enabled,created_at) VALUES('test_obs',?, 'observer', 1, ?)",
    (owctl._hash_password("obs-123"), owctl.now()))
tok = client.post("/api/auth/login", json={"username": "test_obs", "password": "obs-123"}).json()["session"]
OH = {"Authorization": "Bearer " + tok}

# Observer should get 403 on POST /api/adoption/enroll
r = client.post("/api/adoption/enroll", json={"host": "10.0.0.99"}, headers=OH)
check("observer 403 on POST /api/adoption/enroll", r.status_code == 403,
      f"got {r.status_code}")

# Admin should be allowed (get past the gate, not 403)
owctl.init_db()
owctl.execute("INSERT INTO users(username,password_hash,role,enabled,created_at) VALUES('test_admin',?, 'admin', 1, ?)",
    (owctl._hash_password("admin-123"), owctl.now()))
atok = client.post("/api/auth/login", json={"username": "test_admin", "password": "admin-123"}).json()["session"]
AH = {"Authorization": "Bearer " + atok}
r2 = client.post("/api/adoption/enroll", json={"host": "10.0.0.99"}, headers=AH)
check("admin not 403 on POST /api/adoption/enroll", r2.status_code != 403,
      f"got {r2.status_code}")
os.environ["OWCTL_ALLOW_OPEN"] = "1"


# ---- Summary ----
passed = sum(1 for c in CHECKS if c[1])
failed = sum(1 for c in CHECKS if not c[1])
print("\n" + str(passed) + " passed, " + str(failed) + " failed out of " + str(len(CHECKS)) + " checks")
if failed:
    sys.exit(1)