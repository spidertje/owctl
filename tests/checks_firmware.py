#!/usr/bin/env python3
"""checks_firmware.py — verify firmware parity + attended-sysupgrade orchestration."""
import os
import sys
import tempfile
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmp
os.environ["OWCTL_ALLOW_OPEN"] = "1"

import owctl  # noqa: E402
from fastapi.testclient import TestClient

client = TestClient(owctl.app)
CHECKS = []

def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond), extra))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))

owctl.init_db()

# ---- Unit tests for parse_os_release

# 1) Normal /etc/os-release with VERSION and ID
os_text1 = "VERSION='23.05.3'\nID=openwrt\n"
res = owctl.parse_os_release(os_text1, "ar71xx")
check("parse_os_release: quoted VERSION+ID", res["release"] == "23.05.3" and res["target"] == "ar71xx", str(res))

# 2) Missing ID
os_text2 = "VERSION='23.05.3'\n"
res2 = owctl.parse_os_release(os_text2, "x86/64")
check("parse_os_release: missing ID", res2["release"] == "23.05.3" and res2["target"] == "x86/64", str(res2))

# 3) Empty text
res3 = owctl.parse_os_release("", "lantiq/xrx200")
check("parse_os_release: empty text", res3["release"] is None and res3["target"] == "lantiq/xrx200", str(res3))

# 4) Double-quoted VERSION
os_text4 = 'VERSION="24.10.0"\nID=openwrt\n'
res4 = owctl.parse_os_release(os_text4, "mediatek/mt7622")
check("parse_os_release: double-quoted VERSION", res4["release"] == "24.10.0" and res4["target"] == "mediatek/mt7622", str(res4))

# 5) VERSION without quotes (space-separated)
os_text5 = "VERSION=23.05.3\nID=openwrt\n"
res5 = owctl.parse_os_release(os_text5, "bcm27xx/bcm2711")
check("parse_os_release: VERSION without quotes", res5["release"] == "23.05.3" and res5["target"] == "bcm27xx/bcm2711", str(res5))

# ---- asu_support tests with monkeypatched _http_json

# Capture the URL called
captured = {"url": None}

def mock_http_json_ok(url):
    captured["url"] = url
    return {"status": "supported", "image": "https://example.com/image.bin"}

def mock_http_json_not_supported(url):
    captured["url"] = url
    return {"status": "unsupported", "image": None}

# Test 1: valid target, current, empty packages
owctl._http_json = mock_http_json_ok
try:
    result = owctl.asu_support("x86/64", "23.05.3", [])
    ok = (result["supported"] is True and result["image"] == "https://example.com/image.bin"
          and captured["url"] == "https://sysupgrade.attended-systemu.de/profile?base=x86/64&target=x86/64&packages=")
except Exception as e:
    ok = False
    result = str(e)
check("asu_support: valid inputs, URL assembly", ok, str(result))

# Test 2: bad package raises HTTPException 400 BEFORE any HTTP call
captured["url"] = None
owctl._http_json = mock_http_json_ok
try:
    owctl.asu_support("x86/64", "23.05.3", ["bad-package!"])
    ok = False
    result = "no exception raised"
except Exception as e:
    ok = (type(e).__name__ == "HTTPException" and getattr(e, "status_code", None) == 400
          and captured["url"] is None)
    result = f"{type(e).__name__}: {e}"
check("asu_support: bad package raises 400 before HTTP", ok, result)

# Test 3: bad target raises 400
captured["url"] = None
owctl._http_json = mock_http_json_ok
try:
    owctl.asu_support("invalid target!", "23.05.3", [])
    ok = False
except Exception as e:
    ok = (type(e).__name__ == "HTTPException" and getattr(e, "status_code", None) == 400
          and captured["url"] is None)
check("asu_support: bad target raises 400", ok)

# Test 4: bad current raises 400
captured["url"] = None
owctl._http_json = mock_http_json_ok
try:
    owctl.asu_support("x86/64", "not-a-version", [])
    ok = False
except Exception as e:
    ok = (type(e).__name__ == "HTTPException" and getattr(e, "status_code", None) == 400
          and captured["url"] is None)
check("asu_support: bad current raises 400", ok)

# Test 5: not supported response
captured["url"] = None
owctl._http_json = mock_http_json_not_supported
result = owctl.asu_support("x86/64", "23.05.3", ["pkg1"])
ok = (result["supported"] is False and result["image"] is None
      and captured["url"] == "https://sysupgrade.attended-systemu.de/profile?base=x86/64&target=x86/64&packages=pkg1")
check("asu_support: not_supported status", ok, str(result))

# ---- API parity endpoint tests with monkeypatched read_firmware

# Insert test devices
did1 = owctl.execute(
    "INSERT INTO devices(name, host, status, access, added_at) VALUES(?,?,?,?,?)",
    ("router1", "192.0.2.10", "online", "ssh", owctl.now()),
)
did2 = owctl.execute(
    "INSERT INTO devices(name, host, status, access, added_at) VALUES(?,?,?,?,?)",
    ("router2", "192.0.2.11", "online", "ssh", owctl.now()),
)
did3 = owctl.execute(
    "INSERT INTO devices(name, host, status, access, added_at) VALUES(?,?,?,?,?)",
    ("router3", "192.0.2.12", "online", "luci", owctl.now()),
)

# Mock read_firmware: one ok, one error
def mock_read_firmware(dev):
    if dev["id"] == did1:
        return {"release": "23.05.3", "target": "x86/64"}
    elif dev["id"] == did2:
        return {"release": None, "target": None, "error": "ssh failed"}
    else:
        # Non-ssh should be skipped (not called)
        raise AssertionError(f"read_firmware should not be called for non-ssh device {dev['id']}")

owctl.read_firmware = mock_read_firmware
owctl.fetch_latest_release = lambda: "23.05.4"

resp = client.get("/api/firmware/parity")
j = resp.json()
ok = (resp.status_code == 200
      and len(j["devices"]) == 3
      and j["latest"] == "23.05.4"
      and j["devices"][0]["device"] == did1 and j["devices"][0]["release"] == "23.05.3"
      and j["devices"][1]["device"] == did2 and j["devices"][1]["error"] == "ssh failed"
      and j["devices"][2]["device"] == did3 and j["devices"][2]["error"] == "read error")
check("parity endpoint: monkeypatched read_firmware", ok, str(j))

# ---- API check endpoint tests

def mock_read_firmware_check(dev):
    if dev["id"] == did1:
        return {"release": "23.05.4", "target": "x86/64"}
    elif dev["id"] == did2:
        return {"release": "23.05.3", "target": "x86/64"}
    elif dev["id"] == did3:
        return {"release": None, "target": None, "error": "ssh failed"}

owctl.read_firmware = mock_read_firmware_check
owctl.fetch_latest_release = lambda: "23.05.4"
owctl.asu_support = lambda target, current, pkgs: {"supported": True, "image": "https://example.com/img.bin"}

resp = client.post("/api/firmware/check", json={"device_ids": [did1, did2, did3]})
j = resp.json()
ok = (resp.status_code == 200
      and len(j["results"]) == 3
      and j["results"][0]["device"] == did1 and j["results"][0]["ok"] is True and j["results"][0]["up_to_date"] is True
      and j["results"][1]["device"] == did2 and j["results"][1]["ok"] is True and j["results"][1]["up_to_date"] is False
      and j["results"][2]["device"] == did3 and j["results"][2]["ok"] is False and j["results"][2]["up_to_date"] is False)
check("check endpoint: up_to_date logic + asu", ok, str(j))

# ---- API upgrade endpoint tests

upgrade_results = []

def mock_do_firmware_upgrade(dev, image_url, apply=True):
    upgrade_results.append({"dev": dev["id"], "url": image_url, "apply": apply})
    return {"ok": True, "error": None}

owctl.do_firmware_upgrade = mock_do_firmware_upgrade
upgrade_results.clear()

# Test valid upgrade
resp = client.post("/api/firmware/upgrade", json={
    "device_ids": [did1, did2],
    "apply": True,
    "image_url": "https://sysupgrade.attended-systemu.de/image.bin"
})
j = resp.json()
ok = (resp.status_code == 200
      and j["ok_count"] == 2 and j["fail_count"] == 0
      and len(upgrade_results) == 2
      and upgrade_results[0]["url"] == "https://sysupgrade.attended-systemu.de/image.bin"
      and upgrade_results[1]["apply"] is True)
check("upgrade endpoint: valid https URL", ok, str(j))

# Test http-not-https image_url raises 400 before any do_firmware_upgrade call
upgrade_results.clear()
resp = client.post("/api/firmware/upgrade", json={
    "device_ids": [did1],
    "apply": True,
    "image_url": "http://sysupgrade.attended-systemu.de/image.bin"
})
j = resp.json()
ok = (resp.status_code == 400
      and len(upgrade_results) == 0)
check("upgrade endpoint: http-not-https raises 400 before call", ok, str(j))

# Test invalid pattern image_url
upgrade_results.clear()
resp = client.post("/api/firmware/upgrade", json={
    "device_ids": [did1],
    "apply": True,
    "image_url": "https://not-the-right-domain.com/image.bin"
})
j = resp.json()
ok = (resp.status_code == 400
      and len(upgrade_results) == 0)
check("upgrade endpoint: invalid pattern raises 400 before call", ok, str(j))

# ---- Observer 403 checks on mutating paths
# Create an observer user
owctl.execute(
    "INSERT INTO users(username, password_hash, role, enabled, created_at) VALUES(?,?,?,?,?)",
    ("rr_obs", owctl._hash_password("rr-obs-123"), "observer", 1, owctl.now()),
)
# Login as observer (with ALLOW_OPEN=1 so login works)
resp = client.post("/api/auth/login", json={"username": "rr_obs", "password": "rr-obs-123"})
obs_tok = resp.json().get("session")
obs_headers = {"Authorization": f"Bearer {obs_tok}"}

# Now disable open access to test observer permissions
os.environ["OWCTL_ALLOW_OPEN"] = "0"

# POST /api/firmware/check should be 403 for observer
resp = client.post("/api/firmware/check", json={"device_ids": [did1]}, headers=obs_headers)
ok = resp.status_code == 403
check("observer 403: POST /api/firmware/check", ok, f"status={resp.status_code}")

# POST /api/firmware/upgrade should be 403 for observer
resp = client.post("/api/firmware/upgrade", json={"device_ids": [did1], "image_url": "https://sysupgrade.attended-systemu.de/image.bin"}, headers=obs_headers)
ok = resp.status_code == 403
check("observer 403: POST /api/firmware/upgrade", ok, f"status={resp.status_code}")

# GET /api/firmware/parity should be allowed for observer (GET is always allowed)
resp = client.get("/api/firmware/parity", headers=obs_headers)
ok = resp.status_code == 200
check("observer allowed: GET /api/firmware/parity", ok, f"status={resp.status_code}")

# Restore ALLOW_OPEN
os.environ["OWCTL_ALLOW_OPEN"] = "1"

# ── do_firmware_upgrade actually stages (audit regression: it called
#    _run_ssh(dev, script, timeout=600) — a signature _run_ssh never had, so
#    the endpoint ALWAYS returned ok:False via TypeError) ──
import unittest.mock as _mk
import owctl.audit as _audit_fw
_fw_dev = {"id": 999, "name": "fwstage", "host": "10.60.0.1", "access": "ssh",
           "ssh_port": 22, "ssh_user": "root", "ssh_password": "", "key_path": ""}
_seen_cmds = []
def _cap(c, cmd, timeout=None):
    _seen_cmds.append((cmd, timeout))
    return ("", "", 0)
with _mk.patch.object(owctl, "_ssh_connect", lambda d: _mk.MagicMock()), \
     _mk.patch.object(owctl, "_exec_capture", _cap), \
     _mk.patch.object(owctl, "_run_ssh", _audit_fw._run_ssh):
    # NOTE: owctl.do_firmware_upgrade is stubbed earlier in this file, so the
    # real module function must be called to exercise the fixed call site.
    import owctl.firmware as _fwmod
    _fwres = _fwmod.do_firmware_upgrade(
        _fw_dev, "https://sysupgrade.attended-systemu.de/x/y/z.bin", apply=False)
check("sysupgrade stage succeeds (was always-fail TypeError)",
      _fwres.get("ok") is True, str(_fwres))
check("sysupgrade stage keeps its 600s timeout",
      bool(_seen_cmds) and _seen_cmds[-1][1] == 600, str(_seen_cmds[-1:]))

print(f"\n=== SUMMARY ===\n{sum(1 for _, ok, _ in CHECKS if ok)}/{len(CHECKS)} checks passed")
failed = [n for n, ok, _ in CHECKS if not ok]
if failed:
    print("FAILURES:", failed)
    sys.exit(1)
print("ALL FIRMWARE CHECKS PASSED")