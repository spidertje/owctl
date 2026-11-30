#!/usr/bin/env python3
"""Self-contained test harness for wifi_roam module."""
import os
import sys
import json
import tempfile
import importlib

# Set env BEFORE importing owctl
os.environ['OWCTL_DATA'] = os.path.join(tempfile.gettempdir(), 'owctl_test_wifi_roam')
os.environ['OWCTL_ALLOW_OPEN'] = '1'
os.makedirs(os.environ['OWCTL_DATA'], exist_ok=True)

# Add the wifi-roam parent directory to sys.path so 'owctl' package is importable
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import owctl
importlib.reload(owctl)

from starlette.testclient import TestClient

client = TestClient(owctl.app)

passed = 0
failed = 0

def check(name, cond):
    global passed, failed
    if cond:
        print(f"  ✓ {name}")
        passed += 1
    else:
        print(f"  ✗ {name}")
        failed += 1


# ---------- parse_roam_config fixtures ----------
SAMPLE_UCI = """wireless.radio0=wifi-device
wireless.radio0.type='mac80211'
wireless.radio0.channel='36'
wireless.radio0.hwmode='11a'
wireless.default_ap_5g=wifi-iface
wireless.default_ap_5g.device='radio0'
wireless.default_ap_5g.network='lan'
wireless.default_ap_5g.mode='ap'
wireless.default_ap_5g.ssid='Home5G'
wireless.default_ap_5g.encryption='psk2'
wireless.default_ap_5g.key='secret123'
wireless.default_ap_5g.ieee80211r='1'
wireless.default_ap_5g.ieee80211v='1'
wireless.default_ap_5g.ieee80211k='1'
wireless.default_ap_5g.bss_transition='1'
wireless.default_ap_5g.ft_psk_generate_local='1'
wireless.default_ap_5g.mobility_domain_id='owctl'
wireless.default_ap_2g=wifi-iface
wireless.default_ap_2g.device='radio1'
wireless.default_ap_2g.network='lan'
wireless.default_ap_2g.mode='ap'
wireless.default_ap_2g.ssid='Home2G'
wireless.default_ap_2g.encryption='psk2'
wireless.default_ap_2g.key='secret123'
wireless.default_ap_2g.ieee80211r='0'
wireless.default_ap_2g.ieee80211v='0'
wireless.default_ap_2g.ieee80211k='0'
wireless.default_ap_2g.bss_transition='0'
wireless.default_ap_2g.ft_psk_generate_local='0'
wireless.guest_wifi=wifi-iface
wireless.guest_wifi.device='radio0'
wireless.guest_wifi.network='guest'
wireless.guest_wifi.mode='ap'
wireless.guest_wifi.ssid='Guest'
wireless.guest_wifi.encryption='psk2'
wireless.guest_wifi.key='guestpass'
wireless.guest_wifi.ieee80211r='1'
wireless.guest_wifi.ieee80211v='1'
wireless.guest_wifi.ieee80211k='1'
wireless.guest_wifi.bss_transition='1'
wireless.guest_wifi.ft_psk_generate_local='1'
wireless.guest_wifi.mobility_domain_id='owctl'
wireless.sta_client=wifi-iface
wireless.sta_client.device='radio1'
wireless.sta_client.network='wan'
wireless.sta_client.mode='sta'
wireless.sta_client.ssid='Upstream'
wireless.sta_client.encryption='psk2'
wireless.sta_client.key='upstream'
"""

# Test 1: parse_roam_config
print("=== parse_roam_config ===")
roam = owctl.wifi_roam.parse_roam_config(SAMPLE_UCI)
check("returns list", isinstance(roam, list))
check("has 3 AP ifaces", len(roam) == 3)

# Check default_ap_5g (all roaming on)
ap5g = next((r for r in roam if r["section"] == "default_ap_5g"), None)
check("default_ap_5g exists", ap5g is not None)
check("default_ap_5g ssid", ap5g and ap5g["ssid"] == "Home5G")
check("default_ap_5g ieee80211r=True", ap5g and ap5g["ieee80211r"] is True)
check("default_ap_5g ieee80211v=True", ap5g and ap5g["ieee80211v"] is True)
check("default_ap_5g ieee80211k=True", ap5g and ap5g["ieee80211k"] is True)
check("default_ap_5g bss_transition=True", ap5g and ap5g["bss_transition"] is True)
check("default_ap_5g ft_psk_generate_local=True", ap5g and ap5g["ft_psk_generate_local"] is True)
check("default_ap_5g mobility_domain", ap5g and ap5g["mobility_domain"] == "owctl")
check("default_ap_5g nas_id is None", ap5g and ap5g["nas_id"] is None)

# Check default_ap_2g (all roaming off)
ap2g = next((r for r in roam if r["section"] == "default_ap_2g"), None)
check("default_ap_2g exists", ap2g is not None)
check("default_ap_2g ieee80211r=False", ap2g and ap2g["ieee80211r"] is False)
check("default_ap_2g ieee80211v=False", ap2g and ap2g["ieee80211v"] is False)
check("default_ap_2g ieee80211k=False", ap2g and ap2g["ieee80211k"] is False)
check("default_ap_2g bss_transition=False", ap2g and ap2g["bss_transition"] is False)
check("default_ap_2g ft_psk_generate_local=False", ap2g and ap2g["ft_psk_generate_local"] is False)
check("default_ap_2g mobility_domain None", ap2g and ap2g["mobility_domain"] is None)

# Check guest_wifi (roaming on)
guest = next((r for r in roam if r["section"] == "guest_wifi"), None)
check("guest_wifi exists", guest is not None)
check("guest_wifi ssid", guest and guest["ssid"] == "Guest")
check("guest_wifi ieee80211r=True", guest and guest["ieee80211r"] is True)

# sta_client should NOT appear (mode=sta)
sections = [r["section"] for r in roam]
check("sta_client excluded", "sta_client" not in sections)

# Test with quoted/unquoted mixed
MIXED_UCI = """wireless.radio0=wifi-device
wireless.iface1=wifi-iface
wireless.iface1.device='radio0'
wireless.iface1.mode='ap'
wireless.iface1.ssid='Test'
wireless.iface1.ieee80211r=1
wireless.iface1.ieee80211v='1'
wireless.iface1.ieee80211k=1
wireless.iface1.bss_transition='1'
wireless.iface1.ft_psk_generate_local=1
wireless.iface1.mobility_domain_id=owctl
wireless.iface2=wifi-iface
wireless.iface2.device='radio0'
wireless.iface2.mode='ap'
wireless.iface2.ssid='Test2'
wireless.iface2.ieee80211r='0'
wireless.iface2.ieee80211v=0
wireless.iface2.ieee80211k='0'
wireless.iface2.bss_transition=0
wireless.iface2.ft_psk_generate_local='0'
wireless.iface2.mobility_domain_id='owctl'
"""
roam2 = owctl.wifi_roam.parse_roam_config(MIXED_UCI)
check("mixed quotes: 2 ifaces", len(roam2) == 2)
check("mixed: iface1 r=True", roam2[0]["ieee80211r"] is True)
check("mixed: iface1 v=True", roam2[0]["ieee80211v"] is True)
check("mixed: iface1 k=True", roam2[0]["ieee80211k"] is True)
check("mixed: iface2 r=False", roam2[1]["ieee80211r"] is False)
check("mixed: iface2 v=False", roam2[1]["ieee80211v"] is False)

# Test empty input
check("empty input returns []", owctl.wifi_roam.parse_roam_config("") == [])
check("None input returns []", owctl.wifi_roam.parse_roam_config(None) == [])


# ---------- build_roam_cmds ----------
print("\n=== build_roam_cmds ===")
cmds = owctl.wifi_roam.build_roam_cmds("test_iface", enable=True, mobility_domain="owctl")
cmd_text = "\n".join(cmds)
check("build_roam_cmds enable=True includes ieee80211r=1", "ieee80211r=1" in cmd_text)
check("build_roam_cmds enable=True includes ieee80211v=1", "ieee80211v=1" in cmd_text)
check("build_roam_cmds enable=True includes ieee80211k=1", "ieee80211k=1" in cmd_text)
check("build_roam_cmds enable=True includes bss_transition=1", "bss_transition=1" in cmd_text)
check("build_roam_cmds enable=True includes ft_psk_generate_local=1", "ft_psk_generate_local=1" in cmd_text)
check("build_roam_cmds enable=True includes ft_over_ds=0", "ft_over_ds=0" in cmd_text)
check("build_roam_cmds enable=True includes mobility_domain_id", "mobility_domain_id" in cmd_text)
check("build_roam_cmds enable=True ends with commit and reload", cmd_text.endswith("wifi reload"))

cmds_off = owctl.wifi_roam.build_roam_cmds("test_iface", enable=False)
cmd_text_off = "\n".join(cmds_off)
check("build_roam_cmds enable=False includes ieee80211r=0", "ieee80211r=0" in cmd_text_off)
check("build_roam_cmds enable=False includes ieee80211v=0", "ieee80211v=0" in cmd_text_off)
check("build_roam_cmds enable=False includes ieee80211k=0", "ieee80211k=0" in cmd_text_off)
check("build_roam_cmds enable=False includes bss_transition=0", "bss_transition=0" in cmd_text_off)
check("build_roam_cmds enable=False ends with commit and reload", cmd_text_off.endswith("wifi reload"))

# Test validation
try:
    owctl.wifi_roam.build_roam_cmds("bad section!")
    check("build_roam_cmds rejects invalid section", False)
except Exception as e:
    check("build_roam_cmds rejects invalid section", "400" in str(e))

try:
    owctl.wifi_roam.build_roam_cmds("valid", enable=True, mobility_domain="x" * 9)
    check("build_roam_cmds rejects long mobility_domain", False)
except Exception as e:
    check("build_roam_cmds rejects long mobility_domain", "400" in str(e))


# ---------- parse_station_dump ----------
print("\n=== parse_station_dump ===")
STATION_JSON = json.dumps({
    "clients": {
        "aa:bb:cc:dd:ee:ff": {
            "signal": -45,
            "mode": "802.11n",
            "tx_bitrate": "65 Mbps",
            "authorized": True,
            "authenticated": True
        },
        "11:22:33:44:55:66": {
            "signal": -70,
            "mode": "802.11ac",
            "authorized": True,
            "authenticated": False
        },
        "invalid": "not_a_dict"
    }
})
stations = owctl.wifi_roam.parse_station_dump(STATION_JSON)
check("parse_station_dump returns list", isinstance(stations, list))
check("parse_station_dump parses 2 valid clients", len(stations) == 2)
check("client 1 has mac", stations[0]["mac"] == "aa:bb:cc:dd:ee:ff")
check("client 1 has signal", stations[0]["signal"] == -45)
check("client 1 has mode", stations[0]["mode"] == "802.11n")
check("client 1 has tx_bitrate", stations[0]["tx_bitrate"] == "65 Mbps")
check("client 1 authorized", stations[0]["authorized"] is True)
check("client 1 authenticated", stations[0]["authenticated"] is True)
check("client 2 has mac", stations[1]["mac"] == "11:22:33:44:55:66")
check("client 2 has signal", stations[1]["signal"] == -70)
check("client 2 missing tx_bitrate is None", stations[1]["tx_bitrate"] is None)
check("client 2 authorized", stations[1]["authorized"] is True)
check("client 2 not authenticated", stations[1]["authenticated"] is False)

# Malformed JSON
check("malformed JSON returns []", owctl.wifi_roam.parse_station_dump("not json") == [])
check("empty string returns []", owctl.wifi_roam.parse_station_dump("") == [])
check("None returns []", owctl.wifi_roam.parse_station_dump(None) == [])


# ---------- Endpoint tests with mocking ----------
print("\n=== Endpoint tests (mocked) ===")

# Mock devices in DB
# We need some test devices
# First clean up any existing test devices
owctl.execute("DELETE FROM devices WHERE host IN ('10.0.0.1', '10.0.0.2', '10.0.0.3')")
owctl.execute("DELETE FROM network_roam")
owctl.execute("DELETE FROM roam_devices")

dev1 = owctl.execute("INSERT INTO devices(name, host, role, access, ssh_port, ssh_user, added_at) VALUES(?,?,?,?,?,?,?)",
            ("ap1", "10.0.0.1", "ap", "ssh", 22, "root", owctl.now()))
dev2 = owctl.execute("INSERT INTO devices(name, host, role, access, ssh_port, ssh_user, added_at) VALUES(?,?,?,?,?,?,?)",
            ("ap2", "10.0.0.2", "ap", "ssh", 22, "root", owctl.now()))
dev3 = owctl.execute("INSERT INTO devices(name, host, role, access, added_at) VALUES(?,?,?,?,?)",
            ("luci_ap", "10.0.0.3", "ap", "luci", owctl.now()))

# Test GET /api/wifi/roam
# Mock read_roam_config for SSH devices
original_read_roam = owctl.wifi_roam.read_roam_config
def mock_read_roam(dev):
    if dev["name"] == "ap1":
        return [{"section": "iface1", "ssid": "Test1", "ieee80211r": True}]
    if dev["name"] == "ap2":
        raise RuntimeError("SSH connection failed")
    return {"error": "ssh failed"}

owctl.wifi_roam.read_roam_config = mock_read_roam

resp = client.get("/api/wifi/roam")
check("GET /api/wifi/roam returns 200", resp.status_code == 200)
data = resp.json()
check("GET /api/wifi/roam has devices key", "devices" in data)
# JSON keys are strings
dev1_str, dev2_str, dev3_str = str(dev1), str(dev2), str(dev3)
# ap1 returns the mock result, wrapped with the endpoint's device identity
_d1 = data["devices"].get(dev1_str) or {}
check("GET /api/wifi/roam ap1 has data",
      (_d1.get("ifaces") == [{"section": "iface1", "ssid": "Test1", "ieee80211r": True}]
       and bool(_d1.get("device"))) == True)
# ap2 returns error dict from exception
check("GET /api/wifi/roam ap2 has error", "error" in data["devices"].get(dev2_str, {}))
# luci_ap is skipped
luci_result = data["devices"].get(dev3_str, {})
check("GET /api/wifi/roam luci_ap has error", "error" in luci_result and "luci-only" in luci_result.get("error", ""))

# Restore
owctl.wifi_roam.read_roam_config = original_read_roam


# Test GET /api/wifi/stations
original_read_station = owctl.wifi_roam.read_station_map
def mock_read_station(dev):
    if dev["name"] == "ap1":
        return {"device": "ap1", "radios": [
            {"iface": "iface1", "ubus": "wlan0", "clients": [
                {"mac": "aa:bb:cc:dd:ee:ff", "signal": -50, "mode": "802.11n", "tx_bitrate": "65 Mbps", "authorized": True, "authenticated": True}
            ]}
        ]}
    if dev["name"] == "ap2":
        raise RuntimeError("SSH failed")
    return {"device": "ap2", "error": "ssh failed"}

owctl.wifi_roam.read_station_map = mock_read_station

resp = client.get("/api/wifi/stations")
check("GET /api/wifi/stations returns 200", resp.status_code == 200)
data = resp.json()
check("GET /api/wifi/stations has devices", "devices" in data)
check("GET /api/wifi/stations has clients", "clients" in data)
check("GET /api/wifi/stations ap1 has radio", len(data["devices"]) >= 2)
check("GET /api/wifi/stations clients flat list", len(data["clients"]) >= 1)
check("GET /api/wifi/stations client has mac/device/iface/signal/mode", all(k in data["clients"][0] for k in ("mac", "device", "iface", "signal", "mode")))

owctl.wifi_roam.read_station_map = original_read_station


# Test POST /api/wifi/roam
# Mock _ssh_connect and _exec_capture and _run_ssh
original_ssh_connect = owctl._ssh_connect
original_exec_capture = owctl._exec_capture
original_run_ssh = owctl._run_ssh
original_wifi_radios = owctl._wifi_radios
original_parse_wifi_ifaces = owctl._parse_wifi_ifaces

# Mock SSH functions
class MockClient:
    def close(self): pass

def mock_ssh_connect(dev):
    return MockClient()

def mock_exec_capture(client, cmd, timeout=10):
    if "uci show wireless" in cmd:
        return (SAMPLE_UCI, "", 0)
    return ("", "", 0)

captured_ssh_scripts = []

def mock_run_ssh(dev, cmd, action, detail, ok_msg):
    captured_ssh_scripts.append(cmd)
    return {"ok": True}

def mock_wifi_radios(dev):
    return {"radio0": "5GHz", "radio1": "2.4GHz"}

def mock_parse_wifi_ifaces(text):
    # Return mock data directly to avoid recursion
    return [
        {"name": "default_ap_5g", "mode": "ap", "ssid": "Home5G", "band": "5GHz"},
        {"name": "default_ap_2g", "mode": "ap", "ssid": "Home2G", "band": "2.4GHz"},
        {"name": "guest_wifi", "mode": "ap", "ssid": "Guest", "band": "5GHz"},
    ]

owctl._ssh_connect = mock_ssh_connect
owctl._exec_capture = mock_exec_capture
owctl._run_ssh = mock_run_ssh
owctl._wifi_radios = mock_wifi_radios
owctl._parse_wifi_ifaces = mock_parse_wifi_ifaces

resp = client.post("/api/wifi/roam", json={"enable": True, "mobility_domain": "testmd"})
print(f"DEBUG POST /api/wifi/roam status: {resp.status_code}")
print(f"DEBUG POST /api/wifi/roam response: {resp.text}")
check("POST /api/wifi/roam returns 200", resp.status_code == 200)
data = resp.json()
check("POST /api/wifi/roam has ok_count", "ok_count" in data)
check("POST /api/wifi/roam has fail_count", "fail_count" in data)
check("POST /api/wifi/roam has results", "results" in data)
check("POST /api/wifi/roam ok_count=2 (ap1 + ap2)", data.get("ok_count") == 2)
check("POST /api/wifi/roam fail_count=0", data.get("fail_count") == 0)

# Verify DB persistence
roam_row = owctl.q("SELECT * FROM network_roam ORDER BY id DESC LIMIT 1")
print(f"DEBUG: network_roam rows: {roam_row}")
check("network_roam row inserted", len(roam_row) == 1)
check("network_roam enable=1", roam_row[0]["enable"] == 1)
check("network_roam mobility_domain", roam_row[0]["mobility_domain"] == "testmd")

roam_dev_rows = owctl.q("SELECT * FROM roam_devices")
print(f"DEBUG: roam_devices rows: {roam_dev_rows}")
check("roam_devices rows inserted", len(roam_dev_rows) == 6)  # 3 ifaces * 2 devices


# Test POST /api/wifi/roam with ssid filter
resp = client.post("/api/wifi/roam", json={"ssid": "Home5G", "enable": True, "mobility_domain": "testmd"})
check("POST /api/wifi/roam with ssid filter returns 200", resp.status_code == 200)
data = resp.json()
check("POST /api/wifi/roam with ssid ok_count=2", data.get("ok_count") == 2)

# Regression: multi-command blocks must be newline-delimited (a "".join of uci
# lines runs as ONE garbage line on the device — silent no-op apply).
joined_ok = any("ieee80211r=1\nuci set " in s for s in captured_ssh_scripts)
check("roam apply scripts are newline-delimited", joined_ok)
# Regression: repeated applies must not grow the tables (single spec row,
# unique device/section upsert).
check("network_roam stays 1 row after re-apply",
      len(owctl.q("SELECT * FROM network_roam")) == 1)
check("roam_devices stays 6 rows after re-apply",
      len(owctl.q("SELECT * FROM roam_devices")) == 6)


# Test POST /api/wifi/roam/delete
# Need to reset mocks for delete endpoint
def mock_ssh_connect_del(dev):
    if dev["name"] == "ap2":
        raise RuntimeError("connection refused")
    return MockClient()

def mock_exec_capture_del(client, cmd, timeout=10):
    if "uci show wireless" in cmd:
        return (SAMPLE_UCI, "", 0)
    return ("", "", 0)

def mock_run_ssh_del(dev, cmd, action, detail, ok_msg):
    if dev["name"] == "ap2":
        raise RuntimeError("ssh failed")
    return {"ok": True}

owctl._ssh_connect = mock_ssh_connect_del
owctl._exec_capture = mock_exec_capture_del
owctl._run_ssh = mock_run_ssh_del
owctl._wifi_radios = mock_wifi_radios
owctl._parse_wifi_ifaces = mock_parse_wifi_ifaces

# First, insert some roam_devices rows for the delete test
owctl.execute("DELETE FROM roam_devices")
owctl.execute("INSERT INTO roam_devices(device_id, section, applied_at) VALUES(?,?,?)", (dev1, "default_ap_5g", owctl.now()))
owctl.execute("INSERT INTO roam_devices(device_id, section, applied_at) VALUES(?,?,?)", (dev1, "guest_wifi", owctl.now()))

resp = client.post("/api/wifi/roam/delete", json={"ssid": "Home5G"})
print(f"DEBUG DELETE status: {resp.status_code}")
print(f"DEBUG DELETE response: {resp.text}")
check("POST /api/wifi/roam/delete returns 200", resp.status_code == 200)
data = resp.json()
check("POST /api/wifi/roam/delete has ok_count", "ok_count" in data)
check("POST /api/wifi/roam/delete has results", "results" in data)

# Verify roam_devices rows deleted
# Only default_ap_5g should be deleted (ssid="Home5G" matches only that section)
roam_dev_rows_5g = owctl.q("SELECT * FROM roam_devices WHERE section='default_ap_5g'")
roam_dev_rows_guest = owctl.q("SELECT * FROM roam_devices WHERE section='guest_wifi'")
check("roam_devices rows deleted for ssid (Home5G)", len(roam_dev_rows_5g) == 0)
check("guest_wifi rows NOT deleted (different ssid)", len(roam_dev_rows_guest) == 1)  # guest_wifi has ssid=Guest


# Test POST /api/wifi/roam with failing device
def mock_ssh_connect_fail(dev):
    if dev["name"] == "ap2":
        raise RuntimeError("connection refused")
    return MockClient()

def mock_exec_capture2(client, cmd, timeout=10):
    if "uci show wireless" in cmd:
        return (SAMPLE_UCI, "", 0)
    return ("", "", 0)

def mock_run_ssh2(dev, cmd, action, detail, ok_msg):
    if dev["name"] == "ap2":
        raise RuntimeError("ssh failed")
    return {"ok": True}

owctl._ssh_connect = mock_ssh_connect_fail
owctl._exec_capture = mock_exec_capture2
owctl._run_ssh = mock_run_ssh2

resp = client.post("/api/wifi/roam", json={"enable": True, "mobility_domain": "testmd"})
check("POST /api/wifi/roam with one fail returns 200", resp.status_code == 200)
data = resp.json()
check("POST /api/wifi/roam ok_count=1", data.get("ok_count") == 1)
check("POST /api/wifi/roam fail_count=1", data.get("fail_count") == 1)
results = data.get("results", [])
ap2_result = next((r for r in results if r.get("device") == "ap2"), None)
check("POST /api/wifi/roam ap2 result has error", ap2_result and "error" in ap2_result)


# Restore SSH mocks
owctl._ssh_connect = original_ssh_connect
owctl._exec_capture = original_exec_capture
owctl._run_ssh = original_run_ssh
owctl._wifi_radios = original_wifi_radios
owctl._parse_wifi_ifaces = original_parse_wifi_ifaces


# Test that wifi_roam paths are in _ADMIN_ONLY_PATHS
# (checks_route_roles.py tests the actual 403 behavior with OWCTL_ALLOW_OPEN=0)
check("POST /api/wifi/roam in _ADMIN_ONLY_PATHS", "/api/wifi/roam" in owctl._ADMIN_ONLY_PATHS)
check("POST /api/wifi/roam/delete in _ADMIN_ONLY_PATHS", "/api/wifi/roam/delete" in owctl._ADMIN_ONLY_PATHS)

# Verify the regex matches concrete paths
import re as _re
check("_ADMIN_ONLY_RE matches /api/wifi/roam",
      any(rx.match("/api/wifi/roam") for rx in owctl._ADMIN_ONLY_RE))
check("_ADMIN_ONLY_RE matches /api/wifi/roam/delete",
      any(rx.match("/api/wifi/roam/delete") for rx in owctl._ADMIN_ONLY_RE))

# Admin should succeed (test normal operation, not auth)
resp = client.post("/api/wifi/roam", json={"enable": True, "mobility_domain": "x"})
check("Admin gets 200 on POST /api/wifi/roam", resp.status_code == 200)


# Cleanup test devices
owctl.execute("DELETE FROM devices WHERE id IN (?,?,?)", (dev1, dev2, dev3))
owctl.execute("DELETE FROM users WHERE username='obs'")
owctl.execute("DELETE FROM network_roam WHERE id=1")
owctl.execute("DELETE FROM roam_devices")

print(f"\n=== SUMMARY ===")
print(f"Passed: {passed}")
print(f"Failed: {failed}")

if failed > 0:
    sys.exit(1)