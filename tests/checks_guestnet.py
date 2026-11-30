#!/usr/bin/env python3
"""checks_guestnet.py — verify guest network orchestration (build_guest_plan, apply, remove, persistence)."""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["OWCTL_DATA"] = "/tmp/owctl-guestnet-test-" + str(os.getpid())
os.environ["OWCTL_ALLOW_OPEN"] = "1"
os.makedirs(os.environ["OWCTL_DATA"], exist_ok=True)
import importlib
import owctl
importlib.reload(owctl)
from starlette.testclient import TestClient

client = TestClient(owctl.app)

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)

owctl.init_db()

# --- Helper: create test devices ---
def make_dev(name, host, role):
    return owctl.execute(
        "INSERT INTO devices(name,host,role,access,added_at) VALUES(?,?,?,?,?)",
        (name, host, role, "ssh", owctl.now()))

router_id = make_dev("router1", "192.0.2.1", "router")
ap1_id = make_dev("ap1", "192.0.2.2", "ap")
ap2_id = make_dev("ap2", "192.0.2.3", "ap")
switch_id = make_dev("switch1", "192.0.2.4", "switch")

# --- 1. build_guest_plan pure assertions ---
spec = {
    "ssid": "GuestNet",
    "password": "secret123",
    "vlan_id": 100,
    "subnet": "192.168.100.0/24",
    "dhcp": True,
    "isolate": True,
    "devices": [
        {"id": router_id, "role": "router"},
        {"id": ap1_id, "role": "ap"},
        {"id": ap2_id, "role": "ap"},
        {"id": switch_id, "role": "switch"},
    ],
}

plan = owctl.build_guest_plan(spec)
check("plan is list", isinstance(plan, list))
check("plan has 4 steps (vlan, wifi, firewall_zone, firewall_rule)", len(plan) == 4)
check("step 0 = vlan", plan[0]["step"] == "vlan")
check("step 1 = wifi", plan[1]["step"] == "wifi")
check("step 2 = firewall_zone", plan[2]["step"] == "firewall_zone")
check("step 3 = firewall_rule", plan[3]["step"] == "firewall_rule")

# VLAN step targets all devices
vlan_step = plan[0]
check("vlan step device_ids includes all 4", set(vlan_step["device_ids"]) == {router_id, ap1_id, ap2_id, switch_id})
check("vlan step params has vlan_id=100", vlan_step["params"]["vlan_id"] == 100)
check("vlan step params has subnet", vlan_step["params"]["subnet"] == "192.168.100.0/24")
check("vlan step params has dhcp=True", vlan_step["params"]["dhcp"] is True)
check("vlan step router_id is router1", vlan_step["params"]["router_id"] == router_id)

# WiFi step targets only APs
wifi_step = plan[1]
check("wifi step device_ids only APs", set(wifi_step["device_ids"]) == {ap1_id, ap2_id})
check("wifi step params has ssid/password/vlan_id", set(wifi_step["params"].keys()) >= {"ssid", "password", "vlan_id"})

# Firewall zone step targets only router
zone_step = plan[2]
check("zone step device_ids only router", set(zone_step["device_ids"]) == {router_id})
check("zone step params zone=guest", zone_step["params"]["zone"] == "guest")
check("zone step params network=vlan_100", zone_step["params"]["network"] == "vlan_100")
check("zone step policies input=REJECT output=ACCEPT forward=REJECT", zone_step["params"]["policies"] == {"input": "REJECT", "output": "ACCEPT", "forward": "REJECT"})

# Firewall rule step
rule_step = plan[3]
check("rule step device_ids only router", set(rule_step["device_ids"]) == {router_id})
check("rule step has rule dict", "rule" in rule_step)
rule = rule_step["rule"]
check("rule dict keys match do_fw_rule expectations", set(rule.keys()) >= {"name", "src", "dest", "target"})
check("rule name is lan_to_guest_100", rule["name"] == "lan_to_guest_100")
check("rule src=lan dest=guest target=ACCEPT", rule["src"] == "lan" and rule["dest"] == "guest" and rule["target"] == "ACCEPT")

# --- 2. isolate=False emits no zone/rules ---
spec_no_iso = dict(spec, isolate=False)
plan_no_iso = owctl.build_guest_plan(spec_no_iso)
check("isolate=False -> only 2 steps (vlan, wifi)", len(plan_no_iso) == 2)
check("isolate=False -> no firewall_zone", all(s["step"] != "firewall_zone" for s in plan_no_iso))
check("isolate=False -> no firewall_rule", all(s["step"] != "firewall_rule" for s in plan_no_iso))

# --- 3. Apply mocks at owctl namespace level ---
def mock_do_vlan(dev, vid, name, subnet, dhcp, devices, router_id, apply=True):
    return {"device": dev["name"], "role": "router", "ok": True}

def mock_do_guest_wifi(dev, ssid, password, vlan_id=None, apply=True, radio=None, iface=None):
    return {"ssid": ssid, "ok": True}

def mock_do_zone_policy(dev, zone, policies, apply=True):
    return {"device": dev["name"], "ok": True, "zone": zone}

def mock_do_fw_rule(dev, rule, apply=True):
    return {"device": dev["name"], "ok": True, "section": owctl._uci_slug(rule["name"])}

owctl.do_vlan = mock_do_vlan
owctl.do_guest_wifi = mock_do_guest_wifi
owctl.do_zone_policy = mock_do_zone_policy
owctl.do_fw_rule = mock_do_fw_rule

r = client.post("/api/guest-network/apply", json=spec)
check("apply returns 200", r.status_code == 200)
j = r.json()
check("apply response has ok/failed/results", set(j.keys()) == {"ok", "failed", "results"})
# 4 devices in vlan step + 2 ap in wifi + 1 router in zone + 1 router in rule = 8 total
check("apply ok=8 (4 vlan devices + 2ap wifi + 1 zone + 1 rule)", j["ok"] == 8)
check("apply failed=0", j["failed"] == 0)
check("apply results all ok", all(r.get("ok") for r in j["results"]))

# --- 4. Verify persistence: GET /api/guest-network shows spec + device rows ---
r = client.get("/api/guest-network")
j = r.json()
check("GET /api/guest-network 200", r.status_code == 200)
check("spec present", j.get("spec") is not None)
spec_got = j["spec"]
check("spec ssid matches", spec_got["ssid"] == "GuestNet")
check("spec vlan_id matches", spec_got["vlan_id"] == 100)
check("spec subnet matches", spec_got["subnet"] == "192.168.100.0/24")
check("spec dhcp matches", spec_got["dhcp"] == 1)
check("spec isolate matches", spec_got["isolate"] == 1)
check("devices list present", isinstance(j.get("devices"), list))

# Check per-device dict has step/ok keys (Fix C)
devices = j.get("devices", [])
check("devices: at least 1 device", len(devices) >= 1)
for dev in devices:
    check(f"device {dev.get('name')}: has step key", "step" in dev)
    check(f"device {dev.get('name')}: has ok key", "ok" in dev)
    check(f"device {dev.get('name')}: has applied_at key", "applied_at" in dev)

# Verify step/ok values match what apply stored (from guest_devices table)
db_rows = owctl.q("SELECT device_id, step, ok FROM guest_devices ORDER BY device_id, step")
for db_row in db_rows:
    dev_id = db_row["device_id"]
    # Find corresponding device-step in API response (one entry per device-step)
    api_dev = next((d for d in devices if d["device_id"] == dev_id and d.get("step") == db_row["step"]), None)
    check(f"device {dev_id} step {db_row['step']}: step matches DB", api_dev is not None)
    check(f"device {dev_id} step {db_row['step']}: ok matches DB", api_dev and api_dev.get("ok") == bool(db_row["ok"]))

# --- 5. Remove endpoint - mock the SSH operations ---
def mock_remove_guest_network(drop_vlan: bool = False):
    """Mock remove function that simulates cleanup without actual SSH."""
    spec_row = owctl.q("SELECT * FROM guest_network LIMIT 1")
    if not spec_row:
        return 0, 0, [{"scope": "spec", "step": "validate", "ok": False, "error": "no guest network configured"}]
    spec = dict(spec_row[0])
    
    # Get devices that have guest_devices rows
    dev_rows = owctl.q("SELECT DISTINCT device_id FROM guest_devices")
    dev_ids = [r["device_id"] for r in dev_rows]
    
    results = []
    ok_count = 0
    fail_count = 0
    
    for dev_id in dev_ids:
        dev = owctl.q("SELECT * FROM devices WHERE id=?", (dev_id,))
        if dev:
            dev = dev[0]
            if dev["access"] == "ssh":
                results.append({"scope": "device", "device": dev["name"], "step": "remove", "ok": True, "error": None})
                ok_count += 1
    
    # Delete guest_devices and guest_network rows
    owctl.execute("DELETE FROM guest_devices")
    owctl.execute("DELETE FROM guest_network")
    
    return ok_count, fail_count, results

owctl.remove_guest_network = mock_remove_guest_network

r = client.post("/api/guest-network/remove", json={})
check("remove returns 200", r.status_code == 200)
j = r.json()
check("remove response has ok/failed/results", set(j.keys()) == {"ok", "failed", "results"})
check("remove ok >= 1", j["ok"] >= 1)

# Verify guest_devices cleared
rows = owctl.q("SELECT COUNT(*) AS n FROM guest_devices")
check("guest_devices cleared", rows[0]["n"] == 0)

# Verify guest_network cleared
rows = owctl.q("SELECT COUNT(*) AS n FROM guest_network")
check("guest_network cleared", rows[0]["n"] == 0)

# --- 6. Observer permissions (covered by checks_route_roles.py) ---
# The guest network paths are in _ADMIN_ONLY_PATHS, so observers get 403
# This is verified by checks_route_roles.py

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
if failed:
    print("SOME CHECKS FAILED")
    import sys
    sys.exit(1)
print("ALL GUESTNET CHECKS PASSED")
os.system(f"rm -rf {os.environ['OWCTL_DATA']}")