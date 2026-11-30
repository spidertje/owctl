# Copyright (C) 2026 spidertje
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# version 2 as published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
"""checks_vlans.py — verify GET /api/vlans + record-on-apply behavior."""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["OWCTL_DATA"] = "/tmp/owctl-vlans-test-" + str(os.getpid())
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
    if cond: passed += 1; print(f"PASS {name}")
    else: failed += 1; print(f"FAIL {name}")

# 1. empty state -> []
r = client.get("/api/vlans")
check("empty state returns []", r.status_code == 200 and r.json() == [])

# 2. successful apply records the vlan
did = owctl.execute("INSERT INTO devices(name, host, access, added_at) VALUES(?,?,?,?)",
                    ("r1", "192.0.2.1", "ssh", owctl.now()))
owctl.do_vlan = lambda dev, vid, name, subnet, dhcp, devices, rid, apply=True: {
    "device": dev["name"], "role": "router", "ok": True}
r = client.post("/api/vlans/apply", json={"vlan_id": 10, "name": "vlan_10",
                                          "subnet": "192.168.10.0/24", "dhcp": True,
                                          "devices": [did], "router_id": did})
check("apply with ok result succeeds", r.status_code == 200 and r.json()["results"][0]["ok"])
r = client.get("/api/vlans")
vlans = r.json()
check("vlan recorded after successful apply",
      len(vlans) == 1 and vlans[0]["id"] == "10" and vlans[0]["name"] == "vlan_10"
      and vlans[0]["subnet"] == "192.168.10.0/24" and vlans[0]["dhcp"] is True)

# 3. upsert: re-applying same vlan updates, does not duplicate
r = client.post("/api/vlans/apply", json={"vlan_id": 10, "name": "vlan_10b",
                                          "subnet": "192.168.11.0/24", "dhcp": False,
                                          "devices": [did], "router_id": did})
r = client.get("/api/vlans")
vlans = r.json()
check("re-apply upserts (no dup, updated fields)",
      len(vlans) == 1 and vlans[0]["name"] == "vlan_10b"
      and vlans[0]["subnet"] == "192.168.11.0/24" and vlans[0]["dhcp"] is False)

# 4. failed apply does NOT record
owctl.do_vlan = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ssh down"))
r = client.post("/api/vlans/apply", json={"vlan_id": 99, "name": "vlan_99",
                                          "subnet": "10.0.99.0/24", "dhcp": True,
                                          "devices": [did], "router_id": did})
check("failed apply reported", r.status_code == 200 and not r.json()["results"][0]["ok"])
r = client.get("/api/vlans")
check("failed apply not recorded", all(v["id"] != "99" for v in r.json()))

# 5. ordering: add vlan 2, expect 10 first (numeric desc)
owctl.execute("INSERT INTO vlans(vlan_id, name, subnet, dhcp, created_at) VALUES(?,?,?,?,?)",
              ("2", "vlan_2", "192.168.2.0/24", 1, owctl.now()))
r = client.get("/api/vlans")
check("ordered numerically desc", [v["id"] for v in r.json()] == ["10", "2"])

# 6. vlan name validation (Fix A) - bad names should return 400
owctl.do_vlan = lambda dev, vid, name, subnet, dhcp, devices, rid, apply=True: {
    "device": dev["name"], "role": "router", "ok": True}

bad_names = [
    "vlan; echo pwned",
    "vlan$(touch /tmp/evil)",
    "vlan`touch /tmp/evil`",
    "vlan|cat /etc/passwd",
    "vlan && rm -rf /",
    "",
    "-vlan",
    "vlan name with spaces",
    "vlan@name",
    "a" * 33,  # too long (max 32 chars after first)
]
for bad_name in bad_names:
    r = client.post("/api/vlans/apply", json={"vlan_id": 20, "name": bad_name,
                                              "subnet": "192.168.20.0/24", "dhcp": True,
                                              "devices": [did], "router_id": did})
    check(f"vlan apply rejects bad name={bad_name!r}", r.status_code == 400)

# 7. good vlan names should be accepted (200 or 502 for mock SSH, but not 400)
good_names = ["vlan_10", "guest", "test1", "vlan100", "my_vlan_1", "a", "a" + "b" * 31, "123valid"]
for good_name in good_names:
    r = client.post("/api/vlans/apply", json={"vlan_id": 30, "name": good_name,
                                              "subnet": "192.168.30.0/24", "dhcp": True,
                                              "devices": [did], "router_id": did})
    check(f"vlan apply accepts good name={good_name!r}", r.status_code != 400)

# 8. route apply emits vlan_<name> when iface comes from _primary_routed_iface
# This tests the defensive fallback in _primary_routed_iface
import owctl.routing as routing

# Mock the database query
original_q = owctl.q
def mock_q(query, params):
    if "vlans_devices" in query:
        return [{"name": "good_name"}]
    return []
owctl.q = mock_q

# Test that valid vlan name returns vlan_<name>
dev = {"id": 1, "name": "testdev", "access": "ssh"}
result = routing._primary_routed_iface(dev)
check("_primary_routed_iface returns vlan_<name> for valid name", result == "vlan_good_name")

# Test that invalid vlan name falls back to 'lan'
def mock_q_bad(query, params):
    if "vlans_devices" in query:
        return [{"name": "bad;name"}]
    return []
owctl.q = mock_q_bad
dev = {"id": 1, "name": "testdev", "access": "ssh"}
result = routing._primary_routed_iface(dev)
check("_primary_routed_iface falls back to 'lan' for invalid name", result == "lan")

# Restore
owctl.q = original_q

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
print("ALL VLAN CHECKS PASSED" if failed == 0 else "SOME CHECKS FAILED")
os.system(f"rm -rf {os.environ['OWCTL_DATA']}")
import sys; sys.exit(1 if failed else 0)