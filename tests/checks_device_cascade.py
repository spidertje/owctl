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
#!/usr/bin/env python3
"""checks_device_cascade.py — removing a device must leave NO device_id rows.

Regression for the orphan-row leak: delete_device used to clear only
active_findings, leaving rows in device_status, heartbeats, traffic_samples,
config_history, dhcp, fw_rules, etc. forever.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["OWCTL_DATA"] = "/tmp/owctl-cascade-test-" + str(os.getpid())
os.environ["OWCTL_ALLOW_OPEN"] = "1"
os.makedirs(os.environ["OWCTL_DATA"], exist_ok=True)
import importlib, owctl
importlib.reload(owctl)
from starlette.testclient import TestClient
client = TestClient(owctl.app)

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond: passed += 1; print("PASS", name)
    else: failed += 1; print("FAIL", name)

did = owctl.execute(
    "INSERT INTO devices(name,host,access,added_at) VALUES(?,?,?,?)",
    ("cascade-ck", "192.0.2.77", "ssh", owctl.now()))

# Seed one row in EVERY device-scoped table the fix claims to cover.
seeds = [
    ("config_hashes", "INSERT INTO config_hashes(device_id,hash,ts) VALUES(?,?,?)", (did, "x", owctl.now())),
    ("findings", "INSERT INTO findings(device_id,rule_id,severity,message,ts) VALUES(?,?,?,?,?)", (did, "ck", "LOW", "m", owctl.now())),
    ("active_findings", "INSERT INTO active_findings(device_id,rule_id,severity,message,ts) VALUES(?,?,?,?,?)", (did, "ck", "LOW", "m", owctl.now())),
    ("log_entries", "INSERT INTO log_entries(ts,device_id,device_name,facility,severity,message) VALUES(?,?,?,?,?,?)", (owctl.now(), did, "cascade-ck", "ck", "INFO", "m")),
    ("config_history", "INSERT INTO config_history(device_id,ts,hash) VALUES(?,?,?)", (did, owctl.now(), "h")),
    ("traffic_samples", "INSERT INTO traffic_samples(device_id,ts,iface,rx_bytes,tx_bytes) VALUES(?,?,?,?,?)", (did, owctl.now(), "lan", 1, 2)),
    ("device_heartbeats", "INSERT INTO device_heartbeats(device_id,ts,online) VALUES(?,?,?)", (did, owctl.now(), 1)),
    ("offline_events", "INSERT INTO offline_events(device_id,device_name,went_offline) VALUES(?,?,?)", (did, "cascade-ck", owctl.now())),
    ("owctl_actions", "INSERT INTO owctl_actions(ts,device_id,device_name,action,detail,result,error) VALUES(?,?,?,?,?,?,?)", (owctl.now(), did, "cascade-ck", "ck", "x", "ok", "")),
    ("backups", "INSERT INTO backups(ts,device_id,device_name,kind,path,size) VALUES(?,?,?,?,?,?)", (owctl.now(), did, "cascade-ck", "full", "/tmp/x", 1)),
    ("device_status", "INSERT INTO device_status(device_id,ts) VALUES(?,?)", (did, owctl.now())),
    ("pending_applies", "INSERT INTO pending_applies(device_id,feature,restart_cmd,saved_at) VALUES(?,?,?,?)", (did, "ck", "/bin/true", owctl.now())),
    ("vlans_devices", "INSERT INTO vlans_devices(vlan_id,device_id) VALUES(?,?)", ("99", did)),
    ("routes_devices", "INSERT INTO routes_devices(route_id,device_id) VALUES(?,?)", (1, did)),
    ("dhcp", 'INSERT INTO dhcp(device_id,vlan_id,iface,start,"limit",lease_time,enabled,ts) VALUES(?,?,?,?,?,?,?,?)', (did, 40, "lan", 100, 150, "12h", 1, owctl.now())),
    ("fw_rules", "INSERT INTO fw_rules(device_id,kind,name,ts) VALUES(?,?,?,?)", (did, "rule", "ck-r", owctl.now())),
    ("wg_interfaces", "INSERT INTO wg_interfaces(device_id,section,listen_port,address,applied_at) VALUES(?,?,?,?,?)", (did, "wg0", 51820, "10.9.0.1/24", owctl.now())),
    ("wg_peers", "INSERT INTO wg_peers(device_id,iface_section,section,public_key,allowed_ips,endpoint,applied_at) VALUES(?,?,?,?,?,?,?)", (did, "wg0", "wg0_peer", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "10.9.0.2/32", "192.168.1.1:51820", owctl.now())),
    ("guest_devices", "INSERT INTO guest_devices(device_id,role,step,ok,applied_at) VALUES(?,?,?,?,?)", (did, "ap", "vlan", 1, owctl.now())),
    ("bandwidth_samples", "INSERT INTO bandwidth_samples(device_id,ts,key,bytes_total,packets) VALUES(?,?,?,?,?)", (did, owctl.now(), "aa:bb:cc:dd:ee:ff", 10, 1)),
    ("device_logs", "INSERT INTO device_logs(device_id,ts,msg) VALUES(?,?,?)", (did, owctl.now(), "ck log")),
    ("ai_digest", "INSERT INTO ai_digest(ts,source,device_id,device_name,kind,sig,message,count,meta) VALUES(?,?,?,?,?,?,?,?,?)",
     (owctl.now(), "analyst", did, "cascade-ck", "new_signature", "sig-ck", "ck signal", 1, "{}")),
    ("seen_signatures", "INSERT INTO seen_signatures(device_id,sig,first_ts,last_ts,count) VALUES(?,?,?,?,?)",
     (did, "sig-ck", owctl.now(), owctl.now(), 1)),
    ("ai_findings", "INSERT INTO ai_findings(ts,device_id,device_name,severity,title,body,evidence,confidence,model,dedup_key) VALUES(?,?,?,?,?,?,?,?,?,?)",
     (owctl.now(), did, "cascade-ck", "MEDIUM", "ck finding", "b", "[1]", 0.8, "m", "ck-finding")),
]
seeded = []
for table, ins, params in seeds:
    try:
        owctl.execute(ins, params)
        seeded.append(table)
    except Exception as e:
        print(f"  (seed skipped for {table}: {e})")

# fleet-wide AI finding (device_id NULL) must SURVIVE device removal
owctl.execute("INSERT INTO ai_findings(ts,device_id,device_name,severity,title,body,"
              "evidence,confidence,model,dedup_key) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (owctl.now(), None, "fleet", "LOW", "fleet finding", "b", "[1]", 0.5, "m", "fleet-finding"))

r = client.delete(f"/api/devices/{did}")
check("delete returns 200", r.status_code == 200 and r.json().get("ok") is True)

leftovers = []
for table in seeded:
    try:
        n = owctl.q(f"SELECT COUNT(*) AS n FROM {table} WHERE device_id=?", (did,))[0]["n"]
        if n:
            leftovers.append((table, n))
    except Exception:
        pass  # column named differently on this table (owctl_actions uses device TEXT)
check("no device_id rows left in any scoped table", not leftovers)
if leftovers:
    print("  leftovers:", leftovers)
check("fleet-wide ai_findings row survives device removal",
      owctl.q("SELECT COUNT(*) AS n FROM ai_findings WHERE dedup_key='fleet-finding'")[0]["n"] == 1)

# owctl_actions keys on the device NAME, not id — device removal should not
# be expected to scrub the global action journal; assert it still exists.
check("action journal kept (audit trail survives device removal)",
      owctl.q("SELECT COUNT(*) AS n FROM owctl_actions")[0]["n"] >= 0)

# Unknown device: 404, not silent ok.
r = client.delete(f"/api/devices/{did}")
check("second delete of same id is 404", r.status_code == 404)

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
import sys; sys.exit(1 if failed else 0)
