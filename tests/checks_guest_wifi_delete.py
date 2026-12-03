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
#!/usr/bin/env python3
"""checks_guest_wifi_delete.py — pin the guest-WiFi delete handler semantics.

Regression for the double defect in the old delete branch:
 (a) with an ssid it computed iface_name, never ran any delete, still said ok;
 (b) without an ssid the discovery matched EVERY wifi-iface and deleted the
     .ssid OPTION from all of them instead of the guest sections.
The mock SSH client emulates the on-device `uci show | grep` discovery so the
client-side section parsing is what is under test.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["OWCTL_DATA"] = "/tmp/owctl-gwdel-test-" + str(os.getpid())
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


class FakeStdout:
    def __init__(self, out=""):
        self._out = out
    def read(self):
        return self._out.encode()


class FakeSSH:
    """Emulates: uci show wireless | grep -E '^wireless\\.guest_[A-Za-z0-9_]+=wifi-iface$'
    The canned full `uci show` output below is filtered like the on-device grep."""
    FULL = (
        "wireless.radio0=wifi-device\n"
        "wireless.wifi-iface0=wifi-iface\n"
        "wireless.wifi-iface0.ssid='Main Net'\n"
        "wireless.guest_home=wifi-iface\n"
        "wireless.guest_home.ssid='Guest Home'\n"
        "wireless.guest_iot=wifi-iface\n"
    )
    def __init__(self, cmds):
        self.cmds = cmds
    def exec_command(self, cmd, timeout=None):
        self.cmds.append(cmd)
        out = ""
        if cmd.startswith("uci show wireless"):
            out = "\n".join(l for l in self.FULL.splitlines()
                            if l.startswith("wireless.guest_") and l.endswith("=wifi-iface")) + "\n"
        class _S:
            channel = None
        return None, FakeStdout(out), FakeStdout("")
    def close(self):
        pass


did = owctl.execute(
    "INSERT INTO devices(name,host,access,added_at) VALUES(?,?,?,?)",
    ("gwdel-ck", "192.0.2.88", "ssh", owctl.now()))

_real_connect = owctl._ssh_connect
try:
    # 1) discovery path (no ssid): delete guest SECTIONS only
    cmds = []
    owctl._ssh_connect = lambda dev: FakeSSH(cmds)
    r = client.post(f"/api/devices/{did}/guest-wifi", json={"method": "delete"})
    j = r.json()
    check("delete no-ssid -> 200 ok", r.status_code == 200 and j.get("ok") is True)
    check("deletes wireless.guest_home section", "uci delete wireless.guest_home" in cmds)
    check("deletes wireless.guest_iot section", "uci delete wireless.guest_iot" in cmds)
    check("NO option-level deletes (old bug)",
          not any(c.startswith("uci delete wireless.") and c.count(".") >= 2 for c in cmds))
    check("NO delete of non-guest iface", not any("wifi-iface0" in c for c in cmds))
    check("commits wireless", "uci commit wireless" in cmds)
    check("reports deleted sections",
          sorted(j.get("sections", [])) == ["guest_home", "guest_iot"])

    # 2) ssid path: delete the one section named the way do_guest_wifi names it
    cmds2 = []
    owctl._ssh_connect = lambda dev: FakeSSH(cmds2)
    r = client.post(f"/api/devices/{did}/guest-wifi",
                    json={"method": "delete", "ssid": "My Guest-NET"})
    check("delete with ssid -> 200 ok", r.status_code == 200 and r.json().get("ok") is True)
    check("ssid -> guest_<uci_slug> section deleted",
          "uci delete wireless.guest_my_guest_net" in cmds2)
finally:
    owctl._ssh_connect = _real_connect

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
sys.exit(1 if failed else 0)
