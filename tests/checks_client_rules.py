#!/usr/bin/env python3
"""checks_client_rules.py — per-client MAC block/allow + wifi isolation."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmp
os.environ["OWCTL_ALLOW_OPEN"] = "1"

import owctl  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

client = TestClient(owctl.app)
CHECKS = []


def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond), extra))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))


owctl.init_db()

# ── normalize_mac ────────────────────────────────────────────────────────
check("normalize_mac lowercase colons",
      owctl.normalize_mac("AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff")
check("normalize_mac hyphens",
      owctl.normalize_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff")
check("normalize_mac mixed",
      owctl.normalize_mac("aa:bb-cc:dd-ee:ff") == "aa:bb:cc:dd:ee:ff")
for bad in ("", "nonsense", "aa:bb:cc:dd:ee", "gg:bb:cc:dd:ee:ff", "a;reboot"):
    try:
        owctl.normalize_mac(bad)
        check(f"normalize_mac rejects {bad!r}", False, "no raise")
    except owctl.HTTPException as e:
        check(f"normalize_mac rejects {bad!r}", e.status_code == 400)

# ── generated names ──────────────────────────────────────────────────────
check("block_rule_name", owctl.block_rule_name("AA:BB:CC:DD:EE:FF") == "owctl_block_aabbccddeeff")
check("allow_rule_name", owctl.allow_rule_name("aa:bb:cc:dd:ee:ff") == "owctl_allow_aabbccddeeff")

# ── command builders ─────────────────────────────────────────────────────
cmds = owctl.build_block_rule_cmds("aa:bb:cc:dd:ee:ff", ["lan", "guest"])
check("one rule per zone (add+delete)",
      sum(1 for c in cmds if c.startswith("uci set firewall.owctl_block_aabbccddeeff_lan")) == 7,
      f"got {cmds}")
check("lan+guest rule prefixes present",
      any("owctl_block_aabbccddeeff_guest" in c for c in cmds)
      and any("owctl_block_aabbccddeeff_lan" in c for c in cmds))
check("block target REJECT", "uci set firewall.owctl_block_aabbccddeeff_lan.target='REJECT'" in cmds,
      f"got {cmds}")
check("src_mac quoted",
      "uci set firewall.owctl_block_aabbccddeeff_lan.src_mac='aa:bb:cc:dd:ee:ff'" in cmds)
check("commit firewall last", cmds[-1] == "uci commit firewall")
acmds = owctl.build_block_rule_cmds("aa:bb:cc:dd:ee:ff", ["lan"], block=False)
check("allow target ACCEPT",
      "uci set firewall.owctl_allow_aabbccddeeff_lan.target='ACCEPT'" in acmds, f"got {acmds}")
check("allow name prefix", not any("owctl_block_" in c for c in acmds))

try:
    owctl.build_isolation_cmds(["wlan0; reboot"], True)
    check("isolation rejects bad section", False, "no raise")
except owctl.HTTPException as e:
    check("isolation rejects bad section", e.status_code == 400)
icmds = owctl.build_isolation_cmds(["default_radio0", "wifinet1"], True)
check("isolation cmds", icmds == [
    "uci set wireless.default_radio0.isolation='1'",
    "uci set wireless.wifinet1.isolation='1'",
    "uci commit wireless"], f"got {icmds}")
icmds0 = owctl.build_isolation_cmds(["default_radio0"], False)
check("isolation disable", "isolation='0'" in icmds0[0])

# hostile MAC never reaches a command
_calls = []
_orig_run = owctl._run_ssh
owctl._run_ssh = lambda *a, **k: _calls.append(a)
try:
    owctl.apply_block({"name": "d", "host": "10.0.0.1"}, "evil;mac", "block")
    check("apply_block raises before SSH", False, "no raise")
except owctl.HTTPException as e:
    check("apply_block raises before SSH", e.status_code == 400 and not _calls)
finally:
    owctl._run_ssh = _orig_run

# ── endpoints with monkeypatched helpers ─────────────────────────────────
dev1 = {"name": "box1", "host": "10.0.0.1", "access": "ssh"}
owctl.execute("INSERT INTO devices(name,host,access,status,added_at) VALUES('box1','10.0.0.1','ssh','unknown',?)", (owctl.now(),))
owctl.execute("INSERT INTO devices(name,host,access,status,added_at) VALUES('luci1','10.0.0.2','luci','unknown',?)", (owctl.now(),))

block_calls = []
owctl.apply_block = lambda dev, mac, action, zones=None, apply=True: block_calls.append((dev["name"], mac, action))
owctl.read_client_rules = lambda dev: {"device": dev["name"], "rules": [
    {"name": "owctl_block_aabbccddeeff_lan", "target": "REJECT", "src_mac": "aa:bb:cc:dd:ee:ff"}],
    "isolation": [{"section": "default_radio0", "value": "1"}]}
owctl.apply_isolation = lambda dev, enable, ssid=None, apply=True: (
    block_calls.append(("iso", dev["name"], enable)) or {"ok": True, "detail": "2 ifaces"})

r = client.get("/api/client-rules")
check("GET /api/client-rules 200", r.status_code == 200, f"got {r.status_code}")
j = r.json()
check("GET has rules+devices keys", "rules" in j and "devices" in j)
check("GET non-ssh device error entry",
      any(d.get("error") for d in j["devices"]), f"got {j['devices']}")

r = client.post("/api/client-rules", json={"mac": "AA:BB:CC:DD:EE:FF"})
check("POST block 200", r.status_code == 200, f"got {r.status_code} {r.text[:200]}")
j = r.json()
check("POST fan-out only ssh devices", j.get("ok_count") == 1 and j.get("fail_count") == 0,
      f"got {j}")
check("apply_block called with normalized mac",
      block_calls and block_calls[-1][1] == "aa:bb:cc:dd:ee:ff", f"got {block_calls}")

rows = owctl.q("SELECT * FROM client_rules WHERE mac='aa:bb:cc:dd:ee:ff'")
check("DB row created", len(rows) == 1 and rows[0]["action"] == "block")
r = client.post("/api/client-rules", json={"mac": "aa:bb:cc:dd:ee:ff", "action": "allow"})
check("POST repeat upserts 200", r.status_code == 200, f"got {r.text[:200]}")
rows = owctl.q("SELECT * FROM client_rules WHERE mac='aa:bb:cc:dd:ee:ff'")
check("upsert updates action", len(rows) == 1 and rows[0]["action"] == "allow", f"got {rows}")

r = client.post("/api/client-rules", json={"mac": "evil;mac"})
check("POST bad mac 400 before helpers", r.status_code == 400, f"got {r.status_code}")

rid = rows[0]["id"]
iso_del_calls = []
owctl._run_ssh = lambda dev, cmd, action, detail, ok_msg: iso_del_calls.append((dev["name"], cmd))
r = client.delete(f"/api/client-rules/{rid}")
check("DELETE rule 200", r.status_code == 200, f"got {r.status_code} {r.text[:200]}")
check("DELETE fans out uci deletes",
      iso_del_calls and "owctl_allow_aabbccddeeff_lan" in iso_del_calls[0][1]
      and "owctl_allow_aabbccddeeff_guest" in iso_del_calls[0][1],
      f"got {iso_del_calls[0][1] if iso_del_calls else None}")
check("DELETE removes DB row",
      not owctl.q("SELECT * FROM client_rules WHERE id=?", (rid,)))
r = client.delete("/api/client-rules/99999")
check("DELETE unknown rule 404", r.status_code == 404, f"got {r.status_code}")

r = client.post("/api/wifi/isolation", json={"enable": True})
check("POST isolation 200", r.status_code == 200, f"got {r.status_code} {r.text[:200]}")
j = r.json()
check("isolation fan-out counts", j.get("ok_count") == 1 and j.get("fail_count") == 0, f"got {j}")
check("apply_isolation called", any(c[0] == "iso" for c in block_calls))

# ── observer classification (static) ─────────────────────────────────────
for p in ("/api/client-rules", "/api/client-rules/{rid}", "/api/wifi/isolation"):
    check(f"{p} in _ADMIN_ONLY_PATHS", p in owctl._ADMIN_ONLY_PATHS)

# ── summary ──────────────────────────────────────────────────────────────
if not CHECKS:
    print("FATAL: no checks ran")
    sys.exit(1)
p_ = sum(1 for _, ok, _ in CHECKS if ok)
print(f"\n=== SUMMARY ===\n{p_}/{len(CHECKS)} checks passed")
failed = [n for n, ok, _ in CHECKS if not ok]
if failed:
    print("FAILURES:", failed)
    sys.exit(1)
print("ALL CLIENT-RULES CHECKS PASSED")
