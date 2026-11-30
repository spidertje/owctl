#!/usr/bin/env python3
"""checks_wireguard.py — WireGuard fabric: parser, builders, pubkey validation,
endpoint validation (400 before SSH), persistence, link endpoint.

Standard harness: OWCTL_DATA + OWCTL_ALLOW_OPEN before import, reload,
TestClient, counters, exit non-zero on failure.
"""
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["OWCTL_DATA"] = "/tmp/owctl-wg-test-" + str(os.getpid())
os.environ["OWCTL_ALLOW_OPEN"] = "1"
os.makedirs(os.environ["OWCTL_DATA"], exist_ok=True)

import importlib, owctl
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

# ──────────────────────────────────────────────────────────────────────
# FIXTURE: uci show network output (from task description)
# ──────────────────────────────────────────────────────────────────────
UCI_NETWORK = """network.wg0=interface
network.wg0.proto='wireguard'
network.wg0.listen_port='51820'
network.wg0.private_key='BASE64KEY'
network.wg0.address="10.9.0.1 255.255.255.0"
network.wg0_10=wireguard_peer
network.wg0_10.interface='wg0'
network.wg0_10.public_key='PUBKEYBASE64'
network.wg0_10.route_allowed_ips='1'
network.wg0_10.allowed_ips='10.9.0.2/32'
network.wg0_10.endpoint_host='192.168.55.9'
network.wg0_10.persistent_keepalive='25'
network.wg0_11=wireguard_peer
network.wg0_11.interface=wg0
network.wg0_11.public_key=PUBKEYBASE64_2
network.wg0_11.route_allowed_ips=1
network.wg0_11.allowed_ips=10.9.0.3/32
network.wg0_11.endpoint_host=192.168.55.10
"""

# ──────────────────────────────────────────────────────────────────────
# 1. Parser on the uci fixture (two peers, quoted and unquoted values)
# ──────────────────────────────────────────────────────────────────────
parsed = owctl.parse_wireguard(UCI_NETWORK)
check("parser: returns dict with 'interfaces'", "interfaces" in parsed)
check("parser: found 1 interface", len(parsed["interfaces"]) == 1)
iface = parsed["interfaces"][0]
check("parser: iface section is wg0", iface["section"] == "wg0")
check("parser: listen_port is 51820", iface["listen_port"] == 51820)
check("parser: address list has 1 entry", len(iface["address"]) == 1)
check("parser: address normalized to CIDR", iface["address"][0] == "10.9.0.1/24")
check("parser: private_key_present is True", iface["private_key_present"] is True)
check("parser: found 2 peers", len(iface["peers"]) == 2)

peer1 = iface["peers"][0]
check("peer1: section is wg0_10", peer1["section"] == "wg0_10")
check("peer1: public_key is PUBKEYBASE64", peer1["public_key"] == "PUBKEYBASE64")
check("peer1: allowed_ips has 1 entry", len(peer1["allowed_ips"]) == 1)
check("peer1: allowed_ips is 10.9.0.2/32", peer1["allowed_ips"][0] == "10.9.0.2/32")
check("peer1: endpoint is 192.168.55.9", peer1["endpoint"] == "192.168.55.9")
check("peer1: persistent_keepalive is 25", peer1["persistent_keepalive"] == 25)

peer2 = iface["peers"][1]
check("peer2: section is wg0_11", peer2["section"] == "wg0_11")
check("peer2: public_key is PUBKEYBASE64_2", peer2["public_key"] == "PUBKEYBASE64_2")
check("peer2: allowed_ips is 10.9.0.3/32", peer2["allowed_ips"][0] == "10.9.0.3/32")
check("peer2: endpoint is 192.168.55.10", peer2["endpoint"] == "192.168.55.10")
check("peer2: persistent_keepalive is None (unquoted)", peer2["persistent_keepalive"] is None)

# ──────────────────────────────────────────────────────────────────────
# 2. Build cmd lists
# ──────────────────────────────────────────────────────────────────────
cmds = owctl.build_wg_iface_cmds("wg0", address="10.9.0.1/24", listen_port=51820, private_key="PRIVKEY")
check("build_wg_iface_cmds: has 5 cmds", len(cmds) == 5)
check("build_wg_iface_cmds: sets interface", "uci set network.wg0=interface" in cmds)
check("build_wg_iface_cmds: sets proto", "uci set network.wg0.proto='wireguard'" in cmds)
check("build_wg_iface_cmds: sets listen_port", "uci set network.wg0.listen_port='51820'" in cmds)
check("build_wg_iface_cmds: sets address", "uci set network.wg0.address=" in cmds[3])
check("build_wg_iface_cmds: sets private_key", "uci set network.wg0.private_key=" in cmds[4])

# build_wg_peer_cmds
valid_pubkey = "A" * 43 + "="
peer_cmds = owctl.build_wg_peer_cmds("wg0", "wg0_peer", valid_pubkey, ["10.9.0.2/32"], endpoint="192.168.55.9:51820", keepalive=25)
check("build_wg_peer_cmds: has 8 cmds", len(peer_cmds) == 8)
check("build_wg_peer_cmds: sets wireguard_peer", "uci set network.wg0_peer=wireguard_peer" in peer_cmds)
check("build_wg_peer_cmds: sets interface", "uci set network.wg0_peer.interface=" in peer_cmds[1])
check("build_wg_peer_cmds: sets public_key", "uci set network.wg0_peer.public_key=" in peer_cmds[2])
check("build_wg_peer_cmds: sets allowed_ips", "uci set network.wg0_peer.allowed_ips=" in peer_cmds[3])
check("build_wg_peer_cmds: sets route_allowed_ips", "uci set network.wg0_peer.route_allowed_ips='1'" in peer_cmds)
check("build_wg_peer_cmds: sets endpoint_host", "uci set network.wg0_peer.endpoint_host=" in peer_cmds[5])
check("build_wg_peer_cmds: sets endpoint_port", "uci set network.wg0_peer.endpoint_port='51820'" in peer_cmds)
check("build_wg_peer_cmds: sets persistent_keepalive", "uci set network.wg0_peer.persistent_keepalive='25'" in peer_cmds)

# ──────────────────────────────────────────────────────────────────────
# 3. Pubkey validation
# ──────────────────────────────────────────────────────────────────────
# Valid 44-char base64 ending with = (32 bytes)
valid_key = "A" * 43 + "="  # 32 bytes when decoded
check("valid_pubkey: accepts valid 32-byte base64", owctl.valid_pubkey(valid_key))
check("valid_pubkey: rejects empty", not owctl.valid_pubkey(""))
check("valid_pubkey: rejects non-base64", not owctl.valid_pubkey("not-base64!"))
check("valid_pubkey: rejects wrong length (31 bytes)", not owctl.valid_pubkey("A" * 42 + "="))
check("valid_pubkey: rejects wrong length (33 bytes)", not owctl.valid_pubkey("A" * 44 + "="))

# ──────────────────────────────────────────────────────────────────────
# 4. Endpoint validation — 400 on bad pubkey/bad section/bad IP BEFORE SSH
# ──────────────────────────────────────────────────────────────────────
owctl.init_db()

# Register a fake access=ssh device with unreachable private IP
# Validation should fire first and return 400, not try to SSH
did = owctl.execute(
    "INSERT INTO devices(name,host,access,added_at) VALUES(?,?,?,?)",
    ("fake-ssh", "10.255.255.1", "ssh", owctl.now()))

# 4a. Bad public key -> 400
r = client.post("/api/wireguard/peer", json={
    "device_id": did,
    "iface_section": "wg0",
    "peer_section": "wg0_peer",
    "public_key": "INVALIDKEY",
    "allowed_ips": ["10.9.0.2/32"]
})
check("POST /api/wireguard/peer: bad pubkey -> 400", r.status_code == 400)

# 4b. Bad section name -> 400
# Need a valid pubkey for this test
good_pubkey = "A" * 43 + "="
r = client.post("/api/wireguard/peer", json={
    "device_id": did,
    "iface_section": "wg0!",
    "peer_section": "wg0_peer",
    "public_key": good_pubkey,
    "allowed_ips": ["10.9.0.2/32"]
})
check("POST /api/wireguard/peer: bad section -> 400", r.status_code == 400)

# 4c. Bad allowed_ips -> 400
r = client.post("/api/wireguard/peer", json={
    "device_id": did,
    "iface_section": "wg0",
    "peer_section": "wg0_peer",
    "public_key": good_pubkey,
    "allowed_ips": ["not-an-ip"]
})
check("POST /api/wireguard/peer: bad allowed_ips -> 400", r.status_code == 400)

# 4d. Bad interface section on interface upsert -> 400
r = client.post("/api/wireguard/interface", json={
    "device_id": did,
    "section": "wg0!",
    "address": "10.9.0.1/24"
})
check("POST /api/wireguard/interface: bad section -> 400", r.status_code == 400)

# 4e. Bad address on interface upsert -> 400
r = client.post("/api/wireguard/interface", json={
    "device_id": did,
    "section": "wg0",
    "address": "not-an-ip"
})
check("POST /api/wireguard/interface: bad address -> 400", r.status_code == 400)

# ──────────────────────────────────────────────────────────────────────
# 5. Endpoint flow with monkeypatched helpers
# ──────────────────────────────────────────────────────────────────────
# Create a real device for testing
did2 = owctl.execute(
    "INSERT INTO devices(name,host,access,added_at) VALUES(?,?,?,?)",
    ("test-dev", "10.0.0.1", "ssh", owctl.now()))

# Monkeypatch the SSH functions
original_gen_wg_keys = owctl.gen_wg_keys
original_read_wireguard = owctl.read_wireguard
original_do_wg_interface = owctl.do_wg_interface
original_do_wg_peer = owctl.do_wg_peer

call_log = []

def mock_gen_wg_keys(dev, *a, **k):
    call_log.append(("gen_wg_keys", dev["name"]))
    return ("privkey123", "A" * 43 + "=")

def mock_read_wireguard(dev, *a, **k):
    call_log.append(("read_wireguard", dev["name"]))
    return {"interfaces": []}

def mock_do_wg_interface(dev, section, address=None, port=None, private_key=None, apply=True, *a, **k):
    call_log.append(("do_wg_interface", dev["name"], section, address))
    return {"device": dev["name"], "ok": True, "section": section}

def mock_do_wg_peer(dev, iface_section, peer_section, pubkey, allowed_ips, endpoint=None, keepalive=None, apply=True, *a, **k):
    call_log.append(("do_wg_peer", dev["name"], iface_section, peer_section))
    return {"device": dev["name"], "ok": True, "iface": iface_section, "peer": peer_section}

owctl.gen_wg_keys = mock_gen_wg_keys
owctl.read_wireguard = mock_read_wireguard
owctl.do_wg_interface = mock_do_wg_interface
owctl.do_wg_peer = mock_do_wg_peer

# 5a. GET /api/wireguard
r = client.get("/api/wireguard")
check("GET /api/wireguard: 200", r.status_code == 200)
j = r.json()
check("GET /api/wireguard: has devices key", "devices" in j)
check("GET /api/wireguard: test-dev in results", any(d.get("device") == "test-dev" for d in j["devices"]))

# 5b. POST /api/wireguard/interface (no private_key - it's never stored server-side)
r = client.post("/api/wireguard/interface", json={
    "device_id": did2,
    "section": "wg0",
    "address": "10.9.0.1/24",
    "port": 51820
})
check("POST /api/wireguard/interface: 200", r.status_code == 200)
j = r.json()
check("POST /api/wireguard/interface: ok=True", j.get("ok") is True)

# 5c. POST /api/wireguard/peer
r = client.post("/api/wireguard/peer", json={
    "device_id": did2,
    "iface_section": "wg0",
    "peer_section": "wg0_peer",
    "public_key": "A" * 43 + "=",
    "allowed_ips": ["10.9.0.2/32"],
    "endpoint": "192.168.1.1:51820",
    "keepalive": 25
})
check("POST /api/wireguard/peer: 200", r.status_code == 200)
j = r.json()
check("POST /api/wireguard/peer: ok=True", j.get("ok") is True)

# 5d. POST /api/wireguard/link - both devices succeed
did3 = owctl.execute(
    "INSERT INTO devices(name,host,access,added_at) VALUES(?,?,?,?)",
    ("test-dev-2", "10.0.0.2", "ssh", owctl.now()))

call_log.clear()
r = client.post("/api/wireguard/link", json={
    "device_a": did2,
    "device_b": did3,
    "iface": "wg0",
    "subnet": "10.90.0.0/24"
})
check("POST /api/wireguard/link: 200", r.status_code == 200)
j = r.json()
check("POST /api/wireguard/link: ok=True", j.get("ok") is True)
check("POST /api/wireguard/link: has results", "results" in j)
check("POST /api/wireguard/link: has ips", "ips" in j)
check("POST /api/wireguard/link: ips has 2 entries", len(j["ips"]) == 2)
check("POST /api/wireguard/link: 4 results (2 interfaces + 2 peers)", len(j["results"]) == 4)
check("POST /api/wireguard/link: gen_wg_keys called twice", sum(1 for c in call_log if c[0] == "gen_wg_keys") == 2)
check("POST /api/wireguard/link: do_wg_interface called twice", sum(1 for c in call_log if c[0] == "do_wg_interface") == 2)
check("POST /api/wireguard/link: do_wg_peer called twice", sum(1 for c in call_log if c[0] == "do_wg_peer") == 2)

# 5e. POST /api/wireguard/link - one device's gen raises
call_log.clear()

def mock_gen_wg_keys_fail_a(dev, *a, **k):
    call_log.append(("gen_wg_keys", dev["name"]))
    if dev["name"] == "test-dev":
        raise RuntimeError("wg genkey failed")
    return ("privkey456", "B" * 43 + "=")

def mock_do_wg_interface_fail(dev, section, address=None, port=None, private_key=None, apply=True, *a, **k):
    call_log.append(("do_wg_interface", dev["name"], section))
    if dev["name"] == "test-dev":
        raise RuntimeError("wg genkey failed")
    return {"device": dev["name"], "ok": True, "section": section}

def mock_do_wg_peer_fail(dev, iface_section, peer_section, pubkey, allowed_ips, endpoint=None, keepalive=None, apply=True, *a, **k):
    call_log.append(("do_wg_peer", dev["name"], iface_section, peer_section))
    return {"device": dev["name"], "ok": True, "iface": iface_section, "peer": peer_section}

owctl.gen_wg_keys = mock_gen_wg_keys_fail_a
owctl.do_wg_interface = mock_do_wg_interface_fail
owctl.do_wg_peer = mock_do_wg_peer_fail

r = client.post("/api/wireguard/link", json={
    "device_a": did2,
    "device_b": did3,
    "iface": "wg1",
    "subnet": "10.91.0.0/24"
})
check("POST /api/wireguard/link (one gen fails): 200", r.status_code == 200)
j = r.json()
check("POST /api/wireguard/link (one gen fails): ok=False", j.get("ok") is False)
check("POST /api/wireguard/link (one gen fails): has error in results", any(r.get("ok") is False for r in j["results"]))

# Restore mocks
owctl.gen_wg_keys = original_gen_wg_keys
owctl.read_wireguard = original_read_wireguard
owctl.do_wg_interface = original_do_wg_interface
owctl.do_wg_peer = original_do_wg_peer

# ──────────────────────────────────────────────────────────────────────
# 6. Persistence rows
# ──────────────────────────────────────────────────────────────────────
# Check wg_interfaces row exists
row = owctl.q("SELECT * FROM wg_interfaces WHERE device_id=?", (did2,))
check("persistence: wg_interfaces row exists", len(row) == 1)
if row:
    check("persistence: wg_interfaces section=wg0", row[0]["section"] == "wg0")
    check("persistence: wg_interfaces address=10.9.0.1/24", row[0]["address"] == "10.9.0.1/24")
    check("persistence: wg_interfaces listen_port=51820", row[0]["listen_port"] == 51820)

# Check wg_peers row exists
row = owctl.q("SELECT * FROM wg_peers WHERE device_id=?", (did2,))
check("persistence: wg_peers row exists", len(row) == 1)
if row:
    check("persistence: wg_peers iface_section=wg0", row[0]["iface_section"] == "wg0")
    check("persistence: wg_peers section=wg0_peer", row[0]["section"] == "wg0_peer")
    check("persistence: wg_peers public_key set", len(row[0]["public_key"]) == 44)
    check("persistence: wg_peers allowed_ips=10.9.0.2/32", row[0]["allowed_ips"] == "10.9.0.2/32")
    check("persistence: wg_peers endpoint=192.168.1.1:51820", row[0]["endpoint"] == "192.168.1.1:51820")
    check("persistence: wg_peers keepalive=25", row[0]["keepalive"] == 25)

# keepalive round-trip: verified above in persistence check

# ──────────────────────────────────────────────────────────────────────
# 7. Public keys in fixtures shaped as real 44-char base64 ending with =
# ──────────────────────────────────────────────────────────────────────
# The mock returns 44-char base64 ending with =
pubkey = "A" * 43 + "="
check("fixture pubkey: length 44", len(pubkey) == 44)
check("fixture pubkey: ends with =", pubkey.endswith("="))
check("fixture pubkey: valid_pubkey returns True", owctl.valid_pubkey(pubkey))

# ──────────────────────────────────────────────────────────────────────
# 8. Test delete endpoint
# ──────────────────────────────────────────────────────────────────────
r = client.post("/api/wireguard/delete", json={
    "device_id": did2,
    "kind": "peer",
    "section": "wg0_peer"
})
check("POST /api/wireguard/delete (peer): 200", r.status_code == 200)

# Verify peer deleted from DB
row = owctl.q("SELECT * FROM wg_peers WHERE device_id=? AND section=?", (did2, "wg0_peer"))
check("persistence: wg_peers row deleted", len(row) == 0)

r = client.post("/api/wireguard/delete", json={
    "device_id": did2,
    "kind": "interface",
    "section": "wg0"
})
check("POST /api/wireguard/delete (interface): 200", r.status_code == 200)

# Verify interface and peers deleted from DB
row = owctl.q("SELECT * FROM wg_interfaces WHERE device_id=? AND section=?", (did2, "wg0"))
check("persistence: wg_interfaces row deleted", len(row) == 0)

# ──────────────────────────────────────────────────────────────────────

# ──────────────────────────────────────────────────────────────────────
# 9. Redaction unit checks (Fix A)
# ──────────────────────────────────────────────────────────────────────
text1 = "Error: uci set network.wg0.private_key=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
redacted1 = owctl.wg_redact(text1)
check("redaction: key with +/ is redacted", "[redacted]" in redacted1 and "ABC" not in redacted1)

text2 = "Key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" # 44 chars with =
redacted2 = owctl.wg_redact(text2)
check("redaction: 44-char key with = is redacted", "[redacted]" in redacted2 and "AAAA" not in redacted2)

text3 = "Key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" # 44 chars with ==
redacted3 = owctl.wg_redact(text3)
check("redaction: 44-char key with == is redacted", "[redacted]" in redacted3 and "AAAA" not in redacted3)

# ──────────────────────────────────────────────────────────────────────
# 10. private_key -> 400 (Fix B)
# ──────────────────────────────────────────────────────────────────────
r = client.post("/api/wireguard/interface", json={
    "device_id": did2,
    "section": "wg0",
    "private_key": "some-private-key"
})
check("POST /api/wireguard/interface: private_key -> 400", r.status_code == 400)
check("POST /api/wireguard/interface: private_key error message", "private keys must be generated on the device" in r.json().get("detail", ""))

# ──────────────────────────────────────────────────────────────────────
# 11. keepalive validation (Fix B)
# ──────────────────────────────────────────────────────────────────────
# Test keepalive validation (garbage -> 400)
r = client.post("/api/wireguard/peer", json={
    "device_id": did2,
    "iface_section": "wg0",
    "peer_section": "wg0_peer2",
    "public_key": "A" * 43 + "=",
    "allowed_ips": ["10.9.0.3/32"],
    "keepalive": "garbage"
})
check("POST /api/wireguard/peer: garbage keepalive -> 400", r.status_code == 400)

# Test keepalive out of range -> 400
r = client.post("/api/wireguard/peer", json={
    "device_id": did2,
    "iface_section": "wg0",
    "peer_section": "wg0_peer3",
    "public_key": "B" * 43 + "=",
    "allowed_ips": ["10.9.0.4/32"],
    "keepalive": 700
})
check("POST /api/wireguard/peer: keepalive > 600 -> 400", r.status_code == 400)

r = client.post("/api/wireguard/peer", json={
    "device_id": did2,
    "iface_section": "wg0",
    "peer_section": "wg0_peer4",
    "public_key": "C" * 43 + "=",
    "allowed_ips": ["10.9.0.5/32"],
    "keepalive": -1
})
check("POST /api/wireguard/peer: keepalive < 0 -> 400", r.status_code == 400)

print(f"\n=== SUMMARY ===\n{passed}/{passed+failed} checks passed")
import sys as _s
_s.exit(1 if failed else 0)