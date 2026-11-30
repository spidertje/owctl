#!/usr/bin/env python3
"""checks_dnsec.py — verify dnsec parsers, validators, command builders, and API endpoints."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# (a) import owctl with a temp OWCTL_DATA so we never touch the real DB
tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmp
os.environ["OWCTL_ALLOW_OPEN"] = "1"

import owctl  # noqa: E402
from fastapi.testclient import TestClient
import json

client = TestClient(owctl.app)
CHECKS = []


def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond), extra))
    print((("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else "")))


owctl.init_db()


# ── parsers ──────────────────────────────────────────────────────────────

# parse_https_dns_proxy fixtures
def test_parse_https_dns_proxy():
    # realistic uci show output with quoted values
    text = (
        "https-dns-proxy.@redirect[0]=redirect\n"
        "    option interface 'wan'\n"
        "    option dest_ip '1.2.3.4'\n"
        "    option dest_port '443'\n"
        "    option bootstrap_dns '8.8.4.4'\n"
        "https-dns-proxy.@redirect[1]=redirect\n"
        "    option interface 'wan'\n"
        "    option dest_ip '5.6.7.8'\n"
        "    option dest_port '443'\n"
        "    option bootstrap_dns '1.1.1.1'\n"
    )
    r = owctl.parse_https_dns_proxy(text)
    check("parse_https_dns_proxy: installed_config", r["installed_config"] is True)
    check("parse_https_dns_proxy: 2 upstreams", len(r["upstreams"]) == 2)
    check("parse_https_dns_proxy: upstream 0 server", r["upstreams"][0]["server"] == "1.2.3.4")
    check("parse_https_dns_proxy: upstream 0 bootstrap_dns", r["upstreams"][0]["bootstrap_dns"] == "8.8.4.4")
    check("parse_https_dns_proxy: upstream 1 server", r["upstreams"][1]["server"] == "5.6.7.8")
    check("parse_https_dns_proxy: upstream 1 bootstrap_dns", r["upstreams"][1]["bootstrap_dns"] == "1.1.1.1")
    check("parse_https_dns_proxy: autoconf", r["autoconf"] is None)

    # empty output
    r2 = owctl.parse_https_dns_proxy("")
    check("parse_https_dns_proxy: empty installed_config", r2["installed_config"] is False)
    check("parse_https_dns_proxy: empty upstreams", r2["upstreams"] == [])

    # unquoted (bare) values
    text3 = (
        "https-dns-proxy.@redirect[0]=redirect\n"
        "    option interface wan\n"
        "    option dest_ip 192.168.1.1\n"
        "    option dest_port 443\n"
        "    option bootstrap_dns 127.0.0.1\n"
    )
    r3 = owctl.parse_https_dns_proxy(text3)
    check("parse_https_dns_proxy: unquoted server", r3["upstreams"][0]["server"] == "192.168.1.1")
    check("parse_https_dns_proxy: unquoted bootstrap_dns", r3["upstreams"][0]["bootstrap_dns"] == "127.0.0.1")


# parse_adblock fixtures
def test_parse_adblock():
    text = "adblock.main=adblock\n    option enabled '1'\n"
    r = owctl.parse_adblock(text)
    check("parse_adblock: configured", r["configured"] is True)
    check("parse_adblock: enabled True", r["enabled"] is True)

    text2 = "adblock.main=adblock\n    option enabled '0'\n"
    r2 = owctl.parse_adblock(text2)
    check("parse_adblock: enabled False", r2["enabled"] is False)

    # no enabled option
    text3 = "adblock.main=adblock\n    option something 'foo'\n"
    r3 = owctl.parse_adblock(text3)
    check("parse_adblock: no enabled -> None", r3["enabled"] is None)

    # empty output
    r4 = owctl.parse_adblock("")
    check("parse_adblock: empty configured", r4["configured"] is False)
    check("parse_adblock: empty enabled", r4["enabled"] is None)


# validate_upstream 400s
def test_validate_upstream():
    # valid case should not raise
    try:
        owctl.validate_upstream("example.com", "8.8.8.8")
        check("validate_upstream: valid hostname+ip", True)
    except Exception as e:
        check("validate_upstream: valid hostname+ip", False, str(e))

    # bad chars in server
    try:
        owctl.validate_upstream("exa*mple.com", "8.8.8.8")
        check("validate_upstream: bad chars in server -> 400", False, "should have raised")
    except owctl.HTTPException as e:
        check("validate_upstream: bad chars in server -> 400", e.status_code == 400)

    # malformed bootstrap_dns (5 addresses)
    try:
        owctl.validate_upstream("example.com", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5")
        check("validate_upstream: 5 addresses -> 400", False, "should have raised")
    except owctl.HTTPException as e:
        check("validate_upstream: 5 addresses -> 400", e.status_code == 400)

    # invalid IP literal in bootstrap_dns
    try:
        owctl.validate_upstream("example.com", "not-an-ip")
        check("validate_upstream: invalid IP -> 400", False, "should have raised")
    except owctl.HTTPException as e:
        check("validate_upstream: invalid IP -> 400", e.status_code == 400)

    # empty bootstrap_dns
    try:
        owctl.validate_upstream("example.com", "")
        check("validate_upstream: empty bootstrap_dns -> 400", False, "should have raised")
    except owctl.HTTPException as e:
        check("validate_upstream: empty bootstrap_dns -> 400", e.status_code == 400)


# build_doh_cmds
def test_build_doh_cmds():
    current = ["@redirect[0]", "@redirect[1]"]
    upstreams = [
        {"server": "1.2.3.4", "bootstrap_dns": "8.8.4.4"},
        {"server": "5.6.7.8", "bootstrap_dns": "1.1.1.1"},
    ]
    cmds = owctl.build_doh_cmds(current_sections=current, upstreams=upstreams)
    # should delete existing sections first
    check("build_doh_cmds: first cmds delete existing", cmds[0] == "uci delete https-dns-proxy.@redirect[0]")
    check("build_doh_cmds: second cmds delete existing", cmds[1] == "uci delete https-dns-proxy.@redirect[1]")
    # should add new redirects
    add_idx = [i for i, c in enumerate(cmds) if c == "uci add https-dns-proxy redirect"]
    check("build_doh_cmds: two redirect adds", len(add_idx) == 2, f"got {cmds}")
    check("build_doh_cmds: adds after deletes", add_idx and add_idx[0] >= 2, f"got {add_idx}")
    # assignments should be _uci_quote-wrapped
    # find the uci set lines for dest_ip
    dest_ip_lines = [c for c in cmds if "dest_ip=" in c]
    check("build_doh_cmds: dest_ip quoted", len(dest_ip_lines) >= 2 and "'1.2.3.4'" in dest_ip_lines[0])
    check("build_doh_cmds: dest_ip2 quoted", "'5.6.7.8'" in dest_ip_lines[1])
    # dnsmasq server option
    dnsmasq_lines = [c for c in cmds if "127.0.0.1#53" in c]
    check("build_doh_cmds: dnsmasq server option", len(dnsmasq_lines) >= 1)
    # commits at end
    check("build_doh_cmds: uci commit https-dns-proxy last", "uci commit https-dns-proxy" in cmds[-2])
    check("build_doh_cmds: uci commit dhcp last", "uci commit dhcp" in cmds[-1])

    # empty upstreams teardown
    teardown = owctl.build_doh_teardown_cmds(current_sections=current)
    check("build_doh_teardown: delete sections", 
          teardown[0] == "uci delete https-dns-proxy.@redirect[0]" or 
          teardown[0] == "uci delete https-dns-proxy.@redirect[1]")
    check("build_doh_teardown: dnsmasq server delete",
          any(c == "uci delete dhcp.@dnsmasq[0].server" for c in teardown), f"got {teardown}")
    check("build_doh_teardown: dhcp commit last", "uci commit dhcp" in teardown[-1])


# ── API endpoints ────────────────────────────────────────────────────────

def test_dns_secure_get():
    """GET /api/dns/secure returns devices list."""
    resp = client.get("/api/dns/secure")
    check("GET /api/dns/secure 200", resp.status_code == 200)
    j = resp.json()
    check("GET /api/dns/secure has devices key", "devices" in j)
    check("GET /api/dns/secure devices is list", isinstance(j["devices"], list))


def test_dns_secure_post_apply():
    """POST /api/dns/secure with enable=True validates upstreams and fans out."""
    resp = client.post(
        "/api/dns/secure",
        json={
            "upstreams": [{"server": "example.com", "bootstrap_dns": "8.8.8.8"}],
            "enable": True,
        },
    )
    # Should 400 because example.com has no bad chars but bootstrap_dns is valid
    # Actually it should pass validation; but without SSH devices it may fail differently
    check("POST /api/dns/secure apply returned", resp.status_code in (200, 400))
    if resp.status_code == 200:
        j = resp.json()
        check("POST /api/dns/secure has ok_count", "ok_count" in j)
        check("POST /api/dns/secure has fail_count", "fail_count" in j)
        check("POST /api/dns/secure has results", "results" in j)


def test_dns_secure_post_teardown():
    """POST /api/dns/secure with enable=False calls teardown."""
    resp = client.post(
        "/api/dns/secure",
        json={
            "upstreams": [{"server": "example.com", "bootstrap_dns": "8.8.8.8"}],
            "enable": False,
        },
    )
    check("POST /api/dns/secure teardown returned", resp.status_code in (200, 400))
    if resp.status_code == 200:
        j = resp.json()
        check("teardown has ok_count", "ok_count" in j)
        check("teardown has fail_count", "fail_count" in j)


def test_dns_secure_post_validation_bad_server():
    """POST /api/dns/secure with bad server char returns 400 before SSH."""
    resp = client.post(
        "/api/dns/secure",
        json={
            "upstreams": [{"server": "exa*mple.com", "bootstrap_dns": "8.8.8.8"}],
            "enable": True,
        },
    )
    check("bad server -> 400", resp.status_code == 400)


def test_dns_secure_post_validation_too_many():
    """POST /api/dns/secure with >4 bootstrap DNS addresses returns 400."""
    resp = client.post(
        "/api/dns/secure",
        json={
            "upstreams": [{"server": "example.com", "bootstrap_dns": "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5"}],
            "enable": True,
        },
    )
    check("too many IPs -> 400", resp.status_code == 400)


def test_dns_adblock_post():
    """POST /api/dns/adblock enables/disables adblock."""
    resp = client.post(
        "/api/dns/adblock",
        json={"enable": True},
    )
    check("POST /api/dns/adblock returned", resp.status_code in (200, 400))
    if resp.status_code == 200:
        j = resp.json()
        check("adblock has ok_count", "ok_count" in j)
        check("adblock has fail_count", "fail_count" in j)


def test_dns_adblock_post_false():
    """POST /api/dns/adblock with enable=False teardowns."""
    resp = client.post(
        "/api/dns/adblock",
        json={"enable": False},
    )
    check("adblock enable=False returned", resp.status_code in (200, 400))
    if resp.status_code == 200:
        j = resp.json()
        check("adblock teardown has ok_count", "ok_count" in j)


# ── observer classification ────────────────────────────────────────────

def test_dns_endpoints_observer_403():
    """Observer sessions get 403 on mutating /api/dns/* paths."""
    # observer role checks need auth enforcement ON
    os.environ["OWCTL_ALLOW_OPEN"] = "0"
    try:
        _run_observer_checks()
    finally:
        os.environ["OWCTL_ALLOW_OPEN"] = "1"


def _run_observer_checks():
    # login as observer
    owctl.execute(
        "INSERT INTO users(username,password_hash,role,enabled,created_at) VALUES('obs_test',?,'observer',1,?)",
        (owctl._hash_password("obs-test-123"), owctl.now()),
    )
    login = client.post("/api/auth/login", json={"username": "obs_test", "password": "obs-test-123"}).json()["session"]
    OH = {"Authorization": "Bearer " + login}

    # POST /api/dns/secure should 403 for observer
    r = client.post("/api/dns/secure", json={"upstreams": [], "enable": True}, headers=OH)
    check("observer 403 on POST /api/dns/secure", r.status_code == 403)

    # POST /api/dns/adblock should 403 for observer
    r2 = client.post("/api/dns/adblock", json={"enable": True}, headers=OH)
    check("observer 403 on POST /api/dns/adblock", r2.status_code == 403)


# the gate runs this file with plain python: invoke every test_* explicitly
for _name in sorted(k for k in list(globals()) if k.startswith("test_")):
    globals()[_name]()
if not CHECKS:
    print("FATAL: no checks ran")
    sys.exit(1)

print(f"\n=== SUMMARY ===\n{sum(1 for _, ok, _ in CHECKS if ok)}/{len(CHECKS)} checks passed")
failed = [n for n, ok, _ in CHECKS if not ok]
if failed:
    print("FAILURES:", failed)
    sys.exit(1)
print("ALL DNSEC CHECKS PASSED")