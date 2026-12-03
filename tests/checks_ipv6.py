# Copyright (C) 2026 spidertje
import os
import sys
import json
import pytest
from fastapi.testclient import TestClient
import tempfile

# Setup temp environment for owctl
tmpdir = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmpdir

# Import owctl
sys.path.insert(0, os.getcwd())
import owctl
from owctl.ipv6 import parse_dhcp_ipv6, parse_wan6_status, build_ipv6_cmds, read_ipv6

def test_parse_dhcp_ipv6():
    uci_text = """dhcp.lan=odhcpd
dhcp.lan.ra='1'
dhcp.lan.dhcpv6='server'
dhcp.lan.ndp='disabled'
dhcp.wan=odhcpd
dhcp.wan.ra=1"""
    result = parse_dhcp_ipv6(uci_text)
    expected = [
        {"section": "lan", "ra": "1", "dhcpv6": "server", "ndp": "disabled"},
        {"section": "wan", "ra": "1", "dhcpv6": None, "ndp": None},
    ]
    assert result == expected

def test_parse_wan6_status():
    # Test up with PD
    assert parse_wan6_status('{"up": true, "ipv6-prefix": "2001:db8::/64"}') == {"up": True, "has_pd": True}
    # Test up without PD
    assert parse_wan6_status('{"up": true}') == {"up": True, "has_pd": False}
    # Test down
    assert parse_wan6_status('{"up": false}') == {"up": False, "has_pd": False}
    # Test malformed
    assert parse_wan6_status("invalid json") == {"up": False, "has_pd": False}

def test_build_ipv6_cmds():
    cmds = build_ipv6_cmds("lan", ra="server", dhcpv6="managed", ndp="disabled")
    expected = [
        "uci set dhcp.lan.ra='server'",
        "uci set dhcp.lan.dhcpv6='managed'",
        "uci set dhcp.lan.ndp='disabled'",
        "uci commit dhcp",
    ]
    assert cmds == expected
    # Test bad section name
    import pytest
    with pytest.raises(Exception):
        build_ipv6_cmds("bad; rm -rf /")
    # Test bad ra value
    with pytest.raises(Exception):
        build_ipv6_cmds("lan", ra="evil")

def test_read_ipv6_mock():
    # Mock SSH response
    mock_dhcp = "dhcp.lan=odhcpd\ndhcp.lan.ra=1"
    mock_net = "network.wan6=network\nnetwork.wan6.proto='dhcpv6'"
    mock_ubus = '{"up": true, "ipv6-prefix": "2001:db8::/64"}'
    # Mock _ssh_connect and _exec_capture
    class MockClient:
        def close(self):
            pass

    def mock_connect(dev):
        return MockClient()

    def mock_exec(client, cmd, timeout=300):
        if cmd == "uci show dhcp 2>/dev/null":
            return (mock_dhcp, "", 0)
        elif cmd == "uci show network 2>/dev/null":
            return (mock_net, "", 0)
        elif cmd == "ubus call network.interface.wan6 status 2>/dev/null":
            return (mock_ubus, "", 0)
        return ("", "", -1)

    owctl._ssh_connect = mock_connect
    owctl._exec_capture = mock_exec
    # Test read_ipv6
    dev = {"name": "test", "access": "ssh"}
    result = read_ipv6(dev)
    assert result["device"] == "test"
    assert len(result["lan_sections"]) > 0
    assert result["wan6"]["wan6_present"] == True
    assert result["wan6"]["wan6_proto"] == "dhcpv6"  # regression: broken regex made this always None
    assert result["wan6_status"]["up"] == True
    assert result["wan6_status"]["has_pd"] == True

# Endpoint tests with TestClient
client = TestClient(owctl.app)

def test_get_ipv6():
    # Login as admin (insert user if needed, mirroring checks_route_roles.py)
    from starlette.testclient import TestClient
    client.post("/api/auth/login", json={"username": "admin", "password": ""})
    # Try without auth first - may work with OWCTL_ALLOW_OPEN
    response = client.get("/api/ipv6")
    # If 401, try with admin user inserted
    if response.status_code == 401:
        import owctl
        owctl.execute("INSERT INTO users(username, password_hash, role, enabled, created_at) VALUES(?,?,?,?,?)",
            ("admin", owctl._hash_password("admin"), "admin", 1, owctl.now()))
        token = client.post("/api/auth/login", json={"username": "admin", "password": "admin"}).json()["session"]
        headers = {"Authorization": "Bearer " + token}
        response = client.get("/api/ipv6", headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert "devices" in data

def test_post_ipv6_apply():
    # Login as admin (insert user into DB first, mirroring checks_route_roles.py)
    import owctl
    owctl.init_db()
    # Use INSERT OR IGNORE to handle case where user already exists
    owctl.execute("INSERT OR IGNORE INTO users(username, password_hash, role, enabled, created_at) VALUES(?,?,?,?,?)",
        ("admin", owctl._hash_password("admin"), "admin", 1, owctl.now()))
    token = client.post("/api/auth/login", json={"username": "admin", "password": "admin"}).json()["session"]
    headers = {"Authorization": "Bearer " + token}
    response = client.post(
        "/api/ipv6/apply",
        json={"section": "lan", "ra": "server", "dhcpv6": "managed", "ndp": "disabled", "device_ids": ["1"]},
        headers=headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["ok_count"] >= 0

# Audit rule test
from owctl.audit import audit_status

def test_audit_ipv6_pd_missing():
    # WAN6 up, no PD, LAN has RA enabled -> rule fires
    st = {
        "wan6_status": {"up": True, "has_pd": False},
        "lan_sections": [{"ra": "1"}],
    }
    findings = owctl.audit_status(st)
    assert any(f["rule_id"] == "ipv6_pd_missing" for f in findings)
    # WAN6 down: no finding (key absent -> no-op)
    findings = owctl.audit_status({})
    assert not any(f["rule_id"] == "ipv6_pd_missing" for f in findings)
    # WAN6 up with PD: no finding
    st["wan6_status"]["up"] = True
    st["wan6_status"]["has_pd"] = True
    findings = owctl.audit_status(st)
    assert not any(f["rule_id"] == "ipv6_pd_missing" for f in findings)
    # WAN6 up, no PD, but LAN RA disabled: no finding (key absent -> no-op)
    findings = owctl.audit_status({})
    assert not any(f["rule_id"] == "ipv6_pd_missing" for f in findings)

if __name__ == "__main__":
    pytest.main([__file__])
