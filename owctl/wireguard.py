"""owctl.wireguard — WireGuard fabric: parse, validate, build uci, and apply.

Pure functions (parse, validate, build) have no I/O and are testable.
Mutating functions use _run_ssh with per-device error isolation.
Keys are NEVER logged — log_action uses 'section=...' only.
"""
import owctl  # shared namespace (patched names)

import base64, difflib, json, os, re, secrets, smtplib, socket, sqlite3, ssl
import threading, time, logging, sys, ipaddress, paramiko
import urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.message import EmailMessage
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

# Import _run_ssh from audit module (via owctl namespace after reload)
# Will be available as owctl._run_ssh


# ──────────────────────────────────────────────────────────────────────
# PURE PARSERS / VALIDATORS / BUILDERS
# ──────────────────────────────────────────────────────────────────────

def parse_wireguard(uci_network_show: str) -> dict:
    """Parse `uci show network` output for WireGuard interfaces and peers.

    Returns:
        {
            'interfaces': [
                {
                    'section': 'wg0',
                    'listen_port': 51820 | None,
                    'address': ['10.9.0.1/24', ...],  # list of 'ip/prefix' strings
                    'private_key_present': True | False,
                    'peers': [
                        {
                            'section': 'wg0_10',
                            'public_key': 'BASE64...',
                            'allowed_ips': ['10.9.0.2/32', ...],
                            'endpoint': '192.168.55.9:51820' | None,
                            'persistent_keepalive': 25 | None
                        }, ...
                    ]
                }, ...
            ]
        }
    Only interfaces with proto=wireguard are returned. Peers are linked via their
    'interface' option matching the interface section name.
    """
    sections = {}
    for line in (uci_network_show or "").splitlines():
        line = line.strip()
        if not line:
            continue
        # section type: network.wg0=interface
        m = re.match(r"^network\.([A-Za-z0-9_-]+)=(\w+)$", line)
        if m:
            if m.group(2) == "interface":
                sections.setdefault(m.group(1), {"type": "interface", "options": {}})
            elif m.group(2) == "wireguard_peer":
                sections.setdefault(m.group(1), {"type": "wireguard_peer", "options": {}})
            continue
        # option: network.wg0.proto='wireguard'
        m = re.match(r"^network\.([A-Za-z0-9_-]+)\.(\w+)='?([^']*)'?$", line)
        if m and m.group(1) in sections:
            sections[m.group(1)]["options"][m.group(2)] = m.group(3)

    # Find wireguard interfaces
    wg_interfaces = []
    for sec_name, sec in sections.items():
        if sec.get("type") != "interface":
            continue
        opts = sec.get("options", {})
        if opts.get("proto") != "wireguard":
            continue

        # parse address (can be multiple, space-separated in uci)
        addr_str = (opts.get("address") or "").strip()
        addresses = []
        if addr_str:
            # Handle both "10.9.0.1/24" and "10.9.0.1 255.255.255.0" formats
            parts = addr_str.split()
            if len(parts) == 2 and " " in addr_str and "/" not in parts[0]:
                # Space-separated IP and netmask format
                try:
                    ip = ipaddress.ip_address(parts[0].strip().strip("'\""))
                    mask = ipaddress.ip_address(parts[1].strip().strip("'\""))
                    if isinstance(ip, ipaddress.IPv4Address):
                        prefix = bin(int(mask)).count("1")
                    else:
                        prefix = 128
                    addresses.append(f"{ip}/{prefix}")
                except Exception:
                    addresses.append(addr_str)
            else:
                # Already CIDR format or comma-separated
                for part in addr_str.replace(",", " ").split():
                    part = part.strip().strip("'\"")
                    if part:
                        addresses.append(part)

        # parse listen_port
        listen_port = None
        lp = (opts.get("listen_port") or "").strip()
        if lp:
            try:
                listen_port = int(lp)
            except ValueError:
                pass

        private_key_present = bool(opts.get("private_key") or opts.get("key_file"))

        # collect peers for this interface
        peers = []
        for peer_sec_name, peer_sec in sections.items():
            if peer_sec.get("type") != "wireguard_peer":
                continue
            peer_opts = peer_sec.get("options", {})
            if peer_opts.get("interface") != sec_name:
                continue

            # parse allowed_ips (comma-separated in uci)
            allowed_ips_str = (peer_opts.get("allowed_ips") or "").strip()
            allowed_ips = []
            if allowed_ips_str:
                for part in allowed_ips_str.split(","):
                    part = part.strip().strip("'\"")
                    if part:
                        allowed_ips.append(part)

            endpoint = None
            eh = (peer_opts.get("endpoint_host") or "").strip()
            ep = (peer_opts.get("endpoint_port") or "").strip()
            if eh:
                if ep:
                    endpoint = f"{eh}:{ep}"
                else:
                    endpoint = eh

            pk = None
            pk_str = (peer_opts.get("persistent_keepalive") or "").strip()
            if pk_str:
                try:
                    pk = int(pk_str)
                except ValueError:
                    pass

            peers.append({
                "section": peer_sec_name,
                "public_key": (peer_opts.get("public_key") or "").strip(),
                "allowed_ips": allowed_ips,
                "endpoint": endpoint,
                "persistent_keepalive": pk,
            })

        wg_interfaces.append({
            "section": sec_name,
            "listen_port": listen_port,
            "address": addresses,
            "private_key_present": private_key_present,
            "peers": peers,
        })

    return {"interfaces": wg_interfaces}


def valid_pubkey(s: str) -> bool:
    """Validate a WireGuard public key: base64 that decodes to exactly 32 bytes."""
    if not s or not isinstance(s, str):
        return False
    s = s.strip()
    if not s:
        return False
    try:
        decoded = base64.b64decode(s, validate=True)
        return len(decoded) == 32
    except Exception:
        return False


def _valid_section_name(name: str) -> str:
    """Validate section name matches [A-Za-z0-9_-]+, else raise HTTPException(400)."""
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name or ""):
        raise HTTPException(400, f"invalid section name: {name!r}")
    return name


def _parse_ip_network(addr: str) -> str:
    """Validate and normalize an address string to 'ip/prefix' using ipaddress module.

    Input can be '10.9.0.1/24' or '10.9.0.1 255.255.255.0' (space-separated ip netmask).
    Returns normalized 'ip/prefix' string.
    """
    addr = (addr or "").strip().strip("'\"")
    if not addr:
        raise HTTPException(400, "empty address")
    # If already CIDR format
    if "/" in addr and not " " in addr:
        try:
            net = ipaddress.ip_network(addr, strict=False)
            return str(net)
        except Exception:
            raise HTTPException(400, f"invalid address: {addr!r}")
    # Space-separated ip netmask
    parts = addr.split()
    if len(parts) == 2:
        ip_str, mask_str = parts
        try:
            ip = ipaddress.ip_address(ip_str)
            mask = ipaddress.ip_address(mask_str)
            # Convert netmask to prefix
            if isinstance(ip, ipaddress.IPv4Address):
                prefix = bin(int(mask)).count("1")
            else:
                prefix = 128  # IPv6 /128 default? but we'll just use the mask
            return f"{ip}/{prefix}"
        except Exception:
            raise HTTPException(400, f"invalid address: {addr!r}")
    raise HTTPException(400, f"invalid address format: {addr!r}")


def build_wg_iface_cmds(section: str, address: str | None = None,
                        listen_port: int | None = None, private_key: str | None = None) -> list[str]:
    """Build uci commands for a WireGuard interface section.

    Returns list of uci cmd strings:
      uci set network.SECTION=interface
      uci set network.SECTION.proto='wireguard'
      uci set network.SECTION.listen_port='PORT' (optional)
      uci set network.SECTION.address='IP/PREFIX' (optional, multiple = space-separated)
      uci set network.SECTION.private_key='KEY' (optional)
    """
    _valid_section_name(section)
    cmds = [
        f"uci set network.{section}=interface",
        f"uci set network.{section}.proto='wireguard'",
    ]
    if listen_port is not None:
        cmds.append(f"uci set network.{section}.listen_port='{listen_port}'")
    if address:
        # address can be comma-separated list for multiple addresses
        addrs = [a.strip() for a in address.split(",") if a.strip()]
        normalized = [_parse_ip_network(a) for a in addrs]
        addr_str = " ".join(normalized)
        cmds.append(f"uci set network.{section}.address={owctl._uci_quote(addr_str)}")
    if private_key:
        cmds.append(f"uci set network.{section}.private_key={owctl._uci_quote(private_key)}")
    return cmds


def build_wg_peer_cmds(iface_section: str, peer_section: str, pubkey: str,
                       allowed_ips: list[str], endpoint: str | None = None,
                       keepalive: int | None = None) -> list[str]:
    """Build uci commands for a WireGuard peer section.

    Returns list of uci cmd strings:
      uci set network.PEER=wireguard_peer
      uci set network.PEER.interface='IFACE'
      uci set network.PEER.public_key='PUBKEY'
      uci set network.PEER.allowed_ips='IP1/PREFIX,IP2/PREFIX,...'
      uci set network.PEER.route_allowed_ips='1'
      uci set network.PEER.endpoint_host='HOST' (optional)
      uci set network.PEER.persistent_keepalive='N' (optional)
    """
    _valid_section_name(iface_section)
    _valid_section_name(peer_section)

    if not valid_pubkey(pubkey):
        raise HTTPException(400, "invalid public key")

    # Validate each allowed_ips entry
    normalized_allowed = []
    for aip in allowed_ips:
        aip = aip.strip().strip("'\"")
        if not aip:
            continue
        try:
            # Validate using ipaddress module (accepts both CIDR and host routes)
            net = ipaddress.ip_network(aip, strict=False)
            normalized_allowed.append(str(net))
        except Exception:
            raise HTTPException(400, f"invalid allowed_ips entry: {aip!r}")

    if not normalized_allowed:
        raise HTTPException(400, "allowed_ips list cannot be empty")

    # Parse endpoint (host or host:port)
    endpoint_host = None
    endpoint_port = None
    if endpoint:
        endpoint = endpoint.strip()
        if ":" in endpoint and not endpoint.startswith("["):  # IPv6 has [...]
            parts = endpoint.rsplit(":", 1)
            endpoint_host = parts[0]
            try:
                endpoint_port = int(parts[1])
            except ValueError:
                raise HTTPException(400, f"invalid endpoint port: {parts[1]!r}")
        else:
            endpoint_host = endpoint

    cmds = [
        f"uci set network.{peer_section}=wireguard_peer",
        f"uci set network.{peer_section}.interface={owctl._uci_quote(iface_section)}",
        f"uci set network.{peer_section}.public_key={owctl._uci_quote(pubkey)}",
        f"uci set network.{peer_section}.allowed_ips={owctl._uci_quote(','.join(normalized_allowed))}",
        "uci set network.{}.route_allowed_ips='1'".format(peer_section),
    ]
    if endpoint_host:
        cmds.append(f"uci set network.{peer_section}.endpoint_host={owctl._uci_quote(endpoint_host)}")
    if endpoint_port is not None:
        cmds.append(f"uci set network.{peer_section}.endpoint_port='{endpoint_port}'")
    if keepalive is not None:
        cmds.append(f"uci set network.{peer_section}.persistent_keepalive='{keepalive}'")
    return cmds


# ──────────────────────────────────────────────────────────────────────
# SSH HELPERS — key generation, read, apply, delete
# ──────────────────────────────────────────────────────────────────────

def gen_wg_keys(dev: dict) -> tuple[str, str] | str:
    """Generate WireGuard keypair on the device via SSH.

    Runs combined command: k=$(wg genkey); echo PUBGEN; wg pubkey <<< $k
    Emits two lines: first private key, second public key.
    Returns (private_key, public_key) on success, or error string on failure.
    Keys are NEVER logged — caller must use log_action with detail like 'section=wg0' only.
    """
    if dev.get("access") != "ssh":
        return "device has no SSH access"
    cmd = "k=$(wg genkey 2>/dev/null) || exit 1; printf '%s\\n' \"$k\"; printf '%s\\n' \"$k\" | wg pubkey 2>/dev/null"
    c = owctl._ssh_connect(dev)
    try:
        out, err, status = owctl._exec_capture(c, cmd, timeout=30)
    finally:
        c.close()
    if status != 0:
        return f"wg genkey failed (exit {status}): {(err or out).strip()[:200]}"
    lines = [ln.strip() for ln in out.strip().splitlines() if ln.strip()]
    if len(lines) < 2:
        return f"unexpected wg genkey output: {out[:200]}"
    priv, pub = lines[0], lines[1]
    if not valid_pubkey(pub):
        return f"generated public key failed validation: {pub[:50]}"
    return (priv, pub)


def read_wireguard(dev: dict) -> dict:
    """Read WireGuard config from a device via SSH.

    Returns parse_wireguard() result or error dict with 'error' key.
    Raises HTTPException(400) for non-SSH devices at endpoint level.
    SSH failure returns {'error': str, 'interfaces': []}.
    """
    if dev.get("access") != "ssh":
        raise HTTPException(400, "WireGuard read requires SSH access on this device")
    try:
        c = owctl._ssh_connect(dev)
        try:
            out, err, status = owctl._exec_capture(c, "uci show network 2>/dev/null", timeout=30)
        finally:
            c.close()
        if status != 0:
            return {"error": f"uci show failed (exit {status}): {(err or out).strip()[:200]}", "interfaces": []}
        return parse_wireguard(out)
    except Exception as e:
        return {"error": str(e), "interfaces": []}


def do_wg_interface(dev: dict, section: str, address: str | None = None,
                    port: int | None = None, private_key: str | None = None,
                    apply: bool = True) -> dict:
    """Create or update a WireGuard interface on a device.

    Builds cmds via build_wg_iface_cmds, adds 'uci commit network',
    if apply appends 'ifup SECT 2>/dev/null || true'.
    Uses _run_ssh with detail='section=...' (no secrets).
    Calls owctl.set_pending(dev, 'wireguard', apply).
    """
    cmds = build_wg_iface_cmds(section, address, port, private_key)
    cmds.append("uci commit network")
    if apply:
        cmds.append(f"ifup {section} 2>/dev/null || true")
    cmd_str = "\n".join(cmds)
    owctl._run_ssh(dev, cmd_str, "wireguard_iface", f"section={section}", "WireGuard interface apply")
    owctl.set_pending(dev, "wireguard", apply)
    return {"device": dev["name"], "ok": True, "section": section}


def do_wg_peer(dev: dict, iface_section: str, peer_section: str, pubkey: str,
               allowed_ips: list[str], endpoint: str | None = None,
               keepalive: int | None = None, apply: bool = True) -> dict:
    """Create or update a WireGuard peer on a device.

    Same pattern as do_wg_interface.
    """
    cmds = build_wg_peer_cmds(iface_section, peer_section, pubkey, allowed_ips, endpoint, keepalive)
    cmds.append("uci commit network")
    if apply:
        cmds.append(f"ifup {iface_section} 2>/dev/null || true")
    cmd_str = "\n".join(cmds)
    owctl._run_ssh(dev, cmd_str, "wireguard_peer", f"iface={iface_section} peer={peer_section}", "WireGuard peer apply")
    owctl.set_pending(dev, "wireguard", apply)
    return {"device": dev["name"], "ok": True, "iface": iface_section, "peer": peer_section}


def do_wg_delete(dev: dict, kind: str, section: str, apply: bool = True) -> dict:
    """Delete a WireGuard interface or peer.

    kind: 'interface' or 'peer'
    For interface: uci delete network.SECTION + commit + ifdown
    For peer: uci delete network.SECTION + commit
    Validates section regex.
    """
    _valid_section_name(section)
    if kind not in ("interface", "peer"):
        raise HTTPException(400, "kind must be 'interface' or 'peer'")

    if kind == "interface":
        cmds = [
            f"uci delete network.{section}",
            "uci commit network",
        ]
        if apply:
            cmds.append(f"ifdown {section} 2>/dev/null || true")
    else:  # peer
        cmds = [
            f"uci delete network.{section}",
            "uci commit network",
        ]
        if apply:
            # For peer deletion, we don't know the parent iface, so just commit
            pass

    cmd_str = "\n".join(cmds)
    action = f"wireguard_{kind}_delete"
    detail = f"section={section}"
    owctl._run_ssh(dev, cmd_str, action, detail, f"WireGuard {kind} delete")
    owctl.set_pending(dev, "wireguard", apply)
    return {"device": dev["name"], "ok": True, "kind": kind, "section": section}

# Any run of >=40 base64 chars in device output is key-shaped (WG private keys
# are 44-char base64); a failed `uci set` echoes the offending line, so scrub
# error text before it reaches an API response or the action log.
_WG_KEY_RX = re.compile(r"(?:[A-Za-z0-9+/]{40,}|[A-Za-z0-9+/]{39,}={1,2})")


def wg_redact(text: str) -> str:
    """Redact key-shaped base64 runs from an error string."""
    try:
        return _WG_KEY_RX.sub("[redacted]", text or "")
    except Exception:
        return "[redaction failed]"
