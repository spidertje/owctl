"""owctl.dnsec — secure DNS as one service (DoH upstream policy + optional network-wide adblock)."""

import ipaddress
import re
import owctl  # shared namespace (patched names)


def _parse_uci_show_section_header(line: str):
    """Parse a UCI show section header line like 'pkg.section=type' or 'pkg.@alias=type'.

    Returns (pkg, section, section_type) or None if not a section header.
    """
    m = re.match(r"^([A-Za-z0-9_.-]+)\.(@?[A-Za-z0-9_.-]+)=(.*)$", line)
    if m:
        return m.group(1), m.group(2), m.group(3)
    return None


def _parse_uci_show_option(line: str):
    """Parse an UCI show option line like '    option interface 'wan''.

    Returns (option_name, option_value) or None.
    """
    stripped = line.lstrip()
    m = re.match(r"^option\s+([A-Za-z0-9_.-]+)\s+(.*?)$", stripped)
    if m:
        name = m.group(1)
        val = m.group(2).strip()
        # Remove surrounding quotes if present (single or double)
        if (val.startswith("'") and val.endswith("'")) or (val.startswith('"') and val.endswith('"')):
            val = val[1:-1]
        return name, val
    return None


def parse_https_dns_proxy(text: str) -> dict:
    """Pure parser over `uci show https-dns-proxy` text.

    Handles both output shapes:
      pkg.@redirect[0]=redirect                      (section header, then
      \toption dest_ip 'x'                             indented option lines)
      pkg.@redirect[0].dest_ip='x'                   (full-path lines)

    Returns {"installed_config": bool,
             "upstreams": [{"section","server","bootstrap_dns"}, ...],
             "autoconf": value_or_None}.
    """
    upstreams = []
    autoconf = None
    installed = False
    cur = None  # current upstream dict while scanning indented-option style
    PKG = "https-dns-proxy."

    def _unq(v):
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        return v

    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw:
            continue
        if raw.startswith(PKG):
            path, sep, val = raw[len(PKG):].partition("=")
            if not sep:
                continue
            path, val = path.strip(), _unq(val)
            installed = True
            if "." not in path:
                # section header line
                if val == "redirect":
                    cur = {"section": path, "server": None, "bootstrap_dns": None}
                    upstreams.append(cur)
                elif val == "autoconf":
                    cur = None
                continue
            sec, _, opt = path.partition(".")  # section aliases contain no dots
            if opt == "autoconf":
                autoconf = val
                continue
            up = next((u for u in upstreams if u["section"] == sec), None)
            if up is None:
                up = {"section": sec, "server": None, "bootstrap_dns": None}
                upstreams.append(up)
            cur = up
            if opt in ("dest_ip", "server"):
                up["server"] = val
            elif opt == "bootstrap_dns":
                up["bootstrap_dns"] = val
            continue
        m = re.match(r"^option\s+(\S+)\s+(.*)$", raw)
        if m:
            opt, val = m.group(1), _unq(m.group(2))
            if opt in ("dest_ip", "server"):
                if cur is None:
                    cur = {"section": None, "server": None, "bootstrap_dns": None}
                    upstreams.append(cur)
                cur["server"] = val
            elif opt == "bootstrap_dns" and cur is not None:
                cur["bootstrap_dns"] = val
            elif opt == "autoconf":
                autoconf = val
            installed = True

    return {"installed_config": installed, "upstreams": upstreams, "autoconf": autoconf}


def parse_adblock(text: str) -> dict:
    """Pure parser over `uci show adblock` text.

    Returns:
        {"configured": bool, "enabled": bool_or_None}
    """
    configured = False
    enabled = None

    for line in (text or "").splitlines():
        stripped = line.strip()

        if not stripped:
            continue

        # Check for section header line
        header = _parse_uci_show_section_header(stripped)
        if header:
            pkg, section, section_type = header
            if pkg != "adblock":
                continue
            configured = True
            # section_type is usually "adblock" but we track it
            continue

        # Check for option lines
        opt = _parse_uci_show_option(stripped)
        if opt is None:
            continue

        opt_name, opt_val = opt

        if opt_name == "enabled":
            enabled = opt_val

    # Normalise enabled to bool-or-None
    if enabled is not None:
        if enabled.lower() in ("1", "true", "yes"):
            enabled = True
        elif enabled.lower() in ("0", "false", "no"):
            enabled = False
        else:
            enabled = None  # unrecognised value

    return {"configured": configured, "enabled": enabled}


def validate_upstream(server: str, bootstrap_dns: str):
    """Validate a DoH upstream.

    Raises HTTPException(400) unless:
      - server matches ^[A-Za-z0-9.:-]{1,253}$
      - bootstrap_dns is 1-4 comma-separated IP literals validated with ipaddress
    """
    # validate server hostname
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", server):
        raise owctl.HTTPException(400, f"invalid server hostname: {server!r}")
    # validate bootstrap_dns: 1-4 IP literals, comma-separated
    if not bootstrap_dns:
        raise owctl.HTTPException(400, "bootstrap_dns is required")
    parts = [p.strip() for p in bootstrap_dns.split(",")]
    if len(parts) < 1 or len(parts) > 4:
        raise owctl.HTTPException(400, f"bootstrap_dns must have 1-4 IP literals, got {len(parts)}")
    ips = []
    for p in parts:
        try:
            ipaddress.ip_address(p)
        except ValueError:
            raise owctl.HTTPException(400, f"invalid IP literal: {p!r}")
        ips.append(p)
    return True


def _uci_quote(v) -> str:
    """Quote a value for a UCI `uci set` line (shell-safe single-quoting)."""
    return "'" + str(v).replace("'", "'\\''") + "'"


def build_doh_cmds(current_sections: list, upstreams: list) -> list:
    """Build UCI command list to configure DoH upstreams.

    Args:
        current_sections: list of existing redirect section names
        upstreams: list of {"server": str, "bootstrap_dns": str}

    Returns:
        list of uci command strings
    """
    cmds = []
    # Delete each current section first
    for sec in current_sections:
        cmds.append(f"uci delete https-dns-proxy.{sec}")
    # Add new redirect entries, one per upstream
    for up in upstreams:
        cmds.append("uci add https-dns-proxy redirect")
        # The newly added section is the last one; set its options
        sec_name = f"@redirect[{upstreams.index(up)}]"
        cmds.append(f"uci set https-dns-proxy.{sec_name}.interface=wan")
        cmds.append(f"uci set https-dns-proxy.{sec_name}.dest_ip={_uci_quote(up['server'])}")
        cmds.append(f"uci set https-dns-proxy.{sec_name}.dest_port=443")
        cmds.append(f"uci set https-dns-proxy.{sec_name}.bootstrap_dns={_uci_quote(up['bootstrap_dns'])}")
    # Set dnsmasq to forward through 127.0.0.1#53
    cmds.append(f"uci set dhcp.@dnsmasq[0].server={_uci_quote('127.0.0.1#53')}")
    # Commit both packages
    cmds.append("uci commit https-dns-proxy")
    cmds.append("uci commit dhcp")
    return cmds


def build_doh_teardown_cmds(current_sections: list) -> list:
    """Build UCI command list to teardown DoH configuration.

    When upstreams list is empty, emit deletions plus uci delete of the
    dnsmasq server option and commit.
    """
    cmds = []
    # Delete each current section
    for sec in current_sections:
        cmds.append(f"uci delete https-dns-proxy.{sec}")
    # Delete dnsmasq server option
    cmds.append("uci delete dhcp.@dnsmasq[0].server")
    # Commit both packages
    cmds.append("uci commit https-dns-proxy")
    cmds.append("uci commit dhcp")
    return cmds


def read_dnsec(dev) -> dict:
    """SSH checks for installed https-dns-proxy and adblock packages,

    then uci show https-dns-proxy, uci show adblock (stderr suppressed).

    Returns per-device status dict; SSH failure -> error dict.
    """
    # Check packages are installed first
    pkg_checks = {
        "https-dns-proxy": False,
        "adblock": False,
    }
    try:
        c = owctl._ssh_connect(dev)
        try:
            # Check https-dns-proxy
            out, err, status = owctl._exec_capture(
                c, "opkg list-installed https-dns-proxy 2>/dev/null", timeout=30)
            if status == 0 and "https-dns-proxy" in out:
                pkg_checks["https-dns-proxy"] = True
            # Check adblock
            out2, err2, status2 = owctl._exec_capture(
                c, "opkg list-installed adblock 2>/dev/null", timeout=30)
            if status2 == 0 and "adblock" in out2:
                pkg_checks["adblock"] = True
        finally:
            c.close()
    except Exception as e:
        return {"error": f"SSH failure: {e}"}

    # Now fetch UCI configs
    status = {"packages": pkg_checks, "dns": None, "adblock": None}
    try:
        c = owctl._ssh_connect(dev)
        try:
            out_dns, _, _ = owctl._exec_capture(
                c, "uci show https-dns-proxy 2>/dev/null; echo DWARF_END", timeout=30)
            dns_parse = parse_https_dns_proxy(out_dns)
        finally:
            c.close()

        c = owctl._ssh_connect(dev)
        try:
            out_ad, _, _ = owctl._exec_capture(
                c, "uci show adblock 2>/dev/null; echo DWARF_END", timeout=30)
            ad_parse = parse_adblock(out_ad)
        finally:
            c.close()

        status["dns"] = dns_parse
        status["adblock"] = ad_parse
    except Exception as e:
        # If UCI fetch fails, still return what we have
        status["dns"] = {"installed_config": False, "upstreams": [], "autoconf": None}
        status["adblock"] = {"configured": False, "enabled": None}
        status["error"] = f"UCI read failure: {e}"

    return status


def _fanout(devices, fn, *args, **kwargs):
    """Fan‑out fn across devices with per‑device isolation.

    Returns (ok_count, fail_count, results_list).
    """
    ok_count = 0
    fail_count = 0
    results = []
    for dev in devices:
        try:
            fn(dev, *args, **kwargs)
            dev_name = dev.get("name", dev.get("id", "unknown"))
            results.append({"scope": "device", "device": dev_name, "ok": True, "error": None})
            ok_count += 1
        except Exception as e:
            dev_name = dev.get("name", dev.get("id", "unknown"))
            results.append({"scope": "device", "device": dev_name, "ok": False, "error": str(e)})
            fail_count += 1
    return ok_count, fail_count, results


def do_doh(dev, upstreams, apply: bool = True) -> dict:
    """Install-if-missing packages, run uci commands via _run_ssh,
    restart matching init script when apply, set_pending(dev,'network',apply).

    upstreams: list of {"server": str, "bootstrap_dns": str} or empty list for teardown.
    """
    if dev.get("access") != "ssh":
        return {"error": f"SSH required for do_doh on {dev.get('name', dev.get('id', 'unknown'))}"}

    # Install packages if missing
    # Check https-dns-proxy
    pkg_pkg = "https-dns-proxy"
    try:
        out, _, status = owctl._exec_capture(
            None, f"opkg list-installed {pkg_pkg} 2>/dev/null", timeout=30)
        if status != 0 or pkg_pkg not in out:
            owctl.ensure_pkg(dev, pkg_pkg)
    except Exception:
        owctl.ensure_pkg(dev, pkg_pkg)

    # Check adblock
    try:
        out, _, status = owctl._exec_capture(
            None, "opkg list-installed adblock 2>/dev/null", timeout=30)
        if status != 0 or "adblock" not in out:
            owctl.ensure_pkg(dev, "adblock")
    except Exception:
        owctl.ensure_pkg(dev, "adblock")

    if not upstreams:
        # Teardown: get current sections, then build teardown
        try:
            c = owctl._ssh_connect(dev)
            try:
                out, _, _ = owctl._exec_capture(
                    c, "uci show https-dns-proxy 2>/dev/null", timeout=30)
                import re as _re
                sections = _re.findall(r"https-dns-proxy\.@[A-Za-z0-9_.-]+", out)
                # simplify to just the names we'd delete
                current = [s.split(".")[1] for s in sections if "." in s]
            finally:
                c.close()
        except Exception:
            current = []
        teardown = build_doh_teardown_cmds(current)
        # Execute teardown via SSH
        if apply:
            for cmd in teardown:
                owctl._run_ssh(dev, cmd + "\n", "doh-teardown",
                               f"do_doh teardown on {dev.get('name')}",
                               "teardown complete")
        return {"cmds": teardown, "applied": apply, "results": teardown}

    # Build configuration commands
    doh_cmds = build_doh_cmds(current_sections=[], upstreams=upstreams)

    # Execute commands via SSH
    if apply:
        for cmd in doh_cmds:
            owctl._run_ssh(dev, cmd + "\n", "doh-configure",
                           f"do_doh configure on {dev.get('name')}",
                           "configuration applied")

    # Restart init scripts
    restart_cmds = [
        "/etc/init.d/https-dns-proxy restart 2>/dev/null || true",
        "/etc/init.d/adblock restart 2>/dev/null || true",
    ]
    for rc in restart_cmds:
        owctl._run_ssh(dev, rc + "\n", "service-restart",
                       f"restart services on {dev.get('name')}",
                       "restart complete")

    owctl.set_pending(dev, "network", apply)

    return {"cmds": doh_cmds, "applied": apply, "results": doh_cmds}


def do_adblock(dev, enable: bool, apply: bool = True) -> dict:
    """Set adblock main section enabled 1/0, commit, restart.

    enable: bool — True = enable adblock, False = disable.
    apply: bool — when True, execute on device; when False, return cmd list.
    """
    if dev.get("access") != "ssh":
        return {"error": f"SSH required for do_adblock on {dev.get('name', dev.get('id', 'unknown'))}"}

    # Ensure package is installed
    try:
        out, _, status = owctl._exec_capture(
            None, "opkg list-installed adblock 2>/dev/null", timeout=30)
        if status != 0 or "adblock" not in out:
            owctl.ensure_pkg(dev, "adblock")
    except Exception:
        owctl.ensure_pkg(dev, "adblock")

    if not apply:
        # Return command list without executing
        enable_val = "1" if enable else "0"
        cmd = f"uci set adblock.@main[0].enabled={enable_val}"
        return {"cmds": [cmd]}

    # Execute the uci set command
    enable_val = "1" if enable else "0"
    cmd = f"uci set adblock.@main[0].enabled={enable_val}"
    owctl._run_ssh(dev, cmd + "\n", "adblock-set",
                   f"do_adblock set enabled={enable_val} on {dev.get('name')}",
                   "adblock configured")

    # Commit and restart
    owctl._run_ssh(dev, "uci commit adblock 2>/dev/null || true\n", "adblock-commit",
                   f"commit adblock on {dev.get('name')}",
                   "adblock committed")

    # Restart adblock init script
    owctl._run_ssh(dev, "/etc/init.d/adblock restart 2>/dev/null || true\n", "adblock-restart",
                   f"restart adblock on {dev.get('name')}",
                   "adblock restarted")

    owctl.set_pending(dev, "network", apply)

    return {"enabled": enable, "applied": apply, "results": ["adblock configured"]}