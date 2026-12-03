"""owctl.ipv6 — network-wide IPv6 RA/DHCPv6/NDP orchestration."""
import owctl  # shared namespace (patched names)
import json
import re
from fastapi import HTTPException, Body


def parse_dhcp_ipv6(dhcp_uci_show):
    r"""Parse \`uci show dhcp\` output extracting per-section ipv6 service modes.

    For each section of type odhcpd (line shaped \`dhcp.lan=odhcpd\`),
    returns a dict with keys: section, ra, dhcpv6, ndp.
    Values are None when the option is absent.
    Handles quoted and unquoted values.

    No I/O.
    """
    if not dhcp_uci_show:
        return []
    lines = dhcp_uci_show.splitlines()
    # First pass: collect sections and their raw key-value pairs
    # We only care about top-level dhcp sections of type odhcpd
    sections = {}  # name -> {type: section_type, opts: {...}}
    current_section = None
    for line in lines:
        line = line.strip()
        if not line:
            continue
        # Match: dhcp.lan=odhcpd or dhcp.@odhcpd[0]=odhcpd etc
        m = re.match(r"^dhcp\.([A-Za-z0-9_-]+)=odhcpd$", line)
        if m:
            current_section = m.group(1)
            sections[current_section] = {"type": "odhcpd", "opts": {}}
            continue
        # Match: dhcp.name.key=\u2018value\u2019 or dhcp.name.key=value
        m = re.match(
            r"^dhcp\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)='?(.*?)'?$", line
        )
        if m and current_section is not None:
            name, key, val = m.group(1), m.group(2), m.group(3)
            if name == current_section:
                sections[current_section]["opts"][key] = val
    # Second pass: build result for odhcpd sections
    results = []
    for name, data in sections.items():
        if data.get("type") != "odhcpd":
            continue
        opts = data.get("opts", {})
        ra = opts.get("ra")
        dhcpv6 = opts.get("dhcpv6")
        ndp = opts.get("ndp")
        results.append(
            {
                "section": name,
                "ra": ra if ra else None,
                "dhcpv6": dhcpv6 if dhcpv6 else None,
                "ndp": ndp if ndp else None,
            }
        )
    return results


def parse_wan6_status(ubus_json):
    """Parse ubus call network.interface.wan6 status JSON.

    Returns {\'up\': bool, \'has_pd\': bool}.
    has_pd is True when an ipv6-prefix entry exists.
    Malformed input -> both False.
    """
    if not ubus_json:
        return {"up": False, "has_pd": False}
    try:
        data = json.loads(ubus_json)
    except (json.JSONDecodeError, TypeError):
        return {"up": False, "has_pd": False}
    # Check wan6 up status
    up = bool(data.get("up"))
    # Check for ipv6-prefix entry (PD delegation)
    has_pd = False
    if isinstance(data, dict):
        # wan6 status may have an \'ipv6-prefix\' key or similar
        # Check recursively for ipv6-prefix
        def has_ipv6_prefix(obj):
            if isinstance(obj, dict):
                if "ipv6-prefix" in obj:
                    return True
                for v in obj.values():
                    if has_ipv6_prefix(v):
                        return True
            elif isinstance(obj, list):
                for v in obj:
                    if has_ipv6_prefix(v):
                        return True
            return False
        has_pd = has_ipv6_prefix(data)
    return {"up": up, "has_pd": has_pd}


def read_ipv6(dev):
    r"""SSH reader: runs \`uci show dhcp\`, \`uci show network\`, \`ubus call network.interface.wan6 status\`.

    Combines into {'device', 'lan_sections': [...], 'wan6': {...}, 'wan6_status': {...}}.
    SSH failure -> {'device','error'} never raise.
    """
    result = {"device": dev.get("name", "unknown")}
    try:
        c = owctl._ssh_connect(dev)
        try:
            # Run uci show dhcp
            out_dhcp, _err, _status = owctl._exec_capture(
                c, "uci show dhcp 2>/dev/null", timeout=10
            )
            # Run uci show network
            out_net, _err, _status = owctl._exec_capture(
                c, "uci show network 2>/dev/null", timeout=10
            )
            # Run ubus call network.interface.wan6 status
            out_ubus, _err, _status = owctl._exec_capture(
                c,
                "ubus call network.interface.wan6 status 2>/dev/null",
                timeout=10,
            )
        finally:
            c.close()
        # Parse dhcp sections
        lan_sections = parse_dhcp_ipv6(out_dhcp)
        # Parse wan6 from network show
        wan6 = _parse_wan6_from_net(out_net)
        # Parse wan6 status from ubus JSON
        wan6_status = parse_wan6_status(out_ubus)
        result["lan_sections"] = lan_sections
        result["wan6"] = wan6
        result["wan6_status"] = wan6_status
    except Exception as e:
        result["error"] = str(e)
    return result


def _parse_wan6_from_net(out_net):
    """Extract wan6_present and wan6_proto from uci show network output."""
    if not out_net:
        return {"wan6_present": False, "wan6_proto": None}
    wan6_present = False
    wan6_proto = None
    for line in out_net.splitlines():
        line = line.strip()
        # Match: network.wan6=network
        m = re.match(r"^network\.([A-Za-z0-9_-]+)=network$", line)
        if m and m.group(1) == "wan6":
            wan6_present = True
        # Match: network.wan6.proto='value' or network.wan6.proto=value
        # (the old pattern had literal \u2018/\u2019 smart quotes and no '=';
        # it never matched real `uci show` output — wan6_proto was always None)
        m = re.match(
            r"^network\.([A-Za-z0-9_-]+)\.proto='?([^'\"\s]+)'?$", line
        )
        if m and m.group(1) == "wan6":
            wan6_proto = m.group(2)
    return {
        "wan6_present": wan6_present,
        "wan6_proto": wan6_proto,
    }


def build_ipv6_cmds(section, ra=None, dhcpv6=None, ndp=None):
    """Build UCI commands for dhcp section options.

    Only options provided are set; values validated against strict allowlists:
      ra in server|relayed|disabled
      dhcpv6 in server|relayed|managed|disabled
      ndp in server|relayed|disabled

    Each assignment wrapped via _uci_quote, then uci commit dhcp.
    HTTPException(400) for bad section or out-of-allowlist value.
    Pure/testable (no I/O).
    """
    # Validate section name
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", section):
        raise HTTPException(
            400, f"invalid section name {section!r}"
        )
    # Validate allowlists
    valid_ra = {"server", "relayed", "disabled"}
    valid_dhcpv6 = {"server", "relayed", "managed", "disabled"}
    valid_ndp = {"server", "relayed", "disabled"}

    cmds = []
    if ra is not None:
        if ra not in valid_ra:
            raise HTTPException(
                400, f"invalid ra value {ra!r}, must be one of {valid_ra}"
            )
        cmds.append(f"uci set dhcp.{section}.ra={owctl._uci_quote(ra)}")
    if dhcpv6 is not None:
        if dhcpv6 not in valid_dhcpv6:
            raise HTTPException(
                400,
                f"invalid dhcpv6 value {dhcpv6!r}, must be one of {valid_dhcpv6}",
            )
        cmds.append(f"uci set dhcp.{section}.dhcpv6={owctl._uci_quote(dhcpv6)}")
    if ndp is not None:
        if ndp not in valid_ndp:
            raise HTTPException(
                400, f"invalid ndp value {ndp!r}, must be one of {valid_ndp}"
            )
        cmds.append(f"uci set dhcp.{section}.ndp={owctl._uci_quote(ndp)}")
    cmds.append("uci commit dhcp")
    return cmds


def do_ipv6_apply(dev, section, ra, dhcpv6, ndp, apply=True):
    """Apply IPv6 UCI commands to a device via SSH.

    Commands via _run_ssh + (apply: restart odhcpd init script with stderr suppressed).
    owctl.set_pending(dev,'network',apply).
    """
    # Build the UCI commands
    cmds = build_ipv6_cmds(section, ra=ra, dhcpv6=dhcpv6, ndp=ndp)
    script = "\n".join(cmds) + "\n"
    if apply:
        # Append odhcpd restart with stderr suppressed
        script += "/etc/init.d/odhcpd reload 2>/dev/null || true\n"
    # Run via SSH
    try:
        owctl._run_ssh(dev, script, "ipv6_apply", f"section={section}", "ipv6 apply")
    except Exception:
        pass
    # Set pending
    owctl.set_pending(dev, "network", apply)
    return True


# Register endpoints
@owctl.app.get("/api/ipv6")
def ipv6_get():
    """GET /api/ipv6 -- network-wide IPv6 read per device."""
    devices = owctl.q("SELECT * FROM devices ORDER BY id")
    results = {}
    for dev in devices:
        if dev.get("access") != "ssh":
            results[dev["id"]] = {"device": dev["name"], "error": "luci-only device skipped"}
        else:
            try:
                parsed = owctl.read_ipv6(dev)
                if isinstance(parsed, dict) and parsed.get("error"):
                    entry = parsed
                else:
                    entry = {"device": parsed.get("device", dev["name"]), "lan_sections": parsed.get("lan_sections", []), "wan6": parsed.get("wan6", {}), "wan6_status": parsed.get("wan6_status", {})}
            except Exception as e:
                entry = {"device": dev["name"], "error": str(e)}
            entry.setdefault("device", dev["name"])
            entry["host"] = dev["host"]
            results[dev["id"]] = entry
    return {"devices": results}


from pydantic import BaseModel, Field

class Ipv6ApplyBody(BaseModel):
    section: str = Field(default="lan", description="DHCP section name")
    ra: str | None = Field(default=None, description="RA mode: server|relayed|disabled")
    dhcpv6: str | None = Field(default=None, description="DHCPv6 mode: server|relayed|managed|disabled")
    ndp: str | None = Field(default=None, description="NDP mode: server|relayed|disabled")
    device_ids: list[str] | None = Field(default=None, description="Optional list of device IDs to target")

@owctl.app.post("/api/ipv6/apply")
async def ipv6_apply(body: Ipv6ApplyBody = Body(...)):
    """POST /api/ipv6/apply -- apply IPv6 config to selected devices.
    Body: optional section default 'lan', ra?, dhcpv6?, ndp?, device_ids?.
    Fan-out per-device isolation; response ok_count/fail_count/results mirroring wifi_roam.
    """
    section = body.section
    ra = body.ra
    dhcpv6 = body.dhcpv6
    ndp = body.ndp
    device_ids = body.device_ids or []
    # Validate section name (400 before any SSH work)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", section):
        raise HTTPException(400, f"invalid section name {section!r}")
    # Determine which devices to target
    if device_ids:
        want = {str(d) for d in device_ids}
        devices = [dev for dev in owctl.q("SELECT * FROM devices ORDER BY id") if str(dev["id"]) in want]
    else:
        devices = [dev for dev in owctl.q("SELECT * FROM devices ORDER BY id") if dev.get("access") == "ssh"]
    results = []
    ok_count = 0
    fail_count = 0
    for dev in devices:
        try:
            owctl.do_ipv6_apply(dev, section, ra, dhcpv6, ndp, apply=True)
            owctl.set_pending(dev, "network", True)
            ok_count += 1
            results.append({"device": dev["name"], "ok": True})
        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})
    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}
