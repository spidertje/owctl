"""owctl.client_rules — per-client rules (MAC block/allow) & wifi isolation."""
import re
import owctl
from fastapi import HTTPException, Request


def normalize_mac(mac: str) -> str:
    """Normalize MAC address to lowercase colon-separated form.
    Accept hyphen separators and any case.
    Regex ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ after normalization.
    HTTPException(400) on bad.
    """
    mac = mac.strip()
    # Remove all separators (hyphens or colons), then lower-case
    s = re.sub(r'[-:]', '', mac).lower()
    if not re.fullmatch(r'[0-9a-f]{12}', s):
        raise HTTPException(400, "invalid MAC address format")
    # Insert colons
    return ':'.join(s[i:i+2] for i in range(0, 12, 2))


def block_rule_name(mac: str) -> str:
    """The literal prefix owctl_block_ plus mac with colons removed."""
    mac = normalize_mac(mac)
    return "owctl_block_" + mac.replace(':', '')


def allow_rule_name(mac: str) -> str:
    """The literal prefix owctl_allow_ plus mac with colons removed."""
    mac = normalize_mac(mac)
    return "owctl_allow_" + mac.replace(':', '')


def build_block_rule_cmds(mac: str, zones: list, block: bool = True) -> list:
    """Build UCI commands for firewall rules to block a MAC address.

    One rule per zone, each named block_rule_name + '_' + zone.
    Per rule: uci delete (stderr suppressed), uci add firewall rule,
    uci set on last-added section for name, src (zone), dest any,
    target REJECT, proto all, src_mac _uci_quote-wrapped, then
    uci commit firewall.

    Pure/testable. Validate mac/sections BEFORE building;
    in tests assert a hostile mac never reaches a command (400 raised first).
    """
    mac = normalize_mac(mac)
    cmds = []
    target = "REJECT" if block else "ACCEPT"
    prefix = "owctl_block_" if block else "owctl_allow_"

    for zone in zones:
        rule_name = f"{prefix}{mac.replace(':', '')}_{zone}"
        # Delete existing with stderr suppressed
        cmds.append(f"uci -q delete firewall.{rule_name}")
        # Add new rule section
        cmds.append(f"uci set firewall.{rule_name}=rule")
        # Set name
        cmds.append(f"uci set firewall.{rule_name}.name='{rule_name}'")
        # Set src zone
        cmds.append(f"uci set firewall.{rule_name}.src='{zone}'")
        # Set dest
        cmds.append(f"uci set firewall.{rule_name}.dest='any'")
        # Set target
        cmds.append(f"uci set firewall.{rule_name}.target='{target}'")
        # Set proto all
        cmds.append(f"uci set firewall.{rule_name}.proto='all'")
        # Set src_mac _uci_quote-wrapped
        cmds.append(f"uci set firewall.{rule_name}.src_mac={owctl._uci_quote(mac)}")

    cmds.append("uci commit firewall")
    return cmds


def build_isolation_cmds(iface_sections: list, enable: bool) -> list:
    """Build UCI commands to enable/disable client isolation.

    For each validated section (^[A-Za-z0-9_-]{1,63}$): uci set wireless.<sec>.isolation 1 or 0.
    Then uci commit wireless.
    Pure/testable. Validate mac/sections BEFORE building;
    in tests assert a hostile mac never reaches a command (400 raised first).
    """
    # Validate sections BEFORE building
    for sec in iface_sections:
        if not re.fullmatch(r"^[A-Za-z0-9_-]{1,63}$", sec):
            raise HTTPException(400, f"invalid section name: {sec}")

    cmds = []
    val = "1" if enable else "0"
    for sec in iface_sections:
        cmds.append(f"uci set wireless.{sec}.isolation='{val}'")
    cmds.append("uci commit wireless")
    return cmds


def read_client_rules(dev: dict) -> dict:
    """SSH uci show firewall; extract rules whose name starts with owctl_block_ or owctl_allow_.

    Also read isolation state per wifi-iface from uci show wireless in the same SSH session.

    Returns dict with keys:
    - device: device name
    - rules: list of dicts {name, target, src_mac}
    - isolation: list of dicts {section, value}

    SSH failure -> error dict.
    """
    # The requirement says: SSH failure -> error dict.
    # For SSH-only operations, we need to handle via owctl._run_ssh pattern.
    # But since we want this to be testable/mockable, let's keep it simple
    # and follow the pattern used elsewhere.

    # We'll implement it using paramiko SSH directly or via owctl helpers.
    # Given the structure of the codebase, let's follow the do_fw_rule / guestnet pattern.

    # First, try to read via SSH
    try:
        c = owctl._ssh_connect(dev)
        try:
            # Read firewall
            out_fw, _, status = owctl._exec_capture(c, "uci show firewall 2>/dev/null", timeout=30)
            if status != 0:
                return {"device": dev["name"], "rules": [], "isolation": [], "error": "firewall read failed"}

            # Parse firewall rules with names starting with owctl_block_ or owctl_allow_
            from owctl import parse_firewall
            fw = parse_firewall(out_fw)
            rules = []
            for r in fw.get("rules", []):
                name = r.get("name", "")
                if name.startswith("owctl_block_") or name.startswith("owctl_allow_"):
                    rules.append({
                        "name": name,
                        "target": r.get("target", ""),
                        "src_mac": r.get("src_mac", ""),
                    })

            # Read wireless isolation state
            out_wl, _, _ = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=30)
            isolation = []
            # Parse wireless sections
            from owctl import parse_uci_show
            wireless = parse_uci_show(out_wl)
            for sec_name, body in wireless.get("wireless", {}).items():
                if isinstance(body, dict) and body.get("type") == "wifi-iface":
                    sec_val = body.get("isolation", None)
                    if sec_val is not None:
                        isolation.append({
                            "section": sec_name,
                            "value": sec_val,
                        })

            return {"device": dev["name"], "rules": rules, "isolation": isolation}
        finally:
            c.close()
    except Exception as e:
        # SSH failure -> error dict
        return {"device": dev["name"], "rules": [], "isolation": [], "error": str(e)}


def apply_block(dev: dict, mac: str, action: str, zones: list = None, apply: bool = True):
    """Apply block or allow rule to a device.

    Args:
        dev: device dict with SSH access info
        mac: MAC address string
        action: "block" or "allow"
        zones: list of zone names (default ["lan", "guest"])
        apply: if True, also commit and reload; if False, just prepare

    Builds cmds via build_block_rule_cmds, runs via _run_ssh,
    then set_pending(dev, 'firewall', apply).
    """
    if zones is None:
        zones = ["lan", "guest"]

    # Validate mac first - must raise HTTPException(400) before any helper called
    mac_normalized = normalize_mac(mac)

    cmds = build_block_rule_cmds(mac_normalized, zones, block=(action == "block"))

    # Build command string
    cmd_str = "\n".join(cmds) + "\n"

    if apply:
        cmd_str += "fw4 restart"

    owctl._run_ssh(dev, cmd_str, "firewall_client", f"{action} {mac_normalized}", f"{action} client")
    owctl.set_pending(dev, "firewall", apply)


def apply_isolation(dev, enable, ssid=None, apply=True):
    """Toggle client isolation on all (optionally ssid-filtered) wifi-ifaces."""
    c = owctl._ssh_connect(dev)
    try:
        out, _, _ = owctl._exec_capture(c, "uci show wireless 2>/dev/null; true", timeout=30)
    finally:
        c.close()
    from owctl import parse_uci_show
    wireless = parse_uci_show(out)
    secs = []
    for sec_name, body in wireless.get("wireless", {}).items():
        if isinstance(body, dict) and body.get("type") == "wifi-iface":
            if ssid and body.get("ssid") != ssid:
                continue
            secs.append(sec_name)
    cmds = build_isolation_cmds(secs, enable)
    if not secs:
        return {"ok": True, "detail": "no matching wifi-iface sections"}
    owctl._run_ssh(dev, "\n".join(cmds) + "\n", "wifi_isolation",
                   f"isolation {'on' if enable else 'off'} ({len(secs)} ifaces)",
                   "isolation updated")
    owctl.set_pending(dev, "wireless", apply)
    return {"ok": True, "detail": f"set isolation on {len(secs)} ifaces"}


def _delete_block_cmds(mac_norm, action, zones):
    """uci delete commands for generated rules of one MAC (both zones by default)."""
    prefix = "owctl_block_" if action == "block" else "owctl_allow_"
    cmds = []
    for zone in zones:
        cmds.append(f"uci -q delete firewall.{prefix}{mac_norm.replace(':', '')}_{zone}")
    cmds.append("uci commit firewall")
    return cmds


# ── fleet endpoints ──────────────────────────────────────────────────────

@owctl.app.get("/api/client-rules")
def client_rules_get():
    rules = [dict(r) for r in owctl.q(
        "SELECT id, mac, action, comment, created_at FROM client_rules ORDER BY mac")]
    devices = []
    for dev in owctl.q("SELECT * FROM devices ORDER BY id"):
        if dev.get("access") != "ssh":
            devices.append({"device": dev["name"], "error": "luci-only device skipped"})
            continue
        try:
            entry = owctl.read_client_rules(dev)
        except Exception as e:
            entry = {"device": dev["name"], "error": str(e)}
        entry.setdefault("device", dev["name"])
        devices.append(entry)
    return {"rules": rules, "devices": devices}


@owctl.app.post("/api/client-rules")
async def client_rules_post(request: Request):
    d = await request.json()
    action = d.get("action", "block")
    if action not in ("block", "allow"):
        raise HTTPException(400, "action must be block or allow")
    mac = owctl.normalize_mac(d.get("mac", ""))  # 400 before any write
    comment = (d.get("comment") or "").strip()
    zones = d.get("zones") or ["lan", "guest"]
    for z in zones:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,31}", z):
            raise HTTPException(400, f"invalid zone name: {z}")
    owctl.execute(
        "INSERT INTO client_rules(mac, action, comment, created_at) VALUES(?,?,?,?) "
        "ON CONFLICT(mac) DO UPDATE SET action=excluded.action, comment=excluded.comment",
        (mac, action, comment, owctl.now()))
    devices = owctl.q("SELECT * FROM devices ORDER BY id")
    ids = d.get("device_ids")
    if ids:
        want = {str(i) for i in ids}
        devices = [x for x in devices if str(x["id"]) in want]
    else:
        devices = [x for x in devices if x.get("access") == "ssh"]
    results, ok_count, fail_count = [], 0, 0
    for dev in devices:
        try:
            if dev.get("access") != "ssh":
                raise ValueError("requires ssh access")
            owctl.apply_block(dev, mac, action, zones, apply=True)
            ok_count += 1
            results.append({"device": dev["name"], "ok": True})
        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})
    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}


@owctl.app.delete("/api/client-rules/{rid}")
def client_rules_delete(rid: int):
    row = owctl.q("SELECT * FROM client_rules WHERE id=?", (rid,))
    if not row:
        raise HTTPException(404, "client rule not found")
    row = row[0]
    mac_norm = owctl.normalize_mac(row["mac"])
    zones = ["lan", "guest"]
    devices = [x for x in owctl.q("SELECT * FROM devices ORDER BY id")
               if x.get("access") == "ssh"]
    results, ok_count, fail_count = [], 0, 0
    for dev in devices:
        try:
            cmds = _delete_block_cmds(mac_norm, row["action"], zones)
            owctl._run_ssh(dev, "\n".join(cmds) + "\n", "firewall_client",
                           f"remove {row['action']} {mac_norm}", "client rule removed")
            owctl.set_pending(dev, "firewall", True)
            ok_count += 1
            results.append({"device": dev["name"], "ok": True})
        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})
    owctl.execute("DELETE FROM client_rules WHERE id=?", (rid,))
    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}


@owctl.app.post("/api/wifi/isolation")
async def wifi_isolation_post(request: Request):
    d = await request.json()
    enable = bool(d.get("enable"))
    ssid = d.get("ssid")
    devices = owctl.q("SELECT * FROM devices ORDER BY id")
    ids = d.get("device_ids")
    if ids:
        want = {str(i) for i in ids}
        devices = [x for x in devices if str(x["id"]) in want]
    else:
        devices = [x for x in devices if x.get("access") == "ssh"]
    results, ok_count, fail_count = [], 0, 0
    for dev in devices:
        try:
            if dev.get("access") != "ssh":
                raise ValueError("requires ssh access")
            r = owctl.apply_isolation(dev, enable, ssid=ssid, apply=True)
            ok_count += 1
            results.append({"device": dev["name"], "ok": True, "detail": r.get("detail", "")})
        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})
    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}
