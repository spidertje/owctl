"""owctl.guestnet — fleet-wide guest network orchestration (SSID + VLAN + firewall isolation)."""

import ipaddress
import re

import owctl  # shared namespace (patched names)


def build_guest_plan(spec: dict) -> list:
    """
    Build an ordered list of plan steps for a guest network (pure, no I/O).

    spec keys: ssid, password, vlan_id, subnet, dhcp (bool), isolate (bool),
               devices list of {id, role in router/ap/switch}.

    Returns: list of step dicts with keys:
      - step: 'vlan' | 'wifi' | 'firewall_zone' | 'firewall_rule'
      - device_ids: list of device ids this step applies to
      - params: step-specific parameters
      - rule: for firewall_rule steps, the rule dict shaped exactly like do_fw_rule expects
    """
    ssid = spec.get("ssid", "")
    vlan_id = spec.get("vlan_id")
    subnet = spec.get("subnet")
    dhcp = bool(spec.get("dhcp", False))
    isolate = bool(spec.get("isolate", False))
    devices = spec.get("devices", [])

    if not isinstance(vlan_id, int) or not (1 <= vlan_id <= 4094):
        raise ValueError("vlan_id must be int 1..4094")
    if not ssid:
        raise ValueError("ssid is required")
    if not subnet:
        raise ValueError("subnet is required")
    try:
        ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        raise ValueError("invalid subnet CIDR")

    router_devs = [d for d in devices if d.get("role") == "router"]
    ap_devs = [d for d in devices if d.get("role") == "ap"]
    switch_devs = [d for d in devices if d.get("role") == "switch"]

    if not router_devs:
        raise ValueError("at least one router device required")

    router_id = router_devs[0]["id"]
    all_dev_ids = [d["id"] for d in devices]

    steps = []

    # 1. VLAN step (all devices: router + APs + switches)
    steps.append({
        "step": "vlan",
        "device_ids": all_dev_ids,
        "params": {
            "vlan_id": vlan_id,
            "name": f"guest_vlan_{vlan_id}",
            "subnet": subnet,
            "dhcp": dhcp,
            "devices": devices,
            "router_id": router_id,
        },
    })

    # 2. WiFi step (AP devices only)
    if ap_devs:
        steps.append({
            "step": "wifi",
            "device_ids": [d["id"] for d in ap_devs],
            "params": {
                "ssid": ssid,
                "password": spec.get("password", ""),
                "vlan_id": vlan_id,
            },
        })

    # 3. Firewall isolation steps (only when isolate=True)
    if isolate:
        # 3a. Create guest zone on router device(s)
        steps.append({
            "step": "firewall_zone",
            "device_ids": [d["id"] for d in router_devs],
            "params": {
                "zone": "guest",
                "network": f"vlan_{vlan_id}",
                "policies": {"input": "REJECT", "output": "ACCEPT", "forward": "REJECT"},
            },
        })

        # 3b. LAN -> GUEST ACCEPT rule (router device(s))
        rule_name = f"lan_to_guest_{vlan_id}"
        rule_dict = {
            "name": rule_name,
            "src": "lan",
            "dest": "guest",
            "target": "ACCEPT",
        }
        steps.append({
            "step": "firewall_rule",
            "device_ids": [d["id"] for d in router_devs],
            "params": {"rule": rule_dict},
            "rule": rule_dict,
        })

    return steps


def _fetch_device(dev_id: int) -> dict:
    row = owctl.q("SELECT * FROM devices WHERE id=?", (dev_id,))
    if not row:
        raise ValueError(f"device {dev_id} not found")
    return row[0]


def apply_guest_network(spec: dict) -> tuple:
    """
    Validate spec, then run the plan steps with per-device try/except isolation.

    Returns: (ok_count, fail_count, results_list)
    results_list elements: {"scope": "device", "device": name, "step": step, "ok": bool, "error": str|None}
    """
    ssid = spec.get("ssid", "")
    vlan_id = spec.get("vlan_id")
    subnet = spec.get("subnet")
    devices = spec.get("devices", [])

    # Validate
    if not ssid:
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False, "error": "ssid required"}]
    if not isinstance(vlan_id, int) or not (1 <= vlan_id <= 4094):
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False, "error": "vlan_id must be int 1..4094"}]
    if not subnet:
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False, "error": "subnet required"}]
    try:
        ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False, "error": "invalid subnet CIDR"}]
    if not devices:
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False, "error": "devices list required"}]

    # Verify all devices exist in DB
    dev_ids = [d["id"] for d in devices]
    # placeholder-count f-string; ids bound as params
    rows = owctl.q("SELECT id FROM devices WHERE id IN ({})".format(",".join("?" * len(dev_ids))), tuple(dev_ids))  # nosec B608
    found_ids = {r["id"] for r in rows}
    missing = [did for did in dev_ids if did not in found_ids]
    if missing:
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False,
                        "error": f"devices not found: {missing}"}]

    try:
        plan = build_guest_plan(spec)
    except ValueError as e:
        # Plan-building validation errors are the caller's fault, not a crash.
        return 0, 1, [{"scope": "spec", "step": "validate", "ok": False, "error": str(e)}]
    results = []
    ok_count = 0
    fail_count = 0

    for step in plan:
        step_name = step["step"]

        if step_name == "vlan":
            # do_vlan fans out across the devices list internally; call it once
            # on the router device with the full devices list.
            params = step["params"]
            router_dev = _fetch_device(params["router_id"])
            try:
                r = owctl.do_vlan(
                    router_dev,
                    params["vlan_id"],
                    params["name"],
                    params["subnet"],
                    params["dhcp"],
                    params["devices"],
                    params["router_id"],
                    apply=True,
                )
                # do_vlan returns one result per device internally, but we record one result per device here
                for dev_info in params["devices"]:
                    dev = _fetch_device(dev_info["id"])
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": True, "error": None})
                    ok_count += 1
            except Exception as e:
                for dev_info in params["devices"]:
                    dev = _fetch_device(dev_info["id"])
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": False, "error": str(e)})
                    fail_count += 1

        elif step_name == "wifi":
            params = step["params"]
            for dev_id in step["device_ids"]:
                dev = _fetch_device(dev_id)
                try:
                    r = owctl.do_guest_wifi(dev, params["ssid"], params["password"], params["vlan_id"], apply=True)
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": True, "error": None})
                    ok_count += 1
                except Exception as e:
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": False, "error": str(e)})
                    fail_count += 1

        elif step_name == "firewall_zone":
            params = step["params"]
            for dev_id in step["device_ids"]:
                dev = _fetch_device(dev_id)
                try:
                    r = owctl.do_zone_policy(dev, params["zone"], params["policies"], apply=True)
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": True, "error": None})
                    ok_count += 1
                except Exception as e:
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": False, "error": str(e)})
                    fail_count += 1

        elif step_name == "firewall_rule":
            rule = step["rule"]
            for dev_id in step["device_ids"]:
                dev = _fetch_device(dev_id)
                try:
                    r = owctl.do_fw_rule(dev, rule, apply=True)
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": True, "error": None})
                    ok_count += 1
                except Exception as e:
                    results.append({"scope": "device", "device": dev["name"], "step": step_name, "ok": False, "error": str(e)})
                    fail_count += 1

    return ok_count, fail_count, results


def read_guest_network() -> dict:
    """
    Read guest network spec from guest_network table + per-device state.

    Returns: {
        "spec": {...} | None,
        "devices": [
            {"device_id", "name", "role", "wifi_iface": {...}|None,
             "firewall_zone_present": bool, "firewall_rules": [...]}
        ]
    }
    """
    spec_row = owctl.q("SELECT * FROM guest_network LIMIT 1")
    spec = dict(spec_row[0]) if spec_row else None

    device_rows = owctl.q("""
        SELECT gd.device_id, d.name, d.role, gd.step, gd.ok, gd.applied_at
        FROM guest_devices gd
        JOIN devices d ON d.id = gd.device_id
        ORDER BY gd.device_id, gd.step
    """)

    # Gather per-device live state from SSH devices
    devices_out = []
    ssh_devices = {r["id"]: r for r in owctl.q("SELECT id, name, host, access FROM devices WHERE access='ssh'")}

    for row in device_rows:
        dev_id = row["device_id"]
        dev_info = {"device_id": dev_id, "name": row["name"], "role": row["role"],
                    "wifi_iface": None, "firewall_zone_present": False, "firewall_rules": [],
                    "step": row.get("step"), "ok": row.get("ok"), "applied_at": row.get("applied_at")}
        devices_out.append(dev_info)

    if spec and spec.get("vlan_id"):
        vid = spec["vlan_id"]
        zone_name = "guest"

        # Check each SSH device for guest wifi iface and firewall zone
        for dev_id, dev in ssh_devices.items():
            try:
                c = owctl._ssh_connect(dev)
                try:
                    # Get wireless config
                    out, _, _ = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=10)
                    parsed = owctl.parse_uci_show(out)
                    wireless = parsed.get("wireless", {})
                    guest_iface = None
                    for sec_name, body in wireless.items():
                        if isinstance(body, dict) and sec_name.startswith("guest_") and body.get("type") == "wifi-iface":
                            if body.get("network") == f"vlan_{vid}":
                                guest_iface = {k: v for k, v in body.items() if k != "type"}
                                guest_iface["section"] = sec_name
                                break
                    if guest_iface:
                        for d in devices_out:
                            if d["device_id"] == dev_id:
                                d["wifi_iface"] = guest_iface
                                break

                    # Get firewall config
                    out, _, _ = owctl._exec_capture(c, "uci show firewall 2>/dev/null", timeout=10)
                    fw = owctl.parse_firewall(out)
                    zone_present = any(z.get("name") == zone_name for z in fw.get("zones", []))
                    rules = [r for r in fw.get("rules", []) if r.get("src") == "lan" and r.get("dest") == zone_name]
                    for d in devices_out:
                        if d["device_id"] == dev_id:
                            d["firewall_zone_present"] = zone_present
                            d["firewall_rules"] = rules
                            break
                finally:
                    c.close()
            except Exception:
                pass

    return {"spec": spec, "devices": devices_out}


def remove_guest_network(drop_vlan: bool = False) -> tuple:
    """
    Remove guest network: delete guest wifi iface sections, firewall zone + generated
    lan->guest rule, and guest_devices rows. Leaves the VLAN unless drop_vlan=True.

    Returns: (ok_count, fail_count, results_list)
    """
    spec_row = owctl.q("SELECT * FROM guest_network LIMIT 1")
    if not spec_row:
        return 0, 0, [{"scope": "spec", "step": "validate", "ok": False, "error": "no guest network configured"}]
    spec = dict(spec_row[0])
    vid = spec["vlan_id"]
    zone_name = "guest"
    rule_name = f"lan_to_guest_{vid}"

    # Get devices that have guest_devices rows
    dev_rows = owctl.q("SELECT DISTINCT device_id FROM guest_devices")
    dev_ids = [r["device_id"] for r in dev_rows]

    results = []
    ok_count = 0
    fail_count = 0

    for dev_id in dev_ids:
        try:
            dev = _fetch_device(dev_id)
            if dev["access"] != "ssh":
                results.append({"scope": "device", "device": dev["name"], "step": "remove",
                                "ok": False, "error": "luci-only device skipped"})
                fail_count += 1
                continue

            c = owctl._ssh_connect(dev)
            try:
                # 1. Delete guest wifi iface sections (match by network=vlan_<vid>)
                out, _, _ = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=10)
                parsed = owctl.parse_uci_show(out)
                wireless = parsed.get("wireless", {})
                for sec_name, body in wireless.items():
                    if (isinstance(body, dict) and sec_name.startswith("guest_")
                            and body.get("type") == "wifi-iface"
                            and body.get("network") == f"vlan_{vid}"
                            and re.fullmatch(r"[A-Za-z0-9_-]+", sec_name)):
                        owctl._exec_capture(c, f"uci delete wireless.{sec_name}", timeout=10)

                # 2. Delete firewall zone and lan->guest rule
                # Check if zone exists
                out, _, _ = owctl._exec_capture(c, "uci show firewall 2>/dev/null", timeout=10)
                parsed = owctl.parse_uci_show(out)
                firewall = parsed.get("firewall", {})
                zone_exists = any(z.get("name") == zone_name for z in firewall.values()
                                  if isinstance(z, dict) and z.get("type") == "zone")
                rule_exists = any(r.get("name") == rule_name for r in firewall.values()
                                  if isinstance(r, dict) and r.get("type") == "rule")

                cmds = []
                if zone_exists:
                    cmds.append(f"uci delete firewall.{zone_name}")
                if rule_exists:
                    slug = owctl._uci_slug(rule_name)
                    cmds.append(f"uci delete firewall.{slug}")

                if cmds:
                    cmd = "\n".join(cmds) + "\n"
                    cmd = owctl._fw_commit(cmd, apply=True)
                    owctl._exec_capture(c, cmd, timeout=30)
            finally:
                c.close()

            # 3. Delete guest_devices rows for this device
            owctl.execute("DELETE FROM guest_devices WHERE device_id=?", (dev_id,))

            results.append({"scope": "device", "device": dev["name"], "step": "remove",
                            "ok": True, "error": None})
            ok_count += 1

        except Exception as e:
            results.append({"scope": "device", "device": dev_id, "step": "remove",
                            "ok": False, "error": str(e)})
            fail_count += 1

    # 4. Delete guest_network spec
    owctl.execute("DELETE FROM guest_network")

    # 5. Optionally drop VLAN from all devices (and vlans table)
    if drop_vlan:
        # Get all devices carrying this VLAN
        members = owctl.vlan_members(vid)
        for m in members:
            try:
                dev = _fetch_device(m["device_id"])
                if dev["access"] == "ssh":
                    owctl.do_vlan_delete(dev, vid, apply=True)
                owctl.delete_vlan_membership(vid, m["device_id"])
            except Exception as e:
                results.append({"scope": "device", "device": m["name"], "step": "vlan_delete",
                                "ok": False, "error": str(e)})
                fail_count += 1
                ok_count -= 1  # compensate if we counted above
        owctl.execute("DELETE FROM vlans WHERE vlan_id=?", (str(vid),))

    return ok_count, fail_count, results