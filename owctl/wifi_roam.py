"""owctl.wifi_roam — 802.11k/v/r roaming + station map for fleet-wide visibility."""
import owctl  # shared namespace (patched names)

import json
import os
import re
from fastapi import HTTPException, Request


def parse_roam_config(uci_wireless_text):
    """Parse `uci show wireless` output for roaming config.

    For each wifi-iface in mode=ap, returns a list of dicts keyed:
    {section, ssid, ieee80211r, ieee80211v, ieee80211k, bss_transition,
     ft_psk_generate_local, nas_id, mobility_domain}

    Handles quoted and unquoted values. One key per line. No I/O.
    """
    results = []
    if not uci_wireless_text:
        return results

    lines = uci_wireless_text.splitlines()

    # First pass: collect sections and their raw key-value pairs
    sections = {}  # name -> {type: section_type, opts: {...}}
    current_section = None

    for line in lines:
        line = line.strip()
        if not line:
            continue

        # Match: wireless.name=type
        m = re.match(r"^wireless\.([A-Za-z0-9_-]+)=wifi-iface$", line)
        if m:
            current_section = m.group(1)
            sections[current_section] = {"type": "wifi-iface", "opts": {}}
            continue

        # Match: wireless.name.key='value' or wireless.name.key=value
        m = re.match(r"^wireless\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)='?(.*?)'?$", line)
        if m and current_section is not None:
            name, key, val = m.group(1), m.group(2), m.group(3)
            if name == current_section:
                sections[current_section]["opts"][key] = val

    # Second pass: build result for AP-mode ifaces
    for name, data in sections.items():
        if data.get("type") != "wifi-iface":
            continue

        opts = data.get("opts", {})
        mode = opts.get("mode", "")

        # Only AP mode
        if mode != "ap":
            continue

        ssid = opts.get("ssid", "")

        # Helper to check if a roaming option is enabled
        def is_enabled(key):
            v = opts.get(key, "")
            return str(v).lower() in ("1", "true", "on", "yes")

        results.append({
            "section": name,
            "ssid": ssid,
            "ieee80211r": is_enabled("ieee80211r"),
            "ieee80211v": is_enabled("ieee80211v"),
            "ieee80211k": is_enabled("ieee80211k"),
            "bss_transition": is_enabled("bss_transition"),
            "ft_psk_generate_local": is_enabled("ft_psk_generate_local"),
            "nas_id": opts.get("nas_id") if opts.get("nas_id") else None,
            "mobility_domain": opts.get("mobility_domain_id") if opts.get("mobility_domain_id") else None,
        })

    return results


def build_roam_cmds(section, enable=True, mobility_domain="owctl"):
    """Build UCI commands for 802.11k/v/r roaming config.

    Returns a list of uci command strings.
    For wireless.SEC: sets ieee80211r=1, ieee80211v=1, ieee80211k=1,
    bss_transition=1, ft_psk_generate_local=1, ft_over_ds=0, nas_id,
    mobility_domain_id when enable.
    When disable, sets ieee80211r/ieee80211v/ieee80211k/bss_transition to 0.

    Section name must match [A-Za-z0-9_-]+ or raise HTTPException(400).
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]+", section):
        raise HTTPException(400, f"invalid section name {section!r}")

    # Validate mobility_domain length
    if len(mobility_domain) > 8:
        raise HTTPException(400, "mobility_domain must be at most 8 characters")

    lines = []
    base = f"wireless.{section}"

    if enable:
        lines.append(f"uci set {base}.ieee80211r=1")
        lines.append(f"uci set {base}.ieee80211v=1")
        lines.append(f"uci set {base}.ieee80211k=1")
        lines.append(f"uci set {base}.bss_transition=1")
        lines.append(f"uci set {base}.ft_psk_generate_local=1")
        lines.append(f"uci set {base}.ft_over_ds=0")
        lines.append(f"uci set {base}.mobility_domain_id={owctl._uci_quote(mobility_domain)}")
        # nas_id is optional (None means don't set)
        # Note: mobility_domain_id is the UCI option name for mobility domain
    else:
        lines.append(f"uci set {base}.ieee80211r=0")
        lines.append(f"uci set {base}.ieee80211v=0")
        lines.append(f"uci set {base}.ieee80211k=0")
        lines.append(f"uci set {base}.bss_transition=0")

    return lines + ["uci commit wireless", "wifi reload"]


def read_roam_config(dev):
    """SSH reader: runs `uci show wireless` via _ssh_connect+_exec_capture,
    then parses config.

    Raises HTTPException(400) when dev['access']!='ssh'.
    On SSH failure returns a dict with an 'error' key — readers return error dict,
    never crash the batch.
    """
    if dev.get("access") != "ssh":
        raise HTTPException(400, "read_roam_config requires SSH access on this device")

    try:
        c = owctl._ssh_connect(dev)
        try:
            out, _err, _status = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=10)
        finally:
            c.close()
        return parse_roam_config(out)
    except Exception as e:
        return {"error": str(e)}


def parse_station_dump(json_text):
    """Parse `ubus call hostapd.iface.get_clients` JSON output.

    From the 'clients' dict keyed by MAC, keep mac, signal(dbm), mode,
    tx bitrate string when present, authorized(bool), authenticated(bool).
    Malformed JSON -> [].
    """
    if not json_text:
        return []

    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, TypeError):
        return []

    clients = data.get("clients", {})
    if not isinstance(clients, dict):
        return []

    results = []
    for mac, info in clients.items():
        if not isinstance(info, dict):
            continue
        entry = {
            "mac": mac,
            "signal": info.get("signal"),
            "mode": info.get("mode"),
            "tx_bitrate": info.get("tx_bitrate") if "tx_bitrate" in info else None,
            "authorized": bool(info.get("authorized")),
            "authenticated": bool(info.get("authenticated")),
        }
        results.append(entry)

    return results


def read_station_map(dev):
    """SSH reader: returns dict with 'device' and 'radios' (list of
    {iface, ubus, clients}).

    For each AP-mode iface, finds ubus name (option 'wifiiface' or section name),
    runs `ubus call hostapd.NAME get_clients 2>/dev/null`.
    SSH failure -> dict with 'device' and 'error'.
    """
    if dev.get("access") != "ssh":
        return {"device": dev.get("name", "unknown"), "error": "luci-only device skipped"}

    try:
        # Get wireless config
        c = owctl._ssh_connect(dev)
        try:
            out, _err, _status = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=10)
        finally:
            c.close()

        # Parse to find AP-mode ifaces
        ifaces = owctl._parse_wifi_ifaces(out)
        ap_ifaces = [i for i in ifaces if i.get("mode") == "ap"]

        radios = []
        for iface in ap_ifaces:
            section = iface.get("name", "")

            # Find the ubus iface name - look for custom 'wifiiface' option
            # For now, we need to get it from the raw uci output
            ubus_name = section  # default to section name

            # Check for wifiiface option in raw output
            for line in out.splitlines():
                m = re.match(rf"^wireless\.{re.escape(section)}\.wifiiface='?(.*?)'$", line)
                if m:
                    ubus_name = m.group(1)
                    break

            clients = []
            try:
                c2 = owctl._ssh_connect(dev)
                try:
                    client_out, _err2, _status2 = owctl._exec_capture(
                        c2, f"ubus call hostapd.{ubus_name} get_clients 2>/dev/null", timeout=10
                    )
                    if client_out and _status2 == 0:
                        clients = parse_station_dump(client_out)
                finally:
                    c2.close()
            except Exception:
                pass  # skip ifaces with no output/error

            radios.append({
                "iface": section,
                "ubus": ubus_name,
                "clients": clients,
            })

        return {"device": dev.get("name", "unknown"), "radios": radios}

    except Exception as e:
        return {"device": dev.get("name", "unknown"), "error": str(e)}


# Register endpoints
@owctl.app.get("/api/wifi/roam")
def wifi_roam_get():
    """GET /api/wifi/roam — per-device read_roam_config results.
    Non-ssh devices get an error entry.
    """
    devices = owctl.q("SELECT * FROM devices ORDER BY id")
    results = {}
    for dev in devices:
        if dev.get("access") != "ssh":
            results[dev["id"]] = {"device": dev["name"], "error": "luci-only device skipped"}
        else:
            try:
                parsed = read_roam_config(dev)
                if isinstance(parsed, dict) and parsed.get("error"):
                    entry = parsed
                else:
                    entry = {"ifaces": parsed}
            except Exception as e:
                entry = {"error": str(e)}
            entry.setdefault("device", dev["name"])
            entry["host"] = dev["host"]
            results[dev["id"]] = entry
    return {"devices": results}


@owctl.app.post("/api/wifi/roam")
async def wifi_roam_apply(request: Request):
    """POST /api/wifi/roam — apply roaming config to AP-mode ifaces.

    Body: optional ssid, optional radios, enable (bool default true), mobility_domain (str max 8 chars).
    Loops ALL ssh devices, per-device try/except isolation.
    Applies build_roam_cmds then _run_ssh joined with 'uci commit wireless' and 'wifi reload'.
    Persists one row in table network_roam (the active spec) and per-device rows in roam_devices.
    Returns: ok_count, fail_count, results list of per-device dicts.
    """
    try:
        d = await request.json()
    except Exception:
        d = {}

    ssid = d.get("ssid")
    enable = d.get("enable", True)
    mobility_domain = d.get("mobility_domain", "owctl")
    if len(mobility_domain) > 8:
        mobility_domain = mobility_domain[:8]

    devices = owctl.q("SELECT * FROM devices WHERE access='ssh' ORDER BY id")
    results = []
    ok_count = 0
    fail_count = 0

    # Insert/Update the active roam config (network_roam table)
    roam_id = owctl.execute(
        "INSERT INTO network_roam(id, ssid, enable, mobility_domain, applied_at) VALUES(1,?,?,?,?) "
        "ON CONFLICT(id) DO UPDATE SET ssid=excluded.ssid, enable=excluded.enable, "
        "mobility_domain=excluded.mobility_domain, applied_at=excluded.applied_at",
        (ssid or "", 1 if enable else 0, mobility_domain, owctl.now())
    )

    for dev in devices:
        try:
            uci_out = None
            c = owctl._ssh_connect(dev)
            try:
                uci_out, _err, _status = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=10)
            finally:
                c.close()

            if not uci_out:
                raise RuntimeError("failed to read wireless config")

            ifaces = owctl._parse_wifi_ifaces(uci_out)
            ap_ifaces = [i for i in ifaces if i.get("mode") == "ap"]

            # Filter by ssid if provided
            if ssid:
                ap_ifaces = [i for i in ap_ifaces if i.get("ssid") == ssid]

            if not ap_ifaces:
                fail_count += 1
                results.append({"device": dev["name"], "ok": False, "error": "no matching AP interfaces"})
                continue

            applied_ifaces = []
            for iface in ap_ifaces:
                section = iface.get("name")
                if not section:
                    continue

                cmds = build_roam_cmds(section, enable=enable, mobility_domain=mobility_domain)
                script = "\n".join(cmds) + "\n"

                try:
                    owctl._run_ssh(dev, script, "wifi_roam_apply",
                                   f"section={section} enable={enable}", "wifi roam apply")
                    applied_ifaces.append(section)
                    owctl.execute(
                        "INSERT INTO roam_devices(device_id, section, applied_at) VALUES(?,?,?) "
                        "ON CONFLICT(device_id, section) DO UPDATE SET applied_at=excluded.applied_at",
                        (dev["id"], section, owctl.now())
                    )
                except Exception as e:
                    # Log but continue
                    pass

            if applied_ifaces:
                owctl.set_pending(dev, "wireless", True)
                ok_count += 1
                results.append({"device": dev["name"], "ok": True, "ifaces": applied_ifaces})
            else:
                fail_count += 1
                results.append({"device": dev["name"], "ok": False, "error": "no interfaces applied"})

        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})

    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}


@owctl.app.post("/api/wifi/roam/delete")
async def wifi_roam_delete(request: Request):
    """POST /api/wifi/roam/delete — remove 7 roam options via uci del_option.

    Body: optional ssid.
    Removes the 7 roam options from matching ifaces, commit + wifi reload.
    Deletes matching roam_devices rows.
    Returns same shape as wifi_roam_apply.
    """
    try:
        d = await request.json()
    except Exception:
        d = {}

    ssid = d.get("ssid")

    devices = owctl.q("SELECT * FROM devices WHERE access='ssh' ORDER BY id")
    results = []
    ok_count = 0
    fail_count = 0

    for dev in devices:
        try:
            c = owctl._ssh_connect(dev)
            try:
                out, _err, _status = owctl._exec_capture(c, "uci show wireless 2>/dev/null", timeout=10)
            finally:
                c.close()

            if not out:
                raise RuntimeError("failed to read wireless config")

            ifaces = owctl._parse_wifi_ifaces(out)
            ap_ifaces = [i for i in ifaces if i.get("mode") == "ap"]

            if ssid:
                ap_ifaces = [i for i in ap_ifaces if i.get("ssid") == ssid]

            if not ap_ifaces:
                fail_count += 1
                results.append({"device": dev["name"], "ok": False, "error": "no matching AP interfaces"})
                continue

            deleted_count = 0
            for iface in ap_ifaces:
                section = iface.get("name")
                if not section:
                    continue

                # Delete the 7 roaming options
                for opt in ("ieee80211r", "ieee80211v", "ieee80211k", "bss_transition",
                            "ft_psk_generate_local", "ft_over_ds", "mobility_domain_id"):
                    try:
                        cmd = f"uci del_option wireless.{section}.{opt} 2>/dev/null || true\n"
                        owctl._run_ssh(dev, cmd, "wifi_roam_delete",
                                       f"option={opt} section={section}", "wifi roam delete")
                    except Exception:
                        pass

                deleted_count += 1
                # Remove from roam_devices table
                owctl.execute("DELETE FROM roam_devices WHERE device_id=? AND section=?", (dev["id"], section))

            if deleted_count > 0:
                # Commit and reload
                commit_cmd = "uci commit wireless\nwifi reload\n"
                try:
                    owctl._run_ssh(dev, commit_cmd, "wifi_roam_commit",
                                   f"deleted={deleted_count}", "wifi roam commit")
                except Exception:
                    pass

                ok_count += 1
                results.append({"device": dev["name"], "ok": True, "deleted": deleted_count})
            else:
                fail_count += 1
                results.append({"device": dev["name"], "ok": False, "error": "nothing deleted"})

        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})

    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}


@owctl.app.get("/api/wifi/stations")
def wifi_stations():
    """GET /api/wifi/stations — aggregate read_station_map over ssh devices.

    Returns dict with 'devices' (per-device radios or error) and 'clients'
    (flat list: mac, device, iface, signal, mode).
    """
    devices = owctl.q("SELECT * FROM devices WHERE access='ssh' ORDER BY id")
    device_results = []
    all_clients = []

    for dev in devices:
        try:
            st = read_station_map(dev)
        except Exception as e:
            st = {"device": dev.get("name", "unknown"), "error": str(e)}
        device_results.append({
            "device": dev["name"],
            "radios": st.get("radios", []),
            "error": st.get("error"),
        })

        # Flatten clients
        for radio in st.get("radios", []):
            for client in radio.get("clients", []):
                all_clients.append({
                    "mac": client.get("mac"),
                    "device": dev["name"],
                    "iface": radio.get("iface"),
                    "signal": client.get("signal"),
                    "mode": client.get("mode"),
                })

    return {"devices": device_results, "clients": all_clients}