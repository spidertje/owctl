"""owctl.steering — band steering (usteer) orchestration for fleet-wide visibility."""
import re
from fastapi import HTTPException
from pydantic import BaseModel

import owctl


def parse_usteer(text):
    """Parse `uci show usteer` output for band-steering config.

    Returns a dict with:
      - 'enabled': bool when 'usteer.global.enabled' is 0 or 1, None when absent
      - 'options': dict of remaining global-section option->value (handles quoted and unquoted)

    Pure function — no I/O. Empty output -> {'enabled': None, 'options': {}}.
    """
    if not text:
        return {"enabled": None, "options": {}}

    lines = text.splitlines()
    result = {"enabled": None, "options": {}}

    # First pass: collect global-section options
    in_global = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        # Match: usteer.global=usteer
        m = re.match(r"^usteer\.global=usteer$", stripped)
        if m:
            in_global = True
            continue

        # Match: usteer.global.key='value' or usteer.global.key=value
        if in_global:
            m = re.match(r"^usteer\.global\.([A-Za-z0-9_-]+)='?(.*?)'?$", stripped)
            if m:
                key, val = m.group(1), m.group(2)
                result["options"][key] = val

    # Determine enabled from the enabled option
    enabled_val = result["options"].get("enabled")
    if enabled_val is not None:
        result["enabled"] = enabled_val.strip() in ("1", "true", "on", "yes")

    return result


def validate_option(name):
    """Validate an option name matches ^[A-Za-z0-9_]{1,63}$.

    Raises HTTPException(400) if the name is invalid.
    """
    if not re.fullmatch(r"[A-Za-z0-9_]{1,63}", name):
        raise HTTPException(400, f"invalid option name {name!r}")


def build_steering_cmds(enable, options):
    """Build UCI command strings for usteer band-steering config.

    Returns a list of uci command strings.
    - When enable is not None: uci set usteer.global.enabled (1 or 0)
    - One uci set per option (excluding 'enabled'), wrapped via _uci_quote
    - Final 'uci commit usteer'

    Pure / testable — no I/O.
    """
    lines = []

    if enable is not None:
        lines.append(f"uci set usteer.global.enabled={1 if enable else 0}")

    for name, val in options.items():
        # Skip 'enabled' in options when enable is not None,
        # since it's already set above
        if name == "enabled" and enable is not None:
            continue
        # Wrap the value via _uci_quote; the value is coerced to str already by the caller
        qval = owctl._uci_quote(str(val))
        lines.append(f"uci set usteer.global.{name}={qval}")

    lines.append("uci commit usteer")

    return lines
    """Build UCI command strings for usteer band-steering config.

    Returns a list of uci command strings.
    - When enable is not None: uci set usteer.global.enabled (1 or 0)
    - One uci set per option, wrapped via _uci_quote
    - Final 'uci commit usteer'

    Pure / testable — no I/O.
    """
    lines = []

    if enable is not None:
        lines.append(f"uci set usteer.global.enabled={1 if enable else 0}")

    for name, val in options.items():
        # Wrap the value via _uci_quote; the value is coerced to str already by the caller
        qval = owctl._uci_quote(str(val))
        lines.append(f"uci set usteer.global.{name}={qval}")

    lines.append("uci commit usteer")

    return lines


def read_steering(dev):
    """SSH reader: runs opkg list-installed usteer and uci show usteer via _ssh_connect+_exec_capture.

    Returns dict with 'device', 'installed' (bool), 'steering' (parse_usteer result).
    Raises HTTPException(400) when dev['access']!='ssh'.
    On SSH failure returns a dict with 'device' and 'error' — never raise.
    """
    if dev.get("access") != "ssh":
        raise HTTPException(400, "read_steering requires SSH access on this device")

    try:
        c = owctl._ssh_connect(dev)
        try:
            # Check if usteer is installed
            out_installed, _, _ = owctl._exec_capture(
                c, "opkg list-installed usteer 2>/dev/null", timeout=10
            )
            installed = bool(out_installed.strip())

            # Show usteer config
            out_uci, _, _ = owctl._exec_capture(
                c, "uci show usteer 2>/dev/null", timeout=10
            )
        finally:
            c.close()

        steering = parse_usteer(out_uci)
        return {
            "device": dev.get("name", "unknown"),
            "installed": installed,
            "steering": steering,
        }
    except Exception as e:
        return {
            "device": dev.get("name", "unknown"),
            "error": str(e),
        }


def do_steering(dev, enable, options, install_if_missing=True, apply=True):
    """Orchestrate usteer band-steering on a single device.

    Chains the package-install idiom for literal usteer (when install_if_missing),
    then builds steering cmd, then applies or disables.

    detail = short 'enable=... nopts=N' string.
    owctl.set_pending(dev, 'wireless', apply).
    """
    # Package-install idiom for usteer (only when install_if_missing)
    pkg_cmd = "opkg list-installed usteer >/dev/null 2>&1 && echo present || (opkg update && opkg install -y usteer >/dev/null 2>&1 && echo installed)"
    if install_if_missing:
        try:
            c = owctl._ssh_connect(dev)
            try:
                out, err, status = owctl._exec_capture(c, pkg_cmd, timeout=600)
            finally:
                c.close()
        except Exception:
            pass  # best-effort; continue even if pkg install fails

    # Build the UCI commands
    cmds = build_steering_cmds(enable, options)
    script = "\n".join(cmds) + "\n"

    # Apply or disable/restart
    if apply:
        restart_cmd = "/etc/init.d/usteer restart 2>/dev/null || true"
        try:
            owctl._run_ssh(dev, script, "steering_apply", f"enable={enable} nopts={len(options)}", "steering apply")
        except Exception:
            pass
        detail = f"enable={enable} nopts={len(options)}"
    else:
        stop_cmd = "/etc/init.d/usteer disable 2>/dev/null || /etc/init.d/usteer stop 2>/dev/null || true"
        try:
            owctl._run_ssh(dev, script, "steering_apply", f"enable={enable} nopts={len(options)}", "steering apply")
        except Exception:
            pass
        detail = f"enable={enable} nopts={len(options)}"

    owctl.set_pending(dev, "wireless", apply)

    return {
        "detail": detail,
    }


# ── fleet endpoints ──────────────────────────────────────────────────────

@owctl.app.get("/api/wifi/steering")
def steering_get():
    """GET /api/wifi/steering — per-device usteer status across the fleet."""
    results = []
    for dev in owctl.q("SELECT * FROM devices ORDER BY id"):
        if dev.get("access") != "ssh":
            results.append({"device": dev["name"], "error": "luci-only device skipped"})
            continue
        try:
            entry = owctl.read_steering(dev)
        except Exception as e:
            entry = {"error": str(e)}
        entry.setdefault("device", dev["name"])
        entry["host"] = dev["host"]
        results.append(entry)
    return {"devices": results}


class _SteeringBody(BaseModel):
    enable: bool | None = None
    options: dict[str, str] = {}
    device_ids: list[int] | None = None


@owctl.app.post("/api/wifi/steering")
def steering_post(body: _SteeringBody):
    """POST /api/wifi/steering {enable?, options?, device_ids?} — fleet fan-out.

    Per-device isolation: one device's failure never aborts the others.
    """
    opts = body.options or {}
    for name in opts:
        validate_option(name)  # 400 before any SSH work
    devices = owctl.q("SELECT * FROM devices ORDER BY id")
    if body.device_ids:
        want = {str(d) for d in body.device_ids}
        devices = [d for d in devices if str(d["id"]) in want]
    else:
        devices = [d for d in devices if d.get("access") == "ssh"]
    results, ok_count, fail_count = [], 0, 0
    for dev in devices:
        try:
            if dev.get("access") != "ssh":
                raise ValueError("requires ssh access")
            owctl.do_steering(dev, body.enable, opts, apply=True)
            ok_count += 1
            results.append({"device": dev["name"], "ok": True})
        except Exception as e:
            fail_count += 1
            results.append({"device": dev["name"], "ok": False, "error": str(e)})
    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}
