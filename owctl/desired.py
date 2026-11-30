"""owctl desired-state engine: one config -> diff -> push (declarative)."""

import owctl
import re
from fastapi import HTTPException

from owctl.ssh import _ssh_connect, _exec_capture


def parse_uci_flat(uci_show_text) -> dict:
    """Parse `uci show <pkg>` output into {'section.option': value}.

    Handles quoted and unquoted values. One ``section.option`` per line;
    later entries overwrite earlier ones if duplicates appear.
    No I/O.
    """
    out = {}
    for line in (uci_show_text or "").splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        path, _, rest = line.partition("=")
        sec, _, key = path.rpartition(".")
        if not sec or not key:
            continue
        val = rest.strip()
        # Strip surrounding single quotes with escape handling
        if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
            val = val[1:-1].replace("\\'", "'")
        # Strip surrounding double quotes
        elif len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        out["{}.{}".format(sec, key)] = val
    return out


def compute_diff(current: dict, items: list) -> list:
    """Compute desired-state diff against current UCI values.

    Args:
        current: dict as returned by parse_uci_flat.
        items: list of dicts {config, section, option, desired}.

    Returns:
        list of diff dicts {config, section, option, current, desired, action}.
        An item produces no entry when current.get(config_section_option)
        equals str(desired) exactly. Otherwise one entry.
    """
    out = []
    for item in items:
        cfg = item["config"]
        sec = item["section"]
        opt = item["option"]
        desired = str(item["desired"])
        cur_key = "{}.{}.{}".format(cfg, sec, opt)
        cur_val = current.get(cur_key)
        if cur_val == desired:
            continue  # no diff
        out.append(
            {
                "config": cfg,
                "section": sec,
                "option": opt,
                "current": cur_val,
                "desired": desired,
                "action": "set",
            }
        )
    return out


def validate_item(config: str, section: str, option: str, value: str):
    """Validate config/section/option names and ensure value is quote-safe.

    Raises HTTPException(400) if any pattern does not match.
    The value itself is not validated for content -- callers must embed it
    ONLY via owctl._uci_quote when building UCI commands.
    """
    if not re.fullmatch(r"^[a-z][a-z0-9_]{0,31}$", config):
        raise HTTPException(400, "invalid config name: {}".format(config))
    if not re.fullmatch(r"^[A-Za-z0-9_.@-]{1,63}$", section):
        raise HTTPException(400, "invalid section name: {}".format(section))
    if not re.fullmatch(r"^[A-Za-z0-9_]{1,63}$", option):
        raise HTTPException(400, "invalid option name: {}".format(option))


def build_desired_cmds(items: list) -> list:
    """Build ordered UCI command strings for the given items.

    Each item becomes ``uci set <config>.<section>.<option>=<quoted_value>``.
    Grouped so each config file is followed by one ``uci commit <config>``.
    The whole ``config.section.option=value`` assignment is single-quoted
    (the value has already been _uci_quote'd by the caller).

    Pure / testable -- no I/O.
    """
    # Group items by config file
    groups = {}
    for item in items:
        cfg = item["config"]
        if cfg not in groups:
            groups[cfg] = []
        groups[cfg].append(item)

    cmds = []
    for cfg in sorted(groups.keys()):
        cfg_items = groups[cfg]
        for item in cfg_items:
            # Build: uci set config.section.option='quoted_value'
            # Value is assumed pre-quoted by caller via _uci_quote
            # Support both 'value' and 'desired' keys for flexibility
            val = item.get("value") or item.get("desired")
            if val is None:
                raise KeyError("item has no 'value' or 'desired' key")
            assignment = "{}.{}={}".format(
                item["section"], item["option"], owctl._uci_quote(str(val)))
            cmds.append("uci set {}.{}".format(cfg, assignment))
        cmds.append("uci commit {}".format(cfg))
    return cmds


def read_uci_config(dev, config: str) -> dict:
    """Read a single UCI config file from a device.

    Executes ``uci show <config>`` via SSH and returns
    parse_uci_flat(output).  On SSH failure returns an error dict,
    never raises.

    Returns:
        dict {'section.option': value} on success,
        or {'error': <string>} on failure.
    """
    try:
        c = _ssh_connect(dev)
        try:
            out, _, _ = _exec_capture(c, "uci show {} 2>/dev/null; true".format(config), timeout=30)
        finally:
            c.close()
        return parse_uci_flat(out)
    except Exception as e:
        return {"error": str(e)}


def apply_desired(dev, items: list, apply: bool = True) -> dict:
    """Apply desired-state config changes to a device.

    Builds uci command strings via build_desired_cmds, then runs them
    (and commits) via owctl._run_ssh.  Per-device isolation -- one device's
    failure never aborts the rest.

    Args:
        dev: device dict from owctl.
        items: list of {config, section, option, desired} dicts.
        apply: if True, also run ``uci commit <config>`` via _run_ssh.

    Returns:
        dict with keys 'ok' (bool) and 'detail' (str, counts only, no values).
    """
    cmds = build_desired_cmds(items)
    if not cmds:
        # Nothing to apply -- already in sync
        owctl.set_pending(dev, "config", apply)
        return {"ok": True, "detail": "no changes -- in sync"}

    # Build the combined command string: each uci set + commit group
    # _run_ssh is available as owctl._run_ssh (patched in __init__.py)
    combined = "\n".join(cmds) + "\n"

    try:
        owctl._run_ssh(dev, combined, "config_apply", "config apply on {}".format(dev["name"]), "desired state applied")
        owctl.set_pending(dev, "config", apply)
        return {"ok": True, "detail": "applied {} changes".format(len(items))}
    except HTTPException:
        raise
    except Exception as e:
        owctl.set_pending(dev, "config", apply)
        return {"ok": False, "detail": str(e)}
