"""owctl.firmware — firmware parity + attended-sysupgrade orchestration."""
import owctl  # shared namespace (patched names)

import json
import re
import urllib.request
import urllib.error
from fastapi import HTTPException


def parse_os_release(os_release_text: str, board_text: str) -> dict:
    release = None
    m = re.search(r"VERSION='([^']+)'", os_release_text)
    if not m:
        m = re.search(r'VERSION="([^"]+)"', os_release_text)
    if m:
        release = m.group(1)
    if release is None:
        m = re.search(r"^VERSION=(.+)", os_release_text, re.MULTILINE)
        if m:
            release = m.group(1).strip()
    target = None
    if board_text:
        target = board_text.strip()
    return {"release": release, "target": target}


def _http_json(url: str) -> dict:
    req = urllib.request.Request(url, method="GET")
    with owctl.safe_urlopen(req, timeout=30) as resp:
        data = resp.read()
    return json.loads(data.decode("utf-8"))


def fetch_latest_release() -> str | None:
    try:
        data = owctl._http_json("https://downloads.openwrt.org/latest.json")
        return str(data.get("latest"))
    except Exception:
        return None


def read_firmware(dev: dict) -> dict:
    """SSH to device and read firmware info.

    Runs: cat /etc/os-release 2>/dev/null; echo ##board##; cat /tmp/sysinfo/board_name 2>/dev/null
    Splits on ##board## sentinel.

    Returns dict with: device, release, target (or error dict on failure, never raises).
    """
    try:
        cmd = "cat /etc/os-release 2>/dev/null; echo '##board##'; cat /tmp/sysinfo/board_name 2>/dev/null"
        stdout, stderr, exit_status = owctl._exec_capture(owctl._ssh_connect(dev), cmd, timeout=30)
        if exit_status != 0 and "No such file" not in stderr and "not found" not in stderr.lower():
            # Some error, but we still try to parse what we got
            pass
        # Split on the sentinel
        parts = stdout.split("##board##", 1)
        os_release_text = parts[0].strip() if parts else ""
        board_text = parts[1].strip() if len(parts) > 1 else ""
        parsed = parse_os_release(os_release_text, board_text)
        return {
            "device": dev["id"],
            "release": parsed["release"],
            "target": parsed["target"],
        }
    except Exception as e:
        return {
            "device": dev.get("id", "?"),
            "release": None,
            "target": None,
            "error": str(e),
        }


def asu_support(target: str, current: str, packages: list) -> dict:
    if not re.fullmatch(r"^[A-Za-z0-9_./-]{1,64}$", target):
        raise HTTPException(400, f"invalid target: {target}")
    if not re.fullmatch(r"^[0-9.]{1,16}$", current):
        raise HTTPException(400, f"invalid current: {current}")
    for pkg in packages:
        if not re.fullmatch(r"^[A-Za-z0-9_.+-]{1,64}$", pkg):
            raise HTTPException(400, f"invalid package: {pkg}")
    pkg_str = ",".join(packages)
    url = f"https://sysupgrade.attended-systemu.de/profile?base={target}&target={target}&packages={pkg_str}"
    try:
        data = owctl._http_json(url)
        status = data.get("status", "")
        supported = status == "supported"
        image = data.get("image")
        if image and not image.startswith("http"):
            image = None
        return {"supported": supported, "image": image}
    except HTTPException:
        raise
    except Exception:
        return {"supported": False, "image": None}


def do_firmware_upgrade(dev: dict, image_url: str, apply: bool = True) -> dict:
    if not image_url.startswith("https://"):
        raise HTTPException(400, f"image_url must start with https://, got: {image_url}")
    if not re.fullmatch(r"^https://[A-Za-z0-9./?=_%-]{1,300}$", image_url):
        raise HTTPException(400, f"image_url does not match pattern: {image_url}")
    # Must be from the attended sysupgrade service
    if not image_url.startswith("https://sysupgrade.attended-systemu.de/"):
        raise HTTPException(400, f"image_url must be from sysupgrade.attended-systemu.de: {image_url}")
    script_parts = []
    script_parts.append("mkdir -p /tmp")
    script_parts.append(f"wget -q -O /tmp/owctl-sysupgrade.bin '{image_url}'")
    script_parts.append("if [ -f /tmp/owctl-sysupgrade.bin ]; then")
    if apply:
        script_parts.append("    sysupgrade -n /tmp/owctl-sysupgrade.bin")
    script_parts.append("fi")
    script = "\n".join(script_parts)
    try:
        # NOTE(audit): the old call passed timeout=600 with none of the
        # required audit fields — a TypeError that made this endpoint always
        # report ok:False. _run_ssh now takes an explicit timeout again.
        owctl._run_ssh(dev, script, "firmware",
                       f"sysupgrade stage url={image_url[:120]}",
                       "sysupgrade stage", timeout=600)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    owctl.set_pending(dev, "firmware", apply)
    return {"ok": True, "error": None}
