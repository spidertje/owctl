"""owctl.sensors — per-client bandwidth, central log store, device temperature."""

import json
import re
import os
from datetime import timezone, datetime, timedelta
from fastapi import Request, Query

import owctl


def parse_nlbwmon(json_text):
    """Parse nlbwmon JSON array output into list of dicts.

    Each dict has keys: key (name-or-ip-or-mac string),
    bytes_total (int), packets (int or None).
    When duplicate keys appear, bytes_total is summed.
    Malformed or non-list JSON -> empty list, never raise.
    """
    try:
        data = json.loads(json_text)
    except (json.JSONDecodeError, TypeError):
        return []

    if not isinstance(data, list):
        return []

    accumulated = {}
    for record in data:
        if not isinstance(record, dict):
            continue
        key = record.get("name") or record.get("ipaddr") or record.get("macaddr") or None
        if key is None:
            continue
        key = str(key)
        bytes_total = record.get("bytes_total", 0)
        packets = record.get("packets_total")
        try:
            bytes_total = int(bytes_total)
        except (TypeError, ValueError):
            bytes_total = 0
        if packets is not None:
            try:
                packets = int(packets)
            except (TypeError, ValueError):
                packets = None

        if key in accumulated:
            accumulated[key]["bytes_total"] += bytes_total
            # Use the last non-None packets value
            if packets is not None:
                accumulated[key]["packets"] = packets
        else:
            accumulated[key] = {"bytes_total": bytes_total, "packets": packets}

    return [{"key": k, "bytes_total": v["bytes_total"], "packets": v["packets"]} for k, v in accumulated.items()]


def parse_logread(text, limit):
    """Parse logread output into list of dicts {ts, msg}.

    Cap to the LAST `limit` entries. `limit` clamped to 1..500.
    Each line: first whitespace token is ts, remainder is msg.
    """
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 500
    limit = max(1, min(limit, 500))

    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        ts = parts[0] if parts else None
        msg = parts[1] if len(parts) > 1 else ""
        entries.append({"ts": ts, "msg": msg})

    return entries[-limit:] if limit >= 0 else entries


def _validate_limit(limit):
    """Validate and clamp limit to 1..500, return int."""
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = 500
    return max(1, min(limit, 500))


def _uci_quote_shell(s):
    """UCI-safe quoting for shell grep -F argument."""
    doubled = s.replace("'", "''")
    return "'" + doubled + "'"


def read_bandwidth(dev, install=True):
    """SSH: discover per-client bandwidth via nlbwmon.

    Returns dict with keys:
    - device: device name
    - installed: bool
    - clients: list of parsed nlbwmon records
    """
    device_name = dev.get("name", "unknown")
    try:
        c = owctl._ssh_connect(dev)
        try:
            out, _, status = owctl._exec_capture(
                c, "opkg list-installed nlbwmon 2>/dev/null", timeout=30
            )
            installed = status == 0 and "nlbwmon" in out

            if not installed and install:
                owctl.execute("opkg update 2>/dev/null || true")
                owctl.execute("opkg install -y nlbwmon 2>/dev/null || true")
                out2, _, status2 = owctl._exec_capture(
                    c, "opkg list-installed nlbwmon 2>/dev/null", timeout=30
                )
                installed = status2 == 0 and "nlbwmon" in out2

            out, _, status = owctl._exec_capture(
                c, "nlbwmon -e -j 2>/dev/null; true", timeout=30
            )
            import json as _json
            try:
                records = _json.loads(out) if out.strip() else []
                if not isinstance(records, list):
                    records = []
            except (json.JSONDecodeError, ValueError):
                records = []

            clients = parse_nlbwmon(out) if isinstance(out, str) else []

            return {
                "device": device_name,
                "installed": installed,
                "clients": clients,
            }
        finally:
            c.close()
    except Exception as e:
        return {
            "device": device_name,
            "installed": False,
            "clients": [],
            "error": str(e),
        }


def read_logs(dev, search, limit):
    """SSH: read device logs via logread with optional grep.

    Returns dict with keys:
    - device: device name
    - entries: parse_logread output
    - truncated: True when raw line count exceeded limit
    """
    device_name = dev.get("name", "unknown")
    valid_limit = _validate_limit(limit)

    try:
        c = owctl._ssh_connect(dev)
        try:
            full_out, _, full_status = owctl._exec_capture(
                c, "logread 2>/dev/null", timeout=30
            )
            raw_line_count = len([l for l in full_out.splitlines() if l.strip()])

            if search:
                search_quoted = _uci_quote_shell(search)
                cmd = f"logread 2>/dev/null | grep -F -- {search_quoted} | tail -n {valid_limit}"
            else:
                cmd = f"logread 2>/dev/null | tail -n {valid_limit}"

            out, _, status = owctl._exec_capture(c, cmd, timeout=30)

            entries = parse_logread(out, valid_limit)
            truncated = raw_line_count > valid_limit

            return {
                "device": device_name,
                "entries": entries,
                "truncated": truncated,
            }
        finally:
            c.close()
    except Exception as e:
        return {
            "device": device_name,
            "entries": [],
            "truncated": False,
            "error": str(e),
        }


def read_temp(dev):
    """Read device temperature via sysfs.

    Returns dict with keys:
    - device: device name
    - temp_c: float rounded to 1 decimal, or None when missing/garbage
    """
    device_name = dev.get("name", "unknown")
    try:
        c = owctl._ssh_connect(dev)
        try:
            out, _, status = owctl._exec_capture(
                c, "cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null; true", timeout=30
            )
            val = out.strip()
            if val and val.isdigit():
                temp_c = round(int(val) / 1000, 1)
            else:
                temp_c = None
            return {"device": device_name, "temp_c": temp_c}
        finally:
            c.close()
    except Exception:
        return {"device": device_name, "temp_c": None}


# ── FastAPI endpoints ──────────────────────────────────────────────────

@owctl.app.get("/api/sensors/bandwidth")
def sensors_bandwidth_get():
    """GET /api/sensors/bandwidth — fan-out owctl.read_bandwidth over SSH devices.
    Non-SSH devices return error entries.
    """
    devices = owctl.q("SELECT * FROM devices ORDER BY id")
    results, ok_count, fail_count = [], 0, 0
    for dev in devices:
        if dev.get("access") != "ssh":
            fail_count += 1
            results.append({
                "device": dev.get("name", "unknown"),
                "installed": False,
                "clients": [],
                "error": "luci-only device skipped",
            })
            continue
        try:
            entry = owctl.read_bandwidth(dev)
            if "error" in entry and entry.get("clients") == [] and not entry.get("installed", False):
                results.append(entry)
                fail_count += 1
            else:
                ok_count += 1
                results.append(entry)
        except Exception as e:
            fail_count += 1
            results.append({"device": dev.get("name", "unknown"), "error": str(e)})
    return {"ok_count": ok_count, "fail_count": fail_count, "results": results}


@owctl.app.post("/api/sensors/bandwidth/store")
async def sensors_bandwidth_store(request: Request):
    """POST /api/sensors/bandwidth/store — fan-out then persist each client row.

    Seeds bandwidth_samples rows with device_id and now(), prunes rows with ts
    older than 14 days. Response ok_count/fail_count/results plus stored count.
    """
    results, ok_count, fail_count = [], 0, 0
    stored = 0

    # Parse optional request body for device scoping (search/limit are NOT
    # store-side filters: the store fans out every client and the read-side
    # endpoints do their own filtering — old dead locals removed 2026-12-03)
    device_ids = None
    try:
        d = await request.json()
        device_ids = d.get("device_ids")
    except Exception:
        pass

    # Determine which devices to read from
    if device_ids:
        devices = []
        for did in device_ids:
            row = owctl.q("SELECT * FROM devices WHERE id=?", (did,))
            if row:
                devices.append(row[0])
    else:
        devices = owctl.q("SELECT * FROM devices WHERE access='ssh'")

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    for dev in devices:
        try:
            entry = owctl.read_bandwidth(dev)
            clients = entry.get("clients", [])
            dev_id = dev.get("id")

            for client in clients:
                key = client.get("key")
                bytes_total = client.get("bytes_total", 0)
                packets = client.get("packets")
                owctl.execute(
                    "INSERT INTO bandwidth_samples(device_id, ts, key, bytes_total, packets) VALUES(?,?,?,?,?)",
                    (dev_id, now_str, key, bytes_total, packets),
                )
                stored += 1

            ok_count += 1
            results.append({
                "device": dev.get("name", "unknown"),
                "ok": True,
                "clients_count": len(clients),
            })
        except Exception as e:
            fail_count += 1
            results.append({
                "device": dev.get("name", "unknown"),
                "ok": False,
                "error": str(e),
            })

    # Prune rows older than 14 days
    cut = (datetime.now(timezone.utc) - timedelta(days=14)).strftime("%Y-%m-%d %H:%M:%S")
    owctl.execute("DELETE FROM bandwidth_samples WHERE ts < ?", (cut,))

    return {"ok_count": ok_count, "fail_count": fail_count, "results": results, "stored": stored}


@owctl.app.get("/api/sensors/logs")
def sensors_logs_get(device_id: str = Query(None), search: str = Query(None), limit: int = Query(None)):
    """GET /api/sensors/logs — read logs.

    When device_id query param given: live-read via owctl.read_logs.
    Otherwise return DB device_logs rows (filtered, default last 200).
    """
    # If device_id is given, live-read via owctl.read_logs
    if device_id is not None:
        rows = owctl.q("SELECT * FROM devices WHERE id=?", (device_id,))
        if not rows:
            return {"device_logs": [], "device_id": device_id}
        dev = rows[0]
        limit_clamped = _validate_limit(limit) if limit is not None else 200
        entry = owctl.read_logs(dev, search, limit_clamped)
        return {
            "device": dev.get("name", "unknown"),
            "entries": entry.get("entries", []),
            "truncated": entry.get("truncated", False),
            "device_id": device_id,
        }
    else:
        # Return DB device_logs rows, default last 200
        limit_val = _validate_limit(limit) if limit is not None else 200
        rows = owctl.q(
            "SELECT * FROM device_logs ORDER BY id DESC LIMIT ?", (limit_val,)
        )
        rows.reverse()
        return {"device_logs": rows, "device_id": None}


@owctl.app.post("/api/sensors/logs/collect")
async def sensors_logs_collect(request: Request):
    """POST /api/sensors/logs/collect — fan-out owctl.read_logs, insert into
    device_logs capped at 500 rows per device, prune older than 30 days.

    Response ok_count/fail_count/results/stored.
    """
    results, ok_count, fail_count = [], 0, 0
    stored = 0

    try:
        d = await request.json()
        device_ids = d.get("device_ids")
        search = d.get("search")
        limit = d.get("limit")
    except Exception:
        device_ids = None
        search = None
        limit = None

    # Determine which devices to read from
    if device_ids:
        devices = []
        for did in device_ids:
            row = owctl.q("SELECT * FROM devices WHERE id=?", (did,))
            if row:
                devices.append(row[0])
    else:
        devices = owctl.q("SELECT * FROM devices WHERE access='ssh'")

    for dev in devices:
        try:
            entry = owctl.read_logs(dev, search, limit)
            entries = entry.get("entries", [])
            dev_id = dev.get("id")

            # Cap at 500 rows per device (keep newest)
            if len(entries) > 500:
                entries = entries[-500:]

            for entry in entries:
                msg = entry.get("msg", "")
                ts = entry.get("ts")
                owctl.execute(
                    "INSERT INTO device_logs(device_id, ts, msg) VALUES(?,?,?)",
                    (dev_id, ts, msg),
                )
                stored += 1

            ok_count += 1
            results.append({
                "device": dev.get("name", "unknown"),
                "ok": True,
                "entries_count": len(entries),
            })
        except Exception as e:
            fail_count += 1
            results.append({
                "device": dev.get("name", "unknown"),
                "ok": False,
                "error": str(e),
            })

    # Prune device_logs older than 30 days
    cut = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    owctl.execute("DELETE FROM device_logs WHERE ts < ?", (cut,))

    return {"ok_count": ok_count, "fail_count": fail_count, "results": results, "stored": stored}


@owctl.app.get("/api/sensors/temp")
def sensors_temp_get():
    """GET /api/sensors/temp — fan-out owctl.read_temp over SSH devices."""
    devices = owctl.q("SELECT * FROM devices WHERE access='ssh'")
    results = []
    for dev in devices:
        entry = owctl.read_temp(dev)
        results.append(entry)
    return {"results": results}
