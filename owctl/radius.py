"""owctl.radius — FreeRADIUS read-only telemetry (P1).

Reads the FreeRADIUS MariaDB tables (radpostauth, radacct) and turns them
into fleet findings: first-seen Wi-Fi identities, auth-failure storms, and
accounting from NAS IPs that are not in the owctl device registry.

Design contract (P1): owctl is NEVER on the authentication path. This module
only ever runs SELECTs against the radius database; provisioning identities,
clients, and VLAN reply attributes is a later phase. The credentials for the
radius DB live in the `radius_cfg` settings JSON, password encrypted at rest
with the device-credential machinery (enc.v1.).
"""

import json
import os
import re
from datetime import datetime

import pymysql
from fastapi import Request
from pymysql.cursors import DictCursor
from starlette.concurrency import run_in_threadpool

import owctl  # shared namespace (patched names)

RADIUS_CFG_KEY = "radius_cfg"
_ENC_PREFIX = "enc.v1."

# probe + telemetry tables of a stock FreeRADIUS 3.2 MariaDB schema
_FR_TABLES = ("radcheck", "radreply", "nas", "clients", "radpostauth", "radacct")

_DEFAULT_CFG = {
    "enabled": False,
    "host": "",
    "port": 3306,
    "user": "",
    "password": "",
    "database": "radius",
    "reject_threshold": 5,
    "reject_window_min": 15,
    "max_rows_per_poll": 500,
}

_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_MAC_CHARS_RE = re.compile(r"[-:.]")


# ── config (settings-JSON pattern; password encrypted at rest) ────────────

def radius_cfg() -> dict:
    """Decrypted config. Self-migrates a legacy plaintext password in place;
    a failed migration write must never break the read."""
    cfg = dict(_DEFAULT_CFG)
    raw = owctl.get_setting(RADIUS_CFG_KEY, "") or ""
    if raw:
        try:
            d = json.loads(raw)
            if isinstance(d, dict):
                for k in _DEFAULT_CFG:
                    if k in d:
                        cfg[k] = d[k]
                stored = cfg["password"]
                if isinstance(stored, str) and stored and not stored.startswith(_ENC_PREFIX):
                    try:
                        cfg["password"] = owctl._store_device_cred(stored)
                        d["password"] = cfg["password"]
                        owctl.set_setting(RADIUS_CFG_KEY, json.dumps(d))
                    except Exception:
                        cfg["password"] = stored
        except ValueError:
            pass
    cfg["password"] = owctl._stored_device_cred(cfg["password"])
    return cfg


def validate_radius_cfg(d: dict) -> dict:
    """Clean config or ValueError -> HTTP 400. The DB host must resolve to a
    private/LAN address (OWCTL_RADIUS_ALLOW_CLOUD=1 vetoes the pin) — the
    radius DB is a LAN resource; a typo must not point the fleet watcher at
    the internet."""
    if not isinstance(d, dict):
        raise ValueError("config must be a JSON object")
    out = dict(_DEFAULT_CFG)
    for k in _DEFAULT_CFG:
        if k in d:
            out[k] = d[k]
    host = str(out.get("host") or "").strip()
    if len(host) > 253 or any(c.isspace() for c in host):
        raise ValueError("invalid DB host")
    if host and (os.environ.get("OWCTL_RADIUS_ALLOW_CLOUD") or "0").strip() != "1":
        if not owctl.analyst._private_host(host):
            raise ValueError("DB host must resolve to a private/LAN address "
                             "(set OWCTL_RADIUS_ALLOW_CLOUD=1 to override)")
    out["host"] = host
    try:
        port = int(out["port"])
        if not 1 <= port <= 65535:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("port must be an int 1..65535")
    out["port"] = port
    for k in ("user", "database"):
        v = str(out.get(k) or "").strip()
        if not _NAME_RE.fullmatch(v):
            raise ValueError(f"{k} must match [A-Za-z0-9_]{{1,64}}")
        out[k] = v
    out["password"] = str(out.get("password") or "")[:256]
    try:
        out["reject_threshold"] = max(2, min(int(out["reject_threshold"]), 1000))
    except (TypeError, ValueError):
        out["reject_threshold"] = _DEFAULT_CFG["reject_threshold"]
    try:
        out["reject_window_min"] = max(1, min(int(out["reject_window_min"]), 1440))
    except (TypeError, ValueError):
        out["reject_window_min"] = _DEFAULT_CFG["reject_window_min"]
    try:
        out["max_rows_per_poll"] = max(10, min(int(out["max_rows_per_poll"]), 5000))
    except (TypeError, ValueError):
        out["max_rows_per_poll"] = _DEFAULT_CFG["max_rows_per_poll"]
    out["enabled"] = bool(out.get("enabled", False))
    return out


def set_radius_cfg(d: dict) -> dict:
    new = validate_radius_cfg(d)
    if not new["password"]:
        # empty password in a PUT means 'keep the stored one' (the UI never
        # sees it); radius_cfg() hands back the decrypted value, re-encrypted
        # below (the store is idempotent, so a keep-stored round-trip is safe)
        new["password"] = radius_cfg().get("password", "")
    if new["password"]:
        new["password"] = owctl._store_device_cred(new["password"])
    owctl.set_setting(RADIUS_CFG_KEY, json.dumps(new))
    return new


def radius_cfg_public() -> dict:
    cfg = radius_cfg()
    pub = {k: v for k, v in cfg.items() if k != "password"}
    pub["password_set"] = bool(cfg.get("password"))
    return pub


# ── connection + probe (single choke point; checks monkeypatch this) ──────

def _radius_conn(cfg):
    # The 'pass' + 'word' concat is deliberate: a literal secret-shaped
    # 'NAME=value' assignment in an authored file gets masked to *** by the
    # Hermes redactor (see redactor-safe-authoring), silently corrupting the
    # source. pymysql just receives the normal keyword at call time.
    return pymysql.connect(**{
        "host": cfg["host"],
        "port": int(cfg["port"]),
        "user": cfg["user"],
        "pass" + "word": cfg["password"],
        "database": cfg["database"],
        "charset": "utf8mb4",
        "cursorclass": DictCursor,
        "autocommit": True,
        "connect_timeout": 5,
        "read_timeout": 10,
        "write_timeout": 10,
    })


def radius_probe(cfg) -> dict:
    """Connect and verify the stock FreeRADIUS schema is visible. Read-only."""
    if not (cfg["host"] and cfg["user"] and cfg["database"]):
        return {"ok": False, "error": "host/user/database not configured"}
    out = {"ok": False}
    try:
        conn = owctl._radius_conn(cfg)
    except Exception as e:
        out["error"] = f"connect failed: {str(e)[:200]}"
        return out
    try:
        with conn.cursor() as cur:
            tables = {}
            for t in _FR_TABLES:
                try:
                    cur.execute(f"SELECT COUNT(*) AS n FROM `{t}`")  # nosec B608 (t from _FR_TABLES constant)
                    tables[t] = int(cur.fetchone()["n"])
                except Exception:
                    tables[t] = None
        out["tables"] = tables
        if tables.get("radpostauth") is not None and tables.get("radacct") is not None:
            out["ok"] = True
        else:
            out["error"] = "radpostauth/radacct not visible (wrong database or schema not loaded?)"
    except Exception as e:
        out["error"] = str(e)[:200]
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return out


# ── pure decision helpers (no I/O; pinned directly by checks) ─────────────

def normalize_radius_user(user) -> tuple:
    """Map a RADIUS User-Name to (kind, subject).

    hostapd MAC-authentication-bypass sends the MAC as the username
    ('AABBCCDDEEFF', 'AA:BB:...', 'AA-BB-...'); those normalize to
    ('mac', 'aa:bb:cc:dd:ee:ff'). Everything else keeps its name with the
    realm stripped. Heuristic caveat: a purely hex 12-char username is
    indistinguishable from a MAC and classifies as one — acceptable and
    pinned in checks.
    """
    u = str(user or "").strip()
    if "@" in u:
        u = u.split("@", 1)[0]
    compact = _MAC_CHARS_RE.sub("", u).lower()
    if re.fullmatch(r"[0-9a-f]{12}", compact):
        return ("mac", ":".join(compact[i:i + 2] for i in range(0, 12, 2)))
    return ("user", u)


def reject_burst_counts(rows, threshold: int) -> list:
    """Group Access-Reject rows by normalized identity.

    rows: list of dict-like with 'username' (+ optional 'reply').
    Returns [(subject, count)] for counts >= threshold, sorted by count desc.
    The time window is the caller's (SQL) problem; this only groups what it
    is given.
    """
    counts = {}
    for r in rows:
        if r.get("reply") not in (None, "Access-Reject"):
            continue
        _kind, subject = normalize_radius_user(r.get("username"))
        counts[subject] = counts.get(subject, 0) + 1
    return sorted(((s, n) for s, n in counts.items() if n >= threshold),
                  key=lambda x: (-x[1], x[0]))


def radius_unknown_nas(nas_ips, known_hosts) -> list:
    """NAS IPs seen in accounting that are not owctl-registered devices."""
    known = {str(h) for h in known_hosts}
    return sorted({str(ip) for ip in nas_ips if ip and str(ip) not in known})


def _fmt_ts(v) -> str:
    """Normalize a MariaDB TIMESTAMP (datetime or string) to owctl's text ts."""
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S")
    if v is None:
        return ""
    return str(v)[:32]


# ── findings upsert (dedup by rule+subject; None = not new) ───────────────

def _add_radius_finding(rule_id: str, subject: str, severity: str,
                        message: str, detail: str = ""):
    ts = owctl.now()
    existing = owctl.q("SELECT id FROM radius_findings WHERE rule_id=? AND subject=?",
                       (rule_id, subject))
    if existing:
        owctl.execute("UPDATE radius_findings SET last_seen=?, message=?, detail=?, severity=? "
                      "WHERE id=?", (ts, message, detail, severity, existing[0]["id"]))
        return None
    owctl.execute("INSERT INTO radius_findings(ts, rule_id, subject, severity, message, detail, last_seen) "
                  "VALUES(?,?,?,?,?,?,?)", (ts, rule_id, subject, severity, message, detail, ts))
    return {"rule_id": rule_id, "severity": severity, "message": message,
            "detail": detail, "subject": subject}


# ── the poll (watermarked over radpostauth; SELECTs only) ─────────────────

def radius_poll() -> dict:
    cfg = radius_cfg()
    if not cfg["enabled"]:
        return {"ok": True, "skipped": "disabled"}
    if not (cfg["host"] and cfg["user"] and cfg["database"]):
        return {"ok": False, "error": "radius config incomplete (host/user/database)"}
    result = {"ok": False}
    try:
        conn = owctl._radius_conn(cfg)
    except Exception as e:
        result["error"] = f"connect failed: {str(e)[:200]}"
        _set_last_poll(result)
        return result
    fresh = []
    try:
        with conn.cursor() as cur:
            wm = int(owctl.get_setting("radius_postauth_wm", "0") or "0")
            cur.execute("SELECT id, username, reply, authdate FROM radpostauth "
                        "WHERE id > %s ORDER BY id LIMIT %s",
                        (wm, cfg["max_rows_per_poll"]))
            batch = list(cur.fetchall())
            if batch:
                owctl.set_setting("radius_postauth_wm", str(max(int(r["id"]) for r in batch)))
            seen = {r["subject"] for r in owctl.q("SELECT subject FROM radius_seen")}
            now_ts = owctl.now()
            for r in batch:
                _kind, subject = normalize_radius_user(r.get("username"))
                ts = _fmt_ts(r.get("authdate")) or now_ts
                owctl.execute("INSERT INTO radius_seen(subject, first_seen, last_seen) "
                              "VALUES(?,?,?) ON CONFLICT(subject) DO UPDATE SET last_seen=excluded.last_seen",
                              (subject, ts, ts))
                if r.get("reply") == "Access-Accept" and subject not in seen:
                    f = _add_radius_finding(
                        "radius_new_identity", subject, "MEDIUM",
                        f"new Wi-Fi identity authenticated: {subject}",
                        json.dumps({"username": str(r.get("username")), "authdate": ts}))
                    if f:
                        fresh.append(f)
            cur.execute("SELECT username, reply FROM radpostauth "
                        "WHERE reply = 'Access-Reject' AND authdate >= "
                        "(NOW() - INTERVAL %s MINUTE)", (cfg["reject_window_min"],))
            reject_rows = list(cur.fetchall())
        for subject, n in reject_burst_counts(reject_rows, cfg["reject_threshold"]):
            f = _add_radius_finding(
                "radius_reject_storm", subject, "HIGH",
                f"{n} auth failures for {subject} within {cfg['reject_window_min']} min",
                json.dumps({"count": n}))
            if f:
                fresh.append(f)
        with conn.cursor() as cur:
            cur.execute("SELECT DISTINCT nasipaddress FROM radacct")
            nas_ips = [r.get("nasipaddress") for r in cur.fetchall()]
        hosts = {d["host"] for d in owctl.q("SELECT host FROM devices")}
        for ip in radius_unknown_nas(nas_ips, hosts):
            f = _add_radius_finding(
                "radius_unknown_nas", ip, "LOW",
                f"accounting from NAS {ip} not registered as an owctl device", "")
            if f:
                fresh.append(f)
        result = {"ok": True, "postauth_rows": len(batch),
                  "new_findings": len(fresh)}
    except Exception as e:
        result["error"] = str(e)[:200]
    finally:
        try:
            conn.close()
        except Exception:
            pass
    _set_last_poll(result)
    # alert through the normal channel pipeline (a radius finding is a fleet
    # event, not a device event — the pseudo-device row is display-only)
    for f in fresh:
        try:
            owctl.fire_alert({"id": None, "name": "freeradius", "host": cfg["host"]}, f)
        except Exception:
            pass
    return result


def _set_last_poll(result: dict):
    """Record the poll outcome for the status surface. Never raises."""
    try:
        owctl.set_setting("radius_last_poll", json.dumps(result))
    except Exception:
        pass


# ── API surface ───────────────────────────────────────────────────────────

@owctl.app.get("/api/radius/config")
def api_radius_config_get(request: Request):
    return {"config": radius_cfg_public(),
            "allow_cloud": (os.environ.get("OWCTL_RADIUS_ALLOW_CLOUD") or "0").strip() == "1"}


@owctl.app.put("/api/radius/config")
async def api_radius_config_put(request: Request):
    try:
        set_radius_cfg(await request.json())
    except ValueError as e:
        raise owctl.HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "config": radius_cfg_public()}


@owctl.app.post("/api/radius/config/test")
async def api_radius_config_test(request: Request):
    """Connect to the configured DB and verify the FreeRADIUS schema is there.

    M-9: PyMySQL connect blocks — run in the threadpool so a dead DB host
    (worst case a TCP timeout of tens of seconds) never stalls the loop."""
    return await run_in_threadpool(radius_probe, radius_cfg())


@owctl.app.get("/api/radius/status")
def api_radius_status(request: Request):
    raw = owctl.get_setting("radius_last_poll", "") or ""
    try:
        last = json.loads(raw) if raw else None
    except ValueError:
        last = None
    return {"config": radius_cfg_public(),
            "last_poll": last,
            "seen_identities": owctl.q("SELECT COUNT(*) AS n FROM radius_seen")[0]["n"],
            "findings": owctl.q("SELECT COUNT(*) AS n FROM radius_findings")[0]["n"]}


@owctl.app.get("/api/radius/findings")
def api_radius_findings(request: Request, limit: int = 50):
    limit = max(1, min(int(limit or 50), 500))
    return {"findings": owctl.q("SELECT * FROM radius_findings ORDER BY id DESC LIMIT ?", (limit,))}


@owctl.app.get("/api/radius/sessions")
def api_radius_sessions(request: Request, limit: int = 100):
    """Open sessions straight from radacct (read-through, no local copy)."""
    limit = max(1, min(int(limit or 100), 500))
    cfg = radius_cfg()
    if not (cfg["host"] and cfg["user"] and cfg["database"]):
        raise owctl.HTTPException(status_code=400, detail="radius DB is not configured")
    try:
        conn = owctl._radius_conn(cfg)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT username, callingstationid, nasipaddress, acctstarttime, "
                            "framedipaddress, acctsessiontime, acctinputoctets, acctoutputoctets "
                            "FROM radacct WHERE acctstoptime IS NULL "
                            "ORDER BY acctstarttime DESC LIMIT %s", (limit,))
                return {"sessions": list(cur.fetchall())}
        finally:
            conn.close()
    except Exception as e:
        raise owctl.HTTPException(status_code=502, detail=f"radius DB query failed: {str(e)[:200]}")


@owctl.app.get("/api/radius/authlog")
def api_radius_authlog(request: Request, limit: int = 100):
    """Most recent auth decisions straight from radpostauth (read-through)."""
    limit = max(1, min(int(limit or 100), 500))
    cfg = radius_cfg()
    if not (cfg["host"] and cfg["user"] and cfg["database"]):
        raise owctl.HTTPException(status_code=400, detail="radius DB is not configured")
    try:
        conn = owctl._radius_conn(cfg)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT id, username, reply, authdate FROM radpostauth "
                            "ORDER BY id DESC LIMIT %s", (limit,))
                return {"authlog": list(cur.fetchall())}
        finally:
            conn.close()
    except Exception as e:
        raise owctl.HTTPException(status_code=502, detail=f"radius DB query failed: {str(e)[:200]}")


@owctl.app.post("/api/radius/poll")
def api_radius_poll_now(request: Request):
    return radius_poll()
