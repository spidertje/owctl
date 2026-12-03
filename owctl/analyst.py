"""owctl.analyst — AI-analyser Phase 1: the deterministic Stage-1 digest.

Design: docs/AI-ANALYSER.md. NO model, NO network here — this module turns
log volume into small, comparable signals (new signatures, bursts, offline
outliers) so the later AI pass never sees raw lines. Everything is pure-ish
and pin-testable (tests/checks_analyst.py).

Sources (all already collected):
  A) the server log file (LOG_PATH) — incremental tail, ERROR/WARNING lines
  B) log_entries rows (device syslog captured by sweep)
  C) offline_events vs 14-day daily baseline (z-score)
  D) findings: rule_ids new to a device in the last window

Env gates (defaults keep the feature OFF):
  OWCTL_AI_ENABLED   '1' runs the pass each scheduler cycle
  OWCTL_AI_SIGNAL    never|daily|weekly — push cadence for the signal digest
                     (channel send reuses digest_should_fire cadence logic)
"""
import owctl  # shared namespace (patched names)

import json, os, re, sqlite3, time
import logging
from datetime import datetime, timezone
from fastapi import Request


# ── pure helpers (no DB, no IO — the pin-testable core) ────────────────────

_IP_RE = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")
_MAC_RE = re.compile(r"\b[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}\b")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_QUOTED_RE = re.compile(r"'[^']*'|\"[^\"]*\"")
_NUM_RE = re.compile(r"\b\d+\b")


def normalize_sig(message: str) -> str:
    """Collapse a log line to a stable signature: numbers/IPs/MACs/hex/quoted
    values all become placeholders, so 'SSH connect to 10.1.2.3:22 timed
    out' and the same line for another host share one signature."""
    s = str(message or "")
    s = _QUOTED_RE.sub("<q>", s)
    s = _IP_RE.sub("<ip>", s)
    s = _MAC_RE.sub("<mac>", s)
    s = _HEX_RE.sub("<hex>", s)
    s = _NUM_RE.sub("#", s)
    s = re.sub(r"\s+", " ", s).strip().lower()
    return s[:200]


def zscore(stats: list, value) -> float:
    """stats = list of past daily counts. Returns (value-mean)/std, guarding
    std==0 by comparing to the mean (value>mean -> distance as multiples of
    max(std,1))."""
    n = len(stats)
    if n == 0:
        return 0.0
    mean = sum(stats) / n
    var = sum((v - mean) ** 2 for v in stats) / n
    std = max(var ** 0.5, 1.0)
    return (value - mean) / std


def offline_burst(daily_prev: list, last24: int, z_min: float = 2.0,
                  min_count: int = 3) -> bool:
    """Pure decision: is this device's last-24h offline count out of band
    vs its previous 14 daily counts?"""
    return last24 >= min_count and zscore(daily_prev, last24) >= z_min


# ── config ─────────────────────────────────────────────────────────────────

def analyst_enabled() -> bool:
    return (os.environ.get("OWCTL_AI_ENABLED") or "0").strip() == "1"


def analyst_signal_schedule() -> str:
    v = (os.environ.get("OWCTL_AI_SIGNAL") or "never").strip().lower()
    return v if v in ("never", "daily", "weekly") else "never"


def _int_env(name, default):
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


# ── signature bookkeeping ──────────────────────────────────────────────────

def _bump_sig(device_id, sig: str) -> bool:
    """Record a signature sighting; True if it is NEW for this device
    (never seen, or last sighting >= 30 days ago → worth re-firing)."""
    now = owctl.now()
    row = owctl.q("SELECT last_ts FROM seen_signatures WHERE device_id=? AND sig=?",
                  (device_id, sig))
    if not row:
        owctl.execute("INSERT INTO seen_signatures(device_id,sig,first_ts,last_ts,count) "
                      "VALUES(?,?,?,?,1)", (device_id, sig, now, now))
        return True
    last = row[0]["last_ts"] or ""
    try:
        age_days = (datetime.now(timezone.utc) -
                    datetime.strptime(last, "%Y-%m-%d %H:%M:%S.%f")
                    .replace(tzinfo=timezone.utc)).days
    except ValueError:
        age_days = 999
    owctl.execute("UPDATE seen_signatures SET last_ts=?, count=count+1 WHERE device_id=? AND sig=?",
                  (now, device_id, sig))
    return age_days >= 30


def _emit(kind: str, device_id, device_name: str, sig: str, message: str,
          count: int, meta: dict | None = None):
    owctl.execute("INSERT INTO ai_digest(ts,source,device_id,device_name,kind,sig,message,count,meta) "
                  "VALUES(?,?,?,?,?,?,?,?,?)",
                  (owctl.now(), "analyst", device_id, device_name, kind, sig,
                   message, count, json.dumps(meta or {})))


# ── source A: server log tail ──────────────────────────────────────────────

_LEVEL_RE = re.compile(r"\b(ERROR|CRITICAL|WARNING)\b")


def _tail_server_log(max_lines=5000) -> list:
    """Incremental tail from a persisted byte offset. Handles rotation/truncate
    (offset > size → restart from 0). Processes only complete lines."""
    path = owctl.LOG_PATH
    if not path or not os.path.exists(path):
        return []
    off = int(owctl.get_setting("analyst_log_off", "0") or "0")
    size = os.path.getsize(path)
    if off > size:
        off = 0
    with open(path, "rb") as f:
        f.seek(off)
        chunk = f.read(max_lines * 4096)
    last_nl = chunk.rfind(b"\n")
    if last_nl < 0:
        return []
    consumed = chunk[: last_nl + 1]
    owctl.set_setting("analyst_log_off", str(off + len(consumed)))
    lines = consumed.decode(errors="replace").splitlines()
    out = []
    for ln in lines:
        m = _LEVEL_RE.search(ln)
        if m:
            out.append((m.group(1), ln))
    return out


# ── the pass ───────────────────────────────────────────────────────────────

def analyst_cycle() -> dict:
    """One S1 pass over all sources. Returns {signals: n, ...}. Called from
    the scheduler ONLY through analyst_enabled(); every source is guarded so
    one broken source still yields the others."""
    logger = logging.getLogger("owctl")
    signals = 0
    burst_min = _int_env("OWCTL_AI_BURST_MIN", 8)

    # A) server log tail
    try:
        counts = {}
        for level, ln in _tail_server_log():
            sig = normalize_sig(ln)
            key = (0, sig)
            counts[key] = counts.get(key, 0) + 1
        for (did, sig), c in counts.items():
            new = _bump_sig(did, sig)
            if new:
                _emit("new_signature", did, "fleet", sig,
                      f"new log signature ({c}x): {sig[:120]}", c)
                signals += 1
            elif c >= burst_min:
                _emit("log_burst", did, "fleet", sig,
                      f"log burst: {c} identical lines this pass: {sig[:120]}", c)
                signals += 1
    except (sqlite3.Error, OSError) as e:
        logger.warning("analyst: server-log source failed: %s", e)

    # B) device syslog rows (log_entries) since cursor
    try:
        cur_id = int(owctl.get_setting("analyst_le_id", "0") or "0")
        rows = owctl.q(
            "SELECT id, device_id, device_name, severity, message FROM log_entries "
            "WHERE id > ? ORDER BY id LIMIT 20000", (cur_id,))
        counts, maxid = {}, 0
        for r in rows:
            maxid = max(maxid, r["id"])
            if (r["severity"] or "").upper() not in ("ERR", "CRIT", "WARNING", "WARN",
                                                     "ERROR", "CRITICAL"):
                continue
            sig = normalize_sig(r["message"])
            key = (r["device_id"], r["device_name"], sig)
            counts[key] = counts.get(key, 0) + 1
        if maxid:
            owctl.set_setting("analyst_le_id", str(maxid))
        for (did, name, sig), c in counts.items():
            new = _bump_sig(did, sig)
            if new:
                _emit("new_signature", did, name, sig,
                      f"new device-log signature ({c}x): {sig[:120]}", c)
                signals += 1
            elif c >= burst_min:
                _emit("log_burst", did, name, sig,
                      f"device-log burst: {c} identical lines: {sig[:120]}", c)
                signals += 1
    except (sqlite3.Error, ValueError) as e:
        logger.warning("analyst: log_entries source failed: %s", e)

    # C) offline bursts vs per-device 14-day baseline
    try:
        devs = owctl.q("SELECT id, name FROM devices")
        now = datetime.now(timezone.utc)
        for d in devs:
            last24 = owctl.q(
                "SELECT COUNT(*) c FROM offline_events WHERE device_id=? AND went_offline >= ?",
                (d["id"], (now - _td(days=1)).strftime("%Y-%m-%d %H:%M:%S")))
            n24 = last24[0]["c"] if last24 else 0
            if n24 < 3:
                continue  # min_count floor before any baseline work
            base = []
            for back in range(1, 15):
                a = (now - _td(days=back + 1)).strftime("%Y-%m-%d %H:%M:%S")
                b = (now - _td(days=back)).strftime("%Y-%m-%d %H:%M:%S")
                r = owctl.q("SELECT COUNT(*) c FROM offline_events "
                            "WHERE device_id=? AND went_offline >= ? AND went_offline < ?",
                            (d["id"], a, b))
                base.append(r[0]["c"] if r else 0)
            if offline_burst(base, n24):
                _emit("offline_burst", d["id"], d["name"], f"offline:{d['id']}",
                      f"offline x{n24} in 24h (14-day baseline mean "
                      f"{(sum(base)/len(base)):.1f})", n24, {"baseline": base})
                signals += 1
    except (sqlite3.Error, ValueError) as e:
        logger.warning("analyst: offline-baseline source failed: %s", e)

    # D) findings: rule_ids new to this device in the last 24h
    try:
        since = (datetime.now(timezone.utc) - _td(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        rows = owctl.q(
            "SELECT device_id, device_name, rule_id, severity, message FROM findings "
            "WHERE ts >= ?", (since,))
        seen_rules = {}
        for r in rows:
            prior = owctl.q("SELECT 1 FROM findings WHERE device_id=? AND rule_id=? AND ts < ? LIMIT 1",
                            (r["device_id"], r["rule_id"], since))
            if prior:
                continue
            k = (r["device_id"], r["rule_id"])
            if k in seen_rules:
                continue
            seen_rules[k] = True
            _emit("new_finding_rule", r["device_id"], r["device_name"],
                  f"rule:{r['rule_id']}",
                  f"finding rule {r['rule_id']} ({r['severity']}) seen for the first "
                  f"time on this device: {(r['message'] or '')[:120]}", 1)
            signals += 1
    except (sqlite3.Error, ValueError) as e:
        logger.warning("analyst: findings source failed: %s", e)

    return {"signals": signals}


def _td(days):
    from datetime import timedelta
    return timedelta(days=days)


# ── signal digest push (cadence reused from owctl.digest) ─────────────────

def build_signal_digest() -> str:
    """Human-readable digest of ai_digest rows since the last send."""
    last = owctl.get_setting("analyst_digest_last", "") or ""
    rows = owctl.q("SELECT ts, device_name, kind, message FROM ai_digest "
                   "WHERE ts > ? ORDER BY ts DESC LIMIT 40", (last,))
    if not rows:
        return ""
    lines = [f"owctl analyst: {len(rows)} signal(s) since last digest"]
    for r in reversed(rows):
        lines.append(f"{r['ts']}  [{r['kind']}] {r['device_name']}: {r['message']}")
    if rows:
        owctl.set_setting("analyst_digest_last", rows[0]["ts"])
    return "\n".join(lines)


def send_signal_digest() -> dict:
    """Push build_signal_digest() over configured channels (ntfy, telegram,
    webhook, discord, pushover — same URL shapes as alerting.fire_alert).
    Logged to alert_log like any alert so retention/dedup apply."""
    text = build_signal_digest()
    if not text:
        return {"sent": False, "reason": "no signals"}
    log_id = owctl.execute(
        "INSERT INTO alert_log(ts, device, severity, rule_id, message, channels) "
        "VALUES(?,?,?,?,?,?)",
        (owctl.now(), "fleet", "INFO", "analyst-digest", text[:400], ""))
    cfg = owctl.get_alert_cfg()
    ch = cfg.get("channels") or {}
    used = []
    import urllib.request
    def _post(url, data, headers=None):
        body = json.dumps(data).encode() if isinstance(data, dict) else str(data).encode()
        req = urllib.request.Request(url, data=body)
        req.add_header("Content-Type", "application/json" if isinstance(data, dict) else "text/plain")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    try:
        nf = ch.get("ntfy") or {}
        if nf.get("enabled") and nf.get("topic"):
            server = (nf.get("server") or "https://ntfy.sh").rstrip("/")
            if server.startswith(("http://", "https://")):
                _post(f"{server}/{nf['topic']}", text)
                used.append("ntfy")
    except Exception as e:
        used.append(f"ntfy failed: {e}")
    try:
        tg = ch.get("telegram") or {}
        if tg.get("enabled") and tg.get("token") and tg.get("chat_id"):
            _post(f"https://api.telegram.org/bot{tg['token']}/sendMessage",
                  {"chat_id": tg["chat_id"], "text": text})
            used.append("telegram")
    except Exception as e:
        used.append(f"telegram failed: {e}")
    try:
        wh = ch.get("webhook") or {}
        if wh.get("enabled") and wh.get("url", "").startswith(("http://", "https://")):
            _post(wh["url"], {"text": text})
            used.append("webhook")
    except Exception as e:
        used.append(f"webhook failed: {e}")
    try:
        dc = ch.get("discord") or {}
        if dc.get("enabled") and str(dc.get("webhook_url", "")).startswith("https://discord"):
            _post(dc["webhook_url"], {"content": text[:1900]})
            used.append("discord")
    except Exception as e:
        used.append(f"discord failed: {e}")
    try:
        po = ch.get("pushover") or {}
        if po.get("enabled") and po.get("token") and po.get("user_key"):
            _post("https://api.pushover.net/1/messages.json",
                  {"token": po["token"], "user": po["user_key"], "message": text})
            used.append("pushover")
    except Exception as e:
        used.append(f"pushover failed: {e}")
    owctl.execute("UPDATE alert_log SET channels=? WHERE id=?", (",".join(used), log_id))
    return {"sent": bool(used), "channels": used}


def analyst_signal_tick():
    """Scheduler hook: run the pass when enabled; push the digest on cadence
    (cadence decision reuses the pinned digest_should_fire)."""
    if not analyst_enabled():
        return {"skipped": "OWCTL_AI_ENABLED != 1"}
    res = analyst_cycle()
    cadence = analyst_signal_schedule()
    if cadence != "never":
        last = int(owctl.get_setting("analyst_digest_last_ts", "0") or "0")
        if owctl.digest_should_fire(cadence, last):
            try:
                res["digest"] = send_signal_digest()
            except Exception as e:
                res["digest"] = {"sent": False, "reason": str(e)}
            # Only burn the cadence slot if there WAS something to say —
            # an empty night must not consume the daily/weekly digest slot.
            if res["digest"].get("reason") != "no signals":
                owctl.set_setting("analyst_digest_last_ts", str(int(time.time())))
    return res


# ── read-only surface ──────────────────────────────────────────────────────

@owctl.app.get("/api/analyst/signals")
def api_analyst_signals(request: Request, limit: int = 50):
    limit = max(1, min(int(limit or 50), 500))
    rows = owctl.q("SELECT id, ts, device_id, device_name, kind, message, count, meta "
                   "FROM ai_digest ORDER BY ts DESC LIMIT ?", (limit,))
    return {"signals": rows, "enabled": analyst_enabled(),
            "schedule": analyst_signal_schedule()}
