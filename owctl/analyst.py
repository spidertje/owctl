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
from starlette.concurrency import run_in_threadpool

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


def push_text(text: str) -> list:
    """Send plain text over every enabled alert channel (same URL shapes as
    alerting.fire_alert). Returns the per-channel outcome list."""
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
    return used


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
    used = push_text(text)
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


# ── Phase 2: the model pass (docs/AI-ANALYSER.md stage S2) ────────────────
#
# User-editable model settings live in the settings table under key
# `analyst_cfg` (dashboard: Settings -> AI analyst); env vars are only the
# operator's hard floor: OWCTL_AI_ENABLED still gates ALL analyst activity and
# OWCTL_AI_ALLOW_CLOUD=1 is the only way to point owctl at a non-LAN endpoint.
# API keys are accepted by PUT but never echoed back by any GET.

import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request

ANALYST_CFG_KEY = "analyst_cfg"
# must match audit._ENC_PREFIX — the device-credential at-rest encryption
_ENC_PREFIX = "enc.v1."
_DEFAULT_CFG = {
    "enabled": True,               # ANDed with the OWCTL_AI_ENABLED env floor
    "base_url": "",                # e.g. http://192.168.55.43:3001/v1
    "model_fast": "",
    "model_deep": "",
    "pass_schedule": "never",      # never|daily|weekly — model pass cadence
    "story_schedule": "weekly",    # never|daily|weekly — Phase 3 narrative cadence
    "budget_tokens_day": 200000,   # hard daily token budget for all passes
    "min_alert_confidence": 0.7,   # HIGH/CRITICAL findings push at >= this
}
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def analyst_cfg() -> dict:
    cfg = dict(_DEFAULT_CFG)
    cfg["api_key"] = ""
    raw = owctl.get_setting(ANALYST_CFG_KEY, "") or ""
    if raw:
        try:
            d = json.loads(raw)
            if isinstance(d, dict):
                for k in list(_DEFAULT_CFG) + ["api_key"]:
                    if k in d:
                        cfg[k] = d[k]
                stored = cfg["api_key"]
                if isinstance(stored, str) and stored and not stored.startswith(_ENC_PREFIX):
                    # one-time migration: a legacy plaintext key is encrypted
                    # in place on first read; failure must never break the read
                    try:
                        cfg["api_key"] = owctl._store_device_cred(stored)
                        d["api_key"] = cfg["api_key"]
                        owctl.set_setting(ANALYST_CFG_KEY, json.dumps(d))
                    except Exception:
                        cfg["api_key"] = stored
        except ValueError:
            pass
    cfg["api_key"] = owctl._stored_device_cred(cfg["api_key"])
    return cfg


def _private_host(host: str) -> bool:
    """True iff every address host resolves to is private/loopback/link-local.
    Unresolvable hosts are refused (fail closed)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return False
        if not (ip.is_private or ip.is_loopback or ip.is_link_local):
            return False
    return True


def validate_analyst_cfg(d: dict) -> dict:
    """Return a clean config dict or raise ValueError. The LAN-only base_url
    rule is the privacy pin from the design doc — a dashboard PUT can never
    point owctl's log traffic at a public endpoint."""
    if not isinstance(d, dict):
        raise ValueError("config must be a JSON object")
    out = dict(_DEFAULT_CFG)
    out["api_key"] = ""
    for k in _DEFAULT_CFG:
        if k in d:
            out[k] = d[k]
    if isinstance(d.get("api_key"), str) and d["api_key"].strip():
        out["api_key"] = d["api_key"].strip()
    url = str(out.get("base_url") or "").strip().rstrip("/")
    if url:
        if not url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        host = urllib.parse.urlparse(url).hostname or ""
        if not host:
            raise ValueError("base_url has no host")
        if (os.environ.get("OWCTL_AI_ALLOW_CLOUD") or "0").strip() != "1" \
                and not _private_host(host):
            raise ValueError("base_url must resolve to a private/LAN address "
                             "(set OWCTL_AI_ALLOW_CLOUD=1 to override)")
    out["base_url"] = url
    out["model_fast"] = str(out.get("model_fast") or "").strip()[:100]
    out["model_deep"] = str(out.get("model_deep") or "").strip()[:100]
    if out["pass_schedule"] not in ("never", "daily", "weekly"):
        raise ValueError("pass_schedule must be never|daily|weekly")
    if out["story_schedule"] not in ("never", "daily", "weekly"):
        raise ValueError("story_schedule must be never|daily|weekly")
    try:
        out["budget_tokens_day"] = max(1000, min(int(out["budget_tokens_day"]), 2_000_000))
    except (TypeError, ValueError):
        out["budget_tokens_day"] = _DEFAULT_CFG["budget_tokens_day"]
    try:
        out["min_alert_confidence"] = max(0.0, min(float(out["min_alert_confidence"]), 1.0))
    except (TypeError, ValueError):
        out["min_alert_confidence"] = _DEFAULT_CFG["min_alert_confidence"]
    out["enabled"] = bool(out.get("enabled", True))
    return out


def set_analyst_cfg(d: dict) -> dict:
    new = validate_analyst_cfg(d)
    if not new["api_key"]:
        # empty key in a PUT means 'keep the stored one' (the UI never sees it);
        # analyst_cfg() hands back the decrypted value, re-encrypted below
        new["api_key"] = analyst_cfg().get("api_key", "")
    if new["api_key"]:
        new["api_key"] = owctl._store_device_cred(new["api_key"])
    owctl.set_setting(ANALYST_CFG_KEY, json.dumps(new))
    return new


def analyst_cfg_public() -> dict:
    cfg = analyst_cfg()
    pub = {k: v for k, v in cfg.items() if k != "api_key"}
    pub["api_key_set"] = bool(cfg.get("api_key"))
    return pub


# -- token budget meter (per calendar day, settings-table counter) ---------

def _tokens_key() -> str:
    return "analyst_tokens_" + datetime.now(timezone.utc).strftime("%Y-%m-%d")


def tokens_used_today() -> int:
    try:
        return int(owctl.get_setting(_tokens_key(), "0") or "0")
    except ValueError:
        return 0


def _tokens_add(n: int):
    owctl.set_setting(_tokens_key(), str(tokens_used_today() + max(0, int(n))))


# -- model transport (stdlib only; OpenAI-compatible chat completions) -----

def model_chat(cfg: dict, model: str, messages: list, max_tokens: int = 1200,
               timeout: int = 90) -> dict:
    """One chat completion with a single retry. 4xx (auth/schema) never
    retries. Returns {ok, content, usage} or {ok: False, error}."""
    body = json.dumps({"model": model, "messages": messages, "temperature": 0.0,
                       "max_tokens": max_tokens, "stream": False}).encode()
    url = str(cfg.get("base_url", "")).rstrip("/") + "/chat/completions"
    last_err = "unknown error"
    for attempt in (1, 2):
        try:
            req = urllib.request.Request(url, data=body)
            req.add_header("Content-Type", "application/json")
            if cfg.get("api_key"):
                req.add_header("Authorization", "Bearer " + cfg["api_key"])
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode(errors="replace"))
            choices = data.get("choices") or []
            if not choices:
                return {"ok": False, "error": "model returned no choices"}
            content = ((choices[0].get("message") or {}).get("content")) or ""
            usage = int((data.get("usage") or {}).get("total_tokens") or 0)
            return {"ok": True, "content": content, "usage": usage}
        except urllib.error.HTTPError as e:
            last_err = f"model HTTP {e.code}"
            if 400 <= e.code < 500:
                break
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            last_err = f"model transport: {e}"
        time.sleep(1)
    return {"ok": False, "error": last_err}


def _extract_json(text: str):
    s = str(text or "")
    a, b = s.find("{"), s.rfind("}")
    if a < 0 or b <= a:
        return None
    try:
        return json.loads(s[a:b + 1])
    except ValueError:
        return None


# -- the citation gate (pure, pin-tested) ----------------------------------

def validate_model_findings(payload, valid_ids, max_findings: int = 5):
    """Model output is untrusted. A finding is kept ONLY if it is complete
    AND every evidence id resolves to a digest row from THIS pass window —
    a non-cited finding is discarded, never downgraded. Returns (kept, dropped)."""
    kept, dropped = [], 0
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        return kept, 0
    for f in payload["findings"]:
        if not isinstance(f, dict):
            dropped += 1
            continue
        sev = str(f.get("severity", "")).upper()
        title = str(f.get("title", "")).strip()[:160]
        body = str(f.get("body", "")).strip()[:600]
        try:
            conf = float(f.get("confidence"))  # missing/None/garbage -> TypeError/ValueError
        except (TypeError, ValueError):
            conf = -1.0
        ev = f.get("evidence")
        if (sev not in SEVERITIES or not title or conf < 0.0
                or not isinstance(ev, list) or not ev
                or not all(isinstance(e, int) and e in valid_ids for e in ev)):
            dropped += 1
            continue
        if len(kept) >= max_findings:
            dropped += 1
            continue
        kept.append({"severity": sev, "title": title, "body": body,
                     "confidence": min(conf, 1.0), "evidence": ev})
    return kept, dropped


_SYS_PROMPT = (
    "You are the analyst for a home/SMB OpenWrt fleet (owctl). You receive "
    "detected signals as JSON: [{id, device, kind, text}]. Reply with ONLY a "
    'JSON object: {"findings":[{"title":"...","body":"...","severity":'
    '"INFO|LOW|MEDIUM|HIGH|CRITICAL","confidence":0.0,"evidence":[<ids>]}]}. '
    "Rules: at most 5 findings; every finding MUST cite one or more of the "
    "given numeric signal ids in evidence — findings without real evidence "
    "are thrown away; do not invent facts beyond the signals; body <= 300 "
    "chars; if nothing is worth reporting use findings=[]. When signals from "
    "different devices or kinds line up in time, prefer ONE correlated finding "
    "citing all involved ids over several separate ones, and say what caused "
    "what in the body."
)


# ── Phase 3: verdict-driven precision gate ────────────────────────────────
# A dedup_key whose findings keep getting marked 'noise' stops being inserted.
# One useful verdict halves the count's weight; one more useful than that and
# the key is fully back. Conservative on purpose: a single noise verdict
# never silences a key.
NOISE_MIN = 2


def finding_verdict_counts(dk: str) -> dict:
    rows = owctl.q("SELECT verdict, COUNT(*) AS n FROM ai_findings "
                   "WHERE dedup_key=? GROUP BY verdict", (dk,))
    out = {"useful": 0, "noise": 0}
    for r in rows:
        if r["verdict"] in out:
            out[r["verdict"]] += r["n"]
    return out


def _key_suppressed(counts: dict) -> bool:
    return counts["noise"] >= NOISE_MIN and counts["noise"] > 2 * counts["useful"]


def analyst_ai_tick() -> dict:
    """Scheduler hook for the S2 model pass. Cheap gates first; the cadence
    slot is burned only when a model call actually ran (empty/budget skips
    retry next cycle, same rule that fixed the digest slot bug)."""
    logger = logging.getLogger("owctl")
    if not analyst_enabled():
        return {"skipped": "OWCTL_AI_ENABLED != 1"}
    cfg = analyst_cfg()
    if not cfg["enabled"]:
        return {"skipped": "disabled in config"}
    if cfg["pass_schedule"] == "never" or not cfg["base_url"] or not cfg["model_fast"]:
        return {"skipped": "pass not configured"}
    last = int(owctl.get_setting("analyst_ai_last_ts", "0") or "0")
    if not owctl.digest_should_fire(cfg["pass_schedule"], last):
        return {"skipped": "cadence"}
    if tokens_used_today() >= cfg["budget_tokens_day"]:
        return {"skipped": "token budget"}
    days = 7 if cfg["pass_schedule"] == "weekly" else 1
    cutoff = (datetime.now(timezone.utc) - _td(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    rows = owctl.q("SELECT id, device_id, device_name, kind, message FROM ai_digest "
                   "WHERE ts >= ? ORDER BY ts LIMIT 80", (cutoff,))
    if not rows:
        return {"skipped": "no signals"}
    owctl.set_setting("analyst_ai_last_ts", str(int(time.time())))
    evidence = [{"id": r["id"], "device": r["device_name"], "kind": r["kind"],
                 "text": r["message"]} for r in rows]
    res = model_chat(cfg, cfg["model_fast"], [
        {"role": "system", "content": _SYS_PROMPT},
        {"role": "user", "content": json.dumps(evidence)},
    ])
    if not res["ok"]:
        logger.warning("analyst AI pass failed: %s", res["error"])
        return {"error": res["error"], "signals_in": len(rows)}
    _tokens_add(res["usage"])
    kept, dropped = validate_model_findings(
        _extract_json(res["content"]), {r["id"] for r in rows})
    by_id = {r["id"]: r for r in rows}
    now = owctl.now()
    dedup_cut = (datetime.now(timezone.utc) - _td(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    inserted, dupes, alerted, suppressed = 0, 0, 0, 0
    for f in kept:
        dk = f["title"].lower()[:100]
        if owctl.q("SELECT 1 FROM ai_findings WHERE dedup_key=? AND ts >= ? LIMIT 1",
                   (dk, dedup_cut)):
            dupes += 1
            continue
        if _key_suppressed(finding_verdict_counts(dk)):
            suppressed += 1
            continue
        dev_id, dev_name = None, "fleet"
        for e in f["evidence"]:
            r = by_id.get(e)
            if r and r["device_id"]:
                dev_id, dev_name = r["device_id"], r["device_name"]
                break
        owctl.execute(
            "INSERT INTO ai_findings(ts,device_id,device_name,severity,title,body,"
            "evidence,confidence,model,dedup_key) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (now, dev_id, dev_name, f["severity"], f["title"], f["body"],
             json.dumps(f["evidence"]), f["confidence"], cfg["model_fast"], dk))
        inserted += 1
        if f["severity"] in ("HIGH", "CRITICAL") \
                and f["confidence"] >= cfg["min_alert_confidence"]:
            text = f"owctl AI [{f['severity']}] {f['title']} — {f['body']}"
            log_id = owctl.execute(
                "INSERT INTO alert_log(ts,device,severity,rule_id,message,channels) "
                "VALUES(?,?,?,?,?,?)",
                (now, dev_name, f["severity"], "analyst-ai", text[:400], ""))
            used = push_text(text)
            owctl.execute("UPDATE alert_log SET channels=? WHERE id=?",
                          (",".join(used), log_id))
            alerted += 1
    return {"signals_in": len(rows), "kept": len(kept), "dropped": dropped,
            "inserted": inserted, "dupes": dupes, "alerted": alerted,
            "suppressed": suppressed, "tokens": res["usage"]}


# ── Phase 2 API surface ───────────────────────────────────────────────────

@owctl.app.get("/api/analyst/config")
def api_analyst_config_get(request: Request):
    return {"config": analyst_cfg_public(),
            "env_enabled": analyst_enabled(),
            "env_signal_schedule": analyst_signal_schedule(),
            "allow_cloud": (os.environ.get("OWCTL_AI_ALLOW_CLOUD") or "0").strip() == "1",
            "tokens_today": tokens_used_today()}


@owctl.app.put("/api/analyst/config")
async def api_analyst_config_put(request: Request):
    try:
        set_analyst_cfg(await request.json())
    except ValueError as e:
        raise owctl.HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "config": analyst_cfg_public()}


@owctl.app.post("/api/analyst/config/test")
async def api_analyst_config_test(request: Request):
    """Live probe: GET {base_url}/models — reachable + key valid?

    M-9: urlopen blocks, so it runs in the threadpool like every other
    blocking call — a dead/slow LLM endpoint must not stall the event loop.
    """
    def _probe():
        cfg = analyst_cfg()
        if not cfg["base_url"]:
            raise owctl.HTTPException(status_code=400, detail="base_url is not set")
        try:
            req = urllib.request.Request(cfg["base_url"] + "/models")
            if cfg.get("api_key"):
                req.add_header("Authorization", "Bearer " + cfg["api_key"])
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode(errors="replace"))
            models = [str(m.get("id", "")) for m in (data.get("data") or [])][:30]
            return {"ok": True, "models": models}
        except Exception as e:
            return {"ok": False, "error": str(e)[:200]}
    return await run_in_threadpool(_probe)


@owctl.app.get("/api/analyst/findings")
def api_analyst_findings(request: Request, limit: int = 30):
    limit = max(1, min(int(limit or 30), 200))
    rows = owctl.q("SELECT * FROM ai_findings ORDER BY ts DESC LIMIT ?", (limit,))
    for r in rows:
        try:
            ev_ids = json.loads(r.get("evidence") or "[]")
        except ValueError:
            ev_ids = []
        ev = []
        for e in ev_ids:
            d = owctl.q("SELECT id, ts, device_name, kind, message FROM ai_digest "
                        "WHERE id=?", (int(e),))
            if d:
                ev.append(d[0])
        r["evidence_rows"] = ev
    return {"findings": rows}


@owctl.app.post("/api/analyst/finding/verdict")
async def api_analyst_verdict(request: Request):
    """Feedback buttons: useful / noise. Feeds the precision gate later."""
    d = await request.json()
    try:
        fid = int(d.get("id"))
    except (TypeError, ValueError):
        raise owctl.HTTPException(status_code=400, detail="id must be an int")
    verdict = str(d.get("verdict", "")).lower()
    if verdict not in ("open", "useful", "noise"):
        raise owctl.HTTPException(status_code=400, detail="verdict must be open|useful|noise")
    # NB: owctl.execute returns lastrowid, NOT rowcount — existence-checked here
    if not owctl.q("SELECT 1 FROM ai_findings WHERE id=?", (fid,)):
        raise owctl.HTTPException(status_code=404, detail="finding not found")
    owctl.execute("UPDATE ai_findings SET verdict=? WHERE id=?", (verdict, fid))
    return {"ok": True, "id": fid, "verdict": verdict}


# ── Phase 3: weekly fleet story + measured precision ──────────────────────

_STORY_SYS = (
    "You are the fleet storyteller for an owctl-managed OpenWrt network. You "
    "receive one week of detected signals and analyst findings as JSON. Write "
    "a concise plain-text narrative (max 600 chars) for the network owner: "
    "overall health, the most interesting cross-device or timing "
    "correlations, and what to watch next week. Name devices. No markdown, "
    "no invented facts beyond the input, no action proposals."
)


def analyst_story_tick() -> dict:
    """Scheduler hook for the Phase 3 narrative pass. Prefers model_deep
    when configured; every gate mirrors the findings pass (env floor, budget,
    cadence slot burned only on a real call). Story output is untrusted text:
    it is stored as-is and MUST be escaped at every render site."""
    logger = logging.getLogger("owctl")
    if not analyst_enabled():
        return {"skipped": "OWCTL_AI_ENABLED != 1"}
    cfg = analyst_cfg()
    if not cfg["enabled"]:
        return {"skipped": "disabled in config"}
    model = cfg["model_deep"] or cfg["model_fast"]
    if cfg["story_schedule"] == "never" or not cfg["base_url"] or not model:
        return {"skipped": "story not configured"}
    last = int(owctl.get_setting("analyst_story_last_ts", "0") or "0")
    if not owctl.digest_should_fire(cfg["story_schedule"], last):
        return {"skipped": "cadence"}
    if tokens_used_today() >= cfg["budget_tokens_day"]:
        return {"skipped": "token budget"}
    cutoff = (datetime.now(timezone.utc) - _td(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    sigs = owctl.q("SELECT device_name, kind, COUNT(*) AS n FROM ai_digest "
                   "WHERE ts >= ? GROUP BY device_name, kind ORDER BY n DESC LIMIT 40",
                   (cutoff,))
    finds = owctl.q("SELECT severity, title, verdict, device_name FROM ai_findings "
                    "WHERE ts >= ? ORDER BY ts DESC LIMIT 40", (cutoff,))
    if not sigs and not finds:
        return {"skipped": "no material"}
    owctl.set_setting("analyst_story_last_ts", str(int(time.time())))
    payload = {"signals": [dict(r) for r in sigs], "findings": [dict(r) for r in finds]}
    res = model_chat(cfg, model, [
        {"role": "system", "content": _STORY_SYS},
        {"role": "user", "content": json.dumps(payload)},
    ], max_tokens=900)
    if not res["ok"]:
        logger.warning("analyst story pass failed: %s", res["error"])
        return {"error": res["error"]}
    _tokens_add(res["usage"])
    text = (res["content"] or "").strip()
    if text.startswith("```"):
        text = text.strip("`").lstrip("text").strip()
    text = text[:1500]
    if not text:
        return {"signals_in": len(sigs), "findings_in": len(finds), "empty": True}
    now = owctl.now()
    owctl.execute("INSERT INTO ai_stories(ts,model,text,signals_in,findings_in) "
                  "VALUES(?,?,?,?,?)", (now, model, text, len(sigs), len(finds)))
    log_id = owctl.execute(
        "INSERT INTO alert_log(ts,device,severity,rule_id,message,channels) "
        "VALUES(?,?,?,?,?,?)",
        (now, "fleet", "INFO", "analyst-story", "Weekly fleet story — " + text[:400], ""))
    used = push_text("owctl weekly fleet story:\n" + text)
    owctl.execute("UPDATE alert_log SET channels=? WHERE id=?", (",".join(used), log_id))
    return {"signals_in": len(sigs), "findings_in": len(finds), "stored": True,
            "tokens": res["usage"]}


def analyst_precision() -> dict:
    """Measured precision from user verdicts: fleet-wide plus per dedup_key,
    with the keys currently suppressed by the precision gate."""
    rows = owctl.q("SELECT dedup_key, "
                   "SUM(CASE WHEN verdict='useful' THEN 1 ELSE 0 END) AS u, "
                   "SUM(CASE WHEN verdict='noise' THEN 1 ELSE 0 END) AS n "
                   "FROM ai_findings WHERE verdict IN ('useful','noise') "
                   "GROUP BY dedup_key")
    keys, suppressed, tot_u, tot_n = [], [], 0, 0
    for r in rows:
        u, n = int(r["u"] or 0), int(r["n"] or 0)
        tot_u, tot_n = tot_u + u, tot_n + n
        keys.append({"dedup_key": r["dedup_key"], "useful": u, "noise": n})
        if _key_suppressed({"useful": u, "noise": n}):
            suppressed.append(r["dedup_key"])
    verdicts = tot_u + tot_n
    return {"useful": tot_u, "noise": tot_n,
            "precision": round(tot_u / verdicts, 3) if verdicts else None,
            "keys": keys, "suppressed": suppressed}


@owctl.app.get("/api/analyst/stats")
def api_analyst_stats(request: Request):
    story = owctl.q("SELECT * FROM ai_stories ORDER BY ts DESC LIMIT 1")
    prec = analyst_precision()
    return {"stats": prec,
            "latest_story": story[0] if story else None,
            "suppressed_keys": prec["suppressed"]}
