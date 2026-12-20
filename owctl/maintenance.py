"""owctl.maintenance"""
import owctl  # shared namespace (patched names)

import base64, difflib, json, os, re, secrets, smtplib, socket, sqlite3, ssl
import threading, time, logging, sys, ipaddress, paramiko, bcrypt
import urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.message import EmailMessage
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

def _prune_backup_copies():
    """Keep only the 14 newest DB snapshot copies; delete the rest. Cheap
    (listdir + unlink) and runs on every backup cycle — even when the
    snapshot itself is throttled — so the dir never grows unbounded.

    M-8b: device config backups ({slug}-{ts}.conf/.json, manual POST) were
    never pruned — those files contain full 'uci export' (password hashes,
    PSKs, WG keys) and grew on disk forever. Prune per device-slug: keep the
    30 newest AND always keep the newest one so an old-but-only backup is
    never destroyed under the operator."""
    removed = 0
    try:
        entries = os.listdir(owctl.BACKUP_DIR)
    except OSError:
        return 0
    copies = sorted(
        (os.path.join(owctl.BACKUP_DIR, f) for f in entries
         if f.startswith("owctl-db-") and f.endswith(".db")),
        key=os.path.getmtime, reverse=True)
    for old in copies[14:]:
        try:
            os.remove(old)
            removed += 1
        except OSError:
            pass
    groups = {}
    for f in entries:
        if f.startswith("owctl-db-"):
            continue
        if not f.endswith((".conf", ".json")):
            continue
        m = re.match(r"(.+)-\d{8}-\d{6}\.(conf|json)$", f)
        groups.setdefault(m.group(1) if m else "__unparsed__", []).append(
            os.path.join(owctl.BACKUP_DIR, f))
    for slug, files in groups.items():
        files.sort(key=os.path.getmtime, reverse=True)
        for old in files[30:]:
            try:
                os.remove(old)
                removed += 1
            except OSError:
                pass
    return removed


def safe_urlopen(req, timeout=10, context=None):
    """B310 guard: every outbound urllib call goes through here so a
    config-supplied URL can never smuggle a non-http(s) scheme
    (file://, ftp://, custom handlers). Accepts a URL string or Request."""
    url = req if isinstance(req, str) else getattr(req, "full_url", "")
    if urllib.parse.urlsplit(str(url)).scheme not in ("http", "https"):
        raise ValueError(f"refusing non-http(s) URL: {str(url)[:80]!r}")
    if context is not None:
        return urllib.request.urlopen(req, timeout=timeout, context=context)  # nosec B310 (scheme checked above)
    return urllib.request.urlopen(req, timeout=timeout)  # nosec B310 (scheme checked above)


def _db_backup(force=False):
    """Snapshot the live sqlite DB to BACKUP_DIR/owctl-db-<ts>.db via VACUUM INTO
    (a consistent, self-contained copy even while the server runs). Keeps the 14
    newest; older copies are deleted. Never raises — a failed backup must not
    break the scheduler; the error is logged and returned in the result dict.
    The scheduler calls it without `force`; to bound write amplification and
    preserve a meaningful retention window, scheduler-driven snapshots are
    throttled to one per BACKUP_MIN_INTERVAL_S (1h) — the old 'every cycle'
    call (default 30 min) filled the 14-copy retention in ~7h. Retention
    pruning still runs on every call (it is cheap); `force=True` (manual
    /api/backup) always takes a snapshot immediately."""
    logger = logging.getLogger("owctl")
    if not force:
        if time.time() - owctl._last_backup_at < owctl.BACKUP_MIN_INTERVAL_S:
            try:
                removed = _prune_backup_copies()
            except Exception:
                removed = 0
            return {"ok": True, "skipped": True, "pruned": removed,
                    "reason": f"last backup {int(time.time() - owctl._last_backup_at)}s ago (< {owctl.BACKUP_MIN_INTERVAL_S}s); manual /api/backup bypasses"}
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(owctl.BACKUP_DIR, f"owctl-db-{ts}.db")
    if not owctl._backup_lock.acquire(blocking=False):
        return {"ok": False, "reason": "another backup in progress"}
    try:
        # VACUUM INTO needs a dedicated connection with no open transaction.
        try:
            os.remove(dest)
        except OSError:
            pass
        src = sqlite3.connect(owctl.DB_PATH)
        try:
            src.execute("VACUUM INTO ?", (dest,))
            src.commit()
        finally:
            src.close()
        size = os.path.getsize(dest)
        # retention: keep the 14 newest copies
        removed = 0
        try:
            removed = _prune_backup_copies()
        except Exception:
            removed = 0
        logger.info("db backup: %s (%.1f KB, %d pruned)",
                    os.path.basename(dest), size / 1024, removed)
        owctl._last_backup_at = time.time()
        return {"ok": True, "path": dest, "size": size, "pruned": removed}
    except Exception as e:
        logger.error("db backup failed: %s", e)
        try:
            os.remove(dest)
        except OSError:
            pass
        return {"ok": False, "reason": str(e)}
    finally:
        owctl._backup_lock.release()


def _prune_retention():
    """Bound the unbounded tables (findings, api_audit, config_history,
    device_heartbeats, owctl_actions, log_entries, traffic_samples,
    offline_events, alert_log, config_hashes, backups rows).
    Runs in the scheduler loop; a failed prune is logged and swallowed —
    housekeeping must never kill the loop.
    ts columns store UTC 'YYYY-MM-DD HH:MM:SS.mmm' strings, so lexicographic
    comparison against a UTC cutoff is correct.
    """
    logger = logging.getLogger("owctl")
    try:
        from datetime import timedelta
        import os
        def keep(table, env_var, default_days, ts_col="ts"):
            val = os.environ.get(env_var)
            try:
                days = int(val) if val is not None else default_days
            except ValueError:
                days = default_days
            cut = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
            # Per-table isolation: one table's schema hiccup must not abort the rest.
            try:
                # table/ts_col are literals from the keep() calls below
                owctl.execute(f"DELETE FROM {table} WHERE {ts_col} < ?", (cut,))  # nosec B608
            except sqlite3.OperationalError as exc:
                logger.warning("retention prune skipped %s: %s", table, exc)
            return days
        pruned = {}
        pruned["findings"] = keep("findings", "OWCTL_KEEP_FINDINGS_DAYS", 120)
        pruned["api_audit"] = keep("api_audit", "OWCTL_KEEP_AUDIT_DAYS", 90)
        pruned["config_history"] = keep("config_history", "OWCTL_KEEP_CONFIG_DAYS", 180)
        pruned["device_heartbeats"] = keep("device_heartbeats", "OWCTL_KEEP_HEARTBEATS_DAYS", 30)
        pruned["owctl_actions"] = keep("owctl_actions", "OWCTL_KEEP_ACTIONS_DAYS", 180)
        # New tables below
        pruned["log_entries"] = keep("log_entries", "OWCTL_LOG_KEEP_DAYS", 30)
        pruned["traffic_samples"] = keep("traffic_samples", "OWCTL_TRAFFIC_KEEP_DAYS", 14)
        pruned["bandwidth_samples"] = keep("bandwidth_samples", "OWCTL_BANDWIDTH_KEEP_DAYS", 30)
        pruned["device_logs"] = keep("device_logs", "OWCTL_DEVICE_LOGS_KEEP_DAYS", 30)
        # offline_events has no ts column; age it on went_offline.
        pruned["offline_events"] = keep("offline_events", "OWCTL_OFFLINE_KEEP_DAYS", 90,
                                        ts_col="went_offline")
        pruned["alert_log"] = keep("alert_log", "OWCTL_ALERT_KEEP_DAYS", 90)
        # config_hashes: 180 days (has ts TEXT)
        pruned["config_hashes"] = keep("config_hashes", "OWCTL_CONFIG_HASHES_DAYS", 180)
        # backups: keep 90 days of rows only; NEVER auto-delete backup FILES on disk
        # (file retention is separate in _prune_backup_copies)
        pruned["backups"] = keep("backups", "OWCTL_BACKUP_KEEP_DAYS", 90)
        # analyst (docs/AI-ANALYSER.md): digest rows age on ts; signature
        # bookkeeping ages on last_ts (a signature goes stale once unseen).
        pruned["ai_digest"] = keep("ai_digest", "OWCTL_AI_DIGEST_KEEP_DAYS", 30)
        pruned["seen_signatures"] = keep("seen_signatures", "OWCTL_ANALYST_SIG_KEEP_DAYS",
                                         90, ts_col="last_ts")
        pruned["ai_findings"] = keep("ai_findings", "OWCTL_AI_FINDINGS_KEEP_DAYS", 120)
        pruned["ai_stories"] = keep("ai_stories", "OWCTL_AI_STORIES_KEEP_DAYS", 90)
        # sessions: purge tokens past their exp (before this, sessions were
        # revoked only on logout/password-change — abandoned tokens lingered).
        # Logged separately: this is a purge count, not a keep-days entry.
        try:
            n = len(owctl.q("SELECT token FROM sessions WHERE exp < ?", (time.time(),)))
            if n:
                owctl.execute("DELETE FROM sessions WHERE exp < ?", (time.time(),))
                logger.info("retention: purged %d expired session(s)", n)
        except sqlite3.OperationalError as exc:
            logger.warning("retention prune skipped sessions: %s", exc)
        logger.info("retention prune done (keep: %s)",
                    ", ".join(f"{k} {v}d" for k, v in pruned.items()))
        return {"ok": True, "keep_days": pruned}
    except Exception as e:
        logger.warning("retention prune failed: %s", e)
        return {"ok": False, "reason": str(e)}
