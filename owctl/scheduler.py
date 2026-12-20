"""owctl.scheduler"""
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

def _digest_tick(logger):
    """One digest decision (M-5): advance digest_last_sent ONLY on a real
    send. send_digest returns {'sent': False, 'reason': ...} instead of
    raising, so advancing on failure used to suppress the digest for a
    whole period with no trace."""
    cadence = owctl.digest_schedule()
    if cadence == "never":
        return False
    last = int(owctl.get_setting("digest_last_sent", "0") or "0")
    if not owctl.digest_should_fire(cadence, last):
        return False
    try:
        res = owctl.send_digest()
    except Exception as e:
        logger.warning("scheduled digest failed: %s", e)
        return False
    if isinstance(res, dict) and res.get("sent"):
        owctl.set_setting("digest_last_sent", str(int(time.time())))
        return True
    logger.warning("scheduled digest not sent (%s): retrying next cycle",
                   (res or {}).get("reason", "unknown"))
    return False


def _restore_heartbeat_state(logger):
    """M-7: seed _HEARTBEAT_STATE from each device's latest heartbeat row so a
    daemon restart does not treat known devices as first-seen (which strands
    open offline_events). Never raises."""
    try:
        for r in owctl.q("SELECT device_id, online FROM device_heartbeats "
                         "WHERE id IN (SELECT MAX(id) FROM device_heartbeats GROUP BY device_id)"):
            owctl._HEARTBEAT_STATE[r["device_id"]] = bool(r["online"])
        if owctl._HEARTBEAT_STATE:
            logger.info("heartbeat state restored for %d devices", len(owctl._HEARTBEAT_STATE))
    except Exception as e:
        logger.warning("heartbeat state restore failed (first cycle treats devices as first-seen): %s", e)


def _scheduler():
    """Background loop: digest, DB backup, retention, device audits.

    Every cycle logs a line (start/finish, device counts, failures) so a
    stalled or dead scheduler is visible in owctl.log instead of silent.
    Exits promptly on _shutdown_event (SIGTERM/Ctrl-C).
    """
    logger = logging.getLogger("owctl")
    # M-7: _HEARTBEAT_STATE is in-memory; without this restore, the first
    # observation after a daemon restart counts as first-seen and an offline
    # event opened before the restart is never closed (stale 'offline' until
    # the 90-day retention prune).
    _restore_heartbeat_state(logger)
    cycle = 0
    while not owctl._shutdown_event.is_set():
        cycle += 1
        cycle_started = time.monotonic()
        logger.info("scheduler cycle %d: starting (audit + maintenance)", cycle)
        # 1) digest scheduling (daily|weekly|never). The digest CONTENT is
        #    untouched — build_digest + send_digest are the same path the
        #    manual POST /api/digest uses. Wrapped so a failure never raises
        #    into the scheduler loop.
        try:
            _digest_tick(logger)
        except Exception as e:
            logger.warning("digest check failed: %s", e)
        # 2) maintenance: DB backup + retention, every cycle
        owctl._db_backup()
        owctl._prune_retention()
        # 3) audit the fleet (serial; per-device try/except so one bad device
        #    never kills the pass). The device-list query and the offline
        #    bookkeeping in the except handler are guarded too: a DB-level
        #    error there must not kill this daemon thread (it is started once
        #    with no restart; a dead scheduler = audits silently stop).
        online = offline = 0
        try:
            devs = owctl.q("SELECT * FROM devices WHERE access IN ('ssh','luci')")
        except Exception as e:
            logger.warning("scheduler cycle %d: device list failed: %s", cycle, e)
            devs = []
        for dev in devs:
            try:
                st = owctl.gather(dev)
                owctl.record_heartbeat(dev, True)
                owctl.execute("UPDATE devices SET status='online', last_checked=? WHERE id=?", (owctl.now(), dev["id"]))
                online += 1
            except Exception as e:
                offline += 1
                logger.info("audit: %s (%s) failed: %s", dev.get("name"), dev.get("host"), e)
                try:
                    owctl.record_heartbeat(dev, False)
                    owctl.execute("UPDATE devices SET status='offline' WHERE id=?", (dev["id"],))
                except Exception as e2:
                    logger.warning("audit: %s offline bookkeeping failed: %s", dev.get("name"), e2)
            else:
                # M-6: post-audit side effects must not flip a reachable
                # device to offline — only gather/status-write failures do.
                try:
                    owctl.apply_findings(dev, st)
                    owctl._ddns_apply(dev, st)
                except Exception as e:
                    logger.warning("audit: %s post-pass failed (device stays online): %s",
                                   dev.get("name"), e)
        logger.info("scheduler cycle %d: audit done — %d online, %d offline", cycle, online, offline)
        # 4) analyst S1 pass (docs/AI-ANALYSER.md). Guarded like everything
        #    else here: a digest bug must never kill the daemon thread.
        try:
            owctl.analyst_signal_tick()
        except Exception as e:
            logger.warning("scheduler cycle %d: analyst pass failed: %s", cycle, e)
        # 4b) analyst S2 model pass — separate guard so an AI hiccup never
        #     suppresses the deterministic digest.
        try:
            owctl.analyst_ai_tick()
        except Exception as e:
            logger.warning("scheduler cycle %d: analyst AI pass failed: %s", cycle, e)
        # 4c) Phase 3 narrative story pass — also its own guard, a story
        # failure must not suppress the findings pass or the digest.
        try:
            owctl.analyst_story_tick()
        except Exception as e:
            logger.warning("scheduler cycle %d: analyst story pass failed: %s", cycle, e)
        # 4d) FreeRADIUS telemetry poll (read-only; returns fast when the
        # radius config is disabled). Own guard: a MariaDB hiccup must never
        # suppress the analyst passes or the digest.
        try:
            owctl.radius_poll()
        except Exception as e:
            logger.warning("scheduler cycle %d: radius poll failed: %s", cycle, e)
        # 5) sleep until the next cycle, measured from the CYCLE START
        #    (monotonic): a slow audit pass shortens the sleep instead of
        #    stretching the interval, so the configured audit_interval_min
        #    stays accurate regardless of fleet size (the old `slept += 5`
        #    loop drifted by the full pass duration every cycle). Sleep in
        #    small chunks so shutdown (SIGTERM/Ctrl-C) stays responsive.
        try:
            interval_min = max(5, int(owctl.get_setting("audit_interval_min", "30") or 30))
        except Exception:
            interval_min = 30
        deadline = cycle_started + interval_min * 60
        while time.monotonic() < deadline and not owctl._shutdown_event.is_set():
            time.sleep(min(5, max(0.1, deadline - time.monotonic())))
    logger.info("scheduler stopped (cycle %d)", cycle)
