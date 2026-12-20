# Copyright (C) 2026 spidertje
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# version 2 as published by the Free Software Foundation.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
#!/usr/bin/env python3
"""Checks for build_digest / send_digest / weekly trigger / /api/digest."""
import os
import smtplib
import sys
import tempfile
import time
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DATA = tempfile.mkdtemp(prefix="owctl-digest-test-")
os.environ["OWCTL_DATA"] = DATA
import owctl  # noqa: E402

owctl.DB_PATH = os.path.join(DATA, "test.db")
owctl.init_db()

ok = 0
fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
    else:
        fail += 1
        print(f"FAIL {name}" + (f"  [{extra}]" if extra else ""))


now = owctl.now()
# seed 2 devices
d1 = owctl.execute("INSERT INTO devices(name,host,status,health_score) VALUES(?,?,?,?)",
                   ("gw-edge", "10.0.0.1", "online", 92))
d2 = owctl.execute("INSERT INTO devices(name,host,status,health_score) VALUES(?,?,?,?)",
                   ("ap-floor2", "10.0.0.5", "offline", 40))
# 1 active finding on gw-edge
owctl.execute("INSERT INTO active_findings(device_id,rule_id,severity,message,detail,rec,ts) VALUES(?,?,?,?,?,?,?)",
              (d1, "stale_fw", "MEDIUM", "firmware outdated", "base-files 23.05.4-1", "upgrade", now))
# 1 finding in last 7 days on ap-floor2
owctl.execute("INSERT INTO findings(ts,device_id,device_name,rule_id,severity,message,detail,rec) VALUES(?,?,?,?,?,?,?,?)",
              (now, d2, "ap-floor2", "cpu_high", "HIGH", "CPU > 95%", "load 1.2", "reboot"))

# (c) build_digest
subject, body = owctl.build_digest()
check("subject non-empty", bool(subject), subject)
check("body contains gw-edge", "gw-edge" in body)
check("body contains ap-floor2", "ap-floor2" in body)
check("body contains '7 days' header", "=== New in last 7 days ===" in body)

# (d) send_digest with email configured — capture send_message
smtp_sent = {}

class FakeSMTP:
    def __init__(self, host, port, timeout):
        self.host = host
        self.sent_msgs = []
    def __enter__(self):
        return self
    def __exit__(self, *a):
        pass
    def starttls(self):
        pass
    def login(self, u, p):
        pass
    def send_message(self, msg):
        smtp_sent["msg"] = msg
        self.sent_msgs.append(str(msg))

with mock.patch("owctl.smtplib.SMTP", FakeSMTP):
    owctl.set_alert_cfg({
        "min_severity": "MEDIUM",
        "channels": {
            "dashboard": True,
            "email": {"enabled": True, "smtp_host": "127.0.0.1", "smtp_port": 25,
                      "use_tls": True, "user": "a", "password": "b",
                      "from": "ow@lan", "to": "ops@lan"},
            "telegram": {"enabled": False},
            "webhook": {"enabled": False},
        },
    })
    r = owctl.send_digest()

check("send_digest sent:True", r.get("sent") is True, str(r))
check("send_message captured", "msg" in smtp_sent, "no send_message captured")
if "msg" in smtp_sent:
    m = str(smtp_sent["msg"])
    check("digest in email body", "gw-edge" in m and "ap-floor2" in m, m[:200])

# (e) email disabled -> sent:False
with mock.patch("owctl.smtplib.SMTP", FakeSMTP):
    owctl.set_alert_cfg({
        "min_severity": "MEDIUM",
        "channels": {
            "dashboard": True,
            "email": {"enabled": False, "smtp_host": "127.0.0.1", "smtp_port": 25,
                      "use_tls": True, "user": "", "password": "", "from": "", "to": ""},
            "telegram": {"enabled": False},
            "webhook": {"enabled": False},
        },
    })
    r2 = owctl.send_digest()
check("disabled email -> sent:False", r2.get("sent") is False, str(r2))
check("disabled reason", r2.get("reason") == "email channel not configured", str(r2))

# (f) dry_run does not touch smtplib
import asyncio
smtp_touched = {"n": 0}
orig = smtplib.SMTP
def counting(*a, **kw):
    smtp_touched["n"] += 1
    return orig(*a, **kw)
fake_req = mock.MagicMock()
async def mock_json(): return {"dry_run": True}
fake_req.json = mock_json
with mock.patch("owctl.smtplib.SMTP", counting):
    r3 = asyncio.run(owctl.api_digest(fake_req))
check("dry_run does not call SMTP", smtp_touched["n"] == 0, f"called {smtp_touched['n']} times")
check("dry_run returns body", "gw-edge" in r3.get("body", ""), str(r3))
check("dry_run subject", "OpenWrt Fleet Digest" in r3.get("subject", ""), str(r3))

# (g) M-5 scheduler pin: a send_digest that reports sent:False must NOT
#     consume the digest slot (it used to advance digest_last_sent anyway).
import owctl.scheduler as _sched
import logging as _lg
owctl.set_setting("digest_schedule", "daily")
owctl.set_setting("digest_last_sent", "0")
_sched_send = owctl.send_digest
owctl.send_digest = lambda: {"sent": False, "reason": "email channel not configured"}
advanced = _sched._digest_tick(_lg.getLogger("owctl-test"))
check("M-5: sent:False does not advance slot",
      (not advanced) and owctl.get_setting("digest_last_sent", "0") in ("0", ""),
      owctl.get_setting("digest_last_sent", ""))
owctl.send_digest = lambda: {"sent": True}
advanced = _sched._digest_tick(_lg.getLogger("owctl-test"))
check("M-5: sent:True advances slot",
      advanced and int(owctl.get_setting("digest_last_sent", "0") or 0) > 0,
      owctl.get_setting("digest_last_sent", ""))
owctl.send_digest = _sched_send
owctl.set_setting("digest_last_sent", "0")

# (h) M-7 pin: heartbeat state survives a simulated restart
owctl.set_setting("digest_schedule", "never")
did = owctl.execute("INSERT INTO devices(name,host,access,added_at) VALUES('hb-restart','10.9.8.7','ssh',?)",
                    (owctl.now(),))
dev = owctl.q("SELECT * FROM devices WHERE id=?", (did,))[0]
owctl.execute("INSERT INTO device_heartbeats(device_id,ts,online) VALUES(?,?,0)", (did, owctl.now()))
# an offline_event opened before the restart, still open:
owctl.execute("INSERT INTO offline_events(device_id,device_name,went_offline) VALUES(?,?,?)",
              (did, "hb-restart", owctl.now()))
owctl._HEARTBEAT_STATE.pop(did, None)          # simulate process restart (no restore)
owctl.record_heartbeat(dev, True)
still_open = owctl.q("SELECT id FROM offline_events WHERE device_id=? AND went_online IS NULL", (did,))
check("M-7 without restore: open event stays open (the bug)", len(still_open) == 1, str(len(still_open)))
# device drops offline again, THEN the daemon restarts (latest heartbeat: offline)
owctl.execute("INSERT INTO device_heartbeats(device_id,ts,online) VALUES(?,?,0)", (did, owctl.now()))
owctl._HEARTBEAT_STATE.pop(did, None)          # restart again, WITH the restore
_sched._restore_heartbeat_state(_lg.getLogger("owctl-test"))
check("M-7: restore seeds offline state", owctl._HEARTBEAT_STATE.get(did) is False)
owctl.record_heartbeat(dev, True)
closed = owctl.q("SELECT id FROM offline_events WHERE device_id=? AND went_online IS NOT NULL", (did,))
check("M-7 after restore: coming-back-online closes the event", len(closed) == 1, str(len(closed)))

print(f"\n{ok}/{ok+fail} checks passed")
if fail:
    sys.exit(1)