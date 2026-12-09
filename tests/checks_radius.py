#!/usr/bin/env python3
"""checks_radius.py — P1 FreeRADIUS telemetry (owctl/radius.py).

Pins:
1. normalize_radius_user: MAC forms (bare/colon/hyphen/realm), names kept,
   12-hex-chars-as-MAC heuristic.
2. reject_burst_counts thresholding; radius_unknown_nas set logic.
3. Config surface: validation 400 branches (public host, bad names, bad
   port), clamps; password at rest is enc.v1. only; empty password in a PUT
   keeps the stored one; public GET never echoes it.
4. config/test probe: schema-visible ok vs missing-table failure.
5. Poll against a fake MariaDB: watermark batching, first-seen identity
   MEDIUM, reject storm HIGH, unknown NAS LOW, dedup on re-poll,
   alert_log bookkeeping via the pseudo-device row.
6. sessions/authlog read-through rows; 400 unconfigured; 502 with readable
   detail on connect failure.
7. Roles: observer may read config/findings/status but not PUT config,
   probe, or poll.
"""

import json
import os
import sys
import tempfile
from datetime import datetime
from pathlib import Path

tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = os.path.join(tmp, "data")
# NOTE: OWCTL_ALLOW_OPEN deliberately NOT set — every call carries a bearer
# header, and the role/401 pins below need real auth enforcement.

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import owctl  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

owctl.init_db()
client = TestClient(owctl.app)

PASS = FAIL = 0


def check(label, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {label}")
    else:
        FAIL += 1
        print(f"FAIL {label} :: {detail}")


# runtime-built secrets: never a secret-shaped literal on disk (redactor-safe)
DB_PW = ("rad" + "telem11pw") * 2
ADMIN_PW = ("adm" + "inpw99") * 2
OBS_PW = ("obs" + "1pw11x") * 2

# ── 0. sessions + roles fixtures ──────────────────────────────────────────
r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PW})
check("first-boot login seeds admin", r.status_code == 200, r.text[:120])
AH = {"Authorization": "Bearer " + r.json().get("session", "")}
r = client.post("/api/users", json={"username": "obs1", "password": OBS_PW,
                                    "role": "observer"}, headers=AH)
check("observer user created", r.status_code == 200, r.text[:120])
r = client.post("/api/auth/login", json={"username": "obs1", "password": OBS_PW})
check("observer login", r.status_code == 200, r.text[:120])
OH = {"Authorization": "Bearer " + r.json().get("session", "")}

# ── 1. pure: identity normalization ───────────────────────────────────────
for raw in ("AABBCCDDEEFF", "AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff",
            "AABB-CCDDEEFF@iecava.lan"):
    kind, subj = owctl.normalize_radius_user(raw)
    check(f"normalize mac {raw}", kind == "mac" and subj == "aa:bb:cc:dd:ee:ff",
          f"{kind},{subj}")
check("normalize keeps names", owctl.normalize_radius_user("philip-laptop@wlan") ==
      ("user", "philip-laptop"))
check("12-hex user classifies as mac (pinned heuristic)",
      owctl.normalize_radius_user("abcdef123456")[0] == "mac")

# ── 2. pure: reject grouping + unknown NAS ────────────────────────────────
rows = ([{"username": "AA:BB:CC:DD:EE:FF", "reply": "Access-Reject"}] * 4 +
        [{"username": "brute", "reply": "Access-Reject"}] * 5)
out = owctl.reject_burst_counts(rows, 5)
check("burst threshold keeps only >=5", out == [("brute", 5)], str(out))
check("burst counts macs under one identity",
      owctl.reject_burst_counts(rows, 4) == [("brute", 5), ("aa:bb:cc:dd:ee:ff", 4)],
      str(owctl.reject_burst_counts(rows, 4)))
check("unknown_nas filters registered",
      owctl.radius_unknown_nas(["192.168.55.2", "10.9.9.9", None],
                               {"192.168.55.2"}) == ["10.9.9.9"])

# ── 3. fake MariaDB (single choke point: owctl._radius_conn) ──────────────
FAKE_POSTAUTH = [
    {"id": 1, "username": "AABBCCDDEEFF", "reply": "Access-Accept",
     "authdate": datetime(2026, 12, 9, 3, 0, 0)},
    {"id": 2, "username": "philip-laptop", "reply": "Access-Accept",
     "authdate": datetime(2026, 12, 9, 3, 1, 0)},
    {"id": 3, "username": "brute", "reply": "Access-Reject",
     "authdate": datetime(2026, 12, 9, 3, 2, 0)},
]
REJECT_WINDOW = [{"username": "brute", "reply": "Access-Reject"}] * 5 + \
                [{"username": "philip-laptop", "reply": "Access-Reject"}] * 2
FAKE_NAS = [{"nasipaddress": "192.168.55.2"}, {"nasipaddress": "10.9.9.9"}]
FAKE_SESSIONS = [{"username": "AABBCCDDEEFF",
                  "callingstationid": "AA-BB-CC-DD-EE-FF",
                  "nasipaddress": "192.168.55.2",
                  "acctstarttime": datetime(2026, 12, 9, 2, 58, 0),
                  "framedipaddress": "192.168.55.77",
                  "acctsessiontime": 120, "acctinputoctets": 10,
                  "acctoutputoctets": 20}]
FAKE_COUNTS = {"radcheck": 1, "radreply": 1, "nas": 0, "clients": 2,
               "radpostauth": 3, "radacct": 1}
CONN_ERROR = [False]
CONNECTED_CFG = []


class FakeCursor:
    def __init__(self):
        self.rows = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, args=()):
        s = " ".join(sql.split())
        if "AS n FROM" in s:
            t = s.split("`")[1]
            n = FAKE_COUNTS.get(t)
            if n is None:
                raise RuntimeError(f"no such table {t}")
            self.rows = [{"n": n}]
        elif "FROM radpostauth WHERE id >" in s:
            self.rows = [x for x in FAKE_POSTAUTH if x["id"] > args[0]][:args[1]]
        elif "Access-Reject' AND authdate" in s:
            self.rows = list(REJECT_WINDOW)
        elif "DISTINCT nasipaddress" in s:
            self.rows = list(FAKE_NAS)
        elif "WHERE acctstoptime IS NULL" in s:
            self.rows = list(FAKE_SESSIONS)
        elif "FROM radpostauth ORDER BY id DESC" in s:
            self.rows = list(reversed(FAKE_POSTAUTH))
        else:
            raise RuntimeError("unplanned SQL: " + s[:80])

    def fetchall(self):
        return [dict(x) for x in self.rows]

    def fetchone(self):
        return dict(self.rows[0]) if self.rows else None


class FakeConn:
    def cursor(self):
        return FakeCursor()

    def close(self):
        pass


def fake_conn(cfg):
    CONNECTED_CFG.append(dict(cfg))
    if CONN_ERROR[0]:
        raise RuntimeError("connection refused")
    return FakeConn()


owctl._radius_conn = fake_conn

# ── 4. config surface (before any config exists) ──────────────────────────
r = client.get("/api/radius/sessions", headers=AH)
check("sessions 400 unconfigured", r.status_code == 400, r.text[:120])
r = client.get("/api/radius/config", headers=AH)
check("config GET defaults", r.status_code == 200 and
      r.json()["config"]["enabled"] is False and
      r.json()["config"]["password_set"] is False, r.text[:160])
body = r.json()["config"]
check("config GET never echoes the secret", "password" not in body, str(body))

bad = dict(body, host="8.8.8.8", user="owctl_ro", database="radius")
r = client.put("/api/radius/config", json=bad, headers=AH)
check("public DB host refused (LAN pin)", r.status_code == 400 and
      "private/LAN" in r.text, r.text[:160])
r = client.put("/api/radius/config", json=dict(body, database="bad name!"), headers=AH)
check("bad database name 400", r.status_code == 400, r.text[:160])
r = client.put("/api/radius/config", json=dict(body, port=99999), headers=AH)
check("bad port 400", r.status_code == 400, r.text[:160])

GOOD = dict(body, enabled=True, host="192.168.55.41", user="owctl_ro",
            database="radius", password=DB_PW, reject_threshold=5)
r = client.put("/api/radius/config", json=GOOD, headers=AH)
check("config PUT ok", r.status_code == 200 and r.json()["ok"], r.text[:160])
raw = owctl.q("SELECT value FROM settings WHERE key='radius_cfg'")[0]["value"]
check("password at rest is enc.v1. only", DB_PW not in raw and "enc.v1." in raw,
      raw[:120])
r = client.put("/api/radius/config", json=dict(GOOD, password=""), headers=AH)
check("empty password in PUT keeps stored",
      r.json()["config"]["password_set"] is True, r.text[:120])
r = client.put("/api/radius/config", json=dict(GOOD, reject_threshold=1), headers=AH)
check("threshold clamped to >=2",
      r.json()["config"]["reject_threshold"] == 2, r.text[:160])
r = client.put("/api/radius/config", json=GOOD, headers=AH)
check("config restored (threshold 5)", r.json()["config"]["reject_threshold"] == 5,
      r.text[:120])

# disabled poll skips without touching the DB
owctl.set_radius_cfg(dict(GOOD, enabled=False))
r = client.post("/api/radius/poll", headers=AH)
check("disabled poll skips", r.status_code == 200 and
      r.json().get("skipped") == "disabled", r.text[:120])
owctl.set_radius_cfg(GOOD)

# ── 5. probe (config/test) ────────────────────────────────────────────────
r = client.post("/api/radius/config/test", headers=AH)
j = r.json()
check("probe ok with stock schema", j.get("ok") is True and
      j.get("tables", {}).get("radpostauth") == 3, r.text[:200])
saved = dict(FAKE_COUNTS)
FAKE_COUNTS["radacct"] = None
r = client.post("/api/radius/config/test", headers=AH)
check("probe fails on missing radacct with readable error",
      r.json().get("ok") is False and "radacct" in r.json().get("error", ""),
      r.text[:200])
FAKE_COUNTS.update(saved)
check("probe used the decrypted pw", CONNECTED_CFG and
      CONNECTED_CFG[-1]["password"] == DB_PW,
      str(CONNECTED_CFG[-1].get("password") if CONNECTED_CFG else None))

# ── 6. poll end-to-end over the fake DB ───────────────────────────────────
did = owctl.execute("INSERT INTO devices(name,host,access,added_at) VALUES(?,?,?,?)",
                    ("ap1", "192.168.55.2", "ssh", owctl.now()))
alerts_before = owctl.q("SELECT COUNT(*) AS n FROM alert_log WHERE device='freeradius'")[0]["n"]
r = client.post("/api/radius/poll", headers=AH)
j = r.json()
check("poll1 ok, 3 postauth rows", j.get("ok") is True and j.get("postauth_rows") == 3,
      r.text[:200])
# MEDIUM new mac + MEDIUM new user + HIGH brute storm + LOW unknown nas
check("poll1 four fresh findings", j.get("new_findings") == 4, r.text[:200])
check("watermark advanced to 3", owctl.get_setting("radius_postauth_wm", "") == "3",
      owctl.get_setting("radius_postauth_wm", ""))
fr = client.get("/api/radius/findings", headers=AH).json()["findings"]
rules = {(x["rule_id"], x["subject"]) for x in fr}
check("new-identity findings (mac + user)",
      ("radius_new_identity", "aa:bb:cc:dd:ee:ff") in rules and
      ("radius_new_identity", "philip-laptop") in rules, str(rules))
check("reject storm HIGH for >=threshold identity",
      ("radius_reject_storm", "brute") in rules and
      not any(x["rule_id"] == "radius_reject_storm" and x["subject"] == "philip-laptop"
              for x in fr), str(rules))
check("unknown NAS LOW (10.9.9.9 only)",
      ("radius_unknown_nas", "10.9.9.9") in rules and
      ("radius_unknown_nas", "192.168.55.2") not in rules, str(rules))
sevs = {x["rule_id"]: x["severity"] for x in fr}
check("severities: MEDIUM/HIGH/LOW",
      sevs == {"radius_new_identity": "MEDIUM", "radius_reject_storm": "HIGH",
               "radius_unknown_nas": "LOW"}, str(sevs))
r = client.post("/api/radius/poll", headers=AH)
check("poll2: watermark empty + dedup (0 new findings)",
      r.json().get("ok") is True and r.json().get("postauth_rows") == 0 and
      r.json().get("new_findings") == 0, r.text[:200])
alerts_after = owctl.q("SELECT COUNT(*) AS n FROM alert_log WHERE device='freeradius'")[0]["n"]
check("alert_log fired once per fresh finding", alerts_after - alerts_before == 4,
      f"{alerts_before} -> {alerts_after}")
st = client.get("/api/radius/status", headers=AH).json()
check("status: 3 seen, 4 findings, last_poll ok",
      st["seen_identities"] == 3 and st["findings"] == 4 and
      st["last_poll"].get("ok") is True, json.dumps(st)[:200])

# ── 7. read-through endpoints + error paths ───────────────────────────────
sess = client.get("/api/radius/sessions", headers=AH).json()["sessions"]
check("live sessions read-through", len(sess) == 1 and
      sess[0]["username"] == "AABBCCDDEEFF", json.dumps(sess)[:200])
alog = client.get("/api/radius/authlog", headers=AH).json()["authlog"]
check("authlog read-through newest first", len(alog) == 3 and alog[0]["id"] == 3,
      json.dumps(alog)[:200])
CONN_ERROR[0] = True
r = client.get("/api/radius/authlog", headers=AH)
check("authlog 502 with readable detail on connect failure",
      r.status_code == 502 and "radius DB query failed" in r.text, r.text[:200])
CONN_ERROR[0] = False

# ── 8. roles ──────────────────────────────────────────────────────────────
check("observer may GET config", client.get("/api/radius/config", headers=OH).status_code == 200)
check("observer may GET findings", client.get("/api/radius/findings", headers=OH).status_code == 200)
check("observer may GET status", client.get("/api/radius/status", headers=OH).status_code == 200)
check("observer may GET sessions", client.get("/api/radius/sessions", headers=OH).status_code == 200)
check("observer may NOT PUT config",
      client.put("/api/radius/config", json=GOOD, headers=OH).status_code == 403)
check("observer may NOT probe",
      client.post("/api/radius/config/test", headers=OH).status_code == 403)
check("observer may NOT poll",
      client.post("/api/radius/poll", headers=OH).status_code == 403)
check("unauthenticated radius endpoints 401",
      client.get("/api/radius/findings").status_code == 401)

print(f"\n=== SUMMARY ===\n{PASS}/{PASS + FAIL} checks passed")
import sys as _sys
_sys.exit(1 if FAIL else 0)
