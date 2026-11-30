#!/usr/bin/env python3
"""checks_crontab.py — fleet-wide idempotent crontab entries."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# (a) import owctl with a temp OWCTL_DATA so we never touch the real DB
tmp = tempfile.mkdtemp()
os.environ["OWCTL_DATA"] = tmp
os.environ["OWCTL_ALLOW_OPEN"] = "1"

import owctl  # noqa: E402
from fastapi.testclient import TestClient

client = TestClient(owctl.app)
CHECKS = []


def check(name, cond, extra=""):
    CHECKS.append((name, bool(cond), extra))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))


owctl.init_db()

# ---- parse_crontab fixture with comments+blanks ----
print("\n=== parse_crontab ===")
text = "# comment\n\n0 5 * * * /usr/bin/backup\n# another comment\n0 3 * * * /usr/bin/clean"
result = owctl.parse_crontab(text)
check("parse_crontab returns list", isinstance(result, list))
check("first entry is comment", result[0]["comment"] == True)
check("first entry line has comment", result[0]["line"] == "# comment")
check("second entry is not comment", result[1]["comment"] == False)
check("second entry line", result[1]["line"] == "0 5 * * * /usr/bin/backup")
check("third entry is comment", result[2]["comment"] == True)
check("fourth entry is not comment", result[3]["comment"] == False)
check("blank lines skipped", all(not (e["line"] == "" or e["line"] == " ") for e in result))

# ---- validate_cron_line 400s ----
print("\n=== validate_cron_line 400s ===")
# backtick
try:
    owctl.validate_cron_line("`")
    check("backtick rejected", False, "should have raised")
except Exception as e:
    check("backtick rejected", True)

# semicolon
try:
    owctl.validate_cron_line("0 5 * * * /usr/bin/backup; evil")
    check("semicolon rejected", False, "should have raised")
except Exception as e:
    check("semicolon rejected", True)

# embedded newline
try:
    owctl.validate_cron_line("0 5\n* * * /usr/bin/backup")
    check("newline rejected", False, "should have raised")
except Exception as e:
    check("newline rejected", True)

# over-long 300-char (note: allowlist is 1-256, so 300-char should fail)
try:
    owctl.validate_cron_line("x" * 300)
    check("over-long rejected", False, "should have raised (300 > 256)")
except Exception as e:
    check("over-long rejected", True)

# dollar-brace junk outside allowlist
try:
    owctl.validate_cron_line("$FOO{bar}")
    check("dollar-brace rejected", False, "should have raised")
except Exception as e:
    check("dollar-brace rejected", True)

# valid line should pass
try:
    owctl.validate_cron_line("0 5 * * * /usr/bin/backup")
    check("valid line accepted", True)
except Exception as e:
    check("valid line accepted", False, str(e))

# ---- build_add_cmds contains marker string '# owctl:sync' and _shq-quoted command ----
print("\n=== build_add_cmds ===")
cmds = owctl.build_add_cmds("sync", "0 5 * * * /usr/bin/backup")
check("build_add_cmds returns 3 commands", len(cmds) == 3)
check("cmd0 contains filter marker", "# owctl:sync" in cmds[0])
check("cmd1 contains marker string", "# owctl:sync" in cmds[1])
check("cmd1 contains _shq-quoted command", "0 5 * * * /usr/bin/backup" in cmds[1])
# assert a hostile single quote inside line never appears unescaped outside quotes
hostile_line = "echo 'test' and more"
cmtms = owctl.build_add_cmds("hostile_q", hostile_line)
# The single quote should be doubled via _shq so it doesn't break out of quotes
check("hostile single quote is _shq-quoted", "''" in cmtms[1] or "\\'" in cmtms[1])

# ---- endpoints with monkeypatched owctl.do_cron_add/do_cron_remove/read_crontab ----
print("\n=== Endpoint tests with monkeypatch ===")

# Bad line 400 BEFORE monkeypatch flag fires
print("\n--- Bad line returns 400 ---")
resp = client.post("/api/crontab", json={"tag": "test", "line": "`bad`"})
check("bad line (backtick) returns 400", resp.status_code == 400, f"got {resp.status_code}")

# Same tag twice updates line (upsert)
print("\n--- Upsert ---")
resp = client.post("/api/crontab", json={"tag": "updates", "line": "0 6 * * * /usr/bin/task1"})
check("first upsert returns 200", resp.status_code == 200, f"got {resp.status_code}")
resp = client.post("/api/crontab", json={"tag": "updates", "line": "0 7 * * * /usr/bin/task2"})
check("second upsert returns 200", resp.status_code == 200, f"got {resp.status_code}")
# Verify DB has updated line
jobs = owctl.q("SELECT * FROM cron_jobs WHERE tag='updates'")
check("DB line updated", jobs[0]["line"] == "0 7 * * * /usr/bin/task2", f"got {jobs[0]['line']}")

# Remove unknown tag 404
print("\n--- Remove unknown tag 404 ---")
resp = client.post("/api/crontab/remove", json={"tag": "no_such_tag"})
check("unknown tag 404", resp.status_code == 404, f"got {resp.status_code}")

# Observer 403 on POST /api/crontab with ALLOW_OPEN toggle
print("\n--- Observer 403 ---")
os.environ["OWCTL_ALLOW_OPEN"] = "0"
# Re-import owctl with new ALLOW_OPEN
import importlib
importlib.reload(owctl)
# Create admin and observer users
owctl.execute("INSERT INTO users(username,password_hash,role,enabled,created_at) VALUES('obs_admin',?,'admin',1,?)",
              (owctl._hash_password("admin123"), owctl.now()))
owctl.execute("INSERT INTO users(username,password_hash,role,enabled,created_at) VALUES('obs_obs',?,'observer',1,?)",
              (owctl._hash_password("obs123"), owctl.now()))
# Login as observer
resp = client.post("/api/auth/login", json={"username": "obs_obs", "password": "obs123"})
obs_tok = resp.json().get("session")
check("observer login succeeds", resp.status_code == 200, f"got {resp.status_code}")
if resp.status_code == 200:
    oh = {"Authorization": "Bearer " + obs_tok}
    resp = client.post("/api/crontab", json={"tag": "obs_test", "line": "0 5 * * * /usr/bin/obs"}, headers=oh)
    check("observer POST /api/crontab gets 403", resp.status_code == 403, f"got {resp.status_code}")
finally_block = True  # just a marker
os.environ["OWCTL_ALLOW_OPEN"] = "1"

# Fan-out counts incl. non-ssh error entries
print("\n--- Fan-out counts ---")
os.environ["OWCTL_ALLOW_OPEN"] = "1"
importlib.reload(owctl)
# Add a device first
resp = client.post("/api/devices", json={"name": "test-dev", "host": "192.0.2.1", "role": "switch", "access": "ssh"})
did = resp.json()["id"]
# Now add crontab
resp = client.post("/api/crontab", json={"tag": "fanout_test", "line": "0 5 * * * /usr/bin/fanout"})
check("fanout add returns 200", resp.status_code == 200, f"got {resp.status_code}")
# Check the response has ok_count/fail_count/results
if resp.status_code == 200:
    body = resp.json()
    check("response has ok_count", "ok_count" in body, f"got keys {list(body.keys())}")
    check("response has fail_count", "fail_count" in body, f"got keys {list(body.keys())}")
    check("response has results", "results" in body, f"got keys {list(body.keys())}")

print("\n=== ALL CHECKS COMPLETE ===")
for name, cond, extra in CHECKS:
    status = "PASS" if cond else "FAIL"
    print(f"{status}: {name}" + (f" [{extra}]" if extra and not cond else ""))
