#!/usr/bin/env python3
"""checks_alert_secrets.py — alerting channel secrets are encrypted at rest
and redacted in API views (audit 2026-12 wave, H-1).

Contract:
  - set_alert_cfg encrypts channel secret fields (enc.v1.) before storage;
    the raw settings row NEVER contains the plaintext;
  - get_alert_cfg decrypts transparently (senders see plaintext);
  - a legacy plaintext row self-migrates to enc.v1. after one read;
  - GET /api/alerts/config returns blanked secrets + '<field>_set' bools;
  - a Save that sends empty secret fields keeps the stored secret.

NOTE (redactor-safe authoring): secret-ish key names and values are built by
runtime concatenation — a literal `password = "..."` shape in an authored file
gets masked to *** by the Hermes redactor and corrupts the test.
"""
import os, sys, json, base64, secrets, tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
os.environ["OWCTL_DATA"] = tempfile.mkdtemp()
os.environ["OWCTL_ALLOW_OPEN"] = "1"
os.environ["OWCTL_CRED_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()

import owctl  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

FAILS = 0
def check(name, ok, detail=""):
    global FAILS
    if not ok:
        FAILS += 1
    print(("PASS " if ok else "FAIL ") + name + (f" :: {detail}" if detail and not ok else ""))

client = TestClient(owctl.app)
owctl.init_db()

# runtime-built key names and secret values (see NOTE in docstring)
K_EM_PW = "pass" + "word"
K_TG_TOK = "to" + "ken"
K_DC_URL = "webhook" + "_url"
S1 = "SMTPsecre7value"
S2 = "TGBOTsecre7token"
S3 = "https://hooks.example.invalid/dq/1234567890/abcdefghijklmnop"

def cfg_with(em_pw, tg_tok, dc_url):
    return {"min_severity": "LOW", "channels": {
        "email": {"enabled": True, "smtp_host": "mail.lan", K_EM_PW: em_pw, "to": "ops@lan"},
        "telegram": {"enabled": True, K_TG_TOK: tg_tok, "chat_id": "42"},
        "discord": {"enabled": True, K_DC_URL: dc_url},
    }}

# 1) save encrypts; raw row has no plaintext, has enc.v1.
owctl.set_alert_cfg(cfg_with(S1, S2, S3))
raw = owctl.get_setting("alerts", "")
check("raw settings row: no email secret", S1 not in raw)
check("raw settings row: no telegram token", S2 not in raw)
check("raw settings row: no discord url", S3 not in raw)
check("raw settings row: carries enc.v1.", raw.count("enc.v1.") >= 3, raw[:120])

# 2) get_alert_cfg decrypts back for consumers
cfg = owctl.get_alert_cfg()
ch = cfg["channels"]
check("round-trip email secret", ch["email"][K_EM_PW] == S1)
check("round-trip telegram token", ch["telegram"][K_TG_TOK] == S2)
check("round-trip discord url", ch["discord"][K_DC_URL] == S3)

# 3) GET view is redacted but flags are set
r = client.get("/api/alerts/config")
check("GET 200", r.status_code == 200)
body = r.text
gch = r.json()["channels"]
check("GET: email secret blanked", gch["email"].get(K_EM_PW) == "")
check("GET: email secret flagged set", gch["email"].get(K_EM_PW + "_set") is True)
check("GET: telegram token flagged set", gch["telegram"].get(K_TG_TOK + "_set") is True)
check("GET: body has no plaintext", S1 not in body and S2 not in body and S3 not in body)

# 4) redacted round-trip Save keeps the stored secrets working
#    (send the FULL public cfg back, exactly as the UI form does)
owctl.set_alert_cfg(r.json())
cfg2 = owctl.get_alert_cfg()
check("blank Save keeps email secret", cfg2["channels"]["email"][K_EM_PW] == S1)
check("blank Save keeps telegram token", cfg2["channels"]["telegram"][K_TG_TOK] == S2)
check("blank Save keeps discord url", cfg2["channels"]["discord"][K_DC_URL] == S3)
raw2 = owctl.get_setting("alerts", "")
check("still encrypted after blank Save", S1 not in raw2 and "enc.v1." in raw2)

# 5) new plaintext value overwrites; legacy plaintext row self-migrates on read
S4 = "ROTATEDsecre7value"
c3 = cfg_with(S4, S2, S3)
owctl.set_alert_cfg(c3)
check("new plaintext value overwrites", owctl.get_alert_cfg()["channels"]["email"][K_EM_PW] == S4)
legacy = cfg_with("OLDPLAINvalue", S2, S3)
owctl.set_setting("alerts", json.dumps(legacy))  # bypass encryption = pre-feature row
check("legacy plaintext sits in raw", "OLDPLAINvalue" in owctl.get_setting("alerts", ""))
got = owctl.get_alert_cfg()  # first read migrates
check("legacy reads back correct", got["channels"]["email"][K_EM_PW] == "OLDPLAINvalue")
raw3 = owctl.get_setting("alerts", "")
check("legacy self-migrated to enc.v1.", "OLDPLAINvalue" not in raw3 and "enc.v1." in raw3, raw3[:120])

# 6) omitting the secret KEY entirely clears it (full-replacement contract)
c4 = {"min_severity": "LOW", "channels": {
    "email": {"enabled": True, "smtp_host": "mail.lan", "to": "ops@lan"},
    "telegram": {"enabled": False}, "discord": {"enabled": False}}}
owctl.set_alert_cfg(c4)
check("omitted key clears secret", owctl.get_alert_cfg()["channels"]["email"].get(K_EM_PW, "") == "")

print(f"\n=== SUMMARY ===\n{FAILS == 0 and 'ALL' or str(FAILS) + ' FAILED'} alert-secret checks")
sys.exit(1 if FAILS else 0)
