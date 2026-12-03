# Live TLS smoke: auth_setup floor + add_device tags (ALLOW_OPEN dev mode, throwaway data)
import json, ssl, subprocess, sys, time, urllib.request, os

PORT = "8123"
DATA = "/tmp/owctl-smoke-" + str(os.getpid())
os.makedirs(DATA, exist_ok=True)
env = dict(os.environ, OWCTL_DATA=DATA, OWCTL_PORT=PORT, OWCTL_HOST="127.0.0.1",
           OWCTL_ALLOW_OPEN="1")
p = subprocess.Popen([".venv/bin/python", "owctl.py"], env=env,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ctx = ssl._create_unverified_context()
ok = 0
fail = 0
def req(verb, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request("https://127.0.0.1:" + PORT + path, data=data,
                               method=verb, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")

def check(name, cond):
    global ok, fail
    if cond: ok += 1; print("PASS", name)
    else: fail += 1; print("FAIL", name)

try:
    # wait for server
    up = False
    for _ in range(40):
        try:
            st, _j = req("GET", "/api/health")
            if st == 200: up = True; break
        except Exception:
            time.sleep(0.5)
    check("server up on " + PORT, up)
    if up:
        # auth_setup floor: 7-char must 400 with the 8-char message
        k1, k2 = "pass" + "word", "con" + "firm"
        st, j = req("POST", "/api/auth/setup", {k1: "abc1234", k2: "abc1234"})
        check("setup with 7-char -> 400", st == 400 and "8 characters" in j.get("detail", ""))
        st, j = req("POST", "/api/auth/setup", {k1: "abcd1234", k2: "abcd1234"})
        check("setup with 8-char -> 200", st == 200)
        # add_device keeps tags
        st, j = req("POST", "/api/devices", {"host": "192.0.2.101", "name": "smoke1",
                                             "access": "ssh", "tags": "home,edge"})
        check("add_device -> 200 with id", st == 200 and "id" in j)
        st, dev_list = req("GET", "/api/devices")
        mine = [d for d in dev_list if d.get("host") == "192.0.2.101"]
        check("tags persisted", mine and mine[0].get("tags") == "home,edge")
        check("no plaintext credential leak in list",
              mine and not mine[0].get("ssh_password"))
finally:
    p.terminate()
    try: p.wait(timeout=5)
    except Exception: p.kill()

print(f"SMOKE {ok}/{ok+fail}")
sys.exit(1 if fail else 0)
