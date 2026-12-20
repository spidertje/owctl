<!--
  Copyright (C) 2026 spidertje

  This program is free software; you can redistribute it and/or
  modify it under the terms of the GNU General Public License
  version 2 as published by the Free Software Foundation.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program; if not, write to the Free Software
  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
-->
# owctl — OpenWrt fleet control + threat watch

> **Alpha software.** This is early, self-hosted, single-operator software.
> It runs in production on my own LAN, but expect rough edges: breaking
> changes between commits, no migration path for the data directory, and
> features landing in the order I need them. Not a supported product — use
> it if that's your trade-off, pin to a commit you trust.

Single-file backend (FastAPI) + zero-dependency dashboard. Manages multiple
OpenWrt boxes over **SSH** (primary) or the **LuCI API** (fallback), with
config-hygiene threat auditing, package upgrades, config backups, LAN sweep,
dynamic DNS, mesh WiFi, one-network WiFi roaming / WireGuard / guest VLAN, and
configurable alerting.

| | |
|---|---|
| ![Home](docs/screenshot.png) | ![Network features](docs/screenshot-net.png) |
| ![Network Map](docs/screenshot-map.png) | ![Alerting](docs/screenshot-alerts.png) |

## Philosophy

owctl exists because managing more than two OpenWrt boxes by hand is where
networks quietly decay. Every box drifts a little — a package goes stale, a
port forward gets forgotten, the clock loses sync. Nothing breaks at once;
it just gets harder to trust the fleet as a whole.

The philosophy is **one pane of glass, read by default, write with intent**:

- **Fleet, not box.** A device card, a threat list, and a network map give
  you the whole fleet at a glance. You should see "wifi-ap is drifting from
  the baseline" before you have to ssh in to find it.
- **Read-only is the safe default.** Most actions observe. Mutations are
  explicit, idempotent, and named (uci sections applied by name, re-apply
  and delete-by-name), so a repeat does not duplicate state.
- **No black box.** Config backups are real uci dumps you can restore or
  diff. Findings are named, severity-tagged, and alert once — then
  re-alert only if they disappear and come back.
- **Boring over clever.** One file, one sqlite DB, standard SSH. The
  backend is small enough to read end to end. The dashboard has no build
  step and no npm.

## Run

```bash
cd owctl
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python owctl.py                 # https://<this-host>:8090 (TLS auto-generated)
```

Useful env:
- `OWCTL_HOST` (default 0.0.0.0), `OWCTL_PORT` (default 8090)
- `OWCTL_DATA` (data dir, default ./data)
- `OWCTL_LOG` (log file, default `<data dir>/owctl.log` — rotating, 5 MB x 4)
- `OWCTL_TRUST_PROXY` — set `1` only when owctl sits behind a trusted reverse
  proxy. Then the rate limiter keys on the rightmost `X-Forwarded-For` hop
  instead of the (proxy's) TCP address. Leave unset to rate-limit by real IP.
- `OWCTL_SSL_CERT` / `OWCTL_SSL_KEY` — serve over HTTPS with your own certs.
  If both are unset, a self-signed pair is generated at first boot in the data
  dir (`data/cert.pem` / `data/key.pem`).
- `OWCTL_RATELIMIT_MAX` / `OWCTL_RATELIMIT_WINDOW` — API rate limit
  (default 120 req / 60 s per client IP).
- `OWCTL_ALLOW_OPEN` — set `1` to disable auth (dev/tests only).
- `OWCTL_SSL_CN` — comma-separated identity for the auto-generated
  self-signed cert: IP literals become IP SANs, names become DNS SANs and
  the first name is the CN (defaults include `localhost`, `owctl`,
  `owctl.local`, `127.0.0.1`, plus the bind IP when `OWCTL_HOST` is one).
  Set it to the address/name you type in the browser or you get warnings.
- `OWCTL_SSH_TRUST_ANY` — set `1` to accept ANY host key when connecting to
  devices (old behavior, breaks on re-imaged devices). Default is TOFU: the
  first key seen is pinned; a changed key fails closed with a clear error.
  Only set this if you understand the MITM trade-off.
- `OWCTL_CRED_KEY` — base64 key (AES-256-GCM) that encrypts device credentials at rest (see Security model below).

**Credential encryption**: Set `OWCTL_CRED_KEY` to a long base64 string in the environment. Without it, owctl auto-generates a key and stores it inside the data directory, so stored device credentials are obfuscated only — a DB+datadir reader can decrypt them. For real protection, keep the env key outside the data dir. The env key must be base64 decoding to **exactly 32 bytes**; a malformed or wrong-length key aborts startup (fail-closed) instead of silently storing credentials in plaintext.

### Docker (experimental)

> **Experimental.** It was built and exercised once successfully (Docker
> Engine 29.10.1 + compose v5.8.1, linux/amd64: image builds, container
> starts healthy, smoke contract 5/5, state survives restarts), but it is
> not yet the recommended install path and gets no compatibility
> guarantees. The bare-metal venv flow below remains the supported way to
> run owctl — including on the Mac mini, which does not use Docker.

```bash
git clone https://github.com/spidertje/owctl.git
cd owctl
docker build -t owctl .          # your machine's arch (amd64/arm64/arm-v7)
docker compose up -d             # state persists in the 'owctl-data' volume
open https://<this-host>:8090    # first visit sets the admin password
```

Proof-before-trust: `docker build --target test .` runs the
repo's full suite (e2e + all `checks_*.py`) inside the image and aborts on
any failure. Verify a running install with
`scripts/smoke_docker.sh` (see `docs/DOCKER.md`).

Everything owctl persists (DB, server SSH keypair, TLS cert, backups) lives
in one volume — back it up, or a lost volume means lost logins **and** the
SSH key your routers trust. `docs/DOCKER.md` has the full guide (cert SANs
via `OWCTL_SSL_CN`, `OWCTL_CRED_KEY`, networking notes, upgrades).

Design notes: `docs/AI-ANALYSER.md` — an AI log analyser for the fleet
(design draft only, not implemented).

## Security model

- **Auth is always enforced** on `/api/*` via **password login only**
  (`POST /api/auth/login`) → a 24h session token sent as
  `Authorization: Bearer <token> On first boot the dashboard shows a
  **setup screen** (no username): choose an admin password and confirm it —
  submitted to `POST /api/auth/setup`, which seeds the `admin` account and
  returns a session. `GET /api/auth/status` reports `needs_setup` so the UI
  picks the right screen. After setup, the normal username/password sign-in
  applies. Two roles: `admin` (everything) and `observer` (read-only).
  There is no bearer-token back-door.
- **Users**: `GET/POST /api/users`, `PUT/DELETE /api/users/{uid}`,
  `POST /api/users/me/password-change` — admin can create users with
  either role; any user can change their own password.
- **Device credentials are redacted** and encrypted at rest (AES-256-GCM):
  `GET /api/devices` returns `has_ssh_password` / `has_luci_pass` booleans,
  never the raw passwords. Set `OWCTL_CRED_KEY` (generate:
  `python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"`)
  — if it is *not* set, owctl auto-generates a key and stores it **inside the
  same data dir**, so encryption then only guards casual snooping, not a stolen
  DB/backups. Keep the env key out of the data dir for real protection. Existing
  users' passwords must be at least 8 characters (unchanged old passwords keep
  working until next change).
- **Rate limiting** (429 + `Retry-After`) protects the token endpoint from brute force.
- **Audit log**: mutating requests (POST/PUT/DELETE/PATCH) are recorded —
  method, path, client IP, timestamp, status — readable at `GET /api/audit/api`.
- **Hardening headers** on every response: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`.
- **TLS** is auto-generated (self-signed) at first boot if no certs are
  provided; override with `OWCTL_SSL_CERT` / `OWCTL_SSL_KEY`, or serve
  behind a TLS-terminating reverse proxy (Caddy/nginx).

## Dashboard tabs

| Tab | What it does |
|---|---|
| **Home** | Fleet overview: device cards with status, uptime, findings badge, pending changes, offline events. |
| **Devices** | Per-device detail: SSH/LuCI access, packages (opkg list + fleet diff), config history & restore, traffic, bandwidth, reboot, push-key, guest WiFi, WiFi clone, mesh. Subtab: **Sweep** for LAN discovery. |
| **Threats** | All findings across the fleet, severity-tagged (critical → info), acknowledge individually or in bulk. Re-audit on demand. |
| **Alerting** | Channel config (Email/SMTP, Telegram, Pushover, Discord, Webhook), minimum severity threshold, alert log, and **Digest** (scheduled summary report). |
| **Network Map** | SVG topology of devices and interconnections. |
| **Network** | Sub-sections: VLANs (discover/apply/delete), DHCP (leases, reservations, apply), DNS, QoS/SQM (fq_codel/cake), Firewall (forwards, inter-zone rules, per-zone policies), Routing (static routes, policy routes, BGP), Switch ports & map, Dynamic DNS. |
| **Device Logs** | Read `/var/log/messages` from any SSH device. |
| **Users** | Admin-only: list, create, edit, delete users; change own password. |

Global controls: **pending changes** queue (apply/revert per-device),
**drift** detection vs baseline, **rebaseline** (preview + apply),
**fleet package upgrade**, **bulk actions**, **uptime** monitor,
**offline events** feed.

## Add devices

- **Manual**: Devices tab → + Add device (name, IPv4, role, access mode).
- **Sweep**: Sweep subtab → enter `192.168.1.0/24` or `192.168.1.1-192.168.1.250`;
  live hosts come back with port hints; OpenWrt/LuCI boxes are flagged, one-click add.

Access modes:
- `ssh` — root key or password; most features (upgrades, backups, reboot, full audit).
- `luci` — LuCI web password; status + LuCI config backup + sysupgrade detection.

## QoS / SQM

QoS section (SSH devices only): read live SQM (`luci-app-sqm`) or `nft-qos`
config, then apply `{enabled, interface, download_kbps, upload_kbps, qdisc
(fq_codel|cake), ecn}` with optional package auto-install. Applies idempotently
via a named `wan` uci section, then `uci commit sqm && sqm restart`.

## Firewall

Firewall section (SSH devices only): port forwards, inter-zone rules and
per-zone default policies (input/forward). Reads live `uci show firewall`;
applies via named uci sections (idempotent re-apply + delete-by-name), then
`uci commit firewall && fw4 restart`. Saved state is tracked per device for
diffing against the live box.

![Network features](docs/screenshot-net.png)

## Threat engine

Checks per device: telnet enabled, SSH password auth, firewall default
INPUT/FORWARD=ACCEPT, NTP disabled, clock drift, outdated packages, firmware
(sysupgrade) updates, WAN down, port forwards, QoS (SQM) not enabled, DNS
misconfiguration, DHCP misconfig, WiFi/mesh issues, guest WiFi exposure,
switch port issues, routing anomalies, traffic anomalies, offline/heartbeat,
dyndns staleness, backup freshness, config drift from baseline, and obsolete
packages. New findings fire alerts once, re-alert if they disappear and
return. Scheduler re-audits every 30 min (configurable in code via
`audit_interval_min`).

## Alerting

Dashboard (always on), plus optional channels:
- **Email** (SMTP)
- **Telegram** (bot token + chat_id)
- **Pushover** (user key + app token)
- **Discord** (webhook URL)
- **JSON Webhook** (any URL)

Minimum-severity threshold configurable. **Digest** reports: `POST /api/digest`
generates a fleet-wide summary; `PUT /api/alerts/config` schedules it on a
cron expression.

## Pending changes & drift

Mutations via the UI are **staged**, not immediate: they land in a pending
queue (`GET /api/pending`, `POST /api/pending/apply`). Each device tracks its
baseline config; `GET /api/drift` shows what has changed since the last
rebaseline. `GET /api/rebaseline/preview` + `POST /api/rebaseline/apply`
accept the current state as the new baseline.

## Dynamic DNS

`GET /api/dyndns` lists configured ddns entries; `POST /api/dyndns` adds one;
`POST /api/dyndns/{eid}/force` triggers an immediate update;
`DELETE /api/dyndns/{eid}` removes.

## One-network features

The newer endpoints treat the whole fleet as a single logical device:

- **WiFi roaming** — `POST /api/wifi/roam` enables 802.11k/v/r fast roaming and
  BSS transition on every AP interface of every SSH device in one call
  (`POST /api/wifi/roam/delete` removes the options); `GET /api/wifi/roam` shows
  the per-AP state and `GET /api/wifi/stations` returns a network-wide client map
  (which station sits on which radio, with signal). The threat engine flags
  `wifi_roam_mismatch` when APs disagree about 802.11r.
- **WireGuard fabric** — `GET /api/wireguard` shows interfaces/peers per device;
  `POST /api/wireguard/interface|peer|delete` manage them; `POST /api/wireguard/link`
  builds a mutual router↔AP tunnel in one call — keys are generated on the devices
  themselves and never stored on the server. Error paths redact key-shaped strings.
- **Guest network** — `POST /api/guest-network/apply` creates the guest VLAN
  (switch ports + subnet + DHCP), the guest SSID on every AP, and firewall
  isolation (guest zone, deny forward) as one idempotent fleet operation;
  `GET /api/guest-network` shows the spec + per-device realization,
  `POST /api/guest-network/remove` tears it down. The threat engine flags
  `guest_not_isolated` when a guest SSID is bridged into LAN.
- **Station/clone integration** — `POST /api/devices/{did}/wifi-clone` accepts
  `"roam": true` to apply roaming options to the cloned interfaces on the target.

## WLAN identity telemetry (FreeRADIUS, P1)

When a FreeRADIUS 3.2 server (schema in its MariaDB) fronts the Wi-Fi, owctl
can watch it **read-only**: it never touches auth, it only SELECTs.
`owctl/radius.py` polls `radpostauth` (watermarked) and `radacct` and emits
findings into `radius_findings`: first-seen Wi-Fi identities (MEDIUM),
auth-failure storms per identity (HIGH), and accounting from NAS IPs that
are not registered owctl devices (LOW). Findings feed the normal alert
channels via `fire_alert` under the pseudo-device name `freeradius`.

- `GET/PUT /api/radius/config` — host/port/user/database + password
  (encrypted at rest, `enc.v1.`; empty in a PUT keeps the stored one),
  thresholds, enabled flag. DB host must resolve private/LAN
  (`OWCTL_RADIUS_ALLOW_CLOUD=1` vetoes). PUT/probe/poll are admin-only.
- `POST /api/radius/config/test` — connect + verify the stock schema tables.
- `POST /api/radius/poll` — run one poll now (scheduler does it each cycle).
- `GET /api/radius/status` · `GET /api/radius/findings` ·
  `GET /api/radius/sessions` (open sessions straight from `radacct`) ·
  `GET /api/radius/authlog` (recent decisions from `radpostauth`).

P1 is telemetry only: identity provisioning (radcheck/radreply, VLAN reply
attributes) and quarantine actions are later phases.

## Testing

A self-contained end-to-end harness (`tests/test_e2e.py`) stands up an in-process
paramiko SSH server (password + SFTP) and an HTTP server emulating LuCI, then
drives the real code paths (gather over both backends, threat audit, push-key,
backup, large-output exec, error messaging). No real router or network needed:

```bash
.venv/bin/python tests/test_e2e.py     # 56 checks; exits non-zero on any failure
```

## Notes on the LuCI backend

- The LuCI RPC endpoint is **`/rpc`** (not `/cgi-bin/luci/rpc`, which 404s).
- Scheme (http/https) is auto-detected by probing ports 443 then 80; override
  with an explicit `luci_port` if LuCI runs elsewhere.
- LuCI access is read-mostly: status, sysupgrade detection, `opkg` list,
  config backup. Upgrades/reboot/SSH-key-push require the `ssh` backend.

## Files

- `owctl.py` — backend (94 API routes, scheduler, threat engine)
- `static/index.html` — dashboard (8 tabs, no build step)
- `tests/test_e2e.py` — in-process mock-device test harness
- `tests/checks_*.py` — ~60 focused integration checks (one per feature)
- `data/` — sqlite DB, config backups, TLS certs, created at runtime

## Install via Hermes Agent

A Hermes Agent (this TUI or any profile with a terminal) can set this up on a
LAN machine in one pass. Give it the repo and it will run:

```bash
# on the LAN machine
git clone https://github.com/spidertje/owctl.git
cd owctl
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python owctl.py            # dashboard on https://<host>:8090
```

Hermes-friendly run modes (terminal tool):
- Foreground while working: `terminal(command="cd owctl && .venv/bin/python owctl.py", background=true)` — the agent then opens `https://<host>:8090` via the browser tool, adds devices, pushes SSH keys, and configures alerting through the UI or the JSON API.
- Persistent daemon: see **ROBUSTNESS.md** — `./launch.sh` (any OS, auto-restart on crash), `com.spidertje.owctl.plist` (macOS launchd), or `owctl.service` (Linux systemd). The app also logs to `<data dir>/owctl.log` (rotating), serves `GET /api/health` for liveness, auto-backs up the DB each cycle, and exits with a human-readable reason (exit code 2/3/4) on a bad start instead of a bare traceback.

Agent workflow after boot:
1. `POST /api/devices` per box (or `POST /api/sweep` with a `spec` like `192.168.1.0/24`).
2. `POST /api/devices/{id}/test` to verify credentials surface immediately.
3. `POST /api/devices/{id}/push-key` so subsequent access is key-only.
4. `POST /api/devices/{id}/check` to run the threat audit; review `GET /api/findings`.
5. `PUT /api/alerts/config` to enable Email / Telegram / Pushover / Discord / Webhook channels.
6. Auth is password-login only: `POST /api/auth/setup` on first boot sets the
   admin password and returns a 24h session token; send it as
   `Authorization: Bearer <token> on subsequent `/api/*` calls.
