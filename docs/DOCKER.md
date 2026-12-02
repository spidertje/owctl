# Running owctl with Docker

> **Status: verified** (2026-12-02, Docker Engine 29.10.1 + compose v5.8.1,
> linux/amd64): image builds, container reaches `healthy`, the smoke contract
> in `scripts/smoke_docker.sh` passes 5/5, cert SANs follow `OWCTL_SSL_CN`,
> and the data volume survives restarts. The bare-metal venv install in the
> README stays fully supported (and is how the .179 host runs).

**Compose tag gotcha:** `docker-compose.yml` builds its image under the tag
`owctl:local`. `docker build -t owctl .` creates a *different* tag that
compose will not pick up. After changing code, rebuild the compose image
with `docker compose build` (or `docker compose up -d --build`).

## What you need

- Docker Engine 20.10+ (or any Docker Desktop) with the compose plugin.
- Any Linux box that can reach your OpenWrt routers over SSH/LuCI — amd64,
  arm64 and arm/v7 all work (Raspberry Pi fine). Build on the target machine
  and you automatically get its architecture.
- Nothing else: owctl has no database server, no npm, no build step.

## Build and run

```bash
git clone https://github.com/spidertje/owctl.git
cd owctl
docker build -t owctl .
docker compose up -d
```

Then open `https://<this-host>:8090`. The first visit shows a **setup
screen**: choose an admin password (server-enforced minimum length). That's the whole install.

Want proof before you trust it? The image ships a test stage that runs
owctl's full suite (in-process mock OpenWrt e2e + every `checks_*.py`):

```bash
docker build --target test .
```

If anything fails, the build aborts non-zero. Expect several minutes.

## The one volume

Everything owctl persists lives in `/data` (the `owctl-data` volume in the
compose file):

- `owctl.db` — your users, devices, and **encrypted device credentials**
- the **server SSH keypair** that `push-key` installed on your routers
- `cert.pem` / `key.pem` — the self-signed TLS pair
- `backups/` — config dumps of your routers

Losing the volume means losing logins **and** the SSH key your routers
trust. Back it up like you would back up a router config:

```bash
docker run --rm -v owctl-data:/data -v "$PWD":/backup alpine \
  tar czf /backup/owctl-data-backup.tar.gz -C /data .
```

## Set the cert name (common gotcha)

The self-signed certificate's SubjectAltNames come from `OWCTL_SSL_CN`
(comma-separated): IP literals become IP SANs, names become DNS SANs, and
the first name is the CN. The compose file ships a placeholder — set it to
the address you actually type in the browser, e.g.:

```yaml
environment:
  OWCTL_SSL_CN: "192.168.1.50,owctl"
```

Change it → `docker compose up -d` again (the cert is regenerated only if
absent, so delete `data/cert.pem|key.pem` in the volume or recreate it to
force regeneration). Or bring your own CA-signed pair with
`OWCTL_SSL_CERT` / `OWCTL_SSL_KEY` pointing at files mounted into the
container.

## Protect credentials properly

Device credentials are encrypted at rest with an **AES-256-GCM** key. Where
that key comes from depends on `OWCTL_CRED_KEY`:

- **Set** → the key lives in your environment, outside the volume. Best.
- **Unset** → owctl auto-generates a key and stores it *inside the
  database* — fine for casual snooping, not for a stolen backup.

**Set it before you save any device credentials, and keep it stable.**
Switching keys later makes every stored device credential silently
unreadable (they decrypt to empty — you must re-enter each device's
password; the log warning is the only clue). The same applies in reverse
if you ever remove it.

Generate a key (any 32-byte base64 value works; this generator does):

```bash
docker run --rm python:3.13-slim python -c \
  "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"
```

Put the output in the compose file's `environment:` (or a `.env` /
docker secret).

## Networking notes

- **Outbound**: the container must reach your OpenWrt boxes over SSH (22) /
  LuCI (80/443). Default bridge networking routes out fine as long as the
  docker host can see the LAN.
- **Inbound rate limiting**: behind NAT, every dashboard client appears as
  the docker gateway IP, so the per-client API rate limit becomes one
  shared bucket. Harmless in practice; if you front owctl with a reverse
  proxy, set `OWCTL_TRUST_PROXY: "1"` so limits key on the real client IP.
- **TLS is mandatory** — there is no plain-HTTP mode.

## Verify your install

```bash
OWCTL_SMOKE_PW=<min-8-char-admin-secret> bash scripts/smoke_docker.sh https://localhost:8090
```

Prints PASS/FAIL for: health endpoint, auth enforcement, first-boot setup,
login, and an authenticated API read. Exit code 0 = healthy install.

## Upgrading

```bash
cd owctl && git pull && docker build -t owctl . && docker compose up -d
```

Pin what you run: `git checkout v<something>` (or a commit) before
building. Migrations in the DB are forward-only and idempotent, but keep
a volume backup before any upgrade anyway.
