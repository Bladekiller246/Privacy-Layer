# 04 — Deployment Guide

> **Written for someone who has never deployed anything.** If you know what a
> reverse proxy is, skim §3 and jump to §5. If you don't, start at §1 and read
> straight through — every term is explained where it first appears.
>
> By the end you will have PrivacyLayer running on the internet, with HTTPS, on
> a real domain, that survives a reboot.

---

## Contents

1. [What "deploying" actually means](#1-what-deploying-actually-means)
2. [What has to run, and where](#2-what-has-to-run-and-where)
3. [Vocabulary you'll need](#3-vocabulary-youll-need)
4. [Choosing where to host](#4-choosing-where-to-host)
5. [**Path A — Simplest: one server, Docker Compose**](#5-path-a--simplest-one-server-docker-compose)
6. [Path B — Managed platform (least ops)](#6-path-b--managed-platform-least-ops)
7. [Path C — Kubernetes (only when you need it)](#7-path-c--kubernetes-only-when-you-need-it)
8. [The status list belongs on a CDN](#8-the-status-list-belongs-on-a-cdn)
9. [Deploying the smart contract](#9-deploying-the-smart-contract)
10. [Deploying the mobile app](#10-deploying-the-mobile-app)
11. [Secrets: the part people get wrong](#11-secrets-the-part-people-get-wrong)
12. [CI/CD: deploying automatically](#12-cicd-deploying-automatically)
13. [Monitoring and backups](#13-monitoring-and-backups)
14. [Environment checklist](#14-environment-checklist)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. What "deploying" actually means

Right now, PrivacyLayer runs **on your laptop**. You type a command, a server
starts, and it's reachable at `http://localhost:4001`. Two problems:

1. **`localhost` means "this computer."** Nobody else can reach it.
2. **When you close the terminal or reboot, it stops.**

Deploying means putting the same code on a computer that:
- is always on,
- has a public address on the internet,
- has a **domain name** (`issuer.privacylayer.example` instead of an IP),
- uses **HTTPS** (encrypted — the padlock in the browser),
- restarts automatically if it crashes.

That's it. Everything below is detail on how.

---

## 2. What has to run, and where

PrivacyLayer is not one thing. Six pieces, with genuinely different needs:

| # | Piece | What it is | Where it goes |
|---|---|---|---|
| 1 | **Issuer service** | Node/Express, port 4001 | A server |
| 2 | **Consent manager** | Node/Express, port 4002 | A server |
| 3 | **Trust registry** | Node/Express, port 4003 | A server |
| 4 | **Status list** | A static file the issuer generates | **A CDN** (§8) |
| 5 | **Anchor contract** | Solidity | **A blockchain** (§9) |
| 6 | **Wallet app** | React Native | **App stores** (§10) |

Plus, once Phase 2 of the production plan lands:

| 7 | **Database** | Postgres or SQLite | Managed database, or a file on the server |

**A useful realisation:** items 1–3 are ordinary, small Node web services. If you
can deploy a Node app, you can deploy PrivacyLayer. The unusual parts (4, 5, 6)
each have their own well-trodden path.

---

## 3. Vocabulary you'll need

**Server / VPS / instance** — a computer you rent, that's always on. "VPS" =
Virtual Private Server. Costs a few dollars a month for a small one.

**IP address** — a server's numeric address, like `203.0.113.42`. Works, but
nobody memorises it.

**Domain name** — `privacylayer.example`. You buy one from a *registrar* (~$10–15
a year).

**DNS** — the system mapping domain names to IP addresses. You add a **record**:
- **A record**: domain → IPv4 address
- **CNAME record**: domain → another domain

**Subdomain** — `issuer.privacylayer.example`. Free once you own the domain, and
you'll want several.

**Port** — a numbered door on a server. Our services use 4001–4003 internally.
The public internet uses **443** for HTTPS.

**Reverse proxy** — a program sitting in front of your services. Someone requests
`https://issuer.privacylayer.example`; the proxy terminates HTTPS and forwards to
`localhost:4001`. **This is how you get one public HTTPS address per service
without running three separate HTTPS setups.** Caddy and Nginx are the common
choices.

**TLS certificate** — the file proving your domain is really yours; it's what
makes HTTPS work. **Let's Encrypt** issues them free. Caddy gets them
automatically, which is why this guide uses Caddy.

**Docker** — packages an app with everything it needs into an **image**. A running
image is a **container**. Solves "it works on my machine."

**Docker Compose** — describes several containers in one YAML file and runs them
together with one command.

**CDN (Content Delivery Network)** — copies static files to servers worldwide so
they're fast everywhere and don't hit your server.

**Environment variable** — configuration passed to a program from outside, so
secrets aren't in the code. Our `ISSUER_SEED` etc.

**CI/CD** — automation that tests and deploys your code when you push to git.

---

## 4. Choosing where to host

| Option | Cost/month | Difficulty | Good for |
|---|---|---|---|
| **One VPS + Docker Compose** | $6–20 | ⭐⭐ Easy | **Start here.** Pilot, demo, first customers |
| **Managed platform** (Railway, Render, Fly.io) | $0–30 | ⭐ Easiest | No ops at all; less control |
| **Cloud VMs** (AWS EC2, GCP CE) | $15–100 | ⭐⭐⭐ Medium | When you need cloud KMS anyway |
| **Kubernetes** (EKS/GKE) | $100+ | ⭐⭐⭐⭐⭐ Hard | Real scale, real ops team |
| **Serverless** (Lambda/Cloud Run) | Usage-based | ⭐⭐⭐ Medium | ⚠️ See warning below |

**⚠️ Serverless warning:** serverless functions are *stateless* and start fresh.
Our services hold state in memory today (see [`../MEMORY.md`](../MEMORY.md) §7.2),
so serverless would break them badly — every request could hit a fresh process
with an empty Merkle log. **After** persistence lands, serverless becomes viable
for the stateless read paths. Not before.

**Recommendation: Path A.** One VPS, Docker Compose, Caddy for HTTPS. It's
cheap, understandable, debuggable, and handles far more traffic than a pilot
needs. Move to Kubernetes when you have an SRE, not before.

**Where geographically?** For an Indian product, choose a region in or near India
(Mumbai regions exist on AWS, GCP, Azure, DigitalOcean, Hetzner has Singapore).
Lower latency, and **data residency may become a compliance requirement under
DPDP** — worth checking before you're locked in.

---

## 5. Path A — Simplest: one server, Docker Compose

Complete walkthrough. Assumes nothing.

### Step 1 — Buy a domain

Any registrar. Assume you bought `privacylayer.example`.

### Step 2 — Rent a server

DigitalOcean, Hetzner, Linode, Vultr — any is fine. Choose:
- **Ubuntu 24.04 LTS**
- **2 GB RAM minimum** (4 GB comfortable)
- A region near your users

Note the **IP address** you're given. Say `203.0.113.42`.

### Step 3 — Point DNS at the server

At your registrar's DNS settings, add **A records**:

| Type | Name | Value |
|---|---|---|
| A | `issuer` | `203.0.113.42` |
| A | `consent` | `203.0.113.42` |
| A | `registry` | `203.0.113.42` |
| A | `demo` | `203.0.113.42` |

All point to the same server — the reverse proxy routes by hostname.

Wait 5–30 minutes, then verify:
```bash
ping issuer.privacylayer.example
```
If it shows your IP, DNS is working. **Don't proceed until it does** — Let's
Encrypt will fail without it.

### Step 4 — Log into the server

```bash
ssh root@203.0.113.42
```

### Step 5 — Basic hardening (do this before anything else)

```bash
# Update everything
apt update && apt upgrade -y

# Create a non-root user (never run services as root)
adduser privacylayer
usermod -aG sudo privacylayer

# Firewall: allow only SSH, HTTP, HTTPS
ufw allow OpenSSH
ufw allow 80
ufw allow 443
ufw enable

# Automatic security updates
apt install -y unattended-upgrades
dpkg-reconfigure -plow unattended-upgrades
```

> **Note the ports.** 4001–4003 are **not** opened. The services are reachable
> only from inside the server; the proxy is the sole public entrance. That is
> deliberate and correct.

### Step 6 — Install Docker

```bash
curl -fsSL https://get.docker.com | sh
usermod -aG docker privacylayer
```
Log out and back in as `privacylayer`.

### Step 7 — Get the code

```bash
git clone https://github.com/Bladekiller246/Privacy-Layer.git
cd Privacy-Layer
```

### Step 8 — Create a Dockerfile

Doesn't exist yet. Create `Dockerfile` in the repo root:

```dockerfile
# Multi-stage build: install deps once, produce a lean runtime image.
FROM node:22-slim AS base
WORKDIR /app

# Copy manifests first so Docker caches the dependency layer —
# changing source code then doesn't trigger a full reinstall.
COPY package.json package-lock.json ./
COPY packages/*/package.json ./packages/
COPY apps/*/package.json ./apps/

# Workspaces need the real directory structure to link correctly.
COPY . .
RUN npm ci --omit=dev --ignore-scripts

# Never run as root inside a container.
USER node

# Which service to start is chosen at runtime via SERVICE.
ENV NODE_ENV=production
CMD ["sh", "-c", "node --import tsx $SERVICE"]
```

> **Why `--ignore-scripts`:** it skips package postinstall scripts. Slightly
> safer supply-chain posture, and it avoids native build steps we don't need in
> production (`ganache` is a dev-only dependency).

### Step 9 — Create the Compose file

`docker-compose.yml` in the repo root:

```yaml
services:
  issuer:
    build: .
    restart: unless-stopped
    environment:
      SERVICE: packages/issuer-service/src/server.ts
      PORT: 4001
      NODE_ENV: production
      BASE_URL: https://issuer.privacylayer.example
      ISSUER_NAME: "KJ Somaiya"
      ISSUER_SEED: ${ISSUER_SEED}
      ISSUER_ADMIN_TOKEN: ${ISSUER_ADMIN_TOKEN}
      ISSUER_DID_METHOD: web
      ISSUER_DID_WEB_AUTHORITY: issuer.privacylayer.example
      ISSUER_ALLOWED_ORIGINS: https://demo.privacylayer.example
    expose: ["4001"]          # visible to other containers, NOT the internet

  consent:
    build: .
    restart: unless-stopped
    environment:
      SERVICE: packages/consent-manager/src/server.ts
      PORT: 4002
      NODE_ENV: production
      CONSENT_ALLOWED_ORIGINS: https://demo.privacylayer.example
    expose: ["4002"]

  registry:
    build: .
    restart: unless-stopped
    environment:
      SERVICE: packages/trust-registry/src/server.ts
      PORT: 4003
      NODE_ENV: production
      REGISTRY_SEED: ${REGISTRY_SEED}
      REGISTRY_ADMIN_TOKEN: ${REGISTRY_ADMIN_TOKEN}
      REGISTRY_ALLOWED_ORIGINS: https://demo.privacylayer.example
    expose: ["4003"]

  demo:
    build: .
    restart: unless-stopped
    environment:
      SERVICE: apps/demo-web/src/server.ts
      PORT: 4000
      NODE_ENV: production
    expose: ["4000"]

  caddy:
    image: caddy:2-alpine
    restart: unless-stopped
    ports: ["80:80", "443:443"]     # the ONLY public ports
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data              # stores TLS certificates
      - caddy_config:/config

volumes:
  caddy_data:
  caddy_config:
```

> **`REGISTRY_SEED` assumes you've done
> [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §3.3.** Without it the
> registry mints a new DID on every restart — including every deploy — which
> breaks every cached snapshot signature. **Do that fix before deploying.**

### Step 10 — Create the Caddyfile

`Caddyfile` in the repo root. **This is where HTTPS happens automatically:**

```caddyfile
issuer.privacylayer.example {
	reverse_proxy issuer:4001
}

consent.privacylayer.example {
	reverse_proxy consent:4002
}

registry.privacylayer.example {
	reverse_proxy registry:4003
}

demo.privacylayer.example {
	reverse_proxy demo:4000
}
```

Twelve lines. Caddy sees these domains, requests Let's Encrypt certificates,
installs them, renews them forever, and redirects HTTP→HTTPS. **This is why the
guide uses Caddy rather than Nginx** — with Nginx this step is a page of config
plus a certbot cron job.

### Step 11 — Generate secrets

```bash
node -e "console.log('ISSUER_SEED=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('REGISTRY_SEED=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('ISSUER_ADMIN_TOKEN=' + require('crypto').randomBytes(32).toString('hex'))"
node -e "console.log('REGISTRY_ADMIN_TOKEN=' + require('crypto').randomBytes(32).toString('hex'))"
```

Put the output in a `.env` file next to `docker-compose.yml`:

```bash
nano .env      # paste the four lines
chmod 600 .env # only your user can read it
```

**⚠️ `.env` must never be committed.** `.gitignore` already excludes it — verify
with `git status` before every commit.

**⚠️ Back up `ISSUER_SEED` somewhere safe and offline.** Lose it and **every
credential you have ever issued stops verifying, permanently.** There is no
recovery. Write it down, store it in a password manager, put a copy somewhere
physically separate.

### Step 12 — Start everything

```bash
docker compose up -d --build
```

`-d` = detached (runs in the background). First build takes a few minutes.

### Step 13 — Verify

```bash
docker compose ps          # all should say "running"
docker compose logs -f     # watch the logs; Ctrl+C to stop watching

curl https://issuer.privacylayer.example/health
curl https://consent.privacylayer.example/health
curl https://registry.privacylayer.example/health
```

Each should return JSON with `"ok": true`. Open
`https://demo.privacylayer.example` in a browser — you should see the demo, with
a padlock.

**Check the did:web document works**, since `ISSUER_DID_METHOD=web` is set:
```bash
curl https://issuer.privacylayer.example/.well-known/did.json
```
This is the file that makes `did:web:issuer.privacylayer.example` resolvable.
**It must be served over real HTTPS** — that's the entire security argument for
did:web.

### Step 14 — Updating later

```bash
cd Privacy-Layer
git pull
docker compose up -d --build
```

Rebuilds and restarts with near-zero downtime. §12 automates this.

---

## 6. Path B — Managed platform (least ops)

If you'd rather not manage a server: **Railway, Render, or Fly.io**.

The trade-off is real: less control, less debuggability, and you're on their
pricing curve — but zero server maintenance.

**General shape (all three are similar):**
1. Connect your GitHub repository.
2. Create one service per component.
3. Set the start command per service:
   ```
   node --import tsx packages/issuer-service/src/server.ts
   ```
4. Add environment variables in their dashboard (they encrypt them at rest).
5. They provide a domain and HTTPS automatically; add custom domains in settings.

**Things to check before committing:**
- Does the plan sleep idle services? (Fine for a demo, **not** for an issuer that
  wallets contact.)
- Is there a region near your users?
- Can you get a managed Postgres alongside, for when persistence lands?
- Can you export and leave? (Avoid lock-in on infrastructure this central.)

---

## 7. Path C — Kubernetes (only when you need it)

**You do not need Kubernetes yet.** Signals that you actually do:

- Multiple regions
- Autoscaling from real traffic variation
- A team that already runs Kubernetes
- Enterprise customers contractually requiring it

Until then it multiplies your operational surface for no benefit.

**When you do go:** one Deployment + Service per component, an Ingress with
cert-manager for TLS, Secrets from a cloud secret manager (not raw K8s Secrets,
which are only base64-encoded), and HorizontalPodAutoscalers.

**⚠️ Rate limiter caveat:** the in-memory limiter in
[`service-hardening`](../packages/service-hardening/src/index.ts) is
**per-process**, so N pods means N× the effective limit. The code says so
explicitly. With Kubernetes autoscaling, move to a shared (Redis) limiter or your
admin-endpoint protection silently weakens as you scale.

---

## 8. The status list belongs on a CDN

The status list is the **most-fetched thing** in the entire system — every
verification downloads it — and it is a **static file**. Serving it from the
issuer wastes resources and, worse, **lets the issuer see who is checking**,
which undermines the herd-privacy property it exists to provide.

**Do this:**
1. Have the issuer write the encoded list to object storage (S3, R2, GCS) whenever
   it changes.
2. Put a CDN in front (CloudFront, Cloudflare, Fastly).
3. Point `statusListCredential` at the CDN URL.
4. Cache aggressively — minutes, not seconds. Revocation latency of a few minutes
   is an acceptable, documented trade-off.

**Privacy note:** the CDN now sees requester IPs instead of you. That's an
improvement (the CDN doesn't know what a credential is), but not perfect. Survey
entry #135 (Oblivious HTTP) closes the remaining gap and is genuinely practical.

**Bandwidth reality:** a 131,072-bit list gzips to roughly a few KB. Even at
millions of verifications, CDN cost is trivial. **This is the architecture paying
off** — it's cheap precisely because it holds no personal data.

---

## 9. Deploying the smart contract

**First, ask whether you need it.** The anchor contract provides tamper-evidence
for the consent log root and the registry version. It is genuinely optional for a
pilot — everything works without it. Survey #93 (KERI) is worth reading before
you commit to a chain at all.

**If you're deploying it:**

### Testnet first (always)

```bash
cd packages/contracts
forge build
forge test -vvv                # must pass

export DEPLOYER_PRIVATE_KEY=0x...
export AMOY_RPC_URL=https://rpc-amoy.polygon.technology
forge script script/Deploy.s.sol --rpc-url amoy --broadcast
```

You need test MATIC from the Amoy faucet (free).

Note the deployed address, then set on all services:
```
ANCHOR_RPC_URL=https://rpc-amoy.polygon.technology
ANCHOR_DEPLOYER_PRIVATE_KEY=0x...
ANCHOR_CONTRACT_ADDRESS=0x...
```

**All three or none** — [`anchorClientOptionsFromEnv`](../packages/anchor-client/src/index.ts)
throws on partial configuration, deliberately.

### Mainnet

Same, with `--rpc-url polygon` and real MATIC.

**Before mainnet:**
- [ ] Contract audited (it's small and dependency-free, which makes this cheap)
- [ ] `forge test` and Slither clean — **and CI actually blocking on Slither**
      (today it's `continue-on-error: true`, contradicting `docs/04`)
- [ ] Deployer key in a KMS, **not** an env var
- [ ] Ownership transferred to a **multisig**, not one person's key
- [ ] Deployment verified on the block explorer

**Cost:** deployment is a one-off gas fee; anchoring is one transaction per batch
(hourly, say), not per event. On Polygon this is very small — again, a direct
consequence of only storing 32-byte commitments.

---

## 10. Deploying the mobile app

### One-time setup

- **Google Play:** developer account, one-off fee
- **Apple:** developer account, annual fee, and **you need a Mac** for iOS builds
  (or a cloud Mac service / EAS Build)

### Building with Expo EAS (easiest path)

```bash
cd apps/wallet
npm install -g eas-cli
eas login
eas build:configure
eas build --platform android --profile production
eas build --platform ios --profile production
eas submit --platform android
eas submit --platform ios
```

EAS builds in the cloud, so **you don't need a Mac for iOS**. That alone usually
justifies it.

### What will slow you down

- **First review takes 1–2 weeks** and often includes a rejection. Budget for it.
- **Both stores scrutinise identity + biometric apps** more heavily.
- **Data safety declarations** (Play) and **privacy nutrition labels** (Apple) are
  detailed. The good news: your answers are mostly "we don't collect that,"
  which is unusual and easy to defend — just have the architecture documentation
  ready.
- **Export/encryption declarations** are required in both stores.
- **Test on real low-end devices**, not just an emulator. For the Indian market,
  a ₹10,000 Android is the device that matters.

---

## 11. Secrets: the part people get wrong

### The rule

**A secret must never be in git, in a log, in an error message, or in a screenshot.**

### Where secrets should live, by stage

| Stage | Where | Notes |
|---|---|---|
| Local dev | `.env` file, gitignored | Fine |
| Small deployment | `.env` on the server, `chmod 600` | Acceptable |
| **Production** | **Cloud KMS / secret manager** | Required |

### Every secret in this system

| Secret | Controls | If leaked |
|---|---|---|
| `ISSUER_SEED` | The issuer's identity | **Attacker can issue any credential from that institution.** Catastrophic |
| `REGISTRY_SEED` | The registry's identity | Attacker can sign fake trust snapshots |
| `ISSUER_ADMIN_TOKEN` | Offer creation, revocation | Attacker mints and revokes at will |
| `REGISTRY_ADMIN_TOKEN` | Who counts as a trusted issuer | **The trust root of the whole system** |
| `ANCHOR_DEPLOYER_PRIVATE_KEY` | On-chain anchoring | Attacker writes false anchors; drains gas |

### Rotation

Have a documented procedure for each **before** you need it:

- **Admin tokens:** easy — generate a new one, update config, restart. Do it
  quarterly.
- **`REGISTRY_SEED`:** harder — the DID changes, so verifiers must learn the new
  one. Needs did:webvh (#90) to be smooth.
- **`ISSUER_SEED`:** hardest — every existing credential was signed by the old
  key. **Requires did:webvh key history so verifiers can validate old
  credentials against the old key.** Plan this before you need it, not during an
  incident.

### Immediate improvement available

Both admin tokens are **bearer secrets** — anyone holding the string can use it.
Survey #115 (DPoP) binds a token to a key the client proves possession of, making
a stolen token useless. That's a worthwhile upgrade for production.

---

## 12. CI/CD: deploying automatically

`.github/workflows/deploy.yml`:

```yaml
name: Deploy

on:
  push:
    branches: [main]

jobs:
  test:
    uses: ./.github/workflows/ci.yml     # never deploy untested code

  deploy:
    needs: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Deploy over SSH
        uses: appleboy/ssh-action@v1
        with:
          host: ${{ secrets.DEPLOY_HOST }}
          username: ${{ secrets.DEPLOY_USER }}
          key: ${{ secrets.DEPLOY_SSH_KEY }}
          script: |
            cd ~/Privacy-Layer
            git pull
            docker compose up -d --build
            docker compose ps
```

Add `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_SSH_KEY` under **Settings → Secrets and
variables → Actions**.

**`needs: test` is the important line.** It means a failing test blocks the
deploy. For an identity system, that is not optional.

**Later, add:** a staging environment that deploys first, a manual approval gate
for production, and a documented rollback (`git checkout <previous>` +
`docker compose up -d --build`).

---

## 13. Monitoring and backups

### Minimum viable monitoring

**Uptime checks** (free tiers exist — UptimeRobot, Better Stack):
- `https://issuer.privacylayer.example/health` every minute
- Same for consent and registry
- Alert by email/SMS on failure

**Disk space** — the consent log grows forever (append-only, by design). Alert at
80%.

**Certificate expiry** — Caddy renews automatically, but alert anyway. Expired
certs are a classic outage.

### Backups

Once persistence lands:

```bash
# /home/privacylayer/backup.sh
#!/bin/bash
set -euo pipefail
DATE=$(date +%Y%m%d-%H%M%S)
DEST=/home/privacylayer/backups
mkdir -p "$DEST"

docker compose exec -T consent sqlite3 /data/consent.db ".backup '/tmp/c.db'"
docker cp "$(docker compose ps -q consent)":/tmp/c.db "$DEST/consent-$DATE.db"

# Encrypt before it leaves the machine
gpg --encrypt --recipient backup@privacylayer.example "$DEST/consent-$DATE.db"
rm "$DEST/consent-$DATE.db"

# Off-site
rclone copy "$DEST" remote:privacylayer-backups

# Keep 30 days locally
find "$DEST" -name "*.gpg" -mtime +30 -delete
```

```bash
chmod +x backup.sh
crontab -e
# 0 2 * * * /home/privacylayer/backup.sh >> /home/privacylayer/backup.log 2>&1
```

**⚠️ Then actually restore from one.** Pick a random backup, restore it into a
clean environment, run the test suite against it. **An untested backup is not a
backup** — most teams discover theirs is broken during the incident it was meant
to prevent. Do this drill quarterly.

---

## 14. Environment checklist

Before you call a deployment done:

### Configuration
- [ ] `NODE_ENV=production` on every service
- [ ] `ISSUER_SEED` set (**production refuses to start without it** — that's
      [`resolveIssuerSeed`](../packages/issuer-service/src/issuer.ts) doing its job)
- [ ] `REGISTRY_SEED` set (after implementing §3.3 of doc 02)
- [ ] Both admin tokens set and unique
- [ ] `BASE_URL` matches the real public URL
- [ ] `*_ALLOWED_ORIGINS` set for any browser client
- [ ] Anchor vars all-or-nothing

### Network
- [ ] Only ports 80/443 publicly reachable
- [ ] HTTPS working with a valid certificate on every subdomain
- [ ] HTTP redirects to HTTPS
- [ ] `/.well-known/did.json` served correctly if using did:web
- [ ] Firewall enabled

### Security
- [ ] Services do **not** run as root
- [ ] `.env` is `chmod 600` and not in git
- [ ] SSH uses keys, not passwords; root login disabled
- [ ] Automatic security updates on
- [ ] Secrets backed up offline (especially `ISSUER_SEED`)

### Operations
- [ ] `restart: unless-stopped` on every container
- [ ] Uptime monitoring configured with alerts
- [ ] Backups running **and one restore tested**
- [ ] Deploy and rollback procedures written down

### Verification
- [ ] All health endpoints return `ok: true` over HTTPS
- [ ] Admin endpoints return **401 without** a token and **200 with** one
- [ ] Rate limiting engages (send 12 rapid bad-token requests; expect 429s)
- [ ] Security headers present (`curl -D -` and check CSP, `x-frame-options`)
- [ ] The demo works end to end from a different machine

---

## 15. Troubleshooting

**`docker compose up` fails to build**
Check Node version in the Dockerfile matches `.nvmrc` (22). Read the actual error
— it's usually a missing file in the COPY step.

**Health check returns "connection refused"**
Container isn't running or crashed. `docker compose ps`, then
`docker compose logs <service>`. Most common cause: a missing required env var —
and the services fail loudly and clearly about this by design.

**Caddy won't get a certificate**
1. Does DNS actually point here? `dig issuer.privacylayer.example`
2. Are ports 80 and 443 open? Let's Encrypt needs 80 for validation.
3. `docker compose logs caddy` — it explains the failure clearly.
4. Rate-limited by Let's Encrypt? Use their staging endpoint while testing.

**Admin endpoint returns 503, not 401**
That's the fail-closed design working: the token env var isn't set, so the
endpoint is **disabled**. Set `ISSUER_ADMIN_TOKEN` / `REGISTRY_ADMIN_TOKEN`.

**Issuer refuses to start in production**
`ISSUER_SEED is required in production`. Working as intended — an issuer whose
DID changes on restart invalidates every credential it ever issued. Set the seed.

**Credentials stopped verifying after a deploy**
Almost certainly the issuer DID changed. Either `ISSUER_SEED` wasn't set, or it
changed between deploys. **This is why it must be backed up.**

**Cached registry snapshots stopped verifying after a deploy**
The registry DID changed — see [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
§3.3. Implement `REGISTRY_SEED`.

**Everything works locally but not deployed**
Compare environment variables. `docker compose config` shows the resolved values
(with secrets — don't paste that anywhere).

**`npm` commands fail on your local machine with a path error**
An `&` in the repository's absolute path. See [`../MEMORY.md`](../MEMORY.md) §5.0.
Unrelated to deployment, but it will confuse you at the worst moment.

---

## Where to go next

→ **[`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md)** —
now that it's running, who uses it and who pays.
