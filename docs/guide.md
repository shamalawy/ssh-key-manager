# SKM User & Architecture Guide

Plain-English guide to how **SKM (SSH Key Manager)** works, how to operate every feature from the web interface or `skmctl`, and how the safety and security guarantees work under the hood.

> The same guide is built directly into the web interface under **Docs** (`/docs`) with interactive filtering and offline SVG diagrams.

---

## Table of contents

1. [How SKM works (the big picture)](#1-how-skm-works-the-big-picture)
2. [Quick start: 5 steps from zero to protected](#2-quick-start-5-steps-from-zero-to-protected)
3. [Keys & key lifecycle](#3-keys--key-lifecycle)
4. [Servers, connections & connectors](#4-servers-connections--connectors)
5. [Clients (private-key destinations)](#5-clients-private-key-destinations)
6. [Deploying keys, diffs & rollback](#6-deploying-keys-diffs--rollback)
7. [Zero-downtime rotation & schedules](#7-zero-downtime-rotation--schedules)
8. [Fleet health, drift & unmanaged keys](#8-fleet-health-drift--unmanaged-keys)
9. [Security: vault, 2FA, sessions & roles](#9-security-vault-2fa-sessions--roles)
10. [Operations: backups, jobs, audit trail & webhooks](#10-operations-backups-jobs-audit-trail--webhooks)
11. [Automation: REST API, OpenAPI & `skmctl` CLI](#11-automation-rest-api-openapi--skmctl-cli)

---

## 1. How SKM works (the big picture)

Think of SSH login like a **padlock** and a **key**:

- **Servers** (targets) hold the **padlock** — the *public key* written into `authorized_keys` (or network device config / Git deploy keys).
- **Clients** (consumers) hold the **key** — the *private key* used by CI pipelines, automation scripts, or jump hosts to authenticate.

SKM manages **both halves** in one place so a rotation never leaves servers expecting a key that clients do not have yet (or removes a working key before the replacement is proven).

```mermaid
flowchart LR
    UI["Web Browser UI (HttpOnly Cookie + 2FA)"] -->|HTTPS / REST| Core["SKM Server (Single Go Binary)"]
    CLI["skmctl CLI & CI (Bearer Token skmt_...)"] -->|HTTPS / REST| Core
    Core <--> DB[("PostgreSQL (State, Audit Chain, Job Queue)")]
    Core -->|Public key only| Servers["Servers / Targets (Linux, Netdev, Git, Exec)"]
    Core -->|Private key securely| Clients["Clients / Consumers (SSH file, Vault KV, K8s, Webhook)"]
```

### Core safety rules

1. **Never removes before proving:** Rotations add the new key alongside the old one, open a brand-new SSH connection using the new private key, and only retire the old key after login succeeds.
2. **Snapshot before every write:** Before touching a server's keys, SKM saves a byte-exact snapshot with a SHA-256 checksum so rollback restores it verbatim (including removing a file that did not exist before).
3. **Manual keys stay untouched:** SKM tracks only the lines inside its own markers; hand-added keys and comments survive every deploy unchanged.
4. **Lockout guard:** SKM refuses to leave a managed login with zero working keys unless you explicitly override safety checks.

---

## 2. Quick start: 5 steps from zero to protected

The **Overview** checklist tracks these five steps automatically:

```mermaid
flowchart LR
    S1["1. Enable 2FA (Account)"] --> S2["2. Add Server & Login"]
    S2 --> S3["3. Generate or Import Key"]
    S3 --> S4["4. Preview Diff & Deploy"]
    S4 --> S5["5. Create Encrypted Backup"]
```

1. **Enrol two-factor authentication (2FA):** Open **Settings → Account**, scan the QR code in an authenticator app, and save the 10 single-use recovery codes.
2. **Add a server and login:** Open **Servers → Add server**, provide how SKM should sign in (an existing connection or a new SSH password / `.pem` key), add a managed login (such as `deploy` or `ubuntu`), then click **Check** to pin the server's SSH host key.
3. **Create or import a key:** Open **Keys** to generate a fresh `ed25519` keypair or import an existing `.pem` private key file.
4. **Deploy with a preview:** Open **Deploy**, pick your key, select the server login(s), click **Preview changes**, verify the diff, and click **Deploy**.
5. **Take an encrypted backup:** Open **Settings → Backups** and create a passphrase-encrypted archive. Store that passphrase outside SKM.

---

## 3. Keys & key lifecycle

Every SSH keypair tracks its algorithm, compliance status, generation counter, tags, expiry date, and current lifecycle state.

```mermaid
stateDiagram-v2
    [*] --> staged: Rotation generates successor
    [*] --> active: Created or imported directly
    staged --> active: Promoted after SSH verification
    active --> retiring: Replaced by successor key
    retiring --> retired: Removed from all servers
    active --> revoked: Admin revokes key
    active --> compromised: Marked compromised
    retired --> deleted: Shred encrypted private half
    revoked --> deleted: Shred encrypted private half
    compromised --> deleted: Shred encrypted private half
```

- **Supported algorithms:** `ed25519` (recommended), `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`, `rsa-3072`, and `rsa-4096`. Keys outside policy are flagged **non-compliant** automatically.
- **Generated vs Imported vs Adopted:**
  - **Generated** and **Imported** keys store encrypted private material in the SKM vault, so SKM can deploy, reveal, and rotate them automatically.
  - **Adopted** keys (found on a server during a check) store only the public half — SKM can track or remove them, but cannot deliver a private half to clients or rotate them unattended.
- **Break-glass keys:** High-privilege emergency keys require an extra permission (`key.reveal.break_glass`) to reveal.
- **Reveal & Audit:** Viewing a private key requires a stated reason, recent 2FA confirmation, and writes an audit record *before* returning any key material (fail-closed).
- **Safe deletion:** SKM refuses to delete a key while any server assignment still points to it so access cannot disappear accidentally.

---

## 4. Servers, connections & connectors

A **Server** (target) receives public keys. A **Connection** (credential) tells SKM how to log in to manage that server. **Logins** (principals) are the user accounts whose `authorized_keys` files SKM manages.

```mermaid
flowchart LR
    Conn["1. Connection (SSH key, SSH password, or API token)"] --> Pin["2. Host Key Pinning (Trust On First Check)"]
    Pin --> Driver["3. Connector (linux, netdev, git, exec)"]
    Driver --> Principals["4. Managed Logins (deploy, ubuntu, optional sudo)"]
```

- **Host Key Pinning (TOFU):** Running **Check** pins the server's SSH host key. Every later deploy or check refuses to connect if the host key changes unexpectedly — an operator must deliberately clear the pin in **Edit server** before trusting a new host key.
- **Connectors declare capabilities:**
  - `linux`: Full `authorized_keys` read, diff, snapshot, restore, optional `sudo`, custom file paths, and fresh SSH login verification.
  - `netdev`: Network device user keys (`arista_eos` tested end-to-end against EOS; `cisco_iosxe` and `juniper_junos` profiles included). Platforms that accept only one key per username (`single_key`) automatically switch rotations to *replace-and-verify* with snapshot rollback on failure.
  - `git`: Deploy keys over provider APIs using an `api_token` connection.
  - `exec`: Runs allow-listed local scripts from `SKM_EXEC_DIRS` (disabled by default; refuses symlinks, world-writable scripts, and never passes secrets on command-line flags).
- **Canaries & Tags:** Mark low-risk hosts as **canary** servers so rotations test them in Wave 1 before touching production servers. Tags control RBAC scoping, policies, and dynamic inventory exports.
- **Ansible & Nornir Inventory:** Copy ready-to-use URLs from the bottom of **Servers** (with optional `?tag=prod` filters) and pair them with a read-only API token.

---

## 5. Clients (private-key destinations)

Clients receive the **private** half of an SSH key so automated systems continue signing in seamlessly after a rotation.

```mermaid
flowchart LR
    Priv["Private Key from SKM Vault"] --> SSH["ssh_file (SSH write at mode 0600)"]
    Priv --> Vault["vault_kv (HashiCorp Vault KV v2 HTTPS)"]
    Priv --> K8s["kubernetes_secret (Kubernetes Secret API)"]
    Priv --> Hook["webhook (HTTPS JSON POST)"]
    Priv --> Drop["file_drop (Local SKM host file 0600)"]
    Priv --> Pull["env_export (Pull script / API delivery)"]
```

- **Encrypted secrets at rest:** Tokens for `vault_kv`, `kubernetes_secret`, and `webhook` clients are sealed in the SKM vault immediately on save, redacted from API responses (showing `has_secret: true`), and preserved if you edit other fields without entering a new token.
- **HTTPS & SSRF protection:** HTTP clients require `https://` by default and block loopback, private, and cloud-metadata IP ranges (`netguard`) unless explicitly allow-listed (`SKM_ALLOW_PRIVATE_OUTBOUND` / `SKM_OUTBOUND_ALLOW_CIDRS`).
- **Bulk client deploy:** Use **Deploy → Private key → clients** (with "Select all") to bind and push a key across multiple clients at once.

---

## 6. Deploying keys, diffs & rollback

Deploy converges desired assignments onto a server login using a previewable, snapshot-backed workflow:

```mermaid
flowchart LR
    Sel["1. Select Key & Logins"] --> Prev["2. Dry-Run Diff (+ / - lines)"]
    Prev --> Snap["3. Byte-Exact Snapshot + Checksum"]
    Snap --> Apply["4. Rewrite authorized_keys"]
    Apply --> Verify["5. Fresh SSH Login Proof"]
    Verify -->|Problem found| Roll["Rollback Snapshot (2FA Step-Up)"]
```

- **Additive by default:** Only adds checked assignments unless **Remove unassigned keys SKM put there (Prune)** is enabled.
- **Fresh SSH verification:** Opens a brand-new SSH connection using each deployed key so you know the server actually accepts it.
- **Plain-English states:**
  - `deployed & verified` — Present on the server and proven via SSH login test.
  - `deployed` — Written to the server (not yet login-tested).
  - `not applied` — Assigned in SKM, not yet deployed.
  - `not deployed` — Confirmed missing during a server check.
  - `failed` — Last deploy or verification returned an error.
- **Rollback:** Restores the exact snapshot captured before mutation and requires recent 2FA verification (blocked for API tokens).

---

## 7. Zero-downtime rotation & schedules

Rotations move every step into PostgreSQL and the background job queue. If the server stops halfway through, a worker resumes cleanly from the exact saved step.

```mermaid
flowchart LR
    Plan["1. Plan Rotation"] --> Approve{"Approval needed?"}
    Approve -->|Yes| Hold["Hold until Approve"] --> Wave1
    Approve -->|No| Wave1["2. Wave 1 Canaries (Stage + Verify SSH)"]
    Wave1 -->|Failure tolerance OK| Wave2["3. Wave 2 Rest of Fleet (Stage + Verify SSH)"]
    Wave1 -->|Failures exceed threshold| Abort["Abort Safely (Keep Staged Keys)"]
    Wave2 --> Clients["4. Promote Clients (Push New Private Key)"]
    Clients --> Soak["5. Soak Window (Both Keys Valid)"]
    Soak --> Retire["6. Retire Old Key Everywhere"]
```

- **Canary waves & failure tolerance:** Canary servers (or `canary_percent`) run first. If failures exceed `failure_threshold`, SKM halts before touching the rest of your fleet.
- **Clients before retirement:** SKM delivers the new private key to every linked client *before* removing the old key from servers, then holds both keys valid for the soak window (`soak_hours`).
- **Honest status:** As long as even one unreachable server still accepts the old key, that key remains `retiring` instead of falsely claiming `retired`.
- **Scheduled policies:** Under **Rotation → Schedules**, configure cron schedules (tested with live **Preview next runs**), key age cutoffs, key/target tags, algorithm overrides, and optional approval gates.

---

## 8. Fleet health, drift & unmanaged keys

Running a check inspects live servers and highlights anything out of sync or added outside SKM:

```mermaid
flowchart LR
    Check["Check Server / Fleet"] --> Diff{"Compare SKM Markers"}
    Diff -->|Match| Sync["In sync"]
    Diff -->|Missing or extra SKM keys| Drift["Out of sync (Report only or Fix automatically)"]
    Check --> Outside["Keys outside SKM markers"]
    Outside --> Disc["Listed in Unmanaged Keys"]
    Disc -->|Public key only| Adopt["Adopt (Track & Remove)"]
    Disc -->|Expected host key| Ignore["Ignore (Mark Known)"]
```

- **Reconcile modes per server:** `Report only` (flag drift in UI & alerts), `Fix automatically` (re-converge through the normal snapshot-protected deploy engine), or `Disabled`.
- **Single-server & fleet checks:** Fleet checks run asynchronously in the background job queue; single-server checks show missing/unexpected/unmanaged counts immediately on **Fleet health**.

---

## 9. Security: vault, 2FA, sessions & roles

SKM uses envelope encryption plus strict session and role controls:

```mermaid
flowchart LR
    KEK["Master KEK (In Server Memory Only)"] -->|Wraps| DEK["Random Per-Row DEK"]
    DEK -->|AES-256-GCM + Row UUID AAD| Data["Sealed Key, Connection Secret, or Client Token"]
```

- **Envelope encryption & row binding (AAD):** Moving encrypted bytes from one database row to another fails decryption automatically. Rotating the master KEK in **Settings → Vault** only rewraps DEKs without touching key ciphertexts.
- **Sessions & passwords:**
  - Passwords are hashed with **Argon2id** (with per-hash parameters and dummy work on unknown usernames to prevent timing leaks).
  - Browser sessions use **`HttpOnly; SameSite=Lax`** cookies (never stored in `localStorage`).
  - Changing your password automatically revokes all your other active sessions, and **Settings → Account** lets you view and revoke individual sessions at any time.
- **TOTP 2FA & Step-up:** Users enroll their own TOTP authenticator (never forced by another account, though an admin can reset a lost phone) and receive 10 single-use hashed recovery codes. Sensitive routes (`reveal`, `rollback`, backup create/download/restore, `rotate-kek`) require fresh 2FA verification and reject API tokens completely.
- **5 Built-in Roles & Tag Scopes:** `admin`, `engineer`, `operator`, `auditor`, and `viewer`, combined with tag scopes (`scopes`) that restrict users or `skmt_...` API tokens to matching servers/keys.

---

## 10. Operations: backups, jobs, audit trail & webhooks

```mermaid
flowchart LR
    E1["Audit #1 (prev: 000)"] -->|"SHA-256 chain"| E2["Audit #2 (prev: hash 1)"]
    E2 -->|"SHA-256 chain"| E3["Audit #3 (prev: hash 2)"]
    Core["SKM Event Bus"] -->|"SSE /events/stream"| UI["Live UI Refresh (Zero Idle Polling)"]
    Core -->|"HMAC X-SKM-Signature"| WH["Webhook Delivery + Retries + Replay"]
```

- **Encrypted backups (`Settings → Backups`):** Protected under their own Argon2id + AES-256-GCM passphrase so you can verify decryption offline, download archives (step-up gated), and restore into a fresh install (existing keys are skipped so old backups can never resurrect a revoked key; file-path restores are strictly confined inside `SKM_BACKUP_DIR` even across symlinks).
- **PostgreSQL job queue (`Settings → Jobs`):** Multiple instances pull jobs with `FOR UPDATE SKIP LOCKED`, heartbeats, and dead-worker lease recovery; a PostgreSQL advisory lock guarantees only one instance runs scheduled policies at once. Supports type/state filtering, live log following, cancellation, and dead/failed job retry.
- **Audit trail (`Settings → Audit trail`):** Append-only at the Postgres trigger level *and* cryptographically hash-chained. Filter by action, actor, resource type, outcome, or date range, export JSON or CSV, and verify chain integrity (`audit verify`).
- **Webhooks (`Settings → Notifications`):** Configure custom HTTP headers, send a test event anytime, inspect status codes/responses, and replay failed deliveries.

---

## 11. Automation: REST API & `skmctl` CLI

Both the web interface and `skmctl` call the exact same REST endpoints generated from SKM's route table.

- **OpenAPI 3.1 JSON:** `GET /api/v1/openapi.json`
- **Self-contained HTML docs:** `GET /api/v1/docs` (no external assets)
- **Interactive UI API Reference:** **Settings → API** (with filter, query/body schemas, response codes, and copyable `curl` commands)

### Quick `skmctl` reference

| Task | Example command |
|---|---|
| Sign in | `skmctl --server http://localhost:8090 login -u admin` |
| Manage keys | `skmctl keys list` · `create` · `import -f key.pem` · `edit` · `revoke` · `delete` · `reveal --reason "..."` |
| Manage servers | `skmctl targets list` · `add web-01 --address 10.0.0.5` · `edit` · `delete` · `probe <id>` |
| Manage logins | `skmctl targets logins list\|add\|edit\|delete ...` |
| Connections | `skmctl credentials list\|add\|edit\|delete ...` (secrets via `--secret-file` or `SKM_CREDENTIAL_SECRET`) |
| Clients | `skmctl clients list\|add\|edit\|deliver\|rebind\|delete ...` |
| Deploy & Diff | `skmctl deploy --target <id> --principal <id> --dry-run` (omit `--dry-run` to apply) |
| Rotate | `skmctl rotate start <key-id> --canary-percent 10 --soak-hours 24 --wait` |
| Drift & Discovery | `skmctl drift scan` · `skmctl drift list` · `skmctl drift adopt <id> --name ...` |
| Webhooks | `skmctl webhooks list\|add\|enable\|disable\|test\|deliveries\|replay\|delete ...` |
| Audit & Backup | `skmctl audit list\|verify` · `skmctl backup create\|verify\|restore` |
| Scripting output | Pass `--json` on any command for machine-readable output |
