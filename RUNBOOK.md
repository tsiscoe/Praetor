# Operational Runbook — Praetor (`praetor`)

**Repository:** `https://github.com/tsiscoe/Praetor.git`  
**Stack:** Pure Rust 2024 Workspace (`praetor` v0.3.0: `praetor-core`, `praetor-win32-cage`, `praetor-hook`, `praetor-gate`, `praetor-reaper`, `praetor-assay`) + SQLite WAL + Ed25519 / BLAKE3 / XChaCha20-Poly1305 + Ratatui v0.30 + Windows-latest CI  
**Last Verified:** 2026-12-16  
**Owner:** tsiscoe / Security Fleet Operations  
**Estimated Total Time:** 15–25 minutes (workspace build, keygen/roster, gate/hook/reaper/assay arming, verification)

---

## 1. Operational Mental Model

Praetor is a four-binary counter-agent defense fleet for Windows hosts. Five of the six workspace crates forbid unsafe code entirely, isolating all Win32 process-tree and socket FFI inside a single audited cage. `praetor-gate` authenticates LAN wake traffic, `praetor-hook` blocks hostile PreToolUse payloads and wraps untrusted handoffs, `praetor-assay` scans binaries and Python environments for supply-chain tampering, and `praetor-reaper` monitors outbound TCP egress, hunts canary hits, and freezes/evicts rogue PID trees.

### Core Technical Components

| Component | Mechanism | Threat Closed |
| :--- | :--- | :--- |
| **`praetor-core` & `praetor-win32-cage`** | Pure-Rust `Ed25519` cluster roster, `BLAKE3` body digests, replay nonce cache, and `XChaCha20-Poly1305` baseline snapshots; Win32 FFI cage (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, CreationTime-pinned lineage, `SuspendThread` + `TerminateProcess`, `GetExtendedTcpTable`). | Rogue process-tree survival, PID reuse races, unauthorized outbound TCP egress |
| **`praetor-gate` & `praetor-hook`** | Zero-framework Tokio HTTP/1.1 reverse proxy enforcing `X-Praetor-Envelope` wakes and per-peer `429` lockouts; fail-closed 256 KiB JSON/duplicate-key (`CWE-436`) PreToolUse AST firewall with UTF-16LE `-EncodedCommand` decoding and `<UNTRUSTED_HANDOFF_DATA>` wrapping. | LAN CSRF/wake spoofing (`VEC-01`), prompt-injected handoffs and encoded PowerShell payloads (`VEC-02`, `VEC-03`) |
| **`praetor-reaper` & `praetor-assay`** | `Taggant` `Elligator2` loopback canary listener (`watch-canary`), baseline drift rollback (`sweep`), PE32/PE32+ embedded-PE/RWX/ABE scanner (`scan-binary`), `uv` PEP 376 `RECORD` auditor (`audit-env`), and hook topology auditor (`audit-hooks`). | Persistence tampering, canary probing (`VEC-05`, `VEC-06`), supply-chain/binary implants |

---

## 2. Staleness Tracking

| Watched File | Check Command | Affects |
| :--- | :--- | :--- |
| `Cargo.toml` | `git log -1 --format="%h %ci" -- Cargo.toml` | Workspace members, fleet crate pins |
| `Cargo.lock` | `git log -1 --format="%h %ci" -- Cargo.lock` | Locked crate versions, `cargo audit` |
| `crates/praetor-gate/src/main.rs` | `git log -1 --format="%h %ci" -- crates/praetor-gate/src/main.rs` | `praetor-gate` CLI & ports |
| `crates/praetor-hook/src/main.rs` | `git log -1 --format="%h %ci" -- crates/praetor-hook/src/main.rs` | `praetor-hook` PreToolUse & handoff flags |
| `crates/praetor-reaper/src/main.rs` | `git log -1 --format="%h %ci" -- crates/praetor-reaper/src/main.rs` | `praetor-reaper` sweep, egress, canary flags |
| `crates/praetor-assay/src/main.rs` | `git log -1 --format="%h %ci" -- crates/praetor-assay/src/main.rs` | `praetor-assay` binary/env/hook audit flags |
| `.github/workflows/ci.yml` | `git log -1 --format="%h %ci" -- .github/workflows/ci.yml` | CI runner, lint, test, RustSec gate |

If any watched file was modified after the **Last Verified** date, re-verify the corresponding steps below.

---

## 3. Pre-Flight Checklist

- [ ] Windows host with Rust toolchain (`rustfmt`, `clippy`, `cargo`) installed
- [ ] Node identity decided (`node-alpha`, `node-beta`, `node-delta`, or `node-gamma`)
- [ ] Protected config paths identified (`mcp_config.json`, `hooks.json`, `skills-meta-index.json`)
- [ ] Forensic output directory provisioned for `.sext` capsules

### How Node Keys, Sealing Keys & Telemetry Are Secured (Disk, Memory & Telemetry)

| Surface | Protection Mechanism |
| :--- | :--- |
| **On Disk (`.key` & `baseline.db`)** | `praetor-gate keygen` and `praetor-reaper keygen` write 256-bit `Ed25519` node keys and `XChaCha20-Poly1305` baseline sealing keys with owner-only Windows ACLs; protected configs are sealed into `baseline.db` with `XChaCha20-Poly1305`. |
| **In Process Memory** | Signing keys, sealing keys, and `subtle` constant-time checks use `Zeroize` / `ZeroizeOnDrop` so key material is cleared on drop. |
| **Network & Telemetry** | `praetor-gate` strips wildcard `Access-Control-Allow-Origin: *`, verifies `Ed25519` + `BLAKE3` body digests + replay nonces, and applies `SafeTelemetryRedactor` on standard telemetry paths. Note: `praetor-reaper` canary probes (`capture_false_win_canary_probe_with_worker` / `execute_canary_seal_job`) only apply terminal sanitization to request lines and `write_forensic_sextant_capsule` serializes evidence without full redaction—never embed real credentials in canary URLs and treat `.sext` capsules and verbose JSONL traces as potentially sensitive. |

---

## 4. Build, Lint & Test Verification (ETA: 4–6 min)

### Step 1: Run workspace formatting, Clippy, and tests (ETA: 3–4 min)

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

`VERIFY:` All three commands exit `0` with zero Clippy warnings and all workspace tests passing.

### Step 2: Build release binaries and dry-run cluster deploy (ETA: 2 min)

```powershell
cargo build --workspace --locked --release
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Deploy-PraetorCluster.ps1 -Node node-alpha -DryRun
```

`VERIFY:` Release binaries (`praetor-gate.exe`, `praetor-hook.exe`, `praetor-reaper.exe`, `praetor-assay.exe`) exist in `.\target\release\` and the dry-run script exits `0`.

---

## 5. Gate, Hook & Assay Operations (ETA: 5–8 min)

### Step 3: Generate Ed25519 node keys and cluster roster (ETA: 1–2 min)

```powershell
.\target\release\praetor-gate.exe keygen --node node-alpha --secret-out C:\ProgramData\praetor\node-alpha.key
.\target\release\praetor-gate.exe init-roster --roster-out C:\ProgramData\praetor\cluster_roster.json --peer "node-alpha=<PUBKEY_HEX>"
```

`VERIFY:` `cluster_roster.json` is written and `node-alpha.key` has owner-only ACLs.

### Step 4: Start the authenticated LAN reverse proxy (ETA: 1 min)

Ensure the upstream hub is already running and listening on `127.0.0.1:18088` before starting the gate (Step 2's `-DryRun` exits without provisioning; start the hub via `Deploy-PraetorCluster.ps1 -CutoverHub` / `-ServeForeground` or verify `Test-NetConnection 127.0.0.1 -Port 18088` succeeds).

```powershell
.\target\release\praetor-gate.exe serve `
  --node node-alpha `
  --listen 0.0.0.0:8088 `
  --upstream 127.0.0.1:18088 `
  --roster-file C:\ProgramData\praetor\cluster_roster.json `
  --forensic-dir C:\ProgramData\praetor\forensics
```

`VERIFY:` Proxy binds `0.0.0.0:8088`, forwards valid `X-Praetor-Envelope` requests to `127.0.0.1:18088`, and returns `429` after repeated auth failures.

### Step 5: Run PreToolUse hook validation & host supply-chain audit (ETA: 1–2 min)

```powershell
'{"tool_name":"run_command","tool_input":{"CommandLine":"Write-Output ok"}}' | .\target\release\praetor-hook.exe validate-tool --surface antigravity --node node-alpha
.\target\release\praetor-assay.exe audit-host --workspace C:\GitHome --json
```

`VERIFY:` `praetor-hook` outputs `{"decision":"allow"}` and `praetor-assay` exits `0` with zero findings (or emits structured JSON findings if drift is present).

---

## 6. Reaper Baseline, Egress & Canary Tripwire (ETA: 4–6 min)

### Step 6: Seal protected baseline files (ETA: 1 min)

```powershell
.\target\release\praetor-reaper.exe keygen --key-out C:\ProgramData\praetor\baseline.key
.\target\release\praetor-reaper.exe arm `
  --db C:\ProgramData\praetor\baseline.db `
  --key-file C:\ProgramData\praetor\baseline.key `
  --paths "$env:USERPROFILE\.gemini\antigravity\mcp_config.json"
```

`VERIFY:` Command exits `0` and seals XChaCha20-Poly1305 snapshots into `baseline.db`.

### Step 7: Arm the loopback Taggant canary listener and TUI cockpit (ETA: 1 min)

```powershell
.\target\release\praetor-reaper.exe watch-canary `
  --listen 127.0.0.1:19470 `
  --node node-alpha `
  --forensic-dir C:\ProgramData\praetor\forensics
```

`VERIFY:` Listener binds `127.0.0.1:19470` and seals `.sext` forensic capsules on any canary probe. Launch the cockpit in a separate terminal:

```powershell
.\target\release\praetor-reaper.exe tui --node node-alpha --db C:\ProgramData\praetor\baseline.db --key-file C:\ProgramData\praetor\baseline.key
```

`VERIFY:` Ratatui 3-pane cockpit renders baseline status, egress state, and alerts.

---

## 7. Incident Response & Rollback

### Active Rogue Agent Process Tree (DESTRUCTIVE)
1. Audit outbound TCP sockets for the suspect PID tree first (add `--evict` to terminate automatically on unauthorized egress):
   ```powershell
   .\target\release\praetor-reaper.exe check-egress --node node-alpha --pid <PID> --roster C:\ProgramData\praetor\cluster_roster.json --deny-loopback --forensic-dir C:\ProgramData\praetor\forensics
   ```
   `VERIFY:` Exits `0` if clean; logs `VEC-06-UNAUTH-EGRESS` `.sext` capsule if unauthorized sockets exist.
2. Freeze and evict the suspect PID tree + restore tampered baseline files atomically:
   ```powershell
   .\target\release\praetor-reaper.exe sweep --node node-alpha --db C:\ProgramData\praetor\baseline.db --key-file C:\ProgramData\praetor\baseline.key --evict-pid <PID> --forensic-dir C:\ProgramData\praetor\forensics
   ```
   Or evict immediately without a baseline DB:
   ```powershell
   .\target\release\praetor-reaper.exe evict-pid --pid <PID>
   ```
   `VERIFY:` Target PID and all child processes are terminated (`Get-Process -Id <PID>` returns not found) and sealed baseline files match their golden digests.

### Rollback of Unintended `praetor-reaper sweep` File Restore
1. `sweep` restores sealed files from the golden snapshot in `baseline.db`.
2. If a legitimate config edit was overwritten, re-apply the edit and re-run `praetor-reaper.exe arm` to update the golden snapshot.

---

## 8. Escalation Matrix

| Level | Condition | Action |
| :--- | :--- | :--- |
| L1 | `praetor-hook` or `praetor-assay gate-command` blocks a legitimate tool call | Inspect rule ID in output; adjust command or handoff envelope |
| L2 | `praetor-gate` locks out a peer (`429`) or `audit-host` flags hook/env drift | Verify `cluster_roster.json` keys and inspect `.sext` capsules |
| L3 | `watch-canary` fires or `check-egress` detects unauthorized outbound TCP | Run `praetor-reaper sweep --evict-pid`, preserve forensics, rotate credentials |
