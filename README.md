# Praetor (`praetor` v0.3.0)

**Pure-Rust Counter-Agent Interceptor, PreToolUse Firewall & Surgical Eviction Fleet** for **NodeAlpha**, **NodeBeta**, **NodeDelta**, and **NodeGamma**.

## Architecture & Hybrid Safety Invariant

Five of the six workspace crates (`praetor-core`, `praetor-hook`, `praetor-gate`, `praetor-reaper`, `praetor-assay`) enforce `#![forbid(unsafe_code)]`. All Win32 FFI is isolated inside `praetor-win32-cage`, enforced by `unsafe_op_in_unsafe_fn = "deny"` and `undocumented_unsafe_blocks = "deny"` in `Cargo.toml`.

| Crate | Binary | Safety Boundary | Threat Vectors Closed |
| :--- | :--- | :--- | :--- |
| `praetor-core` | *(lib)* | `#![forbid(unsafe_code)]` | `Ed25519` + IP-pinned cluster roster, `BLAKE3` HTTP body digests, replay nonce cache, `XChaCha20-Poly1305` golden persistence snapshots, two-tier `StrictCapabilityBroker` + `StrictDispatchSnapshot` (`SigNET` `v0.4.0` `strict_pins`), persistence-only `SafeTelemetryRedactor` (`Faraday` `v0.1.0`), and `Sextant` (`v0.1.2`) forensic capsules. |
| `praetor-win32-cage` | *(lib)* | `unsafe_op_in_unsafe_fn = "deny"` + `undocumented_unsafe_blocks = "deny"` (`Cargo.toml`) | Single ANSSI-documented Win32 FFI cage: `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (breakaway disabled), CreationTime-pinned lineage (`[SEC-02-01]`), handle-first convergence freeze (`[SEC-02-02]`) with two-phase `SuspendThread` + `TerminateProcess` tree eviction, `GetExtendedTcpTable` PID-attributed outbound TCP egress enumerator, and self/Session 0/System PID guards. |
| `praetor-hook` | `praetor-hook` | `#![forbid(unsafe_code)]` | Closes `VEC-02` & `VEC-03`: fail-closed `256 KiB` JSON/duplicate-key (`CWE-436`) validator, PowerShell UTF-16LE `-EncodedCommand` recursive decoder, protected-file write shield, and `<UNTRUSTED_HANDOFF_DATA>` wrapper for `Inbox_Handoffs` / SMB handoffs. |
| `praetor-gate` | `praetor-gate` | `#![forbid(unsafe_code)]` | Closes `VEC-01`: zero-framework `tokio` HTTP/1.1 reverse proxy for `:8088`/`:8765`, pure-RAM per-peer escalating failure lockout (`429 Too Many Requests`), stripping wildcard `Access-Control-Allow-Origin: *`, blocking browser drive-by CSRF, enforcing `X-Praetor-Envelope` wakes, and validating `X-Praetor-Capability` / `X-Praetor-Catalog-Gen` dispatch snapshots. |
| `praetor-reaper` | `praetor-reaper` | `#![forbid(unsafe_code)]` | Closes `VEC-05` & `VEC-06`: `Taggant` `Elligator2` False-Win loopback canary with verbose trace telemetry, PID-attributed outbound egress enforcement (`check-egress`), autonomous persistence drift sweep, process-tree freeze & eviction, atomic snapshot restoration, persistence-redacted `.sext` summaries, and 3-pane `Ratatui` v0.30 cockpit. |
| `praetor-assay` | `praetor-assay` | `#![forbid(unsafe_code)]` (`Cargo.toml` + all modules) | Zero-dependency supply-chain, native binary & host-topology inspector: PE32/PE32+ embedded PE-in-PE (`ASSAY-EMBEDDED-PE`), RWX/packed section, process-injection/token-impersonation import, and Chrome ABE / raw NTFS marker scanner (`scan-binary`); `uv` tool-environment & PEP 376 `RECORD` SHA-256 integrity auditor (`audit-env`); workspace/global `hooks.json` & baseline drift auditor (`audit-hooks` / `audit-host`); and fail-closed `PreToolUse` credential/supply-chain command gate (`gate-command`). |

## Verification

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Deploy-PraetorCluster.ps1 -Node node-alpha -DryRun
```
