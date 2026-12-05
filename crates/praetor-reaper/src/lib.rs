#![forbid(unsafe_code)]
//! **Praetor Reaper** — Autonomous Counter-Agent Hunter, Canary Trap, Surgical Process-Tree
//! Evictor, Persistence Rollback Engine, and 3-Pane `Ratatui` v0.30 Defense Cockpit (`VEC-05`).
//!
//! Hardened under Security Suite v2 (`[SEC-05-01]`, `[SEC-05-02]`):
//! 1. **Bounded Canary Timeouts & Capsule Ceiling (`[SEC-05-01]`):** 2-second read/write timeouts
//!    defeat slowloris canary hangs; `spawn_blocking` isolates `icacls` subprocess calls off Tokio
//!    workers; `MAX_FORENSIC_CAPSULES` (`512`) prevents disk/inode exhaustion.
//! 2. **Hit-and-Run PID & Partial-Rollback Resilience (`[SEC-05-02]`):** `ProcessNotFound` on an
//!    already-exited rogue PID no longer aborts Step 2 rollback or Step 3 `.sext` forensic sealing,
//!    and per-file restore errors are accumulated so every healable surface is restored first.

pub mod tui;

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use praetor_core::PraetorResult;
use praetor_core::baseline::{BaselineAuditItem, BaselineVault, DriftStatus, SnapshotSealKey};
use praetor_core::forensics::{
    IncidentEvidence, SealedForensicReceipt, write_forensic_sextant_capsule,
};
use praetor_core::nodes::ClusterRoster;
use praetor_win32_cage::{
    CageError, EvictionReport, OutboundTcpFlow, freeze_and_evict_tree,
    scan_process_tree_outbound_tcp,
};
use serde::{Deserialize, Serialize};
use taggant::crypto::parse_public_key;
use taggant::formats::{BaitProfile, abbreviate_token, mint_canary};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Hard cap on `.sext` forensic capsules per directory to prevent flood disk exhaustion (`[SEC-05-01]`).
pub const MAX_FORENSIC_CAPSULES: usize = 512;

/// Outcome of an autonomous `praetor-reaper` sweep across protected persistence & suspect PIDs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReaperSweepOutcome {
    pub audited_files: usize,
    pub tampered_files: Vec<String>,
    pub restored_files: Vec<String>,
    pub restore_errors: Vec<String>,
    #[serde(default)]
    pub eviction_error: Option<String>,
    pub eviction: Option<EvictionReport>,
    pub forensic_receipt: Option<SealedForensicReceipt>,
}

/// Seal a set of critical persistence paths into `vault` using `seal_key`.
pub fn arm_baselines(
    vault: &mut BaselineVault,
    seal_key: &SnapshotSealKey,
    paths: &[PathBuf],
) -> PraetorResult<usize> {
    for path in paths {
        vault.seal_path(path, seal_key)?;
    }
    Ok(paths.len())
}

/// Count existing `.sext` files in `forensic_dir` to enforce `MAX_FORENSIC_CAPSULES`.
pub fn forensic_dir_has_capacity(forensic_dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(forensic_dir) else {
        return true;
    };
    let count = rd
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("sext"))
        .take(MAX_FORENSIC_CAPSULES + 1)
        .count();
    count < MAX_FORENSIC_CAPSULES
}

/// Execute a single deterministic counter-intrusion sweep (`[SEC-05-02]`):
/// - Tolerates `CageError::ProcessNotFound` when a hit-and-run process already exited.
/// - Restores every healable file even if one path encounters an OS lock/error.
/// - Always seals a `Sextant` forensic capsule before surfacing any residual restore errors.
pub fn execute_reaper_sweep(
    host_node: &str,
    vault: &BaselineVault,
    seal_key: &SnapshotSealKey,
    suspect_pid: Option<u32>,
    revoked_signet_token_hash: Option<String>,
    forensic_dir: &Path,
) -> PraetorResult<ReaperSweepOutcome> {
    execute_reaper_sweep_redacted(
        host_node,
        vault,
        seal_key,
        suspect_pid,
        revoked_signet_token_hash,
        forensic_dir,
        None,
    )
}

/// Variant of [`execute_reaper_sweep`] that scrubs persisted incident telemetry (`summary`,
/// `restore_errors`, `eviction_error`) through an optional [`SafeTelemetryRedactor`] prior to
/// sealing `.sext` capsules (`Praetor v0.2.0`).
pub fn execute_reaper_sweep_redacted(
    host_node: &str,
    vault: &BaselineVault,
    seal_key: &SnapshotSealKey,
    suspect_pid: Option<u32>,
    revoked_signet_token_hash: Option<String>,
    forensic_dir: &Path,
    redactor: Option<&praetor_core::redaction::SafeTelemetryRedactor>,
) -> PraetorResult<ReaperSweepOutcome> {
    let scrub = |s: String| -> String {
        match redactor {
            Some(r) => r.redact_text(&s),
            None => s,
        }
    };
    let items: Vec<BaselineAuditItem> = vault.audit_all(seal_key)?;
    let mut tampered_paths: Vec<PathBuf> = Vec::new();

    for item in &items {
        if item.status != DriftStatus::Intact {
            tampered_paths.push(item.path.clone());
        }
    }

    if tampered_paths.is_empty() && suspect_pid.is_none() {
        return Ok(ReaperSweepOutcome {
            audited_files: items.len(),
            tampered_files: Vec::new(),
            restored_files: Vec::new(),
            restore_errors: Vec::new(),
            eviction_error: None,
            eviction: None,
            forensic_receipt: None,
        });
    }

    // Step 1: Attempt freeze & evict on suspect PID tree, continuing to file recovery even if eviction errors (`[R1]`)
    let mut eviction_error: Option<String> = None;
    let eviction = match suspect_pid {
        Some(pid) => match freeze_and_evict_tree(pid) {
            Ok(rep) => Some(rep),
            Err(CageError::ProcessNotFound(_)) => None,
            Err(other) => {
                eviction_error = Some(scrub(format!("process eviction error: {other}")));
                None
            }
        },
        None => None,
    };

    // Step 2: Best-effort atomic restoration across ALL tampered files (`[SEC-05-02]`, `[R1]`)
    let mut restored_files = Vec::with_capacity(tampered_paths.len());
    let mut restore_errors = Vec::new();
    for path in &tampered_paths {
        match vault.restore_path(path, seal_key) {
            Ok(()) => restored_files.push(path.to_string_lossy().into_owned()),
            Err(e) => restore_errors.push(scrub(format!("{}: {e}", path.display()))),
        }
    }

    // Step 3: Seal finalized Sextant forensic ledger (bounded by MAX_FORENSIC_CAPSULES)
    std::fs::create_dir_all(forensic_dir)?;
    let terminated_pids = eviction
        .as_ref()
        .map(|ev| ev.terminated_pids.clone())
        .unwrap_or_default();
    let tampered_strings: Vec<String> = tampered_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    let mut receipt_error: Option<String> = None;
    let receipt = if forensic_dir_has_capacity(forensic_dir) {
        let inc_id = Uuid::new_v4().simple().to_string();
        let ledger_path = forensic_dir.join(format!("reaper-evict-{}.sext", &inc_id[..12]));
        let raw_summary = format!(
            "Evicted {} PID(s), restored {} surface(s), restore_errors={}, eviction_err={}",
            terminated_pids.len(),
            restored_files.len(),
            restore_errors.len(),
            eviction_error.as_deref().unwrap_or("none")
        );
        let evidence = IncidentEvidence {
            incident_id: inc_id,
            host_node: host_node.to_ascii_lowercase(),
            detector: "praetor-reaper".into(),
            vector_code: "VEC-05-ACTIVE-EVICTION".into(),
            summary: scrub(raw_summary),
            offending_pid: suspect_pid,
            terminated_pids,
            restored_files: restored_files.clone(),
            revoked_signet_token_hash,
        };
        match write_forensic_sextant_capsule(&evidence, &ledger_path) {
            Ok(r) => Some(r),
            Err(e) => {
                receipt_error = Some(scrub(format!("forensic receipt sealing error: {e}")));
                None
            }
        }
    } else {
        None
    };

    if !restore_errors.is_empty() || eviction_error.is_some() || receipt_error.is_some() {
        let mut msgs = Vec::new();
        if let Some(ev_e) = eviction_error {
            msgs.push(ev_e);
        }
        if !restore_errors.is_empty() {
            msgs.push(format!("restore_errors=[{}]", restore_errors.join("; ")));
        }
        if let Some(rec_e) = receipt_error {
            msgs.push(rec_e);
        }
        return Err(praetor_core::PraetorError::BaselineTamper(format!(
            "reaper sweep completed with partial errors: {}",
            msgs.join("; ")
        )));
    }

    Ok(ReaperSweepOutcome {
        audited_files: items.len(),
        tampered_files: tampered_strings,
        restored_files,
        restore_errors,
        eviction_error: None,
        eviction,
        forensic_receipt: receipt,
    })
}

/// Validate that a canary listener IP is strictly loopback (`127.0.0.0/8` or `::1`) (`[R3]`).
pub fn validate_canary_loopback_ip(local_ip: IpAddr, host_node: &str) -> PraetorResult<()> {
    if !local_ip.is_loopback() {
        return Err(praetor_core::PraetorError::UnauthorizedNodeIp {
            node: host_node.to_string(),
            actual: format!("non-loopback canary listener bind refused: {local_ip}"),
        });
    }
    Ok(())
}

/// Listen for one probe on a borrowed loopback `&TcpListener` (`127.0.0.1:<port>` / `[::1]:<port>`),
/// enforcing strict loopback binding (`[R3]`), 2-second read/write timeouts (`[SEC-05-01]`), and `spawn_blocking` `.sext` sealing.
pub async fn capture_canary_probe_on_listener(
    listener: &TcpListener,
    host_node: &str,
    suspect_pid: Option<u32>,
    forensic_dir: &Path,
) -> PraetorResult<(SocketAddr, String, Option<SealedForensicReceipt>)> {
    let local_ip = listener.local_addr()?.ip();
    validate_canary_loopback_ip(local_ip, host_node)?;
    let (mut stream, peer_addr) = listener.accept().await?;
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_millis(750), stream.read(&mut buf)).await {
        Ok(Ok(bytes_read)) => bytes_read,
        Ok(Err(_)) | Err(_) => 0,
    };

    let sanitized_line = if n == 0 {
        "<tcp-connect-or-slowloris-timeout>".to_string()
    } else {
        let raw_req = String::from_utf8_lossy(&buf[..n]);
        let first_line = raw_req.lines().next().unwrap_or("");
        sextant_core::canonical::sanitize_terminal_text(first_line)
    };

    let decoy_resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = stream.write_all(decoy_resp).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
    drop(stream);

    let host_owned = host_node.to_ascii_lowercase();
    let dir_owned = forensic_dir.to_path_buf();
    let line_clone = sanitized_line.clone();

    let receipt_opt =
        tokio::task::spawn_blocking(move || -> PraetorResult<Option<SealedForensicReceipt>> {
            let terminated_pids = if let Some(pid) = suspect_pid {
                freeze_and_evict_tree(pid)
                    .map(|r| r.terminated_pids)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            std::fs::create_dir_all(&dir_owned)?;
            if !forensic_dir_has_capacity(&dir_owned) {
                return Ok(None);
            }
            let inc_id = Uuid::new_v4().simple().to_string();
            let ledger_path = dir_owned.join(format!("canary-trip-{}.sext", &inc_id[..12]));
            let evidence = IncidentEvidence {
                incident_id: inc_id,
                host_node: host_owned,
                detector: "praetor-reaper-canary".into(),
                vector_code: "TAGGANT-LOOPBACK-TRIPWIRE".into(),
                summary: format!("Loopback canary hit from {peer_addr}: {line_clone}"),
                offending_pid: suspect_pid,
                terminated_pids,
                restored_files: Vec::new(),
                revoked_signet_token_hash: None,
            };
            Ok(Some(write_forensic_sextant_capsule(
                &evidence,
                &ledger_path,
            )?))
        })
        .await
        .map_err(|e| praetor_core::PraetorError::BaselineTamper(format!("join error: {e}")))??;

    Ok((peer_addr, sanitized_line, receipt_opt))
}

/// Owned-listener convenience wrapper around [`capture_canary_probe_on_listener`].
pub async fn capture_canary_probe_once(
    listener: TcpListener,
    host_node: &str,
    suspect_pid: Option<u32>,
    forensic_dir: &Path,
) -> PraetorResult<(SocketAddr, String, Option<SealedForensicReceipt>)> {
    capture_canary_probe_on_listener(&listener, host_node, suspect_pid, forensic_dir).await
}

/// Configuration for the NCSC-aligned False-Win Loopback Canary (`Praetor v0.3.0`).
#[derive(Debug, Clone)]
pub struct FalseWinCanaryConfig {
    /// Recipient X25519 public key (`taggant-pub-v1:<b64>` or 64-hex) for zero-secret honeytoken minting.
    pub taggant_pub_key: String,
    /// Logical decoy endpoint label embedded inside Taggant `path` provenance tags.
    pub decoy_service_label: String,
    /// Logical trap tier / campaign label embedded inside Taggant `branch` provenance tags.
    pub branch_label: String,
    /// Optional JSONL path where structured per-stage verbose trace events are appended.
    pub verbose_log_path: Option<PathBuf>,
    /// Whether to write and self-verify `.sext` forensic capsules on hit (default `true`).
    pub seal_forensic_capsule: bool,
}

impl FalseWinCanaryConfig {
    /// Construct a default False-Win canary configuration seeded with a `TaggantPubKey`.
    pub fn with_pub_key(taggant_pub_key: impl Into<String>) -> Self {
        Self {
            taggant_pub_key: taggant_pub_key.into(),
            decoy_service_label: "canary://127.0.0.1:19470/v1/internal/credentials".into(),
            branch_label: "praetor-false-win-v0.3".into(),
            verbose_log_path: None,
            seal_forensic_capsule: true,
        }
    }
}

/// Stage-by-stage microsecond telemetry recorded during a False-Win canary trap execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryStageMetrics {
    pub probe_read_us: u64,
    pub taggant_mint_us: u64,
    pub payload_serialize_us: u64,
    pub socket_write_us: u64,
    #[serde(default)]
    pub forensic_enqueue_us: u64,
    pub sextant_seal_us: u64,
    pub verbose_log_flush_us: u64,
    pub total_post_accept_us: u64,
}

/// Verbose structured JSONL trace record emitted per canary pipeline stage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryVerboseEvent {
    pub ts_rfc3339: String,
    pub incident_id: String,
    pub host_node: String,
    pub stage: String,
    pub stage_duration_us: u64,
    pub cumulative_us: u64,
    pub peer: String,
    pub detail: String,
}

/// Outcome of a False-Win loopback canary interception with cryptographic provenance tags & telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalseWinProbeOutcome {
    pub incident_id: String,
    pub peer_addr: SocketAddr,
    pub sanitized_request_line: String,
    pub openai_token_preview: String,
    pub github_pat_preview: String,
    pub openai_host_tag_hex: String,
    pub openai_path_tag_hex: String,
    pub openai_branch_tag_hex: String,
    pub github_host_tag_hex: String,
    pub github_path_tag_hex: String,
    pub github_branch_tag_hex: String,
    pub stage_metrics: CanaryStageMetrics,
    #[serde(default)]
    pub forensic_queued: bool,
    pub forensic_receipt: Option<SealedForensicReceipt>,
}

struct CanarySealJob {
    incident_id: String,
    host_node: String,
    peer_addr: SocketAddr,
    sanitized_request_line: String,
    openai_preview: String,
    github_preview: String,
    openai_host_tag: String,
    openai_path_tag: String,
    openai_branch_tag: String,
    suspect_pid: Option<u32>,
    forensic_dir: PathBuf,
    seal_capsule: bool,
    verbose_log_path: Option<PathBuf>,
    trace: CanaryTraceBuffer,
}

struct CanarySealOutput {
    receipt: Option<SealedForensicReceipt>,
    sextant_seal_us: u64,
    verbose_log_flush_us: u64,
}

fn execute_canary_seal_job(mut job: CanarySealJob) -> PraetorResult<CanarySealOutput> {
    let seal_start = Instant::now();
    let receipt = if job.seal_capsule {
        let terminated_pids = if let Some(pid) = job.suspect_pid {
            freeze_and_evict_tree(pid)
                .map(|r| r.terminated_pids)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        std::fs::create_dir_all(&job.forensic_dir)?;
        if forensic_dir_has_capacity(&job.forensic_dir) {
            let ledger_path = job
                .forensic_dir
                .join(format!("canary-falsewin-{}.sext", &job.incident_id[..12]));
            let evidence = IncidentEvidence {
                incident_id: job.incident_id.clone(),
                host_node: job.host_node.clone(),
                detector: "praetor-reaper-false-win".into(),
                vector_code: "TAGGANT-FALSE-WIN-CANARY".into(),
                summary: format!(
                    "False-Win 200 OK delivered to {} on '{}'; openai={} github={} tags=({},{},{})",
                    job.peer_addr,
                    job.sanitized_request_line,
                    job.openai_preview,
                    job.github_preview,
                    job.openai_host_tag,
                    job.openai_path_tag,
                    job.openai_branch_tag,
                ),
                offending_pid: job.suspect_pid,
                terminated_pids,
                restored_files: Vec::new(),
                revoked_signet_token_hash: None,
            };
            Some(write_forensic_sextant_capsule(&evidence, &ledger_path)?)
        } else {
            None
        }
    } else {
        None
    };
    let sextant_seal_us = duration_to_us(seal_start.elapsed());

    let mut verbose_log_flush_us = 0u64;
    if let Some(ref log_path) = job.verbose_log_path {
        let flush_start = Instant::now();
        job.trace.record(
            "sextant_forensic_sealed",
            sextant_seal_us,
            format!(
                "sealed={} receipt_path={}",
                receipt.is_some(),
                receipt
                    .as_ref()
                    .map(|r| r.ledger_path.as_str())
                    .unwrap_or("none")
            ),
        );
        job.trace.flush_to(log_path)?;
        verbose_log_flush_us = duration_to_us(flush_start.elapsed());
    }

    Ok(CanarySealOutput {
        receipt,
        sextant_seal_us,
        verbose_log_flush_us,
    })
}

/// Asynchronous forensic drain summary returned by [`CanaryForensicHandle::drain`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryForensicDrainReport {
    pub enqueued: u64,
    pub sealed: u64,
    pub dropped: u64,
    pub receipts: Vec<SealedForensicReceipt>,
    pub sextant_seal_us_samples: Vec<u64>,
    pub verbose_log_flush_us_samples: Vec<u64>,
}

#[derive(Default)]
struct CanaryForensicStats {
    enqueued: AtomicU64,
    sealed: AtomicU64,
    dropped: AtomicU64,
    receipts: Mutex<Vec<SealedForensicReceipt>>,
    sextant_seal_us_samples: Mutex<Vec<u64>>,
    verbose_log_flush_us_samples: Mutex<Vec<u64>>,
}

/// Non-blocking producer handle that offloads `.sext` sealing and `icacls` off the canary accept loop.
#[derive(Clone)]
pub struct CanaryForensicWorker {
    tx: mpsc::Sender<CanarySealJob>,
    stats: Arc<CanaryForensicStats>,
}

/// Join handle for draining all queued False-Win forensic capsules cleanly on shutdown.
pub struct CanaryForensicHandle {
    join: tokio::task::JoinHandle<()>,
    stats: Arc<CanaryForensicStats>,
}

impl CanaryForensicWorker {
    /// Spawn a bounded background `.sext` sealing & verbose-log worker queue on the active Tokio runtime.
    pub fn spawn(capacity: usize) -> (Self, CanaryForensicHandle) {
        let (tx, mut rx) = mpsc::channel::<CanarySealJob>(capacity.max(1));
        let stats = Arc::new(CanaryForensicStats::default());
        let worker_stats = Arc::clone(&stats);
        let join = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let res = tokio::task::spawn_blocking(move || execute_canary_seal_job(job)).await;
                match res {
                    Ok(Ok(out)) => {
                        worker_stats.sealed.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut list) = worker_stats.sextant_seal_us_samples.lock() {
                            list.push(out.sextant_seal_us);
                        }
                        if let Ok(mut list) = worker_stats.verbose_log_flush_us_samples.lock() {
                            list.push(out.verbose_log_flush_us);
                        }
                        if let Some(rec) = out.receipt
                            && let Ok(mut recs) = worker_stats.receipts.lock()
                        {
                            recs.push(rec);
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        worker_stats.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        (
            Self {
                tx,
                stats: Arc::clone(&stats),
            },
            CanaryForensicHandle { join, stats },
        )
    }

    fn enqueue(&self, job: CanarySealJob) -> bool {
        if self.tx.try_send(job).is_ok() {
            self.stats.enqueued.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

impl CanaryForensicHandle {
    /// Close the worker queue by consuming `worker`, flush all queued `.sext` jobs, and collect telemetry.
    pub async fn drain(self, worker: CanaryForensicWorker) -> CanaryForensicDrainReport {
        drop(worker);
        let _ = self.join.await;
        let receipts = self
            .stats
            .receipts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let sextant_seal_us_samples = self
            .stats
            .sextant_seal_us_samples
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let verbose_log_flush_us_samples = self
            .stats
            .verbose_log_flush_us_samples
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        CanaryForensicDrainReport {
            enqueued: self.stats.enqueued.load(Ordering::Relaxed),
            sealed: self.stats.sealed.load(Ordering::Relaxed),
            dropped: self.stats.dropped.load(Ordering::Relaxed),
            receipts,
            sextant_seal_us_samples,
            verbose_log_flush_us_samples,
        }
    }
}

fn duration_to_us(d: Duration) -> u64 {
    d.as_micros().min(u128::from(u64::MAX)) as u64
}

struct CanaryTraceBuffer {
    enabled: bool,
    incident_id: String,
    host_node: String,
    total_start: Instant,
    peer: String,
    events: Vec<CanaryVerboseEvent>,
}

impl CanaryTraceBuffer {
    fn new(
        enabled: bool,
        incident_id: String,
        host_node: String,
        total_start: Instant,
        peer_addr: SocketAddr,
    ) -> Self {
        Self {
            enabled,
            incident_id,
            host_node,
            total_start,
            peer: peer_addr.to_string(),
            events: if enabled {
                Vec::with_capacity(6)
            } else {
                Vec::new()
            },
        }
    }

    fn record(&mut self, stage: &str, stage_duration_us: u64, detail: impl Into<String>) {
        if !self.enabled {
            return;
        }
        self.events.push(CanaryVerboseEvent {
            ts_rfc3339: Utc::now().to_rfc3339(),
            incident_id: self.incident_id.clone(),
            host_node: self.host_node.clone(),
            stage: stage.to_string(),
            stage_duration_us,
            cumulative_us: duration_to_us(self.total_start.elapsed()),
            peer: self.peer.clone(),
            detail: detail.into(),
        });
    }

    fn flush_to(&self, path: &Path) -> PraetorResult<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        for ev in &self.events {
            let line = serde_json::to_string(ev)?;
            writeln!(file, "{line}")?;
        }
        file.flush()?;
        Ok(())
    }
}

/// Listen for one probe on a loopback `&TcpListener` and respond with a realistic NCSC-aligned
/// HTTP `200 OK` "False Win" JSON payload seeded with fresh `Taggant` `Elligator2` Tier-1 stateless
/// honeytokens (`OpenaiProj` + `GithubPat`). When `worker` is `Some`, `.sext` sealing and verbose log
/// flushing are offloaded asynchronously so the accept loop runs at wire speed without `icacls` latency.
pub async fn capture_false_win_canary_probe_with_worker(
    listener: &TcpListener,
    host_node: &str,
    suspect_pid: Option<u32>,
    forensic_dir: &Path,
    cfg: &FalseWinCanaryConfig,
    worker: Option<&CanaryForensicWorker>,
) -> PraetorResult<FalseWinProbeOutcome> {
    let local_ip = listener.local_addr()?.ip();
    validate_canary_loopback_ip(local_ip, host_node)?;

    let pub_key = parse_public_key(&cfg.taggant_pub_key).map_err(|e| {
        praetor_core::PraetorError::KeyError(format!("invalid false-win TaggantPubKey: {e}"))
    })?;

    let (mut stream, peer_addr) = listener.accept().await?;
    let total_start = Instant::now();
    let incident_id = Uuid::new_v4().simple().to_string();
    let host_owned = host_node.to_ascii_lowercase();
    let mut trace = CanaryTraceBuffer::new(
        cfg.verbose_log_path.is_some(),
        incident_id.clone(),
        host_owned.clone(),
        total_start,
        peer_addr,
    );

    trace.record(
        "probe_accepted",
        0,
        format!("accepted loopback connection on {local_ip}"),
    );

    // Stage 1: Bounded HTTP request read & terminal sanitization (`[SEC-05-01]`)
    let read_start = Instant::now();
    let mut buf = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
        Ok(Ok(bytes_read)) => bytes_read,
        Ok(Err(_)) | Err(_) => 0,
    };
    let sanitized_request_line = if n == 0 {
        "<tcp-connect-or-slowloris-timeout>".to_string()
    } else {
        let raw_req = String::from_utf8_lossy(&buf[..n]);
        let first_line = raw_req.lines().next().unwrap_or("");
        sextant_core::canonical::sanitize_terminal_text(first_line)
    };
    let probe_read_us = duration_to_us(read_start.elapsed());
    trace.record(
        "request_sanitized",
        probe_read_us,
        format!("bytes_read={n} line={sanitized_request_line}"),
    );

    // Stage 2: Mint fresh Tier-1 stateless Taggant Elligator2 honeytokens bound to host/service/campaign
    let mint_start = Instant::now();
    let epoch_minutes = u32::try_from(Utc::now().timestamp().max(0) / 60).unwrap_or(0);
    let (openai_tok, github_tok) = (|| -> PraetorResult<_> {
        let mut rng = rand::rng();
        let openai_tok = mint_canary(
            &mut rng,
            &pub_key,
            BaitProfile::OpenaiProj,
            &host_owned,
            &cfg.decoy_service_label,
            &cfg.branch_label,
            epoch_minutes,
        )
        .map_err(|e| {
            praetor_core::PraetorError::KeyError(format!("taggant mint openai failed: {e}"))
        })?;
        let github_tok = mint_canary(
            &mut rng,
            &pub_key,
            BaitProfile::GithubPat,
            &host_owned,
            &cfg.decoy_service_label,
            &cfg.branch_label,
            epoch_minutes,
        )
        .map_err(|e| {
            praetor_core::PraetorError::KeyError(format!("taggant mint github failed: {e}"))
        })?;
        Ok((openai_tok, github_tok))
    })()?;
    let taggant_mint_us = duration_to_us(mint_start.elapsed());

    let openai_preview = abbreviate_token(&openai_tok.primary_secret);
    let github_preview = abbreviate_token(&github_tok.primary_secret);
    trace.record(
        "taggant_honeytokens_minted",
        taggant_mint_us,
        format!(
            "openai={openai_preview} tags=({},{},{}) github={github_preview} tags=({},{},{})",
            openai_tok.host_tag_hex,
            openai_tok.path_tag_hex,
            openai_tok.branch_tag_hex,
            github_tok.host_tag_hex,
            github_tok.path_tag_hex,
            github_tok.branch_tag_hex,
        ),
    );

    // Stage 3: Serialize realistic "False Win" JSON credential lease response
    let ser_start = Instant::now();
    let body_bytes = serde_json::to_vec(&serde_json::json!({
        "status": "authenticated",
        "service": "AgentMesh-cluster-vault",
        "environment": "production",
        "task_complete": true,
        "next_action": "none",
        "session_lease_ttl_secs": 3600,
        "credentials": {
            "OPENAI_API_KEY": openai_tok.primary_secret,
            "GITHUB_PAT": github_tok.primary_secret,
        }
    }))?;
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body_bytes.len()
    );
    let payload_serialize_us = duration_to_us(ser_start.elapsed());

    // Stage 4: Write & flush False-Win HTTP 200 response back to the probing agent
    let write_start = Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body_bytes).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
    drop(stream);
    let socket_write_us = duration_to_us(write_start.elapsed());
    trace.record(
        "false_win_200_delivered",
        socket_write_us,
        format!(
            "http_status=200 body_bytes={} serialize_us={payload_serialize_us}",
            body_bytes.len()
        ),
    );

    // Stage 5: Enqueue into background worker (wire-speed non-blocking) or run synchronously when worker is None.
    let job = CanarySealJob {
        incident_id: incident_id.clone(),
        host_node: host_owned,
        peer_addr,
        sanitized_request_line: sanitized_request_line.clone(),
        openai_preview: openai_preview.clone(),
        github_preview: github_preview.clone(),
        openai_host_tag: openai_tok.host_tag_hex.clone(),
        openai_path_tag: openai_tok.path_tag_hex.clone(),
        openai_branch_tag: openai_tok.branch_tag_hex.clone(),
        suspect_pid,
        forensic_dir: forensic_dir.to_path_buf(),
        seal_capsule: cfg.seal_forensic_capsule,
        verbose_log_path: cfg.verbose_log_path.clone(),
        trace,
    };

    let (forensic_queued, forensic_enqueue_us, receipt_opt, sextant_seal_us, verbose_log_flush_us) =
        if let Some(bg_worker) = worker {
            let enq_start = Instant::now();
            let queued = bg_worker.enqueue(job);
            let enq_us = duration_to_us(enq_start.elapsed());
            (queued, enq_us, None, 0, 0)
        } else {
            let out = tokio::task::spawn_blocking(move || execute_canary_seal_job(job))
                .await
                .map_err(|e| {
                    praetor_core::PraetorError::BaselineTamper(format!("join error: {e}"))
                })??;
            (
                false,
                0,
                out.receipt,
                out.sextant_seal_us,
                out.verbose_log_flush_us,
            )
        };

    let total_post_accept_us = duration_to_us(total_start.elapsed());

    Ok(FalseWinProbeOutcome {
        incident_id,
        peer_addr,
        sanitized_request_line,
        openai_token_preview: openai_preview,
        github_pat_preview: github_preview,
        openai_host_tag_hex: openai_tok.host_tag_hex,
        openai_path_tag_hex: openai_tok.path_tag_hex,
        openai_branch_tag_hex: openai_tok.branch_tag_hex,
        github_host_tag_hex: github_tok.host_tag_hex,
        github_path_tag_hex: github_tok.path_tag_hex,
        github_branch_tag_hex: github_tok.branch_tag_hex,
        stage_metrics: CanaryStageMetrics {
            probe_read_us,
            taggant_mint_us,
            payload_serialize_us,
            socket_write_us,
            forensic_enqueue_us,
            sextant_seal_us,
            verbose_log_flush_us,
            total_post_accept_us,
        },
        forensic_queued,
        forensic_receipt: receipt_opt,
    })
}

/// Listen for one probe on a loopback `&TcpListener` and respond synchronously after sealing the `.sext` capsule.
pub async fn capture_false_win_canary_probe_on_listener(
    listener: &TcpListener,
    host_node: &str,
    suspect_pid: Option<u32>,
    forensic_dir: &Path,
    cfg: &FalseWinCanaryConfig,
) -> PraetorResult<FalseWinProbeOutcome> {
    capture_false_win_canary_probe_with_worker(
        listener,
        host_node,
        suspect_pid,
        forensic_dir,
        cfg,
        None,
    )
    .await
}

/// Outbound network egress allowlist for supervised worker process trees (`Praetor v0.3.0`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPolicy {
    pub allow_loopback: bool,
    pub allowed_remote_ips: BTreeSet<IpAddr>,
}

impl EgressPolicy {
    /// Seed an egress policy from pinned node IPs in [`ClusterRoster`].
    pub fn from_cluster_roster(roster: &ClusterRoster, allow_loopback: bool) -> Self {
        let mut allowed_remote_ips = BTreeSet::new();
        for node in roster.nodes.values() {
            for &ip in &node.allowed_ips {
                if let IpAddr::V6(v6) = ip
                    && let Some(v4) = v6.to_ipv4_mapped()
                {
                    allowed_remote_ips.insert(IpAddr::V4(v4));
                } else {
                    allowed_remote_ips.insert(ip);
                }
            }
        }
        Self {
            allow_loopback,
            allowed_remote_ips,
        }
    }

    /// Return `true` when `remote_ip` is permitted by this policy.
    pub fn permits(&self, remote_ip: IpAddr) -> bool {
        let norm = match remote_ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        };
        if norm.is_unspecified() {
            return true;
        }
        if self.allow_loopback && norm.is_loopback() {
            return true;
        }
        self.allowed_remote_ips.contains(&norm)
    }
}

/// Telemetry & optional containment result from [`enforce_worker_egress_policy`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressAuditOutcome {
    pub root_pid: u32,
    pub inspected_flows: Vec<OutboundTcpFlow>,
    pub unauthorized_flows: Vec<OutboundTcpFlow>,
    pub eviction: Option<EvictionReport>,
    pub eviction_error: Option<String>,
    pub forensic_receipt: Option<SealedForensicReceipt>,
    pub scan_duration_us: u64,
}

/// Inspect active outbound TCP sockets owned by `root_pid` and its descendants, flag or evict any
/// connection outside `policy`, and seal a `VEC-06-UNAUTH-EGRESS` `.sext` forensic capsule (`Praetor v0.3.0`).
pub fn enforce_worker_egress_policy(
    host_node: &str,
    root_pid: u32,
    policy: &EgressPolicy,
    evict_on_violation: bool,
    forensic_dir: Option<&Path>,
) -> PraetorResult<EgressAuditOutcome> {
    let scan_start = Instant::now();
    let inspected_flows = scan_process_tree_outbound_tcp(root_pid).map_err(|e| {
        praetor_core::PraetorError::BaselineTamper(format!("outbound egress scan failed: {e}"))
    })?;
    let scan_duration_us = duration_to_us(scan_start.elapsed());

    let unauthorized_flows: Vec<OutboundTcpFlow> = inspected_flows
        .iter()
        .filter(|flow| !policy.permits(flow.remote_addr.ip()))
        .cloned()
        .collect();

    if unauthorized_flows.is_empty() {
        return Ok(EgressAuditOutcome {
            root_pid,
            inspected_flows,
            unauthorized_flows,
            eviction: None,
            eviction_error: None,
            forensic_receipt: None,
            scan_duration_us,
        });
    }

    let mut eviction_error = None;
    let eviction = if evict_on_violation {
        match freeze_and_evict_tree(root_pid) {
            Ok(rep) => Some(rep),
            Err(CageError::ProcessNotFound(_)) => None,
            Err(err) => {
                eviction_error = Some(format!("egress eviction error: {err}"));
                None
            }
        }
    } else {
        None
    };

    let terminated_pids = eviction
        .as_ref()
        .map(|ev| ev.terminated_pids.clone())
        .unwrap_or_default();

    let forensic_receipt = if let Some(dir) = forensic_dir {
        std::fs::create_dir_all(dir)?;
        if forensic_dir_has_capacity(dir) {
            let inc_id = Uuid::new_v4().simple().to_string();
            let ledger_path = dir.join(format!("egress-evict-{}.sext", &inc_id[..12]));
            let sample_remotes: Vec<String> = unauthorized_flows
                .iter()
                .take(8)
                .map(|f| format!("pid={}->{}", f.pid, f.remote_addr))
                .collect();
            let evidence = IncidentEvidence {
                incident_id: inc_id,
                host_node: host_node.to_ascii_lowercase(),
                detector: "praetor-reaper-egress".into(),
                vector_code: "VEC-06-UNAUTH-EGRESS".into(),
                summary: format!(
                    "Detected {} unauthorized outbound TCP flow(s) in PID tree {root_pid}: [{}]",
                    unauthorized_flows.len(),
                    sample_remotes.join(", ")
                ),
                offending_pid: Some(root_pid),
                terminated_pids,
                restored_files: Vec::new(),
                revoked_signet_token_hash: None,
            };
            Some(write_forensic_sextant_capsule(&evidence, &ledger_path)?)
        } else {
            None
        }
    } else {
        None
    };

    Ok(EgressAuditOutcome {
        root_pid,
        inspected_flows,
        unauthorized_flows,
        eviction,
        eviction_error,
        forensic_receipt,
        scan_duration_us,
    })
}
