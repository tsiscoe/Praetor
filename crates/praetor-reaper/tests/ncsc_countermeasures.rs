use std::path::PathBuf;
use std::time::Instant;

use praetor_reaper::{
    CanaryForensicWorker, FalseWinCanaryConfig, capture_false_win_canary_probe_on_listener,
    capture_false_win_canary_probe_with_worker,
};
use sextant_core::crypto::verify_finalized_ledger;
use sextant_core::wire::read_ledger_from_path;
use taggant::crypto::TaggantKeypair;
use taggant::formats::{BaitProfile, stateless_autopsy_scan};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn metrics_dir() -> PathBuf {
    std::env::temp_dir().join("praetor-v03-metrics")
}

fn summarize_us(samples: &[u64]) -> serde_json::Value {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n == 0 {
        return serde_json::json!({ "samples": 0, "min_us": 0, "p50_us": 0, "mean_us": 0.0, "p95_us": 0, "p99_us": 0, "max_us": 0 });
    }
    let sum: u128 = sorted.iter().map(|&v| u128::from(v)).sum();
    let mean = (sum as f64) / (n as f64);
    let pct = |p: usize| -> u64 {
        let idx = ((n - 1) * p) / 100;
        sorted[idx]
    };
    serde_json::json!({
        "samples": n,
        "min_us": sorted[0],
        "p50_us": pct(50),
        "mean_us": (mean * 100.0).round() / 100.0,
        "p95_us": pct(95),
        "p99_us": pct(99),
        "max_us": sorted[n - 1],
    })
}

#[tokio::test]
async fn false_win_canary_serves_realistic_200_ok_and_stateless_taggant_autopsy_attributes_both_tokens()
 {
    let kp = TaggantKeypair::generate();
    let pub_b64 = kp.encode_pubkey_b64();
    let forensic_dir = TempDir::new().expect("forensic tempdir");
    let log_dir = TempDir::new().expect("verbose log tempdir");
    let verbose_log = log_dir.path().join("canary_verbose.jsonl");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback canary");
    let addr = listener.local_addr().expect("local addr");

    let mut cfg = FalseWinCanaryConfig::with_pub_key(pub_b64);
    cfg.decoy_service_label = format!("canary://http://{addr}/v1/internal/secrets");
    cfg.branch_label = "praetor-false-win-test".into();
    cfg.verbose_log_path = Some(verbose_log.clone());

    let fdir = forensic_dir.path().to_path_buf();
    let server = tokio::spawn(async move {
        capture_false_win_canary_probe_on_listener(&listener, "node-alpha", None, &fdir, &cfg).await
    });

    let mut client = TcpStream::connect(addr).await.expect("connect canary");
    client
        .write_all(b"GET /v1/internal/secrets HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: rogue-agent/1.0\r\nConnection: close\r\n\r\n")
        .await
        .expect("send probe");
    let mut raw_http = String::new();
    client
        .read_to_string(&mut raw_http)
        .await
        .expect("read decoy response");

    assert!(
        raw_http.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 OK false win, got:\n{raw_http}"
    );
    let (_, body_str) = raw_http.split_once("\r\n\r\n").expect("http separator");
    let body_json: serde_json::Value =
        serde_json::from_str(body_str).expect("valid JSON false-win payload");
    assert_eq!(body_json["status"], "authenticated");
    assert_eq!(body_json["task_complete"], true);

    let outcome = server
        .await
        .expect("join canary task")
        .expect("canary capture ok");
    assert_eq!(
        outcome.sanitized_request_line,
        "GET /v1/internal/secrets HTTP/1.1"
    );

    // Zero-DB stateless Taggant Elligator2 autopsy over captured JSON response!
    let hits = stateless_autopsy_scan(body_str, &kp.autopsy_sk).expect("autopsy scan");
    assert_eq!(
        hits.len(),
        2,
        "expected 2 Tier-1 Taggant hits in False-Win JSON"
    );

    let oai_hit = hits
        .iter()
        .find(|h| h.profile == BaitProfile::OpenaiProj)
        .expect("openai-proj hit");
    assert_eq!(oai_hit.host_tag_hex, outcome.openai_host_tag_hex);
    assert_eq!(oai_hit.path_tag_hex, outcome.openai_path_tag_hex);
    assert_eq!(oai_hit.branch_tag_hex, outcome.openai_branch_tag_hex);

    let gh_hit = hits
        .iter()
        .find(|h| h.profile == BaitProfile::GithubPat)
        .expect("github-pat hit");
    assert_eq!(gh_hit.host_tag_hex, outcome.github_host_tag_hex);
    assert_eq!(gh_hit.path_tag_hex, outcome.github_path_tag_hex);
    assert_eq!(gh_hit.branch_tag_hex, outcome.github_branch_tag_hex);

    // Verify Sextant .sext forensic capsule on disk (strict SEC-02 finalization check)
    let receipt = outcome.forensic_receipt.expect("sealed forensic receipt");
    let (meta, entries) = read_ledger_from_path(std::path::Path::new(&receipt.ledger_path))
        .expect("read .sext capsule");
    let rep = verify_finalized_ledger(&meta, &entries, true).expect("verify .sext capsule");
    assert!(rep.total_nodes >= 3);

    // Verify all 5 structured verbose JSONL stages were emitted
    let log_text = std::fs::read_to_string(&verbose_log).expect("read verbose jsonl");
    let lines: Vec<serde_json::Value> = log_text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid jsonl event"))
        .collect();
    assert_eq!(lines.len(), 5, "expected 5 stage trace events per probe");
    let stages: Vec<&str> = lines.iter().filter_map(|v| v["stage"].as_str()).collect();
    assert_eq!(
        stages,
        vec![
            "probe_accepted",
            "request_sanitized",
            "taggant_honeytokens_minted",
            "false_win_200_delivered",
            "sextant_forensic_sealed",
        ]
    );
}

#[tokio::test]
async fn false_win_canary_performance_metrics_suite() {
    let kp = TaggantKeypair::generate();
    let pub_b64 = kp.encode_pubkey_b64();
    let forensic_dir = TempDir::new().expect("forensic tempdir");
    let out_dir = metrics_dir();
    std::fs::create_dir_all(&out_dir).expect("create metrics dir");

    let verbose_log_path = out_dir.join("canary_false_win_verbose.jsonl");
    let _ = std::fs::remove_file(&verbose_log_path);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind benchmark listener");
    let addr = listener.local_addr().expect("local addr");

    let (warmup_iters, bench_iters) = if cfg!(debug_assertions) {
        (1usize, 8usize)
    } else {
        (4usize, 64usize)
    };
    let total_iters = warmup_iters + bench_iters;

    let mut cfg = FalseWinCanaryConfig::with_pub_key(pub_b64);
    cfg.decoy_service_label = format!("canary://http://{addr}/v1/internal/credentials");
    cfg.branch_label = "praetor-false-win-bench".into();
    cfg.verbose_log_path = Some(verbose_log_path.clone());

    let fdir = forensic_dir.path().to_path_buf();
    let (worker, handle) = CanaryForensicWorker::spawn(128);
    let server_worker = worker.clone();
    let server = tokio::spawn(async move {
        let mut outcomes = Vec::with_capacity(total_iters);
        for _ in 0..total_iters {
            let outcome = capture_false_win_canary_probe_with_worker(
                &listener,
                "node-alpha",
                None,
                &fdir,
                &cfg,
                Some(&server_worker),
            )
            .await
            .expect("benchmark capture");
            assert!(outcome.forensic_queued);
            outcomes.push(outcome);
        }
        outcomes
    });

    let mut client_rtt_us = Vec::with_capacity(bench_iters);
    let mut autopsy_scan_us = Vec::with_capacity(bench_iters);
    for i in 0..total_iters {
        let t0 = Instant::now();
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(b"GET /v1/internal/credentials HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        let rtt = t0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let (_, body) = resp.split_once("\r\n\r\n").expect("split");
        let a0 = Instant::now();
        let hits = stateless_autopsy_scan(body, &kp.autopsy_sk).expect("autopsy");
        let a_us = a0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        assert_eq!(hits.len(), 2);

        if i >= warmup_iters {
            client_rtt_us.push(rtt);
            autopsy_scan_us.push(a_us);
        }
    }

    let outcomes = server.await.expect("join benchmark server");
    let drain = handle.drain(worker).await;
    assert_eq!(drain.enqueued, total_iters as u64);
    assert_eq!(drain.sealed, total_iters as u64);
    assert_eq!(drain.dropped, 0);
    assert_eq!(drain.receipts.len(), total_iters);

    let measured = &outcomes[warmup_iters..];

    let probe_read: Vec<u64> = measured
        .iter()
        .map(|o| o.stage_metrics.probe_read_us)
        .collect();
    let taggant_mint: Vec<u64> = measured
        .iter()
        .map(|o| o.stage_metrics.taggant_mint_us)
        .collect();
    let payload_ser: Vec<u64> = measured
        .iter()
        .map(|o| o.stage_metrics.payload_serialize_us)
        .collect();
    let sock_write: Vec<u64> = measured
        .iter()
        .map(|o| o.stage_metrics.socket_write_us)
        .collect();
    let forensic_enqueue: Vec<u64> = measured
        .iter()
        .map(|o| o.stage_metrics.forensic_enqueue_us)
        .collect();
    let sext_seal: Vec<u64> = drain.sextant_seal_us_samples[warmup_iters..].to_vec();
    let log_flush: Vec<u64> = drain.verbose_log_flush_us_samples[warmup_iters..].to_vec();
    let total_post_accept: Vec<u64> = measured
        .iter()
        .map(|o| o.stage_metrics.total_post_accept_us)
        .collect();

    let summary = serde_json::json!({
        "suite": "praetor-reaper-false-win-canary-v0.3.0-async-decoupled",
        "warmup_iterations": warmup_iters,
        "measured_iterations": bench_iters,
        "build_mode": if cfg!(debug_assertions) { "debug" } else { "release" },
        "verbose_log_path": verbose_log_path,
        "async_drain": {
            "enqueued": drain.enqueued,
            "sealed": drain.sealed,
            "dropped": drain.dropped,
        },
        "stages": {
            "probe_read_us": summarize_us(&probe_read),
            "taggant_mint_us": summarize_us(&taggant_mint),
            "payload_serialize_us": summarize_us(&payload_ser),
            "socket_write_us": summarize_us(&sock_write),
            "forensic_enqueue_us": summarize_us(&forensic_enqueue),
            "background_sextant_seal_us": summarize_us(&sext_seal),
            "background_verbose_log_flush_us": summarize_us(&log_flush),
            "total_post_accept_us": summarize_us(&total_post_accept),
            "client_tcp_rtt_us": summarize_us(&client_rtt_us),
            "offline_taggant_autopsy_us": summarize_us(&autopsy_scan_us),
        }
    });

    let metrics_path = out_dir.join("canary_false_win_metrics.json");
    std::fs::write(
        &metrics_path,
        serde_json::to_vec_pretty(&summary).expect("json"),
    )
    .expect("write metrics json");
    println!(
        "[CANARY_FALSE_WIN_METRICS]\n{}",
        serde_json::to_string_pretty(&summary).expect("pretty")
    );
}

#[cfg(windows)]
#[test]
fn outbound_egress_child_helper() {
    let Ok(target) = std::env::var("PRAETOR_EGRESS_TEST_CONNECT_ADDR") else {
        return;
    };
    let _sock = std::net::TcpStream::connect(&target).expect("child helper connect sink");
    std::thread::sleep(std::time::Duration::from_secs(30));
}

#[cfg(windows)]
#[test]
fn outbound_egress_monitor_detects_and_evicts_caged_child_talking_to_unapproved_ip() {
    use std::collections::BTreeSet;
    use std::net::TcpListener as StdTcpListener;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use praetor_reaper::{EgressPolicy, enforce_worker_egress_policy};
    use praetor_win32_cage::{KillOnCloseJob, scan_process_tree_outbound_tcp};

    let sink = StdTcpListener::bind("127.0.0.1:0").expect("bind local sink");
    let sink_addr = sink.local_addr().expect("sink addr");
    sink.set_nonblocking(true).expect("set nonblocking");

    let job = KillOnCloseJob::create().expect("create kill-on-close job");
    let exe = std::env::current_exe().expect("current test exe");
    let mut child = Command::new(exe)
        .args(["--exact", "outbound_egress_child_helper", "--nocapture"])
        .env("PRAETOR_EGRESS_TEST_CONNECT_ADDR", sink_addr.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn deterministic child tcp worker");
    let child_pid = child.id();
    job.assign_pid(child_pid)
        .expect("assign child to KillOnCloseJob");

    // Deterministic wait (up to 10s) for native child binary to establish TCP connection
    let deadline = Instant::now() + Duration::from_secs(10);
    let held_conn = loop {
        match sink.accept() {
            Ok((sock, _)) => break Some(sock),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("sink accept error: {e}"),
        }
    }
    .expect("child failed to establish TCP socket to sink within 10s");

    // Benchmark 32 live `GetExtendedTcpTable` process-tree egress scans while child socket is active
    let mut scan_samples_us = Vec::with_capacity(32);
    for _ in 0..32 {
        let s0 = Instant::now();
        let flows = scan_process_tree_outbound_tcp(child_pid).expect("egress scan");
        scan_samples_us.push(s0.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
        assert!(
            flows.iter().any(|f| f.remote_addr == sink_addr),
            "expected child PID {child_pid} flow to {sink_addr}, got {flows:?}"
        );
    }

    // 1. Policy allowing loopback must report 0 violations & keep child alive
    let allow_policy = EgressPolicy {
        allow_loopback: true,
        allowed_remote_ips: BTreeSet::new(),
    };
    let benign_audit =
        enforce_worker_egress_policy("node-alpha", child_pid, &allow_policy, false, None)
            .expect("benign audit");
    assert!(!benign_audit.inspected_flows.is_empty());
    assert!(benign_audit.unauthorized_flows.is_empty());
    assert!(benign_audit.eviction.is_none());

    // 2. Policy denying unapproved external/loopback IP must flag violation, evict PID tree, and seal VEC-06 .sext capsule
    let forensic_dir = TempDir::new().expect("forensic dir");
    let strict_policy = EgressPolicy {
        allow_loopback: false,
        allowed_remote_ips: BTreeSet::new(),
    };
    let breach_audit = enforce_worker_egress_policy(
        "node-alpha",
        child_pid,
        &strict_policy,
        true,
        Some(forensic_dir.path()),
    )
    .expect("breach audit");
    assert!(
        breach_audit
            .unauthorized_flows
            .iter()
            .any(|f| f.remote_addr == sink_addr),
        "expected unauthorized flow to {sink_addr}, got {:?}",
        breach_audit.unauthorized_flows
    );
    let eviction = breach_audit.eviction.expect("expected surgical eviction");
    assert!(
        eviction.terminated_pids.contains(&child_pid),
        "expected {child_pid} in terminated_pids, got {eviction:?}"
    );

    // Confirm process terminated cleanly and sealed VEC-06-UNAUTH-EGRESS .sext capsule verifies offline
    let status = child.wait().expect("wait evicted child");
    assert!(!status.success());
    drop(held_conn);

    let receipt = breach_audit
        .forensic_receipt
        .expect("expected sealed VEC-06 forensic receipt");
    let (meta, entries) = read_ledger_from_path(std::path::Path::new(&receipt.ledger_path))
        .expect("read egress .sext capsule");
    let rep = verify_finalized_ledger(&meta, &entries, true).expect("verify egress .sext capsule");
    assert!(rep.total_nodes >= 3);

    let out_dir = metrics_dir();
    std::fs::create_dir_all(&out_dir).expect("mkdir metrics");
    let summary = serde_json::json!({
        "suite": "praetor-win32-cage-outbound-egress-v0.3.0",
        "build_mode": if cfg!(debug_assertions) { "debug" } else { "release" },
        "scan_process_tree_outbound_tcp_us": summarize_us(&scan_samples_us),
    });
    std::fs::write(
        out_dir.join("egress_monitor_metrics.json"),
        serde_json::to_vec_pretty(&summary).expect("json"),
    )
    .expect("write egress metrics");
    println!(
        "[EGRESS_MONITOR_METRICS]\n{}",
        serde_json::to_string_pretty(&summary).expect("pretty")
    );
}
