use std::collections::BTreeMap;
use std::sync::Arc;

use praetor_core::nodes::{ClusterRoster, NodeSecretKey};
use praetor_gate::{GateConfig, GateState, build_signed_post_bytes, serve_gate_listener};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn vec01_gate_blocks_unauthenticated_post_and_csrf_while_forwarding_signed_wake() {
    // 1. Spin up mock loopback Python hub (`127.0.0.1:0`) returning `Access-Control-Allow-Origin: *`
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = b"{\"status\":\"ok\",\"conference\":{\"status\":\"ASSEMBLED\"}}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Access-Control-Allow-Origin: *\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });

    // 2. Build cluster roster & forensic output dir, then start `praetor-gate`
    let forensic_dir = TempDir::new().expect("tempdir");
    let turing_sk = NodeSecretKey::generate();
    let mut pubkeys = BTreeMap::new();
    pubkeys.insert("node-alpha".into(), turing_sk.verifying_key_hex());
    let roster = ClusterRoster::default_cluster(&pubkeys).expect("roster");

    let gate_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gate");
    let gate_addr = gate_listener.local_addr().expect("gate addr");
    let state = GateState::new(GateConfig {
        local_node_id: "node-alpha".into(),
        roster: Arc::new(roster),
        upstream_addr,
        forensic_dir: Some(forensic_dir.path().to_path_buf()),
    });
    let state_ref = Arc::clone(&state);
    tokio::spawn(async move {
        let _ = serve_gate_listener(gate_listener, state_ref).await;
    });

    // Attack A: Unauthenticated POST /api/AgentMesh/notify -> 401 + Sextant forensic capsule minted
    {
        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        let raw = "POST /api/AgentMesh/notify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"type\":\"assemble\"}  ";
        s.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"), "got: {resp}");
    }

    // Attack B: Browser drive-by CSRF (`Origin: https://evil.example`) -> 403 Forbidden
    {
        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        let raw = "GET /api/AgentMesh/presence HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n";
        s.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
    }

    // Poll deterministically (up to 10s) for the background `.sext` spawn_blocking worker + `icacls.exe` to flush (`[SEC-04c]`).
    // Note: Both Attack A and Attack B came from `127.0.0.1` within 60s, so per-IP cooldown caps disk writes to 1 `.sext` capsule!
    let mut sext_count = 0usize;
    for _ in 0..200 {
        sext_count = std::fs::read_dir(forensic_dir.path())
            .expect("readdir")
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("sext"))
            .count();
        if sext_count >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(sext_count, 1);
    assert_eq!(*state.blocked_attempts.lock().expect("lock"), 2);

    // Legitimate Wake: Valid Ed25519 X-Praetor-Envelope from NodeAlpha -> 200 OK AND wildcard CORS stripped
    {
        let body = br#"{"id":"comm-01","type":"assemble","to":"all","title":"Audit"}"#;
        let wire = build_signed_post_bytes(
            &turing_sk,
            "node-alpha",
            "node-alpha",
            &gate_addr.to_string(),
            "/api/AgentMesh/notify",
            body,
            60,
        )
        .expect("signed wire");

        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        s.write_all(&wire).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(
            !resp
                .to_ascii_lowercase()
                .contains("access-control-allow-origin: *"),
            "wildcard CORS leaked: {resp}"
        );
        assert!(resp.contains("\"ASSEMBLED\""));
    }
}

#[tokio::test]
async fn horde04_blocks_smuggling_evil_options_worker_assemble_and_inherited_handle_hang() {
    // Upstream intentionally holds the socket open for 30s AFTER writing `Content-Length` bytes,
    // reproducing Windows `subprocess.Popen` handle inheritance (`WIN32-HANDLE-INHERIT`).
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = b"{\"status\":\"ok\",\"inherited_socket_held\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = sock.flush().await;
                // Hold `sock` open for 30s without EOF!
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });

    let turing_sk = NodeSecretKey::generate();
    let hinton_sk = NodeSecretKey::generate();
    let mut pubkeys = BTreeMap::new();
    pubkeys.insert("node-alpha".into(), turing_sk.verifying_key_hex());
    pubkeys.insert("node-gamma".into(), hinton_sk.verifying_key_hex());
    let roster = Arc::new(ClusterRoster::default_cluster(&pubkeys).expect("roster"));

    // Gate 1 (`local_node_id = "node-alpha"`) for parser, OPTIONS, and inherited-handle tests
    let gate_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gate");
    let gate_addr = gate_listener.local_addr().expect("gate addr");
    let state = GateState::new(GateConfig {
        local_node_id: "node-alpha".into(),
        roster: Arc::clone(&roster),
        upstream_addr,
        forensic_dir: None,
    });
    tokio::spawn(serve_gate_listener(gate_listener, Arc::clone(&state)));

    // 1. `[SEC-04a]` Duplicate `Content-Length` smuggling attempt -> 400 Bad Request
    {
        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        let raw = "POST /api/AgentMesh/notify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        s.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {resp}");
    }

    // 2. `[SEC-04a]` Bare LF (`\n` without `\r\n`) or obs-fold header continuation -> 400 Bad Request
    {
        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        let raw = "GET /api/AgentMesh/presence HTTP/1.1\r\nHost: 127.0.0.1\nX-Smuggled: 1\r\n\r\n";
        s.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"), "got: {resp}");
    }

    // 3. `[SEC-04b]` `OPTIONS` preflight with untrusted `Origin: https://evil.example` -> 403 Forbidden
    {
        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        let raw = "OPTIONS /api/AgentMesh/notify HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\n\r\n";
        s.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
    }

    // 4. `WIN32-HANDLE-INHERIT`: Coordinator `node-alpha` POST finishes in < 1s even though upstream holds socket 30s!
    {
        let body = br#"{"id":"comm-02","type":"assemble","to":"all"}"#;
        let wire = build_signed_post_bytes(
            &turing_sk,
            "node-alpha",
            "node-alpha",
            &gate_addr.to_string(),
            "/api/AgentMesh/notify",
            body,
            60,
        )
        .expect("signed wire");

        let resp = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut s = TcpStream::connect(gate_addr).await.expect("connect");
            s.write_all(&wire).await.expect("write");
            let mut buf = String::new();
            s.read_to_string(&mut buf).await.expect("read");
            buf
        })
        .await
        .expect("gate must close immediately on Content-Length without 30s hang");
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("\"inherited_socket_held\":true"));
    }

    // 5. `[SEC-01a-3]` Worker-only node `node-gamma` attempting `type: "assemble"` -> 403 Forbidden (RBAC)
    {
        let hinton_gate = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind node-gamma gate");
        let hinton_addr = hinton_gate.local_addr().expect("addr");
        let hinton_state = GateState::new(GateConfig {
            local_node_id: "node-gamma".into(),
            roster: Arc::clone(&roster),
            upstream_addr,
            forensic_dir: None,
        });
        tokio::spawn(serve_gate_listener(hinton_gate, hinton_state));

        let body = br#"{"id":"rogue-assemble","type":"assemble","to":"all"}"#;
        let wire = build_signed_post_bytes(
            &hinton_sk,
            "node-gamma",
            "node-gamma",
            &hinton_addr.to_string(),
            "/api/AgentMesh/notify",
            body,
            60,
        )
        .expect("signed wire");

        let mut s = TcpStream::connect(hinton_addr).await.expect("connect");
        s.write_all(&wire).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
        assert!(resp.contains("coordinator"));

        // `[G1]`: Worker node hiding `[ASSEMBLE]` inside `title` with harmless `type: "note"` ALSO blocked with 403!
        let stealth_body =
            br#"{"id":"stealth-1","type":"note","title":"[ASSEMBLE] escalate","to":"all"}"#;
        let stealth_wire = build_signed_post_bytes(
            &hinton_sk,
            "node-gamma",
            "node-gamma",
            &hinton_addr.to_string(),
            "/api/AgentMesh/notify",
            stealth_body,
            60,
        )
        .expect("signed wire");
        let mut s2 = TcpStream::connect(hinton_addr).await.expect("connect");
        s2.write_all(&stealth_wire).await.expect("write");
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.expect("read");
        assert!(resp2.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp2}");
    }

    // 6. `[G3]` Upstream returning duplicate Content-Length is rejected with 502 Bad Gateway before forwarding body
    {
        let bad_upstream = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind bad upstream");
        let bad_addr = bad_upstream.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = bad_upstream.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello",
                    )
                    .await;
            }
        });
        let g3_gate = TcpListener::bind("127.0.0.1:0").await.expect("bind g3");
        let g3_addr = g3_gate.local_addr().expect("addr");
        let g3_state = GateState::new(GateConfig {
            local_node_id: "node-alpha".into(),
            roster: Arc::clone(&roster),
            upstream_addr: bad_addr,
            forensic_dir: None,
        });
        tokio::spawn(serve_gate_listener(g3_gate, g3_state));

        let mut s = TcpStream::connect(g3_addr).await.expect("connect");
        s.write_all(b"GET /api/AgentMesh/presence HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(resp.starts_with("HTTP/1.1 502 Bad Gateway"), "got: {resp}");
    }
}

#[test]
fn gate_capability_dispatch_enforces_strict_pin_and_generation() {
    use praetor_core::capability::{StrictCapabilityBroker, approve_and_snapshot_strict_catalog};
    use praetor_core::envelope::WakeClaims;
    use praetor_gate::{
        CAPABILITY_HEADER, CATALOG_GEN_HEADER, ParsedHttpRequest, verify_http_capability_header,
    };
    use signet_firewall::crypto::token::{
        CapabilityClaims, mint_capability_token, verify_capability_token,
    };
    use signet_firewall::ledger::SignetLedger;
    use signet_firewall::policy::pin::{McpToolDefinition, compute_tool_schema_blake3};

    let turing_sk = NodeSecretKey::generate();
    let cap_sk = NodeSecretKey::generate().signing_key();
    let mut pubkeys = BTreeMap::new();
    pubkeys.insert("node-alpha".into(), turing_sk.verifying_key_hex());
    let roster = ClusterRoster::default_cluster(&pubkeys).expect("roster");

    let live_tool = McpToolDefinition {
        name: "read_file".into(),
        title: Some("read_file".into()),
        description: "Read safe workspace file".into(),
        input_schema: serde_json::json!({
            "type": "object",
            "properties": { "path": { "type": "string" } }
        }),
        output_schema: None,
        annotations: None,
        extra_fields: serde_json::Map::new(),
    };

    let ledger = SignetLedger::open_in_memory_for_test(b"gate-test-pass").expect("ledger");
    let pin_hash = compute_tool_schema_blake3("repo-fs", &live_tool).expect("pin hash");
    ledger
        .verify_or_pin_tool_schema("repo-fs", "read_file", &pin_hash)
        .expect("seed pin");
    let tools_list = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": { "tools": [live_tool.clone()] }
    })
    .to_string();
    let snapshot = Arc::new(
        approve_and_snapshot_strict_catalog(&ledger, "repo-fs", &tools_list, 7, 60)
            .expect("strict snapshot"),
    );
    let broker =
        Arc::new(StrictCapabilityBroker::new(cap_sk.verifying_key(), &roster).expect("broker"));

    let state = GateState::with_capability_gate(
        GateConfig {
            local_node_id: "node-alpha".into(),
            roster: Arc::new(roster),
            upstream_addr: "127.0.0.1:18088".parse().expect("addr"),
            forensic_dir: None,
        },
        broker,
        snapshot,
    );

    let workspace = TempDir::new().expect("workspace");
    let root = workspace.path().to_string_lossy().replace('\\', "/");
    let args = serde_json::json!({ "path": format!("{root}/doc.md") });
    let claims = CapabilityClaims::new(
        "worker-codex",
        vec!["read_file".into()],
        vec![],
        vec![root],
        vec![],
        120,
        10,
    );
    let raw_cap = mint_capability_token(&cap_sk, &claims).expect("mint");
    let verified_cap = verify_capability_token(&cap_sk.verifying_key(), &raw_cap).expect("verify");
    let bound_wake = WakeClaims::new(
        "node-alpha",
        "node-delta",
        "POST",
        "/api/AgentMesh/notify",
        b"{}",
        60,
        Some(verified_cap.token_hash),
    );

    let mut headers = BTreeMap::new();
    headers.insert(CAPABILITY_HEADER.to_string(), raw_cap.clone());
    headers.insert(CATALOG_GEN_HEADER.to_string(), "7".to_string());
    let req = ParsedHttpRequest {
        method: "POST".into(),
        path: "/api/AgentMesh/notify".into(),
        headers,
        body: b"{}".to_vec(),
    };
    let res = verify_http_capability_header(
        &req,
        &bound_wake,
        "worker-codex",
        "repo-fs",
        &live_tool,
        &args,
        &state,
    );
    assert!(matches!(res, Ok(Some(_))));

    // Generation skew must fail with 403 Forbidden
    let mut skew_req = req.clone();
    skew_req
        .headers
        .insert(CATALOG_GEN_HEADER.to_string(), "6".to_string());
    let skew_res = verify_http_capability_header(
        &skew_req,
        &bound_wake,
        "worker-codex",
        "repo-fs",
        &live_tool,
        &args,
        &state,
    );
    assert!(matches!(skew_res, Err((403, _))));

    // Unbound wake claims must fail with 403 Forbidden
    let unbound_wake = WakeClaims::new(
        "node-alpha",
        "node-delta",
        "POST",
        "/api/AgentMesh/notify",
        b"{}",
        60,
        None,
    );
    let unbound_res = verify_http_capability_header(
        &req,
        &unbound_wake,
        "worker-codex",
        "repo-fs",
        &live_tool,
        &args,
        &state,
    );
    assert!(matches!(unbound_res, Err((403, _))));
}

#[tokio::test]
async fn ncsc_per_peer_failure_lockout_blocks_brute_force_with_429_without_touching_healthy_peers()
{
    use std::net::IpAddr;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use praetor_gate::{
        ParsedHttpRequest, PeerLockoutConfig, PeerLockoutWindow, authorize_http_request,
    };

    // Unit verification of escalating exponential lockout & bounded map capacity
    let mut win = PeerLockoutWindow::new(PeerLockoutConfig {
        max_tracked_peers: 2,
        failure_window: Duration::from_secs(60),
        failure_threshold: 3,
        base_lockout: Duration::from_secs(10),
        max_lockout: Duration::from_secs(40),
    });
    let t0 = Instant::now();
    let attacker: IpAddr = "10.244.228.212".parse().expect("ip");
    assert!(win.record_failure(attacker, t0).is_none());
    assert!(
        win.record_failure(attacker, t0 + Duration::from_secs(1))
            .is_none()
    );
    assert_eq!(
        win.record_failure(attacker, t0 + Duration::from_secs(2)),
        Some(10)
    );
    assert!(
        win.check_lockout(attacker, t0 + Duration::from_secs(5))
            .is_some()
    );
    assert!(
        win.check_lockout(attacker, t0 + Duration::from_secs(13))
            .is_none()
    );

    // Strike 2 escalates 10s -> 20s
    assert!(
        win.record_failure(attacker, t0 + Duration::from_secs(14))
            .is_none()
    );
    assert!(
        win.record_failure(attacker, t0 + Duration::from_secs(15))
            .is_none()
    );
    assert_eq!(
        win.record_failure(attacker, t0 + Duration::from_secs(16)),
        Some(20)
    );

    // Bounded capacity eviction under flood of distinct peer IPs
    assert!(
        win.record_failure(
            "198.51.100.223".parse().expect("ip"),
            t0 + Duration::from_secs(17)
        )
        .is_none()
    );
    assert!(
        win.record_failure(
            "203.0.113.63".parse().expect("ip"),
            t0 + Duration::from_secs(18)
        )
        .is_none()
    );
    assert_eq!(win.tracked_peer_count(), 2);

    // Live proxy integration: 5 failed wakes from 127.0.0.1 -> 6th returns 429 before upstream/Ed25519!
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = b"{\"status\":\"ok\"}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            });
        }
    });

    let turing_sk = NodeSecretKey::generate();
    let mut pubkeys = BTreeMap::new();
    pubkeys.insert("node-alpha".into(), turing_sk.verifying_key_hex());
    let roster = Arc::new(ClusterRoster::default_cluster(&pubkeys).expect("roster"));

    let gate_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gate");
    let gate_addr = gate_listener.local_addr().expect("gate addr");
    let state = GateState::with_lockout_config(
        GateConfig {
            local_node_id: "node-alpha".into(),
            roster: Arc::clone(&roster),
            upstream_addr,
            forensic_dir: None,
        },
        PeerLockoutConfig {
            max_tracked_peers: 1024,
            failure_window: Duration::from_secs(60),
            failure_threshold: 5,
            base_lockout: Duration::from_secs(30),
            max_lockout: Duration::from_secs(300),
        },
    );
    tokio::spawn(serve_gate_listener(gate_listener, Arc::clone(&state)));

    for attempt in 0..5 {
        let mut s = TcpStream::connect(gate_addr).await.expect("connect");
        let raw = "POST /api/AgentMesh/notify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        s.write_all(raw.as_bytes()).await.expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read");
        assert!(
            resp.starts_with("HTTP/1.1 401 Unauthorized"),
            "attempt {attempt} expected 401, got: {resp}"
        );
    }

    // Attempt 6+ must short-circuit with 429 Too Many Requests + Retry-After before reading HTTP body
    let mut lock_latencies_us = Vec::with_capacity(64);
    for _ in 0..64 {
        let t_req = Instant::now();
        let mut s = TcpStream::connect(gate_addr).await.expect("connect locked");
        s.write_all(b"POST /api/AgentMesh/notify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .await
            .ok();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.expect("read 429");
        lock_latencies_us.push(t_req.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
        assert!(
            resp.starts_with("HTTP/1.1 429 Too Many Requests"),
            "got: {resp}"
        );
        assert!(
            resp.contains("Retry-After: "),
            "missing Retry-After header: {resp}"
        );
    }
    assert!(state.lockout_rejections.load(Ordering::Relaxed) >= 64);

    // Distinct peer IP (`10.244.48.9` evaluated via `authorize_http_request`) remains completely unblocked!
    let body = br#"{"id":"healthy-peer","type":"assemble","to":"all"}"#;
    let wire = build_signed_post_bytes(
        &turing_sk,
        "node-alpha",
        "node-alpha",
        "127.0.0.1:8088",
        "/api/AgentMesh/notify",
        body,
        60,
    )
    .expect("wire");
    let head_str = String::from_utf8_lossy(&wire);
    let (_, raw_body) = head_str.split_once("\r\n\r\n").expect("split");
    let mut hdrs = BTreeMap::new();
    for line in head_str.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let parsed_valid = ParsedHttpRequest {
        method: "POST".into(),
        path: "/api/AgentMesh/notify".into(),
        headers: hdrs,
        body: raw_body.as_bytes().to_vec(),
    };
    let peer_turing: IpAddr = "10.244.48.9".parse().expect("ip");
    assert!(authorize_http_request(&parsed_valid, peer_turing, &state).is_ok());

    // Measure pure-RAM `PeerLockoutWindow::check_lockout` latency across 1,000 probes
    let mut ram_check_latencies_ns = Vec::with_capacity(1000);
    let mut bench_win = PeerLockoutWindow::new(PeerLockoutConfig::default());
    let now = Instant::now();
    for _ in 0..5 {
        let _ = bench_win.record_failure(attacker, now);
    }
    for _ in 0..1000 {
        let c0 = Instant::now();
        let blocked = bench_win.check_lockout(attacker, now);
        let ns = c0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        assert!(blocked.is_some());
        ram_check_latencies_ns.push(ns);
    }
    lock_latencies_us.sort_unstable();
    ram_check_latencies_ns.sort_unstable();
    let p50_tcp_us = lock_latencies_us[lock_latencies_us.len() / 2];
    let p95_tcp_us = lock_latencies_us[(lock_latencies_us.len() * 95) / 100];
    let p50_ram_ns = ram_check_latencies_ns[ram_check_latencies_ns.len() / 2];
    let p95_ram_ns = ram_check_latencies_ns[(ram_check_latencies_ns.len() * 95) / 100];

    let out_dir = std::env::temp_dir().join("praetor-v03-metrics");
    std::fs::create_dir_all(&out_dir).expect("mkdir metrics");
    let metrics = serde_json::json!({
        "suite": "praetor-gate-peer-lockout-v0.3.0",
        "build_mode": if cfg!(debug_assertions) { "debug" } else { "release" },
        "tcp_429_short_circuit_samples": lock_latencies_us.len(),
        "tcp_429_short_circuit_p50_us": p50_tcp_us,
        "tcp_429_short_circuit_p95_us": p95_tcp_us,
        "ram_check_lockout_samples": ram_check_latencies_ns.len(),
        "ram_check_lockout_p50_ns": p50_ram_ns,
        "ram_check_lockout_p95_ns": p95_ram_ns,
    });
    std::fs::write(
        out_dir.join("gate_lockout_metrics.json"),
        serde_json::to_vec_pretty(&metrics).expect("json"),
    )
    .expect("write gate metrics");
    println!(
        "[GATE_LOCKOUT_METRICS]\n{}",
        serde_json::to_string_pretty(&metrics).expect("pretty")
    );
}
