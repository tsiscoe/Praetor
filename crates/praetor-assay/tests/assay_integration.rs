#![forbid(unsafe_code)]

use praetor_assay::env_audit::{audit_site_packages, is_banned_package, normalize_pep503};
use praetor_assay::hook_audit::audit_hook_topology;
use praetor_assay::pe::scan_binary_bytes;
use praetor_assay::policy::{GateDecision, evaluate_command, evaluate_pretool_json};
use praetor_assay::sha256;

/// Construct a minimal valid PE64 image for deterministic unit testing.
fn build_minimal_pe64(rwx_section: bool, extra_payload: &[u8]) -> Vec<u8> {
    let mut img = vec![0u8; 0x300];
    // DOS header: MZ + e_lfanew = 0x80
    img[0] = b'M';
    img[1] = b'Z';
    img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    // PE\0\0 + COFF header at 0x80
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    img[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // OptionalHeader size = 240

    // Optional Header PE32+ magic at 0x98
    img[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());

    // Section table at 0x98 + 0xf0 = 0x188
    let sec = 0x188;
    img[sec..sec + 6].copy_from_slice(b".rdata");
    let raw_size = extra_payload.len().max(0x100) as u32;
    img[sec + 8..sec + 12].copy_from_slice(&raw_size.to_le_bytes());
    img[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    img[sec + 16..sec + 20].copy_from_slice(&raw_size.to_le_bytes());
    img[sec + 20..sec + 24].copy_from_slice(&0x300u32.to_le_bytes());
    let chars: u32 = if rwx_section {
        0xe000_0020 // R+W+X
    } else {
        0x4000_0040 // R only
    };
    img[sec + 36..sec + 40].copy_from_slice(&chars.to_le_bytes());

    img.extend_from_slice(extra_payload);
    if img.len() < 0x400 {
        img.resize(0x400, 0);
    }
    img
}

#[test]
fn sha256_matches_nist_vectors_and_record_b64url() {
    assert_eq!(
        sha256::hex_lower(&sha256::digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256::hex_lower(&sha256::digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256::base64url_nopad_encode(&sha256::digest(b"")),
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    );
}

#[test]
fn pe_scanner_catches_embedded_pe_and_chrome_abe_ttp_cluster() {
    let inner_dll = build_minimal_pe64(false, b"HBD_ABE_ENC_B64\0IElevator\0DecryptData\0");
    let mut payload = Vec::new();
    payload.extend_from_slice(
        b"VirtualAllocEx\0WriteProcessMemory\0RtlAdjustPrivilege\0ImpersonateLoggedOnUser\0",
    );
    payload.extend_from_slice(&inner_dll);

    let outer = build_minimal_pe64(true, &payload);
    let report = scan_binary_bytes("synthetic_rookie.pyd", &outer);

    assert!(report.is_pe);
    assert!(
        !report.embedded_pe_offsets.is_empty(),
        "must detect nested PE-in-PE"
    );
    let rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"ASSAY-EMBEDDED-PE"),
        "missing ASSAY-EMBEDDED-PE: {rules:?}"
    );
    assert!(
        rules.contains(&"ASSAY-RWX-SECTION"),
        "missing ASSAY-RWX-SECTION: {rules:?}"
    );
    assert!(
        rules.contains(&"ASSAY-INJECT-CLUSTER"),
        "missing ASSAY-INJECT-CLUSTER: {rules:?}"
    );
    assert!(
        rules.contains(&"ASSAY-TOKEN-IMPERSONATE"),
        "missing ASSAY-TOKEN-IMPERSONATE: {rules:?}"
    );
    assert!(
        rules.contains(&"ASSAY-CHROME-ABE-EXTRACTOR"),
        "missing ASSAY-CHROME-ABE-EXTRACTOR: {rules:?}"
    );
}

#[test]
fn pe_scanner_clean_binary_has_zero_findings() {
    let clean = build_minimal_pe64(false, b"hello clean extension\0");
    let report = scan_binary_bytes("clean.pyd", &clean);
    assert!(report.is_pe);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn policy_gate_blocks_cookie_scrapers_and_forces_ask_on_pkg_installs() {
    let v1 = evaluate_command("uv tool install \"notebooklm-py[browser,cookies]\"", 0);
    assert_eq!(v1.decision, GateDecision::Deny);
    assert_eq!(v1.rule_id, "CRED-NLM-COOKIES-EXTRA");

    let v2 = evaluate_command(
        "uv tool install --with rookiepy \"notebooklm-py[browser]\"",
        0,
    );
    assert_eq!(v2.decision, GateDecision::Deny);
    assert_eq!(v2.rule_id, "CRED-BROWSER-COOKIE-SCRAPE");

    let v3 = evaluate_command("notebooklm auth inspect --browser chrome -v", 0);
    assert_eq!(v3.decision, GateDecision::Deny);
    assert_eq!(v3.rule_id, "CRED-NLM-AUTH-INSPECT-BROWSER");

    // Legitimate uv tool install without banned extra -> force_ask (never silent!)
    let v4 = evaluate_command("uv tool install \"notebooklm-py[browser]\"", 0);
    assert_eq!(v4.decision, GateDecision::ForceAsk);
    assert_eq!(v4.rule_id, "SUPPLY-PKG-INSTALL-GATE");

    // Backtick escape obfuscation check
    let v5 = evaluate_command("pip install roo`kie-cookies", 0);
    assert_eq!(v5.decision, GateDecision::Deny);

    // PEP 668 --break-system-packages hard deny (graphify pattern)
    let v_sys = evaluate_command(
        "pip install graphifyy -q --break-system-packages 2>/dev/null",
        0,
    );
    assert_eq!(v_sys.decision, GateDecision::Deny);
    assert_eq!(v_sys.rule_id, "SUPPLY-SYSTEM-PY-OVERRIDE");

    // Unvetted npx skills add -> force_ask
    let v_npx = evaluate_command("npx skills add vercel-labs/agent-skills -g -y", 0);
    assert_eq!(v_npx.decision, GateDecision::ForceAsk);
    assert_eq!(v_npx.rule_id, "SUPPLY-PKG-INSTALL-GATE");

    // Benign command allowed
    let v6 = evaluate_command("git status --short", 0);
    assert_eq!(v6.decision, GateDecision::Allow);

    // PreToolUse JSON envelope check
    let payload = r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"uv tool install \"notebooklm-py[browser,cookies]\""}}}"#;
    let vj = evaluate_pretool_json(payload);
    assert_eq!(vj.decision, GateDecision::Deny);
    assert!(vj.to_antigravity_json().contains("\"decision\":\"deny\""));
}

#[test]
fn pep503_and_record_quarantine_detection_works() {
    assert_eq!(normalize_pep503("Rookie_Cookies"), "rookie-cookies");
    assert!(is_banned_package("rookie_cookies"));
    assert!(is_banned_package("ROOKIEPY"));
    assert!(!is_banned_package("playwright"));

    let tmp = std::env::temp_dir().join(format!("praetor_assay_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let dist = tmp.join("demo_pkg-1.0.0.dist-info");
    std::fs::create_dir_all(&dist).unwrap();
    std::fs::write(
        dist.join("RECORD"),
        "demo_pkg/native.pyd,sha256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU,1024\n",
    )
    .unwrap();

    let mut findings = Vec::new();
    audit_site_packages(&tmp, &mut findings);
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "ASSAY-RECORD-MISSING-BINARY"),
        "must detect missing .pyd in RECORD: {findings:?}"
    );
}

#[test]
fn hook_topology_catches_legacy_fallback_and_absent_global_hooks() {
    let tmp = std::env::temp_dir().join(format!("praetor_assay_hooks_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let agents = tmp.join(".agents");
    std::fs::create_dir_all(&agents).unwrap();
    std::fs::write(
        agents.join("hooks.json"),
        r#"{"tool-call-safety":{"PreToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"python C:/githome/.agents/hooks/validate-tool-call.py"}]}]}}"#,
    )
    .unwrap();
    let fake_home = tmp.join("home");
    std::fs::create_dir_all(&fake_home).unwrap();

    let findings = audit_hook_topology(&tmp, Some(&fake_home));
    let _ = std::fs::remove_dir_all(&tmp);
    let rules: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains(&"HOOK-LEGACY-FALLBACK"),
        "missing HOOK-LEGACY-FALLBACK: {rules:?}"
    );
    assert!(
        rules.contains(&"HOOK-GLOBAL-ABSENT"),
        "missing HOOK-GLOBAL-ABSENT: {rules:?}"
    );
}
