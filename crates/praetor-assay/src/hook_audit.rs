#![forbid(unsafe_code)]
//! Antigravity / Praetor Hook Topology & Baseline Drift Auditor.
//!
//! Catches the exact wiring failures discovered on NodeGamma:
//! 1. Active workspace `hooks.json` still pointing to legacy Python/Node fallback scripts.
//! 2. Missing global `~/.gemini/config/hooks.json` (allowing workspaces to escape Praetor).
//! 3. Wrong `--node <name>` flag inside `hooks.json` compared to local hostname.
//! 4. Missing `praetor_baselines.db` or absent `praetor-hook.exe` release binary.

use std::path::{Path, PathBuf};

use crate::{Finding, Severity};

pub fn canonical_local_node_name() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".into())
        .to_ascii_lowercase();
    if raw.starts_with("node-gamma") {
        "node-gamma".into()
    } else if raw.starts_with("node-alpha") {
        "node-alpha".into()
    } else if raw.starts_with("phaseone") {
        "node-beta".into()
    } else if raw.starts_with("node-delta") {
        "node-delta".into()
    } else {
        raw
    }
}

pub fn audit_hook_topology(workspace_root: &Path, user_home: Option<&Path>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let expected_node = canonical_local_node_name();

    // 1. Active workspace `.agents/hooks.json`
    let ws_hooks = workspace_root.join(".agents").join("hooks.json");
    audit_single_hooks_file(&ws_hooks, "active-workspace", &expected_node, &mut findings);

    // 2. Nested `global_workspace/.agents/hooks.json` (if present under workspace_root)
    let gw_hooks = workspace_root
        .join("global_workspace")
        .join(".agents")
        .join("hooks.json");
    if gw_hooks.is_file() {
        audit_single_hooks_file(
            &gw_hooks,
            "global-workspace-repo",
            &expected_node,
            &mut findings,
        );
    }

    // 3. Global machine-local Antigravity hooks (`~/.gemini/config/hooks.json`)
    if let Some(home) = user_home {
        let global_gemini_hooks = home.join(".gemini").join("config").join("hooks.json");
        if !global_gemini_hooks.is_file() {
            findings.push(Finding::new(
                "HOOK-GLOBAL-ABSENT",
                Severity::High,
                "hook-topology",
                global_gemini_hooks.display().to_string(),
                "global ~/.gemini/config/hooks.json is absent — workspaces outside global_workspace escape Praetor PreToolUse enforcement",
            ));
        } else {
            audit_single_hooks_file(
                &global_gemini_hooks,
                "global-gemini",
                &expected_node,
                &mut findings,
            );
        }

        // 4. Verify Praetor local vault & baselines DB
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Local"));
        let baseline_db = local_appdata.join("Praetor").join("praetor_baselines.db");
        if !baseline_db.is_file() {
            findings.push(Finding::new(
                "REAPER-BASELINE-MISSING",
                Severity::High,
                "hook-topology",
                baseline_db.display().to_string(),
                "praetor_baselines.db not found in local Praetor vault",
            ));
        }
    }

    findings
}

fn audit_single_hooks_file(
    path: &Path,
    label: &str,
    expected_node: &str,
    findings: &mut Vec<Finding>,
) {
    let target = path.display().to_string();
    if !path.is_file() {
        findings.push(Finding::new(
            "HOOK-FILE-MISSING",
            Severity::High,
            "hook-topology",
            target,
            format!("expected {label} hooks.json is absent"),
        ));
        return;
    }

    let Ok(content) = std::fs::read_to_string(path) else {
        findings.push(Finding::new(
            "HOOK-FILE-UNREADABLE",
            Severity::High,
            "hook-topology",
            target,
            format!("failed to read {label} hooks.json"),
        ));
        return;
    };

    let low = content.to_ascii_lowercase();
    if low.contains("validate-tool-call.py") || low.contains("validate-tool-call.mjs") {
        findings.push(Finding::new(
            "HOOK-LEGACY-FALLBACK",
            Severity::Critical,
            "hook-topology",
            target.clone(),
            format!(
                "{label} hooks.json still points to legacy script fallback instead of compiled praetor-hook.exe"
            ),
        ));
    } else if !low.contains("praetor-hook") {
        findings.push(Finding::new(
            "HOOK-NO-PRAETOR",
            Severity::High,
            "hook-topology",
            target.clone(),
            format!("{label} hooks.json does not reference praetor-hook"),
        ));
    }

    if low.contains("praetor-hook") && !low.contains("praetor-assay") && !low.contains("supply-pkg")
    {
        findings.push(Finding::new(
            "HOOK-NO-SUPPLY-GATE",
            Severity::Medium,
            "hook-topology",
            target.clone(),
            format!(
                "{label} hooks.json does not chain praetor-assay gate-command for package-install and cookie-scraper enforcement"
            ),
        ));
    }

    if expected_node != "unknown"
        && let Some(idx) = low.find("--node ")
    {
        let after = &low[idx + 7..];
        let configured = after
            .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
            .next()
            .unwrap_or("");
        if !configured.is_empty() && configured != "auto" && configured != expected_node {
            findings.push(Finding::new(
                "HOOK-NODE-MISMATCH",
                Severity::Medium,
                "hook-topology",
                target,
                format!(
                    "{label} hooks.json specifies '--node {configured}' on host '{expected_node}'"
                ),
            ));
        }
    }
}
