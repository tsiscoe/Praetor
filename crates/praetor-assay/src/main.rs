#![forbid(unsafe_code)]

use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use praetor_assay::env_audit::{
    audit_uv_cache, audit_uv_tools, default_uv_cache_dir, default_uv_tools_dir,
};
use praetor_assay::hook_audit::audit_hook_topology;
use praetor_assay::pe::scan_binary_file;
use praetor_assay::policy::{GateDecision, evaluate_pretool_reader};
use praetor_assay::{Finding, findings_to_json};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let json_mode = args.iter().any(|a| a == "--json");

    match args[0].as_str() {
        "scan-binary" => {
            let Some(target) = args.get(1) else {
                eprintln!("error: scan-binary requires <path>");
                return ExitCode::from(1);
            };
            let report = scan_binary_file(&PathBuf::from(target));
            if json_mode {
                println!("{}", findings_to_json(&report.findings));
            } else {
                println!(
                    "target={} size={} sha256={} is_pe={} sections={} imports={} embedded_pe={}",
                    report.path,
                    report.size_bytes,
                    report.sha256_hex,
                    report.is_pe,
                    report.sections.len(),
                    report.imported_apis.len(),
                    report.embedded_pe_offsets.len()
                );
                print_findings(&report.findings);
            }
            exit_for_findings(&report.findings)
        }
        "audit-env" => {
            let tools_dir = arg_value(&args, "--uv-tools")
                .map(PathBuf::from)
                .or_else(default_uv_tools_dir);
            let cache_dir = arg_value(&args, "--uv-cache")
                .map(PathBuf::from)
                .or_else(default_uv_cache_dir);
            let mut findings = Vec::new();
            if let Some(d) = tools_dir {
                findings.extend(audit_uv_tools(&d));
            }
            if let Some(d) = cache_dir {
                findings.extend(audit_uv_cache(&d));
            }
            emit_report(&findings, json_mode);
            exit_for_findings(&findings)
        }
        "audit-hooks" => {
            let ws = arg_value(&args, "--workspace")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\githome"));
            let home = env::var_os("USERPROFILE").map(PathBuf::from);
            let findings = audit_hook_topology(&ws, home.as_deref());
            emit_report(&findings, json_mode);
            exit_for_findings(&findings)
        }
        "audit-host" => {
            let ws = arg_value(&args, "--workspace")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\githome"));
            let home = env::var_os("USERPROFILE").map(PathBuf::from);
            let mut findings = audit_hook_topology(&ws, home.as_deref());
            if let Some(d) = default_uv_tools_dir() {
                findings.extend(audit_uv_tools(&d));
            }
            if let Some(d) = default_uv_cache_dir() {
                findings.extend(audit_uv_cache(&d));
            }
            emit_report(&findings, json_mode);
            exit_for_findings(&findings)
        }
        "gate-command" => {
            let verdict = evaluate_pretool_reader(io::stdin());
            println!("{}", verdict.to_antigravity_json());
            match verdict.decision {
                GateDecision::Allow | GateDecision::ForceAsk => ExitCode::SUCCESS,
                GateDecision::Deny => ExitCode::SUCCESS,
            }
        }
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_usage();
            ExitCode::from(1)
        }
    }
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn emit_report(findings: &[Finding], json_mode: bool) {
    if json_mode {
        println!("{}", findings_to_json(findings));
    } else {
        print_findings(findings);
    }
}

fn print_findings(findings: &[Finding]) {
    if findings.is_empty() {
        println!("[OK] praetor-assay: 0 findings");
        return;
    }
    println!("[ALERT] praetor-assay: {} finding(s)", findings.len());
    for f in findings {
        println!(
            "  [{}] {} ({}) :: {} -- {}",
            f.severity.as_str(),
            f.rule_id,
            f.category,
            f.target,
            f.detail
        );
    }
}

fn exit_for_findings(findings: &[Finding]) -> ExitCode {
    if findings
        .iter()
        .any(|f| f.severity >= praetor_assay::Severity::Medium)
    {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    }
}

fn print_usage() {
    println!("praetor-assay 0.1.0 — Supply-Chain, Native Binary & Hook Topology Inspector");
    println!("USAGE:");
    println!("  praetor-assay scan-binary <path> [--json]");
    println!("  praetor-assay audit-env [--uv-tools <dir>] [--uv-cache <dir>] [--json]");
    println!("  praetor-assay audit-hooks [--workspace <dir>] [--json]");
    println!("  praetor-assay audit-host [--workspace <dir>] [--json]");
    println!("  praetor-assay gate-command   (reads Antigravity PreToolUse JSON on stdin)");
}
