#![forbid(unsafe_code)]
//! `uv` Tool-Environment, `RECORD` SHA-256 Integrity & Cache Auditor.
//!
//! Catches:
//! 1. Banned dual-use browser credential/cookie extraction packages in `uv` tools or cache.
//! 2. PEP 376 `RECORD` integrity drift or silent AV quarantine (missing `.pyd` / OS err 225).
//! 3. Embedded-PE / injection / token-impersonation indicators in any native `.pyd`/`.dll`/`.exe`
//!    installed inside user `uv` tool virtual environments.

use std::path::{Path, PathBuf};

use crate::pe::scan_binary_file;
use crate::{Finding, Severity, sha256};

/// Canonical PEP-503 normalized package names banned from autonomous agent tool environments.
pub const BANNED_CREDENTIAL_PACKAGES: &[&str] = &[
    "rookie-cookies",
    "rookiepy",
    "browser-cookie3",
    "pycookiecheat",
    "hackbrowserdata",
    "lazagne",
    "chrome-cookies",
    "pybrowsercookies",
];

pub fn normalize_pep503(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !last_dash && !out.is_empty() {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out.trim_end_matches('-').to_string()
}

pub fn is_banned_package(name: &str) -> bool {
    let norm = normalize_pep503(name);
    BANNED_CREDENTIAL_PACKAGES.iter().any(|&b| b == norm)
}

pub fn default_uv_tools_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("uv").join("tools"))
}

pub fn default_uv_cache_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|a| PathBuf::from(a).join("uv").join("cache"))
}

pub fn audit_uv_tools(uv_tools_dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Ok(entries) = std::fs::read_dir(uv_tools_dir) else {
        return findings;
    };

    for entry in entries.filter_map(Result::ok) {
        let tool_dir = entry.path();
        if !tool_dir.is_dir() {
            continue;
        }
        // 1. Inspect uv-receipt.toml for banned packages or cookies extras
        let receipt = tool_dir.join("uv-receipt.toml");
        if let Ok(text) = std::fs::read_to_string(&receipt) {
            let low = text.to_ascii_lowercase();
            for &banned in BANNED_CREDENTIAL_PACKAGES {
                if low.contains(banned) || low.contains(&banned.replace('-', "_")) {
                    findings.push(Finding::new(
                        "ASSAY-BANNED-TOOL-RECEIPT",
                        Severity::Critical,
                        "uv-tool",
                        receipt.display().to_string(),
                        format!("uv tool receipt declares banned credential-harvesting package '{banned}'"),
                    ));
                }
            }
            if low.contains("notebooklm-py") && low.contains("\"cookies\"") {
                findings.push(Finding::new(
                    "ASSAY-BANNED-EXTRA-COOKIES",
                    Severity::High,
                    "uv-tool",
                    receipt.display().to_string(),
                    "notebooklm-py installed with banned 'cookies' extra (pulls Chrome ABE injector rookie-cookies)",
                ));
            }
        }

        // 2. Inspect site-packages dist-info & native binaries
        let site_packages = tool_dir.join("Lib").join("site-packages");
        if site_packages.is_dir() {
            audit_site_packages(&site_packages, &mut findings);
        }
    }

    findings
}

pub fn audit_site_packages(site_packages: &Path, findings: &mut Vec<Finding>) {
    let Ok(entries) = std::fs::read_dir(site_packages) else {
        return;
    };

    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();

        if p.is_dir() && name.ends_with(".dist-info") {
            let pkg_part = name.split('-').next().unwrap_or(&name);
            if is_banned_package(pkg_part) {
                findings.push(Finding::new(
                    "ASSAY-BANNED-DISTINFO",
                    Severity::Critical,
                    "site-packages",
                    p.display().to_string(),
                    format!("banned credential-harvesting distribution '{name}' present in site-packages"),
                ));
            }
            let record_path = p.join("RECORD");
            if record_path.is_file() {
                verify_record_integrity(site_packages, &record_path, findings);
            }
        } else if p.is_dir() {
            let norm = normalize_pep503(&name);
            if is_banned_package(&norm) {
                findings.push(Finding::new(
                    "ASSAY-BANNED-PACKAGE-DIR",
                    Severity::Critical,
                    "site-packages",
                    p.display().to_string(),
                    format!("banned package directory '{name}' present in site-packages"),
                ));
            }
            // Scan native binaries inside this top-level package directory (bounded depth 3)
            scan_dir_native_binaries(&p, 3, findings);
        }
    }
}

pub fn verify_record_integrity(
    site_packages: &Path,
    record_path: &Path,
    findings: &mut Vec<Finding>,
) {
    let Ok(content) = std::fs::read_to_string(record_path) else {
        return;
    };
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ',');
        let Some(rel_path) = parts.next() else {
            continue;
        };
        let Some(hash_field) = parts.next() else {
            continue;
        };
        let lower_rel = rel_path.to_ascii_lowercase();
        if !(lower_rel.ends_with(".pyd")
            || lower_rel.ends_with(".dll")
            || lower_rel.ends_with(".exe")
            || lower_rel.ends_with(".so"))
        {
            continue;
        }
        let full_path = site_packages.join(rel_path);
        if !full_path.exists() {
            findings.push(Finding::new(
                "ASSAY-RECORD-MISSING-BINARY",
                Severity::High,
                "integrity",
                full_path.display().to_string(),
                format!(
                    "native binary listed in {} is missing on disk — likely silently quarantined by AV",
                    record_path.display()
                ),
            ));
            continue;
        }
        if let Some(expected_b64) = hash_field.strip_prefix("sha256=") {
            match std::fs::read(&full_path) {
                Ok(bytes) => {
                    let actual_b64 = sha256::base64url_nopad_encode(&sha256::digest(&bytes));
                    if actual_b64 != expected_b64 {
                        findings.push(Finding::new(
                            "ASSAY-RECORD-HASH-DRIFT",
                            Severity::Critical,
                            "integrity",
                            full_path.display().to_string(),
                            format!(
                                "SHA-256 mismatch against RECORD (expected sha256={expected_b64}, actual sha256={actual_b64})"
                            ),
                        ));
                    }
                }
                Err(e) if e.raw_os_error() == Some(225) => {
                    findings.push(Finding::new(
                        "ASSAY-AV-QUARANTINE-BLOCK",
                        Severity::Critical,
                        "integrity",
                        full_path.display().to_string(),
                        "OS error 225 (ERROR_VIRUS_INFECTED) while verifying RECORD hash — AV blocked native binary",
                    ));
                }
                Err(_) => {}
            }
        }
    }
}

pub fn audit_uv_cache(uv_cache_dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Check wheels-v7/pypi/<pkg> directories for banned packages
    let wheels_pypi = uv_cache_dir.join("wheels-v7").join("pypi");
    if let Ok(entries) = std::fs::read_dir(&wheels_pypi) {
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().to_string();
            if is_banned_package(&name) {
                findings.push(Finding::new(
                    "ASSAY-CACHED-BANNED-WHEEL",
                    Severity::High,
                    "uv-cache",
                    entry.path().display().to_string(),
                    format!("banned credential-harvesting wheel cache '{name}' remains on disk — purge via uv cache clean"),
                ));
            }
        }
    }

    // 2. Check archive-v0/* for unpacked banned package directories and scan their .pyd binaries
    let archive_v0 = uv_cache_dir.join("archive-v0");
    if let Ok(entries) = std::fs::read_dir(&archive_v0) {
        for entry in entries.filter_map(Result::ok) {
            let slot = entry.path();
            if !slot.is_dir() {
                continue;
            }
            if let Ok(children) = std::fs::read_dir(&slot) {
                for child in children.filter_map(Result::ok) {
                    let cname = child.file_name().to_string_lossy().to_string();
                    let base = cname.split('-').next().unwrap_or(&cname);
                    if child.path().is_dir()
                        && is_banned_package(base)
                        && !cname.ends_with(".dist-info")
                    {
                        findings.push(Finding::new(
                            "ASSAY-CACHED-BANNED-ARCHIVE",
                            Severity::High,
                            "uv-cache",
                            child.path().display().to_string(),
                            format!(
                                "unpacked archive for banned package '{cname}' persists in uv cache"
                            ),
                        ));
                        scan_dir_native_binaries(&child.path(), 2, &mut findings);
                    }
                }
            }
        }
    }

    findings
}

fn scan_dir_native_binaries(dir: &Path, depth: usize, findings: &mut Vec<Finding>) {
    if depth == 0 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let p = entry.path();
        if p.is_dir() {
            scan_dir_native_binaries(&p, depth - 1, findings);
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let low = ext.to_ascii_lowercase();
            if matches!(low.as_str(), "pyd" | "dll" | "exe") {
                let rep = scan_binary_file(&p);
                findings.extend(rep.findings);
            }
        }
    }
}
