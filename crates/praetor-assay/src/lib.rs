#![forbid(unsafe_code)]
//! **Praetor Assay** — Zero-Dependency Pure-Rust Supply-Chain, Native Binary,
//! `uv` Tool-Environment & Hook-Topology Inspector.
//!
//! Built in response to the `rookie_cookies.pyd` (`Trojan:Win64/InfoStealer!AMTB`)
//! incident on NodeGamma (2026-11-27), closing the five blind spots between
//! `praetor-gate` / `praetor-hook` / `praetor-reaper` and native Python/package
//! supply chains.

pub mod env_audit;
pub mod hook_audit;
pub mod pe;
pub mod policy;
pub mod sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub target: String,
    pub detail: String,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        severity: Severity,
        category: impl Into<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            severity,
            category: category.into(),
            target: target.into(),
            detail: detail.into(),
        }
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn findings_to_json(findings: &[Finding]) -> String {
    let mut out = String::from("{\n  \"finding_count\": ");
    out.push_str(&findings.len().to_string());
    out.push_str(",\n  \"findings\": [\n");
    for (idx, f) in findings.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"rule_id\": \"{}\",\n",
            json_escape(&f.rule_id)
        ));
        out.push_str(&format!(
            "      \"severity\": \"{}\",\n",
            f.severity.as_str()
        ));
        out.push_str(&format!(
            "      \"category\": \"{}\",\n",
            json_escape(&f.category)
        ));
        out.push_str(&format!(
            "      \"target\": \"{}\",\n",
            json_escape(&f.target)
        ));
        out.push_str(&format!(
            "      \"detail\": \"{}\"\n",
            json_escape(&f.detail)
        ));
        if idx + 1 < findings.len() {
            out.push_str("    },\n");
        } else {
            out.push_str("    }\n");
        }
    }
    out.push_str("  ]\n}");
    out
}
