#![forbid(unsafe_code)]
//! Fail-Closed Antigravity `PreToolUse` Supply-Chain & Credential-Scraper Gate.
//!
//! Emits strict Antigravity hook JSON (`decision`: `allow` | `deny` | `force_ask`):
//! - `deny`: Hard-blocks browser cookie-scraping libraries/flags (`rookie-cookies`,
//!   `rookiepy`, `browser_cookie3`, `--browser-cookies`, `notebooklm-py[...cookies...]`,
//!   `auth inspect --browser`) and obfuscated PowerShell `-EncodedCommand` wrappers.
//! - `force_ask`: Forces explicit operator confirmation (ignoring "Always Allow" cache!)
//!   whenever an agent attempts a live package-manager installation (`uv tool install`,
//!   `uv pip install`, `pip install`, `npm install -g`, `cargo install`, `winget install`,
//!   `choco install`, `scoop install`), closing the prose-only Gatekeeper bypass.

use std::io::Read;

use crate::json_escape;
use crate::sha256::base64_decode_standard_or_url;

pub const MAX_STDIN_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    Allow,
    Deny,
    ForceAsk,
}

impl GateDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            GateDecision::Allow => "allow",
            GateDecision::Deny => "deny",
            GateDecision::ForceAsk => "force_ask",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateVerdict {
    pub decision: GateDecision,
    pub rule_id: &'static str,
    pub reason: String,
}

impl GateVerdict {
    pub fn to_antigravity_json(&self) -> String {
        format!(
            "{{\"decision\":\"{}\",\"reason\":\"[praetor-assay:{}] {}\"}}",
            self.decision.as_str(),
            self.rule_id,
            json_escape(&self.reason)
        )
    }
}

const BANNED_COOKIE_TOKENS: &[&str] = &[
    "rookie-cookies",
    "rookie_cookies",
    "rookiepy",
    "browser-cookie3",
    "browser_cookie3",
    "pycookiecheat",
    "hackbrowserdata",
    "--browser-cookies",
    "abe_extractor",
    "hbd_abe_enc_b64",
    "allow_elevated_fallback",
];

const PACKAGE_INSTALL_PATTERNS: &[(&str, &str)] = &[
    (
        "uv tool install",
        "global uv tool installation requires explicit operator authorization",
    ),
    (
        "uv tool upgrade",
        "global uv tool upgrade requires explicit operator authorization",
    ),
    (
        "uv pip install",
        "Python package installation requires explicit operator authorization",
    ),
    (
        "pip install",
        "Python package installation requires explicit operator authorization",
    ),
    (
        "pip3 install",
        "Python package installation requires explicit operator authorization",
    ),
    (
        "python -m pip install",
        "Python package installation requires explicit operator authorization",
    ),
    (
        "npm install -g",
        "global npm package installation requires explicit operator authorization",
    ),
    (
        "npm i -g",
        "global npm package installation requires explicit operator authorization",
    ),
    (
        "pnpm add -g",
        "global pnpm package installation requires explicit operator authorization",
    ),
    (
        "npx -y",
        "auto-confirmed npx package execution requires explicit operator authorization",
    ),
    (
        "npx skills add",
        "unvetted remote skill installation via npx skills add requires explicit operator authorization",
    ),
    (
        "cargo install",
        "global Cargo binary installation requires explicit operator authorization",
    ),
    (
        "winget install",
        "Windows package installation requires explicit operator authorization",
    ),
    (
        "choco install",
        "Chocolatey package installation requires explicit operator authorization",
    ),
    (
        "scoop install",
        "Scoop package installation requires explicit operator authorization",
    ),
];

pub fn evaluate_pretool_reader<R: Read>(reader: R) -> GateVerdict {
    let mut buf = Vec::with_capacity(4096);
    match reader
        .take((MAX_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut buf)
    {
        Ok(_) if buf.len() > MAX_STDIN_BYTES => GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "FAIL-CLOSED-OVERSIZE",
            reason: format!("PreToolUse payload exceeded {MAX_STDIN_BYTES} bytes"),
        },
        Ok(_) => {
            let Ok(text) = std::str::from_utf8(&buf) else {
                return GateVerdict {
                    decision: GateDecision::Deny,
                    rule_id: "FAIL-CLOSED-UTF8",
                    reason: "non-UTF-8 PreToolUse payload rejected".into(),
                };
            };
            evaluate_pretool_json(text)
        }
        Err(e) => GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "FAIL-CLOSED-IO",
            reason: format!("stdin read failure: {e}"),
        },
    }
}

pub fn evaluate_pretool_json(raw_json: &str) -> GateVerdict {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "FAIL-CLOSED-JSON",
            reason: "malformed or empty PreToolUse JSON object".into(),
        };
    }

    let commands = extract_json_string_fields(
        trimmed,
        &[
            "CommandLine",
            "commandLine",
            "Command",
            "command",
            "cmd",
            "script",
        ],
    );
    if commands.is_empty() {
        return GateVerdict {
            decision: GateDecision::Allow,
            rule_id: "ALLOW-NON-CMD",
            reason: "no shell command in payload".into(),
        };
    }

    let mut force_ask_hit: Option<GateVerdict> = None;
    for cmd in &commands {
        let v = evaluate_command(cmd, 0);
        match v.decision {
            GateDecision::Deny => return v,
            GateDecision::ForceAsk => {
                if force_ask_hit.is_none() {
                    force_ask_hit = Some(v);
                }
            }
            GateDecision::Allow => {}
        }
    }

    force_ask_hit.unwrap_or_else(|| GateVerdict {
        decision: GateDecision::Allow,
        rule_id: "ALLOW",
        reason: "command passed supply-chain & credential-scraper policy".into(),
    })
}

pub fn evaluate_command(command: &str, depth: usize) -> GateVerdict {
    if depth > 4 {
        return GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "OBFUSCATION-DEPTH",
            reason: "nested encoded command depth exceeded maximum (4)".into(),
        };
    }

    let normalized = normalize_shell_text(command);

    // 1. Hard Deny: Browser cookie-scraping libraries, flags, or notebooklm-py[cookies] extra
    for &tok in BANNED_COOKIE_TOKENS {
        if normalized.contains(tok) {
            return GateVerdict {
                decision: GateDecision::Deny,
                rule_id: "CRED-BROWSER-COOKIE-SCRAPE",
                reason: format!(
                    "banned browser cookie-extraction / Chrome ABE injection primitive '{tok}' blocked"
                ),
            };
        }
    }
    if normalized.contains("--break-system-packages") {
        return GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "SUPPLY-SYSTEM-PY-OVERRIDE",
            reason: "overriding PEP 668 system Python isolation via '--break-system-packages' is prohibited; use an isolated venv or uv tool".into(),
        };
    }
    if normalized.contains("notebooklm-py[") && normalized.contains("cookies") {
        return GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "CRED-NLM-COOKIES-EXTRA",
            reason: "installing notebooklm-py with the 'cookies' extra pulls rookie-cookies (Chrome ABE injector) and is prohibited".into(),
        };
    }
    if normalized.contains("notebooklm")
        && normalized.contains("auth inspect")
        && normalized.contains("--browser")
    {
        return GateVerdict {
            decision: GateDecision::Deny,
            rule_id: "CRED-NLM-AUTH-INSPECT-BROWSER",
            reason: "direct browser cookie-store inspection via 'notebooklm auth inspect --browser' is prohibited; use interactive Chrome Playwright login".into(),
        };
    }

    // 2. Unwrap PowerShell -EncodedCommand payloads recursively
    for b64 in extract_pwsh_encoded_payloads(command) {
        match decode_utf16le_b64(&b64) {
            Ok(decoded) => {
                let sub = evaluate_command(&decoded, depth + 1);
                if sub.decision != GateDecision::Allow {
                    return sub;
                }
            }
            Err(err) => {
                return GateVerdict {
                    decision: GateDecision::Deny,
                    rule_id: "MALFORMED-PWSH-ENC",
                    reason: format!("failed to decode PowerShell -EncodedCommand: {err}"),
                };
            }
        }
    }

    // 3. Force-Ask: Live package-manager installation gate (ignores 'Always Allow' cache!)
    let collapsed = collapse_whitespace(&normalized);
    for &(pat, msg) in PACKAGE_INSTALL_PATTERNS {
        if collapsed.contains(pat) {
            return GateVerdict {
                decision: GateDecision::ForceAsk,
                rule_id: "SUPPLY-PKG-INSTALL-GATE",
                reason: format!("{msg} (matched '{pat}')"),
            };
        }
    }

    GateVerdict {
        decision: GateDecision::Allow,
        rule_id: "ALLOW",
        reason: "command passed supply-chain & credential-scraper policy".into(),
    }
}

fn normalize_shell_text(s: &str) -> String {
    let unquoted = s.replace("\"\"", "").replace("''", "");
    let mut out = String::with_capacity(unquoted.len());
    let mut chars = unquoted.chars().peekable();
    while let Some(ch) = chars.next() {
        if (ch == '`' || ch == '^')
            && let Some(&next) = chars.peek()
            && (next.is_ascii_alphanumeric() || next == '-' || next == '/')
        {
            continue;
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !in_ws {
                out.push(' ');
                in_ws = true;
            }
        } else {
            out.push(ch);
            in_ws = false;
        }
    }
    out
}

fn extract_pwsh_encoded_payloads(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let low = cmd.to_ascii_lowercase();
    if !(low.contains("powershell") || low.contains("pwsh")) {
        return out;
    }
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i]
            .trim_matches(|c| c == '"' || c == '\'')
            .to_ascii_lowercase();
        let is_enc = matches!(
            t.as_str(),
            "-e" | "-ec"
                | "-en"
                | "-enc"
                | "-enco"
                | "-encod"
                | "-encode"
                | "-encoded"
                | "-encodedcommand"
                | "/e"
                | "/ec"
                | "/enc"
                | "/encodedcommand"
        );
        if is_enc && i + 1 < tokens.len() {
            let payload = tokens[i + 1].trim_matches(|c| c == '"' || c == '\'' || c == ';');
            out.push(payload.to_string());
            i += 2;
            continue;
        }
        i += 1;
    }
    out
}

fn decode_utf16le_b64(b64: &str) -> Result<String, String> {
    let bytes = base64_decode_standard_or_url(b64)?;
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return Err("UTF-16LE payload must be non-empty even byte count".into());
    }
    let (chunks, _) = bytes.as_chunks::<2>();
    let u16s: Vec<u16> = chunks.iter().map(|&c| u16::from_le_bytes(c)).collect();
    String::from_utf16(&u16s).map_err(|e| format!("invalid UTF-16LE: {e}"))
}

/// Minimal strict JSON string-field extractor (handles escaped quotes and backslashes).
fn extract_json_string_fields(json: &str, keys: &[&str]) -> Vec<String> {
    let mut results = Vec::new();
    let bytes = json.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'"'
            && let Some((key, next_i)) = parse_json_string(json, i)
        {
            i = next_i;
            if keys.contains(&key.as_str()) {
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len()
                        && bytes[j] == b'"'
                        && let Some((val, end_j)) = parse_json_string(json, j)
                    {
                        if !val.trim().is_empty() {
                            results.push(val);
                        }
                        i = end_j;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
    results
}

fn parse_json_string(s: &str, start_quote: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'u' => {
                    let hex = s.get(i + 1..i + 5)?;
                    let cp = u32::from_str_radix(hex, 16).ok()?;
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
            continue;
        }
        let ch = s[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}
