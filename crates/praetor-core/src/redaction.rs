//! Persistence-Only Telemetry Redactor wrapping [`FaradayRedactor`].
//!
//! Enforces three safety constraints:
//! 1. **Minimum Secret Floor (`12` bytes):** Refuses short secrets that risk corrupting ordinary words.
//! 2. **Wire-Protocol Exemption:** Refuses JSON-RPC envelopes (`"jsonrpc"`) so machine IPC is never
//!    mutated; redacts only string leaf fields in human/Inbox persistence logs.
//! 3. **Non-Executable Diff Banner:** Prepends [`DISPLAY_ONLY_DIFF_BANNER`] to redacted diffs.

use faraday_cage::cage::FaradayRedactor;
use faraday_cage::vault::DecryptedScopedSecret;
use serde_json::Value;
use thiserror::Error;

/// Minimum secret byte length accepted by [`SafeTelemetryRedactor`] to avoid substring corruption.
pub const MIN_SAFE_SECRET_LEN: usize = 12;

/// Explicit non-executable header prepended to all redacted diffs/patches.
pub const DISPLAY_ONLY_DIFF_BANNER: &str = "# [PRAETOR-DISPLAY-ONLY-REDACTED-DIFF: DO NOT APPLY]";

/// Errors raised during persistence-only secret redaction.
#[derive(Debug, Error)]
pub enum RedactionError {
    #[error(
        "secret '{key_name}' rejected: length {len} bytes is below safety floor ({min_len} bytes)"
    )]
    ShortSecretRejected {
        key_name: String,
        len: usize,
        min_len: usize,
    },

    #[error("machine JSON-RPC transport frames cannot be passed through Faraday text redaction")]
    MachineTransportProtected,

    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Persistence-only secret redactor enforcing a 12-byte floor, strict JSON-RPC exemption,
/// structure-preserving JSON leaf redaction, and display-only patch tagging.
pub struct SafeTelemetryRedactor {
    inner: FaradayRedactor,
}

impl SafeTelemetryRedactor {
    /// Build a safe persistence redactor, rejecting any secret shorter than [`MIN_SAFE_SECRET_LEN`].
    pub fn try_new(secrets: &[DecryptedScopedSecret]) -> Result<Self, RedactionError> {
        for sec in secrets {
            if sec.value.len() < MIN_SAFE_SECRET_LEN {
                return Err(RedactionError::ShortSecretRejected {
                    key_name: sec.key_name.clone(),
                    len: sec.value.len(),
                    min_len: MIN_SAFE_SECRET_LEN,
                });
            }
        }
        Ok(Self {
            inner: FaradayRedactor::new(secrets),
        })
    }

    /// Redact plain text or single-line incident summaries prior to `.sext` / Inbox persistence.
    pub fn redact_text(&self, input: &str) -> String {
        self.inner.redact_line(input).text
    }

    /// Redact only JSON string leaf values for human/Inbox persistence; rejects live JSON-RPC frames.
    pub fn redact_structured_json_for_persistence(
        &self,
        raw_json: &str,
    ) -> Result<String, RedactionError> {
        let mut parsed: Value = serde_json::from_str(raw_json)?;
        if contains_jsonrpc_envelope(&parsed) {
            return Err(RedactionError::MachineTransportProtected);
        }
        self.redact_json_leaves(&mut parsed);
        Ok(serde_json::to_string(&parsed)?)
    }

    /// Redact a unified diff purely for human display, tagging it explicitly non-executable.
    pub fn redact_diff_for_display(&self, raw_diff: &str) -> String {
        let mut out = String::from(DISPLAY_ONLY_DIFF_BANNER);
        for line in raw_diff.lines() {
            out.push('\n');
            out.push_str(&self.inner.redact_line(line).text);
        }
        out
    }

    fn redact_json_leaves(&self, val: &mut Value) {
        match val {
            Value::String(s) => {
                *s = self.inner.redact_line(s).text;
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_leaves(item);
                }
            }
            Value::Object(map) => {
                for (_, v) in map.iter_mut() {
                    self.redact_json_leaves(v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

fn contains_jsonrpc_envelope(val: &Value) -> bool {
    match val {
        Value::Object(map) => map.contains_key("jsonrpc"),
        Value::Array(items) => items.iter().any(contains_jsonrpc_envelope),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_redactor_protects_jsonrpc_numbers_short_secrets_and_tags_diffs() {
        let short_sec = DecryptedScopedSecret {
            scope: "dev".into(),
            key_name: "SHORT_KEY".into(),
            value: "true".into(),
            blake3_tag: "deadbeef".into(),
        };
        assert!(matches!(
            SafeTelemetryRedactor::try_new(&[short_sec]),
            Err(RedactionError::ShortSecretRejected { len: 4, .. })
        ));

        let real_sec = DecryptedScopedSecret {
            scope: "prod".into(),
            key_name: "OPENAI_KEY".into(),
            value: "LOOM_SYN_KEY_7f9d09564de4cdae".into(),
            blake3_tag: "a1b2c3d4".into(),
        };
        let redactor = SafeTelemetryRedactor::try_new(&[real_sec]).expect("redactor");

        let jsonrpc_frame =
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file"}}"#;
        assert!(matches!(
            redactor.redact_structured_json_for_persistence(jsonrpc_frame),
            Err(RedactionError::MachineTransportProtected)
        ));

        let structured_log = serde_json::json!({
            "count": 42,
            "ok": true,
            "summary": "token=LOOM_SYN_KEY_7f9d09564de4cdae leaked cleanly"
        })
        .to_string();
        let cleaned = redactor
            .redact_structured_json_for_persistence(&structured_log)
            .expect("redact log");
        let reparsed: Value = serde_json::from_str(&cleaned).expect("valid json");
        assert_eq!(reparsed["count"], serde_json::json!(42));
        assert_eq!(reparsed["ok"], serde_json::json!(true));
        let summary_str = reparsed["summary"].as_str().expect("string");
        assert!(!summary_str.contains("LOOM_SYN_KEY_7f9d09564de4cdae"));
        assert!(summary_str.contains("[FARADAY:REDACTED:OPENAI_KEY:a1b2c3d4]"));

        let diff_out = redactor.redact_diff_for_display("+KEY=LOOM_SYN_KEY_7f9d09564de4cdae");
        assert!(diff_out.starts_with(DISPLAY_ONLY_DIFF_BANNER));
        assert!(!diff_out.contains("LOOM_SYN_KEY_7f9d09564de4cdae"));
    }
}
