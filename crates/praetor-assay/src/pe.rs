#![forbid(unsafe_code)]
//! Pure-Rust PE32 / PE32+ Structural & Behavioral Indicator Scanner.
//!
//! Deterministically detects:
//! 1. **Embedded PE-in-PE Payloads (`ASSAY-EMBEDDED-PE`)**: catches reflective DLLs
//!    baked into Rust/C/Python extensions (e.g., `include_bytes!("abe_extractor_amd64.bin")`).
//! 2. **RWX / High-Entropy Packed Sections (`ASSAY-RWX-SECTION`, `ASSAY-PACKED-SECTION`)**.
//! 3. **Win32 Process-Injection & Token-Impersonation Imports (`ASSAY-INJECT-CLUSTER`,
//!    `ASSAY-TOKEN-IMPERSONATE`)**.
//! 4. **Browser Credential / App-Bound Encryption & Raw NTFS Extraction Markers
//!    (`ASSAY-CHROME-ABE`, `ASSAY-BROWSER-COOKIE-STORE`, `ASSAY-RAW-NTFS-BYPASS`)**.

use std::collections::BTreeSet;
use std::path::Path;

use crate::{Finding, Severity, sha256};

const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB fail-bounded read

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone)]
pub struct PeScanReport {
    pub path: String,
    pub size_bytes: usize,
    pub sha256_hex: String,
    pub is_pe: bool,
    pub machine: u16,
    pub sections: Vec<PeSection>,
    pub imported_dlls: Vec<String>,
    pub imported_apis: Vec<String>,
    pub embedded_pe_offsets: Vec<usize>,
    pub findings: Vec<Finding>,
}

pub fn scan_binary_file(path: &Path) -> PeScanReport {
    let target = path.display().to_string();
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            return error_report(&target, &e);
        }
    };
    if meta.len() > MAX_SCAN_BYTES {
        return PeScanReport {
            path: target.clone(),
            size_bytes: meta.len() as usize,
            sha256_hex: String::new(),
            is_pe: false,
            machine: 0,
            sections: Vec::new(),
            imported_dlls: Vec::new(),
            imported_apis: Vec::new(),
            embedded_pe_offsets: Vec::new(),
            findings: vec![Finding::new(
                "ASSAY-OVERSIZE-BINARY",
                Severity::Info,
                "binary",
                target,
                format!(
                    "binary exceeds {} byte bounded scan cap ({} bytes)",
                    MAX_SCAN_BYTES,
                    meta.len()
                ),
            )],
        };
    }

    match std::fs::read(path) {
        Ok(bytes) => scan_binary_bytes(&target, &bytes),
        Err(e) => error_report(&target, &e),
    }
}

fn error_report(target: &str, err: &std::io::Error) -> PeScanReport {
    let raw_os = err.raw_os_error();
    let (rule_id, severity, detail) = if raw_os == Some(225) {
        (
            "ASSAY-AV-QUARANTINE-BLOCK",
            Severity::Critical,
            "OS error 225 (ERROR_VIRUS_INFECTED): Windows Defender blocked read access to this binary — confirmed endpoint AV interception".to_string(),
        )
    } else {
        (
            "ASSAY-BINARY-READ-ERROR",
            Severity::Medium,
            format!("unable to read binary (os_err={raw_os:?}): {err}"),
        )
    };
    PeScanReport {
        path: target.to_string(),
        size_bytes: 0,
        sha256_hex: String::new(),
        is_pe: false,
        machine: 0,
        sections: Vec::new(),
        imported_dlls: Vec::new(),
        imported_apis: Vec::new(),
        embedded_pe_offsets: Vec::new(),
        findings: vec![Finding::new(rule_id, severity, "binary", target, detail)],
    }
}

pub fn scan_binary_bytes(target: &str, bytes: &[u8]) -> PeScanReport {
    let hash_hex = sha256::hex_lower(&sha256::digest(bytes));
    let mut findings = Vec::new();
    let mut sections = Vec::new();
    let mut imported_dlls = Vec::new();
    let mut imported_apis = Vec::new();
    let mut is_pe = false;
    let mut machine = 0u16;

    if let Some(pe_off) = valid_pe_header_offset(bytes, 0) {
        is_pe = true;
        machine = read_u16_le(bytes, pe_off + 4).unwrap_or(0);
        let num_sections = read_u16_le(bytes, pe_off + 6).unwrap_or(0) as usize;
        let opt_header_size = read_u16_le(bytes, pe_off + 20).unwrap_or(0) as usize;
        let opt_start = pe_off + 24;
        let sec_table_start = opt_start + opt_header_size;

        for idx in 0..num_sections.min(96) {
            let off = sec_table_start + idx * 40;
            if off + 40 > bytes.len() {
                break;
            }
            let raw_name = &bytes[off..off + 8];
            let name = String::from_utf8_lossy(raw_name)
                .trim_end_matches('\0')
                .to_string();
            let virtual_size = read_u32_le(bytes, off + 8).unwrap_or(0);
            let virtual_address = read_u32_le(bytes, off + 12).unwrap_or(0);
            let raw_size = read_u32_le(bytes, off + 16).unwrap_or(0);
            let raw_offset = read_u32_le(bytes, off + 20).unwrap_or(0);
            let characteristics = read_u32_le(bytes, off + 36).unwrap_or(0);

            let ent = if let Some(slice) = bytes
                .get(raw_offset as usize..(raw_offset as usize).saturating_add(raw_size as usize))
            {
                shannon_entropy(slice)
            } else {
                0.0
            };

            if (characteristics & IMAGE_SCN_MEM_READ != 0)
                && (characteristics & IMAGE_SCN_MEM_WRITE != 0)
                && (characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
            {
                findings.push(Finding::new(
                    "ASSAY-RWX-SECTION",
                    Severity::High,
                    "pe-structure",
                    target,
                    format!(
                        "PE section '{name}' has simultaneous READ+WRITE+EXECUTE permissions (characteristics=0x{characteristics:08x})"
                    ),
                ));
            }
            if raw_size >= 4096 && ent > 7.45 && (characteristics & IMAGE_SCN_MEM_EXECUTE != 0) {
                findings.push(Finding::new(
                    "ASSAY-PACKED-SECTION",
                    Severity::Medium,
                    "pe-structure",
                    target,
                    format!(
                        "executable PE section '{name}' has high Shannon entropy ({ent:.2} bits/byte across {raw_size} bytes)"
                    ),
                ));
            }

            sections.push(PeSection {
                name,
                virtual_size,
                virtual_address,
                raw_size,
                raw_offset,
                characteristics,
                entropy: ent,
            });
        }

        // Parse Import Directory Table (Data Directory index 1)
        if let Some(opt_magic) = read_u16_le(bytes, opt_start) {
            let import_dir_off = match opt_magic {
                0x10b => opt_start + 96 + 8,  // PE32: DataDirectory[1]
                0x20b => opt_start + 112 + 8, // PE32+: DataDirectory[1]
                _ => 0,
            };
            if import_dir_off > 0 && import_dir_off + 8 <= opt_start + opt_header_size {
                let import_rva = read_u32_le(bytes, import_dir_off).unwrap_or(0);
                if import_rva > 0 {
                    let (dlls, apis) =
                        parse_import_table(bytes, &sections, import_rva, opt_magic == 0x20b);
                    imported_dlls = dlls;
                    imported_apis = apis;
                }
            }
        }
    }

    // 1. Nested PE-in-PE Scanner (deterministic detector for embedded reflective DLLs / droppers)
    let embedded_pe_offsets = find_embedded_pe_offsets(bytes);
    if !embedded_pe_offsets.is_empty() {
        let off_list: Vec<String> = embedded_pe_offsets
            .iter()
            .take(6)
            .map(|o| format!("0x{o:x}"))
            .collect();
        findings.push(Finding::new(
            "ASSAY-EMBEDDED-PE",
            Severity::Critical,
            "pe-payload",
            target,
            format!(
                "detected {} embedded PE/DLL image(s) inside binary at offset(s) [{}] — hallmark of reflective DLL injection or embedded dropper",
                embedded_pe_offsets.len(),
                off_list.join(", ")
            ),
        ));
    }

    // 2. Symbol / Import / String TTP Correlation (scans both parsed IAT and raw ASCII + UTF-16LE tokens)
    let mut symbol_corpus = BTreeSet::new();
    for api in &imported_apis {
        symbol_corpus.insert(api.to_ascii_lowercase());
    }
    let ascii_lower = bytes_ascii_lower_lossy(bytes);
    let utf16_markers = extract_utf16le_markers(bytes);

    let has_marker = |needle: &str| -> bool {
        let low = needle.to_ascii_lowercase();
        symbol_corpus.contains(&low)
            || contains_subslice(&ascii_lower, low.as_bytes())
            || utf16_markers.contains(&low)
    };

    // Rule A: Reflective / Remote Process Injection Cluster
    let inject_hits: Vec<&str> = [
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtCreateThreadEx",
        "QueueUserAPC",
        "NtMapViewOfSection",
    ]
    .into_iter()
    .filter(|m| has_marker(m))
    .collect();
    if inject_hits.len() >= 2 {
        findings.push(Finding::new(
            "ASSAY-INJECT-CLUSTER",
            Severity::Critical,
            "ttp-injection",
            target,
            format!(
                "binary references {} remote process-injection Win32/NT APIs: [{}]",
                inject_hits.len(),
                inject_hits.join(", ")
            ),
        ));
    }

    // Rule B: Privilege Escalation / SYSTEM Token Impersonation Cluster
    let priv_hits: Vec<&str> = [
        "RtlAdjustPrivilege",
        "ImpersonateLoggedOnUser",
        "DuplicateToken",
        "DuplicateTokenEx",
        "SetThreadToken",
        "OpenProcessToken",
    ]
    .into_iter()
    .filter(|m| has_marker(m))
    .collect();
    if priv_hits.contains(&"RtlAdjustPrivilege")
        || (priv_hits.contains(&"ImpersonateLoggedOnUser") && priv_hits.len() >= 2)
    {
        findings.push(Finding::new(
            "ASSAY-TOKEN-IMPERSONATE",
            Severity::Critical,
            "ttp-privilege",
            target,
            format!(
                "binary contains Windows privilege-adjustment / token-impersonation cluster: [{}]",
                priv_hits.join(", ")
            ),
        ));
    }

    // Rule C: Chrome App-Bound Encryption (v20) / Browser Cookie Extraction TTPs
    let abe_hits: Vec<&str> = [
        "HBD_ABE_ENC_B64",
        "IElevator",
        "DecryptData",
        "app_bound",
        "injection_only",
        "allow_elevated_fallback",
        "abe_extractor",
    ]
    .into_iter()
    .filter(|m| has_marker(m))
    .collect();
    if !abe_hits.is_empty()
        && (abe_hits.contains(&"HBD_ABE_ENC_B64")
            || abe_hits.contains(&"abe_extractor")
            || abe_hits.contains(&"injection_only")
            || abe_hits.len() >= 2)
    {
        findings.push(Finding::new(
            "ASSAY-CHROME-ABE-EXTRACTOR",
            Severity::Critical,
            "ttp-infostealer",
            target,
            format!(
                "binary embeds Chrome App-Bound Encryption (v20) bypass markers: [{}]",
                abe_hits.join(", ")
            ),
        ));
    }

    // Rule D: Browser Credential / Cookie Store Scraping + DPAPI
    let browser_hits: Vec<&str> = [
        "CryptUnprotectData",
        "Local State",
        "Network\\Cookies",
        "Login Data",
        "moz_cookies",
        "os_crypt",
        "encrypted_key",
    ]
    .into_iter()
    .filter(|m| has_marker(m))
    .collect();
    if browser_hits.contains(&"CryptUnprotectData") && browser_hits.len() >= 3 {
        findings.push(Finding::new(
            "ASSAY-BROWSER-CRED-HARVEST",
            Severity::High,
            "ttp-infostealer",
            target,
            format!(
                "binary combines Windows DPAPI decryption with browser cookie/credential store paths: [{}]",
                browser_hits.join(", ")
            ),
        ));
    }

    // Rule E: Raw NTFS / Shadow Copy File-Lock Bypass
    let bypass_hits: Vec<&str> = [
        "HarddiskVolumeShadowCopy",
        "\\\\.\\PhysicalDrive",
        "RmStartSession",
        "RmGetList",
        "$MFT",
    ]
    .into_iter()
    .filter(|m| has_marker(m))
    .collect();
    if bypass_hits.len() >= 2 && !browser_hits.is_empty() {
        findings.push(Finding::new(
            "ASSAY-LOCK-BYPASS-NTFS",
            Severity::High,
            "ttp-evasion",
            target,
            format!(
                "binary combines browser credential access with file-lock bypass primitives: [{}]",
                bypass_hits.join(", ")
            ),
        ));
    }

    PeScanReport {
        path: target.to_string(),
        size_bytes: bytes.len(),
        sha256_hex: hash_hex,
        is_pe,
        machine,
        sections,
        imported_dlls,
        imported_apis,
        embedded_pe_offsets,
        findings,
    }
}

fn valid_pe_header_offset(bytes: &[u8], base: usize) -> Option<usize> {
    if base + 0x40 > bytes.len() {
        return None;
    }
    if bytes[base] != b'M' || bytes[base + 1] != b'Z' {
        return None;
    }
    let e_lfanew = read_u32_le(bytes, base + 0x3c)? as usize;
    if !(0x40..=0x2000).contains(&e_lfanew) {
        return None;
    }
    let pe_off = base.checked_add(e_lfanew)?;
    if pe_off + 24 > bytes.len() {
        return None;
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let machine = read_u16_le(bytes, pe_off + 4)?;
    let valid_machine = matches!(machine, 0x8664 | 0x014c | 0xaa64 | 0x01c4);
    if !valid_machine {
        return None;
    }
    let num_sections = read_u16_le(bytes, pe_off + 6)?;
    let opt_size = read_u16_le(bytes, pe_off + 20)?;
    if num_sections == 0 || num_sections > 96 || opt_size < 96 {
        return None;
    }
    if let Some(opt_magic) = read_u16_le(bytes, pe_off + 24)
        && !matches!(opt_magic, 0x10b | 0x20b)
    {
        return None;
    }
    Some(pe_off)
}

fn find_embedded_pe_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if bytes.len() < 0x100 {
        return hits;
    }
    let mut i = 1usize;
    while i + 0x40 < bytes.len() {
        if bytes[i] == b'M' && bytes[i + 1] == b'Z' && valid_pe_header_offset(bytes, i).is_some() {
            hits.push(i);
            i += 0x100;
            continue;
        }
        i += 1;
    }
    hits
}

fn parse_import_table(
    bytes: &[u8],
    sections: &[PeSection],
    import_rva: u32,
    is_pe64: bool,
) -> (Vec<String>, Vec<String>) {
    let mut dlls = BTreeSet::new();
    let mut apis = BTreeSet::new();
    let Some(mut desc_off) = rva_to_offset(sections, import_rva) else {
        return (Vec::new(), Vec::new());
    };

    for _ in 0..256 {
        if desc_off + 20 > bytes.len() {
            break;
        }
        let orig_first_thunk = read_u32_le(bytes, desc_off).unwrap_or(0);
        let name_rva = read_u32_le(bytes, desc_off + 12).unwrap_or(0);
        let first_thunk = read_u32_le(bytes, desc_off + 16).unwrap_or(0);
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        if let Some(name_off) = rva_to_offset(sections, name_rva)
            && let Some(dll_name) = read_c_string(bytes, name_off, 128)
        {
            dlls.insert(dll_name);
        }

        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        if let Some(mut thunk_off) = rva_to_offset(sections, thunk_rva) {
            let step = if is_pe64 { 8 } else { 4 };
            for _ in 0..2048 {
                if thunk_off + step > bytes.len() {
                    break;
                }
                let entry: u64 = if is_pe64 {
                    read_u64_le(bytes, thunk_off).unwrap_or(0)
                } else {
                    read_u32_le(bytes, thunk_off).unwrap_or(0) as u64
                };
                if entry == 0 {
                    break;
                }
                let is_ordinal = if is_pe64 {
                    (entry & 0x8000_0000_0000_0000) != 0
                } else {
                    (entry & 0x8000_0000) != 0
                };
                if !is_ordinal {
                    let hint_rva = (entry & 0x7fff_ffff) as u32;
                    if let Some(hint_off) = rva_to_offset(sections, hint_rva)
                        && let Some(api_name) = read_c_string(bytes, hint_off + 2, 128)
                    {
                        apis.insert(api_name);
                    }
                }
                thunk_off += step;
            }
        }
        desc_off += 20;
    }

    (dlls.into_iter().collect(), apis.into_iter().collect())
}

fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        if rva >= sec.virtual_address && rva < sec.virtual_address.saturating_add(span) {
            let delta = rva - sec.virtual_address;
            if delta < sec.raw_size {
                return Some((sec.raw_offset + delta) as usize);
            }
        }
    }
    None
}

fn read_c_string(bytes: &[u8], off: usize, max_len: usize) -> Option<String> {
    if off >= bytes.len() {
        return None;
    }
    let slice = &bytes[off..bytes.len().min(off + max_len)];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    if end == 0 {
        return None;
    }
    let s = std::str::from_utf8(&slice[..end]).ok()?;
    if s.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        Some(s.to_string())
    } else {
        None
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let b = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let b = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let b = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn bytes_ascii_lower_lossy(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| if b.is_ascii_uppercase() { b + 32 } else { b })
        .collect()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn extract_utf16le_markers(bytes: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let targets = [
        "hbd_abe_enc_b64",
        "ielevator",
        "local state",
        "network\\cookies",
        "login data",
        "harddiskvolumeshadowcopy",
        "\\\\.\\physicaldrive",
    ];
    for t in targets {
        let mut pat = Vec::with_capacity(t.len() * 2);
        for b in t.bytes() {
            pat.push(b);
            pat.push(0);
        }
        // Case-insensitive UTF-16LE match over ASCII bytes
        let mut i = 0usize;
        while i + pat.len() <= bytes.len() {
            let mut matched = true;
            for j in 0..t.len() {
                let lo = bytes[i + j * 2].to_ascii_lowercase();
                let hi = bytes[i + j * 2 + 1];
                if lo != pat[j * 2] || hi != 0 {
                    matched = false;
                    break;
                }
            }
            if matched {
                out.insert(t.to_string());
                break;
            }
            i += 2;
        }
    }
    out
}
