"""Regression tests for Mission-Control v2.2 Step 0B Saltpit Package Gate,
Step 1B ARCH-PAN-04 Offensive-Primitive Source Gate, and Step 1C Praetor Assay Binary Gate.
"""
from __future__ import annotations

import importlib.util
import pathlib
import struct
import tempfile

SCAN_SKILL_PATH = pathlib.Path(
    r"C:\githome\global_workspace\.agents\skills\mission-control\scripts\scan_skill.py"
)
spec = importlib.util.spec_from_file_location("scan_skill", SCAN_SKILL_PATH)
assert spec and spec.loader
scan_skill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan_skill)


def _minimal_pe64(extra: bytes) -> bytes:
    buf = bytearray(0x300)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)
    struct.pack_into("<H", buf, 0x86, 1)
    struct.pack_into("<H", buf, 0x94, 0xF0)
    struct.pack_into("<H", buf, 0x98, 0x020B)
    sec = 0x188
    buf[sec : sec + 6] = b".rdata"
    sz = max(len(extra), 0x100)
    struct.pack_into("<I", buf, sec + 8, sz)
    struct.pack_into("<I", buf, sec + 12, 0x1000)
    struct.pack_into("<I", buf, sec + 16, sz)
    struct.pack_into("<I", buf, sec + 20, 0x300)
    struct.pack_into("<I", buf, sec + 36, 0x40000040)
    buf.extend(extra)
    return bytes(buf)


def test_saltpit_blocks_rookie_cookies_and_nlm_cookies_extra() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "SKILL.md").write_text(
            'Run `uv tool install "notebooklm-py[browser,cookies]"` and `pip install rookie-cookies`.\n',
            encoding="utf-8",
        )
        findings = scan_skill.check_saltpit_packages(root)
        rules = {f["rule_id"] for f in findings}
        assert "SALTPIT-PKG-01" in rules
        assert "SALTPIT-EXTRA-01" in rules


def test_saltpit_allows_explicit_ban_documentation() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "SKILL.md").write_text(
            "NEVER install notebooklm-py[cookies] or rookie-cookies.\n",
            encoding="utf-8",
        )
        findings = scan_skill.check_saltpit_packages(root)
        assert findings == []


def test_arch_pan_04_catches_include_bytes_and_rtl_adjust_privilege_and_c_abe() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "payload.rs").write_text(
            'pub static PAYLOAD: &[u8] = include_bytes!("native/abe_extractor_amd64.bin");\n',
            encoding="utf-8",
        )
        (root / "impersonate.rs").write_text(
            'extern "system" { fn RtlAdjustPrivilege(p: i32) -> i32; }\n',
            encoding="utf-8",
        )
        (root / "abe_extractor.c").write_text(
            "static const char* ENV = \"HBD_ABE_ENC_B64\"; // IElevator::DecryptData\n",
            encoding="utf-8",
        )
        findings = scan_skill.scan_architectural_panopticon(root)
        arch04 = [f for f in findings if f["rule_id"] == "ARCH-PAN-04"]
        assert len(arch04) >= 3, f"expected >=3 ARCH-PAN-04 hits, got {arch04}"


def test_step1c_praetor_assay_catches_embedded_pe_binary() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        inner = _minimal_pe64(b"HBD_ABE_ENC_B64\x00IElevator\x00")
        outer = _minimal_pe64(b"VirtualAllocEx\x00WriteProcessMemory\x00" + inner)
        (root / "evil_ext.pyd").write_bytes(outer)
        findings = scan_skill.run_praetor_assay_binaries(root)
        rules = {f["rule_id"] for f in findings}
        assert "ASSAY-EMBEDDED-PE" in rules, f"expected ASSAY-EMBEDDED-PE, got {findings}"
        assert "ASSAY-CHROME-ABE-EXTRACTOR" in rules


def test_external_runtime_package_discovery() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "SKILL.md").write_text(
            "Install with:\n```bash\nuv tool install notebooklm-py\n```\n",
            encoding="utf-8",
        )
        pkgs = scan_skill.discover_external_runtime_packages(root)
        assert any("uv tool install notebooklm-py" in p["directive"] for p in pkgs)


if __name__ == "__main__":
    test_saltpit_blocks_rookie_cookies_and_nlm_cookies_extra()
    test_saltpit_allows_explicit_ban_documentation()
    test_arch_pan_04_catches_include_bytes_and_rtl_adjust_privilege_and_c_abe()
    test_step1c_praetor_assay_catches_embedded_pe_binary()
    test_external_runtime_package_discovery()
    print("ALL 5 MISSION-CONTROL v2.2 REGRESSION TESTS PASSED")
