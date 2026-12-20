#!/usr/bin/env python3
"""
Full Audit & Verification Suite for AURA-SU (Python 3.10+ stdlib only).
Dual-licensed under MIT OR Apache-2.0.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from check_updates import compute_upstream_lock  # noqa: E402
from fetch_assets import (  # noqa: E402
    build_mock_aarch64_elf,
    build_mock_apk_bytes,
    bundle_fingerprint,
    extract_magiskboot_from_apk,
    find_aura_zip_asset,
    verify_aarch64_elf,
    verify_magisk_apk,
)
from generate_changelog import render_release_notes  # noqa: E402


def check_license_and_cleanroom() -> None:
    assert (ROOT_DIR / "LICENSE-MIT").is_file(), "Missing LICENSE-MIT"
    assert (ROOT_DIR / "LICENSE-APACHE").is_file(), "Missing LICENSE-APACHE"
    assert not (ROOT_DIR / "LICENSE").exists(), "Forbidden GPLv3 LICENSE file found"

    forbidden_files = [
        "anykernel.sh",
        "ak3-core.sh",
        "ak3-aroma.sh",
        "tools/ak3-core.sh",
        "tools/ak3-aroma.sh",
    ]
    for rel in forbidden_files:
        assert not (ROOT_DIR / rel).exists(), f"Forbidden AnyKernel3 file found: {rel}"

    # Ensure zero GPLv3 / AnyKernel / ANI / AROMA leakage in active code & templates
    scan_paths = [
        ROOT_DIR / "build.py",
        ROOT_DIR / "scripts",
        ROOT_DIR / "zip-template",
        ROOT_DIR / ".github",
    ]
    for base in scan_paths:
        files = [base] if base.is_file() else [p for p in base.rglob("*") if p.is_file()]
        for p in files:
            if "__pycache__" in p.parts or p.suffix == ".pyc":
                continue
            text = p.read_text(encoding="utf-8")
            low = text.lower()
            for banned in ("anykernel", "ak3-core", "ak3-aroma", "gplv3", "gpl-3.0", "aroma-next", "ani-root"):
                assert banned not in low, f"Forbidden legacy token '{banned}' in {p.relative_to(ROOT_DIR)}"

    print("[PASS] License & clean-room audit (MIT OR Apache-2.0, zero AnyKernel3 / GPLv3 / ANI)")


def check_shell_scripts() -> None:
    update_bin = ROOT_DIR / "zip-template" / "META-INF" / "com" / "google" / "android" / "update-binary"
    customize = ROOT_DIR / "zip-template" / "customize.sh"

    for sh_file in (update_bin, customize):
        assert sh_file.is_file(), f"Missing shell script: {sh_file}"
        raw = sh_file.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {sh_file}"
        text = raw.decode("utf-8")
        assert "/dev/tmp" not in text or "protects against Magisk rm -rf /dev/tmp" in text
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            assert "/dev/tmp" not in stripped, f"Executable reference to /dev/tmp in {sh_file}: {stripped}"
            assert "BLOCK=auto" not in stripped, f"Forbidden global BLOCK=auto in {sh_file}: {stripped}"
        assert "trap " in text and "EXIT" in text, f"Missing EXIT cleanup trap in {sh_file}"

    ub_text = update_bin.read_text(encoding="utf-8")
    assert "sha256sum" in ub_text, "update-binary must verify aura-arm64 SHA-256 via sha256sum"
    assert "boot-inspect" in ub_text and "boot-patch" in ub_text, "update-binary must dispatch via aura root"

    sh_exe = shutil.which("sh")
    if sh_exe and os.name != "nt":
        for sh_file in (update_bin, customize):
            res = subprocess.run([sh_exe, "-n", str(sh_file)], capture_output=True, text=True)
            assert res.returncode == 0, f"sh -n failed on {sh_file}: {res.stderr}"

    print("[PASS] Shell security & syntax audit (LF, no /dev/tmp, no BLOCK=auto, EXIT trap, sha256sum)")


def check_manifests_and_workflow() -> None:
    mf_path = ROOT_DIR / "zip-template" / "aura-manifest.toml"
    mf = tomllib.loads(mf_path.read_text(encoding="utf-8"))
    assert mf.get("schema_version") == 2, f"Expected schema_version=2, got {mf.get('schema_version')!r}"
    for key in ("id", "name", "version"):
        assert str(mf.get(key, "")).strip(), f"Missing top-level '{key}' in aura-manifest.toml"
    assert isinstance(mf.get("pages"), list) and len(mf["pages"]) >= 2

    wf_path = ROOT_DIR / ".github" / "workflows" / "release.yml"
    wf_text = wf_path.read_text(encoding="utf-8")
    assert "permissions:" in wf_text and "contents: write" in wf_text, "release.yml missing contents: write permission"
    assert "schedule:" in wf_text and "workflow_dispatch:" in wf_text, "release.yml missing schedule/dispatch triggers"
    assert "repository_dispatch:" in wf_text, "release.yml missing repository_dispatch trigger"
    assert "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main" in wf_text, "release.yml must package via DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main"
    assert "tests/test_suite.py" in wf_text, "release.yml must invoke tests/test_suite.py"

    print("[PASS] aura-manifest.toml (Schema v2) & release.yml workflow audit")


def check_python_unit_tests() -> None:
    # 0. AURA releases use versioned ZIP names; accept existing legacy releases too.
    versioned_zip = {"name": "AURA-V261212.zip", "browser_download_url": "https://example.invalid/AURA-V261212.zip"}
    legacy_zip = {"name": "AURA-Universal-Installer-arm64.zip", "browser_download_url": "https://example.invalid/legacy.zip"}
    assert find_aura_zip_asset([versioned_zip], "V261212") == versioned_zip
    assert find_aura_zip_asset([legacy_zip], "V261207") == legacy_zip
    try:
        find_aura_zip_asset([], "V261212")
        raise AssertionError("Expected find_aura_zip_asset to reject releases without an installer ZIP")
    except RuntimeError as exc:
        assert "AURA-V261212.zip" in str(exc)

    # 1. Magisk APK validator + magiskboot extraction
    good_apk = build_mock_apk_bytes("test")
    verify_magisk_apk(good_apk, "good.apk")
    mb = extract_magiskboot_from_apk(good_apk)
    verify_aarch64_elf(mb, "magiskboot")

    for bad_apk in (b"tiny", b"PK" + b"\x00" * 200000):
        try:
            verify_magisk_apk(bad_apk, "bad.apk")
            raise AssertionError("Expected verify_magisk_apk to reject invalid APK")
        except ValueError:
            pass

    # 2. AArch64 ELF validator rejects x86_64 (e_machine=62) and tiny files
    good_elf = build_mock_aarch64_elf()
    verify_aarch64_elf(good_elf, "good.elf")
    bad_elf = bytearray(good_elf)
    bad_elf[18:20] = (62).to_bytes(2, "little")
    try:
        verify_aarch64_elf(bytes(bad_elf), "x86_64.elf")
        raise AssertionError("Expected verify_aarch64_elf to reject x86_64 ELF")
    except ValueError:
        pass

    # 3. Deterministic bundle_fingerprint & upstream_lock
    fp1 = bundle_fingerprint([("b", "2222"), ("a", "1111")])
    fp2 = bundle_fingerprint([("a", "1111"), ("b", "2222")])
    assert fp1 == fp2 and len(fp1) == 64
    lock1 = compute_upstream_lock("V261206", {"magisk": "1", "ksu": "2"})
    lock2 = compute_upstream_lock("V261206", {"ksu": "2", "magisk": "1"})
    assert lock1 == lock2 and len(lock1) == 16

    # 4. Changelog renderer
    notes = render_release_notes({
        "aura_release": "V261206",
        "build_date_utc": "2026-12-14T22:00:00Z",
        "bundle_fingerprint": fp1,
        "upstream_lock": lock1,
        "aura_arm64": {"sha256": "a" * 64},
        "magiskboot": {"sha256": "b" * 64},
        "methods": [],
    })
    assert f"<!-- upstream-lock: {lock1} -->" in notes
    assert "V261206" in notes

    print("[PASS] Python unit tests (APK check, EM_AARCH64 ELF check, magiskboot extract, fingerprint, changelog)")


def check_zip(zip_path: Path) -> None:
    assert zip_path.is_file(), f"ZIP not found: {zip_path}"
    with zipfile.ZipFile(zip_path, "r") as zf:
        bad = zf.testzip()
        assert bad is None, f"Corrupt ZIP entry: {bad}"
        names = set(zf.namelist())

        required = {
            "META-INF/com/google/android/update-binary",
            "META-INF/com/google/android/updater-script",
            "customize.sh",
            "module.prop",
            "aura-manifest.toml",
            "aura-su.manifest.json",
            "system/bin/aura",
            "tools/magiskboot",
            "aura-module/module.prop",
            "aura-module/system/bin/aura",
        }
        missing = required - names
        assert not missing, f"Missing required ZIP entries: {sorted(missing)}"

        for forbidden in ("build.py", "README.md", "CHANGELOG.md", "anykernel.sh", "tools/ak3-core.sh"):
            assert forbidden not in names, f"Forbidden file inside ZIP: {forbidden}"

        for info in zf.infolist():
            p = Path(info.filename)
            mode = (info.external_attr >> 16) & 0o777
            if p.name in ("update-binary", "customize.sh", "aura") or p.suffix == ".sh":
                assert mode == 0o755, f"{info.filename} mode={oct(mode)}, expected 0755"
            if p.suffix in (".sh", ".prop", ".toml", ".json") or p.name in ("update-binary", "updater-script"):
                assert b"\r" not in zf.read(info.filename), f"CRLF byte inside {info.filename}"

        manifest = json.loads(zf.read("aura-su.manifest.json").decode("utf-8"))
        aura_bytes = zf.read("system/bin/aura")
        verify_aarch64_elf(aura_bytes, "zip:system/bin/aura")
        assert hashlib.sha256(aura_bytes).hexdigest() == manifest["aura_arm64"]["sha256"]
        mb_bytes = zf.read("tools/magiskboot")
        verify_aarch64_elf(mb_bytes, "zip:tools/magiskboot")
        assert hashlib.sha256(mb_bytes).hexdigest() == manifest["magiskboot"]["sha256"]

        verified_assets = 0
        for m in manifest.get("methods", []):
            if m.get("status") != "ok":
                continue
            for a in m.get("assets", []):
                rel = a["relpath"]
                assert rel in names, f"Manifest asset missing from ZIP: {rel}"
                raw = zf.read(rel)
                assert hashlib.sha256(raw).hexdigest() == a["sha256"], f"SHA-256 mismatch for {rel}"
                verified_assets += 1

        assert manifest.get("bundled_methods", 0) >= 3, "Expected at least 3 bundled root methods"

    print(
        f"[PASS] ZIP verified: {zip_path.name} ({zip_path.stat().st_size:,} bytes, "
        f"{len(names)} entries, {verified_assets} payload SHA-256 checked)"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify AURA-SU repository & flashable ZIP.")
    ap.add_argument("--zip", default="", help="Optional path to packaged AURA-SU ZIP")
    args = ap.parse_args()

    check_license_and_cleanroom()
    check_shell_scripts()
    check_manifests_and_workflow()
    check_python_unit_tests()
    if args.zip:
        check_zip(Path(args.zip).resolve())
    print("\nALL CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
