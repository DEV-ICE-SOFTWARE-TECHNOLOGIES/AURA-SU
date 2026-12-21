#!/usr/bin/env python3
"""
Pure-AURA Asset Fetcher & Verifier for AURA-SU (Python 3.10+ stdlib only).
Dual-licensed under MIT OR Apache-2.0.

Consumes `REGISTRY/sources.json` directly from DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA,
downloads `aura-arm64`, the versioned AURA installer ZIP, `SHA256SUMS.txt`, and all
7 upstream root methods, verifies SHA-256 digests, Magisk APK ZIP layout, and
AArch64 ELF (EM_AARCH64) headers, extracts `magiskboot` from Magisk.apk, and writes
`aura-su.manifest.json`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_AURA_REPO = "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA"
DEFAULT_SOURCES_URL = (
    "https://raw.githubusercontent.com/"
    "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/main/REGISTRY/sources.json"
)
MIN_MAGISK_APK_BYTES = 100 * 1024
MIN_AARCH64_ELF_BYTES = 4 * 1024
EM_AARCH64 = 183

METHOD_DISPLAY_NAMES = {
    "magisk": "Magisk Official",
    "kitsune": "Kitsune Mask",
    "magisk_alpha": "Magisk Canary / Alpha",
    "ksu": "KernelSU Official (LKM)",
    "ksu_next": "KernelSU-Next (LKM)",
    "sukisu": "SukiSU-Ultra (LKM)",
    "apatch": "APatch (KernelPatch)",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def gh_headers(accept: str = "application/vnd.github+json") -> dict[str, str]:
    headers = {
        "Accept": accept,
        "User-Agent": "aura-su-builder/1.0",
    }
    tok = os.environ.get("GITHUB_TOKEN", "").strip() or os.environ.get("GH_TOKEN", "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def http_get_bytes(url: str, accept: str = "application/octet-stream", timeout: int = 45) -> bytes:
    headers = gh_headers(accept=accept)
    if urlparse(url).hostname == "raw.githubusercontent.com":
        headers.pop("Authorization", None)
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def http_get_json(url: str, timeout: int = 30) -> Any:
    raw = http_get_bytes(url, accept="application/vnd.github+json", timeout=timeout)
    return json.loads(raw.decode("utf-8"))


def verify_magisk_apk(data: bytes, label: str = "Magisk.apk") -> None:
    """Verify >= 100 KB, valid ZIP with AndroidManifest.xml and update-binary."""
    if len(data) < MIN_MAGISK_APK_BYTES:
        raise ValueError(
            f"{label}: smaller than {MIN_MAGISK_APK_BYTES} bytes ({len(data)} bytes)"
        )
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            names = set(zf.namelist())
    except zipfile.BadZipFile as exc:
        raise ValueError(f"{label}: invalid ZIP archive ({exc})") from exc

    if "AndroidManifest.xml" not in names:
        raise ValueError(f"{label}: missing AndroidManifest.xml")
    if "META-INF/com/google/android/update-binary" not in names:
        raise ValueError(f"{label}: missing META-INF/com/google/android/update-binary")


def verify_aarch64_elf(data: bytes, label: str = "binary") -> None:
    """Verify >= 4 KB, ELF64 little-endian, e_machine == 183 (EM_AARCH64)."""
    if len(data) < MIN_AARCH64_ELF_BYTES:
        raise ValueError(
            f"{label}: smaller than {MIN_AARCH64_ELF_BYTES} bytes ({len(data)} bytes)"
        )
    if data[:4] != b"\x7fELF":
        raise ValueError(f"{label}: missing \\x7fELF magic")
    if data[4] != 2 or data[5] != 1:
        raise ValueError(
            f"{label}: expected ELF64 LE (class=2, data=1), got class={data[4]} data={data[5]}"
        )
    (e_machine,) = struct.unpack("<H", data[18:20])
    if e_machine != EM_AARCH64:
        raise ValueError(
            f"{label}: e_machine is {e_machine}, expected {EM_AARCH64} (EM_AARCH64)"
        )


def extract_magiskboot_from_apk(apk_bytes: bytes) -> bytes:
    """Extract lib/arm64-v8a/libmagiskboot.so from official Magisk APK and verify ELF."""
    with zipfile.ZipFile(io.BytesIO(apk_bytes), "r") as zf:
        for cand in (
            "lib/arm64-v8a/libmagiskboot.so",
            "assets/magiskboot",
        ):
            if cand in zf.namelist():
                mb_bytes = zf.read(cand)
                verify_aarch64_elf(mb_bytes, label=f"extracted {cand}")
                return mb_bytes
    raise ValueError("Magisk APK does not contain lib/arm64-v8a/libmagiskboot.so")


def bundle_fingerprint(artifacts: list[tuple[str, str]]) -> str:
    """Deterministic SHA-256 fingerprint sorted by artifact ID (matches aura-root::sources)."""
    pairs = sorted((aid, digest.strip().lower()) for aid, digest in artifacts)
    h = hashlib.sha256()
    for aid, digest in pairs:
        h.update(f"{aid}:{digest}\n".encode("utf-8"))
    return h.hexdigest()


def parse_sha256sums(raw_text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in raw_text.splitlines():
        m = re.match(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", line)
        if m:
            sums[Path(m.group(2)).name] = m.group(1).lower()
    return sums


def default_offline_sources() -> dict[str, Any]:
    """Fallback 7-method sources schema for offline --skip-fetch dry-run builds."""
    return {
        "schema_version": 1,
        "aura_repo": DEFAULT_AURA_REPO,
        "methods": [
            {"id": "magisk", "kind": "magisk_apk", "family": "magisk", "variant": "magisk_official", "repo": "topjohnwu/Magisk", "required": True},
            {"id": "kitsune", "kind": "magisk_apk", "family": "magisk", "variant": "kitsune_mask", "repo": "Jordan231111/KitsuneMagisk", "fallback_sources": ["AndnixSH/KitsuneMagisk"], "required": False},
            {"id": "magisk_alpha", "kind": "magisk_apk", "family": "magisk", "variant": "magisk_alpha", "repo": "topjohnwu/Magisk", "prerelease": True, "required": False},
            {"id": "ksu", "kind": "ksu_lkm", "family": "kernel_su", "variant": "kernel_su_official", "repo": "tiann/KernelSU", "required": True},
            {"id": "ksu_next", "kind": "ksu_lkm", "family": "kernel_su", "variant": "kernel_su_next", "repo": "KernelSU-Next/KernelSU-Next", "required": False},
            {"id": "sukisu", "kind": "ksu_lkm", "family": "kernel_su", "variant": "suki_su_ultra", "repo": "SukiSU-Ultra/SukiSU-Ultra", "fallback_sources": ["ShirkNeko/SukiSU-Ultra"], "required": False},
            {"id": "apatch", "kind": "apatch_kp", "family": "a_patch", "variant": "a_patch", "repo": "bmax121/KernelPatch", "info_repo": "bmax121/APatch", "required": True},
        ],
    }


def load_sources_manifest(
    sources_url: str = DEFAULT_SOURCES_URL,
    sources_file: Path | None = None,
    cache_dir: Path | None = None,
    allow_offline_fallback: bool = False,
) -> dict[str, Any]:
    if sources_file and sources_file.is_file():
        doc = json.loads(sources_file.read_text(encoding="utf-8"))
    else:
        try:
            raw = http_get_bytes(sources_url, accept="application/json", timeout=25)
            doc = json.loads(raw.decode("utf-8"))
            if cache_dir:
                cache_dir.mkdir(parents=True, exist_ok=True)
                (cache_dir / "sources.json").write_bytes(raw)
        except Exception as exc:
            if cache_dir and (cache_dir / "sources.json").is_file():
                doc = json.loads((cache_dir / "sources.json").read_text(encoding="utf-8"))
            elif allow_offline_fallback:
                doc = default_offline_sources()
            else:
                raise RuntimeError(f"Failed to fetch sources.json from {sources_url}: {exc}") from exc

    if doc.get("schema_version") != 1:
        raise ValueError(f"Unsupported sources.json schema_version: {doc.get('schema_version')!r}")
    return doc


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    escaped = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
    return re.compile(f"^{escaped}$", re.IGNORECASE)


def download_cached(
    url: str,
    cache_dir: Path | None,
    cache_key: str,
) -> bytes:
    if cache_dir:
        cache_dir.mkdir(parents=True, exist_ok=True)
        safe_key = re.sub(r"[^A-Za-z0-9._-]", "_", cache_key)
        cpath = cache_dir / safe_key
        if cpath.is_file() and cpath.stat().st_size > 0:
            return cpath.read_bytes()
        data = http_get_bytes(url, timeout=90)
        cpath.write_bytes(data)
        return data
    return http_get_bytes(url, timeout=90)


def fetch_github_releases(repo: str, include_prerelease: bool) -> list[dict[str, Any]]:
    if not include_prerelease:
        try:
            latest = http_get_json(f"https://api.github.com/repos/{repo}/releases/latest")
            if isinstance(latest, dict) and latest.get("assets"):
                return [latest]
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
    rels = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=10")
    if not isinstance(rels, list):
        return []
    return [r for r in rels if include_prerelease or not r.get("prerelease", False)]


def get_aura_release(repo: str, aura_version: str) -> dict[str, Any]:
    if aura_version == "latest":
        return http_get_json(f"https://api.github.com/repos/{repo}/releases/latest")
    return http_get_json(f"https://api.github.com/repos/{repo}/releases/tags/{aura_version}")


def find_aura_zip_asset(assets: list[dict[str, Any]], tag: str) -> dict[str, Any]:
    expected_names = (f"AURA-{tag}.zip", "AURA-Universal-Installer-arm64.zip")
    for name in expected_names:
        found = next((asset for asset in assets if asset.get("name") == name), None)
        if found:
            return found
    raise RuntimeError(
        f"AURA release {tag} missing ZIP asset "
        f"(expected '{expected_names[0]}' or legacy '{expected_names[1]}')"
    )


def extract_aura_module(zip_bytes: bytes, dest_dir: Path) -> None:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = info.filename.lstrip("/")
            parts = Path(rel).parts
            if not parts or ".." in parts:
                raise ValueError(f"Unsafe ZIP path in AURA installer: {info.filename}")
            if parts[0] == "META-INF":
                continue
            target = (dest_dir / rel).resolve()
            if not str(target).startswith(str(dest_dir.resolve())):
                raise ValueError(f"Zip-Slip attempt: {info.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(zf.read(info.filename))


def build_mock_apk_bytes(tag: str = "dryrun") -> bytes:
    """Create a valid synthetic Magisk-compatible APK containing AArch64 magiskboot."""
    elf = build_mock_aarch64_elf()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", f"<manifest package='dryrun.{tag}'/>".encode("utf-8"))
        zf.writestr("META-INF/com/google/android/update-binary", b"#!/sbin/sh\nexit 0\n")
        zf.writestr("lib/arm64-v8a/libmagiskboot.so", elf)
        zf.writestr("classes.dex", b"\x00" * (MIN_MAGISK_APK_BYTES + 2048))
    return buf.getvalue()


def build_mock_aarch64_elf(size: int = MIN_AARCH64_ELF_BYTES + 512) -> bytes:
    buf = bytearray(size)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # ELFCLASS64
    buf[5] = 1  # ELFDATA2LSB
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<H", buf, 16, 2)  # ET_EXEC
    struct.pack_into("<H", buf, 18, EM_AARCH64)
    return bytes(buf)


def fetch_method_assets(
    entry: dict[str, Any],
    stage_dir: Path,
    cache_dir: Path | None,
) -> dict[str, Any]:
    mid = entry["id"]
    kind = entry["kind"]
    repos = [entry["repo"], *entry.get("fallback_sources", [])]
    include_pre = bool(entry.get("prerelease", False))
    method_dir = stage_dir / "payloads" / mid
    method_dir.mkdir(parents=True, exist_ok=True)

    # 1. Optional environment URL override (e.g. MAGISK_ALPHA_URL)
    env_key = entry.get("env_override", "")
    if env_key and os.environ.get(env_key, "").strip():
        override_url = os.environ[env_key].strip()
        apk_name = f"{mid}.apk"
        apk_bytes = download_cached(override_url, cache_dir, f"{mid}-override-{sha256_bytes(override_url.encode())[:8]}.apk")
        verify_magisk_apk(apk_bytes, label=apk_name)
        (method_dir / apk_name).write_bytes(apk_bytes)
        digest = sha256_bytes(apk_bytes)
        return {
            "id": mid,
            "name": METHOD_DISPLAY_NAMES.get(mid, mid),
            "kind": kind,
            "family": entry["family"],
            "variant": entry["variant"],
            "repo": entry["repo"],
            "tag": "env-override",
            "release_url": override_url,
            "status": "ok",
            "assets": [{"name": apk_name, "relpath": f"payloads/{mid}/{apk_name}", "sha256": digest, "size": len(apk_bytes)}],
            "total_bytes": len(apk_bytes),
        }

    # 2. Optional Magisk Canary JSON channel
    if kind == "magisk_apk" and entry.get("channel_json_url"):
        try:
            ch = http_get_json(entry["channel_json_url"])
            mag = ch.get("magisk") or {}
            dl_url = mag.get("link")
            ver = mag.get("version") or "canary"
            if dl_url:
                apk_name = Path(dl_url.split("?")[0]).name or f"{mid}-{ver}.apk"
                apk_bytes = download_cached(dl_url, cache_dir, f"{mid}-{ver}-{apk_name}")
                verify_magisk_apk(apk_bytes, label=apk_name)
                (method_dir / apk_name).write_bytes(apk_bytes)
                digest = sha256_bytes(apk_bytes)
                return {
                    "id": mid,
                    "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                    "kind": kind,
                    "family": entry["family"],
                    "variant": entry["variant"],
                    "repo": entry["repo"],
                    "tag": str(ver),
                    "release_url": entry["channel_json_url"],
                    "status": "ok",
                    "assets": [{"name": apk_name, "relpath": f"payloads/{mid}/{apk_name}", "sha256": digest, "size": len(apk_bytes)}],
                    "total_bytes": len(apk_bytes),
                }
        except Exception as exc:
            print(f"[warn]  {mid}: canary channel fallback to GitHub ({exc})", file=sys.stderr)

    # 3. GitHub Releases across primary + fallback_sources
    last_err = "no candidate release"
    for repo in repos:
        try:
            releases = fetch_github_releases(repo, include_pre)
        except Exception as exc:
            last_err = f"{repo}: {exc}"
            continue

        for rel in releases:
            tag = str(rel.get("tag_name") or "unknown")
            rel_url = str(rel.get("html_url") or f"https://github.com/{repo}/releases/tag/{tag}")
            assets = rel.get("assets") or []

            if kind == "magisk_apk":
                pat = glob_to_regex(entry.get("asset_pattern", "*.apk"))
                matches = [a for a in assets if pat.match(a.get("name", "")) and a.get("name", "").lower().endswith(".apk")]
                if not matches:
                    matches = [a for a in assets if a.get("name", "").lower().endswith(".apk")]
                if not matches:
                    continue
                chosen = matches[0]
                apk_name = chosen["name"]
                apk_bytes = download_cached(chosen["browser_download_url"], cache_dir, f"{mid}-{tag}-{apk_name}")
                verify_magisk_apk(apk_bytes, label=apk_name)
                (method_dir / apk_name).write_bytes(apk_bytes)
                digest = sha256_bytes(apk_bytes)
                return {
                    "id": mid,
                    "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                    "kind": kind,
                    "family": entry["family"],
                    "variant": entry["variant"],
                    "repo": repo,
                    "tag": tag,
                    "release_url": rel_url,
                    "status": "ok",
                    "assets": [{"name": apk_name, "relpath": f"payloads/{mid}/{apk_name}", "sha256": digest, "size": len(apk_bytes)}],
                    "total_bytes": len(apk_bytes),
                }

            if kind == "ksu_lkm":
                ksud_pat = re.compile(entry.get("ksud_pattern", "ksud-aarch64-linux-android"))
                lkm_pat = re.compile(entry["lkm_pattern"])
                ksud_asset = next((a for a in assets if ksud_pat.search(a.get("name", ""))), None)
                lkm_assets = [a for a in assets if lkm_pat.search(a.get("name", ""))]
                if not ksud_asset or not lkm_assets:
                    continue

                saved_assets = []
                kmis: list[str] = []
                total_bytes = 0

                ksud_bytes = download_cached(ksud_asset["browser_download_url"], cache_dir, f"{mid}-{tag}-{ksud_asset['name']}")
                verify_aarch64_elf(ksud_bytes, label=ksud_asset["name"])
                ksud_out = method_dir / ksud_asset["name"]
                ksud_out.write_bytes(ksud_bytes)
                saved_assets.append({
                    "name": ksud_asset["name"],
                    "relpath": f"payloads/{mid}/{ksud_asset['name']}",
                    "sha256": sha256_bytes(ksud_bytes),
                    "size": len(ksud_bytes),
                })
                total_bytes += len(ksud_bytes)

                for lkm in sorted(lkm_assets, key=lambda x: x["name"]):
                    m = lkm_pat.search(lkm["name"])
                    if m:
                        kmis.append(m.group(1))
                    ko_bytes = download_cached(lkm["browser_download_url"], cache_dir, f"{mid}-{tag}-{lkm['name']}")
                    verify_aarch64_elf(ko_bytes, label=lkm["name"])
                    (method_dir / lkm["name"]).write_bytes(ko_bytes)
                    saved_assets.append({
                        "name": lkm["name"],
                        "relpath": f"payloads/{mid}/{lkm['name']}",
                        "sha256": sha256_bytes(ko_bytes),
                        "size": len(ko_bytes),
                    })
                    total_bytes += len(ko_bytes)

                return {
                    "id": mid,
                    "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                    "kind": kind,
                    "family": entry["family"],
                    "variant": entry["variant"],
                    "repo": repo,
                    "tag": tag,
                    "release_url": rel_url,
                    "status": "ok",
                    "kmis": sorted(set(kmis)),
                    "assets": saved_assets,
                    "total_bytes": total_bytes,
                }

            if kind == "apatch_kp":
                req_names = entry.get("asset_names", ["kptools-android", "kpimg-android"])
                found = {name: next((a for a in assets if a.get("name") == name), None) for name in req_names}
                if not all(found.values()):
                    continue
                saved_assets = []
                total_bytes = 0
                for name, asset in found.items():
                    raw = download_cached(asset["browser_download_url"], cache_dir, f"{mid}-{tag}-{name}")
                    if "kptools" in name:
                        verify_aarch64_elf(raw, label=name)
                    elif len(raw) < MIN_AARCH64_ELF_BYTES:
                        raise ValueError(f"{name}: unexpectedly small ({len(raw)} bytes)")
                    (method_dir / name).write_bytes(raw)
                    saved_assets.append({
                        "name": name,
                        "relpath": f"payloads/{mid}/{name}",
                        "sha256": sha256_bytes(raw),
                        "size": len(raw),
                    })
                    total_bytes += len(raw)

                mgr_tag = ""
                if entry.get("info_repo"):
                    try:
                        mgr_rel = http_get_json(f"https://api.github.com/repos/{entry['info_repo']}/releases/latest")
                        mgr_tag = str(mgr_rel.get("tag_name") or "")
                    except Exception:
                        pass

                return {
                    "id": mid,
                    "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                    "kind": kind,
                    "family": entry["family"],
                    "variant": entry["variant"],
                    "repo": repo,
                    "tag": tag,
                    "apatch_manager_tag": mgr_tag,
                    "release_url": rel_url,
                    "status": "ok",
                    "assets": saved_assets,
                    "total_bytes": total_bytes,
                }

    raise RuntimeError(f"No valid release assets found for '{mid}' ({last_err})")


def stage_dryrun_assets(
    sources_doc: dict[str, Any],
    stage_dir: Path,
) -> dict[str, Any]:
    """Generate verified synthetic mock assets for offline --skip-fetch builds & tests."""
    aura_bin = build_mock_aarch64_elf(64 * 1024)
    (stage_dir / "system" / "bin").mkdir(parents=True, exist_ok=True)
    (stage_dir / "system" / "bin" / "aura").write_bytes(aura_bin)

    # Synthetic aura-module matching embed_aura_bootstrap_module layout
    aura_mod = stage_dir / "aura-module"
    (aura_mod / "system" / "bin").mkdir(parents=True, exist_ok=True)
    (aura_mod / "module.prop").write_text(
        "id=aura\nname=AURA\nversion=dryrun\nversionCode=1\nauthor=DEV-ICE\n",
        encoding="utf-8",
        newline="\n",
    )
    (aura_mod / "system" / "bin" / "aura").write_bytes(aura_bin)
    for sh_name in ("service.sh", "post-fs-data.sh", "action.sh"):
        (aura_mod / sh_name).write_text("#!/system/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")

    mock_apk = build_mock_apk_bytes("dryrun")
    verify_magisk_apk(mock_apk, "dryrun-magisk.apk")
    mb_bytes = extract_magiskboot_from_apk(mock_apk)
    (stage_dir / "tools").mkdir(parents=True, exist_ok=True)
    (stage_dir / "tools" / "magiskboot").write_bytes(mb_bytes)

    results: list[dict[str, Any]] = []
    fp_pairs: list[tuple[str, str]] = [
        ("aura-arm64", sha256_bytes(aura_bin)),
        ("tools/magiskboot", sha256_bytes(mb_bytes)),
    ]

    for entry in sources_doc["methods"]:
        mid = entry["id"]
        kind = entry["kind"]
        mdir = stage_dir / "payloads" / mid
        mdir.mkdir(parents=True, exist_ok=True)

        if kind == "magisk_apk":
            fname = f"{mid}-dryrun.apk"
            (mdir / fname).write_bytes(mock_apk)
            d = sha256_bytes(mock_apk)
            fp_pairs.append((f"{mid}/{fname}", d))
            results.append({
                "id": mid,
                "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                "kind": kind,
                "family": entry["family"],
                "variant": entry["variant"],
                "repo": entry["repo"],
                "tag": "dryrun",
                "release_url": f"https://github.com/{entry['repo']}",
                "status": "ok",
                "assets": [{"name": fname, "relpath": f"payloads/{mid}/{fname}", "sha256": d, "size": len(mock_apk)}],
                "total_bytes": len(mock_apk),
            })
        elif kind == "ksu_lkm":
            ksud_b = build_mock_aarch64_elf()
            ko_b = build_mock_aarch64_elf()
            verify_aarch64_elf(ksud_b, "ksud-aarch64-linux-android")
            verify_aarch64_elf(ko_b, "aarch64-android14-6.1_kernelsu.ko")
            (mdir / "ksud-aarch64-linux-android").write_bytes(ksud_b)
            (mdir / "aarch64-android14-6.1_kernelsu.ko").write_bytes(ko_b)
            d1, d2 = sha256_bytes(ksud_b), sha256_bytes(ko_b)
            fp_pairs.extend([(f"{mid}/ksud", d1), (f"{mid}/android14-6.1", d2)])
            results.append({
                "id": mid,
                "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                "kind": kind,
                "family": entry["family"],
                "variant": entry["variant"],
                "repo": entry["repo"],
                "tag": "dryrun",
                "release_url": f"https://github.com/{entry['repo']}",
                "status": "ok",
                "kmis": ["android14-6.1"],
                "assets": [
                    {"name": "ksud-aarch64-linux-android", "relpath": f"payloads/{mid}/ksud-aarch64-linux-android", "sha256": d1, "size": len(ksud_b)},
                    {"name": "aarch64-android14-6.1_kernelsu.ko", "relpath": f"payloads/{mid}/aarch64-android14-6.1_kernelsu.ko", "sha256": d2, "size": len(ko_b)},
                ],
                "total_bytes": len(ksud_b) + len(ko_b),
            })
        elif kind == "apatch_kp":
            kp_b = build_mock_aarch64_elf()
            img_b = b"KPIMG-DRYRUN" + b"\x00" * 4096
            verify_aarch64_elf(kp_b, "kptools-android")
            (mdir / "kptools-android").write_bytes(kp_b)
            (mdir / "kpimg-android").write_bytes(img_b)
            d1, d2 = sha256_bytes(kp_b), sha256_bytes(img_b)
            fp_pairs.extend([(f"{mid}/kptools-android", d1), (f"{mid}/kpimg-android", d2)])
            results.append({
                "id": mid,
                "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                "kind": kind,
                "family": entry["family"],
                "variant": entry["variant"],
                "repo": entry["repo"],
                "tag": "dryrun",
                "apatch_manager_tag": "dryrun",
                "release_url": f"https://github.com/{entry['repo']}",
                "status": "ok",
                "assets": [
                    {"name": "kptools-android", "relpath": f"payloads/{mid}/kptools-android", "sha256": d1, "size": len(kp_b)},
                    {"name": "kpimg-android", "relpath": f"payloads/{mid}/kpimg-android", "sha256": d2, "size": len(img_b)},
                ],
                "total_bytes": len(kp_b) + len(img_b),
            })

    fp = bundle_fingerprint(fp_pairs)
    manifest = {
        "schema_version": 1,
        "project": "AURA-SU",
        "license": "MIT OR Apache-2.0",
        "dry_run": True,
        "build_date_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "aura_release": "dryrun",
        "packager": "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main",
        "bundle_fingerprint": fp,
        "upstream_lock": os.environ.get("UPSTREAM_LOCK", fp[:16]),
        "aura_arm64": {
            "relpath": "system/bin/aura",
            "sha256": sha256_bytes(aura_bin),
            "size": len(aura_bin),
        },
        "aura_installer_zip": {
            "tag": "dryrun",
            "sha256": "",
            "size": 0,
        },
        "magiskboot": {
            "relpath": "tools/magiskboot",
            "sha256": sha256_bytes(mb_bytes),
            "size": len(mb_bytes),
            "source": "dryrun:lib/arm64-v8a/libmagiskboot.so",
        },
        "bundled_methods": len(results),
        "skipped_methods": 0,
        "methods": results,
    }
    (stage_dir / "aura-su.manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return manifest


def fetch_and_stage(
    stage_dir: Path,
    sources_url: str = DEFAULT_SOURCES_URL,
    sources_file: Path | None = None,
    aura_version: str = "latest",
    cache_dir: Path | None = None,
    skip_fetch: bool = False,
) -> dict[str, Any]:
    sources_doc = load_sources_manifest(
        sources_url=sources_url,
        sources_file=sources_file,
        cache_dir=cache_dir,
        allow_offline_fallback=skip_fetch,
    )
    if skip_fetch:
        return stage_dryrun_assets(sources_doc, stage_dir)

    aura_repo = sources_doc.get("aura_repo", DEFAULT_AURA_REPO)
    aura_rel = get_aura_release(aura_repo, aura_version)
    aura_tag = str(aura_rel.get("tag_name") or aura_version)
    aura_assets = aura_rel.get("assets") or []

    def find_aura_asset(name: str) -> dict[str, Any]:
        found = next((a for a in aura_assets if a.get("name") == name), None)
        if not found:
            raise RuntimeError(f"AURA release {aura_tag} missing asset '{name}'")
        return found

    sums_asset = find_aura_asset("SHA256SUMS.txt")
    bin_asset = find_aura_asset("aura-arm64")
    zip_asset = find_aura_zip_asset(aura_assets, aura_tag)

    sums_text = download_cached(sums_asset["browser_download_url"], cache_dir, f"aura-{aura_tag}-SHA256SUMS.txt").decode("utf-8")
    expected_sums = parse_sha256sums(sums_text)

    aura_bin = download_cached(bin_asset["browser_download_url"], cache_dir, f"aura-{aura_tag}-aura-arm64")
    aura_bin_sha = sha256_bytes(aura_bin)
    if "aura-arm64" in expected_sums and aura_bin_sha != expected_sums["aura-arm64"]:
        raise ValueError(f"aura-arm64 SHA-256 mismatch against SHA256SUMS.txt ({aura_bin_sha} != {expected_sums['aura-arm64']})")
    verify_aarch64_elf(aura_bin, label="aura-arm64")
    (stage_dir / "system" / "bin").mkdir(parents=True, exist_ok=True)
    (stage_dir / "system" / "bin" / "aura").write_bytes(aura_bin)

    zip_name = zip_asset["name"]
    aura_zip = download_cached(zip_asset["browser_download_url"], cache_dir, f"aura-{aura_tag}-{zip_name}")
    aura_zip_sha = sha256_bytes(aura_zip)
    if zip_name in expected_sums and aura_zip_sha != expected_sums[zip_name]:
        raise ValueError(f"{zip_name} SHA-256 mismatch against SHA256SUMS.txt")
    extract_aura_module(aura_zip, stage_dir / "aura-module")

    print(f"[fetch] AURA {aura_tag}: aura-arm64 ({len(aura_bin):,} B) + aura-module verified")

    results: list[dict[str, Any]] = []
    fp_pairs: list[tuple[str, str]] = [
        ("aura-arm64", aura_bin_sha),
        ("aura-installer-zip", aura_zip_sha),
    ]
    magisk_apk_bytes: bytes | None = None

    for entry in sources_doc["methods"]:
        mid = entry["id"]
        required = bool(entry.get("required", False))
        try:
            item = fetch_method_assets(entry, stage_dir, cache_dir)
            results.append(item)
            for asset in item["assets"]:
                fp_pairs.append((f"{mid}/{asset['name']}", asset["sha256"]))
            if mid == "magisk" and item["assets"]:
                magisk_apk_bytes = (stage_dir / item["assets"][0]["relpath"]).read_bytes()
            print(f"[fetch] {mid:<14} {item['tag']:<16} ({len(item['assets'])} asset(s), {item['total_bytes']:,} B)")
        except Exception as exc:
            if required:
                raise RuntimeError(f"Required root method '{mid}' failed: {exc}") from exc
            print(f"[warn]  {mid:<14} skipped ({exc})", file=sys.stderr)
            results.append({
                "id": mid,
                "name": METHOD_DISPLAY_NAMES.get(mid, mid),
                "kind": entry["kind"],
                "family": entry["family"],
                "variant": entry["variant"],
                "repo": entry["repo"],
                "status": "skipped",
                "reason": str(exc),
                "assets": [],
                "total_bytes": 0,
            })

    if magisk_apk_bytes is None:
        raise RuntimeError("Cannot extract tools/magiskboot: required 'magisk' APK was not fetched")

    mb_bytes = extract_magiskboot_from_apk(magisk_apk_bytes)
    mb_sha = sha256_bytes(mb_bytes)
    (stage_dir / "tools").mkdir(parents=True, exist_ok=True)
    (stage_dir / "tools" / "magiskboot").write_bytes(mb_bytes)
    fp_pairs.append(("tools/magiskboot", mb_sha))
    print(f"[fetch] tools/magiskboot extracted & verified ({len(mb_bytes):,} B)")

    fp = bundle_fingerprint(fp_pairs)
    ok_count = sum(1 for r in results if r["status"] == "ok")
    skip_count = sum(1 for r in results if r["status"] != "ok")

    manifest = {
        "schema_version": 1,
        "project": "AURA-SU",
        "license": "MIT OR Apache-2.0",
        "dry_run": False,
        "build_date_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "aura_release": aura_tag,
        "packager": "DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main",
        "bundle_fingerprint": fp,
        "upstream_lock": os.environ.get("UPSTREAM_LOCK", fp[:16]),
        "aura_arm64": {
            "relpath": "system/bin/aura",
            "sha256": aura_bin_sha,
            "size": len(aura_bin),
        },
        "aura_installer_zip": {
            "tag": aura_tag,
            "sha256": aura_zip_sha,
            "size": len(aura_zip),
        },
        "magiskboot": {
            "relpath": "tools/magiskboot",
            "sha256": mb_sha,
            "size": len(mb_bytes),
            "source": "magisk:lib/arm64-v8a/libmagiskboot.so",
        },
        "bundled_methods": ok_count,
        "skipped_methods": skip_count,
        "methods": results,
    }
    (stage_dir / "aura-su.manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description="Fetch & verify AURA-SU upstream assets.")
    ap.add_argument("--stage-dir", default="work/stage")
    ap.add_argument("--sources-url", default=DEFAULT_SOURCES_URL)
    ap.add_argument("--sources-file", default="")
    ap.add_argument("--aura-version", default="latest")
    ap.add_argument("--cache", default="")
    ap.add_argument("--skip-fetch", action="store_true")
    args = ap.parse_args()

    stage_dir = Path(args.stage_dir).resolve()
    stage_dir.mkdir(parents=True, exist_ok=True)
    sources_file = Path(args.sources_file).resolve() if args.sources_file else None
    cache_dir = Path(args.cache).resolve() if args.cache else None

    manifest = fetch_and_stage(
        stage_dir=stage_dir,
        sources_url=args.sources_url,
        sources_file=sources_file,
        aura_version=args.aura_version,
        cache_dir=cache_dir,
        skip_fetch=args.skip_fetch,
    )
    print(f"[fetch] Done: AURA={manifest['aura_release']} fingerprint={manifest['bundle_fingerprint'][:16]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
