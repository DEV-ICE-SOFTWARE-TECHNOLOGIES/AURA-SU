#!/usr/bin/env python3
"""
Dynamic Release Changelog & Notes Generator for AURA-SU (Python 3.10+ stdlib only).
Dual-licensed under MIT OR Apache-2.0.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def human_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.2f} MB"


def render_release_notes(manifest: dict[str, Any]) -> str:
    methods = manifest.get("methods") or []
    ok_items = [m for m in methods if m.get("status") == "ok"]
    skipped = [m for m in methods if m.get("status") != "ok"]
    total_payload = sum(int(m.get("total_bytes") or 0) for m in ok_items)

    aura_tag = manifest.get("aura_release", "unknown")
    aura_bin = manifest.get("aura_arm64") or {}
    mb_info = manifest.get("magiskboot") or {}
    fp = manifest.get("bundle_fingerprint", "")
    lock = manifest.get("upstream_lock", fp[:16])

    lines = [
        f"## AURA-SU — Pure-AURA Universal Root AIO (`{aura_tag}`)",
        "",
        "> **100% Pure-AURA (MIT OR Apache-2.0) · Zero Binaries Committed to Git**",
        "",
        f"- **Build Date (UTC):** `{manifest.get('build_date_utc', 'unknown')}`",
        f"- **AURA Runtime:** [`{aura_tag}`](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/tag/{aura_tag}) (`system/bin/aura` `{aura_bin.get('sha256', '')[:12]}` packaged via `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main`)",
        f"- **Extracted `magiskboot`:** `tools/magiskboot` (`{mb_info.get('sha256', '')[:12]}` from official `Magisk.apk`)",
        f"- **Bundled Root Methods:** `{len(ok_items)}` active" + (f" (`{len(skipped)}` skipped)" if skipped else ""),
        f"- **Total Root Payload:** `{human_size(total_payload)}`",
        f"- **Bundle Fingerprint:** `{fp}`",
        "",
        "### Bundled Root Methods & Verified SHA-256 Digests",
        "",
        "| Method | Target Partition | Upstream Repo | Version | Details | Payload Size |",
        "| :--- | :---: | :--- | :---: | :--- | ---: |",
    ]

    part_map = {
        "magisk": "`init_boot` / `boot` fallback",
        "ksu": "`init_boot` (GKI 2.0) / `boot`",
        "apatch": "**`boot` ONLY** (hard-enforced)",
    }

    for item in methods:
        cat = item.get("category") or ("magisk" if item.get("family") == "magisk" else "ksu" if item.get("family") == "kernel_su" else "apatch")
        part = part_map.get(cat, "per-method")
        repo_str = str(item.get("repo") or "")
        repo_md = f"[`{repo_str}`](https://github.com/{repo_str})" if "/" in repo_str else f"`{repo_str}`"

        if item.get("status") != "ok":
            reason = str(item.get("reason") or "upstream unavailable")[:70]
            lines.append(f"| **{item['name']}** | {part} | {repo_md} | *Skipped* | {reason} | — |")
            continue

        ver_md = f"[`{item['tag']}`]({item['release_url']})"
        if item.get("kind") == "ksu_lkm":
            kmis = item.get("kmis") or []
            kmi_range = f"`{kmis[0]}`..`{kmis[-1]}`" if len(kmis) > 1 else (f"`{kmis[0]}`" if kmis else "GKI 2.0")
            detail = f"`ksud` + `{len(kmis)}` `.ko` ({kmi_range})"
        elif item.get("kind") == "apatch_kp":
            mgr = f" · Manager `{item['apatch_manager_tag']}`" if item.get("apatch_manager_tag") else ""
            detail = f"`kptools-android` + `kpimg-android`{mgr}"
        else:
            a0 = item["assets"][0]
            detail = f"`{a0['name']}` (`{a0['sha256'][:12]}`)"

        lines.append(
            f"| **{item['name']}** | {part} | {repo_md} | {ver_md} | {detail} | {human_size(int(item.get('total_bytes') or 0))} |"
        )

    lines.extend([
        "",
        "### Flashing Instructions",
        "1. Download `AURA-SU.zip` and verify against `SHA256SUMS.txt`.",
        "2. Flash in **Custom Recovery** (`BOOTMODE=0` -> AURA DRM/KMS Touch GUI) or **Magisk / KernelSU / APatch Manager** (`BOOTMODE=1` -> AURA `SurfaceControl` Touch GUI).",
        "3. Alternatively, set `AURA_SU_METHOD` (`magisk` | `kitsune` | `magisk_alpha` | `ksu` | `ksu_next` | `sukisu` | `apatch`) for headless `aura root boot-patch` execution.",
        "4. After patching, `/data/adb/modules/aura/` and `/data/adb/aura/su/payloads/` are staged automatically for AURA Root Manager & inactive OTA slot patching.",
        "",
        "### Upstream Credits & License",
        "- **Runtime & Root Engine:** [DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA) (**MIT OR Apache-2.0**)",
        "- **Bundled Upstream Projects:** Magisk (`topjohnwu/Magisk`), Kitsune Mask (`Jordan231111/KitsuneMagisk`), KernelSU (`tiann/KernelSU`), KernelSU-Next (`KernelSU-Next/KernelSU-Next`), SukiSU-Ultra (`SukiSU-Ultra/SukiSU-Ultra`), APatch / KernelPatch (`bmax121/KernelPatch`, `bmax121/APatch`)",
        "",
        f"<!-- bundle-fingerprint: {fp} -->",
        f"<!-- aura-release: {aura_tag} -->",
        f"<!-- upstream-lock: {lock} -->",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate dynamic Markdown release notes from AURA-SU manifest.json.")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    notes = render_release_notes(manifest)
    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(notes, encoding="utf-8", newline="\n")
    print(f"[changelog] Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
