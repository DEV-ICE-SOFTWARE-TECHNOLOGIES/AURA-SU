#!/usr/bin/env python3
"""
Master Local & CI Packager for AURA-SU (Python 3.10+ stdlib only).
Dual-licensed under MIT OR Apache-2.0.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from fetch_assets import DEFAULT_SOURCES_URL, fetch_and_stage, sha256_bytes  # noqa: E402
from generate_changelog import render_release_notes  # noqa: E402

LF_NAMES = {
    "update-binary",
    "updater-script",
    "customize.sh",
    "module.prop",
    "aura-manifest.toml",
    "aura-su.manifest.json",
    "service.sh",
    "post-fs-data.sh",
    "action.sh",
}
EXEC_NAMES = {
    "update-binary",
    "customize.sh",
    "aura-arm64",
    "aura",
    "magiskboot",
    "ksud-aarch64-linux-android",
    "kptools-android",
    "service.sh",
    "post-fs-data.sh",
    "action.sh",
}
SKIP_TEMPLATE_FILES = {"aura-su.manifest.json.tmpl"}


def build_zip(stage_dir: Path, out_zip: Path) -> tuple[int, str]:
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    entries = 0
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(stage_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(stage_dir).as_posix()
            data = p.read_bytes()
            if p.name in LF_NAMES or p.suffix in {".sh", ".prop", ".toml", ".json"}:
                data = data.replace(b"\r\n", b"\n")
            is_exec = (
                p.name in EXEC_NAMES
                or p.suffix == ".sh"
                or p.name.startswith("ksud")
                or p.name.startswith("kptools")
            )
            mode = 0o755 if is_exec else 0o644
            zi = zipfile.ZipInfo(rel)
            zi.external_attr = mode << 16
            zf.writestr(zi, data, compress_type=zipfile.ZIP_DEFLATED)
            entries += 1

    zip_bytes = out_zip.read_bytes()
    return entries, sha256_bytes(zip_bytes)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build AURA-SU Pure-AURA flashable ZIP.")
    ap.add_argument("--cache", default="cache", help="Download cache directory (empty to disable)")
    ap.add_argument("--skip-fetch", action="store_true", help="Build offline dry-run ZIP with mock payloads")
    ap.add_argument("--out", default="", help="Output ZIP path (default: dist/AURA-SU.zip or dist/AURA-SU-dryrun.zip)")
    ap.add_argument("--sources-url", default=DEFAULT_SOURCES_URL)
    ap.add_argument("--sources-file", default="")
    ap.add_argument("--aura-version", default="latest")
    ap.add_argument("--work-dir", default="work/stage")
    ap.add_argument(
        "--stage-only",
        action="store_true",
        help="Stage work/stage and dist metadata without creating the ZIP (for DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main action)",
    )
    args = ap.parse_args()

    out_default = "dist/AURA-SU-dryrun.zip" if args.skip_fetch else "dist/AURA-SU.zip"
    out_zip = (ROOT_DIR / (args.out or out_default)).resolve()
    stage_dir = (ROOT_DIR / args.work_dir).resolve()
    template_dir = ROOT_DIR / "zip-template"

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    # 1. Copy clean Pure-AURA template files
    for p in sorted(template_dir.rglob("*")):
        if not p.is_file() or p.name in SKIP_TEMPLATE_FILES:
            continue
        rel = p.relative_to(template_dir)
        dst = stage_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        data = p.read_bytes()
        if p.name in LF_NAMES or p.suffix in {".sh", ".prop", ".toml", ".json"}:
            data = data.replace(b"\r\n", b"\n")
        dst.write_bytes(data)

    # 2. Fetch & verify AURA runtime + upstream root payloads (or dry-run mocks)
    cache_dir = (ROOT_DIR / args.cache).resolve() if args.cache else None
    sources_file = Path(args.sources_file).resolve() if args.sources_file else None
    manifest = fetch_and_stage(
        stage_dir=stage_dir,
        sources_url=args.sources_url,
        sources_file=sources_file,
        aura_version=args.aura_version,
        cache_dir=cache_dir,
        skip_fetch=args.skip_fetch,
    )

    # 3. Write dist metadata; package ZIP unless --stage-only is requested
    dist_dir = out_zip.parent
    dist_dir.mkdir(parents=True, exist_ok=True)
    (dist_dir / "manifest.json").write_text(
        (stage_dir / "aura-su.manifest.json").read_text(encoding="utf-8"),
        encoding="utf-8",
        newline="\n",
    )
    (dist_dir / "release-notes.md").write_text(
        render_release_notes(manifest),
        encoding="utf-8",
        newline="\n",
    )
    if args.stage_only:
        print(f"[build] Staged {stage_dir} (ready for AURA action packaging)")
        return 0

    count, zip_sha = build_zip(stage_dir, out_zip)
    (dist_dir / "SHA256SUMS.txt").write_text(
        f"{zip_sha}  {out_zip.name}\n",
        encoding="utf-8",
        newline="\n",
    )

    print(
        f"[build] Packaged {out_zip.name} ({out_zip.stat().st_size:,} bytes, "
        f"{count} entries, sha256={zip_sha[:16]}...)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
