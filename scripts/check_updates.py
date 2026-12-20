#!/usr/bin/env python3
"""
Upstream Update Checker for AURA-SU Auto-Release CI (Python 3.10+ stdlib only).
Dual-licensed under MIT OR Apache-2.0.

Checks the latest DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA release and every root method
in AURA's `registry/sources.json`, computes a deterministic `upstream_lock`, and compares
it against the `manifest.json` asset of the latest published AURA-SU GitHub Release.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.error
from pathlib import Path
from typing import Any

from fetch_assets import (
    DEFAULT_AURA_REPO,
    DEFAULT_SOURCES_URL,
    fetch_github_releases,
    get_aura_release,
    glob_to_regex,
    http_get_bytes,
    http_get_json,
    load_sources_manifest,
)


def compute_upstream_lock(aura_tag: str, method_sigs: dict[str, str]) -> str:
    h = hashlib.sha256()
    h.update(f"AURA|{aura_tag}\n".encode("utf-8"))
    for mid in sorted(method_sigs):
        h.update(f"{mid}|{method_sigs[mid]}\n".encode("utf-8"))
    return h.hexdigest()[:16]


def probe_method_signature(entry: dict[str, Any]) -> str:
    mid = entry["id"]
    kind = entry["kind"]

    env_key = entry.get("env_override", "")
    if env_key and os.environ.get(env_key, "").strip():
        return f"override:{hashlib.sha256(os.environ[env_key].encode()).hexdigest()[:12]}"

    if kind == "magisk_apk" and entry.get("channel_json_url"):
        try:
            ch = http_get_json(entry["channel_json_url"])
            mag = ch.get("magisk") or {}
            if mag.get("version"):
                return f"channel:{mag.get('version')}:{mag.get('versionCode', '')}"
        except Exception:
            pass

    repos = [entry["repo"], *entry.get("fallback_sources", [])]
    include_pre = bool(entry.get("prerelease", False))

    for repo in repos:
        try:
            releases = fetch_github_releases(repo, include_pre)
        except Exception:
            continue
        for rel in releases:
            tag = str(rel.get("tag_name") or "unknown")
            assets = rel.get("assets") or []
            if kind == "magisk_apk":
                pat = glob_to_regex(entry.get("asset_pattern", "*.apk"))
                matched = [a for a in assets if pat.match(a.get("name", "")) and a.get("name", "").lower().endswith(".apk")]
                if not matched:
                    matched = [a for a in assets if a.get("name", "").lower().endswith(".apk")]
                if matched:
                    return f"{repo}:{tag}:{matched[0]['name']}"
            elif kind == "ksu_lkm":
                ksud_pat = re.compile(entry.get("ksud_pattern", "ksud-aarch64-linux-android"))
                lkm_pat = re.compile(entry["lkm_pattern"])
                k = next((a for a in assets if ksud_pat.search(a.get("name", ""))), None)
                lkms = [a for a in assets if lkm_pat.search(a.get("name", ""))]
                if k and lkms:
                    return f"{repo}:{tag}:{k['name']}:lkms={len(lkms)}"
            elif kind == "apatch_kp":
                req_names = entry.get("asset_names", ["kptools-android", "kpimg-android"])
                if all(any(a.get("name") == n for a in assets) for n in req_names):
                    return f"{repo}:{tag}:{'+'.join(sorted(req_names))}"

    raise RuntimeError(f"No matching upstream release found for '{mid}'")


def get_published_release_info(repo: str) -> tuple[str, str]:
    if not repo:
        return "", ""
    try:
        rels = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=5")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "", ""
        raise
    if not isinstance(rels, list):
        return "", ""

    for rel in rels:
        lock = ""
        aura_tag = ""
        assets = rel.get("assets") or []
        mf_asset = next((a for a in assets if a.get("name") == "manifest.json"), None)
        if mf_asset:
            try:
                mf = json.loads(http_get_bytes(mf_asset["browser_download_url"], timeout=20).decode("utf-8"))
                lock = str(mf.get("upstream_lock") or "").strip()
                aura_tag = str(mf.get("aura_release") or "").strip()
            except Exception:
                pass
        body = rel.get("body") or ""
        if not lock:
            m = re.search(r"<!--\s*upstream-lock:\s*([0-9a-f]+)\s*-->", body)
            if m:
                lock = m.group(1)
        if not aura_tag:
            m_aura = re.search(r"<!--\s*aura-release:\s*([^\s>]+)\s*-->", body)
            if m_aura:
                aura_tag = m_aura.group(1)
        if lock or aura_tag:
            return lock, aura_tag
    return "", ""


def get_published_release_lock(repo: str) -> str:
    lock, _ = get_published_release_info(repo)
    return lock


def main() -> int:
    ap = argparse.ArgumentParser(description="Check if upstream root methods or AURA updated.")
    ap.add_argument("--sources-url", default=DEFAULT_SOURCES_URL)
    ap.add_argument("--sources-file", default="")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    ap.add_argument("--aura-version", default="latest")
    ap.add_argument("--force", default="false")
    args = ap.parse_args()

    sources_file = Path(args.sources_file).resolve() if args.sources_file else None
    sources = load_sources_manifest(sources_url=args.sources_url, sources_file=sources_file)

    aura_repo = sources.get("aura_repo", DEFAULT_AURA_REPO)
    aura_rel = get_aura_release(aura_repo, args.aura_version)
    aura_tag = str(aura_rel.get("tag_name") or args.aura_version)
    print(f"[check] {'AURA':<18} {aura_tag}")

    sigs: dict[str, str] = {}
    for entry in sources["methods"]:
        mid = entry["id"]
        required = bool(entry.get("required", False))
        try:
            sig = probe_method_signature(entry)
            sigs[mid] = sig
            print(f"[check] {mid:<18} {sig}")
        except Exception as exc:
            if required:
                raise RuntimeError(f"Required upstream check failed for '{mid}': {exc}") from exc
            sigs[mid] = "skipped"
            print(f"[warn]  {mid:<18} skipped ({exc})", file=sys.stderr)

    upstream_lock = compute_upstream_lock(aura_tag, sigs)
    published_lock, published_aura_tag = get_published_release_info(args.repo)
    force_flag = args.force.lower() == "true"
    aura_changed = (not published_aura_tag) or (published_aura_tag != aura_tag)
    changed = force_flag or (upstream_lock != published_lock) or (aura_tag != published_aura_tag)

    print(
        f"[check] latest_aura={aura_tag} published_aura={published_aura_tag or 'none'} "
        f"aura_changed={aura_changed}"
    )
    print(f"[check] upstream_lock={upstream_lock} published_lock={published_lock or 'none'} changed={changed}")

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"changed={'true' if changed else 'false'}\n")
            fh.write(f"upstream_lock={upstream_lock}\n")
            fh.write(f"aura_tag={aura_tag}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
