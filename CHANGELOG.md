# Changelog

All notable changes in **AURA-SU (Pure-AURA Universal Root All-in-One)** are documented below.
Dynamic upstream root & AURA runtime version tables are generated automatically per GitHub Release by `scripts/generate_changelog.py`.

---

## [Unreleased / Initial Architecture]
- Initialized Pure-AURA `AURA-SU` repository (dual-licensed **MIT OR Apache-2.0**, zero AnyKernel3, zero GPLv3).
- Added Zero-Bloat Python 3 stdlib-only pipeline (`build.py`, `scripts/check_updates.py`, `scripts/fetch_assets.py`, `scripts/generate_changelog.py`) consuming `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA`'s `REGISTRY/sources.json` and release artifacts (`aura-arm64`, `AURA-Universal-Installer-arm64.zip`, `SHA256SUMS.txt`).
- Added dual-mode Pure-AURA bootstrap (`zip-template/META-INF/com/google/android/update-binary` & `zip-template/customize.sh`) supporting Custom Recovery (`BOOTMODE=0`) and Booted Android (`BOOTMODE=1`) with SHA-256 verification, `/tmp/aura-su-<pid>` / `/data/adb/aura/work/aura-su-<pid>` staging (never `/dev/tmp`), strict `EXIT` cleanup, and zero stub leftovers.
- Added automated daily CI/Release workflow (`.github/workflows/release.yml`) and audit suite (`tests/test_suite.py`).
