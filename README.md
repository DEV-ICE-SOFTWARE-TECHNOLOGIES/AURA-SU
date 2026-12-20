# AURA-SU — Pure-AURA Universal Root AIO

> **100% Pure-AURA Universal Root All-in-One Flashable ZIP** for **Magisk & Forks**, **KernelSU & Forks (GKI 2.0 LKM)**, and **APatch (KernelPatch)** — powered directly by **[DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA)**.
>
> **Strict Dual-License: MIT OR Apache-2.0** (`LICENSE-MIT` + `LICENSE-APACHE`) · **Zero AnyKernel3** · **Zero GPLv3** · **Zero Binaries Committed to Git**

---

## Architecture Highlights

- **100% Pure-AURA (Variant 1B):** Every partition lookup, KMI parse, boot-image patch, and touch UI session runs natively through `aura-arm64` (`aura run`, `aura root boot-inspect`, `aura root boot-patch`). No `anykernel.sh`, no `ak3-core.sh`, no global `BLOCK=auto`.
- **Zero-Bloat Auto-Release CI:** No APKs, `.ko` modules, `magiskboot`, `kptools`, or `aura-arm64` binaries are stored in Git. GitHub Actions tracks `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA` (`releases/latest` + `registry/sources.json`), automatically rebuilds on **both** upstream AURA releases (`repository_dispatch: aura-release` + 6-hourly cron) and upstream root updates, packages `AURA-SU.zip` directly via `DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA@main` (`action.yml`, single canonical `system/bin/aura` runtime), verifies SHA-256 / ZIP / `EM_AARCH64` ELF headers, extracts `tools/magiskboot` from the official `Magisk.apk`, and publishes `AURA-SU.zip` + `SHA256SUMS.txt` + `manifest.json`.
- **Dual-Mode Pure-AURA Bootstrap (`update-binary` & `customize.sh`):**
  - **Custom Recovery (`BOOTMODE=0`):** Unpacks into `/tmp/aura-su-<pid>` (strictly outside `/dev/tmp`), verifies `aura-arm64` SHA-256 against `aura-su.manifest.json`, stages verified payloads into `/data/adb/aura/su/payloads/`, and launches AURA's DRM/KMS Touch GUI (`aura run --theme g100 --backend recovery`).
  - **Booted Android (`BOOTMODE=1`):** Stages strictly under `/data/adb/aura/work/aura-su-<pid>` (or `/data/local/tmp/aura-su-<pid>`), launches AURA's `SurfaceControl` Touch GUI, and cleans up all temporary/stub directories (`EXIT` trap) so zero empty stub modules remain.
  - **Headless / Preset Mode:** Set `AURA_SU_METHOD` (`magisk`, `kitsune`, `magisk_alpha`, `ksu`, `ksu_next`, `sukisu`, `apatch`), optional `AURA_SU_VARIANT`, `AURA_SU_SLOT` (`active` | `inactive` | `_a` | `_b`), and `AURA_SU_SUPERKEY` to run `aura root boot-inspect` + `aura root boot-patch` directly.
- **Strict Per-Method Partition Dispatch (`aura-root::boot_patch`):**
  - **Magisk & Forks:** `init_boot<slot>` (fallback `boot<slot>`), `stub.apk` suppression, embeds `/data/adb/modules/aura/`.
  - **KernelSU & Forks (LKM):** Parses authoritative KMI (`androidNN-X.Y`) from `boot<slot>` kernel binary and requires verified `EM_AARCH64` `<kmi>_kernelsu.ko` before any write.
  - **APatch (`KernelPatch`):** Hard `boot<slot>`-ONLY enforcement (`ApatchBootOnlyViolation` on `init_boot`), `ZeroizingSecret` SuperKey protection (`0600`), direct `kptools` validation.

---

## Local Build & Verification (Python 3.10+ Stdlib Only)

```bash
# Offline dry-run build & full audit suite (no network required)
python3 build.py --skip-fetch --out dist/AURA-SU-dryrun.zip
python3 tests/test_suite.py --zip dist/AURA-SU-dryrun.zip

# Live build fetching latest AURA + all 7 upstream root methods
python3 build.py --out dist/AURA-SU.zip
python3 tests/test_suite.py --zip dist/AURA-SU.zip
```

---

## Upstream Credits & License

- **Runtime & Root Engine:** [DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA](https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA) (MIT OR Apache-2.0)
- **Root Methods Tracked via `registry/sources.json`:**
  - `topjohnwu/Magisk` · `Jordan231111/KitsuneMagisk` (`AndnixSH/KitsuneMagisk`)
  - `tiann/KernelSU` · `KernelSU-Next/KernelSU-Next` · `SukiSU-Ultra/SukiSU-Ultra` (`ShirkNeko/SukiSU-Ultra`)
  - `bmax121/KernelPatch` · `bmax121/APatch`

Dual-licensed under either **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)).
