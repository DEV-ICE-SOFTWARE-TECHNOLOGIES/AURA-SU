#!/system/bin/sh
# AURA-SU — Bootmode Flasher Entry (Magisk / KernelSU / APatch Manager)
# Delegates cleanly to the unified Pure-AURA bootstrap with zero stub leftovers.

SKIPUNZIP=1

if [ -n "$ZIPFILE" ] && [ -f "$ZIPFILE" ]; then
  BOOTSTRAP_TMP="/data/local/tmp/aura-su-boot-$$"
  if [ -d /data/adb ] && [ -w /data/adb ]; then
    BOOTSTRAP_TMP="/data/adb/aura/work/aura-su-boot-$$"
  fi
  cleanup_boot() {
    rm -rf "$BOOTSTRAP_TMP" 2>/dev/null || true
    [ -n "${MODPATH:-}" ] && rm -rf "$MODPATH" 2>/dev/null || true
    rm -rf /data/adb/modules/aura_su /data/adb/modules_update/aura_su 2>/dev/null || true
  }
  trap cleanup_boot EXIT HUP INT TERM

  mkdir -p "$BOOTSTRAP_TMP" || abort "Failed to prepare bootstrap temp dir"
  unzip -o "$ZIPFILE" "META-INF/com/google/android/update-binary" -d "$BOOTSTRAP_TMP" >/dev/null 2>&1 \
    || abort "Failed to extract AURA-SU bootstrap"
  chmod 0755 "$BOOTSTRAP_TMP/META-INF/com/google/android/update-binary"
  BOOTMODE=true OUTFD="${OUTFD:-1}" ZIPFILE="$ZIPFILE" \
    sh "$BOOTSTRAP_TMP/META-INF/com/google/android/update-binary" "${OUTFD:-1}" "$ZIPFILE"
  exit $?
fi

abort "ZIPFILE is not set for AURA-SU customize.sh"
