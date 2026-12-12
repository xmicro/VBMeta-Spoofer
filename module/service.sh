#!/system/bin/sh
# VBMeta Spoofer: native Keystore2 -> resetprop -n ro.boot.vbmeta.digest
# Zero overlap with keybox.xml, TrickyStore target.txt, BRENE, or SuSFS.

MODDIR="${0%/*}"
BIN="$MODDIR/vbmeta_spoofer"
PROP_FILE="$MODDIR/module.prop"
LOG_FILE="$MODDIR/service.log"
FALLBACK_HASH_FILE="/data/adb/boot_hash"
BASE_DESC="Sets ro.boot.vbmeta.digest from native Keystore2 TEE attestation."

log_msg() {
    local line="vbmeta_spoofer: $1"
    echo "$line" >> /dev/kmsg 2>/dev/null
    echo "$(date '+%Y-%m-%d %H:%M:%S') $line" >> "$LOG_FILE"
}

update_status() {
    local status_text="$1"
    if [ -f "$PROP_FILE" ]; then
        if grep -q '^description=' "$PROP_FILE"; then
            sed -i "s|^description=.*|description=${BASE_DESC} Status: ${status_text}|" "$PROP_FILE"
        else
            echo "description=${BASE_DESC} Status: ${status_text}" >> "$PROP_FILE"
        fi
    fi
    log_msg "$status_text"
}

find_resetprop() {
    for candidate in \
        /data/adb/ksu/bin/resetprop \
        /data/adb/ap/bin/resetprop \
        /data/adb/magisk/resetprop \
        "$(command -v resetprop 2>/dev/null)"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

is_valid_digest() {
    local h="$1"
    case "$h" in
        ''|*[!0-9a-f]*) return 1 ;;
    esac
    case "${#h}" in
        64|128) ;;
        *) return 1 ;;
    esac
    # Reject all-zero hashes
    if [ -z "$(printf '%s' "$h" | tr -d '0')" ]; then
        return 1
    fi
    return 0
}

apply_digest() {
    local resetprop_bin="$1"
    local digest="$2"
    local alg="$3"
    local src="$4"

    "$resetprop_bin" -n ro.boot.vbmeta.digest "$digest" || return 1

    # Only populate hash_alg if currently empty; never clobber existing props.
    if [ -z "$(getprop ro.boot.vbmeta.hash_alg 2>/dev/null)" ]; then
        "$resetprop_bin" -n ro.boot.vbmeta.hash_alg "$alg"
    fi

    update_status "Active (${src}, ${alg}) ✅"
    return 0
}

: > "$LOG_FILE"
update_status "Waiting for boot_completed and keystore2..."

RESETPROP="$(find_resetprop)"
if [ -z "$RESETPROP" ]; then
    update_status "Failed: resetprop not found ❌"
    exit 1
fi

if [ ! -x "$BIN" ]; then
    update_status "Failed: vbmeta_spoofer binary missing ❌"
    exit 1
fi

# Wait for sys.boot_completed=1 so system_server and rkpdapp (Remote Key
# Provisioning) are up on RKP-only Android 14-16 devices. No screen unlock
# or launcher wait is needed.
wait_sec=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$wait_sec" -lt 120 ]; do
    sleep 1
    wait_sec=$((wait_sec + 1))
done

# Wait for keystore2 binder service.
wait_sec=0
while [ "$wait_sec" -lt 60 ]; do
    if service check android.system.keystore2.IKeystoreService/default 2>/dev/null | grep -vq "not found"; then
        break
    fi
    sleep 1
    wait_sec=$((wait_sec + 1))
done

# Query hardware TEE via native libbinder_ndk client (up to 30 attempts x 2s = 60s
# to tolerate transient RKPD startup delays after boot_completed).
digest=""
hash_alg=""
attempt=1
while [ "$attempt" -le 30 ]; do
    out="$("$BIN" --kv 2>>"$LOG_FILE")"
    if [ $? -eq 0 ] && [ -n "$out" ]; then
        digest="$(printf '%s\n' "$out" | sed -n 's/^digest=//p' | head -n 1 | tr 'A-F' 'a-f')"
        hash_alg="$(printf '%s\n' "$out" | sed -n 's/^hash_alg=//p' | head -n 1)"
        if is_valid_digest "$digest"; then
            [ -z "$hash_alg" ] && { [ "${#digest}" -eq 128 ] && hash_alg="sha512" || hash_alg="sha256"; }
            if apply_digest "$RESETPROP" "$digest" "$hash_alg" "TEE"; then
                exit 0
            fi
        fi
    fi
    log_msg "TEE attempt ${attempt}/30 failed, retrying..."
    attempt=$((attempt + 1))
    sleep 2
done

# Optional manual fallback for broken-TEE devices (/data/adb/boot_hash).
if [ -f "$FALLBACK_HASH_FILE" ]; then
    fb="$(grep -v '^[[:space:]]*#' "$FALLBACK_HASH_FILE" | tr -d '[:space:]' | tr 'A-F' 'a-f')"
    if is_valid_digest "$fb"; then
        [ "${#fb}" -eq 128 ] && fb_alg="sha512" || fb_alg="sha256"
        if apply_digest "$RESETPROP" "$fb" "$fb_alg" "fallback file"; then
            exit 0
        fi
    fi
fi

update_status "Failed: TEE attestation unavailable ❌"
exit 1
