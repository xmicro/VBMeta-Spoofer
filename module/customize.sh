#!/system/bin/sh

if [ "$API" -lt 31 ]; then
    abort "! Android 12 (API 31) or newer is required for Keystore2."
fi

ABI="$(getprop ro.product.cpu.abi)"
BIN_SRC="$MODPATH/bin/$ABI/vbmeta_spoofer"
if [ ! -f "$BIN_SRC" ]; then
    abort "! Unsupported ABI: $ABI (expected bin/$ABI/vbmeta_spoofer)"
fi

ui_print "- Installing VBMeta Spoofer ($ABI)"
mkdir -p "$MODPATH/bin"
mv "$BIN_SRC" "$MODPATH/vbmeta_spoofer"
rm -rf "$MODPATH/bin"
chmod 0755 "$MODPATH/vbmeta_spoofer" "$MODPATH/service.sh" "$MODPATH/action.sh"

ui_print "- Done! Reboot to apply ro.boot.vbmeta.digest automatically."
