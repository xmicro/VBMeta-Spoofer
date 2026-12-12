#!/system/bin/sh
# Manual trigger from KernelSU / APatch / Magisk Manager action button.

MODDIR="${0%/*}"
echo "- Running VBMeta Spoofer..."
sh "$MODDIR/service.sh"
rc=$?
echo "- Current ro.boot.vbmeta.digest: $(getprop ro.boot.vbmeta.digest)"
exit "$rc"
