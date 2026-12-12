# VBMeta-Spoofer

Minimal, headless Magisk / KernelSU / APatch module that sets `ro.boot.vbmeta.digest` from your device's real TEE Key Attestation using a native C++ `libbinder_ndk` binary.

## Design Goals
- **No companion APK / no `ForegroundService`**: Eliminates Android 14–16 FGS crashes, launcher-wait loops, screen-unlock delays, and OEM background killers.
- **Zero overlap**: Sets **only** `ro.boot.vbmeta.digest` (and `ro.boot.vbmeta.hash_alg` if empty) using `resetprop -n`. Does **not** touch `keybox.xml`, `target.txt`, `config.json`, `injector.toml`, `device_state`, or `verifiedbootstate`.
- **Clean Keystore2 lifecycle**: Connects directly to `android.system.keystore2.IKeystoreService/default`, generates an ephemeral attested EC P-256 key, extracts `RootOfTrust.verifiedBootHash` (OID `1.3.6.1.4.1.11129.2.1.17` → `teeEnforced` → `[704]` → `[3]`), and immediately deletes the key via RAII.
- **Strict validation**: Rejects missing, malformed, or all-zero digests so an existing property is never clobbered.
- **Optional fallback**: If your hardware TEE is broken, place a 64- or 128-character hex hash in `/data/adb/boot_hash`.

## Requirements
- Android 12+ (API 31+) with Keystore2 (`arm64-v8a`)
- Magisk, KernelSU, or APatch

## Building
Push to GitHub and GitHub Actions (`.github/workflows/build.yml`) will automatically run the DER parser unit tests, compile `vbmeta_spoofer` with the Android NDK, and upload the flashable `VBMeta-Spoofer-v1.0.0.zip` artifact.

### Local Build
```bash
# Run host DER parser unit tests
cmake -S . -B build-host -DBUILD_HOST_TESTS=ON
cmake --build build-host --target test_der_parser
./build-host/test_der_parser

# Cross-compile for Android arm64-v8a
cmake -S . -B build-arm64 \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a \
  -DANDROID_PLATFORM=android-31 \
  -DAIDL_EXECUTABLE="$ANDROID_HOME/build-tools/35.0.0/aidl"
cmake --build build-arm64 -j
```
