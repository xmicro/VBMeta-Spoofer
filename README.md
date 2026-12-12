# VBMeta-Spoofer

Minimal, headless Magisk / KernelSU / APatch module that sets `ro.boot.vbmeta.digest` from your device's real TEE Key Attestation using a native C++ `libbinder_ndk` binary.

Several modules have been removing verified boot hash spoofing (`ro.boot.vbmeta.digest`) recently (e.g., BRENE, susfs4ksu), and many of the existing projects addressing this were either poorly coded, relied on awkward implementations, did not apply automatically, or were simply way too large/unrelated in scope (TEESimulator, Duck Toolbox). For folks using gbl canoe exploit, keybox modules are unideal and can harm Attestation status on expiry. This is my attempt at a lightweight, automatic solution to secure Attestation without interfering with SuSFS modules or PIF.

Check verity with [Duck Detector](https://github.com/eltavine/Duck-Detector-Refactoring), [Key Attestation](https://github.com/VisionR1/KeyAttestation), or simply run: 
```
su -c 'echo "prop digest: $(getprop ro.boot.vbmeta.digest)"; echo "prop alg:    $(getprop ro.boot.vbmeta.hash_alg)"; echo "--- TEE ---"; /data/adb/modules/vbmeta_spoofer/vbmeta_spoofer --kv
```

Do not use with TEESimulator or any similar apps that already spoof verified boot hash (e.g., Tricky Store and OhMyKeymint).

## Design Goals
- **Headless native binary (no companion APK)**: Runs directly at boot over Binder—no app to install, no background service, and no screen unlock required.
- **Zero overlap**: Sets **only** `ro.boot.vbmeta.digest` (and `ro.boot.vbmeta.hash_alg` if empty) using `resetprop -n`. Never touches `keybox.xml`, other module configs, or other VBMeta/verified-boot properties (`device_state`, `verifiedbootstate`, etc.).
- **Clean Keystore2 lifecycle**: Connects directly to `android.system.keystore2.IKeystoreService/default`, generates an ephemeral attested EC P-256 key, extracts `RootOfTrust.verifiedBootHash` (OID `1.3.6.1.4.1.11129.2.1.17` → `teeEnforced` → `[704]` → `[3]`), and immediately deletes the key via RAII.
- **Strict validation**: Rejects missing, malformed, or all-zero digests so an existing property is never clobbered.
- - **Factory-provisioned & RKP support**: Probes Keystore2 immediately at early boot on factory-provisioned devices, and only waits for `sys.boot_completed=1` / `rkpdapp` on Remote Key Provisioning (RKP) devices.
- **Optional fallback**: If your hardware TEE is broken, place a 64- or 128-character hex hash in `/data/adb/boot_hash`.

## Requirements
- Android 12+ (API 31+) with Keystore2 (`arm64-v8a`)
- Magisk, KernelSU, or APatch

## Building
Push to GitHub and GitHub Actions (`.github/workflows/build.yml`) will automatically run the DER parser unit tests, compile `vbmeta_spoofer` with the Android NDK, and upload the flashable `VBMeta-Spoofer-v1.0.0.zip` artifact.

### Local Build
Ensure `ANDROID_HOME` (or `ANDROID_SDK_ROOT`) is set so CMake can locate `optional/libbinder_ndk_cpp` on NDK r28+.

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
  -DANDROID_STL=c++_static \
  -DAIDL_EXECUTABLE="$ANDROID_HOME/build-tools/35.0.0/aidl"
cmake --build build-arm64 -j
```
