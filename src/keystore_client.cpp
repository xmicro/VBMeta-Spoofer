#include "keystore_client.hpp"

#include <android/binder_auto_utils.h>
#include <android/binder_ibinder.h>
#include <android/binder_status.h>

#include <aidl/android/hardware/security/keymint/Algorithm.h>
#include <aidl/android/hardware/security/keymint/Digest.h>
#include <aidl/android/hardware/security/keymint/EcCurve.h>
#include <aidl/android/hardware/security/keymint/KeyParameter.h>
#include <aidl/android/hardware/security/keymint/KeyParameterValue.h>
#include <aidl/android/hardware/security/keymint/KeyPurpose.h>
#include <aidl/android/hardware/security/keymint/SecurityLevel.h>
#include <aidl/android/hardware/security/keymint/Tag.h>
#include <aidl/android/system/keystore2/Domain.h>
#include <aidl/android/system/keystore2/IKeystoreSecurityLevel.h>
#include <aidl/android/system/keystore2/IKeystoreService.h>
#include <aidl/android/system/keystore2/KeyDescriptor.h>
#include <aidl/android/system/keystore2/KeyMetadata.h>

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <sstream>
#include <thread>

namespace vbmeta {
namespace {

namespace km = ::aidl::android::hardware::security::keymint;
namespace ks2 = ::aidl::android::system::keystore2;

constexpr const char* kKeystore2ServiceName =
    "android.system.keystore2.IKeystoreService/default";

using CheckServiceFn = AIBinder* (*)(const char* instance);

// AServiceManager_checkService is exported by /system/lib64/libbinder_ndk.so on
// Android 12+ devices, but is omitted from the public NDK sysroot header/stub.
// Resolve it at runtime from the already-loaded libbinder_ndk.so.
CheckServiceFn resolve_check_service(std::string* error_out) {
    void* handle = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_NOLOAD);
    if (!handle) {
        handle = dlopen("libbinder_ndk.so", RTLD_NOW);
    }
    if (!handle) {
        if (error_out) {
            const char* dlerr = dlerror();
            *error_out = std::string("dlopen(libbinder_ndk.so) failed: ") +
                         (dlerr ? dlerr : "unknown error");
        }
        return nullptr;
    }

    auto* fn = reinterpret_cast<CheckServiceFn>(dlsym(handle, "AServiceManager_checkService"));
    if (!fn) {
        if (error_out) {
            const char* dlerr = dlerror();
            *error_out = std::string("dlsym(AServiceManager_checkService) failed: ") +
                         (dlerr ? dlerr : "unknown error");
        }
        return nullptr;
    }
    return fn;
}

std::vector<uint8_t> generate_challenge() {
    std::vector<uint8_t> buf(32);
    ssize_t n = getrandom(buf.data(), buf.size(), 0);
    if (n == static_cast<ssize_t>(buf.size())) {
        return buf;
    }
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t total = 0;
        while (total < buf.size()) {
            ssize_t r = read(fd, buf.data() + total, buf.size() - total);
            if (r <= 0) break;
            total += static_cast<size_t>(r);
        }
        close(fd);
        if (total == buf.size()) {
            return buf;
        }
    }
    // Deterministic fallback only if entropy sources are unavailable
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    for (size_t i = 0; i < buf.size(); ++i) {
        buf[i] = static_cast<uint8_t>((now >> ((i % 8) * 8)) ^ (i * 0x5a));
    }
    return buf;
}

std::vector<km::KeyParameter> build_attestation_params(const std::vector<uint8_t>& challenge) {
    std::vector<km::KeyParameter> params;
    params.reserve(6);

    auto add = [&](km::Tag tag, km::KeyParameterValue val) {
        km::KeyParameter p;
        p.tag = tag;
        p.value = std::move(val);
        params.push_back(std::move(p));
    };

    add(km::Tag::ALGORITHM,
        km::KeyParameterValue::make<km::KeyParameterValue::algorithm>(km::Algorithm::EC));
    add(km::Tag::EC_CURVE,
        km::KeyParameterValue::make<km::KeyParameterValue::ecCurve>(km::EcCurve::P_256));
    add(km::Tag::PURPOSE,
        km::KeyParameterValue::make<km::KeyParameterValue::keyPurpose>(km::KeyPurpose::SIGN));
    add(km::Tag::DIGEST,
        km::KeyParameterValue::make<km::KeyParameterValue::digest>(km::Digest::SHA_2_256));
    add(km::Tag::NO_AUTH_REQUIRED,
        km::KeyParameterValue::make<km::KeyParameterValue::boolValue>(true));
    add(km::Tag::ATTESTATION_CHALLENGE,
        km::KeyParameterValue::make<km::KeyParameterValue::blob>(challenge));

    return params;
}

struct EphemeralKeyGuard {
    std::shared_ptr<ks2::IKeystoreService> service;
    ks2::KeyDescriptor key_by_id;
    ks2::KeyDescriptor key_by_alias;
    bool has_key_id = false;

    ~EphemeralKeyGuard() {
        if (!service) return;
        if (has_key_id) {
            auto st = service->deleteKey(key_by_id);
            if (st.isOk()) return;
        }
        (void)service->deleteKey(key_by_alias);
    }
};

std::string format_status(const ndk::ScopedAStatus& status) {
    std::ostringstream oss;
    oss << "exception=" << status.getExceptionCode();
    if (status.getExceptionCode() == EX_SERVICE_SPECIFIC) {
        oss << " service_specific=" << status.getServiceSpecificError();
    }
    if (status.getMessage() && status.getMessage()[0] != '\0') {
        oss << " msg=" << status.getMessage();
    }
    return oss.str();
}

}  // namespace

std::optional<AttestationCertResult> fetch_tee_attestation_certificate(std::string* error_out) {
    auto check_service = resolve_check_service(error_out);
    if (!check_service) {
        return std::nullopt;
    }

    ndk::SpAIBinder binder;
    for (int attempt = 0; attempt < 30; ++attempt) {
        binder.set(check_service(kKeystore2ServiceName));
        if (binder.get() != nullptr) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }

    if (binder.get() == nullptr) {
        if (error_out) {
            *error_out = "keystore2 service not available (android.system.keystore2.IKeystoreService/default)";
        }
        return std::nullopt;
    }

    auto service = ks2::IKeystoreService::fromBinder(binder);
    if (!service) {
        if (error_out) {
            *error_out = "failed to bind IKeystoreService interface";
        }
        return std::nullopt;
    }

    struct LevelCandidate {
        km::SecurityLevel level;
        const char* name;
    };
    const std::array<LevelCandidate, 2> candidates = {{
        {km::SecurityLevel::TRUSTED_ENVIRONMENT, "TRUSTED_ENVIRONMENT"},
        {km::SecurityLevel::STRONGBOX, "STRONGBOX"},
    }};

    std::ostringstream errors;
    for (const auto& cand : candidates) {
        std::shared_ptr<ks2::IKeystoreSecurityLevel> sec_level;
        auto st = service->getSecurityLevel(cand.level, &sec_level);
        if (!st.isOk() || !sec_level) {
            errors << cand.name << " getSecurityLevel failed (" << format_status(st) << "); ";
            continue;
        }

        ks2::KeyDescriptor desc;
        desc.domain = ks2::Domain::APP;
        desc.nspace = -1;
        desc.alias = "vbmeta_spoofer_ephemeral_" + std::to_string(getpid());

        EphemeralKeyGuard guard{service, {}, desc, false};

        const auto challenge = generate_challenge();
        const auto params = build_attestation_params(challenge);
        ks2::KeyMetadata metadata;

        st = sec_level->generateKey(desc, std::nullopt, params, 0, {}, &metadata);
        if (!st.isOk()) {
            errors << cand.name << " generateKey failed (" << format_status(st) << "); ";
            continue;
        }

        guard.key_by_id = metadata.key;
        guard.has_key_id = true;

        if (!metadata.certificate.has_value() || metadata.certificate->empty()) {
            errors << cand.name << " returned empty attestation certificate; ";
            continue;
        }

        AttestationCertResult out;
        out.leaf_certificate_der = std::move(*metadata.certificate);
        out.security_level = cand.name;
        return out;
    }

    if (error_out) {
        *error_out = errors.str();
    }
    return std::nullopt;
}

}  // namespace vbmeta
