#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace vbmeta {

struct AttestationCertResult {
    std::vector<uint8_t> leaf_certificate_der;
    std::string security_level;  // "TRUSTED_ENVIRONMENT" or "STRONGBOX"
};

// Connects to android.system.keystore2.IKeystoreService/default over
// libbinder_ndk, generates an ephemeral attested EC P-256 key, immediately
// deletes it via RAII cleanup, and returns the leaf X.509 certificate DER.
std::optional<AttestationCertResult> fetch_tee_attestation_certificate(
    std::string* error_out = nullptr);

}  // namespace vbmeta
