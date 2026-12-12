#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace vbmeta {

struct AttestationHashResult {
    std::vector<uint8_t> hash_bytes;
    std::string hex;          // Lowercase hex (64 or 128 chars)
    std::string hash_alg;     // "sha256" or "sha512"
};

// Extracts RootOfTrust.verifiedBootHash from a DER-encoded X.509 leaf
// certificate containing Android Key Attestation extension
// (OID 1.3.6.1.4.1.11129.2.1.17) inside teeEnforced -> [704] RootOfTrust -> [3].
//
// Rejects malformed DER, missing extension, non-32/64-byte hashes, and
// all-zero hashes. On failure, populates `error_out` (if non-null) and returns
// std::nullopt.
std::optional<AttestationHashResult> extract_verified_boot_hash(
    std::span<const uint8_t> cert_der,
    std::string* error_out = nullptr);

// Converts bytes to lowercase hexadecimal string.
std::string to_lower_hex(std::span<const uint8_t> bytes);

// Returns true if all bytes in `bytes` are 0x00.
bool is_all_zeros(std::span<const uint8_t> bytes);

}  // namespace vbmeta
