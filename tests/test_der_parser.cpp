#include "der_parser.hpp"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> der_len(size_t len) {
    if (len < 128) {
        return {static_cast<uint8_t>(len)};
    }
    std::vector<uint8_t> bytes;
    size_t tmp = len;
    while (tmp > 0) {
        bytes.insert(bytes.begin(), static_cast<uint8_t>(tmp & 0xff));
        tmp >>= 8;
    }
    bytes.insert(bytes.begin(), static_cast<uint8_t>(0x80 | bytes.size()));
    return bytes;
}

std::vector<uint8_t> der_tlv(std::vector<uint8_t> tag_bytes, const std::vector<uint8_t>& val) {
    std::vector<uint8_t> out = std::move(tag_bytes);
    auto len = der_len(val.size());
    out.insert(out.end(), len.begin(), len.end());
    out.insert(out.end(), val.begin(), val.end());
    return out;
}

std::vector<uint8_t> der_seq(const std::vector<std::vector<uint8_t>>& items) {
    std::vector<uint8_t> body;
    for (const auto& item : items) {
        body.insert(body.end(), item.begin(), item.end());
    }
    return der_tlv({0x30}, body);
}

std::vector<uint8_t> der_int(uint8_t v) { return der_tlv({0x02}, {v}); }
std::vector<uint8_t> der_bool(bool v) { return der_tlv({0x01}, {static_cast<uint8_t>(v ? 0xff : 0x00)}); }
std::vector<uint8_t> der_enum(uint8_t v) { return der_tlv({0x0a}, {v}); }
std::vector<uint8_t> der_octet(const std::vector<uint8_t>& b) { return der_tlv({0x04}, b); }

// Builds a minimal structurally valid X.509 v3 certificate containing an Android
// Key Attestation extension with the given verifiedBootHash bytes.
std::vector<uint8_t> make_synthetic_attestation_cert(const std::vector<uint8_t>& vb_hash,
                                                     bool include_hash = true,
                                                     bool include_ext = true) {
    // RootOfTrust SEQUENCE
    std::vector<std::vector<uint8_t>> rot_fields = {
        der_octet(std::vector<uint8_t>(32, 0xaa)),  // verifiedBootKey
        der_bool(false),                             // deviceLocked
        der_enum(2),                                 // verifiedBootState = Unverified
    };
    if (include_hash) {
        rot_fields.push_back(der_octet(vb_hash));
    }
    auto rot_seq = der_seq(rot_fields);

    // Context-specific constructed tag [704] -> 0xbf 0x85 0x40
    // 704 = 0x2c0 = (5 << 7) | 0x40 -> 0x85, 0x40
    auto rot_tagged = der_tlv({0xbf, 0x85, 0x40}, rot_seq);
    auto other_tagged = der_tlv({0xbf, 0x85, 0x41}, der_int(14));  // [705] osVersion
    auto tee_enforced = der_seq({other_tagged, rot_tagged});
    auto sw_enforced = der_seq({});

    auto key_desc = der_seq({
        der_int(100),                     // attestationVersion (KeyMint 1.0)
        der_enum(1),                      // attestationSecurityLevel (TEE)
        der_int(100),                     // keymasterVersion
        der_enum(1),                      // keymasterSecurityLevel (TEE)
        der_octet({1, 2, 3, 4}),          // attestationChallenge
        der_octet({}),                    // uniqueId
        sw_enforced,
        tee_enforced,
    });

    // Extension SEQUENCE { OID 1.3.6.1.4.1.11129.2.1.17, extnValue OCTET STRING }
    auto attest_oid = der_tlv({0x06}, {0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11});
    auto attest_ext = der_seq({attest_oid, der_octet(key_desc)});

    // Dummy unrelated extension before it
    auto dummy_oid = der_tlv({0x06}, {0x55, 0x1d, 0x0f});  // keyUsage
    auto dummy_ext = der_seq({dummy_oid, der_bool(true), der_octet({0x03, 0x02, 0x07, 0x80})});

    std::vector<std::vector<uint8_t>> ext_list = {dummy_ext};
    if (include_ext) {
        ext_list.push_back(attest_ext);
    }

    auto extensions_explicit = der_tlv({0xa3}, der_seq(ext_list));

    auto tbs = der_seq({
        der_tlv({0xa0}, der_int(2)),  // [0] v3
        der_int(1),                   // serialNumber
        der_seq({}),                  // signature
        der_seq({}),                  // issuer
        der_seq({}),                  // validity
        der_seq({}),                  // subject
        der_seq({}),                  // subjectPublicKeyInfo
        extensions_explicit,          // [3] extensions
    });

    return der_seq({
        tbs,
        der_seq({}),                  // signatureAlgorithm
        der_tlv({0x03}, {0x00, 0x01}) // signatureValue BIT STRING
    });
}

}  // namespace

int main() {
    // 1. Valid 32-byte SHA-256 verifiedBootHash
    {
        std::vector<uint8_t> hash(32);
        for (size_t i = 0; i < 32; ++i) hash[i] = static_cast<uint8_t>(i + 1);
        auto cert = make_synthetic_attestation_cert(hash);
        std::string err;
        auto res = vbmeta::extract_verified_boot_hash(cert, &err);
        assert(res.has_value());
        assert(res->hash_alg == "sha256");
        assert(res->hex == "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    }

    // 2. Valid 64-byte SHA-512 verifiedBootHash
    {
        std::vector<uint8_t> hash(64, 0xab);
        auto cert = make_synthetic_attestation_cert(hash);
        std::string err;
        auto res = vbmeta::extract_verified_boot_hash(cert, &err);
        assert(res.has_value());
        assert(res->hash_alg == "sha512");
        assert(res->hex.size() == 128);
        assert(res->hex.substr(0, 4) == "abab");
    }

    // 3. Reject all-zero hash
    {
        std::vector<uint8_t> zeros(32, 0x00);
        auto cert = make_synthetic_attestation_cert(zeros);
        std::string err;
        auto res = vbmeta::extract_verified_boot_hash(cert, &err);
        assert(!res.has_value());
        assert(err.find("all zeros") != std::string::npos);
    }

    // 4. Reject missing verifiedBootHash (Keymaster 3 RootOfTrust)
    {
        auto cert = make_synthetic_attestation_cert({}, /*include_hash=*/false);
        std::string err;
        auto res = vbmeta::extract_verified_boot_hash(cert, &err);
        assert(!res.has_value());
    }

    // 5. Reject missing attestation extension
    {
        std::vector<uint8_t> hash(32, 0x11);
        auto cert = make_synthetic_attestation_cert(hash, /*include_hash=*/true, /*include_ext=*/false);
        std::string err;
        auto res = vbmeta::extract_verified_boot_hash(cert, &err);
        assert(!res.has_value());
    }

    // 6. Reject truncated/corrupt DER safely
    {
        std::vector<uint8_t> hash(32, 0x22);
        auto cert = make_synthetic_attestation_cert(hash);
        for (size_t cut = 0; cut < cert.size(); cut += 7) {
            std::span<const uint8_t> partial(cert.data(), cut);
            std::string err;
            auto res = vbmeta::extract_verified_boot_hash(partial, &err);
            assert(!res.has_value());
        }
    }

    std::cout << "All DER parser tests passed!\n";
    return 0;
}
