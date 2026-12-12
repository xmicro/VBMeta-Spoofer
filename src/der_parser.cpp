#include "der_parser.hpp"

#include <algorithm>
#include <array>
#include <cstring>

namespace vbmeta {
namespace {

enum class TagClass : uint8_t {
    Universal = 0,
    Application = 1,
    ContextSpecific = 2,
    Private = 3,
};

struct Tlv {
    TagClass tag_class = TagClass::Universal;
    bool constructed = false;
    uint32_t tag_number = 0;
    std::span<const uint8_t> value;
};

// DER-encoded OID 1.3.6.1.4.1.11129.2.1.17 (value bytes without tag/length)
constexpr std::array<uint8_t, 10> kAttestationOid = {
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11
};

constexpr uint32_t kUniversalBoolean = 1;
constexpr uint32_t kUniversalOctetString = 4;
constexpr uint32_t kUniversalOid = 6;
constexpr uint32_t kUniversalEnumerated = 10;
constexpr uint32_t kUniversalSequence = 16;
constexpr uint32_t kRootOfTrustTag = 704;

bool set_error(std::string* err, const char* msg) {
    if (err != nullptr) {
        *err = msg;
    }
    return false;
}

bool parse_tlv(std::span<const uint8_t>& input, Tlv& out, std::string* err) {
    if (input.empty()) {
        return set_error(err, "unexpected end of DER input");
    }

    const uint8_t first = input[0];
    out.tag_class = static_cast<TagClass>((first >> 6) & 0x03);
    out.constructed = (first & 0x20) != 0;
    uint32_t tag = first & 0x1f;
    size_t offset = 1;

    if (tag == 0x1f) {
        tag = 0;
        size_t tag_bytes = 0;
        while (true) {
            if (offset >= input.size()) {
                return set_error(err, "truncated high-tag-number DER tag");
            }
            const uint8_t b = input[offset++];
            if (tag_bytes == 0 && b == 0x80) {
                return set_error(err, "non-canonical DER high-tag-number encoding");
            }
            if (++tag_bytes > 5) {
                return set_error(err, "DER tag number overflow");
            }
            tag = (tag << 7) | static_cast<uint32_t>(b & 0x7f);
            if ((b & 0x80) == 0) {
                break;
            }
        }
    }
    out.tag_number = tag;

    if (offset >= input.size()) {
        return set_error(err, "missing DER length byte");
    }

    const uint8_t len_byte = input[offset++];
    size_t length = 0;
    if ((len_byte & 0x80) == 0) {
        length = len_byte;
    } else {
        const size_t num_octets = len_byte & 0x7f;
        if (num_octets == 0) {
            return set_error(err, "indefinite DER length not supported");
        }
        if (num_octets > sizeof(size_t) || offset + num_octets > input.size()) {
            return set_error(err, "invalid or truncated DER length");
        }
        for (size_t i = 0; i < num_octets; ++i) {
            length = (length << 8) | input[offset++];
        }
    }

    if (length > input.size() - offset) {
        return set_error(err, "DER value exceeds remaining buffer");
    }

    out.value = input.subspan(offset, length);
    input = input.subspan(offset + length);
    return true;
}

bool is_sequence(const Tlv& tlv) {
    return tlv.tag_class == TagClass::Universal &&
           tlv.constructed &&
           tlv.tag_number == kUniversalSequence;
}

bool is_octet_string(const Tlv& tlv) {
    return tlv.tag_class == TagClass::Universal &&
           !tlv.constructed &&
           tlv.tag_number == kUniversalOctetString;
}

bool is_oid(const Tlv& tlv) {
    return tlv.tag_class == TagClass::Universal &&
           !tlv.constructed &&
           tlv.tag_number == kUniversalOid;
}

bool find_attestation_extension(std::span<const uint8_t> cert_der,
                                std::span<const uint8_t>& ext_value_out,
                                std::string* err) {
    std::span<const uint8_t> cursor = cert_der;
    Tlv cert_seq;
    if (!parse_tlv(cursor, cert_seq, err) || !is_sequence(cert_seq)) {
        return set_error(err, "certificate root is not a DER SEQUENCE");
    }

    std::span<const uint8_t> cert_body = cert_seq.value;
    Tlv tbs_seq;
    if (!parse_tlv(cert_body, tbs_seq, err) || !is_sequence(tbs_seq)) {
        return set_error(err, "TBSCertificate is not a DER SEQUENCE");
    }

    // Walk TBSCertificate fields to locate context-specific [3] extensions.
    std::span<const uint8_t> tbs = tbs_seq.value;
    Tlv field;
    if (!parse_tlv(tbs, field, err)) {
        return false;
    }

    // Optional [0] EXPLICIT version (present in X.509 v3)
    if (field.tag_class == TagClass::ContextSpecific &&
        field.constructed &&
        field.tag_number == 0) {
        // Consume serialNumber next
        if (!parse_tlv(tbs, field, err)) {
            return false;
        }
    }

    // We have already consumed serialNumber; skip the remaining 5 mandatory fields:
    // signature, issuer, validity, subject, subjectPublicKeyInfo
    for (int i = 0; i < 5; ++i) {
        if (!parse_tlv(tbs, field, err)) {
            return false;
        }
    }

    // Remaining fields in TBSCertificate are optional: [1] issuerUniqueID,
    // [2] subjectUniqueID, [3] extensions.
    std::span<const uint8_t> extensions_seq_bytes;
    bool found_extensions = false;
    while (!tbs.empty()) {
        if (!parse_tlv(tbs, field, err)) {
            return false;
        }
        if (field.tag_class == TagClass::ContextSpecific &&
            field.constructed &&
            field.tag_number == 3) {
            std::span<const uint8_t> inner = field.value;
            Tlv ext_list;
            if (!parse_tlv(inner, ext_list, err) || !is_sequence(ext_list)) {
                return set_error(err, "X.509 extensions wrapper is not a SEQUENCE");
            }
            extensions_seq_bytes = ext_list.value;
            found_extensions = true;
            break;
        }
    }

    if (!found_extensions) {
        return set_error(err, "certificate has no X.509 extensions");
    }

    // Iterate SEQUENCE OF Extension { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }
    std::span<const uint8_t> exts = extensions_seq_bytes;
    while (!exts.empty()) {
        Tlv ext;
        if (!parse_tlv(exts, ext, err) || !is_sequence(ext)) {
            return set_error(err, "malformed X.509 Extension entry");
        }
        std::span<const uint8_t> ext_body = ext.value;
        Tlv oid_tlv;
        if (!parse_tlv(ext_body, oid_tlv, err) || !is_oid(oid_tlv)) {
            return set_error(err, "extension missing OID");
        }
        if (oid_tlv.value.size() == kAttestationOid.size() &&
            std::memcmp(oid_tlv.value.data(), kAttestationOid.data(), kAttestationOid.size()) == 0) {
            Tlv next;
            if (!parse_tlv(ext_body, next, err)) {
                return false;
            }
            // Optional critical BOOLEAN
            if (next.tag_class == TagClass::Universal &&
                !next.constructed &&
                next.tag_number == kUniversalBoolean) {
                if (!parse_tlv(ext_body, next, err)) {
                    return false;
                }
            }
            if (!is_octet_string(next)) {
                return set_error(err, "attestation extnValue is not an OCTET STRING");
            }
            ext_value_out = next.value;
            return true;
        }
    }

    return set_error(err, "Android Key Attestation extension (1.3.6.1.4.1.11129.2.1.17) not found");
}

bool parse_root_of_trust_hash(std::span<const uint8_t> ext_value,
                              std::vector<uint8_t>& hash_out,
                              std::string* err) {
    // KeyDescription ::= SEQUENCE {
    //   [0] attestationVersion         INTEGER,
    //   [1] attestationSecurityLevel   SecurityLevel,
    //   [2] keymasterVersion           INTEGER,
    //   [3] keymasterSecurityLevel     SecurityLevel,
    //   [4] attestationChallenge       OCTET STRING,
    //   [5] uniqueId                   OCTET STRING,
    //   [6] softwareEnforced           AuthorizationList,
    //   [7] teeEnforced                AuthorizationList,
    // }
    std::span<const uint8_t> cursor = ext_value;
    Tlv key_desc;
    if (!parse_tlv(cursor, key_desc, err) || !is_sequence(key_desc)) {
        return set_error(err, "KeyDescription is not a DER SEQUENCE");
    }

    std::span<const uint8_t> kd = key_desc.value;
    Tlv field;
    for (int i = 0; i < 7; ++i) {
        if (!parse_tlv(kd, field, err)) {
            return false;
        }
    }
    Tlv tee_enforced;
    if (!parse_tlv(kd, tee_enforced, err) || !is_sequence(tee_enforced)) {
        return set_error(err, "teeEnforced AuthorizationList missing or not a SEQUENCE");
    }

    // Search teeEnforced for [704] EXPLICIT RootOfTrust
    std::span<const uint8_t> auth_list = tee_enforced.value;
    while (!auth_list.empty()) {
        Tlv entry;
        if (!parse_tlv(auth_list, entry, err)) {
            return false;
        }
        if (entry.tag_class == TagClass::ContextSpecific &&
            entry.constructed &&
            entry.tag_number == kRootOfTrustTag) {
            std::span<const uint8_t> rot_wrap = entry.value;
            Tlv rot_seq;
            if (!parse_tlv(rot_wrap, rot_seq, err) || !is_sequence(rot_seq)) {
                return set_error(err, "RootOfTrust is not a DER SEQUENCE");
            }

            // RootOfTrust ::= SEQUENCE {
            //   [0] verifiedBootKey   OCTET STRING,
            //   [1] deviceLocked      BOOLEAN,
            //   [2] verifiedBootState VerifiedBootState (ENUMERATED),
            //   [3] verifiedBootHash  OCTET STRING (Keymaster 4+ / KeyMint)
            // }
            std::span<const uint8_t> rot = rot_seq.value;
            Tlv vb_key, locked, vb_state, vb_hash;
            if (!parse_tlv(rot, vb_key, err) || !is_octet_string(vb_key)) {
                return set_error(err, "RootOfTrust.verifiedBootKey invalid");
            }
            if (!parse_tlv(rot, locked, err) ||
                locked.tag_class != TagClass::Universal ||
                locked.tag_number != kUniversalBoolean) {
                return set_error(err, "RootOfTrust.deviceLocked invalid");
            }
            if (!parse_tlv(rot, vb_state, err) ||
                vb_state.tag_class != TagClass::Universal ||
                vb_state.tag_number != kUniversalEnumerated) {
                return set_error(err, "RootOfTrust.verifiedBootState invalid");
            }
            if (rot.empty()) {
                return set_error(err, "RootOfTrust does not include verifiedBootHash (Keymaster < 4?)");
            }
            if (!parse_tlv(rot, vb_hash, err) || !is_octet_string(vb_hash)) {
                return set_error(err, "RootOfTrust.verifiedBootHash is not an OCTET STRING");
            }
            hash_out.assign(vb_hash.value.begin(), vb_hash.value.end());
            return true;
        }
    }

    return set_error(err, "RootOfTrust [704] not present in teeEnforced");
}

}  // namespace

std::string to_lower_hex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0f]);
        out.push_back(kHex[b & 0x0f]);
    }
    return out;
}

bool is_all_zeros(std::span<const uint8_t> bytes) {
    return std::all_of(bytes.begin(), bytes.end(), [](uint8_t b) { return b == 0; });
}

std::optional<AttestationHashResult> extract_verified_boot_hash(
    std::span<const uint8_t> cert_der,
    std::string* error_out) {
    std::span<const uint8_t> ext_value;
    if (!find_attestation_extension(cert_der, ext_value, error_out)) {
        return std::nullopt;
    }

    std::vector<uint8_t> hash_bytes;
    if (!parse_root_of_trust_hash(ext_value, hash_bytes, error_out)) {
        return std::nullopt;
    }

    if (hash_bytes.size() != 32 && hash_bytes.size() != 64) {
        set_error(error_out, "verifiedBootHash length is neither 32 (SHA-256) nor 64 (SHA-512) bytes");
        return std::nullopt;
    }

    if (is_all_zeros(hash_bytes)) {
        set_error(error_out, "verifiedBootHash is all zeros");
        return std::nullopt;
    }

    AttestationHashResult result;
    result.hash_alg = (hash_bytes.size() == 64) ? "sha512" : "sha256";
    result.hex = to_lower_hex(hash_bytes);
    result.hash_bytes = std::move(hash_bytes);
    return result;
}

}  // namespace vbmeta
