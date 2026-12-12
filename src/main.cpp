#include "der_parser.hpp"
#include "keystore_client.hpp"

#include <cstring>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " [--alg | --kv]\n"
              << "  (default)  Print lowercase verifiedBootHash hex digest\n"
              << "  --kv       Print digest=<hex> and hash_alg=<sha256|sha512>\n";
}

}  // namespace

int main(int argc, char** argv) {
    bool kv_mode = false;
    if (argc == 2) {
        if (std::strcmp(argv[1], "--kv") == 0) {
            kv_mode = true;
        } else if (std::strcmp(argv[1], "-h") == 0 || std::strcmp(argv[1], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 2;
        }
    } else if (argc > 2) {
        print_usage(argv[0]);
        return 2;
    }

    std::string err;
    auto cert = vbmeta::fetch_tee_attestation_certificate(&err);
    if (!cert.has_value()) {
        std::cerr << "vbmeta_spoofer: attestation failed: " << err << "\n";
        return 1;
    }

    auto parsed = vbmeta::extract_verified_boot_hash(cert->leaf_certificate_der, &err);
    if (!parsed.has_value()) {
        std::cerr << "vbmeta_spoofer: DER parse failed (" << cert->security_level << "): " << err << "\n";
        return 1;
    }

    if (kv_mode) {
        std::cout << "digest=" << parsed->hex << "\n"
                  << "hash_alg=" << parsed->hash_alg << "\n"
                  << "security_level=" << cert->security_level << "\n";
    } else {
        std::cout << parsed->hex << "\n";
    }
    return 0;
}
