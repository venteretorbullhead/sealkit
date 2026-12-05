// Minimal consumer: get this machine's id, verify a token, decide whether to run.
//
// Build (MSVC):
//   cl /std:c++17 /EHsc /W4 /permissive- example.cpp sealkit.dll.lib
//
// The public key below is a sample. Replace it with the one from `sealkit keygen`.

#include <cstdint>
#include <cstdio>
#include <ctime>
#include <iostream>
#include <string>

#include "sealkit.h"

namespace {

constexpr const char* kPublicKey =
    "0000000000000000000000000000000000000000000000000000000000000000";

std::string machine_id() {
    char buffer[64]{};
    const int32_t code = sealkit_machine_id(buffer, sizeof(buffer));
    if (code != 0) {
        std::printf("machine id unavailable: %s\n", sealkit_strerror(code));
        return {};
    }
    return buffer;
}

bool licensed(const std::string& token, const std::string& machine, const std::string& public_key) {
    char tier[32]{};
    const int32_t code = sealkit_verify(token.c_str(), public_key.c_str(), machine.c_str(),
                                        static_cast<int64_t>(std::time(nullptr)), 3600,
                                        tier, sizeof(tier));
    if (code != 0) {
        std::printf("refusing to start: %s\n", sealkit_strerror(code));
        return false;
    }
    std::printf("licensed, tier %s\n", tier);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    // The public key belongs in the binary in a real product. Taking it from the
    // argument line here keeps the example usable without a rebuild.
    const std::string public_key = argc > 1 ? argv[1] : kPublicKey;

    const std::string id = machine_id();
    if (id.empty()) {
        return 1;
    }
    std::printf("machine %s\n", id.c_str());

    // Where the token comes from is the application's business: a file, the
    // registry, a server response. This example reads it from stdin.
    std::printf("paste token: ");
    std::string token;
    if (!std::getline(std::cin, token) || token.empty()) {
        std::printf("no token\n");
        return 1;
    }

    return licensed(token, id, public_key) ? 0 : 2;
}
