#define DETOURS_INTERNAL
#include <detours.h>
#include "loongarch64.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

static bool check(ULONG match, ULONG mask, const std::string &policy, ULONG operands)
{
    ULONG words[16] = {};
    words[0] = match | (operands & ~mask);
    if (policy == "branch") words[0] = match | (1u << 10);
    if (policy == "address") words[0] = match | 4;
    if (policy == "jirl") words[0] = match | (4u << 5) | 1;
    if (match == 0x00010000) words[0] = match | (4u << 5);
    auto destination = words + 4;
    *destination = 0xdeadbeef;
    PVOID target = nullptr;
    LONG extra = -1;
    const auto next = DetourCopyInstruction(destination, nullptr, words, &target, &extra);
    bool reject = policy == "reject" || policy == "jiscr0";
#ifdef DETOURS_LOONGARCH_LBT_JISCR0
    if (policy == "jiscr0") reject = !detour_loongarch_allows_jiscr0();
#endif
    if (reject) return !next && GetLastError() == ERROR_INVALID_BLOCK && *destination == 0xdeadbeef;
    if (next != words + 1) return false;
    if (policy == "copy") return !target && !extra && *destination == words[0];
    if (policy == "jiscr0") return target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && !extra && *destination == words[0];
    if (policy == "jirl") return target == DETOUR_INSTRUCTION_TARGET_DYNAMIC && extra >= 4;
    if (policy == "branch") return target == words + 1 && *destination != words[0];
    return policy == "address" && !target && *destination != words[0];
}

int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    std::ifstream input(argv[1]);
    std::string line;
    if (!std::getline(input, line) || line != "group\tmnemonic\tmatch\tmask\tpolicy") return 1;
    unsigned checked = 0, privileged = 0;
    while (std::getline(input, line)) {
        std::istringstream row(line);
        std::string group, mnemonic, policy;
        ULONG match, mask;
        if (!(row >> group >> mnemonic >> std::hex >> match >> mask >> policy)) return 1;
        if (policy == "privileged") {
            ++privileged;
            continue;
        }
        for (ULONG operands : {0x104904u, 0x108425u}) {
            if (!check(match, mask, policy, operands)) {
                std::fprintf(stderr, "failed: %s\n", line.c_str());
                return 1;
            }
        }
        ++checked;
    }
    std::printf("%u encoding rows checked, %u privileged rows outside user mode\n", checked, privileged);
    return input.eof() && checked == 2013 && privileged == 27 ? 0 : 1;
}
