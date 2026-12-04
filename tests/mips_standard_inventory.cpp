#include <cstdio>
#include <map>
#include <set>
#include <string>
#include "opcode/mips.h"

using Names = std::set<std::string>;

struct Totals {
    std::map<std::string, std::map<std::string, bool>> byMode;
};

static bool report(const char *mode, const Names &actual, const Names &covered, const Names &pending,
                   const Names &registerOnly, Totals &totals)
{
    Names expected = covered;
    expected.insert(pending.begin(), pending.end());
    for (const auto &name : actual) if (!expected.count(name)) std::fprintf(stderr, "%s unclassified: %s\n", mode, name.c_str());
    for (const auto &name : expected) if (!actual.count(name)) std::fprintf(stderr, "%s not enumerated: %s\n", mode, name.c_str());
    if (actual != expected || actual.size() != covered.size() + pending.size()) return false;
    Names strict = actual;
    for (const auto &name : registerOnly) if (!covered.count(name) || !strict.erase(name)) return false;
    auto &rows = totals.byMode[mode];
    for (const auto &name : strict) if (!rows.emplace(name, covered.count(name) != 0).second) return false;
    return true;
}

static bool audit(bool release6, Totals &totals)
{
    const std::map<std::string, std::string> r2Aliases = {
        {"b", "beq"}, {"bal", "bgezal"}, {"beqz", "beq"}, {"beqzl", "beql"},
        {"bnez", "bne"}, {"bnezl", "bnel"}, {"nal", "bltzal"}
    };
    const std::map<std::string, std::string> r6Aliases = {
        {"b", "beq"}, {"beqz", "beq"}, {"bnez", "bne"}, {"jr", "jalr"}, {"jr.hb", "jalr.hb"},
        {"jrc", "jic"}, {"jalrc", "jialc"}, {"lapc", "addiupc"}, {"addiu", "addiupc"},
        {"lw", "lwpc"}, {"lwu", "lwupc"}, {"ld", "ldpc"}
    };
    const auto &aliases = release6 ? r6Aliases : r2Aliases;
    Names actual;
    for (int index = 0; index < bfd_mips_num_opcodes; ++index) {
        const auto &op = mips_opcodes[index];
        if (op.pinfo == INSN_MACRO || !opcode_is_member(&op, release6 ? ISA_MIPS64R6 : ISA_MIPS64R2,
            0, release6 ? CPU_MIPS64R6 : CPU_MIPS64R2)) continue;
        const std::string name(op.name);
        const bool delayed = op.pinfo & (INSN_UNCOND_BRANCH_DELAY | INSN_COND_BRANCH_DELAY | INSN_COND_BRANCH_LIKELY);
        const bool compact = release6 && (op.pinfo & INSN_NO_DELAY_SLOT) &&
            ((op.pinfo2 & INSN2_FORBIDDEN_SLOT) || name == "bc" || name == "balc" || name == "jic" ||
             name == "jialc" || name == "jrc" || name == "jalrc");
        if (!delayed && !compact && !(op.pinfo2 & INSN2_READ_PC)) continue;
        const auto alias = aliases.find(name);
        actual.insert(alias == aliases.end() ? name : alias->second);
    }
    Names covered = {"beq", "bne", "bgez", "bgtz", "blez", "bltz", "j", "jal", "jalr", "jalr.hb"};
    if (release6) covered.insert({"addiupc", "aluipc", "auipc", "lwpc", "lwupc", "ldpc", "bc", "balc",
        "beqc", "bnec", "bltc", "bgec", "bltuc", "bgeuc", "beqzc", "bnezc", "bltzc", "bgezc", "blezc", "bgtzc",
        "bovc", "bnvc", "beqzalc", "bnezalc", "bltzalc", "bgezalc", "blezalc", "bgtzalc", "bc1eqz", "bc1nez",
        "jic", "jialc", "bal", "nal"});
    else covered.insert({"beql", "bnel", "bgezl", "bgtzl", "blezl", "bltzl", "bltzal", "bgezal", "bltzall", "bgezall",
        "bc1f", "bc1t", "bc1fl", "bc1tl", "jr", "jr.hb", "jalx"});
    const Names pending = release6 ? Names{"bc2eqz", "bc2nez"} : Names{"bc2f", "bc2t", "bc2fl", "bc2tl"};
    return report(release6 ? "MIPS64r6" : "MIPS64r2", actual, covered, pending,
                  release6 ? Names{"jic"} : Names{"jr", "jr.hb"}, totals);
}

static bool auditCompressed(bool micro, Totals &totals)
{
    const auto *table = micro ? micromips_opcodes : mips16_opcodes;
    const int size = micro ? bfd_micromips_num_opcodes : bfd_mips16_num_opcodes;
    const std::map<std::string, std::string> aliases = micro ? std::map<std::string, std::string>{
        {"addiu", "addiupc"}, {"bal", "bgezal"}, {"bals", "bgezals"}, {"bc", "beqzc"},
        {"jrs", "jalrs"}, {"jr.hb", "jalr.hb"}, {"jrs.hb", "jalrs.hb"}
    } : std::map<std::string, std::string>{
        {"j", "jr"}, {"la", "addiu"}, {"addu", "addiu"}, {"dla", "daddiu"}, {"daddu", "daddiu"}
    };
    Names actual;
    for (int index = 0; index < size; ++index) {
        const auto &op = table[index];
        if (op.pinfo == INSN_MACRO || !opcode_is_member(&op, ISA_MIPS64R2, 0, CPU_MIPS64R2)) continue;
        if (!(op.pinfo & (INSN_UNCOND_BRANCH_DELAY | INSN_COND_BRANCH_DELAY | INSN_COND_BRANCH_LIKELY)) &&
            !(op.pinfo2 & (INSN2_READ_PC | INSN2_COND_BRANCH | INSN2_UNCOND_BRANCH))) continue;
        const auto alias = aliases.find(op.name);
        actual.insert(alias == aliases.end() ? op.name : alias->second);
    }
    Names covered = {"b", "beqz", "bnez", "jal", "jalx", "jr", "jalr", "jrc"};
    if (micro) covered.insert({"addiupc", "bc1f", "bc1t", "beq", "beqzc", "bgez", "bgezal", "bgezals", "bgtz",
        "blez", "bltz", "bltzal", "bltzals", "bne", "bnezc", "j", "jalr.hb", "jalrs", "jalrs.hb", "jals", "jraddiusp"});
    else covered.insert({"addiu", "daddiu", "ld", "lw", "bteqz", "btnez", "jalrc"});
    return report(micro ? "microMIPS64r2" : "MIPS16e/n64", actual, covered, micro ? Names{"bc2f", "bc2t"} : Names{},
                  micro ? Names{"jr", "jraddiusp", "jrc"} : Names{"jr", "jrc"}, totals);
}

int main(int argc, char **argv)
{
    const bool list = argc == 2 && std::string(argv[1]) == "--list";
    if (argc != 1 && !list) {
        std::fprintf(stderr, "usage: %s [--list]\n", argv[0]);
        return 2;
    }
    Totals totals;
    if (!audit(false, totals) || !audit(true, totals) || !auditCompressed(false, totals) || !auditCompressed(true, totals)) return 1;
    Names strict, pending;
    size_t modeClasses = 0, modePending = 0;
    if (list) std::puts("mode\tcanonical_name\texecution_status");
    for (const auto &mode : totals.byMode) {
        size_t unverified = 0;
        for (const auto &row : mode.second) {
            strict.insert(row.first);
            if (!row.second) {
                pending.insert(row.first);
                ++unverified;
            }
            if (list) std::printf("%s\t%s\t%s\n", mode.first.c_str(), row.first.c_str(), row.second ? "covered" : "pending");
        }
        modeClasses += mode.second.size();
        modePending += unverified;
        if (!list) std::printf("%s (PC-dependent): %zu total, %zu covered, %zu pending\n", mode.first.c_str(),
                               mode.second.size(), mode.second.size() - unverified, unverified);
    }
    if (list) return 0;
    std::printf("PC-dependent mode/name pairs: %zu total, %zu covered, %zu pending\n", modeClasses,
                modeClasses - modePending, modePending);
    std::printf("PC-dependent distinct canonical names: %zu total, %zu covered in all applicable modes, %zu pending\n",
                strict.size(), strict.size() - pending.size(), pending.size());
    std::printf("Pending in at least one mode:");
    for (const auto &name : pending) std::printf(" %s", name.c_str());
    std::putchar('\n');
    return 0;
}
