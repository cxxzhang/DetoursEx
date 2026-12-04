#include <llvm/CodeGen/TargetOpcodes.h>
#include <llvm/MC/MCAsmInfo.h>
#include <llvm/MC/MCContext.h>
#include <llvm/MC/MCDisassembler/MCDisassembler.h>
#include <llvm/MC/MCInst.h>
#include <llvm/MC/MCInstrInfo.h>
#include <llvm/MC/MCRegisterInfo.h>
#include <llvm/MC/MCSubtargetInfo.h>
#include <llvm/MC/MCTargetOptions.h>
#include <llvm/MC/TargetRegistry.h>
#include <llvm/Support/raw_ostream.h>

#include <cstdio>
#include <memory>
#include <set>
#include <string>

extern "C" void LLVMInitializeLoongArchTargetInfo();
extern "C" void LLVMInitializeLoongArchTargetMC();
extern "C" void LLVMInitializeLoongArchDisassembler();

int main()
{
    LLVMInitializeLoongArchTargetInfo();
    LLVMInitializeLoongArchTargetMC();
    LLVMInitializeLoongArchDisassembler();
    const char *triple = "loongarch64-unknown-linux-gnu";
    std::string error;
    const auto target = llvm::TargetRegistry::lookupTarget(triple, error);
    if (!target) {
        std::fprintf(stderr, "%s\n", error.c_str());
        return 1;
    }
    std::unique_ptr<llvm::MCInstrInfo> instructions(target->createMCInstrInfo());
    std::unique_ptr<llvm::MCRegisterInfo> registers(target->createMCRegInfo(triple));
    if (!instructions || !registers) return 1;
    std::set<std::string> candidates;
    unsigned real = 0, pseudo = 0;
    for (unsigned opcode = 0; opcode < instructions->getNumOpcodes(); ++opcode) {
        if (!llvm::isTargetSpecificOpcode(opcode)) continue;
        const auto &description = instructions->get(opcode);
        if (description.isPseudo()) {
            ++pseudo;
            continue;
        }
        ++real;
        const auto name = instructions->getName(opcode);
        const bool control = description.isBranch() || description.isIndirectBranch() || description.isCall() ||
            description.isReturn() || description.isTerminator();
        bool pcOperand = false;
        for (const auto &operand : description.operands()) {
            pcOperand |= operand.OperandType == llvm::MCOI::OPERAND_PCREL || operand.isBranchTarget();
        }
        bool pcRegister = false;
        for (const auto list : {description.implicit_uses(), description.implicit_defs()}) {
            for (const auto reg : list) pcRegister |= llvm::StringRef(registers->getName(reg)) == "PC";
        }
        if (control || pcOperand || pcRegister || name.starts_with("PC") || name.starts_with("JIRL") ||
            name.starts_with("JISCR")) {
            candidates.insert(name.str());
            std::printf("%-16s control=%d pc-operand=%d pc-register=%d\n", name.str().c_str(),
                        control, pcOperand, pcRegister);
        }
    }
    std::printf("SDK target descriptors: %u non-pseudo, %u pseudo; %zu candidates\n", real, pseudo, candidates.size());
    std::unique_ptr<llvm::MCSubtargetInfo> subtarget(target->createMCSubtargetInfo(triple, "", ""));
    std::unique_ptr<llvm::MCAsmInfo> assembly(target->createMCAsmInfo(*registers, triple, llvm::MCTargetOptions()));
    if (!subtarget || !assembly) return 1;
    llvm::MCContext context(llvm::Triple(triple), assembly.get(), registers.get(), subtarget.get());
    std::unique_ptr<llvm::MCDisassembler> decoder(target->createMCDisassembler(*subtarget, context));
    if (!decoder) return 1;
    const auto decode = [&](uint32_t word) -> std::string {
        const uint8_t bytes[] = {uint8_t(word), uint8_t(word >> 8), uint8_t(word >> 16), uint8_t(word >> 24)};
        llvm::MCInst instruction;
        uint64_t size = 0;
        if (decoder->getInstruction(instruction, size, bytes, 0x1000, llvm::nulls()) != llvm::MCDisassembler::Success ||
            size != sizeof(bytes)) return {};
        return instructions->getName(instruction.getOpcode()).str();
    };
    const struct { uint32_t word; const char *name; } samples[] = {
        {0x18000004, "PCADDI"}, {0x1a000004, "PCALAU12I"}, {0x1c000004, "PCADDU12I"}, {0x1e000004, "PCADDU18I"},
        {0x40000880, "BEQZ"}, {0x44000880, "BNEZ"}, {0x48000860, "BCEQZ"}, {0x48000960, "BCNEZ"},
        {0x50000800, "B"}, {0x54000800, "BL"}, {0x58000885, "BEQ"}, {0x5c000885, "BNE"}, {0x60000885, "BLT"},
        {0x64000885, "BGE"}, {0x68000885, "BLTU"}, {0x6c000885, "BGEU"}
    };
    bool valid = true;
    for (const auto &sample : samples) {
        const auto name = decode(sample.word);
        if (name != sample.name) {
            std::fprintf(stderr, "%08x: expected %s, got %s\n", sample.word, sample.name, name.c_str());
            valid = false;
        }
    }
    for (uint32_t word : {0x48000200u, 0x48000300u}) {
        const auto name = decode(word);
        if (!name.empty()) {
            std::fprintf(stderr, "SDK now decodes LBT word %08x as %s; review LBT coverage\n", word, name.c_str());
            valid = false;
        }
    }
    for (unsigned link = 0; link < 32; ++link) {
        for (unsigned base = 0; base < 32; ++base) {
            for (unsigned imm : {0u, 1u, 0xffffu, 0x8000u, 0x7fffu}) {
                const auto name = decode(0x4c000000u | (imm << 10) | (base << 5) | link);
                if (name != (imm ? "JIRL" : "JIRLR")) {
                    std::fprintf(stderr, "Unexpected JIRL descriptor: link=%u base=%u imm=%u: %s\n", link, base, imm,
                                 name.c_str());
                    return 1;
                }
            }
        }
    }
    std::puts("5120 JIRL encodings: JIRLR at zero displacement; JIRL at all four nonzero test displacements");
    const std::set<std::string> reviewed = {
        "B", "B32", "BCEQZ", "BCNEZ", "BEQ", "BEQ32", "BEQZ", "BEQZ32", "BGE", "BGE32", "BGEU", "BGEU32",
        "BL", "BLT", "BLT32", "BLTU", "BLTU32", "BNE", "BNE32", "BNEZ", "BNEZ32", "JIRL", "JIRL32", "JIRLR",
        "JIRL_CALL", "PCADDI", "PCADDI32", "PCADDU12I", "PCADDU12I32", "PCADDU12I_ri", "PCADDU12I_ri_large",
        "PCADDU12I_rii", "PCADDU18I", "PCALAU12I", "PCALAU12I32"
    };
    return valid && candidates == reviewed ? 0 : 1;
}
