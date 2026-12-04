#!/usr/bin/env bash
set -euo pipefail

sim=${1:?pass the path to the GNU MIPS simulator}
root=$(cd "$(dirname "$0")/.." && pwd)
tool=${MIPS_BINUTILS_PREFIX:-/opt/andesk/toolchain/gcc/bin/mips64el-unknown-linux-gnu}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
assembler=(-64 -mips64r2 --defsym DETOURS_GNU_SIM_N64=1)
linker=(-m elf64ltsmip -Ttext=0xffffffff80010000 -static -e _start)

"$tool-as" "${assembler[@]}" --defsym DETOURS_SAME_WORD_DELTA=0 --defsym DETOURS_NEXT_WORD_DELTA=4 \
    "$root/tests/micromips_addiupc_slot_probe.S" -o "$out/addiupc-slot.o"
"$tool-ld" "${linker[@]}" "$out/addiupc-slot.o" -o "$out/addiupc-slot"
timeout 5 "$sim" "$out/addiupc-slot"
echo 'PASS: GNU SIM microMIPS JR16/ADDIUPC original slot PC at both halfword alignments'

mips16_flags=(-O2 -ffunction-sections -fno-pic -mno-abicalls -msoft-float -mips16 -march=mips64r2 -mabi=64)
for source in micromips_word_leaf micromips_pic_caller mips16_gcc_two_calls mips16_gcc_long_leaf mips_gcc_callbacks; do
    "$tool-gcc" "${mips16_flags[@]}" -c "$root/tests/$source.c" -o "$out/$source.o"
done
"$tool-as" "${assembler[@]}" -msoft-float "$root/tests/mips16_gcc_fill_probe.S" -o "$out/mips16-fill.o"
"$tool-ld" "${linker[@]}" --gc-sections "$out/mips16-fill.o" "$out/micromips_word_leaf.o" "$out/micromips_pic_caller.o" "$out/mips16_gcc_two_calls.o" "$out/mips16_gcc_long_leaf.o" "$out/mips_gcc_callbacks.o" -o "$out/mips16-fill"
timeout 5 "$sim" "$out/mips16-fill"
echo 'PASS: n64 MIPS16 GCC non-PIC leaves, direct and mixed-mode callback calls, conditional updates and SP/S0/S1 restoration'

"$tool-gcc" -O2 -fPIC -mabi=64 -march=mips64r2 -mmicromips -c "$root/tests/micromips_pic_caller.c" -o "$out/pic-caller.o"
"$tool-gcc" -O2 -fPIC -mabi=64 -march=mips64r2 -mmicromips -c "$root/tests/mips_gcc_callbacks.c" -o "$out/pic-callbacks.o"
"$tool-as" "${assembler[@]}" "$root/tests/micromips_pic_probe.S" -o "$out/pic-probe.o"
"${CXX:-clang++}" -mabi=64 -march=mips64r2 -ffreestanding -fno-pic -mno-abicalls -G0 -O2 \
    -I"$root/ports/posix" -c "$root/tests/micromips_pic_probe.cpp" -o "$out/pic-copy.o"
"$tool-ld" -N "${linker[@]}" "$out/pic-probe.o" "$out/pic-copy.o" "$out/pic-caller.o" "$out/pic-callbacks.o" -o "$out/pic-probe"
timeout 5 "$sim" "$out/pic-probe"
echo 'PASS: n64 GCC microMIPS PIC direct and mixed-mode callback calls before and after prefix relocation, 64-bit results and SP/GP restoration'

"$tool-as" "${assembler[@]}" "$root/tests/mips16_dual_slot_probe.S" -o "$out/dual-slot.o"
"${CXX:-clang++}" -mabi=64 -march=mips64r2 -ffreestanding -fno-pic -mno-abicalls -G0 -O2 \
    -I"$root/ports/posix" -c "$root/tests/mips16_dual_slot_probe.cpp" -o "$out/dual-copy.o"
"$tool-ld" -N "${linker[@]}" "$out/dual-slot.o" "$out/dual-copy.o" -o "$out/dual-slot"
timeout 5 "$sim" "$out/dual-slot"
echo 'PASS: n64 MIPS16 original and relocated call-slot and standalone LW/LD/ADDIU/DADDIU'

"$tool-as" "${assembler[@]}" --defsym DETOURS_RELOCATE_DSP=1 "$root/tests/micromips_dsp_branch_probe.S" -o "$out/dsp.o"
"${CXX:-clang++}" -mabi=64 -march=mips64r2 -ffreestanding -fno-pic -mno-abicalls -G0 -O2 \
    -I"$root/ports/posix" -c "$root/tests/micromips_dsp_branch_probe.cpp" -o "$out/dsp-copy.o"
"$tool-ld" -N "${linker[@]}" "$out/dsp.o" "$out/dsp-copy.o" -o "$out/dsp"
timeout 5 "$sim" "$out/dsp"
echo 'PASS: n64 microMIPS BPOSGE32 original and relocated, POS 0..63'

"$tool-as" "${assembler[@]}" "$root/tests/micromips_dsp_entries.S" -o "$out/dsp-entries.o"
"$tool-ld" "${linker[@]}" "$out/dsp-entries.o" -o "$out/dsp-entries"
timeout 5 "$sim" "$out/dsp-entries"
echo 'PASS: n64 microMIPS BPOSGE32 original Linux fixtures, POS 0..63 including standalone slot entry'

"$tool-as" "${assembler[@]}" "$root/tests/mips16_short_branch_probe.S" -o "$out/start.o"
"${CXX:-clang++}" -mabi=64 -march=mips64r2 -ffreestanding -fno-pic -mno-abicalls -G0 -O2 \
    -DDETOURS_GNU_SIM_N64 -I"$root/ports/posix" -c "$root/tests/mips16_short_branch_probe.cpp" -o "$out/branches.o"
"$tool-ld" -N "${linker[@]}" "$out/start.o" "$out/branches.o" -o "$out/branches"
"$sim" "$out/branches"
echo 'PASS: n64 MIPS16 branch relocation and LDPC alignment'

"${CXX:-clang++}" -mabi=64 -march=mips64r2 -ffreestanding -fno-builtin -fno-pic -mno-abicalls -G0 -O2 \
    -I"$root/ports/posix" -c "$root/tests/mips64_jalx_relocate_probe.cpp" -o "$out/relocate.o"

for isa in mips16 micromips; do
    for mode in direct indirect; do
        defines=()
        if [[ $isa == micromips ]]; then defines+=(-DDETOURS_JALX_MICROMIPS); fi
        if [[ $mode == indirect ]]; then defines+=(-DDETOURS_COMPRESSED_INDIRECT); fi
        "${CC:-clang}" -E -P "${defines[@]}" "$root/tests/mips64_jalx_probe.S" > "$out/entry.s"
        for expected in 0 1; do
            "$tool-as" "${assembler[@]}" --defsym "DETOURS_PROBE_RETURN_VALUE=$((42 - expected))" \
                "$out/entry.s" -o "$out/entry.o"
            "$tool-ld" "${linker[@]}" "$out/entry.o" -o "$out/entry"
            status=0
            "$sim" "$out/entry" || status=$?
            if [[ $status != "$expected" ]]; then
                echo "FAIL: $isa $mode: expected $expected, got $status" >&2
                exit 1
            fi
        done
        echo "PASS: n64 $isa $mode and incorrect-result control"
        if [[ $mode == direct ]]; then
            alu_slots=(addu subu and or xor nor daddu dsubu addiu daddiu andi ori xori)
            for slot in move copy_daddu nop adjust write_ra far_move far_adjust far_write_ra far_nop far_nop_xor \
                        load store far_load far_store far_load_xor far_store_xor far_store_reject \
                        inplace far_inplace far_inplace_xor far_inplace_reject \
                        far_movz far_movz_xor far_movn far_movn_xor far_clz far_dclz_xor far_madd far_msubu_xor \
                        far_hi_write_ra far_link_lo_xor "${alu_slots[@]}"; do
                slot_flags=()
                sim_flags=()
                if [[ $slot == *nop* ]]; then slot_flags+=(-DDETOURS_JALX_NOP); fi
                if [[ $slot == far_*_xor ]]; then slot_flags+=(-DDETOURS_JALX_DISTANT_CALLEE); fi
                if [[ $slot == *_reject ]]; then slot_flags+=(-DDETOURS_JALX_REJECT); fi
                if [[ $slot == *inplace* ]]; then
                    slot_flags+=('-DDETOURS_JALX_ALU=daddiu $4,$4,-3' -DDETOURS_JALX_RESULT=0x1231)
                fi
                case $slot in
                    far_hi_write_ra) slot_flags+=(-DDETOURS_JALX_HI_RA) ;;
                    far_link_lo_xor) slot_flags+=(-DDETOURS_JALX_LINK_LO) ;;
                    far_clz) slot_flags+=('-DDETOURS_JALX_ALU=clz $4,$5' -DDETOURS_JALX_RESULT=1) ;;
                    far_madd) slot_flags+=(-DDETOURS_JALX_ACCUM=madd -DDETOURS_JALX_HIGH=0 -DDETOURS_JALX_LOW=-3) ;;
                    far_msubu_xor) slot_flags+=(-DDETOURS_JALX_ACCUM=msubu -DDETOURS_JALX_HIGH=-2 -DDETOURS_JALX_LOW=3) ;;
                    far_dclz_xor) slot_flags+=('-DDETOURS_JALX_ALU=dclz $4,$4' -DDETOURS_JALX_RESULT=51) ;;
                    far_movz) slot_flags+=('-DDETOURS_JALX_ALU=movz $4,$5,$0' -DDETOURS_JALX_RESULT=0x7ffffffe) ;;
                    far_movz_xor) slot_flags+=('-DDETOURS_JALX_ALU=movz $4,$5,$6' -DDETOURS_JALX_RESULT=0x1234) ;;
                    far_movn) slot_flags+=('-DDETOURS_JALX_ALU=movn $4,$5,$0' -DDETOURS_JALX_RESULT=0x1234) ;;
                    far_movn_xor) slot_flags+=('-DDETOURS_JALX_ALU=movn $4,$5,$6' -DDETOURS_JALX_RESULT=0x7ffffffe) ;;
                esac
                if [[ $slot == *load* ]]; then slot_flags+=(-DDETOURS_JALX_LOAD); fi
                if [[ $slot == *store* ]]; then slot_flags+=(-DDETOURS_JALX_STORE); fi
                if [[ $slot == copy_daddu ]]; then slot_flags+=(-DDETOURS_JALX_DADDU); fi
                result=''
                case $slot in
                    addu|addiu) result=-2147483647 ;;
                    daddu|daddiu) result=0x80000001 ;;
                    subu|dsubu) result=0x7ffffffb ;;
                    and|andi) result=2 ;;
                    or|ori) result=0x7fffffff ;;
                    xor|xori) result=0x7ffffffd ;;
                    nor) result=-2147483648 ;;
                esac
                if [[ -n $result ]]; then
                    operand='$6'
                    case $slot in addiu|daddiu|andi|ori|xori) operand=3 ;; esac
                    slot_flags+=("-DDETOURS_JALX_ALU=$slot \$4,\$5,$operand" "-DDETOURS_JALX_RESULT=$result")
                fi
                if [[ $slot == *adjust ]]; then slot_flags+=(-DDETOURS_JALX_ADJUST); fi
                if [[ $slot == *write_ra ]]; then slot_flags+=(-DDETOURS_JALX_WRITE_RA); fi
                if [[ $slot == far_* ]]; then
                    slot_flags+=(-DDETOURS_JALX_FAR)
                    sim_flags+=(--memory-region 0xffffffffa0010000,0x1000)
                fi
                for offset in 0 4; do
                    "${CC:-clang}" -E -P "${defines[@]}" "${slot_flags[@]}" -DDETOURS_RELOCATED_JALX \
                        "-DDETOURS_JALX_OFFSET=$offset" "$root/tests/mips64_jalx_probe.S" |
                        "$tool-as" "${assembler[@]}" -o "$out/relocated.o"
                    "$tool-ld" -N "${linker[@]}" "$out/relocated.o" "$out/relocate.o" -o "$out/relocated"
                    timeout 5 "$sim" "${sim_flags[@]}" "$out/relocated" || { echo "FAIL: $isa JALX slot=$slot offset=$offset" >&2; exit 1; }
                done
            done
            echo "PASS: n64 JALX relocation to $isa"
        fi
    done
done
