#!/usr/bin/env bash
set -euo pipefail

sim=${1:?pass the path to the GNU MIPS simulator}
tool=${MIPS_BINUTILS_PREFIX:-/opt/andesk/toolchain/gcc/bin/mips64el-unknown-linux-gnu}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

probe() {
    local branch=$1
    printf '%s\n' '.text' '.set noreorder' '.globl _start' '_start:' 'li $4,1' \
        "$branch taken" 'addiu $4,$4,4' 'b done' 'nop' 'taken: addiu $4,$4,16' 'done: break 0x3ff' |
        "$tool-as" -64 -mips64r2 -o "$out/probe.o"
    "$tool-ld" -m elf64ltsmip -Ttext=0xffffffff80010000 -static -e _start "$out/probe.o" -o "$out/probe"
    marker=0
    timeout 5 "$sim" "$out/probe" >"$out/report" 2>&1 || marker=$?
    printf '%s: %d\n' "$branch" "$marker"
    cat "$out/report"
}

for opcode in beq bne beql bnel; do
    probe "$opcode "'$0,$0,'
    case $opcode:$marker in beq:21|bne:5|beql:21|bnel:1) ;; *) exit 1;; esac
done

markers=()
missing=0
for opcode in bc2f bc2t bc2fl bc2tl; do
    probe "$opcode"
    case $marker in 1|5|21) ;; *) exit 1;; esac
    if grep -q 'COP2 instruction .* : No handler present' "$out/report"; then missing=$((missing+1)); fi
    markers+=("$marker")
done
if ((missing == 4)); then
    echo 'SKIP: simulator has no standard COP2 branch handler' >&2
    exit 77
fi
if ((missing != 0)); then exit 1; fi
case "${markers[*]}" in
    '21 5 21 1'|'5 21 1 21') echo 'Complementary COP2 branches and likely slots agree at reset; not a relocation test';;
    *) echo 'Inconsistent COP2 conditions or delay slots' >&2; exit 1;;
esac
