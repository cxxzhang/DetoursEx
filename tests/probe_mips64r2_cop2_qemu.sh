#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
qemu=${1:?pass a qemu-mips64el binary followed by CPU model names}
shift
(( $# )) || exit 1
tool=${MIPS_BINUTILS_PREFIX:-/opt/andesk/toolchain/gcc/bin/mips64el-unknown-linux-gnu}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

for opcode in beq bne beql bnel bc2f bc2t bc2fl bc2tl; do
    case $opcode in bc2*) branch="$opcode taken";; *) branch="$opcode "'$0,$0,taken';; esac
    printf '%s\n' '.text' '.set noreorder' '.globl _start' '_start: addiu $4,$0,1' \
        "$branch" 'addiu $4,$4,4' 'b done' 'nop' 'taken: addiu $4,$4,16' \
        'done: addiu $2,$0,5058' 'syscall' | "$tool-as" -64 -mips64r2 -o "$out/probe.o"
    "$tool-ld" -static -m elf64ltsmip -Ttext=0x400000 -e _start -o "$out/$opcode" "$out/probe.o"
done

found=0
for cpu in "$@"; do
    markers=()
    for opcode in beq bne beql bnel bc2f bc2t bc2fl bc2tl; do
        marker=0
        { timeout 5 "$qemu" -strace -one-insn-per-tb -d exec,nochain -D "$out/trace" -cpu "$cpu" "$out/$opcode" || marker=$?; } >"$out/report" 2>&1
        if [[ $marker == 132 ]] && tail -1 "$out/trace" | grep -q '^--- SIGILL' &&
            grep '^Trace ' "$out/trace" | tail -1 | grep -Eq '\[[[:xdigit:]]+/0*400004/'; then marker=ILL; fi
        markers+=("$marker")
    done
    printf '%s: %s\n' "$cpu" "${markers[*]}"
    case "${markers[*]}" in
        '21 5 21 1 ILL ILL ILL ILL') ;;
        '21 5 21 1 21 5 21 1'|'21 5 21 1 5 21 1 21') found=1;;
        *) echo 'Invalid integer control, inconsistent COP2 response, or unexpected fault' >&2; exit 1;;
    esac
done
((found)) || exit 77
