#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
trap_backend=OFF
if [[ $# == 1 && $1 == --require-assisted-jirl ]]; then trap_backend=ON; elif (( $# )); then exit 2; fi
src=$(cd "$(dirname "$0")/.." && pwd)
sdk=${ANDESK_SDK_ROOT:-/opt/andesk}
sysroot=${LOONGARCH_SYSROOT:-$sdk/toolchain/sysroot-loong64}
runner=${LOONGARCH_QEMU:-$sdk/toolchain/bin/qemu}
loader=/lib64/ld-linux-loongarch-lp64d.so.1
test -e "$sysroot$loader"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
for mode in OFF ON; do
    dir=$out/$mode
    cmake -S "$src" -B "$dir" -DCMAKE_TOOLCHAIN_FILE="$sdk/toolchain.cmake" \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DDETOURS_NOTIFY_USE_ASM="$mode" \
        -DDETOURS_LOONGARCH_TRAP="$trap_backend"
    cmake --build "$dir" --parallel
    guest=("$runner" -L "$sysroot" -E LD_LIBRARY_PATH="$sysroot/lib/loongarch64-linux-gnu:$sysroot/usr/lib/loongarch64-linux-gnu")
    for name in loongarch_encoding_copy loongarch_pic_execution transaction_test notify_smoke glibc_hook_test; do
        header=$(readelf -hW "$dir/$name")
        grep -Eq 'Machine: +LoongArch$' <<<"$header"
        grep -Eq 'Flags: +0x43,' <<<"$header"
        segments=$(readelf -lW "$dir/$name")
        grep -Fq "[Requesting program interpreter: $loader]" <<<"$segments"
        args=()
        if [[ $name == loongarch_encoding_copy ]]; then args+=("$src/docs/loongarch64-newworld.tsv"); fi
        if [[ $name == loongarch_pic_execution ]]; then args+=("$dir/libloongarch_pic_module.so" --sdk-entries); fi
        "${guest[@]}" "$dir/$name" "${args[@]}"
        printf 'PASS (ASM=%s): %s\n' "$mode" "$name"
    done
    if [[ $trap_backend == ON ]]; then
        for arg in --assisted-jirl-execution --tp-jirl-execution --standalone-jirl-execution; do
            "${guest[@]}" "$dir/transaction_test" "$arg"
            printf 'PASS (ASM=%s): %s\n' "$mode" "$arg"
        done
    fi
done
