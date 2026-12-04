#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
if (( $# > 1 )); then exit 2; fi
trap_backend=OFF
case ${1:-} in
    ''|--require-bare-jirl) ;;
    --require-assisted-jirl) trap_backend=ON; lib=${LOONGARCH_LIBLOL_PRELOAD:?expected old-world libLoL preload directory} ;;
    --probe-tp-tls|--probe-tp-lookup) lib=${LOONGARCH_LIBLOL_PRELOAD:?expected old-world libLoL preload directory} ;;
    *) exit 2 ;;
esac

src=$(cd "$(dirname "$0")/.." && pwd)
sdk=${ANDESK_SDK_ROOT:-/opt/andesk}
runner=${LOONGARCH_QEMU:-$sdk/toolchain/bin/qemu}
sysroot=${LOONGARCH_SYSROOT:-$sdk/toolchain/sysroot}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

test -e "$sysroot/lib64/ld.so.1"
if [[ ${1:-} == --probe-tp-tls || ${1:-} == --probe-tp-lookup ]]; then
    "$sdk/toolchain/bin/clang" -O2 -Wall -Wextra -Werror -pthread "$src/tests/loongarch_oldworld_tp_control.c" -o "$out/tp-control"
    args=()
    if [[ $1 == --probe-tp-lookup ]]; then args+=(--lookup); fi
    "$runner" -L "$sysroot" "$lib/ld.so.1" --library-path "$lib:$sysroot/lib/loongarch64-linux-gnu" "$out/tp-control" "${args[@]}"
    exit 0
fi
for mode in OFF ON; do
    dir=$out/$mode
    cmake -S "$src" -B "$dir" -DCMAKE_TOOLCHAIN_FILE="$sdk/toolchain.cmake" \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DDETOURS_NOTIFY_USE_ASM="$mode" \
        -DDETOURS_LOONGARCH_OLDWORLD_TRAP="$trap_backend"
    cmake --build "$dir" --parallel
    for name in transaction_test notify_smoke glibc_hook_test; do
        executable=$dir/$name
        header=$(readelf -hW "$executable")
        grep -Eq 'Machine: +LoongArch$' <<<"$header"
        grep -Eq 'Flags: +0x3,' <<<"$header"
        segments=$(readelf -lW "$executable")
        grep -Fq '[Requesting program interpreter: /lib64/ld.so.1]' <<<"$segments"
        "$runner" -L "$sysroot" "$executable"
        printf 'PASS (ASM=%s): %s\n' "$mode" "$name"
    done
    "$runner" -L "$sysroot" "$dir/glibc_hook_test" --oldworld-profile-aliases
    printf 'PASS (ASM=%s): glibc profile aliases\n' "$mode"
    if [[ $trap_backend == ON ]]; then
        "$runner" -L "$sysroot" "$lib/ld.so.1" --library-path "$lib:$sysroot/lib/loongarch64-linux-gnu" \
            "$dir/transaction_test" --assisted-jirl-execution
        "$runner" -L "$sysroot" "$lib/ld.so.1" --library-path "$lib:$sysroot/lib/loongarch64-linux-gnu" \
            "$dir/transaction_test" --tp-jirl-execution
        "$runner" -L "$sysroot" "$lib/ld.so.1" --library-path "$lib:$sysroot/lib/loongarch64-linux-gnu" \
            "$dir/transaction_test" --standalone-jirl-execution
    elif (( $# )); then "$runner" -L "$sysroot" "$dir/transaction_test" --bare-jirl-execution; fi
done
