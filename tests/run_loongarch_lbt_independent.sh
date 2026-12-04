#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
src=$(cd "$(dirname "$0")/.." && pwd)
external=${1:?expected loongemu checkout}
trap_backend=OFF
if (( $# > 2 )); then exit 2; fi
case ${2:-} in
    ''|--require-jiscr1|--require-signal-scratch) ;;
    --require-assisted-jiscr1) trap_backend=ON ;;
    *) exit 2 ;;
esac
bare=$external/baremetal/bare
sdk=${ANDESK_SDK_ROOT:-/opt/andesk}
runner=${LOONGARCH_QEMU:?expected stock QEMU linux-user with the upstream signal ABI}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
unset DETOURS_QEMU_JISCR0 DETOURS_QEMU_JISCR1 DETOURS_TEST_HIDE_LBT

(cd "$bare" && printf '%s  lbt_emu.c\n' 9c697b7a7ff8dbe057896ef65915a2e62f101a8f0bec5d144cd39c7afd7480fd | sha256sum -c -)
(cd "$bare" && printf '%s  lbt_emu.h\n' 2744539be89d0017bdc6e6d40ab9b57abb14cc5212786204b092fcd0086270f3 | sha256sum -c -)
sed -e '/^void lbt_handle(uint64_t \*regs)/,$d' \
    -e 's/^void lbt_handle_fast(uint64_t \*regs, uint64_t era)$/void independent_lbt_step(uint64_t *regs, uint64_t era, uint64_t *next)/' \
    -e '/csrwr %0, 0x6/c\    *next = next_era;' "$bare/lbt_emu.c" > "$out/decoder.c"
cmake -S "$src" -B "$out/build" -DCMAKE_TOOLCHAIN_FILE="$sdk/toolchain.cmake" \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DDETOURS_NOTIFY_USE_ASM="${DETOURS_NOTIFY_USE_ASM:-OFF}" \
    -DDETOURS_LOONGARCH_TRAP="$trap_backend"
cmake --build "$out/build" --target loongarch_lbt_native_probe --parallel
segments=$(readelf -lW "$out/build/loongarch_lbt_native_probe")
if [[ $segments == *'[Requesting program interpreter: /lib64/ld-linux-loongarch-lp64d.so.1]'* ]]; then
    sysroot=${LOONGARCH_SYSROOT:-$sdk/toolchain/sysroot-loong64}
    test -e "$sysroot/lib64/ld-linux-loongarch-lp64d.so.1"
    run=("$runner" -L "$sysroot" -E LD_LIBRARY_PATH="$sysroot/lib/loongarch64-linux-gnu:$sysroot/usr/lib/loongarch64-linux-gnu")
    signal_run=("${run[@]}")
elif [[ $segments == *'[Requesting program interpreter: /lib64/ld.so.1]'* ]]; then
    sysroot=${LOONGARCH_SYSROOT:-$sdk/toolchain/sysroot}
    run=("$runner" -L "$sysroot")
    if [[ ${2:-} == --require-assisted-jiscr1 || ${2:-} == --require-signal-scratch ]]; then
        lib=${LOONGARCH_LIBLOL_PRELOAD:?expected old-world libLoL preload directory}
        signal_run=("${run[@]}" "$lib/ld.so.1" --library-path "$lib:$sysroot/lib/loongarch64-linux-gnu")
    fi
else
    echo 'Unexpected LoongArch interpreter' >&2; exit 1
fi
rc=0
"${run[@]}" "$out/build/loongarch_lbt_native_probe" || rc=$?
if ((rc != 77)); then echo "Expected missing LBT without the decoder, got $rc" >&2; exit 1; fi
"$sdk/toolchain/bin/clang" -O2 -I"$bare" -c "$out/decoder.c" -o "$out/decoder.o"
"$sdk/toolchain/bin/clang" -O2 -c "$src/tests/loongarch_lbt_qemu_signal.c" -o "$out/signal.o"
"$sdk/toolchain/bin/clang++" "$out/build/CMakeFiles/loongarch_lbt_native_probe.dir/tests/loongarch_lbt_native_probe.cpp.o" \
    "$out/signal.o" "$out/decoder.o" "$out/build/libdetours_notify.a" "$out/build/libdetours.a" \
    -Wl,--wrap=getauxval -lpthread -ldl -o "$out/probe"
"${run[@]}" "$out/probe" | tee "$out/observation"
grep -Fxq 'JISCR1 -4: SCR0 = jump PC' "$out/observation"
grep -Fxq 'JISCR1 +4: SCR0 = jump PC' "$out/observation"
rc=0
DETOURS_TEST_HIDE_LBT=1 "${run[@]}" "$out/probe" --jiscr0-execution > "$out/no-hwcap" || rc=$?
cat "$out/no-hwcap"
if ((rc != 77)); then echo "Expected rejection with hidden LBT HWCAP, got $rc" >&2; exit 1; fi
grep -Fxq 'JISCR0 relocation disabled by runtime capability' "$out/no-hwcap"
"${run[@]}" "$out/probe" --jiscr0-execution
"${run[@]}" "$out/probe" --notify-scratch
case ${2:-} in
    --require-jiscr1) "${run[@]}" "$out/probe" --jiscr1-execution ;;
    --require-assisted-jiscr1)
        DETOURS_TEST_HIDE_LBT=1 "${signal_run[@]}" "$out/probe" --no-lbt-jiscr1
        "${signal_run[@]}" "$out/probe" --assisted-jiscr1 ;;
    --require-signal-scratch)
        rc=0
        "${signal_run[@]}" "$out/build/loongarch_lbt_native_probe" --signal-scratch || rc=$?
        if ((rc != 77)); then echo "Expected missing native SCR, got $rc" >&2; exit 1; fi
        "${signal_run[@]}" "$out/probe" --signal-scratch ;;
esac
