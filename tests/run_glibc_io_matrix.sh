#!/usr/bin/env bash
set -eu
src=$(cd "$(dirname "$0")/.." && pwd)
if [[ ${1:-} != --guest ]]; then
    targets=(x64 i686 armhf arm64 mips64el loong64-oldworld loong64-newworld)
    if (( $# )); then targets=("$@"); fi
    result=0
    for target in "${targets[@]}"; do
        image=$target
        case $target in i686|i686-native|armhf) image=linux32;; esac
        image=andesk-linux-sdk:$image
        case $target in I6400|I6500) image=${MIPS_R6_IMAGE:?set to an SDK image with the R6 compiler and qemu-mips64el};; esac
        if docker run --rm -v "$src:/src:ro" --entrypoint bash "$image" \
            /src/tests/run_glibc_io_matrix.sh --guest "$target"; then
            echo "PASS $target"
        else
            echo "FAIL $target" >&2
            result=1
        fi
    done
    exit "$result"
fi
target=$2
sdk=${ANDESK_SDK_ROOT:-/opt/andesk}
runner=()
case $target in
    i686|i686-native|armhf)
        processor=i686; triple=i686-linux-gnu; emulator=i386
        if [[ $target == armhf ]]; then processor=armv7; triple=arm-linux-gnueabihf; emulator=arm; fi
        config=(-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR="$processor" -DCMAKE_CXX_COMPILER="$triple-g++")
        runner=("qemu-$emulator" -L "/usr/$triple")
        if [[ $target == i686-native ]]; then
            runner=("/usr/$triple/lib/ld-linux.so.2" --library-path "/usr/$triple/lib")
        fi;;
    I6400|I6500)
        triple=mipsisa64r6el-linux-gnuabi64
        config=(-DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=mips64el -DCMAKE_CXX_COMPILER="$triple-g++"
                -DDETOURS_MIPS64_R6_EXPERIMENTAL=ON)
        runner=(qemu-mips64el -cpu "$target" -L "/usr/$triple");;
    *)
        config=(-DCMAKE_TOOLCHAIN_FILE="$sdk/toolchain.cmake")
        root=$sdk/toolchain/sysroot
        case $target in
            loong64-newworld) root=$root-loong64;;
            mips64el) root=$sdk/toolchain/$(cat "$sdk/toolchain/sysroot-path.txt");;
        esac
        if [[ -x $sdk/toolchain/bin/qemu ]]; then runner=("$sdk/toolchain/bin/qemu" -L "$root"); fi
        if [[ $target == loong64-newworld ]]; then
            if (( ${#runner[@]} )); then runner+=(-E); else runner=(env); fi
            runner+=("LD_LIBRARY_PATH=$root/lib/loongarch64-linux-gnu:$root/usr/lib/loongarch64-linux-gnu")
        fi;;
esac
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
cmake -S "$src" -B "$build" "${config[@]}" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build "$build" --target glibc_io_hook_test -j4
testbin=$build/glibc_io_hook_test
if timeout -k 5 60 "${runner[@]}" "$testbin"; then exit 0; fi
echo "$target: group failed; testing individual hooks" >&2
names=$(timeout -k 5 15 "${runner[@]}" "$testbin" --list) || {
    status=$?
    echo "$target: cannot list hooks (exit $status); skipping individual checks" >&2
    exit "$status"
}
for name in $names; do
    if ! timeout -k 5 15 "${runner[@]}" "$testbin" "$name"; then echo "$target: FAIL $name" >&2; fi
done
exit 1
