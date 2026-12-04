#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
ulimit -c 0
cd "$(dirname "$0")"

if [[ -v DETOURS_QEMU_JISCR0 || -v DETOURS_QEMU_JISCR1 ]]; then
    echo 'Diagnostic QEMU variables are set; this is not an independent run.' >&2
    exit 2
fi
sha256sum -c SHA256SUMS
uname -srm
runner=()
if (($# == 2)) && [[ -x $1 && -d $2 ]]; then
    runner=("$1" -L "$2")
    printf 'Runner:'; printf ' %q' "${runner[@]}"; printf '\n'
elif (($#)); then
    echo 'Usage: bash run.sh [absolute-qemu-path sysroot-directory]' >&2
    exit 2
else
    echo 'Runner: direct ELF execution (record separately if using binfmt emulation)'
fi

rc=0
"${runner[@]}" ./loongarch_lbt_native_probe --invalid-field-option || rc=$?
if ((rc != 2)); then
    printf 'Probe argument control: expected 2, got %d\n' "$rc" >&2
    exit 1
fi

status=0
for phase in native jiscr0-execution; do
    args=()
    if [[ $phase == jiscr0-execution ]]; then args+=(--jiscr0-execution); fi
    rc=0
    "${runner[@]}" ./loongarch_lbt_native_probe "${args[@]}" || rc=$?
    printf '%s exit=%d\n' "$phase" "$rc"
    case $rc in
        0) ;;
        77) if ((status == 0)); then status=77; fi ;;
        *) status=1 ;;
    esac
done
printf 'LBT field result=%d (JISCR1 observation only, not JISCR1 relocation)\n' "$status"
exit "$status"
