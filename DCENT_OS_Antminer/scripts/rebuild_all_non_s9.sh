#!/usr/bin/env bash
#
# rebuild_all_non_s9.sh -- fail-closed non-S9 artifact inventory.
#
# Non-S9 target recipes exist inside build_in_docker.sh, but no authenticated
# outer capsule currently owns their source, result, signing, and publication
# lifecycles. The direct packaging lane is intentionally disabled. This
# compatibility entrypoint therefore MUST NOT call the inner driver or write
# digest files: doing so would create partial output that looks like build
# evidence even though every target is unadmitted.
#
# Usage:
#
#   bash DCENT_OS_Antminer/scripts/rebuild_all_non_s9.sh --list
#
# `--list` prints the dormant target-to-artifact contracts. Any rebuild
# invocation fails before filesystem or Docker mutation until a target-specific
# capsule is implemented.

set -euo pipefail

TARGETS=(
    am2-s19jpro
    am1-s9se
    am1-s9k
    am2-s19pro
    am2-s19apro
    am2-s19j-classic
    am2-s19-sysupgrade
    am2-t19-sysupgrade
    am2-s19a-sysupgrade
    am2-s19plus-sysupgrade
    am2-s17e-sysupgrade
    am2-t17e-sysupgrade
    am2-s19-hydro
    am2-t19-hydro
    am2-s19pro-hydro
    am2-s19pro-plus-hydro
    am2-s19xp-hydro
    am2-s19exp-hydro
    am2-t19pro-hydro
    am2-s21-hydro
    am2-s21xp-hydro
    am2-s21xp-hydro-hv
    am2-s21plus-hydro
    am2-s21plus-hydro-hv
    am2-s21e-hydro
    am2-s21e-xp-hydro
    am2-s17pro
    am2-s17plus
    am2-t17
    am2-t17plus
    am3-s19kpro
    am3-s19kpro-nopic
    am3-s19xp
    am3-s19jxp
    am3-s19jproa
    am3-s19jproplus
    am3-s21
    am3-s21pro
    am3-s21xp
    am3-s19jpro-aml
    am3-t21
    am3-bb
    am3-bb-s19jpro
    cv1835-s19jpro
    cv1835-s19kpro
    cv1835-s19xp
    cv1835-s19jxp
    cv1835-t21
    cv1835-s21plus-hydro
)

declare -A TARBALL_FOR_TARGET=(
    [am2-s19jpro]="dcentos-sysupgrade-am2-s19jpro.tar"
    [am1-s9se]="dcentos-sysupgrade-am1-s9se.tar"
    [am1-s9k]="dcentos-sysupgrade-am1-s9k.tar"
    [am2-s19pro]="dcentos-sysupgrade-am2-s19pro.tar"
    [am2-s19apro]="dcentos-sysupgrade-am2-s19apro.tar"
    [am2-s19j-classic]="dcentos-sysupgrade-am2-s19j-classic.tar"
    [am2-s19-sysupgrade]="dcentos-sysupgrade-am2-s19.tar"
    [am2-t19-sysupgrade]="dcentos-sysupgrade-am2-t19.tar"
    [am2-s19a-sysupgrade]="dcentos-sysupgrade-am2-s19a.tar"
    [am2-s19plus-sysupgrade]="dcentos-sysupgrade-am2-s19plus.tar"
    [am2-s17e-sysupgrade]="dcentos-sysupgrade-am2-s17e.tar"
    [am2-t17e-sysupgrade]="dcentos-sysupgrade-am2-t17e.tar"
    [am2-s19-hydro]="dcentos-sysupgrade-am2-s19-hydro.tar"
    [am2-t19-hydro]="dcentos-sysupgrade-am2-t19-hydro.tar"
    [am2-s19pro-hydro]="dcentos-sysupgrade-am2-s19pro-hydro.tar"
    [am2-s19pro-plus-hydro]="dcentos-sysupgrade-am2-s19pro-plus-hydro.tar"
    [am2-s19xp-hydro]="dcentos-sysupgrade-am2-s19xp-hydro.tar"
    [am2-s19exp-hydro]="dcentos-sysupgrade-am2-s19exp-hydro.tar"
    [am2-t19pro-hydro]="dcentos-sysupgrade-am2-t19pro-hydro.tar"
    [am2-s21-hydro]="dcentos-sysupgrade-am2-s21-hydro.tar"
    [am2-s21xp-hydro]="dcentos-sysupgrade-am2-s21xp-hydro.tar"
    [am2-s21xp-hydro-hv]="dcentos-sysupgrade-am2-s21xp-hydro-hv.tar"
    [am2-s21plus-hydro]="dcentos-sysupgrade-am2-s21plus-hydro.tar"
    [am2-s21plus-hydro-hv]="dcentos-sysupgrade-am2-s21plus-hydro-hv.tar"
    [am2-s21e-hydro]="dcentos-sysupgrade-am2-s21e-hydro.tar"
    [am2-s21e-xp-hydro]="dcentos-sysupgrade-am2-s21e-xp-hydro.tar"
    [am2-s17pro]="dcentos-sysupgrade-am2-s17pro.tar"
    [am2-s17plus]="dcentos-sysupgrade-am2-s17plus.tar"
    [am2-t17]="dcentos-sysupgrade-am2-t17.tar"
    [am2-t17plus]="dcentos-sysupgrade-am2-t17plus.tar"
    [am3-s19kpro]="dcentos-sysupgrade-am3-s19kpro.tar"
    [am3-s19kpro-nopic]="dcentos-sysupgrade-am3-s19kpro-nopic.tar"
    [am3-s19xp]="dcentos-sysupgrade-am3-s19xp.tar"
    [am3-s19jxp]="dcentos-sysupgrade-am3-s19jxp.tar"
    [am3-s19jproa]="dcentos-sysupgrade-am3-s19jproa.tar"
    [am3-s19jproplus]="dcentos-sysupgrade-am3-s19jproplus.tar"
    [am3-s21]="dcentos-sysupgrade-am3-s21.tar"
    [am3-s21pro]="dcentos-sysupgrade-am3-s21pro.tar"
    [am3-s21xp]="dcentos-sysupgrade-am3-s21xp.tar"
    [am3-s19jpro-aml]="dcentos-sysupgrade-am3-s19jpro-aml.tar"
    [am3-t21]="dcentos-sysupgrade-am3-t21.tar"
    [am3-bb]="dcentos-am3-bb-sdcard.tar"
    [am3-bb-s19jpro]="dcentos-am3-bb-s19jpro-sdcard.tar"
    [cv1835-s19jpro]="dcentos-cv1835-s19jpro-p3-overlay.cpio.gz"
    [cv1835-s19kpro]="dcentos-cv1835-s19kpro-p3-overlay.cpio.gz"
    [cv1835-s19xp]="dcentos-cv1835-s19xp-p3-overlay.cpio.gz"
    [cv1835-s19jxp]="dcentos-cv1835-s19jxp-p3-overlay.cpio.gz"
    [cv1835-t21]="dcentos-cv1835-t21-p3-overlay.cpio.gz"
    [cv1835-s21plus-hydro]="dcentos-cv1835-s21plus-hydro-p3-overlay.cpio.gz"
)

usage() {
    cat <<'EOF'
Usage: rebuild_all_non_s9.sh [--list]

Non-S9 image rebuilding is unavailable until target-specific authenticated
capsules are implemented. --list prints the dormant artifact contracts without
building or writing files.
EOF
}

list_targets() {
    local target
    printf '%s\n' "TARGET|EXPECTED ARTIFACT (NOT CURRENTLY BUILDABLE)"
    for target in "${TARGETS[@]}"; do
        printf '%s|%s\n' "$target" "${TARBALL_FOR_TARGET[$target]}"
    done
}

case "${1:-}" in
    --list)
        if [ "$#" -ne 1 ]; then
            usage >&2
            exit 64
        fi
        list_targets
        exit 0
        ;;
    -h|--help)
        usage
        exit 0
        ;;
    "")
        ;;
    *)
        echo "ERROR: rebuild_all_non_s9.sh accepts only --list; packaging flags are not admitted" >&2
        usage >&2
        exit 64
        ;;
esac

echo "ERROR: non-S9 image rebuilding is unavailable: no target-specific authenticated capsule exists" >&2
echo "       no build, digest, partial pin, or publication files were written" >&2
echo "       inspect the dormant contracts with: $0 --list" >&2
exit 2
