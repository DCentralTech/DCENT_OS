#!/bin/sh
# Prepare the early storage owner's bind target before the image is sealed.
set -eu
TARGET_DIR=$1
KEY_DIRECTORY="$TARGET_DIR/etc/dropbear"

refuse() {
    echo "ERROR: conflicting A126/Plus120 Dropbear mountpoint: $KEY_DIRECTORY" >&2
    exit 1
}

[ -d "$TARGET_DIR" ] && [ ! -L "$TARGET_DIR" ] &&
    [ -d "$TARGET_DIR/etc" ] && [ ! -L "$TARGET_DIR/etc" ] || refuse
if [ -L "$KEY_DIRECTORY" ]; then
    # Buildroot's default link is temporary. Remove just the link, never the
    # target or keys that may have been placed in an existing directory.
    [ "$(readlink "$KEY_DIRECTORY")" = /var/run/dropbear ] || refuse
    unlink "$KEY_DIRECTORY"
fi
if [ -e "$KEY_DIRECTORY" ]; then
    [ -d "$KEY_DIRECTORY" ] || refuse
    CHILD=$(find "$KEY_DIRECTORY" -mindepth 1 -maxdepth 1 -print -quit) || refuse
    [ -z "$CHILD" ] || refuse
    case "$(stat -c '%a' "$KEY_DIRECTORY")" in 700|750|755) ;; *) refuse ;; esac
else
    mkdir -m 0755 "$KEY_DIRECTORY"
fi
