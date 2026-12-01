#!/bin/sh
set -eu
runtime=$(mktemp -d)
trap 'rm -rf -- "$runtime"' EXIT
env -u WAYLAND_DISPLAY -u DISPLAY -u AT_SPI_BUS_ADDRESS XDG_RUNTIME_DIR="$runtime" \
    dbus-run-session -- weston --backend=headless --renderer=pixman --width=920 --height=640 \
    --no-config --debug --socket=dns-switcher-test --log="$runtime/weston.log" \
    -- sh -c 'python3 tests/dbus_fixture.py --management; printf "%s\n" "$?" >"$1/result"' sh "$runtime"
test "$(cat "$runtime/result")" = 0
