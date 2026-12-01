#!/bin/sh
set -eu
./build/tests
QT_QPA_PLATFORM=offscreen ./build/profile-dialog-test
python3 tests/probe_fixture.py
dbus-run-session -- python3 tests/dbus_fixture.py
