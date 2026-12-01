#!/bin/sh
set -eu
./build/tests
python3 tests/probe_fixture.py
dbus-run-session -- python3 tests/dbus_fixture.py
