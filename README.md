# DNS Switcher for Linux

A C++ and Qt tray app for switching DNS profiles on a NetworkManager-managed Ethernet or Wi-Fi connection. Pick a resolver profile, apply it, and see which servers the selected link and the system resolver actually use.

Changing a profile creates a NetworkManager checkpoint. The app probes the selected link and checks the system resolver before committing. If verification fails, it rolls back. DNS-over-TLS diagnostics check certificate trust and the configured server name.

## Build and run

Requires Linux, a C++20 compiler, Make, pkg-config, and Qt 6 Widgets, Network, and DBus. To change DNS, the session also needs NetworkManager with `Update2` and `VersionId`, systemd-resolved integrated with NetworkManager, and a Polkit agent.

```sh
make -j4
./build/dns-switcher
./build/dns-switcher --status
```

`--status` prints the selected connection and resolver state as JSON and exits. Run `make install` for a per-user binary, desktop entry, and tray icons. On Ryoku, launch it with **Super+Space** after installation. Run `make uninstall` to remove those files. Profile settings live in `$XDG_CONFIG_HOME/dns-switcher/profiles.json` or `~/.config/dns-switcher/profiles.json`.

## Tray workflow

1. Open **Добавить DNS…** to save an IPv4, IPv6, or DNS-over-TLS profile.
2. Select **Применить** to switch, or **DNS роутера** to restore the resolver settings supplied by the network.
3. Open **Управление… → Диагностика** to inspect resolver state and probe the selected profile. If multiple physical links are active, select the target connection in settings.

Optional failover is off by default. After repeated system resolver failures, it tests the next configured profiles and then tries network-provided DNS. The app pauses failover when a competing DNS route is detected.

## Tests

```sh
make test
desktop-file-validate packaging/org.ryoku.DnsSwitcher.desktop
```

The test suite includes profile editing, resolver probes, and a simulated D-Bus environment. It also needs Python 3 with PyGObject, OpenSSL, and `dbus-run-session`. The [tray smoke test](tests/tray_smoke.py) uses a graphical session. The [management smoke test](tests/management_smoke.sh) additionally uses Weston and AT-SPI.
