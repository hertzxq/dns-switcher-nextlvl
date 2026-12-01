import os
import subprocess
import tempfile
import time
from pathlib import Path

from gi.repository import Gio, GLib


bus = Gio.bus_get_sync(Gio.BusType.SESSION)
watcher = "org.kde.StatusNotifierWatcher"
item = "org.kde.StatusNotifierItem"
properties = "org.freedesktop.DBus.Properties"
V = GLib.Variant


def call(destination, path, interface, method, args):
    return bus.call_sync(destination, path, interface, method, args, None,
                         Gio.DBusCallFlags.NONE, 1500).unpack()


def prop(destination, path, interface, name):
    return call(destination, path, properties, "Get", V("(ss)", (interface, name)))[0]


with tempfile.TemporaryDirectory() as config:
    runtime = Path(config) / "runtime"
    runtime.mkdir(mode=0o700)
    wayland = Path(os.environ["XDG_RUNTIME_DIR"]) / os.environ["WAYLAND_DISPLAY"]
    env = {**os.environ, "XDG_CONFIG_HOME": config, "XDG_RUNTIME_DIR": str(runtime),
           "WAYLAND_DISPLAY": str(wayland), "QT_QPA_PLATFORM": "wayland"}
    process = subprocess.Popen(["./build/dns-switcher"], env=env)
    try:
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            assert process.poll() is None, process.returncode
            for entry in prop(watcher, "/StatusNotifierWatcher", watcher, "RegisteredStatusNotifierItems"):
                destination, path = entry.split("/", 1)
                try:
                    pid = call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                               "GetConnectionUnixProcessID", V("(s)", (destination,)))[0]
                except GLib.Error:
                    continue
                if pid != process.pid:
                    continue
                path = "/" + path
                title = prop(destination, path, item, "Title")
                assert title in {"DNS Switcher", "dns-switcher"}, title
                pixmaps = prop(destination, path, item, "IconPixmap")
                assert any(width >= 16 and height >= 16 and len(data) == width * height * 4
                           for width, height, data in pixmaps), "No rendered tray status icon"
                menu = prop(destination, path, item, "Menu")
                _, layout = call(destination, menu, "com.canonical.dbusmenu", "GetLayout",
                                 V("(iias)", (0, 2, [])))
                labels = [props.get("label", "") for _, props, _ in layout[2]]
                assert {"DNS роутера", "Добавить DNS…", "Управление…", "Выход"}.issubset(labels), labels
                assert "Проверить серверы…" not in labels and "Открыть DNS Switcher" not in labels, labels
                assert sum(bool(label) for label in labels) == 5, labels
                _, manage, subitems = next(node for node in layout[2] if node[1].get("label") == "Управление…")
                assert not subitems and manage.get("children-display") != "submenu", manage
                if not any(props.get("enabled") is False for _, props, _ in layout[2]):
                    continue
                print("PASS Ryoku Wayland tray registration and exported menu")
                break
            else:
                time.sleep(0.1)
                continue
            break
        else:
            raise RuntimeError("DNS Switcher did not register its menu with the Wayland tray.")
    finally:
        if process.poll() is None:
            process.terminate()
        assert process.wait(timeout=10) == 0
