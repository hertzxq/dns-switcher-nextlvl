import ipaddress
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

from gi.repository import Gio, GLib


NM = "org.freedesktop.NetworkManager"
NM_PATH = "/org/freedesktop/NetworkManager"
RESOLVE = "org.freedesktop.resolve1"
RESOLVE_PATH = "/org/freedesktop/resolve1"
DEVICE = "/device/2"
ACTIVE = "/active/2"
SETTINGS = "/settings/1"
LINK = "/link/2"
CHECKPOINT = "/checkpoint/1"
UUID = "81f0a141-1642-33fb-b248-b0ff4de862da"
V = GLib.Variant
shutdown_test = "--shutdown" in sys.argv
physical_iface = "enp7s0"
if shutdown_test and not Path(f"/sys/class/net/{physical_iface}/device").exists():
    physical_iface = next(path.parent.name for path in Path("/sys/class/net").glob("*/device"))
physical_index = socket.if_nametoindex(physical_iface) if shutdown_test else 2
vpn_index = physical_index + 1

assert os.environ["DBUS_SESSION_BUS_ADDRESS"] != os.environ.get("DBUS_SYSTEM_BUS_ADDRESS")
bus = Gio.bus_get_sync(Gio.BusType.SESSION)
for name in (NM, RESOLVE) + (("org.freedesktop.portal.Desktop",) if shutdown_test else ()):
    result = bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                           "RequestName", V("(su)", (name, 4)), None, Gio.DBusCallFlags.NONE, 1500)
    assert result.unpack() == (1,)

original = V("a{sa{sv}}", {
    "connection": {"uuid": V("s", UUID), "id": V("s", "Wired connection 1")},
    "ipv4": {"method": V("s", "auto"), "address-data": V("aa{sv}", [
        {"address": V("s", "192.168.1.50"), "prefix": V("u", 24)},
    ])},
    "ipv6": {"method": V("s", "auto"), "route-data": V("aa{sv}", [
        {"dest": V("s", "2001:db8::"), "prefix": V("u", 32)},
    ])},
})
saved, applied = original, original
saved_version, applied_version = 3, 7
snapshot = None
errors = []
events = []
tray_owner = None
clicked = False


def register(path, interface, properties=None, methods=None):
    properties = properties or {}
    methods = methods or {}
    xml = [f'<node><interface name="{interface}">']
    for prop, (signature, _value) in properties.items():
        xml.append(f'<property name="{prop}" type="{signature}" access="read"/>')
    for method, (inputs, outputs, _callback) in methods.items():
        xml.append(f'<method name="{method}">')
        for direction, args in (("in", inputs), ("out", outputs)):
            for arg in args:
                xml.append(f'<arg type="{arg}" direction="{direction}"/>')
        xml.append("</method>")
    xml.append("</interface></node>")
    info = Gio.DBusNodeInfo.new_for_xml("".join(xml))

    def call(_connection, _sender, _path, _interface, method, params, invocation):
        try:
            _inputs, outputs, callback = methods[method]
            result = callback(params, invocation)
            if result is None:
                return  # The shutdown test answers Reapply asynchronously.
            if isinstance(result, tuple):
                result = V("(" + "".join(outputs) + ")", result)
            invocation.return_value(result)
        except Exception as error:
            errors.append(f"{method}: {type(error).__name__}: {error}")
            invocation.return_dbus_error("org.example.TestFixture.Failed", str(error))

    def get(_connection, _sender, _path, _interface, prop):
        signature, value = properties[prop]
        return V(signature, value() if callable(value) else value)

    assert bus.register_object(path, info.interfaces[0], call, get, None)


def auth(invocation):
    assert invocation.get_message().get_flags() & Gio.DBusMessageFlags.ALLOW_INTERACTIVE_AUTHORIZATION


def create(params, invocation):
    global snapshot
    auth(invocation)
    assert params.unpack() == ([DEVICE], 120, 0)
    assert snapshot is None
    snapshot = (saved, applied)
    events.append("checkpoint")
    return (CHECKPOINT,)


def destroy(params, invocation):
    global snapshot
    auth(invocation)
    assert params.unpack() == (CHECKPOINT,) and snapshot is not None
    snapshot = None
    events.append("destroy")
    return ()


def rollback(params, invocation):
    global snapshot, saved, applied, saved_version, applied_version
    auth(invocation)
    assert params.unpack() == (CHECKPOINT,) and snapshot is not None
    saved, applied = snapshot
    saved_version += 1
    applied_version += 1
    snapshot = None
    events.append("rollback")
    return ({DEVICE: 0},)


def tls_settings(settings):
    body = settings.unpack()
    before = original.unpack()
    assert body["connection"] == {**before["connection"], "dns-over-tls": 2}
    assert body["ipv4"] == {
        **before["ipv4"], "dns-data": ["192.0.2.53#magic.example"], "ignore-auto-dns": True,
    }
    assert body["ipv6"] == {**before["ipv6"], "ignore-auto-dns": True}


def save(params, invocation):
    global saved, saved_version
    auth(invocation)
    _, flags, args = params.unpack()
    assert snapshot and flags == 0x40 and args == {"version-id": saved_version}
    settings = params.get_child_value(0)
    tls_settings(settings)
    saved = settings
    saved_version += 1
    events.append("save")
    return ({},)


def apply(params, invocation):
    global applied, applied_version
    auth(invocation)
    _, version, flags = params.unpack()
    assert snapshot and version == applied_version and flags == 0
    settings = params.get_child_value(0)
    if shutdown_test:
        body = settings.unpack()
        assert body["connection"]["dns-over-tls"] == 0
        assert not body["ipv4"]["ignore-auto-dns"] and not body["ipv6"]["ignore-auto-dns"]
    else:
        tls_settings(settings)
    applied = settings
    applied_version += 1
    events.append("apply")
    if shutdown_test:
        process.send_signal(signal.SIGTERM)

        def reapply_reply():
            invocation.return_value(V("()", ()))
            return False

        GLib.timeout_add(350, reapply_reply)
        return None
    return ()


def dns_over_tls():
    return "yes" if applied.unpack()["connection"].get("dns-over-tls") == 2 else "no"


def servers():
    if dns_over_tls() == "yes":
        return [(2, list(ipaddress.IPv4Address("192.0.2.53").packed), 853, "magic.example")]
    return [(2, list(ipaddress.IPv4Address("192.168.1.1").packed), 0, "")]


def query(params, _invocation):
    interface, name, family, flags = params.unpack()
    assert name == "example.com" and family == 2
    assert flags == (1 | 1 << 11 | 1 << 12 | 1 << 13 | 1 << 14 | 1 << 24)
    assert interface in (0, physical_index)
    events.append("scoped" if interface else "system")
    return ([(interface or vpn_index, 2, [192, 0, 2, 1])], name, 1 | 1 << 23)


register(NM_PATH, NM, {"ActiveConnections": ("ao", [ACTIVE, "/active/tun", "/active/virtual"])}, {
    "CheckpointCreate": (["ao", "u", "u"], ["o"], create),
    "CheckpointDestroy": (["o"], [], destroy),
    "CheckpointRollback": (["o"], ["a{su}"], rollback),
})
for active, device, conn_type, name in (
    (ACTIVE, DEVICE, "802-3-ethernet", "Wired connection 1"),
    ("/active/tun", "/device/tun", "tun", "tun_incy"),
    ("/active/virtual", "/device/virtual", "802-3-ethernet", "Virtual Ethernet"),
):
    register(active, NM + ".Connection.Active", {
        "State": ("u", 2), "Type": ("s", conn_type), "Vpn": ("b", False), "Devices": ("ao", [device]),
        "Uuid": ("s", UUID), "Id": ("s", name), "Connection": ("o", SETTINGS),
    })
for device, active, iface in ((DEVICE, ACTIVE, physical_iface), ("/device/virtual", "/active/virtual", "veth0")):
    register(device, NM + ".Device", {
        "Interface": ("s", iface), "DeviceType": ("u", 1), "Managed": ("b", True),
        "State": ("u", 100), "IpInterface": ("s", iface), "ActiveConnection": ("o", active),
    }, {
        "GetAppliedConnection": (["u"], ["a{sa{sv}}", "t"],
                                 lambda *_: V.new_tuple(applied, V("t", applied_version))),
        "Reapply": (["a{sa{sv}}", "t", "u"], [], apply),
    })
register(SETTINGS, NM + ".Settings.Connection", {"VersionId": ("t", lambda: saved_version)}, {
    "GetSettings": ([], ["a{sa{sv}}"], lambda *_: V.new_tuple(saved)),
    "Update2": (["a{sa{sv}}", "u", "a{sv}"], ["a{sv}"], save),
})
register(RESOLVE_PATH, RESOLVE + ".Manager", {
    "Domains": ("a(isb)", lambda: [] if "rollback" in events else [(vpn_index, ".", True)]),
    "DNS": ("a(iiay)", [(physical_index, 2, [192, 168, 1, 1]), (vpn_index, 2, [198, 18, 0, 2])]),
}, {
    "GetLink": (["i"], ["o"], lambda params, _: (LINK if params.unpack() == (physical_index,) else "/link/vpn",)),
    "ResolveHostname": (["i", "s", "i", "t"], ["a(iiay)", "s", "t"], query),
})
register(LINK, RESOLVE + ".Link", {"DNSOverTLS": ("s", dns_over_tls), "DNSEx": ("a(iayqs)", servers)})
register("/link/vpn", RESOLVE + ".Link", {"DefaultRoute": ("b", True)})

loop = GLib.MainLoop()


def register_tray(params, invocation):
    global tray_owner
    tray_owner = invocation.get_sender()
    assert params.unpack()[0]
    return ()


def use_tray():
    global clicked
    if not tray_owner or clicked:
        return
    menu = bus.call_sync(tray_owner, "/StatusNotifierItem", "org.freedesktop.DBus.Properties",
                         "Get", V("(ss)", ("org.kde.StatusNotifierItem", "Menu")), None,
                         Gio.DBusCallFlags.NONE, 1500).unpack()[0]
    layout = bus.call_sync(tray_owner, menu, "com.canonical.dbusmenu", "GetLayout",
                           V("(iias)", (0, 1, [])), None, Gio.DBusCallFlags.NONE, 1500).unpack()[1]
    if not any(props.get("label", "").startswith("Текущий DNS: DNS роутера") for _, props, _ in layout[2]):
        return
    router = [item for item, props, _ in layout[2]
              if props.get("label") == "DNS роутера" and props.get("enabled", True)]
    if router:
        bus.call_sync(tray_owner, menu, "com.canonical.dbusmenu", "Event",
                      V("(isvu)", (router[0], "clicked", V("i", 0), 0)), None,
                      Gio.DBusCallFlags.NONE, 1500)
        clicked = True


def poll():
    if process.poll() is not None:
        loop.quit()
        return False
    if shutdown_test:
        try:
            use_tray()
        except Exception as error:
            errors.append(str(error))
            process.kill()
    return True


def timeout():
    process.kill()
    errors.append("Private D-Bus fixture timed out.")
    loop.quit()
    return False


with tempfile.TemporaryDirectory() as temporary:
    if shutdown_test:
        watcher = "org.kde.StatusNotifierWatcher"
        bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                      "RequestName", V("(su)", (watcher, 4)), None, Gio.DBusCallFlags.NONE, 1500)
        register("/StatusNotifierWatcher", watcher, {
            "IsStatusNotifierHostRegistered": ("b", True), "RegisteredStatusNotifierItems": ("as", []),
            "ProtocolVersion": ("i", 0),
        }, {"RegisterStatusNotifierItem": (["s"], [], register_tray)})
        runtime = Path(temporary) / "runtime"
        runtime.mkdir(mode=0o700)
        wayland = Path(os.environ["XDG_RUNTIME_DIR"]) / os.environ["WAYLAND_DISPLAY"]
        env = {**os.environ, "DBUS_SYSTEM_BUS_ADDRESS": os.environ["DBUS_SESSION_BUS_ADDRESS"],
               "XDG_CONFIG_HOME": temporary, "XDG_RUNTIME_DIR": str(runtime),
               "WAYLAND_DISPLAY": str(wayland), "QT_QPA_PLATFORM": "wayland"}
        process = subprocess.Popen(["./build/dns-switcher"], env=env)
    else:
        process = subprocess.Popen(["./build/tests", "--wire"])
    GLib.timeout_add(30, poll)
    GLib.timeout_add_seconds(12, timeout)
    loop.run()
    assert process.wait() == 0, errors
    assert not errors, errors
    if shutdown_test:
        assert clicked and events == ["checkpoint", "apply", "rollback"], events
        assert snapshot is None and saved == original and applied == original
        print("PASS Wayland tray shutdown while a private D-Bus DNS change was pending")
    else:
        assert events == ["checkpoint", "apply", "scoped", "system", "save", "rollback", "checkpoint", "destroy"], events
