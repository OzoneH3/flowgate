"""Private, headless StatusNotifier host for the disposable KWin test bus."""
from pathlib import Path
import os
import socket
import dbus
import dbus.service
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

WATCHER = "org.kde.StatusNotifierWatcher"
PROPERTIES = "org.freedesktop.DBus.Properties"
ITEM = "org.kde.StatusNotifierItem"


class Tray(dbus.service.Object):
    def __init__(self, bus):
        self.items = []
        self.bus = bus
        self.name = dbus.service.BusName(WATCHER, bus, do_not_queue=True)
        super().__init__(self.name, "/StatusNotifierWatcher")

    @dbus.service.method(PROPERTIES, in_signature="s", out_signature="a{sv}")
    def GetAll(self, interface):
        if interface != WATCHER:
            raise ValueError("unexpected interface")
        return {"ProtocolVersion": dbus.Int32(0),
                "IsStatusNotifierHostRegistered": dbus.Boolean(True),
                "RegisteredStatusNotifierItems": dbus.Array(self.items, signature="s")}

    @dbus.service.method(PROPERTIES, in_signature="ss", out_signature="v")
    def Get(self, interface, name):
        return self.GetAll(interface)[name]

    @dbus.service.signal(WATCHER, signature="s")
    def StatusNotifierItemRegistered(self, key):
        pass

    @dbus.service.method(WATCHER, in_signature="s", out_signature="", sender_keyword="sender")
    def RegisterStatusNotifierItem(self, item, sender=None):
        service, path = (sender, item) if item.startswith("/") else (item, "/StatusNotifierItem")
        if self.bus.get_name_owner(service) != sender:
            raise ValueError("unexpected item owner")
        key = str(service + path)
        if key not in self.items:
            self.items.append(key)
            self.StatusNotifierItemRegistered(key)
        print("registered", key, flush=True)
        Path("registered").write_text(service + " " + path)


if __name__ == "__main__":
    if (socket.gethostname() != "fg16-ui" or Path.cwd() != Path("/work")
            or os.environ.get("DBUS_SESSION_BUS_ADDRESS") != "unix:path=/work/run/dbus"):
        raise SystemExit("isolated desktop only")
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    host = dbus.service.BusName("org.kde.StatusNotifierHost.FlowGateTest", bus, do_not_queue=True)
    tray = Tray(bus)
    Path("watcher-ready").touch()
    GLib.MainLoop().run()
