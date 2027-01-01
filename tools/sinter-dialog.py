#!/usr/bin/python3 -I
"""Run as the selected desktop user before starting interactive enforcement."""
import fcntl
import json
import os
from pathlib import Path
import socket
import struct

import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk


def show(conn, data):
    window = Gtk.Window(title="Sinter — execution approval")
    window.set_resizable(False)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    for side in ("top", "bottom", "start", "end"):
        getattr(box, "set_margin_" + side)(22)
    window.set_child(box)
    title = Gtk.Label(label="Allow this version to run?", xalign=0)
    title.add_css_class("title-2")
    box.append(title)
    # Escape controls, bidi overrides and embedded newlines in untrusted filenames.
    name = ascii(data["path"])
    if len(name) > 420:
        name = name[:200] + " … " + name[-200:]
    for text in [name, f'Account {data["uid"]}    Requesting PID {data["pid"]}',
                 'Verified publisher key SHA-256' if data['publisher'] else 'Unknown publisher',
                 data['publisher'] or 'No verified signature. Only allow code you trust.',
                 'Executable SHA-256', data["sha256"],
                 'Always allow saves this exact version for your account.']:
        label = Gtk.Label(label=text, xalign=0, selectable=True, wrap=True, max_width_chars=68)
        label.set_wrap_mode(2)
        box.append(label)
    row = Gtk.Box(spacing=10, homogeneous=True)
    box.append(row)
    finished = False

    def finish(choice):
        nonlocal finished
        if not finished:
            finished = True
            try:
                conn.sendall(choice)
            except OSError:
                pass
            conn.close()
            window.destroy()
        return False

    for title, choice in [("No", b"N"), ("Run once", b"1"), ("Always allow", b"A")]:
        button = Gtk.Button(label=title)
        button.connect("clicked", lambda _, value=choice: finish(value))
        row.append(button)
    window.connect("close-request", lambda *_: finish(b"N"))
    GLib.timeout_add_seconds(27, finish, b"N")
    window.present()


def accept(server, _condition):
    conn, _ = server.accept()
    try:
        conn.settimeout(1)
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise ValueError("expected system daemon")
        with conn.makefile("rb") as stream:
            data = json.loads(stream.readline(32768))
        if data["uid"] != os.getuid():
            raise ValueError("wrong account")
        if data.get("probe"):
            conn.sendall(b"R")
            conn.close()
        else:
            show(conn, data)
    except (OSError, ValueError, KeyError, TypeError):
        conn.close()
    return True


if __name__ == "__main__":
    if not os.getuid():
        raise SystemExit("Run as your desktop user, without sudo")
    if not Gtk.init_check() or Gdk.Display.get_default() is None:
        raise SystemExit("No graphical display available")
    path = Path(f"/run/user/{os.getuid()}/sinterd.sock")
    os.umask(0o077)
    # Only clean up a stale socket after excluding other agent instances.
    lock = path.with_suffix(".lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if path.is_socket():
        path.unlink()
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(path))
        try:
            server.listen(4)
            GLib.io_add_watch(server.fileno(), GLib.PRIORITY_DEFAULT, GLib.IO_IN,
                              lambda _, condition: accept(server, condition))
            GLib.MainLoop().run()
        except KeyboardInterrupt:
            pass
        finally:
            path.unlink(missing_ok=True)
