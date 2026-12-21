"""Local, best-effort interface and socket metadata. No network requests."""

import ctypes
import ntpath
import platform
import socket
import struct
import time
from ipaddress import AddressValueError, IPv4Address


def ipv4(value):
    try:
        address = IPv4Address(value)
    except (AddressValueError, ValueError, TypeError):
        return None
    if address.is_unspecified or address.is_multicast or int(address) == 0xFFFFFFFF:
        return None
    return str(address)


def interface_info(device, routes):
    """Use only the selected adapter, never an unrelated system default."""
    addresses = {x for ip in device.ips.get(4, []) if (x := ipv4(ip))}
    if not addresses:
        return None
    defaults = [
        (metric, output, gw)
        for net, mask, gw, name, output, metric in routes
        if net == 0
        and mask == 0
        and name == device.network_name
        and output in addresses
        and ipv4(gw)
        and gw != output
    ]
    default = min(defaults, default=None)
    home = (
        default[1]
        if default
        else (device.ip if device.ip in addresses else min(addresses))
    )
    return home, default[2] if default else None


def process_name(path):
    """Keep the file name only. Reject unreadable or unsafe display strings."""
    name = ntpath.basename(path)
    if (
        not name
        or len(name) > 100
        or not name.isprintable()
        or any(c in name for c in '/\\:<>"|?*')
        or name in (".", "..")
    ):
        return None
    return name


def socket_owners(raw, address):
    # MIB_TCPTABLE_OWNER_PID has a DWORD count followed by 6-DWORD IPv4
    # rows. Port numbers use the low 16 bits in network byte order.
    if len(raw) < 4:
        raise ValueError("Short TCP table")
    (count,) = struct.unpack_from("<I", raw)
    if count > (len(raw) - 4) // 24:
        raise ValueError("Truncated TCP table")
    owners = {}
    for i in range(count):
        state, local, lp, remote, rp, pid = struct.unpack_from(
            "<I4sI4sII", raw, 4 + i * 24
        )
        if state not in (3, 4, 5, 6, 7, 8, 9, 10) or not pid:
            continue
        if socket.inet_ntoa(local) != address:
            continue
        key = (
            socket.ntohs(lp & 0xFFFF),
            socket.inet_ntoa(remote),
            socket.ntohs(rp & 0xFFFF),
        )
        owners[key] = pid if owners.get(key, pid) == pid else None
    return owners


class WindowsSockets:
    def __init__(self):
        from ctypes import wintypes as w

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        ip = ctypes.WinDLL("iphlpapi", use_last_error=True)
        self.table = ip.GetExtendedTcpTable
        self.table.argtypes = [
            w.LPVOID,
            ctypes.POINTER(w.DWORD),
            w.BOOL,
            w.ULONG,
            ctypes.c_int,
            w.ULONG,
        ]
        self.table.restype = w.DWORD
        self.open = kernel.OpenProcess
        self.open.argtypes = [w.DWORD, w.BOOL, w.DWORD]
        self.open.restype = w.HANDLE
        self.query = kernel.QueryFullProcessImageNameW
        self.query.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
        self.query.restype = w.BOOL
        self.close = kernel.CloseHandle
        self.close.argtypes = [w.HANDLE]
        self.close.restype = w.BOOL

    def snapshot(self, address):
        size = ctypes.c_ulong(32768)
        for _ in range(3):
            if not 4 <= size.value <= 8 * 1024 * 1024:
                break
            buf = ctypes.create_string_buffer(size.value)
            # AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS
            err = self.table(buf, ctypes.byref(size), False, socket.AF_INET, 4, 0)
            if not err:
                return socket_owners(buf.raw, address)
            if err != 122:  # ERROR_INSUFFICIENT_BUFFER
                break
        raise OSError("Windows TCP table unavailable")

    def name(self, pid):
        handle = self.open(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            cap = ctypes.c_ulong(32768)
            buf = ctypes.create_unicode_buffer(cap.value)
            if self.query(handle, 0, buf, ctypes.byref(cap)):
                return process_name(buf.value)
            return None
        finally:
            self.close(handle)


class InterfaceContext:
    """Capture metadata only from live packets, before short sockets disappear."""

    def __init__(self, address, gateway, apps=False):
        system = platform.system()
        self.base = dict(
            address=address,
            gateway=gateway,
            platform=system if system in ("Windows", "Linux", "Darwin") else "Other",
        )
        self.backend = None
        self.mode = "off"
        if apps:
            self.mode = "unsupported"
            if system == "Windows":
                try:
                    self.backend = WindowsSockets()
                    self.mode = "unmatched"
                except (OSError, AttributeError):
                    self.mode = "unavailable"
        self.next_read = 0
        self.owners = {}
        self.names = {}

    def observe(self, flow):
        local = self.base["address"]
        meta = flow.setdefault("identity", self.base.copy())
        if local not in (flow["src"], flow["dst"]) or flow["src"] == flow["dst"]:
            meta["lookup"] = "other"
            return
        if flow["proto"] != "TCP":
            meta["lookup"] = "datagram"
            return
        if not self.backend:
            meta["lookup"] = self.mode
            return
        if meta.get("app") or time.monotonic() < flow.get("next_lookup", 0):
            return
        # Bound table reads irrespective of traffic rate. Only query a matched
        # process. No executable paths, local ephemeral ports or PIDs leave here.
        now = time.monotonic()
        if now >= self.next_read:
            self.next_read = now + 0.75
            self.names.clear()
            self.owners.clear()
            try:
                self.owners = self.backend.snapshot(local)
                self.mode = "unmatched"
            except (OSError, ValueError):
                self.mode = "unavailable"
                self.next_read = now + 10
        flow["next_lookup"] = self.next_read
        meta["lookup"] = self.mode
        key = (
            (flow["sport"], flow["dst"], flow["dport"])
            if flow["src"] == local
            else (flow["dport"], flow["src"], flow["sport"])
        )
        pid = self.owners.get(key)
        if pid:
            if pid not in self.names:
                try:
                    self.names[pid] = self.backend.name(pid)
                except OSError:
                    self.names[pid] = None
            if self.names[pid]:
                meta.update(app=self.names[pid], lookup="matched")
            else:
                meta["lookup"] = "restricted"
