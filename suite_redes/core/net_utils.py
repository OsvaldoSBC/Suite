"""Utilidades de red nativas de Windows via ctypes (iphlpapi.dll).

Provee detección de interfaces IPv4 activas, resolución ARP via SendARP
y lectura de la tabla ARP del sistema sin requerir Npcap ni drivers externos.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import socket
import struct
import time
from typing import Optional


ERROR_BUFFER_OVERFLOW = 111
NO_ERROR = 0
MAX_ADAPTER_NAME_LENGTH = 256
MAX_ADAPTER_DESCRIPTION_LENGTH = 128
MAX_ADAPTER_ADDRESS_LENGTH = 8

MIB_IF_TYPE_OTHER = 1
MIB_IF_TYPE_ETHERNET = 6
IF_TYPE_IEEE80211 = 71


class _IP_ADDRESS_STRING(ctypes.Structure):
    _fields_ = [("String", ctypes.c_char * 16)]


class _IP_ADDR_STRING(ctypes.Structure):
    pass


_IP_ADDR_STRING._fields_ = [
    ("Next", ctypes.POINTER(_IP_ADDR_STRING)),
    ("IpAddress", _IP_ADDRESS_STRING),
    ("IpMask", _IP_ADDRESS_STRING),
    ("Context", wintypes.DWORD),
]


class _IP_ADAPTER_INFO(ctypes.Structure):
    pass


_IP_ADAPTER_INFO._fields_ = [
    ("Next", ctypes.POINTER(_IP_ADAPTER_INFO)),
    ("ComboIndex", wintypes.DWORD),
    ("AdapterName", ctypes.c_char * (MAX_ADAPTER_NAME_LENGTH + 4)),
    ("Description", ctypes.c_char * (MAX_ADAPTER_DESCRIPTION_LENGTH + 4)),
    ("AddressLength", wintypes.UINT),
    ("Address", ctypes.c_ubyte * MAX_ADAPTER_ADDRESS_LENGTH),
    ("Index", wintypes.DWORD),
    ("Type", wintypes.UINT),
    ("DhcpEnabled", wintypes.UINT),
    ("CurrentIpAddress", ctypes.POINTER(_IP_ADDR_STRING)),
    ("IpAddressList", _IP_ADDR_STRING),
    ("GatewayList", _IP_ADDR_STRING),
    ("DhcpServer", _IP_ADDR_STRING),
    ("HaveWins", wintypes.BOOL),
    ("PrimaryWinsServer", _IP_ADDR_STRING),
    ("SecondaryWinsServer", _IP_ADDR_STRING),
    ("LeaseObtained", ctypes.c_int64),
    ("LeaseExpires", ctypes.c_int64),
]


class _MIB_IPNETROW(ctypes.Structure):
    _fields_ = [
        ("dwIndex", wintypes.DWORD),
        ("dwPhysAddrLen", wintypes.DWORD),
        ("bPhysAddr", ctypes.c_ubyte * 8),
        ("dwAddr", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
    ]


class _MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
    ]


class _MIB_UDPROW(ctypes.Structure):
    _fields_ = [
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
    ]


@dataclass(frozen=True)
class NetworkInterface:
    """Representa una interfaz de red IPv4 activa en Windows."""

    index: int
    name: str
    description: str
    ip: str
    mask: str
    gateway: str
    mac: str
    if_type: int

    @property
    def prefix(self) -> int:
        """Devuelve el prefijo CIDR correspondiente a la máscara."""
        return ipaddress.IPv4Network(f"0.0.0.0/{self.mask}").prefixlen

    @property
    def network_cidr(self) -> str:
        """Devuelve la subred actual en formato CIDR (ej. 192.168.1.0/24)."""
        iface = ipaddress.IPv4Interface(f"{self.ip}/{self.mask}")
        return str(iface.network)

    @property
    def mac_bytes(self) -> bytes:
        return mac_str_to_bytes(self.mac)

    @property
    def ip_bytes(self) -> bytes:
        return socket.inet_aton(self.ip)

    @property
    def label(self) -> str:
        short = self.description[:42]
        return f"{short} — {self.ip}/{self.prefix}"


def format_mac(raw: bytes) -> str:
    """Formatea 6 bytes como dirección MAC hexadecimal en mayúsculas."""
    return ":".join(f"{b:02X}" for b in raw[:6])


def mac_str_to_bytes(mac: str) -> bytes:
    """Convierte una cadena MAC (con ':' o '-') en 6 bytes."""
    clean = mac.replace(":", "").replace("-", "").replace(".", "").strip()
    if len(clean) != 12:
        raise ValueError(f"Dirección MAC inválida: {mac!r}")
    return bytes.fromhex(clean)


def ip_to_win32_ulong(ip: str) -> int:
    """Convierte una IPv4 string al formato ULONG (IPAddr) esperado por iphlpapi."""
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def win32_ulong_to_ip(val: int) -> str:
    """Convierte un ULONG (IPAddr) de iphlpapi a string IPv4."""
    return socket.inet_ntoa(struct.pack("<I", val & 0xFFFFFFFF))


def _get_iphlpapi():
    dll = ctypes.WinDLL("iphlpapi")
    dll.SendARP.argtypes = [
        wintypes.ULONG,
        wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
    ]
    dll.SendARP.restype = wintypes.DWORD
    dll.GetAdaptersInfo.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
    ]
    dll.GetAdaptersInfo.restype = wintypes.DWORD
    dll.GetIpNetTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
        wintypes.BOOL,
    ]
    dll.GetIpNetTable.restype = wintypes.DWORD
    dll.FlushIpNetTable.argtypes = [wintypes.DWORD]
    dll.FlushIpNetTable.restype = wintypes.DWORD
    dll.GetTcpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
    dll.GetTcpTable.restype = wintypes.DWORD
    dll.GetUdpTable.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
    dll.GetUdpTable.restype = wintypes.DWORD
    return dll


def list_active_interfaces() -> list[NetworkInterface]:
    """Lista las interfaces IPv4 activas con IP válida y MAC de 6 bytes."""
    dll = _get_iphlpapi()
    buf_len = wintypes.ULONG(0)
    res = dll.GetAdaptersInfo(None, ctypes.byref(buf_len))
    if res not in (NO_ERROR, ERROR_BUFFER_OVERFLOW) or buf_len.value == 0:
        return []

    buf = ctypes.create_string_buffer(buf_len.value)
    res = dll.GetAdaptersInfo(buf, ctypes.byref(buf_len))
    if res != NO_ERROR:
        return []

    interfaces: list[NetworkInterface] = []
    ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_INFO))
    while ptr:
        info = ptr.contents
        ip_str = info.IpAddressList.IpAddress.String.decode("ascii", errors="ignore").strip()
        mask_str = info.IpAddressList.IpMask.String.decode("ascii", errors="ignore").strip()
        gw_str = info.GatewayList.IpAddress.String.decode("ascii", errors="ignore").strip()
        mac_len = int(info.AddressLength)

        if ip_str and ip_str != "0.0.0.0" and mask_str and mac_len == 6:
            mac_raw = bytes(info.Address[:6])
            interfaces.append(
                NetworkInterface(
                    index=int(info.Index),
                    name=info.AdapterName.decode("utf-8", errors="ignore").strip(),
                    description=info.Description.decode("utf-8", errors="ignore").strip(),
                    ip=ip_str,
                    mask=mask_str,
                    gateway=gw_str if gw_str and gw_str != "0.0.0.0" else "—",
                    mac=format_mac(mac_raw),
                    if_type=int(info.Type),
                )
            )
        ptr = info.Next

    # Prioriza interfaces que tienen puerta de enlace configurada (redes activas).
    interfaces.sort(key=lambda i: (i.gateway == "—", i.if_type not in (MIB_IF_TYPE_ETHERNET, IF_TYPE_IEEE80211), i.index))
    return interfaces


def resolve_mac_sendarp(target_ip: str, src_ip: Optional[str] = None) -> tuple[Optional[bytes], float, int]:
    """Resuelve la dirección MAC de target_ip usando la API nativa SendARP de Windows.

    Retorna (mac_bytes | None, elapsed_ms, win32_error_code).
    """
    dll = _get_iphlpapi()
    dest = ip_to_win32_ulong(target_ip)
    src = ip_to_win32_ulong(src_ip) if src_ip else 0
    mac_buf = (ctypes.c_ubyte * 8)()
    phy_len = wintypes.ULONG(8)

    t0 = time.perf_counter()
    err = dll.SendARP(dest, src, ctypes.byref(mac_buf), ctypes.byref(phy_len))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if err == NO_ERROR and phy_len.value >= 6:
        return bytes(mac_buf[:6]), elapsed_ms, int(err)
    return None, elapsed_ms, int(err)


def get_arp_table() -> list[dict[str, str]]:
    """Lee la caché ARP actual del sistema operativo (equivalente a `arp -a`)."""
    dll = _get_iphlpapi()
    size = wintypes.ULONG(0)
    dll.GetIpNetTable(None, ctypes.byref(size), True)
    if size.value == 0:
        return []

    buf = ctypes.create_string_buffer(size.value)
    res = dll.GetIpNetTable(buf, ctypes.byref(size), True)
    if res != NO_ERROR:
        return []

    num_entries = struct.unpack_from("<I", buf.raw, 0)[0]
    row_size = ctypes.sizeof(_MIB_IPNETROW)
    type_names = {1: "Otro", 2: "Inválido", 3: "Dinámica", 4: "Estática"}
    rows: list[dict[str, str]] = []

    offset = 4
    for _ in range(num_entries):
        if offset + row_size > len(buf.raw):
            break
        row = _MIB_IPNETROW.from_buffer_copy(buf.raw, offset)
        offset += row_size
        if row.dwPhysAddrLen == 6:
            rows.append(
                {
                    "ip": win32_ulong_to_ip(row.dwAddr),
                    "mac": format_mac(bytes(row.bPhysAddr[:6])),
                    "tipo": type_names.get(int(row.dwType), str(row.dwType)),
                    "indice": str(int(row.dwIndex)),
                }
            )
    return rows


def flush_arp_cache(if_index: int) -> tuple[bool, str]:
    """Intenta limpiar la caché ARP de la interfaz en Windows (requiere administrador)."""
    dll = _get_iphlpapi()
    err = int(dll.FlushIpNetTable(wintypes.DWORD(if_index)))
    if err == NO_ERROR:
        return True, "Caché ARP limpiada antes del escaneo."
    if err == 5:
        return False, "Sin permisos de administrador para limpiar caché (se continúa normalmente)."
    return False, f"No se pudo limpiar caché (código {err}); se continúa normalmente."


def wake_probe_udp(target_ip: str) -> None:
    """Envía un datagrama UDP efímero para estimular la resolución ARP en equipos lentos."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.05)
        sock.sendto(b"\x00", (target_ip, 9))
    except OSError:
        pass
    finally:
        sock.close()


def resolve_hostname_safe(target_ip: str) -> str:
    """Intenta obtener el nombre local de un host sin lanzar excepción."""
    try:
        host, _ = socket.getnameinfo((target_ip, 0), socket.NI_NOFQDN)
        return "" if host == target_ip else host
    except OSError:
        return ""


def get_local_listening_ports() -> list[dict[str, object]]:
    """Lee los puertos locales en escucha TCP (LISTEN) y UDP activos en Windows."""
    dll = _get_iphlpapi()
    entries: list[dict[str, object]] = []
    seen: set[tuple[str, str, int]] = set()

    # Puertos TCP en escucha (MIB_TCP_STATE_LISTEN == 2)
    sz_tcp = wintypes.ULONG(0)
    dll.GetTcpTable(None, ctypes.byref(sz_tcp), True)
    if sz_tcp.value > 0:
        buf = ctypes.create_string_buffer(sz_tcp.value)
        if dll.GetTcpTable(buf, ctypes.byref(sz_tcp), True) == NO_ERROR:
            n = struct.unpack_from("<I", buf.raw, 0)[0]
            row_sz = ctypes.sizeof(_MIB_TCPROW)
            off = 4
            for _ in range(n):
                if off + row_sz > len(buf.raw):
                    break
                row = _MIB_TCPROW.from_buffer_copy(buf.raw, off)
                off += row_sz
                if row.dwState == 2:
                    ip_str = win32_ulong_to_ip(row.dwLocalAddr)
                    port = int(socket.ntohs(row.dwLocalPort & 0xFFFF))
                    key = ("TCP", ip_str, port)
                    if key not in seen:
                        seen.add(key)
                        entries.append({"protocol": "TCP", "ip": ip_str, "port": port, "state": "LISTEN"})

    # Puertos UDP enlazados localmente
    sz_udp = wintypes.ULONG(0)
    dll.GetUdpTable(None, ctypes.byref(sz_udp), True)
    if sz_udp.value > 0:
        buf_u = ctypes.create_string_buffer(sz_udp.value)
        if dll.GetUdpTable(buf_u, ctypes.byref(sz_udp), True) == NO_ERROR:
            n_u = struct.unpack_from("<I", buf_u.raw, 0)[0]
            row_sz_u = ctypes.sizeof(_MIB_UDPROW)
            off = 4
            for _ in range(n_u):
                if off + row_sz_u > len(buf_u.raw):
                    break
                row = _MIB_UDPROW.from_buffer_copy(buf_u.raw, off)
                off += row_sz_u
                ip_str = win32_ulong_to_ip(row.dwLocalAddr)
                port = int(socket.ntohs(row.dwLocalPort & 0xFFFF))
                key = ("UDP", ip_str, port)
                if key not in seen:
                    seen.add(key)
                    entries.append({"protocol": "UDP", "ip": ip_str, "port": port, "state": "ABIERTO"})

    entries.sort(key=lambda e: (int(e["port"]), str(e["protocol"]), str(e["ip"])))
    return entries
