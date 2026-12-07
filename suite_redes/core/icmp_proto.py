"""Lógica compartida de paquetes IPv4 e ICMP para Ping y Tracert.

Construye byte a byte encabezados IPv4 (20 bytes) e ICMP (Echo Request,
Echo Reply y Time Exceeded), calcula y verifica el checksum RFC 1071,
aplica los 5 filtros de recepción sobre respuestas ICMP y ejecuta sondas
ICMP reales en Windows mediante iphlpapi.dll (IcmpSendEcho, sin Npcap).
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import ipaddress
import os
import socket
import struct
import time
from typing import Optional

from core.net_utils import win32_ulong_to_ip


IP_PROTO_ICMP = 1
ICMP_TYPE_ECHO_REPLY = 0
ICMP_TYPE_DEST_UNREACHABLE = 3
ICMP_TYPE_ECHO_REQUEST = 8
ICMP_TYPE_TIME_EXCEEDED = 11

DEFAULT_PING_PAYLOAD = b"SuiteRedes-ICMP-Echo-Data-32B!!"[:32]

# Códigos de estado de Windows iphlpapi / ICMP (IP_STATUS)
IP_STATUS_MESSAGES: dict[int, tuple[str, str]] = {
    0: ("Echo Reply (OK)", "Respuesta ICMP exitosa"),
    11001: ("Buffer demasiado pequeño", "IP_BUF_TOO_SMALL"),
    11002: ("Red inalcanzable", "ICMP Type 3 Code 0 - Net Unreachable"),
    11003: ("Host inalcanzable", "ICMP Type 3 Code 1 - Host Unreachable"),
    11004: ("Protocolo inalcanzable", "ICMP Type 3 Code 2 - Protocol Unreachable"),
    11005: ("Puerto inalcanzable", "ICMP Type 3 Code 3 - Port Unreachable"),
    11007: ("Opción IP inválida", "IP_BAD_OPTION"),
    11010: ("Tiempo de espera agotado", "Request Timed Out"),
    11011: ("Ruta inválida", "IP_BAD_ROUTE"),
    11013: ("TTL expirado en tránsito", "ICMP Type 11 Code 0 - Time Exceeded"),
    11014: ("TTL expirado en reensamblado", "ICMP Type 11 Code 1 - Fragment Reassembly"),
    11015: ("Error de parámetro IP", "ICMP Type 12 - Parameter Problem"),
    11018: ("Destino inválido", "IP_BAD_DESTINATION"),
    11050: ("Fallo general ICMP", "IP_GENERAL_FAILURE"),
}


class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", wintypes.DWORD),
        ("Status", wintypes.ULONG),
        ("RoundTripTime", wintypes.ULONG),
        ("DataSize", wintypes.USHORT),
        ("Reserved", wintypes.USHORT),
        ("Data", ctypes.c_void_p),
        ("Options", _IP_OPTION_INFORMATION),
    ]


@dataclass(frozen=True)
class IcmpFilterCheck:
    """Resultado de uno de los 5 filtros de validación sobre la respuesta ICMP."""

    name: str
    expected: str
    observed: str
    passed: bool


@dataclass(frozen=True)
class IcmpProbeResult:
    """Resultado completo de una sonda ICMP Echo (Ping o Tracert)."""

    success: bool
    status_code: int
    status_label: str
    target_ip: str
    responder_ip: Optional[str]
    rtt_ms: Optional[float]
    reply_ttl: Optional[int]
    sent_ttl: int
    identifier: int
    sequence: int
    payload_size: int
    request_packet: bytes
    reply_packet: Optional[bytes]
    filters: list[IcmpFilterCheck]


def _get_icmp_dll():
    dll = ctypes.WinDLL("iphlpapi", use_last_error=True)
    dll.IcmpCreateFile.argtypes = []
    dll.IcmpCreateFile.restype = wintypes.HANDLE
    dll.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    dll.IcmpCloseHandle.restype = wintypes.BOOL
    dll.IcmpSendEcho.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.WORD,
        ctypes.POINTER(_IP_OPTION_INFORMATION),
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    dll.IcmpSendEcho.restype = wintypes.DWORD
    return dll


def resolve_target_host(target: str) -> tuple[str, str]:
    """Resuelve un nombre de dominio o IPv4 a (entrada_limpia, ipv4_str)."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Ingresa una dirección IPv4 o nombre de host.")
    try:
        addr = ipaddress.IPv4Address(cleaned)
        return cleaned, str(addr)
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(cleaned)
        ipaddress.IPv4Address(resolved)
        return cleaned, resolved
    except OSError as exc:
        raise ValueError(f"No se pudo resolver el host '{cleaned}': {exc}") from exc


def compute_checksum(data: bytes) -> int:
    """Calcula el checksum RFC 1071 (complemento a 1 de palabras de 16 bits)."""
    if len(data) % 2 == 1:
        data = data + b"\x00"
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) | data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_icmp_echo_packet(
    icmp_type: int,
    code: int,
    identifier: int,
    sequence: int,
    payload: bytes,
) -> bytes:
    """Construye un mensaje ICMP Echo Request (8) o Echo Reply (0) con checksum real."""
    header_zero = struct.pack(
        "!BBHHH",
        icmp_type & 0xFF,
        code & 0xFF,
        0,
        identifier & 0xFFFF,
        sequence & 0xFFFF,
    )
    raw = header_zero + payload
    csum = compute_checksum(raw)
    header = struct.pack(
        "!BBHHH",
        icmp_type & 0xFF,
        code & 0xFF,
        csum,
        identifier & 0xFFFF,
        sequence & 0xFFFF,
    )
    return header + payload


def build_icmp_echo_request(identifier: int, sequence: int, payload: bytes = DEFAULT_PING_PAYLOAD) -> bytes:
    """Construye un mensaje ICMP Echo Request (Type 8, Code 0)."""
    return build_icmp_echo_packet(ICMP_TYPE_ECHO_REQUEST, 0, identifier, sequence, payload)


def build_icmp_echo_reply(identifier: int, sequence: int, payload: bytes = DEFAULT_PING_PAYLOAD) -> bytes:
    """Construye un mensaje ICMP Echo Reply (Type 0, Code 0)."""
    return build_icmp_echo_packet(ICMP_TYPE_ECHO_REPLY, 0, identifier, sequence, payload)


def build_icmp_time_exceeded(original_ip_packet: bytes, code: int = 0) -> bytes:
    """Construye un mensaje ICMP Time Exceeded (Type 11) con los primeros 28 bytes del paquete original."""
    excerpt = original_ip_packet[:28]
    header_zero = struct.pack("!BBHI", ICMP_TYPE_TIME_EXCEEDED, code & 0xFF, 0, 0)
    csum = compute_checksum(header_zero + excerpt)
    header = struct.pack("!BBHI", ICMP_TYPE_TIME_EXCEEDED, code & 0xFF, csum, 0)
    return header + excerpt


def build_icmp_dest_unreachable(original_ip_packet: bytes, code: int = 1) -> bytes:
    """Construye un mensaje ICMP Destination Unreachable (Type 3) con los primeros 28 bytes."""
    excerpt = original_ip_packet[:28]
    header_zero = struct.pack("!BBHI", ICMP_TYPE_DEST_UNREACHABLE, code & 0xFF, 0, 0)
    csum = compute_checksum(header_zero + excerpt)
    header = struct.pack("!BBHI", ICMP_TYPE_DEST_UNREACHABLE, code & 0xFF, csum, 0)
    return header + excerpt


def build_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    protocol: int,
    ttl: int,
    payload: bytes,
    identification: int = 1,
) -> bytes:
    """Construye un datagrama IPv4 (encabezado de 20 bytes con checksum) + payload."""
    ver_ihl = 0x45
    tos = 0
    total_len = 20 + len(payload)
    flags_frag = 0
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    hdr_zero = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        tos,
        total_len,
        identification & 0xFFFF,
        flags_frag,
        max(1, min(255, ttl)),
        protocol & 0xFF,
        0,
        src_b,
        dst_b,
    )
    ip_csum = compute_checksum(hdr_zero)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        tos,
        total_len,
        identification & 0xFFFF,
        flags_frag,
        max(1, min(255, ttl)),
        protocol & 0xFF,
        ip_csum,
        src_b,
        dst_b,
    )
    return hdr + payload


def filter_icmp_echo_reply(
    ip_packet: bytes,
    expected_responder_ip: str,
    expected_id: int,
    expected_seq: int,
) -> list[IcmpFilterCheck]:
    """Aplica 5 filtros de validación sobre un paquete IPv4 + ICMP Echo Reply."""
    if len(ip_packet) < 28:
        return [
            IcmpFilterCheck("Longitud mínima IPv4+ICMP (>= 28 bytes)", ">= 28", str(len(ip_packet)), False)
        ]

    ver = ip_packet[0] >> 4
    ihl = (ip_packet[0] & 0x0F) * 4
    proto = ip_packet[9]
    src_ip = socket.inet_ntoa(ip_packet[12:16])

    if len(ip_packet) < ihl + 8:
        return [
            IcmpFilterCheck("Longitud mínima con encabezado ICMP", f">= {ihl + 8}", str(len(ip_packet)), False)
        ]

    icmp_bytes = ip_packet[ihl:]
    icmp_type = icmp_bytes[0]
    icmp_code = icmp_bytes[1]
    obs_id, obs_seq = struct.unpack("!HH", icmp_bytes[4:8])
    csum_verify = compute_checksum(icmp_bytes)

    return [
        IcmpFilterCheck(
            "1. Versión == 4 y Protocolo IP == 1 (ICMP)",
            "Ver=4, Proto=1",
            f"Ver={ver}, Proto={proto}",
            ver == 4 and proto == IP_PROTO_ICMP,
        ),
        IcmpFilterCheck(
            "2. IP Origen == Destino consultado (bytes 12..15)",
            expected_responder_ip,
            src_ip,
            src_ip == expected_responder_ip,
        ),
        IcmpFilterCheck(
            "3. ICMP Type == 0 y Code == 0 (Echo Reply)",
            "Type=0, Code=0",
            f"Type={icmp_type}, Code={icmp_code}",
            icmp_type == ICMP_TYPE_ECHO_REPLY and icmp_code == 0,
        ),
        IcmpFilterCheck(
            "4. Identifier y Sequence == enviados (bytes 24..27)",
            f"ID={expected_id}, Seq={expected_seq}",
            f"ID={obs_id}, Seq={obs_seq}",
            obs_id == (expected_id & 0xFFFF) and obs_seq == (expected_seq & 0xFFFF),
        ),
        IcmpFilterCheck(
            "5. Checksum ICMP válido (verificación RFC 1071 == 0x0000)",
            "0x0000",
            f"0x{csum_verify:04x}",
            csum_verify == 0,
        ),
    ]


def describe_ipv4_icmp_fields(ip_packet: bytes) -> list[tuple[str, str, str]]:
    """Extrae la tabla campo por byte de un datagrama IPv4 + ICMP."""
    if len(ip_packet) < 28:
        return []
    ver = ip_packet[0] >> 4
    ihl = (ip_packet[0] & 0x0F) * 4
    total_len = int.from_bytes(ip_packet[2:4], "big")
    ident = int.from_bytes(ip_packet[4:6], "big")
    ttl = ip_packet[8]
    proto = ip_packet[9]
    ip_csum = int.from_bytes(ip_packet[10:12], "big")
    src_ip = socket.inet_ntoa(ip_packet[12:16])
    dst_ip = socket.inet_ntoa(ip_packet[16:20])

    rows: list[tuple[str, str, str]] = [
        ("00", "Versión / IHL (IPv4)", f"Ver={ver}, IHL={ihl} bytes (0x{ip_packet[0]:02x})"),
        ("01", "TOS / DSCP", f"0x{ip_packet[1]:02x}"),
        ("02..03", "Longitud Total IP", f"{total_len} bytes"),
        ("04..05", "Identificación IP", f"0x{ident:04x} ({ident})"),
        ("06..07", "Flags / Offset Fragmento", f"0x{int.from_bytes(ip_packet[6:8], 'big'):04x}"),
        ("08", "TTL (Time To Live)", f"{ttl} saltos"),
        ("09", "Protocolo", f"{proto} ({'ICMP' if proto == 1 else 'Otro'})"),
        ("10..11", "Checksum Encabezado IP", f"0x{ip_csum:04x}"),
        ("12..15", "IP Origen", src_ip),
        ("16..19", "IP Destino", dst_ip),
    ]

    if len(ip_packet) >= ihl + 8:
        icmp = ip_packet[ihl:]
        icmp_type = icmp[0]
        icmp_code = icmp[1]
        icmp_csum = int.from_bytes(icmp[2:4], "big")
        type_names = {
            0: "Echo Reply (0)",
            3: "Destination Unreachable (3)",
            8: "Echo Request (8)",
            11: "Time Exceeded (11)",
        }
        rows.extend(
            [
                (f"{ihl:02d}", "ICMP Type", type_names.get(icmp_type, f"Tipo {icmp_type}")),
                (f"{ihl + 1:02d}", "ICMP Code", str(icmp_code)),
                (f"{ihl + 2:02d}..{ihl + 3:02d}", "ICMP Checksum (RFC 1071)", f"0x{icmp_csum:04x}"),
            ]
        )
        if icmp_type in (ICMP_TYPE_ECHO_REQUEST, ICMP_TYPE_ECHO_REPLY):
            icmp_id, icmp_seq = struct.unpack("!HH", icmp[4:8])
            rows.extend(
                [
                    (f"{ihl + 4:02d}..{ihl + 5:02d}", "ICMP Identifier", f"0x{icmp_id:04x} ({icmp_id})"),
                    (f"{ihl + 6:02d}..{ihl + 7:02d}", "ICMP Sequence Number", str(icmp_seq)),
                ]
            )
            if len(icmp) > 8:
                rows.append((f"{ihl + 8:02d}..{len(ip_packet) - 1:02d}", "Payload ICMP", f"{len(icmp) - 8} bytes"))
        else:
            rows.append((f"{ihl + 4:02d}..{ihl + 7:02d}", "Campo Sin Uso / MTU", f"0x{int.from_bytes(icmp[4:8], 'big'):08x}"))
            if len(icmp) > 8:
                rows.append((f"{ihl + 8:02d}..{len(ip_packet) - 1:02d}", "Cabecera IP+8B Original", f"{len(icmp) - 8} bytes"))
    return rows


def estimate_os_from_ttl(ttl: Optional[int]) -> str:
    """Estima la familia de sistema operativo según el TTL observado en la respuesta."""
    if ttl is None or ttl <= 0:
        return "-"
    if ttl <= 64:
        return "Linux / macOS / Android (base ~64)"
    if ttl <= 128:
        return "Windows (base ~128)"
    return "Router / Cisco / Solaris (base ~255)"


class IcmpSession:
    """Sesión reutilizable sobre IcmpCreateFile / IcmpSendEcho de Windows."""

    def __init__(self) -> None:
        self._dll = _get_icmp_dll()
        self._handle: Optional[int] = None

    def __enter__(self) -> "IcmpSession":
        handle = self._dll.IcmpCreateFile()
        if not handle or handle == wintypes.HANDLE(-1).value:
            raise OSError(f"No se pudo inicializar IcmpCreateFile (err {ctypes.get_last_error()}).")
        self._handle = handle
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._handle:
            self._dll.IcmpCloseHandle(self._handle)
            self._handle = None

    def send_echo(
        self,
        target_ip: str,
        src_ip: str = "0.0.0.0",
        ttl: int = 64,
        timeout_ms: int = 1500,
        payload: bytes = DEFAULT_PING_PAYLOAD,
        sequence: int = 1,
        identifier: Optional[int] = None,
    ) -> IcmpProbeResult:
        """Envía una sonda ICMP Echo real con TTL configurable y arma el diagnóstico completo."""
        if not self._handle:
            raise RuntimeError("IcmpSession no está abierta.")

        ident = (os.getpid() & 0xFFFF) if identifier is None else (identifier & 0xFFFF)
        seq = sequence & 0xFFFF
        sent_ttl = max(1, min(255, int(ttl)))
        timeout = max(100, min(15000, int(timeout_ms)))

        icmp_req = build_icmp_echo_request(ident, seq, payload)
        req_packet = build_ipv4_packet(
            src_ip if src_ip and src_ip not in ("-", "—") else "0.0.0.0",
            target_ip,
            IP_PROTO_ICMP,
            sent_ttl,
            icmp_req,
            identification=seq or 1,
        )

        dest_dw = struct.unpack("<I", socket.inet_aton(target_ip))[0]
        opts = _IP_OPTION_INFORMATION(Ttl=sent_ttl, Tos=0, Flags=0, OptionsSize=0, OptionsData=None)
        reply_buf_size = ctypes.sizeof(_ICMP_ECHO_REPLY) + max(8, len(payload)) + 128
        reply_buf = ctypes.create_string_buffer(reply_buf_size)
        payload_buf = ctypes.create_string_buffer(payload, len(payload)) if payload else None

        t0 = time.perf_counter()
        cnt = self._dll.IcmpSendEcho(
            self._handle,
            dest_dw,
            payload_buf,
            len(payload),
            ctypes.byref(opts),
            reply_buf,
            reply_buf_size,
            timeout,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        last_err = ctypes.get_last_error()

        if cnt == 0:
            status_code = last_err or 11010
            label, _ = IP_STATUS_MESSAGES.get(status_code, (f"Sin respuesta (código {status_code})", ""))
            return IcmpProbeResult(
                success=False,
                status_code=status_code,
                status_label=label,
                target_ip=target_ip,
                responder_ip=None,
                rtt_ms=None,
                reply_ttl=None,
                sent_ttl=sent_ttl,
                identifier=ident,
                sequence=seq,
                payload_size=len(payload),
                request_packet=req_packet,
                reply_packet=None,
                filters=[],
            )

        rep = _ICMP_ECHO_REPLY.from_buffer_copy(reply_buf.raw[: ctypes.sizeof(_ICMP_ECHO_REPLY)])
        status_code = int(rep.Status)
        label, _ = IP_STATUS_MESSAGES.get(status_code, (f"Estado ICMP {status_code}", ""))
        responder_ip = win32_ulong_to_ip(rep.Address) if rep.Address else None
        if status_code == 11010:
            responder_ip = None

        rtt_ms: Optional[float] = None
        if responder_ip is not None and status_code != 11010:
            rtt_ms = float(rep.RoundTripTime) if rep.RoundTripTime > 0 else round(elapsed_ms, 2)

        reply_ttl = int(rep.Options.Ttl) if rep.Options.Ttl > 0 else None

        reply_packet: Optional[bytes] = None
        filters: list[IcmpFilterCheck] = []
        dst_back = src_ip if src_ip and src_ip not in ("-", "—") else "0.0.0.0"

        if status_code == 0 and responder_ip:
            echo_data = payload
            if rep.Data and rep.DataSize > 0:
                try:
                    echo_data = ctypes.string_at(rep.Data, int(rep.DataSize))
                except OSError:
                    echo_data = payload
            icmp_rep = build_icmp_echo_reply(ident, seq, echo_data)
            reply_packet = build_ipv4_packet(
                responder_ip,
                dst_back,
                IP_PROTO_ICMP,
                reply_ttl or 64,
                icmp_rep,
                identification=seq or 1,
            )
            filters = filter_icmp_echo_reply(reply_packet, target_ip, ident, seq)
        elif status_code == 11013 and responder_ip:
            icmp_err = build_icmp_time_exceeded(req_packet, code=0)
            reply_packet = build_ipv4_packet(
                responder_ip,
                dst_back,
                IP_PROTO_ICMP,
                reply_ttl or 64,
                icmp_err,
                identification=seq or 1,
            )
        elif status_code in (11002, 11003, 11004, 11005) and responder_ip:
            code_map = {11002: 0, 11003: 1, 11004: 2, 11005: 3}
            icmp_err = build_icmp_dest_unreachable(req_packet, code=code_map[status_code])
            reply_packet = build_ipv4_packet(
                responder_ip,
                dst_back,
                IP_PROTO_ICMP,
                reply_ttl or 64,
                icmp_err,
                identification=seq or 1,
            )

        return IcmpProbeResult(
            success=(status_code == 0),
            status_code=status_code,
            status_label=label,
            target_ip=target_ip,
            responder_ip=responder_ip,
            rtt_ms=rtt_ms,
            reply_ttl=reply_ttl,
            sent_ttl=sent_ttl,
            identifier=ident,
            sequence=seq,
            payload_size=len(payload),
            request_packet=req_packet,
            reply_packet=reply_packet,
            filters=filters,
        )


def send_icmp_echo(
    target_ip: str,
    src_ip: str = "0.0.0.0",
    ttl: int = 64,
    timeout_ms: int = 1500,
    payload: bytes = DEFAULT_PING_PAYLOAD,
    sequence: int = 1,
    identifier: Optional[int] = None,
) -> IcmpProbeResult:
    """Envía una única sonda ICMP Echo abriendo y cerrando la sesión ICMP."""
    with IcmpSession() as session:
        return session.send_echo(
            target_ip=target_ip,
            src_ip=src_ip,
            ttl=ttl,
            timeout_ms=timeout_ms,
            payload=payload,
            sequence=sequence,
            identifier=identifier,
        )
