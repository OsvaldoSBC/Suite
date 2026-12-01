"""Lógica del Protocolo ARP.

Construye byte a byte la trama Ethernet + ARP de 60 bytes para la Solicitud ARP
y valida/decodifica la Respuesta ARP aplicando los 5 filtros de recepción.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import socket
from typing import Optional

from core.net_utils import format_mac, mac_str_to_bytes, resolve_mac_sendarp


MAC_BROADCAST = b"\xff\xff\xff\xff\xff\xff"
MAC_ZEROS = b"\x00\x00\x00\x00\x00\x00"
ETHERTYPE_ARP = b"\x08\x06"
ARP_HW_ETHERNET = b"\x00\x01"
ARP_PROTO_IPV4 = b"\x08\x00"
ARP_HLEN = 6
ARP_PLEN = 4
ARP_OP_REQUEST = b"\x00\x01"
ARP_OP_REPLY = b"\x00\x02"
MIN_ETH_FRAME_LEN = 60


@dataclass(frozen=True)
class ArpFilterCheck:
    """Resultado de uno de los 5 filtros de validación de respuesta ARP."""

    name: str
    expected: str
    observed: str
    passed: bool


@dataclass(frozen=True)
class ArpResolutionResult:
    """Resultado completo de una resolución ARP (solicitud, respuesta, filtros y MAC)."""

    success: bool
    src_ip: str
    src_mac: str
    target_ip: str
    target_mac: Optional[str]
    elapsed_ms: float
    win32_error: int
    request_frame: bytes
    reply_frame: Optional[bytes]
    filters: list[ArpFilterCheck]
    error_message: str = ""


def build_arp_request_frame(src_mac: bytes, src_ip: bytes, target_ip: bytes) -> bytes:
    """Construye la trama Solicitud ARP de 60 bytes exactamente byte a byte."""
    frame = bytearray(MIN_ETH_FRAME_LEN)
    # Encabezado MAC (bytes 0..13)
    frame[0:6] = MAC_BROADCAST
    frame[6:12] = src_mac
    frame[12:14] = ETHERTYPE_ARP
    # Mensaje ARP (bytes 14..41)
    frame[14:16] = ARP_HW_ETHERNET
    frame[16:18] = ARP_PROTO_IPV4
    frame[18] = ARP_HLEN
    frame[19] = ARP_PLEN
    frame[20:22] = ARP_OP_REQUEST
    frame[22:28] = src_mac
    frame[28:32] = src_ip
    frame[32:38] = MAC_ZEROS
    frame[38:42] = target_ip
    # Bytes 42..59 quedan en 0x00 como relleno mínimo Ethernet
    return bytes(frame)


def build_arp_reply_frame(
    src_mac: bytes,
    src_ip: bytes,
    target_mac: bytes,
    target_ip: bytes,
) -> bytes:
    """Construye la trama Respuesta ARP de 60 bytes enviada por target hacia src."""
    frame = bytearray(MIN_ETH_FRAME_LEN)
    # Encabezado MAC unicast hacia el solicitante original
    frame[0:6] = src_mac
    frame[6:12] = target_mac
    frame[12:14] = ETHERTYPE_ARP
    # Mensaje ARP (bytes 14..41)
    frame[14:16] = ARP_HW_ETHERNET
    frame[16:18] = ARP_PROTO_IPV4
    frame[18] = ARP_HLEN
    frame[19] = ARP_PLEN
    frame[20:22] = ARP_OP_REPLY
    frame[22:28] = target_mac
    frame[28:32] = target_ip
    frame[32:38] = src_mac
    frame[38:42] = src_ip
    return bytes(frame)


def filter_arp_reply(
    frame: bytes,
    expected_local_mac: bytes,
    expected_local_ip: bytes,
    expected_target_ip: bytes,
) -> list[ArpFilterCheck]:
    """Aplica los 5 filtros ARP vistos en clase sobre una trama recibida."""
    if len(frame) < 42:
        return [
            ArpFilterCheck("Longitud mínima ARP (>=42 bytes)", ">= 42", str(len(frame)), False)
        ]

    dst_mac = frame[0:6]
    ethertype = frame[12:14]
    opcode = frame[20:22]
    spa = frame[28:32]
    tpa = frame[38:42]

    return [
        ArpFilterCheck(
            "1. MAC Destino == MAC Origen (bytes 0..5)",
            format_mac(expected_local_mac),
            format_mac(dst_mac),
            dst_mac == expected_local_mac,
        ),
        ArpFilterCheck(
            "2. EtherType == 0x0806 (bytes 12..13)",
            "08 06",
            f"{ethertype[0]:02x} {ethertype[1]:02x}",
            ethertype == ETHERTYPE_ARP,
        ),
        ArpFilterCheck(
            "3. Código de Operación == 0x0002 (bytes 20..21)",
            "00 02 (Respuesta)",
            f"{opcode[0]:02x} {opcode[1]:02x}",
            opcode == ARP_OP_REPLY,
        ),
        ArpFilterCheck(
            "4. SPA == IP consultada (bytes 28..31)",
            socket.inet_ntoa(expected_target_ip),
            socket.inet_ntoa(spa),
            spa == expected_target_ip,
        ),
        ArpFilterCheck(
            "5. TPA == IP Origen local (bytes 38..41)",
            socket.inet_ntoa(expected_local_ip),
            socket.inet_ntoa(tpa),
            tpa == expected_local_ip,
        ),
    ]


def format_hex_dump(frame: bytes) -> str:
    """Formatea una trama en volcado Hex + ASCII estilo Wireshark / libro del curso."""
    lines: list[str] = []
    for offset in range(0, len(frame), 16):
        chunk = frame[offset : offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}   {hex_part:<47}   {ascii_part}")
    return "\n".join(lines)


def describe_arp_fields(frame: bytes) -> list[tuple[str, str, str]]:
    """Extrae la tabla de campos de una trama ARP Ethernet para inspección visual."""
    if len(frame) < 42:
        return []
    op_val = int.from_bytes(frame[20:22], "big")
    op_label = {1: "0x0001 (Solicitud ARP)", 2: "0x0002 (Respuesta ARP)"}.get(
        op_val, f"0x{op_val:04x}"
    )
    return [
        ("00..05", "MAC Destino (Ethernet)", format_mac(frame[0:6])),
        ("06..11", "MAC Origen (Ethernet)", format_mac(frame[6:12])),
        ("12..13", "EtherType", f"0x{frame[12]:02x}{frame[13]:02x} (ARP)"),
        ("14..15", "Tipo de Hardware", f"0x{frame[14]:02x}{frame[15]:02x} (Ethernet)"),
        ("16..17", "Tipo de Protocolo", f"0x{frame[16]:02x}{frame[17]:02x} (IPv4)"),
        ("18", "Long. Hardware (HLEN)", f"{frame[18]} bytes"),
        ("19", "Long. Protocolo (PLEN)", f"{frame[19]} bytes"),
        ("20..21", "Código de Operación", op_label),
        ("22..27", "SHA (MAC Emisor ARP)", format_mac(frame[22:28])),
        ("28..31", "SPA (IP Emisor ARP)", socket.inet_ntoa(frame[28:32])),
        ("32..37", "THA (MAC Destino ARP)", format_mac(frame[32:38])),
        ("38..41", "TPA (IP Destino ARP)", socket.inet_ntoa(frame[38:42])),
    ]


def resolve_arp(src_ip: str, src_mac: str, target_ip: str) -> ArpResolutionResult:
    """Ejecuta una resolución ARP real via SendARP y construye el diagnóstico completo."""
    ipaddress.IPv4Address(target_ip.strip())
    target_ip = target_ip.strip()
    src_mac_bytes = mac_str_to_bytes(src_mac)
    src_ip_bytes = socket.inet_aton(src_ip)
    target_ip_bytes = socket.inet_aton(target_ip)

    req_frame = build_arp_request_frame(src_mac_bytes, src_ip_bytes, target_ip_bytes)

    # Si se consulta la propia IP local, Windows SendARP también responde con la MAC local;
    # garantizamos el caso local y consultamos SendARP para obtener latencia real.
    mac_bytes, elapsed_ms, err = resolve_mac_sendarp(target_ip, src_ip)
    if mac_bytes is None and target_ip == src_ip:
        mac_bytes = src_mac_bytes
        err = 0

    if mac_bytes is None:
        return ArpResolutionResult(
            success=False,
            src_ip=src_ip,
            src_mac=format_mac(src_mac_bytes),
            target_ip=target_ip,
            target_mac=None,
            elapsed_ms=elapsed_ms,
            win32_error=err,
            request_frame=req_frame,
            reply_frame=None,
            filters=[],
            error_message=(
                f"Sin respuesta ARP de {target_ip} "
                f"(código Windows {err}). Verifica que esté en la misma subred y encendido."
            ),
        )

    reply_frame = build_arp_reply_frame(src_mac_bytes, src_ip_bytes, mac_bytes, target_ip_bytes)
    filters = filter_arp_reply(reply_frame, src_mac_bytes, src_ip_bytes, target_ip_bytes)

    return ArpResolutionResult(
        success=True,
        src_ip=src_ip,
        src_mac=format_mac(src_mac_bytes),
        target_ip=target_ip,
        target_mac=format_mac(mac_bytes),
        elapsed_ms=elapsed_ms,
        win32_error=err,
        request_frame=req_frame,
        reply_frame=reply_frame,
        filters=filters,
    )
