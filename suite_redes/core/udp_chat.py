"""Lógica de Chat UDP (SOCK_DGRAM) e inspección de datagramas IPv4 + UDP."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import ipaddress
import socket
import struct
import threading
from typing import Callable, Optional

from core.icmp_proto import compute_checksum


IP_PROTO_UDP = 17


@dataclass(frozen=True)
class ChatMessage:
    """Mensaje enviado o recibido por el nodo de Chat (UDP o TCP)."""

    timestamp: str
    direction: str  # "OUT" o "IN"
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    raw_bytes: bytes
    text: str
    ip_packet: bytes
    protocol: str = "UDP"


def compute_subnet_broadcast(ip: str, mask: str) -> str:
    """Calcula la dirección de broadcast de la subred a partir de IP y máscara."""
    iface = ipaddress.IPv4Interface(f"{ip.strip()}/{mask.strip()}")
    return str(iface.network.broadcast_address)


def build_udp_header(
    src_port: int,
    dst_port: int,
    payload: bytes,
    src_ip: str = "0.0.0.0",
    dst_ip: str = "255.255.255.255",
) -> bytes:
    """Construye el encabezado UDP de 8 bytes con checksum sobre pseudo-encabezado IPv4 (RFC 768)."""
    udp_len = 8 + len(payload)
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, IP_PROTO_UDP, udp_len)
    udp_hdr_zero = struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, 0)
    csum = compute_checksum(pseudo + udp_hdr_zero + payload)
    if csum == 0:
        csum = 0xFFFF
    return struct.pack("!HHHH", src_port & 0xFFFF, dst_port & 0xFFFF, udp_len, csum)


def build_ipv4_udp_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
    ttl: int = 64,
    identification: int = 1,
) -> bytes:
    """Construye el paquete completo IPv4 (20 B) + UDP (8 B) + Payload para inspección."""
    udp_hdr = build_udp_header(src_port, dst_port, payload, src_ip, dst_ip)
    udp_segment = udp_hdr + payload
    total_len = 20 + len(udp_segment)
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    ip_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        identification & 0xFFFF,
        0,
        ttl,
        IP_PROTO_UDP,
        0,
        src_b,
        dst_b,
    )
    ip_csum = compute_checksum(ip_zero)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        identification & 0xFFFF,
        0,
        ttl,
        IP_PROTO_UDP,
        ip_csum,
        src_b,
        dst_b,
    )
    return ip_hdr + udp_segment


def describe_udp_packet_fields(ip_packet: bytes) -> list[tuple[str, str, str]]:
    """Decodifica byte a byte un datagrama IPv4 + UDP."""
    if len(ip_packet) < 28:
        return []
    ihl = (ip_packet[0] & 0x0F) * 4
    total_len = int.from_bytes(ip_packet[2:4], "big")
    ttl = ip_packet[8]
    proto = ip_packet[9]
    ip_csum = int.from_bytes(ip_packet[10:12], "big")
    src_ip = socket.inet_ntoa(ip_packet[12:16])
    dst_ip = socket.inet_ntoa(ip_packet[16:20])

    udp = ip_packet[ihl:]
    sport, dport, ulen, ucsum = struct.unpack("!HHHH", udp[:8])
    payload = udp[8:]

    return [
        ("00", "IPv4 Versión / IHL", f"Ver={ip_packet[0] >> 4}, IHL={ihl} bytes"),
        ("02..03", "Longitud Total IP", f"{total_len} bytes"),
        ("08", "TTL", f"{ttl}"),
        ("09", "Protocolo", f"{proto} (UDP)"),
        ("10..11", "Checksum IP", f"0x{ip_csum:04x}"),
        ("12..15", "IP Origen", src_ip),
        ("16..19", "IP Destino", dst_ip),
        (f"{ihl:02d}..{ihl + 1:02d}", "Puerto Origen UDP", str(sport)),
        (f"{ihl + 2:02d}..{ihl + 3:02d}", "Puerto Destino UDP", str(dport)),
        (f"{ihl + 4:02d}..{ihl + 5:02d}", "Longitud UDP (Hdr + Datos)", f"{ulen} bytes (8 + {len(payload)})"),
        (f"{ihl + 6:02d}..{ihl + 7:02d}", "Checksum UDP (RFC 768)", f"0x{ucsum:04x}"),
        (f"{ihl + 8:02d}..{len(ip_packet) - 1:02d}", "Payload UTF-8", payload.decode("utf-8", errors="replace")),
    ]


class UdpChatNode:
    """Nodo UDP bidireccional capaz de enviar y recibir unicast y broadcast."""

    def __init__(self) -> None:
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._bind_ip = "0.0.0.0"
        self._local_port = 0
        self._local_display_ip = "127.0.0.1"
        self._msg_seq = 1

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop_event.is_set()

    @property
    def local_port(self) -> int:
        return self._local_port

    @property
    def bind_ip(self) -> str:
        return self._bind_ip

    def start(
        self,
        local_port: int,
        bind_ip: str = "0.0.0.0",
        local_display_ip: str = "127.0.0.1",
        on_message: Optional[Callable[[ChatMessage], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> int:
        """Abre el socket UDP y arranca el hilo receptor."""
        self.stop()
        port = int(local_port)
        if not (0 <= port <= 65535):
            raise ValueError("El puerto local debe estar entre 0 y 65535.")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(0.25)
        sock.bind((bind_ip, port))

        bound_port = sock.getsockname()[1]
        self._sock = sock
        self._bind_ip = bind_ip
        self._local_port = bound_port
        self._local_display_ip = local_display_ip if local_display_ip not in ("", "-", "—") else "127.0.0.1"
        self._stop_event.clear()

        def _recv_loop() -> None:
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError as exc:
                    if not self._stop_event.is_set() and on_error:
                        on_error(str(exc))
                    break

                src_ip, src_port = addr[0], int(addr[1])
                text = data.decode("utf-8", errors="replace")
                dst_ip = self._local_display_ip if self._bind_ip == "0.0.0.0" else self._bind_ip
                self._msg_seq += 1
                pkt = build_ipv4_udp_packet(
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=self._local_port,
                    payload=data,
                    identification=self._msg_seq,
                )
                msg = ChatMessage(
                    timestamp=datetime.now().strftime("%H:%M:%S"),
                    direction="IN",
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=self._local_port,
                    raw_bytes=data,
                    text=text,
                    ip_packet=pkt,
                )
                if on_message:
                    on_message(msg)

        self._thread = threading.Thread(target=_recv_loop, daemon=True)
        self._thread.start()
        return bound_port

    def send_message(
        self,
        target_ip: str,
        target_port: int,
        text: str,
        alias: str = "",
        include_alias: bool = True,
    ) -> ChatMessage:
        """Envía un datagrama UDP hacia target_ip:target_port."""
        cleaned = text.strip()
        if not cleaned:
            raise ValueError("Escribe un mensaje antes de enviar.")
        port = int(target_port)
        if not (1 <= port <= 65535):
            raise ValueError("El puerto destino debe estar entre 1 y 65535.")

        target_clean = target_ip.strip()
        ipaddress.IPv4Address(target_clean)

        wire_text = f"[{alias.strip()}] {cleaned}" if (include_alias and alias.strip()) else cleaned
        payload = wire_text.encode("utf-8")

        with self._lock:
            sock = self._sock
            if sock is None:
                raise RuntimeError("El socket UDP no está escuchando. Pulsa 'Iniciar Escucha' primero.")
            sock.sendto(payload, (target_clean, port))
            src_port = sock.getsockname()[1]

        src_ip = "127.0.0.1" if target_clean.startswith("127.") else self._local_display_ip
        self._msg_seq += 1
        pkt = build_ipv4_udp_packet(
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=target_clean,
            dst_port=port,
            payload=payload,
            identification=self._msg_seq,
        )
        return ChatMessage(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            direction="OUT",
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=target_clean,
            dst_port=port,
            raw_bytes=payload,
            text=wire_text,
            ip_packet=pkt,
        )

    def stop(self) -> None:
        """Detiene el hilo receptor y cierra el socket UDP de forma segura."""
        self._stop_event.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=0.5)
        self._thread = None
        self._local_port = 0
