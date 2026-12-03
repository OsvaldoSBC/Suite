"""Lógica del Scanner de Puertos TCP concurrente, detección de servicios y cabecera TCP."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import errno
import socket
import struct
import threading
import time
from typing import Callable, Optional

from core.icmp_proto import compute_checksum, resolve_target_host


IP_PROTO_TCP = 6
MAX_PORT_SCAN_COUNT = 65535

COMMON_PORTS: dict[int, tuple[str, str]] = {
    20: ("FTP-Data", "Transferencia de datos FTP"),
    21: ("FTP", "File Transfer Protocol"),
    22: ("SSH", "Secure Shell"),
    23: ("Telnet", "Terminal remota sin cifrado"),
    25: ("SMTP", "Envío de correo"),
    53: ("DNS", "Resolución de nombres"),
    67: ("DHCP-Srv", "Servidor DHCP"),
    68: ("DHCP-Cli", "Cliente DHCP"),
    80: ("HTTP", "Servidor Web HTTP"),
    110: ("POP3", "Recepción de correo POP3"),
    123: ("NTP", "Sincronización de reloj"),
    135: ("MSRPC", "Windows RPC Endpoint Mapper"),
    137: ("NetBIOS-NS", "Servicio de nombres NetBIOS"),
    139: ("NetBIOS-SSN", "Sesión NetBIOS / SMB"),
    143: ("IMAP", "Correo IMAP"),
    161: ("SNMP", "Gestión de red SNMP"),
    389: ("LDAP", "Directorio LDAP"),
    443: ("HTTPS", "Web segura TLS/SSL"),
    445: ("SMB", "Compartición de archivos Windows"),
    465: ("SMTPS", "SMTP seguro sobre TLS"),
    500: ("ISAKMP", "Negociación IPsec / VPN"),
    554: ("RTSP", "Streaming multimedia RTSP"),
    587: ("Submission", "Envío de correo autenticado"),
    631: ("IPP", "Impresión en red / CUPS"),
    993: ("IMAPS", "IMAP seguro TLS"),
    995: ("POP3S", "POP3 seguro TLS"),
    1433: ("MSSQL", "Microsoft SQL Server"),
    1521: ("OracleDB", "Oracle Database Listener"),
    1883: ("MQTT", "Mensajería IoT MQTT"),
    3306: ("MySQL", "Base de datos MySQL / MariaDB"),
    3389: ("RDP", "Escritorio Remoto Windows"),
    5000: ("UPnP / Dev", "Servicio local / Flask / Chat"),
    5432: ("PostgreSQL", "Base de datos PostgreSQL"),
    5900: ("VNC", "Escritorio remoto VNC"),
    6379: ("Redis", "Almacén en memoria Redis"),
    8000: ("HTTP-Alt", "Servidor de desarrollo HTTP"),
    8080: ("HTTP-Proxy", "Web alternativo / Proxy"),
    8443: ("HTTPS-Alt", "HTTPS alternativo"),
    9000: ("Sonar/PHP", "Puerto de servicio / FPM"),
    27017: ("MongoDB", "Base de datos MongoDB"),
}

COMMON_PORT_LIST: list[int] = sorted(COMMON_PORTS.keys())

_CLOSED_ERRNOS = {errno.ECONNREFUSED, 10061, 111}
_FILTERED_ERRNOS = {errno.ETIMEDOUT, errno.EWOULDBLOCK, 10060, 10035, 110}


@dataclass(frozen=True)
class PortScanEntry:
    """Resultado del análisis sobre un puerto TCP específico."""

    port: int
    protocol: str
    state: str  # "Abierto", "Cerrado", "Filtrado"
    service: str
    latency_ms: float
    banner: str = ""


def lookup_service(port: int, protocol: str = "tcp") -> str:
    """Devuelve el nombre conocido de un puerto o consulta el sistema operativo."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port][0]
    try:
        return socket.getservbyport(port, protocol.lower()).upper()
    except OSError:
        return "Desconocido"


def parse_port_spec(spec: str) -> list[int]:
    """Convierte expresiones como '22,80,443,8000-8010' en una lista ordenada sin duplicados."""
    cleaned = spec.strip()
    if not cleaned:
        raise ValueError("Ingresa al menos un puerto o rango (ej. 20-100,443,3306).")

    ports: set[int] = set()
    for token in cleaned.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                raise ValueError(f"Rango de puertos inválido: '{part}'. Usa inicio-fin.")
            a, b = int(bounds[0].strip()), int(bounds[1].strip())
            if not (1 <= a <= 65535 and 1 <= b <= 65535):
                raise ValueError("Los puertos deben estar entre 1 y 65535.")
            if a > b:
                raise ValueError(f"Rango invertido '{part}': el inicio es mayor que el fin.")
            ports.update(range(a, b + 1))
        else:
            if not part.isdigit():
                raise ValueError(f"Puerto inválido: '{part}'.")
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError("Los puertos deben estar entre 1 y 65535.")
            ports.add(p)

    if not ports:
        raise ValueError("No se especificaron puertos válidos.")
    return sorted(ports)


def build_tcp_syn_packet(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int = 1000,
    window: int = 64240,
) -> bytes:
    """Construye un paquete IPv4 (20 B) + TCP SYN (20 B) con checksum RFC 793."""
    data_offset_flags = (5 << 12) | 0x002  # Data offset = 5 (20 bytes), Flag SYN = 0x02
    tcp_zero = struct.pack(
        "!HHIIHHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        0,
        data_offset_flags,
        window & 0xFFFF,
        0,
        0,
    )
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, IP_PROTO_TCP, len(tcp_zero))
    tcp_csum = compute_checksum(pseudo + tcp_zero)
    tcp_hdr = struct.pack(
        "!HHIIHHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        0,
        data_offset_flags,
        window & 0xFFFF,
        tcp_csum,
        0,
    )

    total_len = 20 + len(tcp_hdr)
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, IP_PROTO_TCP, 0, src_b, dst_b)
    ip_csum = compute_checksum(ip_zero)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, IP_PROTO_TCP, ip_csum, src_b, dst_b)
    return ip_hdr + tcp_hdr


def describe_tcp_packet_fields(ip_packet: bytes) -> list[tuple[str, str, str]]:
    """Extrae la tabla de campos byte a byte de un paquete IPv4 + TCP."""
    if len(ip_packet) < 40:
        return []
    ihl = (ip_packet[0] & 0x0F) * 4
    total_len = int.from_bytes(ip_packet[2:4], "big")
    ttl = ip_packet[8]
    proto = ip_packet[9]
    src_ip = socket.inet_ntoa(ip_packet[12:16])
    dst_ip = socket.inet_ntoa(ip_packet[16:20])

    tcp = ip_packet[ihl:]
    sport, dport, seq, ack, off_flags, win, csum, urgp = struct.unpack("!HHIIHHHH", tcp[:20])
    data_offset = (off_flags >> 12) * 4
    flags_val = off_flags & 0x3F
    flag_names = [
        name
        for bit, name in [(0x20, "URG"), (0x10, "ACK"), (0x08, "PSH"), (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN")]
        if flags_val & bit
    ]

    rows = [
        ("00", "IPv4 Versión / IHL", f"Ver={ip_packet[0] >> 4}, IHL={ihl} bytes"),
        ("02..03", "Longitud Total IP", f"{total_len} bytes"),
        ("08..09", "TTL / Protocolo", f"TTL={ttl}, Proto={proto} (TCP)"),
        ("12..15", "IP Origen", src_ip),
        ("16..19", "IP Destino", dst_ip),
        (f"{ihl:02d}..{ihl + 1:02d}", "Puerto Origen TCP", str(sport)),
        (f"{ihl + 2:02d}..{ihl + 3:02d}", "Puerto Destino TCP", str(dport)),
        (f"{ihl + 4:02d}..{ihl + 7:02d}", "Sequence Number", str(seq)),
        (f"{ihl + 8:02d}..{ihl + 11:02d}", "Acknowledgment Number", str(ack)),
        (f"{ihl + 12:02d}..{ihl + 13:02d}", "Data Offset / Flags", f"Hdr={data_offset}B | Flags={','.join(flag_names) or '0'} (0x{flags_val:02x})"),
        (f"{ihl + 14:02d}..{ihl + 15:02d}", "Window Size", str(win)),
        (f"{ihl + 16:02d}..{ihl + 17:02d}", "Checksum TCP", f"0x{csum:04x}"),
        (f"{ihl + 18:02d}..{ihl + 19:02d}", "Urgent Pointer", str(urgp)),
    ]
    payload = tcp[data_offset:]
    if payload:
        rows.append((f"{ihl + data_offset:02d}..{len(ip_packet) - 1:02d}", "Payload UTF-8", payload.decode("utf-8", errors="replace")))
    return rows


def _udp_probe_payload(port: int) -> bytes:
    """Genera una sonda UDP mínima (consulta DNS estándar en puerto 53 o byte nulo)."""
    if port == 53:
        # Consulta DNS mínima tipo NS para la raíz "."
        return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01"
    return b"\x00"


def scan_single_port_udp(
    target_ip: str,
    port: int,
    timeout_s: float = 0.4,
) -> PortScanEntry:
    """Sondea un puerto UDP mediante socket conectado (ICMP Port Unreachable -> Cerrado)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    t0 = time.perf_counter()
    try:
        sock.connect((target_ip, port))
        sock.send(_udp_probe_payload(port))
        data = sock.recv(256)
        elapsed = (time.perf_counter() - t0) * 1000.0
        printable = "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:32])
        return PortScanEntry(
            port=port,
            protocol="UDP",
            state="Abierto",
            service=lookup_service(port, "udp"),
            latency_ms=elapsed,
            banner=f"Respuesta ({len(data)} B): {printable}",
        )
    except ConnectionResetError:
        return PortScanEntry(
            port=port,
            protocol="UDP",
            state="Cerrado",
            service=lookup_service(port, "udp"),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    except (socket.timeout, TimeoutError):
        return PortScanEntry(
            port=port,
            protocol="UDP",
            state="Abierto|Filtrado",
            service=lookup_service(port, "udp"),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    except OSError as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        winerr = getattr(exc, "winerror", None)
        if winerr == 10054 or exc.errno in _CLOSED_ERRNOS:
            state = "Cerrado"
        else:
            state = "Abierto|Filtrado"
        return PortScanEntry(
            port=port,
            protocol="UDP",
            state=state,
            service=lookup_service(port, "udp"),
            latency_ms=elapsed,
        )
    finally:
        sock.close()


def _grab_banner(sock: socket.socket, port: int) -> str:
    """Intenta leer una respuesta breve (banner) de un puerto TCP abierto."""
    try:
        sock.settimeout(0.35)
        if port in (80, 8000, 8080):
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        raw = sock.recv(256)
        if not raw:
            return ""
        text = raw.decode("utf-8", errors="replace").splitlines()[0].strip()
        return text[:72]
    except OSError:
        return ""


def scan_single_port(
    target_ip: str,
    port: int,
    timeout_s: float = 0.35,
    grab_banner: bool = True,
) -> PortScanEntry:
    """Escanea un puerto TCP mediante TCP Connect (3-way handshake) y clasifica su estado."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    t0 = time.perf_counter()
    try:
        err = sock.connect_ex((target_ip, port))
        elapsed = (time.perf_counter() - t0) * 1000.0
        if err == 0:
            banner = _grab_banner(sock, port) if grab_banner else ""
            return PortScanEntry(
                port=port,
                protocol="TCP",
                state="Abierto",
                service=lookup_service(port),
                latency_ms=elapsed,
                banner=banner,
            )
        if err in _CLOSED_ERRNOS:
            state = "Cerrado"
        elif err in _FILTERED_ERRNOS:
            state = "Filtrado"
        else:
            state = f"Filtrado ({err})"
        return PortScanEntry(
            port=port,
            protocol="TCP",
            state=state,
            service=lookup_service(port),
            latency_ms=elapsed,
        )
    except socket.timeout:
        return PortScanEntry(
            port=port,
            protocol="TCP",
            state="Filtrado",
            service=lookup_service(port),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    except OSError:
        return PortScanEntry(
            port=port,
            protocol="TCP",
            state="Filtrado",
            service=lookup_service(port),
            latency_ms=(time.perf_counter() - t0) * 1000.0,
        )
    finally:
        sock.close()


def run_port_scan(
    target: str,
    ports: list[int],
    timeout_ms: int = 350,
    max_workers: int = 64,
    grab_banner: bool = True,
    protocol: str = "TCP",
    on_result: Optional[Callable[[PortScanEntry, int, int], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[str, list[PortScanEntry]]:
    """Escanea concurrentemente puertos TCP, UDP o ambos sobre el host objetivo."""
    _, target_ip = resolve_target_host(target)
    proto_norm = protocol.strip().upper()
    if proto_norm == "AMBOS":
        tasks = [(p, "TCP") for p in ports] + [(p, "UDP") for p in ports]
    elif proto_norm == "UDP":
        tasks = [(p, "UDP") for p in ports]
    else:
        tasks = [(p, "TCP") for p in ports]

    total = len(tasks)
    timeout_s = max(0.08, min(5.0, timeout_ms / 1000.0))
    workers = max(1, min(128, int(max_workers), total or 1))
    results: list[PortScanEntry] = []
    done = 0

    def _run_task(port: int, proto: str) -> PortScanEntry:
        if proto == "UDP":
            return scan_single_port_udp(target_ip, port, timeout_s)
        return scan_single_port(target_ip, port, timeout_s, grab_banner)

    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(_run_task, p, pr): (p, pr) for p, pr in tasks}
        for fut in as_completed(futures):
            if stop_event and stop_event.is_set():
                for pending in futures:
                    pending.cancel()
                break
            entry = fut.result()
            done += 1
            results.append(entry)
            if on_result:
                on_result(entry, done, total)
    finally:
        pool.shutdown(wait=not (stop_event and stop_event.is_set()), cancel_futures=True)

    results.sort(key=lambda e: (e.port, e.protocol))
    return target_ip, results


def filter_scan_entries(
    entries: list[PortScanEntry],
    only_open: bool = False,
    hide_closed: bool = False,
) -> list[PortScanEntry]:
    """Filtra resultados según el modo elegido por el usuario."""
    if only_open:
        return [e for e in entries if e.state == "Abierto"]
    if hide_closed:
        return [e for e in entries if e.state != "Cerrado"]
    return list(entries)


def format_port_scan_txt(
    target_input: str,
    target_ip: str,
    entries: list[PortScanEntry],
    only_open: bool = False,
    hide_closed: bool = False,
) -> str:
    """Genera un reporte legible en texto plano del escaneo de puertos."""
    filtered = filter_scan_entries(entries, only_open=only_open, hide_closed=hide_closed)
    open_cnt = sum(1 for e in entries if e.state == "Abierto")
    uncertain_cnt = sum(1 for e in entries if e.state == "Abierto|Filtrado")
    lines = [
        f"REPORTE SCANNER DE PUERTOS — {target_input} ({target_ip})",
        "=" * 88,
        f"Sondas realizadas: {len(entries)} | Abiertos: {open_cnt} | Abierto|Filtrado (UDP): {uncertain_cnt}",
        f"{'Puerto':<8} {'Proto':<6} {'Estado':<18} {'Servicio':<16} {'Latencia':<11} {'Banner / Respuesta'}",
        "-" * 88,
    ]
    for e in filtered:
        lines.append(
            f"{e.port:<8} {e.protocol:<6} {e.state:<18} {e.service:<16} {e.latency_ms:>6.1f} ms   {e.banner}"
        )
    return "\n".join(lines)


def format_port_scan_csv(
    entries: list[PortScanEntry],
    only_open: bool = False,
    hide_closed: bool = False,
) -> str:
    """Genera el reporte CSV del escaneo de puertos."""
    filtered = filter_scan_entries(entries, only_open=only_open, hide_closed=hide_closed)
    lines = ["Puerto,Protocolo,Estado,Servicio,Latencia_ms,Banner"]
    for e in filtered:
        banner = e.banner.replace('"', '""')
        lines.append(f'{e.port},{e.protocol},{e.state},"{e.service}",{e.latency_ms:.2f},"{banner}"')
    return "\n".join(lines)
