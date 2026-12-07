"""Lógica de Chat TCP (Servidor y Cliente SOCK_STREAM) e inspección IPv4 + TCP."""

from __future__ import annotations

from datetime import datetime
import ipaddress
import socket
import struct
import threading
from typing import Callable, Optional

from core.icmp_proto import compute_checksum
from core.udp_chat import ChatMessage


IP_PROTO_TCP = 6


def build_ipv4_tcp_data_packet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    payload: bytes,
    seq: int = 1001,
    ack: int = 1,
    flags: int = 0x18,  # PSH + ACK
    window: int = 64240,
    identification: int = 1,
) -> bytes:
    """Construye un paquete IPv4 (20 B) + TCP (20 B) + Payload con checksum RFC 793."""
    data_offset_flags = (5 << 12) | (flags & 0x3F)
    tcp_zero = struct.pack(
        "!HHIIHHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset_flags,
        window & 0xFFFF,
        0,
        0,
    )
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    pseudo = struct.pack("!4s4sBBH", src_b, dst_b, 0, IP_PROTO_TCP, len(tcp_zero) + len(payload))
    tcp_csum = compute_checksum(pseudo + tcp_zero + payload)
    tcp_hdr = struct.pack(
        "!HHIIHHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset_flags,
        window & 0xFFFF,
        tcp_csum,
        0,
    )

    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        identification & 0xFFFF,
        0,
        64,
        IP_PROTO_TCP,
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
        64,
        IP_PROTO_TCP,
        ip_csum,
        src_b,
        dst_b,
    )
    return ip_hdr + tcp_hdr + payload


def _format_wire_payload(text: str, alias: str, include_alias: bool) -> tuple[str, bytes]:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Escribe un mensaje antes de enviar.")
    wire_text = f"[{alias.strip()}] {cleaned}" if (include_alias and alias.strip()) else cleaned
    return wire_text, wire_text.encode("utf-8")


class TcpChatServer:
    """Servidor de Chat TCP que acepta uno o varios clientes SOCK_STREAM."""

    def __init__(self) -> None:
        self._srv_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._clients_lock = threading.Lock()
        self._clients: list[tuple[socket.socket, str, int]] = []
        self._bind_ip = "0.0.0.0"
        self._local_port = 0
        self._local_display_ip = "127.0.0.1"
        self._seq = 1

    @property
    def is_running(self) -> bool:
        return self._srv_sock is not None and not self._stop_event.is_set()

    @property
    def local_port(self) -> int:
        return self._local_port

    def client_count(self) -> int:
        with self._clients_lock:
            return len(self._clients)

    def start(
        self,
        local_port: int,
        bind_ip: str = "0.0.0.0",
        local_display_ip: str = "127.0.0.1",
        on_message: Optional[Callable[[ChatMessage], None]] = None,
        on_peer_event: Optional[Callable[[int, str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> int:
        """Abre el socket TCP en modo escucha y acepta conexiones entrantes."""
        self.stop()
        port = int(local_port)
        if not (0 <= port <= 65535):
            raise ValueError("El puerto local debe estar entre 0 y 65535.")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.settimeout(0.25)
        srv.bind((bind_ip, port))
        srv.listen(8)

        bound_port = srv.getsockname()[1]
        self._srv_sock = srv
        self._bind_ip = bind_ip
        self._local_port = bound_port
        self._local_display_ip = local_display_ip if local_display_ip not in ("", "-", "—") else "127.0.0.1"
        self._stop_event.clear()

        def _client_loop(conn: socket.socket, peer_ip: str, peer_port: int) -> None:
            conn.settimeout(0.25)
            try:
                while not self._stop_event.is_set():
                    try:
                        data = conn.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break

                    text = data.decode("utf-8", errors="replace")
                    dst_ip = self._local_display_ip if self._bind_ip == "0.0.0.0" else self._bind_ip
                    self._seq += 1
                    pkt = build_ipv4_tcp_data_packet(
                        src_ip=peer_ip,
                        src_port=peer_port,
                        dst_ip=dst_ip,
                        dst_port=self._local_port,
                        payload=data,
                        identification=self._seq,
                    )
                    msg = ChatMessage(
                        timestamp=datetime.now().strftime("%H:%M:%S"),
                        direction="IN",
                        src_ip=peer_ip,
                        src_port=peer_port,
                        dst_ip=dst_ip,
                        dst_port=self._local_port,
                        raw_bytes=data,
                        text=text,
                        ip_packet=pkt,
                        protocol="TCP",
                    )
                    if on_message:
                        on_message(msg)
                    # Retransmitir a otros clientes conectados en modo sala
                    self._broadcast_except(conn, data)
            finally:
                self._remove_client(conn, peer_ip, peer_port, on_peer_event)

        def _accept_loop() -> None:
            while not self._stop_event.is_set():
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    continue
                except OSError as exc:
                    if not self._stop_event.is_set() and on_error:
                        on_error(str(exc))
                    break

                peer_ip, peer_port = addr[0], int(addr[1])
                with self._clients_lock:
                    self._clients.append((conn, peer_ip, peer_port))
                    cnt = len(self._clients)
                if on_peer_event:
                    on_peer_event(cnt, f"Cliente TCP conectado: {peer_ip}:{peer_port}")
                threading.Thread(target=_client_loop, args=(conn, peer_ip, peer_port), daemon=True).start()

        self._accept_thread = threading.Thread(target=_accept_loop, daemon=True)
        self._accept_thread.start()
        return bound_port

    def _broadcast_except(self, sender: socket.socket, data: bytes) -> None:
        with self._clients_lock:
            targets = [c for c, _, _ in self._clients if c is not sender]
        for c in targets:
            try:
                c.sendall(data)
            except OSError:
                pass

    def _remove_client(
        self,
        conn: socket.socket,
        peer_ip: str,
        peer_port: int,
        on_peer_event: Optional[Callable[[int, str], None]],
    ) -> None:
        removed = False
        with self._clients_lock:
            for idx, (c, _, _) in enumerate(self._clients):
                if c is conn:
                    self._clients.pop(idx)
                    removed = True
                    break
            cnt = len(self._clients)
        try:
            conn.close()
        except OSError:
            pass
        if removed and not self._stop_event.is_set() and on_peer_event:
            on_peer_event(cnt, f"Cliente TCP desconectado: {peer_ip}:{peer_port}")

    def send_message(self, text: str, alias: str = "", include_alias: bool = True) -> ChatMessage:
        """Envía el mensaje a todos los clientes TCP conectados."""
        if not self.is_running:
            raise RuntimeError("El servidor TCP no está activo.")
        wire_text, payload = _format_wire_payload(text, alias, include_alias)

        with self._clients_lock:
            clients_copy = list(self._clients)
        if not clients_copy:
            raise RuntimeError("No hay ningún cliente TCP conectado todavía.")

        delivered_to: list[tuple[str, int]] = []
        for conn, pip, pport in clients_copy:
            try:
                conn.sendall(payload)
                delivered_to.append((pip, pport))
            except OSError:
                pass

        if not delivered_to:
            raise RuntimeError("Los clientes TCP se desconectaron.")

        dst_ip, dst_port = delivered_to[0]
        src_ip = "127.0.0.1" if dst_ip.startswith("127.") else self._local_display_ip
        self._seq += 1
        pkt = build_ipv4_tcp_data_packet(
            src_ip=src_ip,
            src_port=self._local_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            payload=payload,
            identification=self._seq,
        )
        return ChatMessage(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            direction="OUT",
            src_ip=src_ip,
            src_port=self._local_port,
            dst_ip=f"{dst_ip}" if len(delivered_to) == 1 else f"{len(delivered_to)} clientes",
            dst_port=dst_port,
            raw_bytes=payload,
            text=wire_text,
            ip_packet=pkt,
            protocol="TCP",
        )

    def stop(self) -> None:
        """Cierra clientes y socket servidor TCP de forma segura."""
        self._stop_event.set()
        with self._clients_lock:
            clients_copy = list(self._clients)
            self._clients.clear()
        for conn, _, _ in clients_copy:
            try:
                conn.close()
            except OSError:
                pass
        srv = self._srv_sock
        self._srv_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=0.5)
        self._accept_thread = None
        self._local_port = 0


class TcpChatClient:
    """Cliente de Chat TCP conectado a un servidor SOCK_STREAM."""

    def __init__(self) -> None:
        self._sock: Optional[socket.socket] = None
        self._recv_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._local_ip = "127.0.0.1"
        self._local_port = 0
        self._remote_ip = "127.0.0.1"
        self._remote_port = 0
        self._seq = 1

    @property
    def is_connected(self) -> bool:
        return self._sock is not None and not self._stop_event.is_set()

    @property
    def local_port(self) -> int:
        return self._local_port

    def connect(
        self,
        target_ip: str,
        target_port: int,
        local_display_ip: str = "127.0.0.1",
        on_message: Optional[Callable[[ChatMessage], None]] = None,
        on_disconnect: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
    ) -> tuple[str, int]:
        """Establece la conexión TCP (3-way handshake) hacia target_ip:target_port."""
        self.stop()
        target_clean = target_ip.strip()
        ipaddress.IPv4Address(target_clean)
        port = int(target_port)
        if not (1 <= port <= 65535):
            raise ValueError("El puerto del servidor debe estar entre 1 y 65535.")

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.5)
        try:
            sock.connect((target_clean, port))
        except OSError:
            sock.close()
            raise

        sock.settimeout(0.25)
        loc_ip, loc_port = sock.getsockname()
        self._sock = sock
        self._local_ip = loc_ip if loc_ip != "0.0.0.0" else local_display_ip
        self._local_port = int(loc_port)
        self._remote_ip = target_clean
        self._remote_port = port
        self._stop_event.clear()

        def _recv_loop() -> None:
            reason = "Conexión cerrada por el servidor."
            try:
                while not self._stop_event.is_set():
                    try:
                        data = sock.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError as exc:
                        if not self._stop_event.is_set() and on_error:
                            on_error(str(exc))
                        reason = f"Conexión interrumpida: {exc}"
                        break
                    if not data:
                        break

                    text = data.decode("utf-8", errors="replace")
                    self._seq += 1
                    pkt = build_ipv4_tcp_data_packet(
                        src_ip=self._remote_ip,
                        src_port=self._remote_port,
                        dst_ip=self._local_ip,
                        dst_port=self._local_port,
                        payload=data,
                        identification=self._seq,
                    )
                    msg = ChatMessage(
                        timestamp=datetime.now().strftime("%H:%M:%S"),
                        direction="IN",
                        src_ip=self._remote_ip,
                        src_port=self._remote_port,
                        dst_ip=self._local_ip,
                        dst_port=self._local_port,
                        raw_bytes=data,
                        text=text,
                        ip_packet=pkt,
                        protocol="TCP",
                    )
                    if on_message:
                        on_message(msg)
            finally:
                was_stopping = self._stop_event.is_set()
                self._stop_event.set()
                s = self._sock
                self._sock = None
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
                if not was_stopping and on_disconnect:
                    on_disconnect(reason)

        self._recv_thread = threading.Thread(target=_recv_loop, daemon=True)
        self._recv_thread.start()
        return self._local_ip, self._local_port

    def send_message(self, text: str, alias: str = "", include_alias: bool = True) -> ChatMessage:
        """Envía datos por el flujo TCP conectado."""
        wire_text, payload = _format_wire_payload(text, alias, include_alias)
        with self._lock:
            sock = self._sock
            if sock is None:
                raise RuntimeError("No estás conectado a ningún servidor TCP.")
            sock.sendall(payload)

        self._seq += 1
        pkt = build_ipv4_tcp_data_packet(
            src_ip=self._local_ip,
            src_port=self._local_port,
            dst_ip=self._remote_ip,
            dst_port=self._remote_port,
            payload=payload,
            identification=self._seq,
        )
        return ChatMessage(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            direction="OUT",
            src_ip=self._local_ip,
            src_port=self._local_port,
            dst_ip=self._remote_ip,
            dst_port=self._remote_port,
            raw_bytes=payload,
            text=wire_text,
            ip_packet=pkt,
            protocol="TCP",
        )

    def stop(self) -> None:
        """Cierra el socket cliente TCP de forma limpia."""
        self._stop_event.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._recv_thread is not None and self._recv_thread.is_alive():
            self._recv_thread.join(timeout=0.5)
        self._recv_thread = None
        self._local_port = 0
