"""Lógica de Tracert (Traceroute ICMP incrementando el campo TTL de IPv4)."""

from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Callable, Optional

from core.arp_proto import format_hex_dump
from core.icmp_proto import (
    DEFAULT_PING_PAYLOAD,
    IcmpSession,
    describe_ipv4_icmp_fields,
    resolve_target_host,
)
from core.net_utils import resolve_hostname_safe


@dataclass(frozen=True)
class TracertHop:
    """Representa un salto descubierto por Tracert para un TTL específico."""

    ttl: int
    rtts_ms: list[Optional[float]]
    responder_ip: Optional[str]
    hostname: str
    status_code: int
    status_label: str
    reached_destination: bool
    reply_ttl: Optional[int]
    sample_request: bytes
    sample_reply: Optional[bytes]


def run_tracert(
    target: str,
    src_ip: str = "0.0.0.0",
    max_hops: int = 30,
    probes_per_hop: int = 3,
    timeout_ms: int = 1200,
    resolve_dns: bool = True,
    on_hop: Optional[Callable[[TracertHop], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[str, list[TracertHop]]:
    """Rastrea la ruta salto a salto incrementando TTL desde 1 hasta max_hops."""
    _, target_ip = resolve_target_host(target)
    hops_limit = max(1, min(64, int(max_hops)))
    probes_n = max(1, min(3, int(probes_per_hop)))
    hops: list[TracertHop] = []

    with IcmpSession() as session:
        seq = 1
        for ttl in range(1, hops_limit + 1):
            if stop_event and stop_event.is_set():
                break

            rtts: list[Optional[float]] = []
            responder_ip: Optional[str] = None
            status_code = 11010
            status_label = "Tiempo de espera agotado (*)"
            reached = False
            reply_ttl: Optional[int] = None
            sample_req = b""
            sample_rep: Optional[bytes] = None

            for _ in range(probes_n):
                if stop_event and stop_event.is_set():
                    break
                res = session.send_echo(
                    target_ip=target_ip,
                    src_ip=src_ip,
                    ttl=ttl,
                    timeout_ms=timeout_ms,
                    payload=DEFAULT_PING_PAYLOAD,
                    sequence=seq,
                )
                seq += 1
                sample_req = res.request_packet
                rtts.append(res.rtt_ms)
                if res.responder_ip and responder_ip is None:
                    responder_ip = res.responder_ip
                    status_code = res.status_code
                    status_label = res.status_label
                    reply_ttl = res.reply_ttl
                    sample_rep = res.reply_packet
                if res.success or (res.responder_ip == target_ip and res.status_code == 0):
                    reached = True
                    responder_ip = res.responder_ip
                    status_code = res.status_code
                    status_label = "Echo Reply (Destino alcanzado)"
                    reply_ttl = res.reply_ttl
                    sample_rep = res.reply_packet

            if stop_event and stop_event.is_set() and not rtts:
                break

            hostname = ""
            if resolve_dns and responder_ip:
                hostname = resolve_hostname_safe(responder_ip)

            hop = TracertHop(
                ttl=ttl,
                rtts_ms=rtts,
                responder_ip=responder_ip,
                hostname=hostname,
                status_code=status_code,
                status_label=status_label,
                reached_destination=reached,
                reply_ttl=reply_ttl,
                sample_request=sample_req,
                sample_reply=sample_rep,
            )
            hops.append(hop)
            if on_hop:
                on_hop(hop)

            if reached:
                break

    return target_ip, hops


def format_probe_ms(rtt: Optional[float]) -> str:
    """Formatea el tiempo de una sonda de Tracert."""
    if rtt is None:
        return "*"
    if rtt < 1.0:
        return "<1 ms"
    return f"{rtt:.1f} ms"


def format_tracert_report(target_input: str, target_ip: str, hops: list[TracertHop]) -> str:
    """Genera el reporte de ruta de Tracert listo para exportar a .txt."""
    lines = [
        f"REPORTE TRACERT ICMP — {target_input} ({target_ip})",
        "=" * 84,
        f"{'Salto':<6} {'Sonda 1':<10} {'Sonda 2':<10} {'Sonda 3':<10} {'IP':<16} {'Host / Estado'}",
        "-" * 84,
    ]
    for h in hops:
        p = [format_probe_ms(h.rtts_ms[i]) if i < len(h.rtts_ms) else "—" for i in range(3)]
        ip_col = h.responder_ip or "*"
        host_col = f"{h.hostname} ({h.status_label})" if h.hostname else h.status_label
        lines.append(f"{h.ttl:<6} {p[0]:<10} {p[1]:<10} {p[2]:<10} {ip_col:<16} {host_col}")

    last_with_rep = next((h for h in reversed(hops) if h.sample_reply is not None), None)
    if last_with_rep and last_with_rep.sample_reply:
        lines.extend(
            [
                "",
                f"INSPECCIÓN DEL SALTO {last_with_rep.ttl} (TTL={last_with_rep.ttl})",
                "-" * 84,
                "Sonda ICMP enviada:",
                format_hex_dump(last_with_rep.sample_request),
                "",
                "Respuesta ICMP recibida:",
                format_hex_dump(last_with_rep.sample_reply),
                "",
                "Campos byte a byte de la respuesta:",
            ]
        )
        for rng, name, val in describe_ipv4_icmp_fields(last_with_rep.sample_reply):
            lines.append(f"Bytes {rng:<7} | {name:<28} | {val}")
    return "\n".join(lines)
