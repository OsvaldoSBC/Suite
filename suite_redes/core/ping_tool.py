"""Lógica de Ping ICMP con armado de paquetes, filtros y estadísticas en vivo."""

from __future__ import annotations

from dataclasses import dataclass
import threading
import time
from typing import Callable, Optional

from core.arp_proto import format_hex_dump
from core.icmp_proto import (
    IcmpProbeResult,
    IcmpSession,
    describe_ipv4_icmp_fields,
    estimate_os_from_ttl,
    resolve_target_host,
)


@dataclass(frozen=True)
class PingStats:
    """Resumen estadístico acumulado de una sesión Ping."""

    sent: int
    received: int
    lost: int
    loss_pct: float
    min_ms: Optional[float]
    avg_ms: Optional[float]
    max_ms: Optional[float]
    last_ttl: Optional[int]


def make_ping_payload(size: int) -> bytes:
    """Genera un payload ASCII reproducible del tamaño indicado (8..1400 bytes)."""
    clamped = max(8, min(1400, int(size)))
    seed = b"SuiteRedes-ICMP-Echo-"
    repeated = (seed * ((clamped // len(seed)) + 1))[:clamped]
    return repeated


def compute_ping_stats(results: list[IcmpProbeResult]) -> PingStats:
    """Calcula estadísticas de envío, pérdida y RTT sobre la lista de sondas."""
    sent = len(results)
    rtts = [r.rtt_ms for r in results if r.success and r.rtt_ms is not None]
    received = len(rtts)
    lost = sent - received
    loss_pct = (lost / sent * 100.0) if sent > 0 else 0.0
    last_ttl = next((r.reply_ttl for r in reversed(results) if r.success and r.reply_ttl is not None), None)
    if not rtts:
        return PingStats(
            sent=sent,
            received=0,
            lost=lost,
            loss_pct=loss_pct,
            min_ms=None,
            avg_ms=None,
            max_ms=None,
            last_ttl=last_ttl,
        )
    return PingStats(
        sent=sent,
        received=received,
        lost=lost,
        loss_pct=loss_pct,
        min_ms=min(rtts),
        avg_ms=sum(rtts) / len(rtts),
        max_ms=max(rtts),
        last_ttl=last_ttl,
    )


def run_ping(
    target: str,
    src_ip: str = "0.0.0.0",
    count: int = 4,
    ttl: int = 64,
    timeout_ms: int = 1500,
    payload_size: int = 32,
    interval_s: float = 0.65,
    on_probe: Optional[Callable[[IcmpProbeResult, PingStats], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[str, list[IcmpProbeResult], PingStats]:
    """Ejecuta una serie de sondas ICMP Echo Request (count=0 para modo continuo)."""
    _, target_ip = resolve_target_host(target)
    payload = make_ping_payload(payload_size)
    results: list[IcmpProbeResult] = []
    seq = 1

    with IcmpSession() as session:
        while True:
            if stop_event and stop_event.is_set():
                break
            if count > 0 and seq > count:
                break

            res = session.send_echo(
                target_ip=target_ip,
                src_ip=src_ip,
                ttl=ttl,
                timeout_ms=timeout_ms,
                payload=payload,
                sequence=seq,
            )
            results.append(res)
            stats = compute_ping_stats(results)
            if on_probe:
                on_probe(res, stats)

            seq += 1
            if count > 0 and seq > count:
                break
            if stop_event:
                if stop_event.wait(interval_s):
                    break
            else:
                time.sleep(interval_s)

    return target_ip, results, compute_ping_stats(results)


def format_ping_report(
    target_input: str,
    target_ip: str,
    results: list[IcmpProbeResult],
    stats: PingStats,
) -> str:
    """Genera un reporte completo de la sesión Ping para exportar a .txt."""
    lines = [
        f"REPORTE PING ICMP — {target_input} ({target_ip})",
        "=" * 74,
        f"Enviados: {stats.sent} | Recibidos: {stats.received} | Perdidos: {stats.lost} ({stats.loss_pct:.1f}%)",
    ]
    if stats.min_ms is not None and stats.avg_ms is not None and stats.max_ms is not None:
        lines.append(
            f"RTT (ms): Mínimo={stats.min_ms:.2f} | Promedio={stats.avg_ms:.2f} | Máximo={stats.max_ms:.2f}"
        )
    if stats.last_ttl is not None:
        lines.append(f"TTL de respuesta: {stats.last_ttl} -> {estimate_os_from_ttl(stats.last_ttl)}")
    lines.extend(["", "DETALLE POR PAQUETE", "-" * 74])

    for r in results:
        rtt_txt = f"{r.rtt_ms:.2f} ms" if r.rtt_ms is not None else "—"
        ttl_txt = str(r.reply_ttl) if r.reply_ttl is not None else "—"
        resp_txt = r.responder_ip or "—"
        lines.append(
            f"Seq={r.sequence:<3} | Resp={resp_txt:<15} | Bytes={r.payload_size:<4} | "
            f"Tiempo={rtt_txt:<9} | TTL={ttl_txt:<3} | {r.status_label}"
        )

    if results:
        last = results[-1]
        lines.extend(["", "ÚLTIMO ECHO REQUEST (IPv4 + ICMP)", "-" * 74, format_hex_dump(last.request_packet)])
        if last.reply_packet:
            lines.extend(["", "ÚLTIMA RESPUESTA (IPv4 + ICMP)", "-" * 74, format_hex_dump(last.reply_packet)])
            lines.extend(["", "CAMPOS BYTE A BYTE DE LA RESPUESTA", "-" * 74])
            for rng, name, val in describe_ipv4_icmp_fields(last.reply_packet):
                lines.append(f"Bytes {rng:<7} | {name:<28} | {val}")
    return "\n".join(lines)
