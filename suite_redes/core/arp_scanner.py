"""Lógica del Scanner ARP concurrente y resistente para Windows (basado en SendARP)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import ipaddress
import threading
import time
from typing import Callable, Optional

from core.net_utils import (
    format_mac,
    resolve_hostname_safe,
    resolve_mac_sendarp,
    wake_probe_udp,
)


MAX_SCAN_HOSTS = 4096


@dataclass(frozen=True)
class ArpHostEntry:
    """Host encontrado durante el escaneo ARP."""

    ip: str
    mac: str
    elapsed_ms: float
    note: str = ""
    hostname: str = ""


def build_scan_targets(
    base_ip: str,
    start_host: int = 1,
    end_host: int = 254,
) -> list[str]:
    """Genera las IPs del segmento /24 (o rango dado en último octeto) como en clase."""
    addr = ipaddress.IPv4Address(base_ip.strip())
    octets = str(addr).split(".")
    prefix_3 = ".".join(octets[:3])
    s = max(1, min(254, int(start_host)))
    e = max(s, min(254, int(end_host)))
    return [f"{prefix_3}.{i}" for i in range(s, e + 1)]


def build_ip_range_targets(
    start_ip: str,
    end_ip: str,
    max_hosts: int = MAX_SCAN_HOSTS,
) -> tuple[list[str], bool]:
    """Genera IPs desde start_ip hasta end_ip (soporta múltiples subsegmentos)."""
    a = ipaddress.IPv4Address(start_ip.strip())
    b = ipaddress.IPv4Address(end_ip.strip())
    if int(a) > int(b):
        raise ValueError("La IP inicial no puede ser mayor que la IP final.")
    total = int(b) - int(a) + 1
    truncated = total > max_hosts
    count = min(total, max_hosts)
    return [str(ipaddress.IPv4Address(int(a) + i)) for i in range(count)], truncated


def build_subnet_targets(
    iface_ip: str,
    iface_mask: str,
    max_hosts: int = MAX_SCAN_HOSTS,
) -> tuple[list[str], bool, str]:
    """Genera los hosts reales según la máscara de la interfaz activa.

    Si la red supera `max_hosts` (ej. /16 o /8), acota al segmento /24 de `iface_ip`
    e informa que se usó ese segmento para evitar escaneos interminables.
    """
    iface = ipaddress.IPv4Interface(f"{iface_ip}/{iface_mask}")
    net = iface.network
    if net.num_addresses <= 2:
        return [iface_ip], False, f"{net}"
    total_hosts = net.num_addresses - 2
    if total_hosts <= max_hosts:
        return [str(h) for h in net.hosts()], False, str(net)
    # Red grande (/16, /8): enfocamos al /24 local de la interfaz
    local_24 = ipaddress.IPv4Interface(f"{iface_ip}/24").network
    return [str(h) for h in local_24.hosts()], True, f"{local_24} (acotado desde {net})"


def build_cidr_targets(cidr: str, max_hosts: int = MAX_SCAN_HOSTS) -> tuple[list[str], bool]:
    """Genera las IPs de host de una red CIDR (con aviso si excede el tope seguro)."""
    net = ipaddress.IPv4Network(cidr.strip(), strict=False)
    if net.num_addresses == 1:
        return [str(net.network_address)], False
    if net.num_addresses == 2:
        return [str(net.network_address), str(net.broadcast_address)], False
    total = net.num_addresses - 2
    truncated = total > max_hosts
    hosts: list[str] = []
    for h in net.hosts():
        hosts.append(str(h))
        if len(hosts) >= max_hosts:
            break
    return hosts, truncated


def analyze_targets_scope(
    targets: list[str],
    iface_ip: str,
    iface_mask: str,
) -> list[str]:
    """Devuelve advertencias preventivas cuando hay IPs propensas a fallar en ARP."""
    warnings: list[str] = []
    if not targets:
        return ["No hay IPs válidas en el rango indicado."]

    iface = ipaddress.IPv4Interface(f"{iface_ip}/{iface_mask}")
    net = iface.network
    if ipaddress.IPv4Address(iface_ip) in ipaddress.IPv4Network("169.254.0.0/16"):
        warnings.append("La interfaz usa dirección APIPA (169.254.x.x); puede estar sin red/DHCP.")

    outside = sum(1 for ip in targets if ipaddress.IPv4Address(ip) not in net)
    if outside == len(targets):
        warnings.append(
            f"Todas las IPs ({outside}) están fuera de tu subred ({net}); ARP no cruza routers."
        )
    elif outside > 0:
        warnings.append(
            f"{outside} de {len(targets)} IPs están fuera de tu subred ({net}) y no responderán a ARP."
        )
    return warnings


def run_arp_scan(
    targets: list[str],
    src_ip: str,
    src_mac: str,
    gateway_ip: str = "",
    timeout_budget_ms: int = 200,
    max_workers: int = 64,
    retry_missed: bool = True,
    resolve_names: bool = False,
    stop_event: Optional[threading.Event] = None,
    on_progress: Optional[Callable[[int, int, Optional[ArpHostEntry], int], None]] = None,
) -> list[ArpHostEntry]:
    """Escanea IPs en paralelo usando SendARP con segunda pasada opcional para Wi-Fi/dormidos.

    on_progress recibe: (progreso_actual, total_en_pasada, nueva_entrada_o_None, numero_pasada).
    """
    _ = timeout_budget_ms
    total = len(targets)
    if total == 0:
        return []

    found_map: dict[str, ArpHostEntry] = {}

    def _make_entry(ip: str, mac_bytes: bytes, elapsed_ms: float, pass_num: int) -> ArpHostEntry:
        if ip == src_ip:
            note = "Este equipo"
        elif gateway_ip and ip == gateway_ip:
            note = "Puerta de enlace"
        elif pass_num > 1:
            note = "Activo (2ª pasada)"
        else:
            note = "Activo"
        hostname = resolve_hostname_safe(ip) if resolve_names else ""
        return ArpHostEntry(
            ip=ip,
            mac=format_mac(mac_bytes),
            elapsed_ms=elapsed_ms,
            note=note,
            hostname=hostname,
        )

    def _probe(ip: str, pass_num: int) -> Optional[ArpHostEntry]:
        if stop_event and stop_event.is_set():
            return None
        if ip == src_ip:
            hostname = resolve_hostname_safe(ip) if resolve_names else ""
            return ArpHostEntry(
                ip=ip,
                mac=src_mac,
                elapsed_ms=0.1,
                note="Este equipo",
                hostname=hostname,
            )
        if pass_num > 1:
            wake_probe_udp(ip)
        mac_bytes, elapsed_ms, _ = resolve_mac_sendarp(ip, src_ip)
        if mac_bytes is None:
            return None
        return _make_entry(ip, mac_bytes, elapsed_ms, pass_num)

    # Pasada 1: barrido rápido completo
    completed = 0
    missed: list[str] = []
    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, total))) as pool:
        futures = {pool.submit(_probe, ip, 1): ip for ip in targets}
        for fut in as_completed(futures):
            ip = futures[fut]
            if stop_event and stop_event.is_set():
                for pending in futures:
                    pending.cancel()
                break
            entry = fut.result()
            completed += 1
            if entry is not None:
                found_map[ip] = entry
            else:
                missed.append(ip)
            if on_progress:
                on_progress(completed, total, entry, 1)

    # Pasada 2: reintento con estímulo UDP para dispositivos en reposo / pérdida Wi-Fi
    if retry_missed and missed and not (stop_event and stop_event.is_set()):
        time.sleep(0.12)
        retry_total = len(missed)
        retry_done = 0
        with ThreadPoolExecutor(max_workers=min(24, retry_total)) as pool:
            futures = {pool.submit(_probe, ip, 2): ip for ip in missed}
            for fut in as_completed(futures):
                ip = futures[fut]
                if stop_event and stop_event.is_set():
                    for pending in futures:
                        pending.cancel()
                    break
                entry = fut.result()
                retry_done += 1
                if entry is not None and ip not in found_map:
                    found_map[ip] = entry
                    if on_progress:
                        on_progress(retry_done, retry_total, entry, 2)
                elif on_progress:
                    on_progress(retry_done, retry_total, None, 2)

    results = list(found_map.values())
    results.sort(key=lambda h: ipaddress.IPv4Address(h.ip))
    return results


def format_scan_report_txt(results: list[ArpHostEntry], interface_label: str) -> str:
    """Genera reporte en texto plano compatible con la práctica de clase."""
    lines = [
        f"Scanner ARP - Interfaz: {interface_label}",
        f"Fecha: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"Hosts encontrados: {len(results)}",
        "-" * 82,
        f"{'IP':<18} {'MAC':<20} {'Tiempo (ms)':<12} {'Nombre':<18} {'Nota'}",
        "-" * 82,
    ]
    for r in results:
        lines.append(
            f"{r.ip:<18} {r.mac:<20} {r.elapsed_ms:<12.2f} {(r.hostname or '—'):<18} {r.note}"
        )
    return "\n".join(lines) + "\n"


def format_scan_report_csv(results: list[ArpHostEntry]) -> str:
    """Genera reporte CSV de IPs y MACs encontradas."""
    lines = ["IP,MAC,Tiempo_ms,Nombre,Nota"]
    for r in results:
        lines.append(f"{r.ip},{r.mac},{r.elapsed_ms:.2f},{r.hostname},{r.note}")
    return "\n".join(lines) + "\n"
