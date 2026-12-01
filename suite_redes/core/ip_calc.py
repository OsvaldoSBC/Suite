"""Calculadora de Direccionamiento IPv4 (Clasificación, Subnetting y Supernetting).

Soporta:
- Clasificación completa de IPv4: Tipo de red (Pública, Privada, Loopback, Multicast,
  Reservada), Clase (A–E), máscara por defecto, red base y bits del primer octeto.
- Regla clásica (2^n - 2 para subredes y hosts, 192.168.0.0/16 como privada /16)
  y modo CIDR estándar (2^n, /31 y /32).
- Subnetting (prefijo > base), Red única (prefijo == base) y Supernetting (prefijo < base).
- Cálculo O(1) de cualquier subred y lista de hosts para soportar redes grandes sin bloqueo.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Literal


CalcMode = Literal["hosts", "subnets", "prefix"]
OperationKind = Literal["subnetting", "supernetting", "single"]


@dataclass(frozen=True)
class IpClassification:
    """Clasificación completa de una dirección IPv4."""

    ip: str
    ip_int: int
    ip_bin: str
    clase: str
    tipo_red: str
    first_octet_rule: str
    is_private: bool
    subnettable: bool
    base_prefix: int
    base_mask: str
    base_network: str
    note: str = ""

    @property
    def categoria(self) -> str:
        """Alias compatible con código/pruebas existentes."""
        return self.tipo_red


@dataclass(frozen=True)
class SubnetEntry:
    """Información de una subred, red única o superred."""

    index: int
    network_ip: str
    prefix: int
    first_host: str
    last_host: str
    broadcast_ip: str
    network_int: int
    host_count: int

    @property
    def cidr(self) -> str:
        return f"{self.network_ip}/{self.prefix}"


@dataclass(frozen=True)
class SubnetPlan:
    """Resultado completo del cálculo de direccionamiento para una IP."""

    classification: IpClassification
    operation_kind: OperationKind
    mode_used: CalcMode
    classful_minus_two: bool
    base_prefix: int
    new_prefix: int
    subnet_bits: int
    host_bits: int
    subnet_count: int
    hosts_per_subnet: int
    subnet_mask: str
    subnet_mask_bin: str
    base_network_int: int

    def get_subnet(self, index_1based: int) -> SubnetEntry:
        """Calcula en O(1) la subred/bloque en la posición 1..subnet_count."""
        if not (1 <= index_1based <= self.subnet_count):
            raise IndexError(f"Índice de subred fuera de rango: {index_1based}")

        if self.operation_kind == "single":
            net_int = self.base_network_int
            entry_prefix = self.new_prefix
            h_bits = self.host_bits
        elif self.operation_kind == "supernetting":
            # En supernetting listamos los bloques de tamaño base_prefix dentro de la superred
            entry_prefix = self.base_prefix
            h_bits = 32 - self.base_prefix
            net_int = self.base_network_int + ((index_1based - 1) << h_bits)
        else:
            raw_idx = index_1based if self.classful_minus_two else (index_1based - 1)
            entry_prefix = self.new_prefix
            h_bits = self.host_bits
            net_int = self.base_network_int + (raw_idx << self.host_bits)

        return _build_entry(index_1based, net_int, entry_prefix, h_bits)

    def get_supernet_summary(self) -> SubnetEntry:
        """Devuelve la superred completa (o red principal) como SubnetEntry."""
        return _build_entry(0, self.base_network_int, self.new_prefix, self.host_bits)

    def get_subnet_hosts(
        self,
        subnet_index: int,
        start: int = 1,
        count: int = 256,
        full_supernet: bool = False,
    ) -> list[tuple[int, str]]:
        """Devuelve un segmento paginado [(num_host, ip_str)] de la subred o superred."""
        if full_supernet and self.operation_kind == "supernetting":
            entry = self.get_supernet_summary()
            total = entry.host_count
            prefix = self.new_prefix
        else:
            entry = self.get_subnet(subnet_index)
            total = entry.host_count
            prefix = entry.prefix

        s = max(1, start)
        e = min(total, s + count - 1)
        if prefix == 32:
            return [(1, int_to_ip(entry.network_int))] if s == 1 else []
        if prefix == 31:
            return [(j, int_to_ip(entry.network_int + (j - 1))) for j in range(s, e + 1)]
        return [(j, int_to_ip(entry.network_int + j)) for j in range(s, e + 1)]


def _build_entry(index: int, net_int: int, prefix: int, host_bits: int) -> SubnetEntry:
    if prefix == 32:
        ip_s = int_to_ip(net_int)
        return SubnetEntry(index, ip_s, 32, ip_s, ip_s, "—", net_int, 1)
    if prefix == 31:
        ip_0 = int_to_ip(net_int)
        ip_1 = int_to_ip(net_int + 1)
        return SubnetEntry(index, ip_0, 31, ip_0, ip_1, "— (Punto a punto)", net_int, 2)

    bcast_int = net_int + ((1 << host_bits) - 1)
    host_cnt = (1 << host_bits) - 2
    return SubnetEntry(
        index=index,
        network_ip=int_to_ip(net_int),
        prefix=prefix,
        first_host=int_to_ip(net_int + 1),
        last_host=int_to_ip(bcast_int - 1),
        broadcast_ip=int_to_ip(bcast_int),
        network_int=net_int,
        host_count=host_cnt,
    )


def int_to_ip(val: int) -> str:
    return str(ipaddress.IPv4Address(val & 0xFFFFFFFF))


def prefix_to_mask_int(prefix: int) -> int:
    if prefix == 0:
        return 0
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF


def prefix_to_mask_str(prefix: int) -> str:
    return int_to_ip(prefix_to_mask_int(prefix))


def mask_to_binary_str(mask_int: int) -> str:
    b = f"{mask_int:032b}"
    return f"{b[0:8]}.{b[8:16]}.{b[16:24]}.{b[24:32]}"


def classify_ip(ip_str: str, respect_class_private_rules: bool = True) -> IpClassification:
    """Clasifica una dirección IPv4 con tipo de red, clase, máscara y bits."""
    addr = ipaddress.IPv4Address(ip_str.strip())
    ip_int = int(addr)
    ip_bin = mask_to_binary_str(ip_int)
    a, b, _, _ = addr.packed

    if a == 0:
        return IpClassification(
            ip=str(addr),
            ip_int=ip_int,
            ip_bin=ip_bin,
            clase="Clase A",
            tipo_red="Reservada (0.0.0.0/8)",
            first_octet_rule="0xxxxxxx (0)",
            is_private=False,
            subnettable=False,
            base_prefix=8,
            base_mask="255.0.0.0",
            base_network="0.0.0.0",
            note="Dirección reservada para identificar esta red / ruta por defecto.",
        )

    if a == 127:
        return IpClassification(
            ip=str(addr),
            ip_int=ip_int,
            ip_bin=ip_bin,
            clase="Clase A",
            tipo_red="Loopback (Localhost)",
            first_octet_rule="0xxxxxxx (127)",
            is_private=True,
            subnettable=True,
            base_prefix=8,
            base_mask="255.0.0.0",
            base_network="127.0.0.0",
            note="Reservada para pruebas locales de bucle invertido (localhost).",
        )

    if respect_class_private_rules:
        if a == 10:
            return IpClassification(
                ip=str(addr),
                ip_int=ip_int,
                ip_bin=ip_bin,
                clase="Clase A",
                tipo_red="Privada (RFC 1918)",
                first_octet_rule="0xxxxxxx (1–126)",
                is_private=True,
                subnettable=True,
                base_prefix=8,
                base_mask="255.0.0.0",
                base_network="10.0.0.0",
                note="Bloque privado interno 10.0.0.0/8.",
            )
        if a == 172 and 16 <= b <= 31:
            return IpClassification(
                ip=str(addr),
                ip_int=ip_int,
                ip_bin=ip_bin,
                clase="Clase B",
                tipo_red="Privada (RFC 1918)",
                first_octet_rule="10xxxxxx (128–191)",
                is_private=True,
                subnettable=True,
                base_prefix=12,
                base_mask="255.240.0.0",
                base_network="172.16.0.0",
                note="Bloque privado interno 172.16.0.0/12 (172.16.x.x – 172.31.x.x).",
            )
        if a == 192 and b == 168:
            return IpClassification(
                ip=str(addr),
                ip_int=ip_int,
                ip_bin=ip_bin,
                clase="Clase C",
                tipo_red="Privada (RFC 1918)",
                first_octet_rule="110xxxxx (192–223)",
                is_private=True,
                subnettable=True,
                base_prefix=16,
                base_mask="255.255.0.0",
                base_network="192.168.0.0",
                note="Origen Clase C, tratada como red privada 192.168.0.0 con prefijo /16.",
            )

    if 1 <= a <= 126:
        base_net = int_to_ip(ip_int & prefix_to_mask_int(8))
        is_priv = a == 10
        return IpClassification(
            ip=str(addr),
            ip_int=ip_int,
            ip_bin=ip_bin,
            clase="Clase A",
            tipo_red="Privada (RFC 1918)" if is_priv else "Pública",
            first_octet_rule="0xxxxxxx (1–126)",
            is_private=is_priv,
            subnettable=True,
            base_prefix=8,
            base_mask="255.0.0.0",
            base_network=base_net,
            note="Red privada 10.0.0.0/8." if is_priv else "Dirección pública enrutable de Clase A.",
        )

    if 128 <= a <= 191:
        base_net = int_to_ip(ip_int & prefix_to_mask_int(16))
        is_priv = a == 172 and 16 <= b <= 31
        return IpClassification(
            ip=str(addr),
            ip_int=ip_int,
            ip_bin=ip_bin,
            clase="Clase B",
            tipo_red="Privada (RFC 1918)" if is_priv else "Pública",
            first_octet_rule="10xxxxxx (128–191)",
            is_private=is_priv,
            subnettable=True,
            base_prefix=16,
            base_mask="255.255.0.0",
            base_network=base_net,
            note="Rango privado 172.16–172.31 (modo CIDR /16)." if is_priv else "Dirección pública enrutable de Clase B.",
        )

    if 192 <= a <= 223:
        base_net = int_to_ip(ip_int & prefix_to_mask_int(24))
        is_priv = a == 192 and b == 168
        return IpClassification(
            ip=str(addr),
            ip_int=ip_int,
            ip_bin=ip_bin,
            clase="Clase C",
            tipo_red="Privada (RFC 1918)" if is_priv else "Pública",
            first_octet_rule="110xxxxx (192–223)",
            is_private=is_priv,
            subnettable=True,
            base_prefix=24,
            base_mask="255.255.255.0",
            base_network=base_net,
            note="Rango privado 192.168.x.x (modo CIDR /24)." if is_priv else "Dirección pública enrutable de Clase C.",
        )

    if 224 <= a <= 239:
        return IpClassification(
            ip=str(addr),
            ip_int=ip_int,
            ip_bin=ip_bin,
            clase="Clase D",
            tipo_red="Multicast",
            first_octet_rule="1110xxxx (224–239)",
            is_private=False,
            subnettable=False,
            base_prefix=32,
            base_mask="255.255.255.255",
            base_network=str(addr),
            note="Direcciones de grupo multicast; no usan máscara de subred tradicional.",
        )

    return IpClassification(
        ip=str(addr),
        ip_int=ip_int,
        ip_bin=ip_bin,
        clase="Clase E",
        tipo_red="Reservada / Experimental",
        first_octet_rule="1111xxxx (240–255)",
        is_private=False,
        subnettable=False,
        base_prefix=32,
        base_mask="255.255.255.255",
        base_network=str(addr),
        note="Reservada para uso experimental o futuro.",
    )


def calculate_subnets(
    ip_str: str,
    mode: CalcMode,
    value: int,
    respect_class_private_rules: bool = True,
    classful_minus_two: bool = True,
    override_base_prefix: int | None = None,
) -> SubnetPlan:
    """Calcula Subnetting, Red única o Supernetting (prefijo menor al de base)."""
    cls = classify_ip(ip_str, respect_class_private_rules=respect_class_private_rules)
    if not cls.subnettable:
        raise ValueError(f"La dirección {cls.ip} ({cls.clase} — {cls.tipo_red}) no admite máscara de subred.")

    base_prefix = override_base_prefix if override_base_prefix is not None else cls.base_prefix
    if not (1 <= base_prefix <= 30):
        raise ValueError(f"Prefijo base inválido: /{base_prefix}. Debe estar entre /1 y /30.")

    available_bits = 32 - base_prefix
    min_sub_bits = 2 if classful_minus_two else 1
    min_host_bits = 2 if classful_minus_two else 1

    if mode == "hosts":
        if value < 1:
            raise ValueError("La cantidad de hosts debe ser al menos 1.")
        host_bits = None
        for h in range(min_host_bits, available_bits - min_sub_bits + 1):
            cap = (1 << h) - 2 if h >= 2 else 2
            if cap >= value:
                host_bits = h
                break
        if host_bits is None:
            raise ValueError(
                f"No hay suficientes bits disponibles (base /{base_prefix}) para {value} hosts por subred. "
                "Si necesitas más hosts en una sola red, elige 'Prefijo (/)' con un prefijo menor (Supernetting)."
            )
        subnet_bits = available_bits - host_bits
        new_prefix = base_prefix + subnet_bits
        op_kind: OperationKind = "subnetting"

    elif mode == "subnets":
        if value < 1:
            raise ValueError("La cantidad de subredes debe ser al menos 1.")
        if value == 1:
            subnet_bits = 0
            new_prefix = base_prefix
            host_bits = available_bits
            op_kind = "single"
        else:
            subnet_bits = None
            for s in range(min_sub_bits, available_bits - min_host_bits + 1):
                cap = (1 << s) - 2 if classful_minus_two else (1 << s)
                if cap >= value:
                    subnet_bits = s
                    break
            if subnet_bits is None:
                raise ValueError(
                    f"No es posible crear {value} subredes partiendo del prefijo base /{base_prefix}."
                )
            host_bits = available_bits - subnet_bits
            new_prefix = base_prefix + subnet_bits
            op_kind = "subnetting"

    elif mode == "prefix":
        new_prefix = int(value)
        max_pref = 30 if classful_minus_two else 32
        if new_prefix < 1 or new_prefix > 32:
            raise ValueError(
                f"En IPv4 el prefijo válido va de /1 a /{max_pref} (recibido /{new_prefix}); "
                "una dirección IPv4 solo tiene 32 bits."
            )
        if classful_minus_two and new_prefix > 30:
            raise ValueError(
                f"En modo clásico (2ⁿ-2) el prefijo máximo para tener hosts válidos es /30 (recibido /{new_prefix}). "
                "Desactiva la regla clásica si necesitas /31 o /32."
            )

        if new_prefix > base_prefix:
            op_kind = "subnetting"
            subnet_bits = new_prefix - base_prefix
            if classful_minus_two and subnet_bits < 2:
                raise ValueError(
                    f"En modo clásico (2ⁿ-2) se requieren al menos 2 bits de subred (>= /{base_prefix + 2}). "
                    "Desactiva la regla clásica o usa otro prefijo."
                )
            host_bits = 32 - new_prefix
        elif new_prefix == base_prefix:
            op_kind = "single"
            subnet_bits = 0
            host_bits = 32 - new_prefix
        else:
            # Prefijo menor a la base -> Supernetting (CIDR / agregación de redes)
            op_kind = "supernetting"
            subnet_bits = base_prefix - new_prefix
            host_bits = 32 - new_prefix
    else:
        raise ValueError(f"Modo inválido: {mode}")

    if op_kind == "single":
        subnet_count = 1
        base_network_int = cls.ip_int & prefix_to_mask_int(base_prefix)
    elif op_kind == "supernetting":
        subnet_count = 1 << subnet_bits  # Cantidad de redes base agrupadas en la superred
        base_network_int = cls.ip_int & prefix_to_mask_int(new_prefix)
    else:
        subnet_count = (1 << subnet_bits) - 2 if classful_minus_two else (1 << subnet_bits)
        base_network_int = cls.ip_int & prefix_to_mask_int(base_prefix)

    if new_prefix == 32:
        hosts_per_subnet = 1
    elif new_prefix == 31:
        hosts_per_subnet = 2
    else:
        hosts_per_subnet = (1 << host_bits) - 2

    mask_int = prefix_to_mask_int(new_prefix)

    return SubnetPlan(
        classification=cls,
        operation_kind=op_kind,
        mode_used=mode,
        classful_minus_two=classful_minus_two,
        base_prefix=base_prefix,
        new_prefix=new_prefix,
        subnet_bits=subnet_bits,
        host_bits=host_bits,
        subnet_count=subnet_count,
        hosts_per_subnet=hosts_per_subnet,
        subnet_mask=int_to_ip(mask_int),
        subnet_mask_bin=mask_to_binary_str(mask_int),
        base_network_int=base_network_int,
    )


def export_subnets_to_file(plan: SubnetPlan, filepath: str, max_write: int = 200_000) -> int:
    """Exporta la lista de subredes o bloques agrupados a texto."""
    total = min(plan.subnet_count, max_write)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(
            f"Calculadora IP - {plan.classification.ip} ({plan.classification.clase}, {plan.classification.tipo_red})\n"
        )
        f.write(
            f"Operación: {plan.operation_kind.upper()} | Base /{plan.base_prefix} -> Máscara {plan.subnet_mask} (/{plan.new_prefix})\n"
        )
        if plan.operation_kind == "supernetting":
            sup = plan.get_supernet_summary()
            f.write(
                f"Superred: {sup.cidr} | Rango: {sup.first_host} - {sup.last_host} | Broadcast: {sup.broadcast_ip}\n"
            )
            f.write(f"Redes /{plan.base_prefix} agrupadas: {plan.subnet_count} | Hosts totales: {plan.hosts_per_subnet}\n")
        else:
            f.write(f"Subredes: {plan.subnet_count} | Hosts/subred: {plan.hosts_per_subnet}\n")
        f.write("-" * 78 + "\n")
        f.write(f"{'#':<8} {'Red/Prefijo':<22} {'Primer Host':<18} {'Último Host':<18} {'Broadcast'}\n")
        f.write("-" * 78 + "\n")
        for idx in range(1, total + 1):
            s = plan.get_subnet(idx)
            f.write(
                f"{idx:<8} {s.cidr:<22} {s.first_host:<18} {s.last_host:<18} {s.broadcast_ip}\n"
            )
    return total


def export_hosts_to_file(
    plan: SubnetPlan,
    subnet_index: int,
    filepath: str,
    max_write: int = 200_000,
    full_supernet: bool = False,
) -> int:
    """Exporta la lista de hosts de la subred o superred seleccionada."""
    if full_supernet and plan.operation_kind == "supernetting":
        sub = plan.get_supernet_summary()
        title_lbl = f"Superred {sub.cidr}"
    else:
        sub = plan.get_subnet(subnet_index)
        title_lbl = f"Subred #{subnet_index}: {sub.cidr}"

    total = min(sub.host_count, max_write)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(f"Hosts de {title_lbl}\n")
        f.write(f"Máscara: {prefix_to_mask_str(sub.prefix)} | Broadcast: {sub.broadcast_ip}\n")
        f.write(f"Total hosts válidos: {sub.host_count}\n")
        f.write("-" * 40 + "\n")
        for idx, ip_str in plan.get_subnet_hosts(subnet_index, start=1, count=total, full_supernet=full_supernet):
            f.write(f"{idx}. {ip_str}\n")
    return total
