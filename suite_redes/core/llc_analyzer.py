"""Analizador de Tramas LLC (IEEE 802.2 / IEEE 802.3).

Decodifica:
- Encabezado MAC (bytes 0..13): DD, DF y Longitud / EtherType.
- Encabezado LLC (bytes 14+):
    * DSAP (byte 14): protocolo SAP (bits 7..1) + bit I/G (Individual / Grupo).
    * SSAP (byte 15): protocolo SAP (bits 7..1) + bit C/R (Comando / Respuesta).
    * Control (byte 16 y 17):
        - Información (bit 0 == 0): N(S), N(R), P/F.
        - Supervisión (bits 1..0 == 01): RR, RNR, REJ, SREJ, N(R), P/F.
        - No Numerada (bits 1..0 == 11): SNRM, SNRME, SARM, SARME, SABM, SABME,
          UA, DISC, RD, DM, UI, XID, TEST, FRMR, SIM, RIM, UP, RSET y P/F.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Optional


# Tabla de SAPs IEEE 802.2 (basada en Cap. III del curso)
SAP_TABLE: dict[int, str] = {
    0x00: "Null LSAP",
    0x02: "Individual LLC Sublayer Management",
    0x03: "Group LLC Sublayer Management",
    0x04: "IBM SNA Path Control (Individual)",
    0x05: "IBM SNA Path Control (Group)",
    0x06: "ARPANET Internet Protocol (IP)",
    0x08: "SNA",
    0x0C: "SNA",
    0x0E: "PROWAY (IEC 955) Network Management",
    0x18: "Texas Instruments",
    0x42: "IEEE 802.1 Bridge Spanning Tree (STP)",
    0x4E: "EIA RS-511 Manufacturing Message Service",
    0x7E: "ISO 8208 (X.25 over IEEE 802.2 Type 2 LLC)",
    0x80: "Xerox Network Systems (XNS)",
    0x86: "Nestar",
    0x8E: "PROWAY (IEC 955) Active Station List",
    0x98: "ARPANET Address Resolution Protocol (ARP)",
    0xAA: "SubNetwork Access Protocol (SNAP)",
    0xBC: "Banyan VINES",
    0xE0: "Novell NetWare",
    0xF0: "IBM NetBIOS (NetBEUI)",
    0xF4: "IBM LAN Management (Individual)",
    0xF5: "IBM LAN Management (Group)",
    0xF8: "IBM Remote Program Load (RPL)",
    0xFA: "Ungermann-Bass",
    0xFE: "ISO Network Layer Protocol (OSI)",
    0xFF: "Global LSAP",
}

ETHERTYPES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8035: "RARP",
    0x8100: "IEEE 802.1Q VLAN",
    0x86DD: "IPv6",
    0x88CC: "LLDP",
}

SUPERVISION_CODES: dict[int, tuple[str, str]] = {
    0: ("RR", "Receive Ready (Listo para recibir)"),
    1: ("RNR", "Receive Not Ready (No listo para recibir)"),
    2: ("REJ", "Reject (Rechazo)"),
    3: ("SREJ", "Selective Reject (Rechazo selectivo)"),
}

# Códigos No Numerados con bit P/F (bit 4) enmascarado a 0: byte16 & 0xEF
UNNUMBERED_COMMANDS: dict[int, tuple[str, str]] = {
    0x83: ("SNRM", "Set Normal Response Mode"),
    0xCF: ("SNRME", "Set Normal Response Extended Mode"),
    0x0F: ("SARM", "Set Asynchronous Response Mode"),
    0x4F: ("SARME", "Set Asynchronous Response Extended Mode"),
    0x2F: ("SABM", "Set Asynchronous Balanced Mode"),
    0x6F: ("SABME", "Set Asynchronous Balanced Extended Mode"),
    0x43: ("DISC", "Disconnect"),
    0x03: ("UI", "Unnumbered Information"),
    0xAF: ("XID", "Exchange Identification"),
    0xE3: ("TEST", "Test"),
    0x07: ("SIM", "Set Initialization Mode"),
    0x23: ("UP", "Unnumbered Poll"),
    0x8F: ("RSET", "Reset"),
}

UNNUMBERED_RESPONSES: dict[int, tuple[str, str]] = {
    0x63: ("UA", "Unnumbered Acknowledgment"),
    0x0F: ("DM", "Disconnected Mode"),
    0x43: ("RD", "Request Disconnect"),
    0x03: ("UI", "Unnumbered Information"),
    0xAF: ("XID", "Exchange Identification"),
    0xE3: ("TEST", "Test"),
    0x87: ("FRMR", "Frame Reject"),
    0x07: ("RIM", "Request Initialization Mode"),
}

# Tramas reales del Apéndice III vistas en el video LLC y HDLC - 2 para probar directo
SAMPLE_FRAMES: dict[str, str] = {
    "Trama 1 (UI / NetBIOS)": (
        "00 00 e8 15 bb 75 00 20 18 66 c6 02 00 2f f0 f0 "
        "03 2c 00 ff ef 0e 17 85 00 4f 00 85 00 4d 34 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20 20 00 4d 38 20 "
        "20 20 20 20 20 20 20 20 20 20 20"
    ),
    "Trama 2 (No Numerada SABME)": (
        "00 20 18 66 c6 02 00 00 e8 15 bb 75 00 03 f0 f0 "
        "7f 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20"
    ),
    "Trama 3 (No Numerada UA)": (
        "00 00 e8 15 bb 75 00 20 18 66 c6 02 00 03 f0 f1 "
        "73 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20"
    ),
    "Trama 4 (Supervisión RR Comando)": (
        "00 20 18 66 c6 02 00 00 e8 15 bb 75 00 04 f0 f0 "
        "01 01 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20"
    ),
    "Trama 8 (Supervisión RR, 1 Final)": (
        "00 00 e8 15 bb 75 00 20 18 66 c6 02 00 04 f0 f1 "
        "01 03 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 "
        "20 20 20 20 20 20 20 20 20 20 20 20"
    ),
    "Trama 15 (Información N(S)=2, N(R)=2)": (
        "00 20 18 66 c6 02 00 00 e8 15 bb 75 00 86 f0 f0 "
        "04 04 0e 00 ff ef 16 0c 00 00 28 00 28 00 85 4f "
        "ff 53 4d 42 73 00 00 00 00 10 00 00 00 00 00 00 "
        "00 00 00 00 00 00 00 00 c1 1d 00 00 04 2d 0d 75"
    ),
}


@dataclass(frozen=True)
class LlcAnalysisResult:
    """Resultado completo del análisis de una trama Ethernet + LLC."""

    name: str
    raw_bytes: bytes
    mac_dst: str
    mac_src: str
    len_or_type: int
    is_llc: bool
    ethertype_name: str
    # Campos LLC (None si es Ethernet II / > 1500)
    dsap_byte: Optional[int] = None
    dsap_protocol: str = ""
    dsap_ig: str = ""
    ssap_byte: Optional[int] = None
    ssap_protocol: str = ""
    ssap_cr: str = ""
    is_response: bool = False
    control_bytes: bytes = b""
    frame_type: str = ""
    control_summary: str = ""
    ns: Optional[int] = None
    nr: Optional[int] = None
    pf_bit: Optional[int] = None
    pf_label: str = ""
    supervision_mnemonic: str = ""
    unnumbered_mnemonic: str = ""
    bit_breakdown: list[tuple[str, str, str, str]] = ()  # (Campo, Hex, Binario, Significado)


def parse_hex_frame(text: str) -> bytes:
    """Convierte texto hexadecimal (con espacios, saltos, ':' o '0x') a bytes."""
    cleaned = re.sub(r"0x", "", text.strip(), flags=re.IGNORECASE)
    tokens = re.findall(r"[0-9a-fA-F]{2}", cleaned)
    if len(tokens) < 14:
        raise ValueError(
            f"La trama debe contener al menos 14 bytes de encabezado MAC (encontrados {len(tokens)})."
        )
    return bytes(int(t, 16) for t in tokens)


def parse_frames_batch(text: str) -> list[tuple[str, bytes]]:
    """Extrae una o múltiples tramas de un archivo estilo Apéndice III (`Trama N` + hex)."""
    lines = text.splitlines()
    blocks: list[tuple[str, list[str]]] = []
    current_name = "Trama 1"
    current_hex_lines: list[str] = []

    for line in lines:
        s = line.strip()
        if not s:
            continue
        m = re.match(r"^(Trama\s+\d+.*)$", s, flags=re.IGNORECASE)
        if m:
            if current_hex_lines:
                blocks.append((current_name, current_hex_lines))
                current_hex_lines = []
            current_name = m.group(1).strip()
            continue
        # Verifica si la línea parece contener bytes hexadecimales (no títulos largos)
        if re.fullmatch(r"(?:(?:0x)?[0-9a-fA-F]{2}[\s,:-]*)+", s):
            current_hex_lines.append(s)

    if current_hex_lines:
        blocks.append((current_name, current_hex_lines))

    parsed: list[tuple[str, bytes]] = []
    for name, hex_lines in blocks:
        raw = parse_hex_frame(" ".join(hex_lines))
        parsed.append((name, raw))

    if not parsed:
        # Intento directo como una sola trama
        parsed.append(("Trama", parse_hex_frame(text)))
    return parsed


def _fmt_mac(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b)


def _lookup_sap(byte_val: int) -> str:
    if byte_val in SAP_TABLE:
        return SAP_TABLE[byte_val]
    masked = byte_val & 0xFE
    return SAP_TABLE.get(masked, f"Desconocido (0x{masked:02X})")


def analyze_llc_frame(raw: bytes, name: str = "Trama") -> LlcAnalysisResult:
    """Analiza una trama Ethernet/802.3 + LLC siguiendo las reglas exactas del curso."""
    if len(raw) < 14:
        raise ValueError("La trama debe tener mínimo 14 bytes (encabezado MAC).")

    mac_dst = _fmt_mac(raw[0:6])
    mac_src = _fmt_mac(raw[6:12])
    len_or_type = int.from_bytes(raw[12:14], "big")

    if len_or_type > 1500:
        etype_name = ETHERTYPES.get(len_or_type, "Protocolo Ethernet II")
        return LlcAnalysisResult(
            name=name,
            raw_bytes=raw,
            mac_dst=mac_dst,
            mac_src=mac_src,
            len_or_type=len_or_type,
            is_llc=False,
            ethertype_name=etype_name,
            frame_type="Ethernet II (No LLC)",
            control_summary=f"EtherType 0x{len_or_type:04X} ({etype_name}) > 1500; no lleva encabezado LLC.",
            bit_breakdown=[
                ("DD (0..5)", mac_dst, "48 bits", "MAC Destino"),
                ("DF (6..11)", mac_src, "48 bits", "MAC Fuente"),
                ("EtherType (12..13)", f"0x{len_or_type:04X}", f"{len_or_type:016b}", etype_name),
            ],
        )

    if len(raw) < 17:
        raise ValueError("Trama LLC incompleta: se esperan al menos 17 bytes (MAC + DSAP + SSAP + Control).")

    dsap = raw[14]
    ssap = raw[15]
    b16 = raw[16]

    ig_bit = dsap & 0x01
    dsap_ig = "Grupo (1)" if ig_bit else "Individual (0)"
    dsap_proto = _lookup_sap(dsap)

    cr_bit = ssap & 0x01
    is_resp = bool(cr_bit)
    ssap_cr = "Respuesta (1)" if is_resp else "Comando (0)"
    ssap_proto = _lookup_sap(ssap)

    breakdown: list[tuple[str, str, str, str]] = [
        ("DSAP (byte 14)", f"0x{dsap:02X}", f"{dsap:08b}", f"{dsap_proto} | I/G={ig_bit} ({dsap_ig})"),
        ("SSAP (byte 15)", f"0x{ssap:02X}", f"{ssap:08b}", f"{ssap_proto} | C/R={cr_bit} ({ssap_cr})"),
    ]

    # Clasificación por campo de Control (byte 16)
    if (b16 & 0x01) == 0:
        # Información (2 bytes)
        if len(raw) < 18:
            raise ValueError("Trama de Información incompleta: falta byte 17 de Control.")
        b17 = raw[17]
        ns = b16 >> 1
        nr = b17 >> 1
        pf = b17 & 0x01
        pf_txt = ("Final (1)" if is_resp else "Poll (1)") if pf else "Inactivo (0)"
        breakdown.append(("Control B1 (byte 16)", f"0x{b16:02X}", f"{b16:08b}", f"Bit 0=0 -> Información | N(S)={ns}"))
        breakdown.append(("Control B2 (byte 17)", f"0x{b17:02X}", f"{b17:08b}", f"N(R)={nr} | P/F={pf} ({pf_txt})"))
        return LlcAnalysisResult(
            name=name,
            raw_bytes=raw,
            mac_dst=mac_dst,
            mac_src=mac_src,
            len_or_type=len_or_type,
            is_llc=True,
            ethertype_name="IEEE 802.3 / LLC",
            dsap_byte=dsap,
            dsap_protocol=dsap_proto,
            dsap_ig=dsap_ig,
            ssap_byte=ssap,
            ssap_protocol=ssap_proto,
            ssap_cr=ssap_cr,
            is_response=is_resp,
            control_bytes=bytes([b16, b17]),
            frame_type="Información (I)",
            control_summary=f"Información | N(S) = {ns}, N(R) = {nr}, P/F = {pf_txt}",
            ns=ns,
            nr=nr,
            pf_bit=pf,
            pf_label=pf_txt,
            bit_breakdown=breakdown,
        )

    if (b16 & 0x03) == 1:
        # Supervisión (2 bytes)
        if len(raw) < 18:
            raise ValueError("Trama de Supervisión incompleta: falta byte 17 de Control.")
        b17 = raw[17]
        ss_bits = (b16 >> 2) & 0x03
        mnemonic, desc = SUPERVISION_CODES[ss_bits]
        nr = b17 >> 1
        pf = b17 & 0x01
        pf_txt = ("Final (1)" if is_resp else "Poll (1)") if pf else "Inactivo (0)"
        breakdown.append(
            ("Control B1 (byte 16)", f"0x{b16:02X}", f"{b16:08b}", f"Bits 1..0=01 -> Supervisión | SS={ss_bits:02b} ({mnemonic})")
        )
        breakdown.append(("Control B2 (byte 17)", f"0x{b17:02X}", f"{b17:08b}", f"N(R)={nr} | P/F={pf} ({pf_txt})"))
        return LlcAnalysisResult(
            name=name,
            raw_bytes=raw,
            mac_dst=mac_dst,
            mac_src=mac_src,
            len_or_type=len_or_type,
            is_llc=True,
            ethertype_name="IEEE 802.3 / LLC",
            dsap_byte=dsap,
            dsap_protocol=dsap_proto,
            dsap_ig=dsap_ig,
            ssap_byte=ssap,
            ssap_protocol=ssap_proto,
            ssap_cr=ssap_cr,
            is_response=is_resp,
            control_bytes=bytes([b16, b17]),
            frame_type="Supervisión (S)",
            control_summary=f"Supervisión: {mnemonic}, N(R)={nr} — {desc} | P/F = {pf_txt}",
            nr=nr,
            pf_bit=pf,
            pf_label=pf_txt,
            supervision_mnemonic=mnemonic,
            bit_breakdown=breakdown,
        )

    # No Numerada (1 byte, bits 1..0 == 11)
    pf = (b16 >> 4) & 0x01
    pf_txt = ("Final (1)" if is_resp else "Poll (1)") if pf else "Inactivo (0)"
    u_key = b16 & 0xEF
    table = UNNUMBERED_RESPONSES if is_resp else UNNUMBERED_COMMANDS
    if u_key in table:
        mnemonic, desc = table[u_key]
    else:
        # Fallback cruzado por si una trama usa código en rol opuesto
        alt = UNNUMBERED_COMMANDS if is_resp else UNNUMBERED_RESPONSES
        mnemonic, desc = alt.get(u_key, (f"U-0x{u_key:02X}", "Trama No Numerada"))

    breakdown.append(
        ("Control (byte 16)", f"0x{b16:02X}", f"{b16:08b}", f"Bits 1..0=11 -> No Numerada | {mnemonic} ({desc}) | P/F={pf_txt}")
    )
    return LlcAnalysisResult(
        name=name,
        raw_bytes=raw,
        mac_dst=mac_dst,
        mac_src=mac_src,
        len_or_type=len_or_type,
        is_llc=True,
        ethertype_name="IEEE 802.3 / LLC",
        dsap_byte=dsap,
        dsap_protocol=dsap_proto,
        dsap_ig=dsap_ig,
        ssap_byte=ssap,
        ssap_protocol=ssap_proto,
        ssap_cr=ssap_cr,
        is_response=is_resp,
        control_bytes=bytes([b16]),
        frame_type="No Numerada (U)",
        control_summary=f"No Numerada: {mnemonic} ({desc}) | P/F = {pf_txt}",
        pf_bit=pf,
        pf_label=pf_txt,
        unnumbered_mnemonic=mnemonic,
        bit_breakdown=breakdown,
    )


def format_llc_report(res: LlcAnalysisResult) -> str:
    """Genera reporte legible con el formato exacto mostrado en la clase."""
    lines = [
        f"=== {res.name} ===",
        "Encabezado MAC:",
        f"  Dirección Destino (DD): {res.mac_dst}",
        f"  Dirección Fuente  (DF): {res.mac_src}",
    ]
    if not res.is_llc:
        lines.append(f"  EtherType: 0x{res.len_or_type:04X} ({res.ethertype_name})")
        lines.append(f"  Nota: {res.control_summary}")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            f"  Longitud: {res.len_or_type} bytes (0x{res.len_or_type:04X})",
            "Encabezado LLC:",
            f"  DSAP (0x{res.dsap_byte:02X}): {res.dsap_protocol} — {res.dsap_ig}",
            f"  SSAP (0x{res.ssap_byte:02X}): {res.ssap_protocol} — {res.ssap_cr}",
            f"  Tipo de trama: {res.frame_type}",
            f"  Control: {res.control_summary}",
            "",
            "Desglose de bits:",
        ]
    )
    for field_name, hx, bn, meaning in res.bit_breakdown:
        lines.append(f"  - {field_name:<20} {hx:<8} [{bn}] -> {meaning}")
    return "\n".join(lines) + "\n"
