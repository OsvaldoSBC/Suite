const PAGE_URL = "https://osvaldosbc.github.io/Suite/";
const PAGE_SIZE = 100;

// =========================================================================
// Logica Calculadora IPv4 (port exacto de suite_redes/core/ip_calc.py)
// =========================================================================

function parseIpv4Int(ipRaw) {
  const txt = String(ipRaw).trim();
  const parts = txt.split(".");
  if (parts.length !== 4) {
    throw new Error("El formato de IPv4 no es valido.");
  }
  const octets = [];
  for (const part of parts) {
    if (!/^\d+$/.test(part)) {
      throw new Error("El formato de IPv4 no es valido.");
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      throw new Error("Cada octeto de IPv4 debe estar entre 0 y 255.");
    }
    octets.push(n);
  }
  const ipInt = (((octets[0] << 24) >>> 0) + ((octets[1] << 16) >>> 0) + ((octets[2] << 8) >>> 0) + octets[3]) >>> 0;
  return { ip: octets.join("."), ipInt, octets };
}

function intToIp(val) {
  const u = val >>> 0;
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join(".");
}

function prefixToMaskInt(prefix) {
  if (prefix === 0) return 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

function prefixToMaskStr(prefix) {
  return intToIp(prefixToMaskInt(prefix));
}

function maskToBinaryStr(valInt) {
  const bin = (valInt >>> 0).toString(2).padStart(32, "0");
  return `${bin.slice(0, 8)}.${bin.slice(8, 16)}.${bin.slice(16, 24)}.${bin.slice(24, 32)}`;
}

function classifyIp(ipStr, respectClassPrivateRules = true) {
  const { ip, ipInt, octets } = parseIpv4Int(ipStr);
  const ipBin = maskToBinaryStr(ipInt);
  const [a, b] = octets;

  if (a === 0) {
    return {
      ip, ipInt, ipBin,
      clase: "Clase A",
      tipoRed: "Reservada (0.0.0.0/8)",
      firstOctetRule: "0xxxxxxx (0)",
      isPrivate: false,
      subnettable: false,
      basePrefix: 8,
      baseMask: "255.0.0.0",
      baseNetwork: "0.0.0.0",
      note: "Direccion reservada para identificar esta red / ruta por defecto."
    };
  }

  if (a === 127) {
    return {
      ip, ipInt, ipBin,
      clase: "Clase A",
      tipoRed: "Loopback (Localhost)",
      firstOctetRule: "0xxxxxxx (127)",
      isPrivate: true,
      subnettable: true,
      basePrefix: 8,
      baseMask: "255.0.0.0",
      baseNetwork: "127.0.0.0",
      note: "Reservada para pruebas locales de bucle invertido (localhost)."
    };
  }

  if (respectClassPrivateRules) {
    if (a === 10) {
      return {
        ip, ipInt, ipBin,
        clase: "Clase A",
        tipoRed: "Privada (RFC 1918)",
        firstOctetRule: "0xxxxxxx (1-126)",
        isPrivate: true,
        subnettable: true,
        basePrefix: 8,
        baseMask: "255.0.0.0",
        baseNetwork: "10.0.0.0",
        note: "Bloque privado interno 10.0.0.0/8."
      };
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return {
        ip, ipInt, ipBin,
        clase: "Clase B",
        tipoRed: "Privada (RFC 1918)",
        firstOctetRule: "10xxxxxx (128-191)",
        isPrivate: true,
        subnettable: true,
        basePrefix: 12,
        baseMask: "255.240.0.0",
        baseNetwork: "172.16.0.0",
        note: "Bloque privado interno 172.16.0.0/12 (172.16.x.x - 172.31.x.x)."
      };
    }
    if (a === 192 && b === 168) {
      return {
        ip, ipInt, ipBin,
        clase: "Clase C",
        tipoRed: "Privada (RFC 1918)",
        firstOctetRule: "110xxxxx (192-223)",
        isPrivate: true,
        subnettable: true,
        basePrefix: 16,
        baseMask: "255.255.0.0",
        baseNetwork: "192.168.0.0",
        note: "Origen Clase C, tratada como red privada 192.168.0.0 con prefijo /16."
      };
    }
  }

  if (a >= 1 && a <= 126) {
    const baseNet = intToIp((ipInt & prefixToMaskInt(8)) >>> 0);
    const isPriv = a === 10;
    return {
      ip, ipInt, ipBin,
      clase: "Clase A",
      tipoRed: isPriv ? "Privada (RFC 1918)" : "Publica",
      firstOctetRule: "0xxxxxxx (1-126)",
      isPrivate: isPriv,
      subnettable: true,
      basePrefix: 8,
      baseMask: "255.0.0.0",
      baseNetwork: baseNet,
      note: isPriv ? "Red privada 10.0.0.0/8." : "Direccion publica enrutable de Clase A."
    };
  }

  if (a >= 128 && a <= 191) {
    const baseNet = intToIp((ipInt & prefixToMaskInt(16)) >>> 0);
    const isPriv = a === 172 && b >= 16 && b <= 31;
    return {
      ip, ipInt, ipBin,
      clase: "Clase B",
      tipoRed: isPriv ? "Privada (RFC 1918)" : "Publica",
      firstOctetRule: "10xxxxxx (128-191)",
      isPrivate: isPriv,
      subnettable: true,
      basePrefix: 16,
      baseMask: "255.255.0.0",
      baseNetwork: baseNet,
      note: isPriv ? "Rango privado 172.16-172.31 (modo CIDR /16)." : "Direccion publica enrutable de Clase B."
    };
  }

  if (a >= 192 && a <= 223) {
    const baseNet = intToIp((ipInt & prefixToMaskInt(24)) >>> 0);
    const isPriv = a === 192 && b === 168;
    return {
      ip, ipInt, ipBin,
      clase: "Clase C",
      tipoRed: isPriv ? "Privada (RFC 1918)" : "Publica",
      firstOctetRule: "110xxxxx (192-223)",
      isPrivate: isPriv,
      subnettable: true,
      basePrefix: 24,
      baseMask: "255.255.255.0",
      baseNetwork: baseNet,
      note: isPriv ? "Rango privado 192.168.x.x (modo CIDR /24)." : "Direccion publica enrutable de Clase C."
    };
  }

  if (a >= 224 && a <= 239) {
    return {
      ip, ipInt, ipBin,
      clase: "Clase D",
      tipoRed: "Multicast",
      firstOctetRule: "1110xxxx (224-239)",
      isPrivate: false,
      subnettable: false,
      basePrefix: 32,
      baseMask: "255.255.255.255",
      baseNetwork: ip,
      note: "Direcciones de grupo multicast; no usan mascara de subred tradicional."
    };
  }

  return {
    ip, ipInt, ipBin,
    clase: "Clase E",
    tipoRed: "Reservada / Experimental",
    firstOctetRule: "1111xxxx (240-255)",
    isPrivate: false,
    subnettable: false,
    basePrefix: 32,
    baseMask: "255.255.255.255",
    baseNetwork: ip,
    note: "Reservada para uso experimental o futuro."
  };
}

function buildSubnetEntry(index, netInt, prefix, hostBits) {
  if (prefix === 32) {
    const ipS = intToIp(netInt);
    return {
      index,
      networkIp: ipS,
      prefix: 32,
      cidr: `${ipS}/32`,
      firstHost: ipS,
      lastHost: ipS,
      broadcastIp: "-",
      networkInt: netInt,
      hostCount: 1
    };
  }
  if (prefix === 31) {
    const ip0 = intToIp(netInt);
    const ip1 = intToIp(netInt + 1);
    return {
      index,
      networkIp: ip0,
      prefix: 31,
      cidr: `${ip0}/31`,
      firstHost: ip0,
      lastHost: ip1,
      broadcastIp: "- (Punto a punto)",
      networkInt: netInt,
      hostCount: 2
    };
  }
  const blockSize = 2 ** hostBits;
  const bcastInt = netInt + blockSize - 1;
  const netIp = intToIp(netInt);
  return {
    index,
    networkIp: netIp,
    prefix,
    cidr: `${netIp}/${prefix}`,
    firstHost: intToIp(netInt + 1),
    lastHost: intToIp(bcastInt - 1),
    broadcastIp: intToIp(bcastInt),
    networkInt: netInt,
    hostCount: blockSize - 2
  };
}

function calculateSubnets(
  ipStr,
  mode,
  value,
  respectClassPrivateRules = true,
  classfulMinusTwo = true,
  overrideBasePrefix = null
) {
  const cls = classifyIp(ipStr, respectClassPrivateRules);
  if (!cls.subnettable) {
    throw new Error(`La direccion ${cls.ip} (${cls.clase}, ${cls.tipoRed}) no admite mascara de subred.`);
  }

  const basePrefix = overrideBasePrefix !== null ? overrideBasePrefix : cls.basePrefix;
  if (basePrefix < 1 || basePrefix > 30) {
    throw new Error(`Prefijo base invalido: /${basePrefix}. Debe estar entre /1 y /30.`);
  }

  const availableBits = 32 - basePrefix;
  const minSubBits = classfulMinusTwo ? 2 : 1;
  const minHostBits = classfulMinusTwo ? 2 : 1;

  let subnetBits = 0;
  let hostBits = 0;
  let newPrefix = basePrefix;
  let opKind = "subnetting";

  if (mode === "hosts") {
    if (value < 1) {
      throw new Error("La cantidad de hosts debe ser al menos 1.");
    }
    let found = null;
    for (let h = minHostBits; h <= availableBits - minSubBits; h++) {
      const cap = h >= 2 ? 2 ** h - 2 : 2;
      if (cap >= value) {
        found = h;
        break;
      }
    }
    if (found === null) {
      throw new Error(
        `No hay suficientes bits disponibles (base /${basePrefix}) para ${value} hosts por subred. Si necesitas mas hosts en una sola red, elige 'Prefijo (/)' con un prefijo menor (Supernetting).`
      );
    }
    hostBits = found;
    subnetBits = availableBits - hostBits;
    newPrefix = basePrefix + subnetBits;
    opKind = "subnetting";
  } else if (mode === "subnets") {
    if (value < 1) {
      throw new Error("La cantidad de subredes debe ser al menos 1.");
    }
    if (value === 1) {
      subnetBits = 0;
      newPrefix = basePrefix;
      hostBits = availableBits;
      opKind = "single";
    } else {
      let found = null;
      for (let s = minSubBits; s <= availableBits - minHostBits; s++) {
        const cap = classfulMinusTwo ? 2 ** s - 2 : 2 ** s;
        if (cap >= value) {
          found = s;
          break;
        }
      }
      if (found === null) {
        throw new Error(`No es posible crear ${value} subredes partiendo del prefijo base /${basePrefix}.`);
      }
      subnetBits = found;
      hostBits = availableBits - subnetBits;
      newPrefix = basePrefix + subnetBits;
      opKind = "subnetting";
    }
  } else if (mode === "prefix") {
    newPrefix = Math.trunc(value);
    const maxPref = classfulMinusTwo ? 30 : 32;
    if (newPrefix < 1 || newPrefix > 32) {
      throw new Error(
        `En IPv4 el prefijo valido va de /1 a /${maxPref} (recibido /${newPrefix}); una direccion IPv4 solo tiene 32 bits.`
      );
    }
    if (classfulMinusTwo && newPrefix > 30) {
      throw new Error(
        `En modo clasico (2^n-2) el prefijo maximo para tener hosts validos es /30 (recibido /${newPrefix}). Desactiva la regla clasica si necesitas /31 o /32.`
      );
    }

    if (newPrefix > basePrefix) {
      opKind = "subnetting";
      subnetBits = newPrefix - basePrefix;
      if (classfulMinusTwo && subnetBits < 2) {
        throw new Error(
          `En modo clasico (2^n-2) se requieren al menos 2 bits de subred (>= /${basePrefix + 2}). Desactiva la regla clasica o usa otro prefijo.`
        );
      }
      hostBits = 32 - newPrefix;
    } else if (newPrefix === basePrefix) {
      opKind = "single";
      subnetBits = 0;
      hostBits = 32 - newPrefix;
    } else {
      opKind = "supernetting";
      subnetBits = basePrefix - newPrefix;
      hostBits = 32 - newPrefix;
    }
  } else {
    throw new Error(`Modo invalido: ${mode}`);
  }

  let subnetCount = 1;
  let baseNetworkInt = 0;
  if (opKind === "single") {
    subnetCount = 1;
    baseNetworkInt = (cls.ipInt & prefixToMaskInt(basePrefix)) >>> 0;
  } else if (opKind === "supernetting") {
    subnetCount = 2 ** subnetBits;
    baseNetworkInt = (cls.ipInt & prefixToMaskInt(newPrefix)) >>> 0;
  } else {
    subnetCount = classfulMinusTwo ? 2 ** subnetBits - 2 : 2 ** subnetBits;
    baseNetworkInt = (cls.ipInt & prefixToMaskInt(basePrefix)) >>> 0;
  }

  const hostsPerSubnet =
    newPrefix === 32 ? 1 : newPrefix === 31 ? 2 : 2 ** hostBits - 2;
  const maskInt = prefixToMaskInt(newPrefix);

  const plan = {
    classification: cls,
    operationKind: opKind,
    modeUsed: mode,
    classfulMinusTwo,
    basePrefix,
    newPrefix,
    subnetBits,
    hostBits,
    subnetCount,
    hostsPerSubnet,
    subnetMask: intToIp(maskInt),
    subnetMaskBin: maskToBinaryStr(maskInt),
    baseNetworkInt,
    getSubnet(index1Based) {
      if (index1Based < 1 || index1Based > subnetCount) {
        throw new Error(`Indice de subred fuera de rango: ${index1Based}`);
      }
      let netInt = baseNetworkInt;
      let entryPrefix = newPrefix;
      let entryHostBits = hostBits;
      if (opKind === "single") {
        netInt = baseNetworkInt;
      } else if (opKind === "supernetting") {
        entryPrefix = basePrefix;
        entryHostBits = 32 - basePrefix;
        netInt = baseNetworkInt + (index1Based - 1) * 2 ** entryHostBits;
      } else {
        const rawIdx = classfulMinusTwo ? index1Based : index1Based - 1;
        netInt = baseNetworkInt + rawIdx * 2 ** hostBits;
      }
      return buildSubnetEntry(index1Based, netInt, entryPrefix, entryHostBits);
    },
    getSupernetSummary() {
      return buildSubnetEntry(0, baseNetworkInt, newPrefix, hostBits);
    },
    getSubnetHosts(subnetIndex, start = 1, count = 100, fullSupernet = false) {
      const entry =
        fullSupernet && opKind === "supernetting"
          ? plan.getSupernetSummary()
          : plan.getSubnet(subnetIndex);
      const total = entry.hostCount;
      const prefix = fullSupernet && opKind === "supernetting" ? newPrefix : entry.prefix;
      const s = Math.max(1, start);
      const e = Math.min(total, s + count - 1);
      const rows = [];
      if (prefix === 32) {
        if (s === 1) rows.push([1, intToIp(entry.networkInt)]);
        return rows;
      }
      if (prefix === 31) {
        for (let j = s; j <= e; j++) {
          rows.push([j, intToIp(entry.networkInt + (j - 1))]);
        }
        return rows;
      }
      for (let j = s; j <= e; j++) {
        rows.push([j, intToIp(entry.networkInt + j)]);
      }
      return rows;
    }
  };
  return plan;
}

// =========================================================================
// Logica Analizador LLC (port exacto de suite_redes/core/llc_analyzer.py)
// =========================================================================

const SAP_TABLE = {
  0x00: "Null LSAP",
  0x02: "Individual LLC Sublayer Management",
  0x03: "Group LLC Sublayer Management",
  0x04: "IBM SNA Path Control (Individual)",
  0x05: "IBM SNA Path Control (Group)",
  0x06: "ARPANET Internet Protocol (IP)",
  0x08: "SNA",
  0x0c: "SNA",
  0x0e: "PROWAY (IEC 955) Network Management",
  0x18: "Texas Instruments",
  0x42: "IEEE 802.1 Bridge Spanning Tree (STP)",
  0x4e: "EIA RS-511 Manufacturing Message Service",
  0x7e: "ISO 8208 (X.25 over IEEE 802.2 Type 2 LLC)",
  0x80: "Xerox Network Systems (XNS)",
  0x86: "Nestar",
  0x8e: "PROWAY (IEC 955) Active Station List",
  0x98: "ARPANET Address Resolution Protocol (ARP)",
  0xaa: "SubNetwork Access Protocol (SNAP)",
  0xbc: "Banyan VINES",
  0xe0: "Novell NetWare",
  0xf0: "IBM NetBIOS (NetBEUI)",
  0xf4: "IBM LAN Management (Individual)",
  0xf5: "IBM LAN Management (Group)",
  0xf8: "IBM Remote Program Load (RPL)",
  0xfa: "Ungermann-Bass",
  0xfe: "ISO Network Layer Protocol (OSI)",
  0xff: "Global LSAP"
};

const ETHERTYPES = {
  0x0800: "IPv4",
  0x0806: "ARP",
  0x8035: "RARP",
  0x8100: "IEEE 802.1Q VLAN",
  0x86dd: "IPv6",
  0x88cc: "LLDP"
};

const SUPERVISION_CODES = {
  0: ["RR", "Receive Ready (Listo para recibir)"],
  1: ["RNR", "Receive Not Ready (No listo para recibir)"],
  2: ["REJ", "Reject (Rechazo)"],
  3: ["SREJ", "Selective Reject (Rechazo selectivo)"]
};

const UNNUMBERED_COMMANDS = {
  0x83: ["SNRM", "Set Normal Response Mode"],
  0xcf: ["SNRME", "Set Normal Response Extended Mode"],
  0x0f: ["SARM", "Set Asynchronous Response Mode"],
  0x4f: ["SARME", "Set Asynchronous Response Extended Mode"],
  0x2f: ["SABM", "Set Asynchronous Balanced Mode"],
  0x6f: ["SABME", "Set Asynchronous Balanced Extended Mode"],
  0x43: ["DISC", "Disconnect"],
  0x03: ["UI", "Unnumbered Information"],
  0xaf: ["XID", "Exchange Identification"],
  0xe3: ["TEST", "Test"],
  0x07: ["SIM", "Set Initialization Mode"],
  0x23: ["UP", "Unnumbered Poll"],
  0x8f: ["RSET", "Reset"]
};

const UNNUMBERED_RESPONSES = {
  0x63: ["UA", "Unnumbered Acknowledgment"],
  0x0f: ["DM", "Disconnected Mode"],
  0x43: ["RD", "Request Disconnect"],
  0x03: ["UI", "Unnumbered Information"],
  0xaf: ["XID", "Exchange Identification"],
  0xe3: ["TEST", "Test"],
  0x87: ["FRMR", "Frame Reject"],
  0x07: ["RIM", "Request Initialization Mode"]
};

const SAMPLE_FRAMES = {
  "Trama 15 (Informacion N(S)=2, N(R)=2)":
    "00 20 18 66 c6 02 00 00 e8 15 bb 75 00 86 f0 f0 04 04 0e 00 ff ef 16 0c 00 00 28 00 28 00 85 4f ff 53 4d 42 73 00 00 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 c1 1d 00 00 04 2d 0d 75",
  "Trama 8 (Supervision RR, 1 Final)":
    "00 00 e8 15 bb 75 00 20 18 66 c6 02 00 04 f0 f1 01 03 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20",
  "Trama 2 (No Numerada SABME)":
    "00 20 18 66 c6 02 00 00 e8 15 bb 75 00 03 f0 f0 7f 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20",
  "Trama 3 (No Numerada UA)":
    "00 00 e8 15 bb 75 00 20 18 66 c6 02 00 03 f0 f1 73 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20",
  "Trama 4 (Supervision RR Comando)":
    "00 20 18 66 c6 02 00 00 e8 15 bb 75 00 04 f0 f0 01 01 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20 20",
  "Trama 1 (UI / NetBIOS)":
    "00 00 e8 15 bb 75 00 20 18 66 c6 02 00 2f f0 f0 03 2c 00 ff ef 0e 17 85 00 4f 00 85 00 4d 34 20 20 20 20 20 20 20 20 20 20 20 20 20 20 00 4d 38 20 20 20 20 20 20 20 20 20 20 20 20",
  "Trama Ethernet II (IPv4 0x0800 - No LLC)":
    "ff ff ff ff ff ff 00 11 22 33 44 55 08 00 45 00 00 20"
};

function hexByte(val) {
  return val.toString(16).toUpperCase().padStart(2, "0");
}

function binByte(val) {
  return val.toString(2).padStart(8, "0");
}

function fmtMac(arr) {
  return arr.map((b) => hexByte(b)).join(":");
}

function lookupSap(byteVal) {
  if (byteVal in SAP_TABLE) return SAP_TABLE[byteVal];
  const masked = byteVal & 0xfe;
  return SAP_TABLE[masked] || `Desconocido (0x${hexByte(masked)})`;
}

function parseHexFrame(text) {
  const cleaned = String(text).trim().replace(/0x/gi, "");
  const tokens = cleaned.match(/[0-9a-fA-F]{2}/g) || [];
  if (tokens.length < 14) {
    throw new Error(`La trama debe contener al menos 14 bytes de encabezado MAC (encontrados ${tokens.length}).`);
  }
  return tokens.map((t) => parseInt(t, 16));
}

function analyzeLlcFrame(raw, name = "Trama ingresada") {
  if (raw.length < 14) {
    throw new Error("La trama debe tener minimo 14 bytes (encabezado MAC).");
  }
  const macDst = fmtMac(raw.slice(0, 6));
  const macSrc = fmtMac(raw.slice(6, 12));
  const lenOrType = (raw[12] << 8) | raw[13];

  if (lenOrType > 1500) {
    const etypeName = ETHERTYPES[lenOrType] || "Protocolo Ethernet II";
    const hex4 = lenOrType.toString(16).toUpperCase().padStart(4, "0");
    return {
      name,
      macDst,
      macSrc,
      lenOrType,
      isLlc: false,
      ethertypeName: etypeName,
      frameType: "Ethernet II (No LLC)",
      controlSummary: `EtherType 0x${hex4} (${etypeName}) > 1500; no lleva encabezado LLC.`,
      bitBreakdown: [
        ["DD (0..5)", macDst, "48 bits", "MAC Destino"],
        ["DF (6..11)", macSrc, "48 bits", "MAC Fuente"],
        ["EtherType (12..13)", `0x${hex4}`, lenOrType.toString(2).padStart(16, "0"), etypeName]
      ]
    };
  }

  if (raw.length < 17) {
    throw new Error("Trama LLC incompleta: se esperan al menos 17 bytes (MAC + DSAP + SSAP + Control).");
  }

  const dsap = raw[14];
  const ssap = raw[15];
  const b16 = raw[16];

  const igBit = dsap & 0x01;
  const dsapIg = igBit ? "Grupo (1)" : "Individual (0)";
  const dsapProto = lookupSap(dsap);

  const crBit = ssap & 0x01;
  const isResp = Boolean(crBit);
  const ssapCr = isResp ? "Respuesta (1)" : "Comando (0)";
  const ssapProto = lookupSap(ssap);

  const breakdown = [
    ["DSAP (byte 14)", `0x${hexByte(dsap)}`, binByte(dsap), `${dsapProto} | I/G=${igBit} (${dsapIg})`],
    ["SSAP (byte 15)", `0x${hexByte(ssap)}`, binByte(ssap), `${ssapProto} | C/R=${crBit} (${ssapCr})`]
  ];

  if ((b16 & 0x01) === 0) {
    if (raw.length < 18) {
      throw new Error("Trama de Informacion incompleta: falta byte 17 de Control.");
    }
    const b17 = raw[17];
    const ns = b16 >> 1;
    const nr = b17 >> 1;
    const pf = b17 & 0x01;
    const pfTxt = pf ? (isResp ? "Final (1)" : "Poll (1)") : "Inactivo (0)";
    breakdown.push(["Control B1 (byte 16)", `0x${hexByte(b16)}`, binByte(b16), `Bit 0=0 -> Informacion | N(S)=${ns}`]);
    breakdown.push(["Control B2 (byte 17)", `0x${hexByte(b17)}`, binByte(b17), `N(R)=${nr} | P/F=${pf} (${pfTxt})`]);
    return {
      name, macDst, macSrc, lenOrType, isLlc: true, ethertypeName: "IEEE 802.3 / LLC",
      dsapByte: dsap, dsapProtocol: dsapProto, dsapIg,
      ssapByte: ssap, ssapProtocol: ssapProto, ssapCr,
      frameType: "Informacion (I)",
      controlSummary: `Informacion | N(S) = ${ns}, N(R) = ${nr}, P/F = ${pfTxt}`,
      bitBreakdown: breakdown
    };
  }

  if ((b16 & 0x03) === 1) {
    if (raw.length < 18) {
      throw new Error("Trama de Supervision incompleta: falta byte 17 de Control.");
    }
    const b17 = raw[17];
    const ssBits = (b16 >> 2) & 0x03;
    const [mnemonic, desc] = SUPERVISION_CODES[ssBits];
    const nr = b17 >> 1;
    const pf = b17 & 0x01;
    const pfTxt = pf ? (isResp ? "Final (1)" : "Poll (1)") : "Inactivo (0)";
    breakdown.push([
      "Control B1 (byte 16)",
      `0x${hexByte(b16)}`,
      binByte(b16),
      `Bits 1..0=01 -> Supervision | SS=${ssBits.toString(2).padStart(2, "0")} (${mnemonic})`
    ]);
    breakdown.push(["Control B2 (byte 17)", `0x${hexByte(b17)}`, binByte(b17), `N(R)=${nr} | P/F=${pf} (${pfTxt})`]);
    return {
      name, macDst, macSrc, lenOrType, isLlc: true, ethertypeName: "IEEE 802.3 / LLC",
      dsapByte: dsap, dsapProtocol: dsapProto, dsapIg,
      ssapByte: ssap, ssapProtocol: ssapProto, ssapCr,
      frameType: "Supervision (S)",
      controlSummary: `Supervision: ${mnemonic}, N(R)=${nr} (${desc}) | P/F = ${pfTxt}`,
      bitBreakdown: breakdown
    };
  }

  const pf = (b16 >> 4) & 0x01;
  const pfTxt = pf ? (isResp ? "Final (1)" : "Poll (1)") : "Inactivo (0)";
  const uKey = b16 & 0xef;
  const primaryTbl = isResp ? UNNUMBERED_RESPONSES : UNNUMBERED_COMMANDS;
  const altTbl = isResp ? UNNUMBERED_COMMANDS : UNNUMBERED_RESPONSES;
  const [mnemonic, desc] = primaryTbl[uKey] || altTbl[uKey] || [`U-0x${hexByte(uKey)}`, "Trama No Numerada"];
  breakdown.push([
    "Control (byte 16)",
    `0x${hexByte(b16)}`,
    binByte(b16),
    `Bits 1..0=11 -> No Numerada | ${mnemonic} (${desc}) | P/F=${pfTxt}`
  ]);
  return {
    name, macDst, macSrc, lenOrType, isLlc: true, ethertypeName: "IEEE 802.3 / LLC",
    dsapByte: dsap, dsapProtocol: dsapProto, dsapIg,
    ssapByte: ssap, ssapProtocol: ssapProto, ssapCr,
    frameType: "No Numerada (U)",
    controlSummary: `No Numerada: ${mnemonic} (${desc}) | P/F = ${pfTxt}`,
    bitBreakdown: breakdown
  };
}

function formatLlcReport(res) {
  const lines = [
    `${res.name}:`,
    "Encabezado MAC:",
    `  Direccion Destino (DD): ${res.macDst}`,
    `  Direccion Fuente  (DF): ${res.macSrc}`
  ];
  if (!res.isLlc) {
    lines.push(`  EtherType: 0x${res.lenOrType.toString(16).toUpperCase().padStart(4, "0")} (${res.ethertypeName})`);
    lines.push(`  Nota: ${res.controlSummary}`);
    return lines.join("\n") + "\n";
  }
  lines.push(
    `  Longitud: ${res.lenOrType} bytes (0x${res.lenOrType.toString(16).toUpperCase().padStart(4, "0")})`,
    "Encabezado LLC:",
    `  DSAP (0x${hexByte(res.dsapByte)}): ${res.dsapProtocol} - ${res.dsapIg}`,
    `  SSAP (0x${hexByte(res.ssapByte)}): ${res.ssapProtocol} - ${res.ssapCr}`,
    `  Tipo de trama: ${res.frameType}`,
    `  Control: ${res.controlSummary}`,
    "",
    "Desglose de bits:"
  );
  for (const [f, hx, bn, meaning] of res.bitBreakdown) {
    lines.push(`  - ${f.padEnd(20, " ")} ${hx.padEnd(8, " ")} [${bn}] -> ${meaning}`);
  }
  return lines.join("\n") + "\n";
}

// =========================================================================
// Datos de modulos de escritorio y catalogo de 26 capturas
// =========================================================================

const DESKTOP_MODULES = [
  {
    title: "Protocolo ARP",
    summary: "Envia resolucion ARP real en Windows con SendARP sin Npcap y arma tramas de 60 bytes para inspeccion.",
    bullets: [
      "Muestra Solicitud ARP (broadcast FF:FF:FF:FF:FF:FF) y Respuesta ARP (unicast) en hex.",
      "Valida los 5 filtros obligatorios (MAC destino, EtherType 0806, Opcode 0002, SPA y TPA).",
      "Incluye consulta directa a la cache ARP local (arp -a)."
    ],
    img: "assets/capturas/08-protocolo-arp-tramas.png",
    w: 1056, h: 729,
    alt: "Ventana del modulo Protocolo ARP resolviendo 192.168.1.254 en 5.20 ms"
  },
  {
    title: "Scanner ARP",
    summary: "Barre una subred actual, rango IP o CIDR en paralelo detectando equipos activos y sus direcciones MAC.",
    bullets: [
      "Reintento opcional con estimulo UDP para equipos en reposo o con perdida en Wi-Fi.",
      "Advierte automaticamente cuando el adaptador usa APIPA (169.254.x.x) o IPs fuera de subred.",
      "Exportacion a reportes .txt y .csv."
    ],
    img: "assets/capturas/10-scanner-arp.png",
    w: 1056, h: 729,
    alt: "Ventana del modulo Scanner ARP mostrando un equipo activo en 192.168.1.254"
  },
  {
    title: "Chat UDP / TCP",
    summary: "Mensajeria en tiempo real en modos UDP (unicast/broadcast), TCP Servidor multicliente y TCP Cliente.",
    bullets: [
      "Boton '+ Nueva Ventana' para probar comunicacion local o en LAN entre dos ventanas.",
      "Conserva texto UTF-8 y retransmite mensajes entre clientes conectados al servidor.",
      "Inspeccion hex byte a byte de cabecera IPv4 + UDP o TCP enviada/recibida."
    ],
    img: "assets/capturas/11-chat-udp-sala.png",
    w: 1056, h: 729,
    alt: "Ventana del modulo Chat UDP y TCP con intercambio bidireccional en vivo"
  },
  {
    title: "Ping ICMP",
    summary: "Ejecuta sondas Echo Request mediante iphlpapi.dll mostrando latencia RTT, perdida y estimacion de SO.",
    bullets: [
      "Calculo y verificacion de checksum RFC 1071 incluso con longitudes de payload impares.",
      "Evalua los 5 filtros ICMP de recepcion (Version/Proto, IP origen, Type/Code, ID/Seq y checksum).",
      "Estima familia de sistema operativo segun TTL de respuesta (~64 Linux, ~128 Windows, ~255 Router)."
    ],
    img: "assets/capturas/15-ping-icmp-vivo.png",
    w: 1056, h: 729,
    alt: "Ventana de Ping ICMP hacia 192.168.1.254 con 4 paquetes enviados y 0 por ciento de perdida"
  },
  {
    title: "Tracert (ICMP TTL)",
    summary: "Descubre los routers intermedios incrementando TTL=1, 2, 3... hasta recibir Echo Reply del destino.",
    bullets: [
      "Registra latencia por sonda, mensajes TTL expirado (Type 11) y tiempos agotados (*).",
      "Resolucion opcional de DNS inverso para identificar nombres de routers.",
      "Cancelacion limpia e inmediata mediante stop_event sin bloquear la interfaz."
    ],
    img: "assets/capturas/18-tracert-icmp.png",
    w: 1056, h: 729,
    alt: "Ventana de Tracert ICMP mostrando 7 saltos hacia 8.8.8.8"
  },
  {
    title: "Scanner de Puertos",
    summary: "Escaneo concurrente TCP, UDP o AMBOS sobre puertos comunes, 1-1024 o listas personalizadas.",
    bullets: [
      "Lee banners en puertos TCP abiertos y distingue puertos UDP cerrados vs Abierto|Filtrado.",
      "Consulta tabla local de sockets Windows en escucha mediante GetTcpTable y GetUdpTable.",
      "Construye ejemplo byte a byte de paquete IPv4 + TCP SYN (40 B) o UDP."
    ],
    img: "assets/capturas/19-scanner-puertos-tcp-udp.png",
    w: 1056, h: 729,
    alt: "Scanner de Puertos en modo AMBOS detectando TCP abierto con banner y UDP filtrado"
  }
];

const CAPTURES = [
  { id: "01", title: "01. Menu principal", mod: "Menu Principal", cat: "ip-llc", status: "ok", tag: "Operativo", img: "assets/capturas/01-menu-principal.png", w: 1056, h: 729,
    desc: "Deteccion del adaptador activo (192.168.1.68/24, MAC A4:02:B9:8D:FF:1D, gateway 192.168.1.254) y los 8 accesos a herramientas." },
  { id: "02", title: "02. Calculadora IP clasica", mod: "Calculadora IP", cat: "ip-llc", status: "ok", tag: "Funciona", img: "assets/capturas/02-calculadora-ip-clasica.png", w: 1056, h: 729,
    desc: "190.0.0.0 con 100 hosts requeridos y regla clasica ON: calcula /16 -> /25 (510 subredes de 126 hosts, mascara 255.255.255.128)." },
  { id: "03", title: "03. Calculadora IP prefijo atipico", mod: "Calculadora IP", cat: "ip-llc", status: "ok", tag: "Funciona", img: "assets/capturas/03-calculadora-ip-prefijo-raro.png", w: 1056, h: 729,
    desc: "192.168.5.0 con Base /=8 forzada y 10 subredes: fuerza bloque de Clase A (/8 -> /12), 14 subredes de 1,048,574 hosts." },
  { id: "04", title: "04. Calculadora IP supernetting", mod: "Calculadora IP", cat: "ip-llc", status: "ok", tag: "Funciona", img: "assets/capturas/04-calculadora-ip-supernetting.png", w: 1056, h: 729,
    desc: "192.167.1.0 (/24) agrupada a prefijo /20: cambia a Supernetting, agrupa 16 redes /24 en 192.167.0.0/20 (4,094 hosts)." },
  { id: "05", title: "05. Analizador LLC tipo Informacion", mod: "Analizador LLC", cat: "ip-llc", status: "ok", tag: "Funciona", img: "assets/capturas/05-analizador-llc-informacion.png", w: 1056, h: 729,
    desc: "Trama 15 de 134 bytes (0x0086): DSAP/SSAP 0xF0 IBM NetBIOS, Control de tipo Informacion N(S)=2, N(R)=2, P/F=Inactivo." },
  { id: "06", title: "06. Analizador LLC tipo Supervision", mod: "Analizador LLC", cat: "ip-llc", status: "ok", tag: "Funciona", img: "assets/capturas/06-analizador-llc-supervision.png", w: 1056, h: 729,
    desc: "Trama 8 de 4 bytes: SSAP 0xF1 (Respuesta), Supervision RR (Receive Ready), N(R)=1 y P/F=Final (1)." },
  { id: "07", title: "07. Analizador LLC No Numerada", mod: "Analizador LLC", cat: "ip-llc", status: "ok", tag: "Funciona", img: "assets/capturas/07-analizador-llc-no-numerada.png", w: 1056, h: 729,
    desc: "Trama 2 de 3 bytes: SSAP 0xF0 (Comando), control No Numerado SABME con bit P/F=Poll (1)." },
  { id: "08", title: "08. Protocolo ARP tramas hex", mod: "Protocolo ARP", cat: "arp", status: "ok", tag: "Funciona", img: "assets/capturas/08-protocolo-arp-tramas.png", w: 1056, h: 729,
    desc: "Resolucion real hacia 192.168.1.254 -> MAC 50:14:C1:DC:61:90 (5.20 ms) mostrando Solicitud y Respuesta ARP de 60 B." },
  { id: "09", title: "09. Protocolo ARP 5 filtros", mod: "Protocolo ARP", cat: "arp", status: "ok", tag: "5/5 PASA", img: "assets/capturas/09-protocolo-arp-5-filtros.png", w: 1056, h: 729,
    desc: "Validacion en verde PASA de MAC destino, EtherType 0x0806, Opcode 0x0002, SPA y TPA." },
  { id: "10", title: "10. Scanner ARP local", mod: "Scanner ARP", cat: "arp", status: "ok", tag: "Funciona", img: "assets/capturas/10-scanner-arp.png", w: 1056, h: 729,
    desc: "Escaneo sobre 192.168.1.254 detectando 1 equipo activo (Puerta de enlace) y mostrando su trama ARP de 60 B." },
  { id: "11", title: "11. Chat UDP sala en vivo", mod: "Chat UDP/TCP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/11-chat-udp-sala.png", w: 1056, h: 729,
    desc: "Conversacion UDP loopback entre puertos 56011 y 56012 conservando caracteres acentuados UTF-8." },
  { id: "12", title: "12. Chat UDP inspeccion paquete", mod: "Chat UDP/TCP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/12-chat-udp-paquete.png", w: 1056, h: 729,
    desc: "Diseccion hex del datagrama enviado (Total IP 86 B, Protocolo 17 UDP, Checksum 0x7c91, Longitud UDP 66 B)." },
  { id: "13", title: "13. Chat TCP servidor", mod: "Chat UDP/TCP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/13-chat-tcp-servidor.png", w: 1056, h: 729,
    desc: "Ventana principal operando como Servidor TCP en 0.0.0.0:51204 con 1 cliente conectado desde 127.0.0.1:51205." },
  { id: "14", title: "14. Chat TCP cliente (ventana 2)", mod: "Chat UDP/TCP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/14-chat-tcp-cliente.png", w: 976, h: 679,
    desc: "Segunda ventana independiente (Chat #2) conectada como TCP Cliente hacia 127.0.0.1:51204." },
  { id: "15", title: "15. Ping ICMP en vivo", mod: "Ping ICMP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/15-ping-icmp-vivo.png", w: 1056, h: 729,
    desc: "4 sondas hacia 192.168.1.254: 4/4 (0% perd.), RTT 2.0/3.2/5.0 ms y TTL=64 (Linux)." },
  { id: "16", title: "16. Ping ICMP 5 filtros", mod: "Ping ICMP", cat: "icmp-chat", status: "ok", tag: "5/5 PASA", img: "assets/capturas/16-ping-icmp-filtros.png", w: 1056, h: 729,
    desc: "Validacion en PASA de Version/Proto ICMP, IP origen, Type/Code 0, ID=15608/Seq=4 y Checksum RFC 1071 0x0000." },
  { id: "17", title: "17. Ping ICMP paquetes hex", mod: "Ping ICMP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/17-ping-icmp-paquetes.png", w: 1056, h: 729,
    desc: "Volcado hex/ASCII de Echo Request (Seq=4, TTL=64) y Echo Reply recibido (60 B con firma SuiteRedes-ICMP-Echo)." },
  { id: "18", title: "18. Tracert ICMP salto a salto", mod: "Tracert ICMP", cat: "icmp-chat", status: "ok", tag: "Funciona", img: "assets/capturas/18-tracert-icmp.png", w: 1056, h: 729,
    desc: "Trazado hacia 8.8.8.8: Destino alcanzado en 7 saltos con routers reales TTL expirado y salto 3 timeout (*)." },
  { id: "19", title: "19. Scanner Puertos TCP + UDP", mod: "Scanner Puertos", cat: "ports", status: "ok", tag: "Funciona", img: "assets/capturas/19-scanner-puertos-tcp-udp.png", w: 1056, h: 729,
    desc: "Modo AMBOS en 127.0.0.1: detecta 51206/TCP Abierto con banner '220 SuiteRedes Demo Banner', 60528/UDP Abierto|Filtrado y cerrados." },
  { id: "20", title: "20. Scanner Puertos locales Windows", mod: "Scanner Puertos", cat: "ports", status: "ok", tag: "Funciona", img: "assets/capturas/20-scanner-puertos-locales.png", w: 1056, h: 729,
    desc: "Lista nativa de 47 sockets TCP LISTEN y UDP en el sistema (MSRPC 135, NetBIOS 137-139, SMB 445, SSDP 1900)." },
  { id: "21", title: "21. Scanner Puertos paquete TCP SYN", mod: "Scanner Puertos", cat: "ports", status: "ok", tag: "Funciona", img: "assets/capturas/21-scanner-puertos-paquetes.png", w: 1056, h: 729,
    desc: "Construccion y tabla byte a byte de segmento TCP SYN de 40 B (IPv4 20 B + TCP 20 B) hacia puerto 51206." },
  { id: "22", title: "22. Caso raro: /31 Punto a punto", mod: "Calculadora IP", cat: "rare", status: "ok", tag: "Raro / Funciona", img: "assets/capturas/22-calculadora-ip-punto-a-punto-31.png", w: 1056, h: 729,
    desc: "192.167.1.0 con prefijo /31 y regla clasica OFF (RFC 3021): genera 128 subredes de 2 hosts utiles sin broadcast." },
  { id: "23", title: "23. Caso raro: Trama Ethernet II", mod: "Analizador LLC", cat: "rare", status: "rare", tag: "Raro / Detecta", img: "assets/capturas/23-analizador-llc-ethernet-ii.png", w: 1056, h: 729,
    desc: "Trama con EtherType 0x0800 (2048 > 1500): la app detecta que es IPv4 Ethernet II y evita decodificar DSAP/SSAP." },
  { id: "24", title: "24. Caso raro: ARP fuera de subred", mod: "Scanner ARP", cat: "rare", status: "rare", tag: "Raro / Aviso", img: "assets/capturas/24-scanner-arp-fuera-subred.png", w: 1056, h: 729,
    desc: "Escaneo CIDR hacia 8.8.8.8/30 desde 192.168.1.0/24: advierte que ARP no cruza routers y termina en 0 equipos." },
  { id: "25", title: "25. Caso raro: Multicast bloqueado", mod: "Calculadora IP", cat: "rare", status: "err", tag: "Bloqueado", img: "assets/capturas/25-calculadora-ip-error-multicast.png", w: 1056, h: 729,
    desc: "224.0.0.1 (Clase D Multicast): marca 'No subnettable' y bloquea con el dialogo 'Error en calculo IP'." },
  { id: "26", title: "26. Caso raro: Ping 100% perdida", mod: "Ping ICMP", cat: "rare", status: "err", tag: "Fallo de red", img: "assets/capturas/26-ping-icmp-timeout.png", w: 1056, h: 729,
    desc: "Ping a IP reservada no enrutable 192.0.2.1: muestra 2 / 0 (100% perd.) y 'Tiempo de espera agotado' en ambas sondas." }
];

// =========================================================================
// Descarga de texto simple y control de dialogo accesible
// =========================================================================

function downloadTxt(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function setupDialogs() {
  const qrBtn = document.getElementById("open-qr-btn");
  const qrDialog = document.getElementById("qr-dialog");
  const imgDialog = document.getElementById("img-dialog");

  if (qrBtn && qrDialog && !("commandForElement" in HTMLButtonElement.prototype)) {
    qrBtn.addEventListener("click", () => qrDialog.showModal());
  }

  for (const dlg of [qrDialog, imgDialog]) {
    if (!dlg) continue;
    dlg.addEventListener("close", () => {
      dlg.returnValue = "";
    });
    if (!("closedBy" in HTMLDialogElement.prototype)) {
      const outside = (e) => {
        const r = dlg.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      let pressedOutside = false;
      dlg.addEventListener("pointerdown", (e) => {
        pressedOutside = outside(e);
      });
      dlg.addEventListener("pointerup", (e) => {
        if (pressedOutside && outside(e)) dlg.close();
      });
    }
  }

  const copyBtn = document.getElementById("copy-url-btn");
  const copyStatus = document.getElementById("copy-url-status");
  if (copyBtn && copyStatus) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(PAGE_URL);
        copyStatus.textContent = "Enlace copiado.";
      } catch {
        copyStatus.textContent = PAGE_URL;
      }
    });
  }
}

function openShotModal(item) {
  const dlg = document.getElementById("img-dialog");
  const titleEl = document.getElementById("img-dialog-title");
  const picEl = document.getElementById("img-dialog-pic");
  const descEl = document.getElementById("img-dialog-desc");
  if (!dlg || !titleEl || !picEl || !descEl) return;
  titleEl.textContent = `${item.title} (${item.mod})`;
  picEl.src = item.img;
  picEl.alt = item.desc;
  picEl.width = item.w;
  picEl.height = item.h;
  descEl.textContent = item.desc;
  dlg.showModal();
}

// =========================================================================
// Pestanas accesibles (roving tabindex + hidden="until-found" + beforematch)
// =========================================================================

function setupTabs() {
  const tablist = document.getElementById("main-tablist");
  if (!tablist) return;
  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  const panels = tabs.map((t) => document.querySelector(`[aria-labelledby="${t.id}"]`));

  function selectTab(targetTab, focusTab = false) {
    tabs.forEach((tab, idx) => {
      const active = tab === targetTab;
      tab.setAttribute("aria-selected", active ? "true" : "false");
      tab.tabIndex = active ? 0 : -1;
      const panel = panels[idx];
      if (!panel) return;
      if (active) {
        panel.removeAttribute("hidden");
        panel.tabIndex = 0;
      } else {
        panel.setAttribute("hidden", "until-found");
        panel.removeAttribute("tabindex");
      }
    });
    if (focusTab) {
      targetTab.focus();
    }
    try {
      targetTab.scrollIntoView({ block: "nearest", inline: "nearest", container: "nearest" });
    } catch {
      targetTab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => selectTab(tab, false));
    tab.addEventListener("keydown", (e) => {
      let nextIdx = -1;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        e.preventDefault();
        selectTab(tabs[nextIdx], true);
      }
    });
  });

  panels.forEach((panel, idx) => {
    if (!panel) return;
    panel.addEventListener("beforematch", () => {
      selectTab(tabs[idx], false);
    });
  });
}

// =========================================================================
// Interfaz Calculadora IP
// =========================================================================

function initIpCalculatorUi() {
  const form = document.getElementById("ip-form");
  const ipInput = document.getElementById("ip-input");
  const valInput = document.getElementById("ip-val-input");
  const valLabel = document.getElementById("ip-val-label");
  const baseInput = document.getElementById("ip-base-input");
  const classicChk = document.getElementById("ip-classic-chk");
  const previewEl = document.getElementById("ip-preview");
  const badgeEl = document.getElementById("ip-mode-badge");
  const errorBox = document.getElementById("ip-error-box");

  const mClase = document.getElementById("m-ip-clase");
  const mSubLbl = document.getElementById("m-ip-sub-lbl");
  const mSubVal = document.getElementById("m-ip-sub-val");
  const mHostLbl = document.getElementById("m-ip-host-lbl");
  const mHostVal = document.getElementById("m-ip-host-val");
  const mMask = document.getElementById("m-ip-mask");
  const binLine = document.getElementById("ip-binary-line");

  const subBody = document.getElementById("ip-subnets-body");
  const hostBody = document.getElementById("ip-hosts-body");
  const subPrevBtn = document.getElementById("sub-prev-btn");
  const subNextBtn = document.getElementById("sub-next-btn");
  const subPageLbl = document.getElementById("sub-page-lbl");
  const hostPrevBtn = document.getElementById("host-prev-btn");
  const hostNextBtn = document.getElementById("host-next-btn");
  const hostPageLbl = document.getElementById("host-page-lbl");
  const gotoInput = document.getElementById("ip-goto-input");
  const gotoBtn = document.getElementById("ip-goto-btn");
  const exportBtn = document.getElementById("ip-export-btn");

  let currentPlan = null;
  let subPage = 0;
  let hostPage = 0;
  let selectedSub = 1;
  let viewingFullSupernet = false;

  function getCalcMode() {
    const checked = form.querySelector('input[name="calcMode"]:checked');
    return checked ? checked.value : "hosts";
  }

  function setModeRadio(mode) {
    const target = form.querySelector(`input[name="calcMode"][value="${mode}"]`);
    if (target) target.checked = true;
    if (mode === "hosts") valLabel.textContent = "Cantidad de hosts requeridos";
    else if (mode === "subnets") valLabel.textContent = "Cantidad de subredes requeridas";
    else valLabel.textContent = "Prefijo destino (/)";
  }

  function parseIpInputField() {
    const raw = ipInput.value.trim();
    if (raw.includes("/")) {
      const idx = raw.indexOf("/");
      const ipPart = raw.slice(0, idx).trim();
      const prefStr = raw.slice(idx + 1).trim();
      if (!/^\d+$/.test(prefStr)) throw new Error("El prefijo despues de '/' debe ser entero.");
      return { ipPart, inlinePrefix: Number(prefStr) };
    }
    return { ipPart: raw, inlinePrefix: null };
  }

  function clearIpError() {
    errorBox.hidden = true;
    errorBox.textContent = "";
    ipInput.removeAttribute("aria-invalid");
    valInput.removeAttribute("aria-invalid");
    baseInput.removeAttribute("aria-invalid");
  }

  function showIpError(msg, targetEl = ipInput) {
    errorBox.textContent = msg;
    errorBox.hidden = false;
    targetEl.setAttribute("aria-invalid", "true");
    targetEl.focus();
  }

  function refreshPreview() {
    badgeEl.textContent = classicChk.checked ? "Modo clasico: 2^n - 2" : "Modo CIDR estandar";
    try {
      const { ipPart, inlinePrefix } = parseIpInputField();
      const cls = classifyIp(ipPart, classicChk.checked);
      const ovRaw = baseInput.value.trim().replace(/^\/+/, "");
      let basePref = cls.basePrefix;
      if (ovRaw) {
        if (!/^\d+$/.test(ovRaw)) throw new Error("Prefijo base invalido.");
        basePref = Number(ovRaw);
        if (basePref < 1 || basePref > 30) throw new Error("Prefijo base fuera de rango.");
      } else if (inlinePrefix !== null) {
        if (inlinePrefix < 1 || inlinePrefix > 30) throw new Error("Prefijo fuera de rango.");
        basePref = inlinePrefix;
      }

      let baseTxt = "No aplica";
      let netTxt = "N/A";
      if (!cls.subnettable && !ovRaw && inlinePrefix === null) {
        baseTxt = "No subnettable";
      } else if (basePref > 0) {
        const netInt = (cls.ipInt & prefixToMaskInt(basePref)) >>> 0;
        baseTxt = `${prefixToMaskStr(basePref)} (/${basePref})`;
        netTxt = `${intToIp(netInt)}/${basePref}`;
      }
      previewEl.textContent =
        `Tipo de red: ${cls.tipoRed} | ${cls.clase} (${cls.firstOctetRule}) | Base: ${baseTxt} | Red base: ${netTxt} | IP binaria: ${cls.ipBin}`;
    } catch {
      previewEl.textContent = "Ingresa una direccion IPv4 valida (ej. 190.0.0.0 o 172.17.0.0/16).";
    }
  }

  function renderSubnets() {
    if (!currentPlan) return;
    subBody.replaceChildren();
    const total = currentPlan.subnetCount;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    subPage = Math.max(0, Math.min(subPage, totalPages - 1));
    const startIdx = subPage * PAGE_SIZE + 1;
    const endIdx = Math.min(total, startIdx + PAGE_SIZE - 1);

    if (currentPlan.operationKind === "supernetting" && subPage === 0) {
      const sup = currentPlan.getSupernetSummary();
      const tr = document.createElement("tr");
      const tdNum = document.createElement("td");
      tdNum.textContent = "Sup.";
      const tdCidr = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "row-btn";
      btn.textContent = `${sup.cidr} (Superred)`;
      if (viewingFullSupernet) btn.setAttribute("aria-current", "true");
      btn.addEventListener("click", () => {
        viewingFullSupernet = true;
        hostPage = 0;
        renderSubnets();
        renderHosts();
      });
      tdCidr.appendChild(btn);
      const tdBcast = document.createElement("td");
      tdBcast.textContent = sup.broadcastIp;
      tr.append(tdNum, tdCidr, tdBcast);
      subBody.appendChild(tr);
    }

    for (let idx = startIdx; idx <= endIdx; idx++) {
      const entry = currentPlan.getSubnet(idx);
      const tr = document.createElement("tr");
      const tdNum = document.createElement("td");
      tdNum.textContent = String(idx);
      const tdCidr = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "row-btn";
      btn.textContent = entry.cidr;
      if (!viewingFullSupernet && selectedSub === idx) btn.setAttribute("aria-current", "true");
      btn.addEventListener("click", () => {
        viewingFullSupernet = false;
        selectedSub = idx;
        hostPage = 0;
        renderSubnets();
        renderHosts();
      });
      tdCidr.appendChild(btn);
      const tdBcast = document.createElement("td");
      tdBcast.textContent = entry.broadcastIp;
      tr.append(tdNum, tdCidr, tdBcast);
      subBody.appendChild(tr);
    }

    subPageLbl.textContent = `Pag. ${subPage + 1}/${totalPages} (${startIdx.toLocaleString()}..${endIdx.toLocaleString()})`;
    subPrevBtn.disabled = subPage === 0;
    subNextBtn.disabled = subPage >= totalPages - 1;
  }

  function renderHosts() {
    if (!currentPlan) return;
    hostBody.replaceChildren();
    const entry = viewingFullSupernet
      ? currentPlan.getSupernetSummary()
      : currentPlan.getSubnet(selectedSub);
    const total = entry.hostCount;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    hostPage = Math.max(0, Math.min(hostPage, totalPages - 1));
    const startHost = hostPage * PAGE_SIZE + 1;
    const rows = currentPlan.getSubnetHosts(selectedSub, startHost, PAGE_SIZE, viewingFullSupernet);

    for (const [num, ip] of rows) {
      const tr = document.createElement("tr");
      const tdN = document.createElement("td");
      tdN.textContent = num.toLocaleString();
      const tdIp = document.createElement("td");
      tdIp.textContent = ip;
      tr.append(tdN, tdIp);
      hostBody.appendChild(tr);
    }
    const endHost = rows.length ? rows[rows.length - 1][0] : 0;
    hostPageLbl.textContent = `Pag. ${hostPage + 1}/${totalPages} (${startHost.toLocaleString()}..${endHost.toLocaleString()} de ${total.toLocaleString()})`;
    hostPrevBtn.disabled = hostPage === 0;
    hostNextBtn.disabled = hostPage >= totalPages - 1;
  }

  function runCalc(showErrors = true) {
    clearIpError();
    let ipPart = "";
    let inlinePrefix = null;
    try {
      ({ ipPart, inlinePrefix } = parseIpInputField());
    } catch (err) {
      if (showErrors) showIpError(err.message, ipInput);
      return;
    }

    const mode = getCalcMode();
    const rawVal = (mode === "prefix" ? valInput.value.trim().replace(/^\/+/, "") : valInput.value.trim());
    if (!/^-?\d+$/.test(rawVal)) {
      if (showErrors) showIpError("Ingresa un numero entero para Hosts, Subredes o Prefijo.", valInput);
      return;
    }
    const val = Number(rawVal);

    const ovRaw = baseInput.value.trim().replace(/^\/+/, "");
    let overridePrefix = inlinePrefix;
    if (ovRaw) {
      if (!/^\d+$/.test(ovRaw)) {
        if (showErrors) showIpError("El campo 'Base /' debe ser un numero entero (1 a 30).", baseInput);
        return;
      }
      overridePrefix = Number(ovRaw);
    }

    try {
      currentPlan = calculateSubnets(ipPart, mode, val, classicChk.checked, classicChk.checked, overridePrefix);
    } catch (err) {
      if (showErrors) showIpError(err.message, ipInput);
      return;
    }

    subPage = 0;
    hostPage = 0;
    selectedSub = 1;
    viewingFullSupernet = currentPlan.operationKind === "supernetting";

    const tipoShort = currentPlan.classification.tipoRed.split(" (")[0];
    let clsText = `${currentPlan.classification.clase} - ${tipoShort}`;
    if (currentPlan.basePrefix !== currentPlan.classification.basePrefix) {
      clsText += ` (/${currentPlan.basePrefix})`;
    }
    mClase.textContent = clsText;

    if (currentPlan.operationKind === "supernetting") {
      mSubLbl.textContent = "Redes agrupadas";
      mSubVal.textContent = `${currentPlan.subnetCount.toLocaleString()} (/${currentPlan.basePrefix})`;
      mHostLbl.textContent = "Hosts (Superred)";
      mHostVal.textContent = currentPlan.hostsPerSubnet.toLocaleString();
      binLine.textContent = `Supernetting (/${currentPlan.basePrefix} -> /${currentPlan.newPrefix}, ${currentPlan.subnetBits} bits agrupados) | Mascara binaria: ${currentPlan.subnetMaskBin}`;
    } else if (currentPlan.operationKind === "single") {
      mSubLbl.textContent = "Redes";
      mSubVal.textContent = "1 (Sin dividir)";
      mHostLbl.textContent = "Hosts";
      mHostVal.textContent = currentPlan.hostsPerSubnet.toLocaleString();
      binLine.textContent = `Red unica /${currentPlan.newPrefix} | Mascara binaria: ${currentPlan.subnetMaskBin}`;
    } else {
      mSubLbl.textContent = "Subredes";
      mSubVal.textContent = currentPlan.subnetCount.toLocaleString();
      mHostLbl.textContent = "Hosts / Subred";
      mHostVal.textContent = currentPlan.hostsPerSubnet.toLocaleString();
      binLine.textContent = `Subnetting (/${currentPlan.basePrefix} -> /${currentPlan.newPrefix}, +${currentPlan.subnetBits} bits) | Mascara binaria: ${currentPlan.subnetMaskBin}`;
    }

    mMask.textContent = `${currentPlan.subnetMask} (/${currentPlan.newPrefix})`;
    renderSubnets();
    renderHosts();
  }

  form.querySelectorAll('input[name="calcMode"]').forEach((r) => {
    r.addEventListener("change", () => setModeRadio(getCalcMode()));
  });

  [ipInput, valInput, baseInput].forEach((el) => {
    el.addEventListener("input", () => {
      clearIpError();
      refreshPreview();
    });
  });

  classicChk.addEventListener("change", refreshPreview);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    runCalc(true);
  });

  form.querySelectorAll("[data-ip-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const [ip, mode, val, clsFlag, baseOv] = btn.dataset.ipPreset.split("|");
      ipInput.value = ip;
      setModeRadio(mode);
      valInput.value = val;
      classicChk.checked = clsFlag === "1";
      baseInput.value = baseOv;
      refreshPreview();
      runCalc(true);
    });
  });

  subPrevBtn.addEventListener("click", () => {
    subPage -= 1;
    renderSubnets();
  });
  subNextBtn.addEventListener("click", () => {
    subPage += 1;
    renderSubnets();
  });
  hostPrevBtn.addEventListener("click", () => {
    hostPage -= 1;
    renderHosts();
  });
  hostNextBtn.addEventListener("click", () => {
    hostPage += 1;
    renderHosts();
  });

  gotoBtn.addEventListener("click", () => {
    if (!currentPlan) return;
    const raw = gotoInput.value.trim();
    if (!/^\d+$/.test(raw)) return;
    const num = Number(raw);
    if (num < 1 || num > currentPlan.subnetCount) return;
    viewingFullSupernet = false;
    selectedSub = num;
    subPage = Math.floor((num - 1) / PAGE_SIZE);
    hostPage = 0;
    renderSubnets();
    renderHosts();
  });

  exportBtn.addEventListener("click", () => {
    if (!currentPlan) return;
    const lines = [
      `Calculadora IP - IP: ${currentPlan.classification.ip} (${currentPlan.classification.clase}, ${currentPlan.classification.tipoRed})`,
      `Operacion: ${currentPlan.operationKind} | Base /${currentPlan.basePrefix} -> /${currentPlan.newPrefix} (${currentPlan.subnetMask})`,
      `Subredes/Bloques: ${currentPlan.subnetCount.toLocaleString()} | Hosts/Subred: ${currentPlan.hostsPerSubnet.toLocaleString()}`,
      ""
    ];
    const limit = Math.min(currentPlan.subnetCount, 500);
    for (let i = 1; i <= limit; i++) {
      const s = currentPlan.getSubnet(i);
      lines.push(`#${i}: ${s.cidr} | Hosts: ${s.firstHost} - ${s.lastHost} | Broadcast: ${s.broadcastIp}`);
    }
    if (currentPlan.subnetCount > limit) {
      lines.push(`... (mostrando primeras ${limit} de ${currentPlan.subnetCount.toLocaleString()})`);
    }
    downloadTxt("calculo_ip.txt", lines.join("\n") + "\n");
  });

  refreshPreview();
  runCalc(false);
}

// =========================================================================
// Interfaz Analizador LLC
// =========================================================================

function initLlcAnalyzerUi() {
  const form = document.getElementById("llc-form");
  const sampleSel = document.getElementById("llc-sample-select");
  const hexInput = document.getElementById("llc-hex-input");
  const clearBtn = document.getElementById("llc-clear-btn");
  const exportBtn = document.getElementById("llc-export-btn");
  const errorBox = document.getElementById("llc-error-box");

  const mDd = document.getElementById("m-llc-dd");
  const mDf = document.getElementById("m-llc-df");
  const mLen = document.getElementById("m-llc-len");
  const mDsap = document.getElementById("m-llc-dsap");
  const mSsap = document.getElementById("m-llc-ssap");
  const mCtrl = document.getElementById("m-llc-ctrl");
  const bitsBody = document.getElementById("llc-bits-body");
  const reportPre = document.querySelector("#llc-report-pre code");

  let lastResult = null;

  for (const key of Object.keys(SAMPLE_FRAMES)) {
    const opt = document.createElement("option");
    opt.value = key;
    opt.textContent = key;
    sampleSel.appendChild(opt);
  }

  function clearError() {
    errorBox.hidden = true;
    errorBox.textContent = "";
    hexInput.removeAttribute("aria-invalid");
  }

  function runAnalyze(customName = "Trama ingresada") {
    clearError();
    const rawTxt = hexInput.value.trim();
    if (!rawTxt) {
      errorBox.textContent = "Ingresa bytes en hexadecimal para analizar.";
      errorBox.hidden = false;
      hexInput.setAttribute("aria-invalid", "true");
      hexInput.focus();
      return;
    }

    let res;
    try {
      const bytes = parseHexFrame(rawTxt);
      res = analyzeLlcFrame(bytes, customName);
    } catch (err) {
      errorBox.textContent = err.message;
      errorBox.hidden = false;
      hexInput.setAttribute("aria-invalid", "true");
      hexInput.focus();
      return;
    }

    lastResult = res;
    mDd.textContent = res.macDst;
    mDf.textContent = res.macSrc;
    const lenHex = res.lenOrType.toString(16).toUpperCase().padStart(4, "0");

    if (!res.isLlc) {
      mLen.textContent = `0x${lenHex} (${res.ethertypeName})`;
      mLen.className = "metric-value metric-warn";
      mDsap.textContent = "No aplica (Ethernet II)";
      mSsap.textContent = "No aplica (Ethernet II)";
      mCtrl.textContent = res.frameType;
      mCtrl.className = "metric-value metric-warn";
    } else {
      mLen.textContent = `${res.lenOrType} bytes (0x${lenHex})`;
      mLen.className = "metric-value";
      mDsap.textContent = `0x${hexByte(res.dsapByte)} | ${res.dsapProtocol} | ${res.dsapIg}`;
      mSsap.textContent = `0x${hexByte(res.ssapByte)} | ${res.ssapProtocol} | ${res.ssapCr}`;
      mCtrl.textContent = res.controlSummary;
      mCtrl.className = "metric-value metric-accent";
    }

    bitsBody.replaceChildren();
    for (const [f, hx, bn, meaning] of res.bitBreakdown) {
      const tr = document.createElement("tr");
      for (const cellTxt of [f, hx, bn, meaning]) {
        const td = document.createElement("td");
        td.textContent = cellTxt;
        tr.appendChild(td);
      }
      bitsBody.appendChild(tr);
    }

    reportPre.textContent = formatLlcReport(res);
  }

  sampleSel.addEventListener("change", () => {
    const key = sampleSel.value;
    hexInput.value = SAMPLE_FRAMES[key] || "";
    runAnalyze(key);
  });

  hexInput.addEventListener("input", clearError);

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    runAnalyze("Trama ingresada");
  });

  clearBtn.addEventListener("click", () => {
    hexInput.value = "";
    clearError();
    hexInput.focus();
  });

  exportBtn.addEventListener("click", () => {
    if (!lastResult) return;
    downloadTxt("analisis_llc.txt", formatLlcReport(lastResult));
  });

  const firstKey = Object.keys(SAMPLE_FRAMES)[0];
  sampleSel.value = firstKey;
  hexInput.value = SAMPLE_FRAMES[firstKey];
  runAnalyze(firstKey);
}

// =========================================================================
// Tarjetas de modulos de escritorio y galeria de 26 capturas
// =========================================================================

function initDesktopAndGallery() {
  const desktopContainer = document.getElementById("desktop-cards");
  if (desktopContainer) {
    desktopContainer.replaceChildren();
    for (const mod of DESKTOP_MODULES) {
      const art = document.createElement("article");
      art.className = "module-card";

      const h3 = document.createElement("h3");
      h3.textContent = mod.title;
      const p = document.createElement("p");
      p.textContent = mod.summary;

      const ul = document.createElement("ul");
      for (const b of mod.bullets) {
        const li = document.createElement("li");
        li.textContent = b;
        ul.appendChild(li);
      }

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "shot-thumb-btn";
      btn.setAttribute("aria-label", `Ampliar captura de ${mod.title}`);
      const img = document.createElement("img");
      img.src = mod.img;
      img.alt = mod.alt;
      img.width = mod.w;
      img.height = mod.h;
      img.loading = "lazy";
      btn.appendChild(img);
      btn.addEventListener("click", () => {
        openShotModal({ title: mod.title, mod: "Escritorio Windows", img: mod.img, w: mod.w, h: mod.h, desc: mod.summary });
      });

      art.append(h3, p, ul, btn);
      desktopContainer.appendChild(art);
    }
  }

  const gallery = document.getElementById("gallery-grid");
  const filterBtns = Array.from(document.querySelectorAll(".filter-btn"));
  let currentFilter = "all";

  function renderGallery() {
    if (!gallery) return;
    gallery.replaceChildren();
    const visible = currentFilter === "all"
      ? CAPTURES
      : CAPTURES.filter((c) => c.cat === currentFilter);

    for (const item of visible) {
      const card = document.createElement("article");
      card.className = "gallery-card";

      const h3 = document.createElement("h3");
      h3.textContent = item.title;

      const meta = document.createElement("div");
      meta.className = "gallery-meta";
      const tMod = document.createElement("span");
      tMod.className = "tag";
      tMod.textContent = item.mod;
      const tRes = document.createElement("span");
      tRes.className =
        item.status === "ok"
          ? "tag tag-ok"
          : item.status === "rare"
          ? "tag tag-rare"
          : "tag tag-err";
      tRes.textContent = item.tag;
      meta.append(tMod, tRes);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "shot-thumb-btn";
      btn.setAttribute("aria-label", `Ampliar ${item.title}`);
      const img = document.createElement("img");
      img.src = item.img;
      img.alt = `${item.title}: ${item.desc}`;
      img.width = item.w;
      img.height = item.h;
      img.loading = "lazy";
      btn.appendChild(img);
      btn.addEventListener("click", () => openShotModal(item));

      const p = document.createElement("p");
      p.className = "gallery-desc";
      p.textContent = item.desc;

      card.append(h3, meta, btn, p);
      gallery.appendChild(card);
    }
  }

  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      currentFilter = btn.dataset.filter || "all";
      filterBtns.forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
      renderGallery();
    });
  });

  renderGallery();
}

// Inicializar aplicacion web
setupDialogs();
setupTabs();
initIpCalculatorUi();
initLlcAnalyzerUi();
initDesktopAndGallery();
