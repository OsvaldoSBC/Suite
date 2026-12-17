const PAGE_URL = "https://osvaldosbc.github.io/Suite/";
const SVG_NS = "http://www.w3.org/2000/svg";

// =========================================================================
// 1. Guia visual de interfaz (anotaciones SVG sobre capturas 1056x729)
// =========================================================================

const GUIDE_VIEWS = [
  {
    id: "menu",
    label: "Menu Principal",
    title: "Menu Principal (Hub de herramientas)",
    sub: "Detecta automaticamente el adaptador de red activo en Windows y da acceso a los 8 modulos.",
    img: "assets/capturas/01-menu-principal.png",
    w: 1056,
    h: 729,
    meta: "01-menu-principal.png · Vista inicial de la aplicacion",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [76, 128, 944, 34],
        line: [[910, 128], [910, 88]],
        pin: [910, 88],
        title: "Selector de adaptador y actualizacion",
        detail: "Permite elegir entre las interfaces de red disponibles en el equipo y recargar sus parametros."
      },
      {
        num: 2,
        tone: "green",
        box: [36, 168, 720, 28],
        line: [[756, 182], [818, 224]],
        pin: [818, 224],
        title: "Parametros de red detectados",
        detail: "Muestra en una linea la IP local, direccion MAC, mascara con prefijo CIDR y puerta de enlace."
      },
      {
        num: 3,
        tone: "primary",
        box: [182, 272, 694, 164],
        line: [[182, 354], [116, 354]],
        pin: [116, 354],
        title: "Herramientas de Capa 2 y Capa 3",
        detail: "Accesos a Protocolo ARP, Scanner ARP, Calculadora IP y Analizador de Tramas LLC."
      },
      {
        num: 4,
        tone: "amber",
        box: [182, 446, 694, 164],
        line: [[876, 528], [944, 528]],
        pin: [944, 528],
        title: "Herramientas de Capa 3 y Capa 4",
        detail: "Accesos a Chat UDP / TCP, Ping ICMP, Tracert (ICMP TTL) y Scanner de Puertos."
      }
    ]
  },
  {
    id: "ip",
    label: "Calculadora IP",
    title: "Calculadora de Direccionamiento IPv4",
    sub: "Clasifica direcciones en vivo y calcula subnetting, supernetting, prefijos forzados y hosts.",
    img: "assets/capturas/02-calculadora-ip-clasica.png",
    w: 1056,
    h: 729,
    meta: "02-calculadora-ip-clasica.png · Subnetting y clasificacion IPv4",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [36, 140, 984, 108],
        line: [[970, 140], [998, 96]],
        pin: [998, 96],
        title: "Entrada IP y clasificacion automatica",
        detail: "Acepta IP o IP/prefijo; actualiza al instante la clase, tipo de red, base natural y representacion binaria."
      },
      {
        num: 2,
        tone: "amber",
        box: [36, 256, 984, 42],
        line: [[504, 277], [536, 277]],
        pin: [536, 277],
        title: "Modo de calculo, regla clasica y Base /",
        detail: "Elige calculo por Hosts, Subredes o Prefijo (/), alterna regla clasica 2^n-2 o fuerza un prefijo base distinto."
      },
      {
        num: 3,
        tone: "green",
        box: [26, 314, 1004, 100],
        line: [[980, 348], [1014, 348]],
        pin: [1014, 348],
        title: "Tarjetas de resumen y mascara binaria",
        detail: "Resume clase, total de subredes o redes agrupadas, hosts utiles, mascara decimal y mascara en binario."
      },
      {
        num: 4,
        tone: "primary",
        box: [26, 427, 524, 276],
        line: [[26, 560], [22, 560]],
        pin: [22, 560],
        title: "Lista paginada de subredes",
        detail: "Incluye direccion de red, broadcast, salto rapido por numero de subred y boton de exportacion .txt."
      },
      {
        num: 5,
        tone: "amber",
        box: [558, 427, 472, 276],
        line: [[790, 427], [790, 398]],
        pin: [790, 398],
        title: "Hosts utilizables de la subred seleccionada",
        detail: "Despliega las IPs asignables de la subred activa con paginacion bajo demanda y descarga en texto."
      }
    ]
  },
  {
    id: "llc",
    label: "Analizador LLC",
    title: "Analizador de Tramas LLC (IEEE 802.2 / 802.3)",
    sub: "Decodifica encabezados MAC, campos DSAP/SSAP y control de tramas I, S, U o Ethernet II.",
    img: "assets/capturas/05-analizador-llc-informacion.png",
    w: 1056,
    h: 729,
    meta: "05-analizador-llc-informacion.png · Decodificacion de trama 802.2",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 132],
        line: [[975, 131], [1004, 96]],
        pin: [1004, 96],
        title: "Carga de ejemplos, lotes y entrada hexadecimal",
        detail: "Permite elegir tramas de prueba, abrir archivos de texto por lote o pegar bytes manualmente."
      },
      {
        num: 2,
        tone: "amber",
        box: [26, 273, 1004, 145],
        line: [[528, 273], [528, 250]],
        pin: [528, 250],
        title: "Tarjetas de campos decodificados",
        detail: "Presenta MAC Destino, MAC Fuente, Longitud/EtherType, DSAP (I/G), SSAP (C/R) y campo Control."
      },
      {
        num: 3,
        tone: "green",
        box: [26, 428, 1004, 274],
        line: [[972, 464], [1004, 464]],
        pin: [1004, 464],
        title: "Analisis completo y desglose bit a bit",
        detail: "Muestra el reporte estructurado con la interpretacion exacta en binario de DSAP, SSAP y octetos de control."
      }
    ]
  },
  {
    id: "arp",
    label: "Protocolo ARP",
    title: "Protocolo ARP (Tramas y 5 filtros)",
    sub: "Envia resoluciones ARP sobre la red local y valida la respuesta recibida contra 5 criterios.",
    img: "assets/capturas/08-protocolo-arp-tramas.png",
    w: 1056,
    h: 729,
    meta: "08-protocolo-arp-tramas.png · Resolucion ARP y volcado de 60 bytes",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 54],
        line: [[975, 131], [1004, 96]],
        pin: [1004, 96],
        title: "IP destino y acciones de consulta",
        detail: "Lanza la solicitud ARP, consulta la tabla ARP local (arp -a) o exporta el resultado en .txt."
      },
      {
        num: 2,
        tone: "green",
        box: [26, 195, 1004, 70],
        line: [[982, 230], [1014, 230]],
        pin: [1014, 230],
        title: "Resumen de resolucion",
        detail: "Muestra IP origen, IP destino, direccion MAC resuelta y tiempo de respuesta en milisegundos."
      },
      {
        num: 3,
        tone: "amber",
        box: [220, 282, 616, 30],
        line: [[836, 297], [906, 297]],
        pin: [906, 297],
        title: "Pestanas de inspeccion",
        detail: "Alterna entre Tramas Solicitud/Respuesta, Campos Byte a Byte, 5 Filtros de Recepcion y Cache ARP."
      },
      {
        num: 4,
        tone: "primary",
        box: [36, 322, 984, 368],
        line: [[980, 480], [1006, 480]],
        pin: [1006, 480],
        title: "Volcado hexadecimal de 60 bytes",
        detail: "Despliega la solicitud enviada a broadcast FF:FF:FF:FF:FF:FF y la respuesta unicast con relleno Ethernet."
      }
    ]
  },
  {
    id: "arps",
    label: "Scanner ARP",
    title: "Scanner ARP de subred local",
    sub: "Barre subred actual, rango IP o bloque CIDR detectando equipos activos y sus direcciones MAC.",
    img: "assets/capturas/10-scanner-arp.png",
    w: 1056,
    h: 729,
    meta: "10-scanner-arp.png · Escaneo de hosts activos en Capa 2",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 86],
        line: [[975, 131], [1004, 96]],
        pin: [1004, 96],
        title: "Modos de barrido y opciones",
        detail: "Permite elegir Subred actual, Rango IP o CIDR, activar reintento Wi-Fi, resolucion de nombres y exportar .txt/.csv."
      },
      {
        num: 2,
        tone: "green",
        box: [26, 227, 1004, 85],
        line: [[528, 227], [528, 206]],
        pin: [528, 206],
        title: "Progreso y estado del barrido",
        detail: "Indica sondas completadas, numero de equipos activos detectados y barra de avance visual."
      },
      {
        num: 3,
        tone: "amber",
        box: [26, 321, 618, 382],
        line: [[320, 321], [320, 300]],
        pin: [320, 300],
        title: "Tabla de equipos detectados",
        detail: "Lista IP, direccion MAC, tiempo de respuesta y notas como Puerta de enlace."
      },
      {
        num: 4,
        tone: "primary",
        box: [656, 321, 374, 382],
        line: [[840, 321], [840, 300]],
        pin: [840, 300],
        title: "Trama ARP del host seleccionado",
        detail: "Al seleccionar un equipo en la tabla, reconstruye su Solicitud y Respuesta ARP de 60 bytes."
      }
    ]
  },
  {
    id: "chat",
    label: "Chat UDP / TCP",
    title: "Chat UDP / TCP con inspeccion de paquetes",
    sub: "Soporta datagramas UDP (unicast/broadcast), TCP Servidor multicliente y TCP Cliente.",
    img: "assets/capturas/11-chat-udp-sala.png",
    w: 1056,
    h: 729,
    meta: "11-chat-udp-sala.png · Mensajeria en vivo y apertura de ventanas multiples",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 124],
        line: [[962, 131], [1002, 96]],
        pin: [1002, 96],
        title: "Configuracion de modo, puertos y + Nueva Ventana",
        detail: "Cambia entre UDP, TCP Servidor y TCP Cliente, define alias/puertos y abre ventanas independientes para pruebas locales o en LAN."
      },
      {
        num: 2,
        tone: "green",
        box: [26, 265, 1004, 70],
        line: [[528, 265], [528, 244]],
        pin: [528, 244],
        title: "Indicadores del socket",
        detail: "Muestra estado en vivo, puerto o enlace activo, contador de paquetes enviados/recibidos y tamano del ultimo paquete."
      },
      {
        num: 3,
        tone: "amber",
        box: [366, 353, 324, 28],
        line: [[690, 367], [776, 367]],
        pin: [776, 367],
        title: "Selector Sala de Chat / Inspeccion",
        detail: "Cambia entre la conversacion en tiempo real y el volcado hex/campos IPv4 + UDP o TCP del ultimo envio."
      },
      {
        num: 4,
        tone: "primary",
        box: [38, 392, 980, 300],
        line: [[975, 595], [1006, 595]],
        pin: [1006, 595],
        title: "Historial UTF-8 y barra de envio",
        detail: "Registra marca de tiempo, direcciones, bytes transmitidos y mensaje; abajo permite redactar, enviar o limpiar."
      }
    ]
  },
  {
    id: "ping",
    label: "Ping ICMP",
    title: "Ping ICMP con filtros y estimacion de SO",
    sub: "Ejecuta sondas Echo Request midiendo latencia RTT, perdida, TTL y validacion RFC 1071.",
    img: "assets/capturas/15-ping-icmp-vivo.png",
    w: 1056,
    h: 729,
    meta: "15-ping-icmp-vivo.png · Sondas ICMP en tiempo real",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 88],
        line: [[975, 131], [1004, 96]],
        pin: [1004, 96],
        title: "Host y parametros de sonda",
        detail: "Configura destino, numero de paquetes o modo continuo, TTL, timeout en ms y longitud del payload."
      },
      {
        num: 2,
        tone: "green",
        box: [26, 229, 1004, 70],
        line: [[528, 229], [528, 208]],
        pin: [528, 208],
        title: "Tarjetas de estadisticas",
        detail: "Resume IP resuelta, tasa de entrega/perdida, RTT minimo/promedio/maximo y sistema operativo estimado por TTL."
      },
      {
        num: 3,
        tone: "amber",
        box: [236, 316, 584, 30],
        line: [[820, 331], [898, 331]],
        pin: [898, 331],
        title: "Vistas de inspeccion ICMP",
        detail: "Incluye Resultados en Vivo, Paquetes IPv4/ICMP en hex, Campos Byte a Byte y 5 Filtros de Recepcion."
      },
      {
        num: 4,
        tone: "primary",
        box: [38, 358, 980, 330],
        line: [[975, 518], [1006, 518]],
        pin: [1006, 518],
        title: "Consola de respuestas y resumen",
        detail: "Muestra cada secuencia recibida con bytes, tiempo y TTL, seguido del bloque estadistico final."
      }
    ]
  },
  {
    id: "tracert",
    label: "Tracert",
    title: "Tracert (ICMP TTL salto a salto)",
    sub: "Incrementa TTL desde 1 hasta alcanzar el destino registrando cada router intermedio.",
    img: "assets/capturas/18-tracert-icmp.png",
    w: 1056,
    h: 729,
    meta: "18-tracert-icmp.png · Descubrimiento de ruta por expiracion TTL",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 88],
        line: [[975, 131], [1004, 96]],
        pin: [1004, 96],
        title: "Destino y parametros de rastreo",
        detail: "Define host objetivo, limite maximo de saltos, sondas por salto, timeout y resolucion DNS inversa."
      },
      {
        num: 2,
        tone: "green",
        box: [26, 229, 1004, 70],
        line: [[528, 229], [528, 208]],
        pin: [528, 208],
        title: "Estado del trazado",
        detail: "Presenta la IP destino, el TTL en curso, total de saltos descubiertos y confirmacion de destino alcanzado."
      },
      {
        num: 3,
        tone: "amber",
        box: [36, 358, 984, 332],
        line: [[976, 524], [1006, 524]],
        pin: [1006, 524],
        title: "Tabla de saltos intermedios",
        detail: "Registra latencia por sonda, IP del router que devuelve Type 11 (TTL expirado) y saltos sin respuesta (*)."
      }
    ]
  },
  {
    id: "ports",
    label: "Scanner Puertos",
    title: "Scanner de Puertos (TCP, UDP y netstat)",
    sub: "Analiza puertos concurrentemente, captura banners TCP y consulta sockets locales de Windows.",
    img: "assets/capturas/19-scanner-puertos-tcp-udp.png",
    w: 1056,
    h: 729,
    meta: "19-scanner-puertos-tcp-udp.png · Escaneo mixto TCP/UDP y lectura de banner",
    callouts: [
      {
        num: 1,
        tone: "primary",
        box: [26, 131, 1004, 122],
        line: [[975, 131], [1004, 96]],
        pin: [1004, 96],
        title: "Objetivo, puertos, protocolo y concurrencia",
        detail: "Selecciona puertos Comunes, 1-1024 o Personalizado, protocolo TCP/UDP/AMBOS, hilos, lectura de banner y botones .txt/.csv."
      },
      {
        num: 2,
        tone: "green",
        box: [26, 277, 1004, 70],
        line: [[528, 277], [528, 256]],
        pin: [528, 256],
        title: "Progreso y conteo de estados",
        detail: "Muestra IP objetivo, sondas completadas, puertos abiertos o probables y total de cerrados/filtrados."
      },
      {
        num: 3,
        tone: "amber",
        box: [294, 366, 468, 28],
        line: [[762, 380], [848, 380]],
        pin: [848, 380],
        title: "Pestanas de resultados e inspeccion",
        detail: "Cambia entre Puertos Encontrados, Puertos Locales (netstat) y Paquetes TCP SYN / UDP de 40 bytes."
      },
      {
        num: 4,
        tone: "primary",
        box: [38, 405, 980, 282],
        line: [[975, 540], [1006, 540]],
        pin: [1006, 540],
        title: "Listado de puertos y banner",
        detail: "Distingue estado Abierto con banner TCP, Abierto|Filtrado en UDP y Cerrado con latencia por puerto."
      }
    ]
  }
];

// =========================================================================
// 2. Catalogo completo de las 26 capturas (01 a 26)
// =========================================================================

const CAPTURES = [
  {
    id: "01",
    file: "01_menu_principal.png",
    title: "01. Menu principal",
    mod: "Menu Principal (HubView)",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Operativo",
    result: "Deteccion automatica de interfaz y accesos a los 8 modulos",
    inputs: "Adaptador de red activo detectado en Windows al iniciar la aplicacion.",
    img: "assets/capturas/01-menu-principal.png",
    w: 1056,
    h: 729,
    desc: "Muestra la ventana principal de Suite de Redes con el selector de interfaz en Intel(R) Dual Band Wireless-AC 7265 (192.168.1.68/24). En la cabecera aparecen la IP local 192.168.1.68, MAC A4:02:B9:8D:FF:1D, mascara 255.255.255.0 (/24) y puerta de enlace 192.168.1.254. En la cuadricula central estan los 8 modulos: Protocolo ARP, Scanner ARP, Calculadora IP, Analizador LLC, Chat UDP / TCP, Ping ICMP, Tracert y Scanner Puertos."
  },
  {
    id: "02",
    file: "02_calculadora_ip_clasica.png",
    title: "02. Calculadora IP clasica por hosts",
    mod: "Calculadora IP",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Funciona",
    result: "Subnetting clasico por cantidad de hosts",
    inputs: "Dir IP = 190.0.0.0 | Modo = Hosts | Valor = 100 | Regla clasica = ON | Base / = auto",
    img: "assets/capturas/02-calculadora-ip-clasica.png",
    w: 1056,
    h: 729,
    desc: "Identifica 190.0.0.0 como Clase B publica con red base 190.0.0.0/16 y aplica regla clasica 2^n - 2. Reserva 7 bits para host (126 hosts utiles >= 100) y toma 9 bits de subred (/16 -> /25), descartando primera y ultima subred (510 subredes). Muestra Mascara 255.255.255.128 (/25), subred #1: 190.0.0.128/25 (Bcast: 190.0.0.255) y sus hosts desde 190.0.0.129 /25 hasta 190.0.0.134 /25."
  },
  {
    id: "03",
    file: "03_calculadora_ip_prefijo_raro.png",
    title: "03. Calculadora IP con prefijo base atipico",
    mod: "Calculadora IP",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Funciona",
    result: "Subnetting con prefijo base /8 forzado en red 192.168",
    inputs: "Dir IP = 192.168.5.0 | Modo = Subredes | Valor = 10 | Regla clasica = ON | Base / = 8",
    img: "assets/capturas/03-calculadora-ip-prefijo-raro.png",
    w: 1056,
    h: 729,
    desc: "Asigna un prefijo base de Clase A (/8) a una direccion del bloque privado 192.168.x.x. Enmascara la red al /8 (192.0.0.0/8), indica Clase C - Privada (/8), calcula 4 bits prestados (2^4 - 2 = 14 subredes validas >= 10) con mascara 255.240.0.0 (/12) y 1,048,574 hosts por subred. Abajo lista la subred #1: 192.16.0.0/12 (Bcast: 192.31.255.255) y sus primeros hosts."
  },
  {
    id: "04",
    file: "04_calculadora_ip_supernetting.png",
    title: "04. Calculadora IP en modo Supernetting",
    mod: "Calculadora IP",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Funciona",
    result: "Agrupacion de 16 redes /24 en superred /20",
    inputs: "Dir IP = 192.167.1.0 | Modo = Prefijo (/) | Valor = 20 | Regla clasica = ON | Base / = auto",
    img: "assets/capturas/04-calculadora-ip-supernetting.png",
    w: 1056,
    h: 729,
    desc: "Como el prefijo solicitado (/20) es menor al prefijo base natural de Clase C publica (/24), el motor cambia automaticamente a Supernetting (/24 -> /20, 4 bits agrupados). Muestra Redes agrupadas = 16 (/24), Hosts (Superred) = 4,094 y mascara 255.255.240.0 (/20). El panel izquierdo presenta la superred 192.167.0.0/20 (Bcast: 192.167.15.255) y los bloques /24 agrupados."
  },
  {
    id: "05",
    file: "05_analizador_llc_informacion.png",
    title: "05. Analizador LLC · Trama de Informacion (I)",
    mod: "Analizador LLC",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Funciona",
    result: "Decodificacion completa de trama Informacion (I)",
    inputs: "Ejemplo seleccionado = Trama 15 (Informacion N(S)=2, N(R)=2)",
    img: "assets/capturas/05-analizador-llc-informacion.png",
    w: 1056,
    h: 729,
    desc: "Decodifica una trama IEEE 802.2 / 802.3 de formato Informacion. Extrae DD = 00:20:18:66:C6:02, DF = 00:00:E8:15:BB:75, Longitud = 134 bytes (0x0086 <= 1500), DSAP = 0xF0 (IBM NetBIOS / Individual, I/G=0), SSAP = 0xF0 (IBM NetBIOS / Comando, C/R=0) y Control de 2 bytes con N(S) = 2, N(R) = 2 y P/F = Inactivo (0)."
  },
  {
    id: "06",
    file: "06_analizador_llc_supervision.png",
    title: "06. Analizador LLC · Trama de Supervision (S)",
    mod: "Analizador LLC",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Funciona",
    result: "Decodificacion de Supervision RR con Final (1)",
    inputs: "Ejemplo seleccionado = Trama 8 (Supervision RR, 1 Final)",
    img: "assets/capturas/06-analizador-llc-supervision.png",
    w: 1056,
    h: 729,
    desc: "Analiza una trama de control tipo Supervision de 4 bytes (0x0004). Muestra DD = 00:00:E8:15:BB:75, DF = 00:20:18:66:C6:02, DSAP = 0xF0 (Individual) y SSAP = 0xF1 (Respuesta, C/R=1). El campo Control identifica codigo S = RR (Receive Ready), N(R) = 1 y P/F = Final (1), consistente con el bit de Respuesta."
  },
  {
    id: "07",
    file: "07_analizador_llc_no_numerada.png",
    title: "07. Analizador LLC · Trama No Numerada (U)",
    mod: "Analizador LLC",
    cats: ["base", "ip-llc"],
    status: "ok",
    badge: "Funciona",
    result: "Decodificacion de comando SABME con Poll (1)",
    inputs: "Ejemplo seleccionado = Trama 2 (No Numerada SABME)",
    img: "assets/capturas/07-analizador-llc-no-numerada.png",
    w: 1056,
    h: 729,
    desc: "Decodifica una trama No Numerada corta de 3 bytes (0x0003). Extrae DD = 00:20:18:66:C6:02, DF = 00:00:E8:15:BB:75, DSAP = 0xF0 (Individual), SSAP = 0xF0 (Comando) y Control de 1 byte identificado como SABME (Set Asynchronous Balanced Extended Mode) con P/F = Poll (1)."
  },
  {
    id: "08",
    file: "08_protocolo_arp_tramas.png",
    title: "08. Protocolo ARP · Tramas Solicitud y Respuesta",
    mod: "Protocolo ARP",
    cats: ["base", "arp"],
    status: "ok",
    badge: "Funciona",
    result: "Resolucion ARP hacia puerta de enlace y volcado hex de 60 B",
    inputs: "IP Origen = 192.168.1.68 (MAC A4:02:B9:8D:FF:1D) | IP Destino = 192.168.1.254 | Pestana: Tramas",
    img: "assets/capturas/08-protocolo-arp-tramas.png",
    w: 1056,
    h: 729,
    desc: "Resuelve la puerta de enlace y obtiene MAC = 50:14:C1:DC:61:90 en 5.20 ms (OK). En el cuadro hexadecimal muestra la Solicitud ARP de 60 bytes hacia broadcast ff:ff:ff:ff:ff:ff (EtherType 08 06, Operacion 00 01, SPA c0 a8 01 44, TPA c0 a8 01 fe) y debajo la Respuesta ARP de 60 bytes en unicast hacia a4:02:b9:8d:ff:1d (Operacion 00 02)."
  },
  {
    id: "09",
    file: "09_protocolo_arp_5_filtros.png",
    title: "09. Protocolo ARP · Validacion de 5 filtros",
    mod: "Protocolo ARP",
    cats: ["base", "arp"],
    status: "ok",
    badge: "5/5 PASA",
    result: "Aprobacion de los 5 criterios obligatorios de recepcion ARP",
    inputs: "Consulta ARP hacia 192.168.1.254 | Pestana: 5 Filtros de Recepcion",
    img: "assets/capturas/09-protocolo-arp-5-filtros.png",
    w: 1056,
    h: 729,
    desc: "Muestra la verificacion en verde PASA de los 5 filtros sobre la respuesta recibida:",
    bullets: [
      "MAC Destino == MAC Origen local (bytes 0..5): A4:02:B9:8D:FF:1D.",
      "EtherType == 0x0806 (bytes 12..13): 08 06.",
      "Codigo de Operacion == 0x0002 (bytes 20..21): 00 02 (Respuesta).",
      "SPA == IP consultada (bytes 28..31): 192.168.1.254.",
      "TPA == IP Origen local (bytes 38..41): 192.168.1.68."
    ]
  },
  {
    id: "10",
    file: "10_scanner_arp.png",
    title: "10. Scanner ARP · Deteccion y tramas por host",
    mod: "Scanner ARP",
    cats: ["base", "arp"],
    status: "ok",
    badge: "Funciona",
    result: "Deteccion de equipo activo con reconstruccion de trama de 60 B",
    inputs: "Modo = Rango IP (192.168.1.254 a 192.168.1.254) | Resolver nombres = ON",
    img: "assets/capturas/10-scanner-arp.png",
    w: 1056,
    h: 729,
    desc: "Ejecuta el barrido ARP mostrando Progreso = 1 / 1, Equipos Activos = 1 y Estado = Completado. Registra #1 IP 192.168.1.254, MAC 50:14:C1:DC:61:90, Tiempo 137.7 ms y nota Puerta de enlace. Al seleccionar la fila, el panel derecho despliega en hexadecimal su Solicitud y Respuesta ARP de 60 bytes."
  },
  {
    id: "11",
    file: "11_chat_udp_sala.png",
    title: "11. Chat UDP · Conversacion bidireccional UTF-8",
    mod: "Chat UDP / TCP (Modo UDP)",
    cats: ["base", "chat"],
    status: "ok",
    badge: "Funciona",
    result: "Intercambio de datagramas UDP entre dos ventanas con soporte UTF-8",
    inputs: "Modo = UDP | Alias = Alumno 1 | Puerto local = 56011 | Destino = 127.0.0.1:56012",
    img: "assets/capturas/11-chat-udp-sala.png",
    w: 1056,
    h: 729,
    desc: "Muestra la sala de chat activa con Estado Socket = UDP Escuchando en 0.0.0.0:56011, Enviados / Recibidos = 2 / 1 y Ultimo Paquete = 58 B (UDP OUT). Registra los mensajes enviados por Alumno 1 (39 B y 58 B) y la respuesta recibida desde 127.0.0.1:56012 por Alumno 2 (62 B) conservando caracteres acentuados UTF-8."
  },
  {
    id: "12",
    file: "12_chat_udp_paquete.png",
    title: "12. Chat UDP · Inspeccion de paquete IPv4 + UDP",
    mod: "Chat UDP / TCP (Modo UDP)",
    cats: ["base", "chat"],
    status: "ok",
    badge: "Funciona",
    result: "Diseccion byte a byte del datagrama UDP enviado",
    inputs: "Misma sesion UDP (56011 -> 56012) | Pestana: Inspeccion de Paquete (UDP / TCP)",
    img: "assets/capturas/12-chat-udp-paquete.png",
    w: 1056,
    h: 729,
    desc: "Presenta el volcado hex/ASCII del ultimo datagrama enviado junto con su tabla de campos: Version=4 / IHL=20 bytes, Longitud Total IP = 86 bytes, TTL = 64, Protocolo = 17 (UDP), Checksum IP = 0x7c91, IP Origen/Destino = 127.0.0.1, Puertos UDP 56011 -> 56012 y Longitud UDP = 66 bytes (8 de cabecera + 58 de carga util)."
  },
  {
    id: "13",
    file: "13_chat_tcp_servidor.png",
    title: "13. Chat TCP · Ventana en modo Servidor",
    mod: "Chat UDP / TCP (TCP Servidor)",
    cats: ["base", "chat"],
    status: "ok",
    badge: "Funciona",
    result: "Servidor TCP aceptando cliente y respondiendo en tiempo real",
    inputs: "Modo = TCP Servidor | Alias = Alumno 1 | Puerto local = 51204 (0.0.0.0) | Cliente: 127.0.0.1:51205",
    img: "assets/capturas/13-chat-tcp-servidor.png",
    w: 1056,
    h: 729,
    desc: "Ventana principal operando como servidor TCP con Estado Socket = Servidor (1 cli.), escuchando en TCP 0.0.0.0:51204 y contadores Enviados / Recibidos = 1 / 1 (52 B TCP OUT). El historial registra la conexion entrante del cliente 127.0.0.1:51205, el mensaje recibido y la confirmacion enviada."
  },
  {
    id: "14",
    file: "14_chat_tcp_cliente.png",
    title: "14. Chat TCP · Segunda ventana en modo Cliente",
    mod: "Chat UDP / TCP (TCP Cliente)",
    cats: ["base", "chat"],
    status: "ok",
    badge: "Funciona",
    result: "Cliente TCP conectado desde ventana hija sincronizada",
    inputs: "Ventana secundaria Chat #2 | Modo = TCP Cliente | Alias = Alumno 2 | Servidor = 127.0.0.1:51204",
    img: "assets/capturas/14-chat-tcp-cliente.png",
    w: 976,
    h: 679,
    desc: "Captura de la segunda ventana abierta mediante '+ Nueva Ventana'. Indica Estado Socket = TCP Conectado, enlace 127.0.0.1:51205 -> 127.0.0.1:51204, Enviados / Recibidos = 1 / 1 y Ultimo Paquete = 52 B (TCP IN), reflejando el intercambio completo con la ventana del servidor."
  },
  {
    id: "15",
    file: "15_ping_icmp_vivo.png",
    title: "15. Ping ICMP · Sondas en vivo y estadisticas",
    mod: "Ping ICMP",
    cats: ["base", "icmp"],
    status: "ok",
    badge: "Funciona",
    result: "4/4 sondas respondidas (0% perdida) con estimacion de SO por TTL",
    inputs: "Host / IP = 192.168.1.254 | Paquetes = 4 | Continuo = OFF | TTL = 64 | Timeout = 1500 ms | Payload = 32 B",
    img: "assets/capturas/15-ping-icmp-vivo.png",
    w: 1056,
    h: 729,
    desc: "Ejecucion de 4 sondas ICMP Echo Request hacia la puerta de enlace. Tarjetas: IP Resuelta = 192.168.1.254, Enviados / Recibidos = 4 / 4 (0% perd.), RTT (Min / Prom / Max) = 2.0 / 3.2 / 5.0 ms y TTL Respuesta = 64 (Linux). La consola registra Seq=1..4 con promedio de 3.25 ms y sistema operativo estimado Linux / macOS / Android."
  },
  {
    id: "16",
    file: "16_ping_icmp_filtros.png",
    title: "16. Ping ICMP · 5 filtros de recepcion",
    mod: "Ping ICMP",
    cats: ["base", "icmp"],
    status: "ok",
    badge: "5/5 PASA",
    result: "Verificacion en verde PASA de los 5 filtros ICMP",
    inputs: "Mismo Ping hacia 192.168.1.254 | Pestana: 5 Filtros de Recepcion",
    img: "assets/capturas/16-ping-icmp-filtros.png",
    w: 1056,
    h: 729,
    desc: "Valida los 5 criterios requeridos sobre el ultimo Echo Reply recibido:",
    bullets: [
      "Version == 4 y Protocolo IP == 1 (ICMP).",
      "IP Origen == Destino consultado (bytes 12..15): 192.168.1.254.",
      "ICMP Type == 0 y Code == 0 (Echo Reply).",
      "Identifier y Sequence == enviados (bytes 24..27): ID=15608, Seq=4.",
      "Checksum ICMP valido (verificacion RFC 1071 == 0x0000)."
    ]
  },
  {
    id: "17",
    file: "17_ping_icmp_paquetes.png",
    title: "17. Ping ICMP · Paquetes IPv4 / ICMP en hex",
    mod: "Ping ICMP",
    cats: ["base", "icmp"],
    status: "ok",
    badge: "Funciona",
    result: "Volcado hexadecimal y ASCII de Echo Request y Echo Reply",
    inputs: "Mismo Ping hacia 192.168.1.254 | Pestana: Paquetes IPv4 / ICMP (Hex)",
    img: "assets/capturas/17-ping-icmp-paquetes.png",
    w: 1056,
    h: 729,
    desc: "Presenta el ultimo paquete enviado ICMP Echo Request (Seq=4, ID=0x3cf8, TTL=64, 60 bytes en total con payload ASCII) y debajo la respuesta Echo Reply recibida desde 192.168.1.254, donde se distingue el tipo 08 00 en peticion frente a 00 00 en respuesta."
  },
  {
    id: "18",
    file: "18_tracert_icmp.png",
    title: "18. Tracert ICMP · Ruta salto a salto hasta 8.8.8.8",
    mod: "Tracert (ICMP TTL)",
    cats: ["base", "icmp"],
    status: "ok",
    badge: "Funciona",
    result: "Destino alcanzado en 7 saltos con routers intermedios",
    inputs: "Host / IP = 8.8.8.8 | Max. saltos = 10 | Sondas/salto = 1 | Timeout = 600 ms | DNS inverso = OFF",
    img: "assets/capturas/18-tracert-icmp.png",
    w: 1056,
    h: 729,
    desc: "Muestra el trazado completo hacia 8.8.8.8 con Estado = Destino alcanzado, Saltos Descubiertos = 7 y Salto Actual = TTL = 7. La tabla registra saltos intermedios con respuestas Type 11 (TTL expirado en transito): 192.168.1.254 (2.0 ms), 200.38.193.226 (10.0 ms), salto 3 con Tiempo de espera agotado (*), 72.14.242.160 (14.0 ms), 142.251.250.35 (16.0 ms) y 142.250.210.159 (7.0 ms)."
  },
  {
    id: "19",
    file: "19_scanner_puertos_tcp_udp.png",
    title: "19. Scanner de Puertos · Escaneo mixto TCP y UDP",
    mod: "Scanner de Puertos",
    cats: ["base", "ports"],
    status: "ok",
    badge: "Funciona",
    result: "Deteccion simultanea de TCP abierto con banner, UDP Abierto|Filtrado y cerrados",
    inputs: "Host = 127.0.0.1 | Personalizado = 51206,60528,51207 | Protocolo = AMBOS | Timeout = 2500 ms | Leer Banner = ON",
    img: "assets/capturas/19-scanner-puertos-tcp-udp.png",
    w: 1056,
    h: 729,
    desc: "Escaneo concurrente TCP y UDP sobre 3 puertos (6 sondas). Progreso = 6 / 6, Abiertos / Probables = 1 (+1 UDP?) y Cerrados / Filtrados = 4 / 0. Identifica 51206/TCP como Abierto (1.4 ms) capturando su banner de respuesta, 60528/UDP como Abierto|Filtrado (2508.0 ms) y los 4 restantes como Cerrado."
  },
  {
    id: "20",
    file: "20_scanner_puertos_locales.png",
    title: "20. Scanner de Puertos · Puertos locales (netstat)",
    mod: "Scanner de Puertos",
    cats: ["base", "ports"],
    status: "ok",
    badge: "Funciona",
    result: "Lectura nativa de 47 sockets TCP LISTEN y UDP en Windows",
    inputs: "Boton 'Puertos Locales' | Pestana: Puertos Locales (netstat)",
    img: "assets/capturas/20-scanner-puertos-locales.png",
    w: 1056,
    h: 729,
    desc: "Consulta la tabla de sockets activos del sistema operativo mediante la API de Windows y muestra 47 entradas locales con protocolo, IP, puerto, estado y servicio conocido, incluyendo TCP 135 (MSRPC), UDP 137/138 y TCP 139 (NetBIOS), TCP 445 (SMB), UDP 1900 (SSDP), UDP 2177 (QWAVE) y TCP 5040."
  },
  {
    id: "21",
    file: "21_scanner_puertos_paquetes.png",
    title: "21. Scanner de Puertos · Paquete TCP SYN de 40 B",
    mod: "Scanner de Puertos",
    cats: ["base", "ports"],
    status: "ok",
    badge: "Funciona",
    result: "Inspeccion byte a byte de cabecera IPv4 + TCP SYN",
    inputs: "Puerto a inspeccionar = 51206 | Pestana: Paquetes TCP SYN / UDP",
    img: "assets/capturas/21-scanner-puertos-paquetes.png",
    w: 1056,
    h: 729,
    desc: "Resume las reglas de clasificacion del escaneo TCP Connect (Abierto: SYN -> SYN-ACK -> ACK; Cerrado: SYN -> RST-ACK; Filtrado: Timeout) y construye un paquete IPv4 + TCP SYN de 40 bytes (20 B IPv4 + 20 B TCP) hacia 127.0.0.1:51206 con volcado hexadecimal y desglose de campos."
  },
  {
    id: "22",
    file: "22_calculadora_ip_punto_a_punto_31.png",
    title: "22. Caso limite · Prefijo /31 Punto a punto (RFC 3021)",
    mod: "Calculadora IP",
    cats: ["rare", "ip-llc"],
    status: "ok",
    badge: "Caso limite · Funciona",
    result: "Calculo CIDR /31 valido sin direccion de broadcast",
    inputs: "Dir IP = 192.167.1.0 | Modo = Prefijo (/) | Valor = 31 | Regla clasica = OFF | Base / = auto",
    img: "assets/capturas/22-calculadora-ip-punto-a-punto-31.png",
    w: 1056,
    h: 729,
    desc: "Con la regla clasica 2^n - 2 desactivada, un prefijo /31 es procesado bajo RFC 3021 para enlaces punto a punto. Calcula Subnetting (/24 -> /31, +7 bits) con mascara 255.255.255.254 (/31), generando 128 subredes de 2 hosts utiles sin direccion de broadcast. La subred #1 (192.167.1.0/31) muestra 'Bcast: - (Punto a punto)' y sus dos direcciones utilizables .0 y .1.",
    marks: [
      { tone: "green", box: [736, 314, 294, 70], label: "Mascara /31", pillPos: "above" },
      { tone: "green", box: [40, 474, 484, 34], label: "Sin broadcast (RFC 3021)", pillPos: "below" },
      { tone: "green", box: [570, 472, 444, 68], label: "2 hosts utiles (.0 y .1)", pillPos: "below" }
    ]
  },
  {
    id: "23",
    file: "23_analizador_llc_ethernet_ii.png",
    title: "23. Caso limite · Trama Ethernet II en Analizador LLC",
    mod: "Analizador LLC",
    cats: ["rare", "ip-llc"],
    status: "warn",
    badge: "Caso limite · Detecta",
    result: "Identifica EtherType 0x0800 (IPv4) y evita decodificacion LLC erronea",
    inputs: "Trama hex = ff ff ff ff ff ff 00 11 22 33 44 55 08 00 45 00 00 20",
    img: "assets/capturas/23-analizador-llc-ethernet-ii.png",
    w: 1056,
    h: 729,
    desc: "Al ingresar una trama Ethernet II cuyos bytes 12..13 son 0x0800 (2048 > 1500, EtherType IPv4 en vez de Longitud), el analizador no interpreta los bytes IP 0x45 y 0x00 como DSAP/SSAP. Destaca en ambar 0x0800 (IPv4), marca DSAP/SSAP como 'No aplica (Ethernet II)', clasifica Control como 'Ethernet II (No LLC)' y explica en el reporte que no lleva encabezado LLC.",
    marks: [
      { tone: "amber", box: [714, 273, 316, 145], label: "EtherType > 1500 (No LLC)" }
    ]
  },
  {
    id: "24",
    file: "24_scanner_arp_fuera_subred.png",
    title: "24. Caso limite · Scanner ARP fuera de subred local",
    mod: "Scanner ARP",
    cats: ["rare", "arp"],
    status: "warn",
    badge: "Caso limite · Aviso",
    result: "Advertencia preventiva de Capa 2 y 0 equipos activos",
    inputs: "Modo = CIDR | Valor = 8.8.8.8/30 | Interfaz local = 192.168.1.0/24",
    img: "assets/capturas/24-scanner-arp-fuera-subred.png",
    w: 1056,
    h: 729,
    desc: "Intenta un barrido ARP hacia un bloque CIDR externo (8.8.8.8/30, normalizado a 8.8.8.9 y 8.8.8.10). Despliega en naranja el aviso preventivo: 'Todas las IPs (2) estan fuera de tu subred (192.168.1.0/24); ARP no cruza routers.' Al completar las 2 sondas (Progreso = 2 / 2, Completado), confirma Equipos Activos = 0.",
    marks: [
      { tone: "amber", box: [32, 220, 444, 26], label: "Aviso: ARP no cruza routers", pillPos: "right" },
      { tone: "amber", box: [338, 261, 342, 70], label: "0 equipos encontrados", pillPos: "below" }
    ]
  },
  {
    id: "25",
    file: "25_calculadora_ip_error_multicast.png",
    title: "25. Caso limite · Bloqueo de IP Multicast Clase D",
    mod: "Calculadora IP",
    cats: ["rare", "ip-llc"],
    status: "err",
    badge: "Caso limite · Bloqueado",
    result: "Rechazo controlado de mascara sobre direccion Multicast",
    inputs: "Dir IP = 224.0.0.1 | Modo = Prefijo (/) | Valor = 28 | Regla clasica = ON",
    img: "assets/capturas/25-calculadora-ip-error-multicast.png",
    w: 1056,
    h: 729,
    desc: "Al escribir 224.0.0.1, la cabecera muestra en ambar 'Clase D | Multicast | No subnettable' junto con su binario (11100000...). Al pulsar Calcular, la validacion detiene la operacion y abre el cuadro 'Error en calculo IP': 'La direccion 224.0.0.1 (Clase D, Multicast) no admite mascara de subred.'",
    marks: [
      { tone: "amber", box: [766, 142, 254, 34], label: "No subnettable" },
      { tone: "red", box: [324, 288, 408, 152], label: "Validacion bloquea calculo" }
    ]
  },
  {
    id: "26",
    file: "26_ping_icmp_timeout.png",
    title: "26. Caso limite · Ping ICMP con 100% de perdida",
    mod: "Ping ICMP",
    cats: ["rare", "icmp"],
    status: "err",
    badge: "Caso limite · Sin respuesta",
    result: "Tiempo de espera agotado en 2/2 sondas hacia IP no enrutable",
    inputs: "Host / IP = 192.0.2.1 (RFC 5737) | Paquetes = 2 | TTL = 64 | Timeout = 500 ms",
    img: "assets/capturas/26-ping-icmp-timeout.png",
    w: 1056,
    h: 729,
    desc: "Comprueba el manejo de un destino inalcanzable donde ninguna sonda recibe Echo Reply. La consola registra 'Tiempo de espera agotado' en Seq=1 y Seq=2, las estadisticas marcan 'enviados = 2, recibidos = 0, perdidos = 2 (100.0% perdidos)' y la tarjeta Enviados / Recibidos cambia a rojo mostrando '2 / 0 (100% perd.)'.",
    marks: [
      { tone: "red", box: [246, 229, 276, 70], label: "100% perdida" },
      { tone: "red", box: [42, 380, 444, 46], label: "Timeout en ambas sondas" }
    ]
  }
];

// =========================================================================
// 3. Registro completo de los 71 casos de prueba (8 modulos)
// =========================================================================

const CASE_SECTIONS = [
  {
    name: "1. Calculadora IP",
    count: 33,
    shots: "02, 03, 04, 22 y 25",
    coverage: "Subnetting clasico, privadas /16 y /12, prefijos forzados, supernetting, /31, /32 y bloqueos de error",
    cases: [
      ["IP-01", "Subnetting por hosts (Clase B publica)", "190.0.0.0 | Hosts = 100 | Clasica ON | Base auto", "/16 -> /25 (255.255.255.128), 510 subredes de 126 hosts (#1: 190.0.0.128/25 .. #510: 190.0.255.0/25)"],
      ["IP-02", "Subnetting por subredes (Clase B publica)", "190.0.0.0 | Subredes = 500 | Clasica ON | Base auto", "/16 -> /25, 510 subredes (>= 500) de 126 hosts"],
      ["IP-03", "Subnetting estandar (Clase C publica)", "192.167.1.0 | Subredes = 4 | Clasica ON | Base auto", "/24 -> /27 (255.255.255.224), 6 subredes de 30 hosts (#1: 192.167.1.32/27)"],
      ["IP-04", "Subnetting por prefijo (Clase A privada)", "10.0.0.0 | Prefijo = 16 | Clasica ON | Base auto", "/8 -> /16 (255.255.0.0), 254 subredes de 65,534 hosts (#1: 10.1.0.0/16 .. #254: 10.254.0.0/16)"],
      ["IP-05", "Red unica sin division", "192.167.1.0 | Subredes = 1 | Clasica ON | Base auto", "Red unica /24 (255.255.255.0), 1 red completa con 254 hosts utilizables"],
      ["IP-06", "Privada 192.168 con Regla clasica ON", "192.168.1.10 | Hosts = 100 | Clasica ON | Base auto", "Bloque privado /16 (192.168.0.0/16 -> /25), 510 subredes de 126 hosts"],
      ["IP-07", "Privada 192.168 con Regla clasica OFF (CIDR)", "192.168.1.10 | Hosts = 100 | Clasica OFF | Base auto", "Base /24 (192.168.1.0/24 -> /25), 2 subredes exactas (.0/25 y .128/25) de 126 hosts"],
      ["IP-08", "Privada 172.16-31 con Regla clasica ON", "172.17.0.0 | Prefijo = 16 | Clasica ON | Base auto", "Base privada RFC 1918 /12 (172.16.0.0/12 -> /16), 14 subredes (172.17.0.0/16 .. 172.30.0.0/16)"],
      ["IP-09", "Privada 172.17 con Regla clasica OFF", "172.17.0.0 | Prefijo = 20 | Clasica OFF | Base auto", "Base Clase B /16 -> /20 (255.255.240.0), 16 subredes de 4,094 hosts"],
      ["IP-10", "Clase A publica con base forzada /16", "62.2.0.0 | Prefijo = 24 | Clasica ON | Base / = 16", "Base /16 -> /24 (255.255.255.0), 254 subredes de 254 hosts (62.2.1.0/24 .. 62.2.254.0/24)"],
      ["IP-11", "Clase A privada con base forzada /21", "10.50.0.0 | Subredes = 6 | Clasica OFF | Base / = 21", "Base /21 -> /24, 8 subredes de 254 hosts (10.50.0.0/24 .. 10.50.7.0/24)"],
      ["IP-12", "Clase B privada con base forzada /19", "172.20.0.0 | Subredes = 4 | Clasica OFF | Base / = 19", "Base /19 -> /21 (255.255.248.0), 4 subredes de 2,046 hosts"],
      ["IP-13", "VLSM sobre bloque ya subnetado (/25)", "192.168.1.128 | Hosts = 6 | Clasica ON | Base / = 25", "Base /25 -> /29 (255.255.255.248), 14 subredes de 6 hosts (192.168.1.136/29 .. .240/29)"],
      ["IP-14", "Base /12 forzada en Clase C publica", "200.10.20.0 | Subredes = 10 | Clasica ON | Base / = 12", "Enmascara a 200.0.0.0/12 -> /16, 14 subredes de 65,534 hosts"],
      ["IP-15", "IP de host arbitraria enmascarada a red base", "190.99.200.77 | Prefijo = 24 | Clasica ON | Base auto", "Extrae 190.99.0.0/16 -> /24, 254 subredes de 254 hosts"],
      ["IP-15b", "Base /8 forzada en 192.168 (Captura 03)", "192.168.5.0 | Subredes = 10 | Clasica ON | Base / = 8", "Clase C - Privada (/8), /8 -> /12 (255.240.0.0), 14 subredes de 1,048,574 hosts"],
      ["IP-15c", "Subnetting pequeno desde /28 con 2 hosts", "10.1.2.3 | Hosts = 2 | Clasica ON | Base / = 28", "10.1.2.0/28 -> /30 (255.255.255.252), 2 subredes (.4/30 y .8/30) de 2 hosts"],
      ["IP-15d", "Base /30 dividida a direcciones /32", "192.167.1.0 | Prefijo = 32 | Clasica OFF | Base / = 30", "/30 -> /32 (255.255.255.255), 4 direcciones de host unico (.0/32 .. .3/32)"],
      ["IP-16", "Supernetting en Clase C publica (Captura 04)", "192.167.1.0 | Prefijo = 20 | Base auto", "/24 -> /20 (255.255.240.0), agrupa 16 redes /24 en 192.167.0.0/20 (4,094 hosts)"],
      ["IP-17", "Supernetting sobre bloque privado 192.168", "192.168.1.0 | Prefijo = 14 | Clasica ON | Base auto", "/16 -> /14 (255.252.0.0), agrupa 4 bloques /16 en 192.168.0.0/14 (262,142 hosts)"],
      ["IP-18", "Supernetting extremo en Clase A", "10.1.2.3 | Prefijo = 6 | Base auto", "/8 -> /6 (252.0.0.0), agrupa 4 bloques /8 en 8.0.0.0/6 (67,108,862 hosts)"],
      ["IP-19", "Direccion Loopback 127.0.0.1 subdividida", "127.0.0.1 | Prefijo = 16 | Clasica ON | Base auto", "Clasificada como Loopback (/8 -> /16), 254 subredes (127.1.0.0/16 .. 127.254.0.0/16)"],
      ["IP-20", "Enlace Punto a Punto RFC 3021 /31 (Captura 22)", "192.167.1.0 | Prefijo = 31 | Clasica OFF | Base auto", "128 subredes /31 de 2 hosts utiles sin broadcast (Bcast: - (Punto a punto))"],
      ["IP-21", "Host unico /32 en CIDR", "192.167.1.0 | Prefijo = 32 | Clasica OFF | Base auto", "256 entradas /32 de 1 host por red (192.167.1.0/32 .. 192.167.1.255/32)"],
      ["IP-22", "Calculo O(1) masivo sin congelamiento", "10.0.0.0 | Base / = 1 | Prefijo = 2 | Clasica OFF", "Respuesta instantanea: 2 subredes /2 de 1,073,741,822 hosts con paginacion bajo demanda"],
      ["IP-22b", "Clasificacion APIPA y CGNAT", "169.254.10.20 y 100.64.0.1", "Clasificadas por primer octeto como Clase B y Clase A (Scanner ARP emite aviso APIPA)"],
      ["IP-23", "Red reservada 0.0.0.0 (Rechazada)", "0.0.0.0 | Prefijo = 16", "Bloqueado: Reservada (0.0.0.0/8) no admite mascara de subred"],
      ["IP-24", "Multicast Clase D (Captura 25, Rechazada)", "224.0.0.1 | Prefijo = 28", "Bloqueado: Clase D, Multicast no admite mascara de subred"],
      ["IP-25", "Experimental Clase E (Rechazada)", "245.10.10.1 | Prefijo = 28", "Bloqueado: Clase E, Reservada / Experimental no admite mascara de subred"],
      ["IP-26", "Bits insuficientes bajo regla 2^n - 2 (Rechazada)", "192.168.1.0 | Hosts = 100 | Base /24 | Clasica ON", "Bloqueado: con 1 bit de subred 2^1 - 2 = 0; sugiere Supernetting o modo CIDR"],
      ["IP-27", "Prefijo /31 con regla clasica activa (Rechazada)", "190.0.0.0 | Prefijo = 31 | Clasica ON", "Bloqueado: en modo clasico el prefijo maximo es /30; indica desactivar regla clasica"],
      ["IP-28", "Prefijo mayor a 32 bits (Rechazada)", "172.16.0.0 | Prefijo = 100", "Bloqueado: una direccion IPv4 solo tiene 32 bits"],
      ["IP-29", "Prefijo base fuera de rango (Rechazada)", "192.167.1.0 | Base / = 31 | Prefijo = 32", "Bloqueado: Prefijo base invalido (/31), debe estar entre /1 y /30"]
    ]
  },
  {
    name: "2. Analizador LLC (IEEE 802.2 / 802.3)",
    count: 9,
    shots: "05, 06, 07 y 23",
    coverage: "Tramas I, S (RR/SREJ), U (SABME/UA/FRMR), Ethernet II (> 1500), lotes y tramas truncadas",
    cases: [
      ["LLC-01", "Trama de Informacion I (Captura 05)", "Trama 15 (longitud 0x0086 = 134 bytes)", "Informacion (I), DSAP 0xF0 IBM NetBIOS (Individual), SSAP 0xF0 (Comando), N(S)=2, N(R)=2, P/F=0"],
      ["LLC-02", "Supervision S Comando y Respuesta (Captura 06)", "Trama 4 (RR Comando) y Trama 8 (RR Final)", "Decodifica RR/Comando (0xF0) y RR/Respuesta Final (0xF1) con N(R)=1 y Final (1)"],
      ["LLC-03", "Tramas No Numeradas U (Captura 07)", "Trama 2 (SABME) y Trama 3 (UA)", "Identifica mnemonicos SABME con Poll (1) y UA con Final (1)"],
      ["LLC-04", "Trama Ethernet II (Captura 23)", "ff ff ff ff ff ff 00 11 22 33 44 55 08 00 45 00 00 20", "Marca is_llc=False, Ethernet II (No LLC), identifica IPv4 (0x0800 > 1500)"],
      ["LLC-05", "SAP de Grupo y Supervision SREJ", "... 00 04 ff f0 0d 0b", "DSAP 0xFF Grupo (1), SSAP 0xF0 Comando (0), SREJ (Selective Reject), N(R)=5, Poll (1)"],
      ["LLC-06", "Separador ':' + SAP desconocido + FRMR", "00:11:22:33:44:55 ... 00 03 7a 7b 97", "Acepta ':', reporta Desconocido (0x7A), FRMR (Frame Reject) y Final (1)"],
      ["LLC-07", "Carga por lote de multiples tramas", "Bloque con encabezados Trama 1 (SABME) y Trama 2 (UA)", "Extrae y analiza las 2 tramas en secuencia conservando sus etiquetas"],
      ["LLC-08", "Trama truncada menor a 14 bytes (Rechazada)", "00 11 22 33 (4 bytes)", "Bloqueado: requiere al menos 14 bytes de encabezado MAC"],
      ["LLC-09", "Trama I sin byte 17 de control (Rechazada)", "17 bytes con byte 16 par (tipo I requiere 2 B)", "Bloqueado: Trama de Informacion incompleta, falta byte 17 de Control"]
    ]
  },
  {
    name: "3. Protocolo ARP",
    count: 5,
    shots: "08 y 09",
    coverage: "Trama de 60 B, 5 filtros de recepcion, fallo individual por filtro, trama corta y resolucion local",
    cases: [
      ["ARP-01", "Solicitud ARP de 60 bytes (Captura 08)", "Solicitud de 192.168.1.68 hacia 192.168.1.254", "Trama exacta de 60 B: dst ff:ff:ff:ff:ff:ff, EtherType 0x0806, op 0x0001 y 18 B de relleno 0x00"],
      ["ARP-02", "Aprobacion de los 5 filtros (Captura 09)", "Respuesta ARP desde 192.168.1.254 (50:14:C1:DC:61:90)", "5/5 PASA: F1 MAC destino, F2 EtherType 0806, F3 Op 0002, F4 SPA y F5 TPA"],
      ["ARP-03", "Inyeccion de fallo individual por filtro", "Alteracion separada de MAC, EtherType, Op, SPA y TPA", "Cada prueba falla exclusivamente en el filtro modificado (F1..F5)"],
      ["ARP-04", "Trama ARP menor a 42 bytes (Rechazada)", "Buffer de 20 bytes", "Rechazada en validacion por longitud minima ARP (>= 42 bytes)"],
      ["ARP-05", "Resolucion ARP contra interfaz local", "resolve_arp hacia 192.168.1.68", "Resuelve MAC A4:02:B9:8D:FF:1D con 5/5 filtros aprobados"]
    ]
  },
  {
    name: "4. Scanner ARP",
    count: 6,
    shots: "10 y 24",
    coverage: "Segmento /24, cruce de octeto, acotacion /16, CIDR /31 y /32, avisos APIPA/externa y rango invertido",
    cases: [
      ["ARPS-01", "Objetivos en segmento /24 (Captura 10)", "192.168.1.68, hosts 1 a 254", "Genera 254 direcciones objetivo (192.168.1.1 .. 192.168.1.254)"],
      ["ARPS-02", "Rango cruzando octeto", "192.168.1.250 a 192.168.2.5", "Genera 12 IPs continuas sin truncar"],
      ["ARPS-03", "Acotacion segura de mascara /16", "172.16.5.20 / 255.255.0.0", "Acota automaticamente a 172.16.5.0/24 (254 hosts, bandera acotado=True)"],
      ["ARPS-04", "Bloques CIDR /31 y /32", "10.0.0.0/31 y 10.0.0.5/32", "/31 -> [10.0.0.0, 10.0.0.1] y /32 -> [10.0.0.5]"],
      ["ARPS-05", "Avisos APIPA y fuera de subred (Captura 24)", "Interfaz 169.254.1.5 o CIDR 8.8.8.8/30 desde /24", "Muestra advertencias preventivas y finaliza con 0 equipos en subred externa"],
      ["ARPS-06", "Rango IP invertido (Rechazado)", "192.168.1.50 a 192.168.1.10", "Bloqueado: La IP inicial no puede ser mayor que la IP final"]
    ]
  },
  {
    name: "5. Ping ICMP",
    count: 6,
    shots: "15, 16, 17 y 26",
    coverage: "Sondas reales y timeout, checksum RFC 1071 impar, 5 filtros ICMP, SO por TTL, clamping y host vacio",
    cases: [
      ["PING-01", "Ping a puerta de enlace, loopback y timeout (Capturas 15 y 26)", "127.0.0.1 (3), 192.168.1.254 (4) y 192.0.2.1 (2)", "0% perdida en destinos activos; 2/0 (100% perd.) en IP no enrutable 192.0.2.1"],
      ["PING-02", "Checksum RFC 1071 con payload impar", "Payload de 13 bytes (paquete ICMP de 21 B)", "Completa octeto impar con cero virtual y verifica checksum == 0x0000"],
      ["PING-03", "5 filtros ICMP y alteraciones (Capturas 16 y 17)", "Respuesta valida vs IP, Type 11, Seq 99 o checksum alterado", "5/5 PASA en respuesta valida; cada alteracion falla exactamente su filtro"],
      ["PING-04", "Estimacion de SO por TTL", "TTL 54, 121 y 249", "54 -> Linux/macOS/Android (~64), 121 -> Windows (~128), 249 -> Router/Cisco (~255)"],
      ["PING-05", "Limite automatico de tamano de payload", "Solicitados 1 B y 9999 B", "Ajusta automaticamente al rango seguro de 8 B minimo y 1400 B maximo"],
      ["PING-06", "Host vacio (Rechazado)", "Cadena vacia o espacios", "Bloqueado: Ingresa una direccion IPv4 o nombre de host"]
    ]
  },
  {
    name: "6. Tracert (ICMP TTL)",
    count: 3,
    shots: "18",
    coverage: "Saltos reales con TTL incremental, paquetes Type 11 / Type 3 de 36 B y cancelacion limpia",
    cases: [
      ["TRAC-01", "Trazado multi-salto (Captura 18)", "127.0.0.1 (1 salto) y 8.8.8.8 (max 10 saltos)", "Alcanza 8.8.8.8 en 7 saltos registrando routers Type 11 y salto 3 con timeout (*)"],
      ["TRAC-02", "Paquetes ICMP Type 11 y Type 3", "Encapsulado sobre IPv4 + 8 bytes originales", "Construye paquetes de 36 bytes (8 B cabecera + 28 B originales) con checksum 0x0000"],
      ["TRAC-03", "Cancelacion inmediata", "stop_event activado antes de iniciar", "Retorna en 0 saltos sin bloquear interfaz ni dejar hilos activos"]
    ]
  },
  {
    name: "7. Chat UDP / TCP",
    count: 5,
    shots: "11, 12, 13 y 14",
    coverage: "Broadcast LAN, chat UDP UTF-8, servidor TCP multicliente, cliente en ventana hija y validaciones",
    cases: [
      ["CHAT-01", "Calculo dinamico de Broadcast LAN", "192.168.1.68 /24 y 172.16.5.20 /20", "Calcula 192.168.1.255 y 172.16.15.255 segun mascara"],
      ["CHAT-02", "Chat UDP UTF-8 e inspeccion IPv4+UDP (Capturas 11 y 12)", "Puertos 56011 <-> 56012 con acentos UTF-8", "Entrega integra y tabla de 12 campos IPv4+UDP (Total IP 86 B, UDP 66 B)"],
      ["CHAT-03", "TCP Servidor multicliente y Ventana hija (Capturas 13 y 14)", "Servidor 0.0.0.0:51204 y cliente 127.0.0.1:51205", "Retransmite mensajes entre clientes y sincroniza ventanas en tiempo real"],
      ["CHAT-04", "Envio TCP Servidor sin clientes (Rechazado)", "send_message con 0 clientes conectados", "Bloqueado: No hay ningun cliente TCP conectado todavia"],
      ["CHAT-05", "Puerto destino UDP fuera de rango (Rechazado)", "Puerto 70000", "Bloqueado: El puerto destino debe estar entre 1 y 65535"]
    ]
  },
  {
    name: "8. Scanner de Puertos",
    count: 4,
    shots: "19, 20 y 21",
    coverage: "Parser mixto, escaneo AMBOS (TCP+UDP) con banner, tabla netstat nativa y rangos invalidos",
    cases: [
      ["PORT-01", "Normalizacion de lista mixta de puertos", "443, 80, 20-22, 80, 8080", "Ordena y deduplica a [20, 21, 22, 80, 443, 8080]"],
      ["PORT-02", "Escaneo AMBOS TCP+UDP y TCP SYN (Capturas 19 y 21)", "127.0.0.1 | 51206, 60528, 51207 | Leer Banner ON", "Detecta 51206/TCP Abierto con banner, 60528/UDP Abierto|Filtrado, cerrados y paquete TCP SYN de 40 B"],
      ["PORT-03", "Puertos abiertos locales Windows (Captura 20)", "GetTcpTable y GetUdpTable", "Lista 47 sockets TCP LISTEN y UDP reales del sistema (135, 137-139, 445, 1900, 2177, 5040)"],
      ["PORT-04", "Rangos o puertos invalidos (Rechazados)", "100-50 y 70000", "Bloqueados: rango invertido y puerto fuera del rango 1..65535"]
    ]
  }
];

// =========================================================================
// Dibujo SVG de guias y marcas sobre capturas
// =========================================================================

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function toneClass(prefix, tone) {
  if (tone === "amber") return `${prefix} ${prefix}-amber`;
  if (tone === "green") return `${prefix} ${prefix}-green`;
  if (tone === "red") return `${prefix} ${prefix}-red`;
  return prefix;
}

function renderGuideSvg(svg, view, focusedNum = null) {
  svg.replaceChildren();
  svg.setAttribute("viewBox", `0 0 ${view.w} ${view.h}`);
  svg.classList.toggle("has-focus", focusedNum !== null);

  for (const c of view.callouts) {
    const g = svgEl("g", {
      class: focusedNum === c.num ? "annot-group is-focused" : "annot-group",
      "data-callout": c.num
    });

    const [bx, by, bw, bh] = c.box;
    g.appendChild(
      svgEl("rect", {
        x: bx,
        y: by,
        width: bw,
        height: bh,
        rx: 10,
        class: toneClass("annot-box", c.tone)
      })
    );

    if (c.line && c.line.length >= 2) {
      const pts = c.line.map(([x, y]) => `${x},${y}`).join(" ");
      g.appendChild(svgEl("polyline", { points: pts, class: "annot-line-halo" }));
      g.appendChild(svgEl("polyline", { points: pts, class: toneClass("annot-line", c.tone) }));
      const [sx, sy] = c.line[0];
      g.appendChild(
        svgEl("circle", {
          cx: sx,
          cy: sy,
          r: 6,
          class: toneClass("annot-dot", c.tone)
        })
      );
    }

    const [px, py] = c.pin;
    g.appendChild(
      svgEl("circle", {
        cx: px,
        cy: py,
        r: 18,
        class: toneClass("annot-pin-bg", c.tone)
      })
    );
    const txt = svgEl("text", { x: px, y: py + 0.5, class: "annot-pin-txt" });
    txt.textContent = String(c.num);
    g.appendChild(txt);

    svg.appendChild(g);
  }
}

function renderRareMarksSvg(svg, marks, w, h) {
  svg.replaceChildren();
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  if (!marks || !marks.length) return;

  for (const m of marks) {
    const g = svgEl("g", { class: "annot-group" });
    const [bx, by, bw, bh] = m.box;
    g.appendChild(
      svgEl("rect", {
        x: bx,
        y: by,
        width: bw,
        height: bh,
        rx: 8,
        class: toneClass("annot-box", m.tone)
      })
    );

    if (m.label) {
      const pillW = Math.max(120, m.label.length * 8.6 + 22);
      const pillH = 26;
      let lx = Math.min(w - pillW - 10, Math.max(10, bx + 4));
      let ly = by > 36 ? by - pillH - 6 : by + bh + 6;
      if (m.pillPos === "below") {
        ly = Math.min(h - pillH - 10, by + bh + 6);
      } else if (m.pillPos === "right") {
        lx = Math.min(w - pillW - 10, bx + bw + 10);
        ly = Math.max(10, by + (bh - pillH) / 2);
      }
      g.appendChild(
        svgEl("rect", {
          x: lx,
          y: ly,
          width: pillW,
          height: pillH,
          rx: 13,
          class: "annot-label-pill"
        })
      );
      const t = svgEl("text", {
        x: lx + 11,
        y: ly + 17.5,
        class: "annot-label-txt"
      });
      t.textContent = m.label;
      g.appendChild(t);
    }
    svg.appendChild(g);
  }
}

// =========================================================================
// Dialogos nativos (QR y ampliacion de captura)
// =========================================================================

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

  async function bindCopy(btnId, statusId) {
    const btn = document.getElementById(btnId);
    const st = document.getElementById(statusId);
    if (!btn || !st) return;
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(PAGE_URL);
        st.textContent = "Enlace copiado.";
      } catch {
        st.textContent = PAGE_URL;
      }
    });
  }

  bindCopy("copy-url-btn", "copy-url-status");
  bindCopy("copy-url-inline-btn", "copy-inline-status");

  const printBtn = document.getElementById("print-btn");
  if (printBtn) {
    printBtn.addEventListener("click", () => window.print());
  }
}

function openShotModal({ title, img, w, h, desc, guideView = null, rareMarks = null, showOverlay = true }) {
  const dlg = document.getElementById("img-dialog");
  const titleEl = document.getElementById("img-dialog-title");
  const picEl = document.getElementById("img-dialog-pic");
  const svgElNode = document.getElementById("img-dialog-svg");
  const descEl = document.getElementById("img-dialog-desc");
  if (!dlg || !titleEl || !picEl || !svgElNode || !descEl) return;

  titleEl.textContent = title;
  picEl.src = img;
  picEl.alt = title;
  picEl.width = w;
  picEl.height = h;
  descEl.textContent = desc;

  svgElNode.replaceChildren();
  if (showOverlay && guideView) {
    renderGuideSvg(svgElNode, guideView, null);
  } else if (showOverlay && rareMarks && rareMarks.length) {
    renderRareMarksSvg(svgElNode, rareMarks, w, h);
  }

  dlg.showModal();
}

// =========================================================================
// Inicializacion Seccion 1: Guia visual
// =========================================================================

function initVisualGuide() {
  const pillsBox = document.getElementById("guide-pills");
  const stage = document.getElementById("guide-stage");
  const frame = document.getElementById("guide-frame");
  const img = document.getElementById("guide-img");
  const svg = document.getElementById("guide-svg");
  const meta = document.getElementById("guide-meta");
  const title = document.getElementById("guide-title");
  const sub = document.getElementById("guide-sub");
  const list = document.getElementById("guide-list");
  const toggleBtn = document.getElementById("toggle-guides-btn");
  const zoomBtn = document.getElementById("guide-zoom-btn");

  if (!pillsBox || !stage || !frame || !img || !svg || !list) return;

  let currentView = GUIDE_VIEWS[0];
  let guidesVisible = true;
  let focusedNum = null;

  function renderView(view) {
    currentView = view;
    focusedNum = null;

    img.src = view.img;
    img.alt = `${view.title}: ${view.sub}`;
    img.width = view.w;
    img.height = view.h;
    meta.textContent = view.meta;
    title.textContent = view.title;
    sub.textContent = view.sub;

    renderGuideSvg(svg, view, null);

    list.replaceChildren();
    for (const c of view.callouts) {
      const li = document.createElement("li");
      li.className = "callout-item";
      li.tabIndex = 0;

      const badge = document.createElement("span");
      badge.className =
        c.tone === "amber"
          ? "callout-num callout-num-amber"
          : c.tone === "green"
          ? "callout-num callout-num-green"
          : c.tone === "red"
          ? "callout-num callout-num-red"
          : "callout-num";
      badge.textContent = String(c.num);

      const textWrap = document.createElement("div");
      textWrap.className = "callout-text";
      const strong = document.createElement("strong");
      strong.textContent = c.title;
      const span = document.createElement("span");
      span.textContent = c.detail;
      textWrap.append(strong, span);

      li.append(badge, textWrap);

      const highlight = (num) => {
        focusedNum = num;
        renderGuideSvg(svg, currentView, focusedNum);
        list.querySelectorAll(".callout-item").forEach((el, idx) => {
          el.classList.toggle("is-active", currentView.callouts[idx].num === focusedNum);
        });
      };

      li.addEventListener("mouseenter", () => highlight(c.num));
      li.addEventListener("mouseleave", () => highlight(null));
      li.addEventListener("focus", () => highlight(c.num));
      li.addEventListener("blur", () => highlight(null));
      li.addEventListener("click", () => {
        highlight(focusedNum === c.num ? null : c.num);
      });

      list.appendChild(li);
    }

    pillsBox.querySelectorAll(".pill-btn").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.guideId === view.id ? "true" : "false");
    });
  }

  for (const v of GUIDE_VIEWS) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pill-btn";
    btn.dataset.guideId = v.id;
    btn.textContent = v.label;
    btn.setAttribute("aria-pressed", v.id === currentView.id ? "true" : "false");
    btn.addEventListener("click", () => renderView(v));
    pillsBox.appendChild(btn);
  }

  toggleBtn.addEventListener("click", () => {
    guidesVisible = !guidesVisible;
    frame.classList.toggle("guides-hidden", !guidesVisible);
    toggleBtn.setAttribute("aria-pressed", guidesVisible ? "true" : "false");
    toggleBtn.textContent = guidesVisible ? "Ocultar guias" : "Mostrar guias";
  });

  zoomBtn.addEventListener("click", () => {
    openShotModal({
      title: currentView.title,
      img: currentView.img,
      w: currentView.w,
      h: currentView.h,
      desc: currentView.sub,
      guideView: currentView,
      showOverlay: guidesVisible
    });
  });

  frame.style.cursor = "zoom-in";
  frame.addEventListener("click", () => zoomBtn.click());

  renderView(GUIDE_VIEWS[0]);
}

// =========================================================================
// Inicializacion Seccion 2: Catalogo de 26 capturas
// =========================================================================

function initCatalog() {
  const listEl = document.getElementById("catalog-list");
  const filterBtns = Array.from(document.querySelectorAll("#catalog-filters .pill-btn"));
  const toggleMarksBtn = document.getElementById("toggle-rare-marks-btn");
  if (!listEl) return;

  let activeFilter = "all";
  let showRareMarks = true;

  function render() {
    listEl.replaceChildren();
    const visible =
      activeFilter === "all"
        ? CAPTURES
        : CAPTURES.filter((c) => c.cats.includes(activeFilter));

    for (const item of visible) {
      const isRare = item.cats.includes("rare");
      const art = document.createElement("article");
      art.className = isRare ? "capture-row is-rare" : "capture-row";

      const mediaBtn = document.createElement("button");
      mediaBtn.type = "button";
      mediaBtn.className = "capture-media-btn";
      if (!showRareMarks) mediaBtn.classList.add("guides-hidden");
      mediaBtn.setAttribute("aria-label", `Ampliar ${item.title}`);

      const img = document.createElement("img");
      img.src = item.img;
      img.alt = `${item.title}: ${item.result}`;
      img.width = item.w;
      img.height = item.h;
      img.loading = "lazy";
      mediaBtn.appendChild(img);

      if (item.marks && item.marks.length) {
        const svg = svgEl("svg", { class: "annot-svg", "aria-hidden": "true" });
        renderRareMarksSvg(svg, item.marks, item.w, item.h);
        mediaBtn.appendChild(svg);
      }

      const hint = document.createElement("span");
      hint.className = "zoom-hint";
      hint.textContent = "Ampliar";
      mediaBtn.appendChild(hint);

      mediaBtn.addEventListener("click", () => {
        openShotModal({
          title: `${item.title} (${item.mod})`,
          img: item.img,
          w: item.w,
          h: item.h,
          desc: item.desc,
          rareMarks: item.marks || null,
          showOverlay: showRareMarks
        });
      });

      const body = document.createElement("div");
      body.className = "capture-body";

      const head = document.createElement("div");
      head.className = "capture-header";
      const h3 = document.createElement("h3");
      h3.className = "capture-title";
      h3.textContent = item.title;

      const badges = document.createElement("div");
      badges.className = "capture-badges";
      const tMod = document.createElement("span");
      tMod.className = "tag";
      tMod.textContent = item.mod;
      const tSt = document.createElement("span");
      tSt.className =
        item.status === "ok"
          ? "tag tag-ok"
          : item.status === "warn"
          ? "tag tag-warn"
          : "tag tag-err";
      tSt.textContent = item.badge;
      badges.append(tMod, tSt);
      head.append(h3, badges);

      const kv = document.createElement("div");
      kv.className = "capture-kv";

      const dRes = document.createElement("div");
      const sRes = document.createElement("strong");
      sRes.textContent = "Resultado: ";
      dRes.append(sRes, document.createTextNode(item.result));

      const dIn = document.createElement("div");
      const sIn = document.createElement("strong");
      sIn.textContent = "Entradas: ";
      dIn.append(sIn, document.createTextNode(item.inputs));

      kv.append(dRes, dIn);

      const p = document.createElement("p");
      p.className = "capture-desc";
      p.textContent = item.desc;

      body.append(head, kv, p);

      if (item.bullets && item.bullets.length) {
        const ul = document.createElement("ul");
        ul.className = "capture-notes";
        for (const b of item.bullets) {
          const li = document.createElement("li");
          li.textContent = b;
          ul.appendChild(li);
        }
        body.appendChild(ul);
      }

      art.append(mediaBtn, body);
      listEl.appendChild(art);
    }
  }

  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFilter = btn.dataset.filter || "all";
      filterBtns.forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
      render();
    });
  });

  if (toggleMarksBtn) {
    toggleMarksBtn.addEventListener("click", () => {
      showRareMarks = !showRareMarks;
      toggleMarksBtn.setAttribute("aria-pressed", showRareMarks ? "true" : "false");
      toggleMarksBtn.textContent = showRareMarks
        ? "Ocultar marcas en casos limite"
        : "Mostrar marcas en casos limite";
      listEl.querySelectorAll(".capture-media-btn").forEach((el) => {
        el.classList.toggle("guides-hidden", !showRareMarks);
      });
    });
  }

  render();
}

// =========================================================================
// Inicializacion Seccion 3: Registro de 71 casos
// =========================================================================

function initCasesRegistry() {
  const summaryBody = document.getElementById("summary-table-body");
  const accordion = document.getElementById("cases-accordion");
  const expandBtn = document.getElementById("expand-all-btn");
  const collapseBtn = document.getElementById("collapse-all-btn");
  if (!summaryBody || !accordion) return;

  summaryBody.replaceChildren();
  accordion.replaceChildren();

  for (const sec of CASE_SECTIONS) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    td1.textContent = sec.name;
    const td2 = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "tag tag-ok";
    badge.textContent = `${sec.count} / ${sec.count} OK`;
    td2.appendChild(badge);
    const td3 = document.createElement("td");
    td3.textContent = sec.shots;
    const td4 = document.createElement("td");
    td4.textContent = sec.coverage;
    tr.append(td1, td2, td3, td4);
    summaryBody.appendChild(tr);

    const det = document.createElement("details");
    det.className = "case-group";
    if (sec.name.startsWith("1.")) det.open = true;

    const sum = document.createElement("summary");
    const left = document.createElement("span");
    left.className = "summary-left";
    left.textContent = `${sec.name} (${sec.count} casos)`;
    const right = document.createElement("span");
    right.className = "tag tag-ok";
    right.textContent = `Capturas: ${sec.shots}`;
    sum.append(left, right);

    const body = document.createElement("div");
    body.className = "case-group-body";
    const wrap = document.createElement("div");
    wrap.className = "table-scroll";
    const tbl = document.createElement("table");
    tbl.className = "data-table";

    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    for (const h of ["ID", "Caso evaluado", "Ejemplo de entrada", "Resultado verificado"]) {
      const th = document.createElement("th");
      th.scope = "col";
      th.textContent = h;
      hr.appendChild(th);
    }
    thead.appendChild(hr);

    const tbody = document.createElement("tbody");
    for (const [id, title, example, outcome] of sec.cases) {
      const r = document.createElement("tr");
      const c1 = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = id;
      c1.appendChild(code);
      const c2 = document.createElement("td");
      c2.textContent = title;
      const c3 = document.createElement("td");
      c3.textContent = example;
      const c4 = document.createElement("td");
      c4.textContent = outcome;
      r.append(c1, c2, c3, c4);
      tbody.appendChild(r);
    }

    tbl.append(thead, tbody);
    wrap.appendChild(tbl);
    body.appendChild(wrap);
    det.append(sum, body);
    accordion.appendChild(det);
  }

  if (expandBtn) {
    expandBtn.addEventListener("click", () => {
      accordion.querySelectorAll("details").forEach((d) => {
        d.open = true;
      });
    });
  }
  if (collapseBtn) {
    collapseBtn.addEventListener("click", () => {
      accordion.querySelectorAll("details").forEach((d) => {
        d.open = false;
      });
    });
  }
}

setupDialogs();
initVisualGuide();
initCatalog();
initCasesRegistry();
