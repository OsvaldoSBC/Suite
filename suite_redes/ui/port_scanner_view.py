"""Mini app: Scanner de Puertos TCP y UDP concurrente + tabla de puertos locales."""

from __future__ import annotations

import threading
from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.arp_proto import format_hex_dump
from core.net_utils import NetworkInterface, get_local_listening_ports
from core.port_scanner import (
    COMMON_PORT_LIST,
    PortScanEntry,
    build_tcp_syn_packet,
    describe_tcp_packet_fields,
    filter_scan_entries,
    format_port_scan_csv,
    format_port_scan_txt,
    lookup_service,
    parse_port_spec,
    run_port_scan,
)
from core.udp_chat import build_ipv4_udp_packet, describe_udp_packet_fields
from ui.theme import (
    COLORS,
    FONTS,
    CardFrame,
    MetricTile,
    MiniAppHeader,
    create_mono_textbox,
    create_tabview,
    set_textbox_content,
)


class PortScannerView(ctk.CTkFrame):
    """Escáner de Puertos TCP / UDP concurrente con lectura de banners y netstat local."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._on_back = on_back
        self._stop_event: Optional[threading.Event] = None
        self._running = False
        self._target_input = ""
        self._target_ip = ""
        self._entries: list[PortScanEntry] = []
        self._open_live = 0

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(4, weight=1)

        iface: Optional[NetworkInterface] = self.get_iface()
        badge = f"{iface.ip}  |  TCP / UDP" if iface else "Capa 4 TCP / UDP"

        self.header = MiniAppHeader(
            self,
            title="Scanner de Puertos",
            subtitle="Escaneo concurrente TCP y UDP, lectura de banners y puertos locales en escucha",
            badge_text=badge,
            on_back=self._handle_back,
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Controles ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        ctrl.grid_columnconfigure(1, weight=1)

        # Fila 0: Host / IP + botones principales
        ctk.CTkLabel(ctrl, text="Host / IP:", font=FONTS["body_bold"], text_color=COLORS["text"]).grid(
            row=0, column=0, padx=(14, 6), pady=(10, 4), sticky="w"
        )
        self.target_entry = ctk.CTkEntry(
            ctrl,
            placeholder_text="Ej. 127.0.0.1 o 192.168.1.254",
            font=FONTS["mono_bold"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=34,
            corner_radius=6,
        )
        self.target_entry.grid(row=0, column=1, padx=6, pady=(10, 4), sticky="ew")
        self.target_entry.insert(0, "127.0.0.1")
        self.target_entry.bind("<Return>", lambda _e: self._on_start())

        self.scan_btn = ctk.CTkButton(
            ctrl,
            text="Escanear Puertos",
            height=34,
            width=136,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_start,
        )
        self.scan_btn.grid(row=0, column=2, padx=4, pady=(10, 4))

        self.stop_btn = ctk.CTkButton(
            ctrl,
            text="Detener",
            height=34,
            width=78,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            state="disabled",
            command=self._on_stop,
        )
        self.stop_btn.grid(row=0, column=3, padx=4, pady=(10, 4))

        ctk.CTkButton(
            ctrl,
            text="Puertos Locales",
            height=34,
            width=114,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_show_local_ports,
        ).grid(row=0, column=4, padx=4, pady=(10, 4))

        ctk.CTkButton(
            ctrl,
            text=".txt",
            height=34,
            width=52,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=lambda: self._on_export("txt"),
        ).grid(row=0, column=5, padx=3, pady=(10, 4))

        ctk.CTkButton(
            ctrl,
            text=".csv",
            height=34,
            width=52,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=lambda: self._on_export("csv"),
        ).grid(row=0, column=6, padx=(3, 14), pady=(10, 4))

        # Fila 1: Selección de puertos
        mode_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        mode_row.grid(row=1, column=0, columnspan=7, padx=14, pady=(2, 4), sticky="ew")
        mode_row.grid_columnconfigure(3, weight=1)

        self.mode_var = ctk.StringVar(value="common")
        ctk.CTkRadioButton(
            mode_row,
            text=f"Comunes ({len(COMMON_PORT_LIST)})",
            variable=self.mode_var,
            value="common",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_mode,
        ).grid(row=0, column=0, padx=(0, 12), sticky="w")

        ctk.CTkRadioButton(
            mode_row,
            text="Bien conocidos (1-1024)",
            variable=self.mode_var,
            value="well_known",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_mode,
        ).grid(row=0, column=1, padx=(0, 12), sticky="w")

        ctk.CTkRadioButton(
            mode_row,
            text="Personalizado:",
            variable=self.mode_var,
            value="custom",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_mode,
        ).grid(row=0, column=2, padx=(0, 6), sticky="w")

        self.custom_entry = ctk.CTkEntry(
            mode_row,
            placeholder_text="Ej. 21-25,80,443,3306,5000,8000-8090",
            font=FONTS["mono_sm"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            corner_radius=6,
        )
        self.custom_entry.insert(0, "21-25,53,80,135,443,445,3306,3389,5000,8000-8090")
        self.custom_entry.grid(row=0, column=3, sticky="ew")

        # Fila 2: Protocolo y parámetros técnicos
        opts = ctk.CTkFrame(ctrl, fg_color="transparent")
        opts.grid(row=2, column=0, columnspan=7, padx=14, pady=(2, 10), sticky="ew")

        ctk.CTkLabel(opts, text="Protocolo:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 6)
        )
        self.proto_seg = ctk.CTkSegmentedButton(
            opts,
            values=["TCP", "UDP", "AMBOS"],
            font=FONTS["small_bold"],
            fg_color=COLORS["bg_inset"],
            selected_color=COLORS["primary"],
            selected_hover_color=COLORS["primary_hover"],
            unselected_color=COLORS["bg_inset"],
            unselected_hover_color=COLORS["secondary"],
            text_color=COLORS["text"],
            command=lambda _v: self._render_packet_example(),
        )
        self.proto_seg.set("TCP")
        self.proto_seg.pack(side="left", padx=(0, 14))

        ctk.CTkLabel(opts, text="Timeout (ms):", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.timeout_entry = ctk.CTkEntry(
            opts, width=58, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.timeout_entry.insert(0, "350")
        self.timeout_entry.pack(side="left", padx=(0, 12))

        ctk.CTkLabel(opts, text="Hilos:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.workers_entry = ctk.CTkEntry(
            opts, width=48, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.workers_entry.insert(0, "64")
        self.workers_entry.pack(side="left", padx=(0, 14))

        self.banner_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts,
            text="Leer Banner",
            variable=self.banner_var,
            font=FONTS["small_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
        ).pack(side="left", padx=(0, 12))

        self.hide_closed_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts,
            text="Ocultar cerrados",
            variable=self.hide_closed_var,
            font=FONTS["small_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._refresh_table,
        ).pack(side="left")

        # --- Progreso ---
        self.progress = ctk.CTkProgressBar(
            self,
            height=8,
            corner_radius=4,
            fg_color=COLORS["bg_inset"],
            progress_color=COLORS["primary"],
        )
        self.progress.set(0)
        self.progress.grid(row=2, column=0, sticky="ew", pady=(0, 8))

        # --- Métricas ---
        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        metrics.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.tile_ip = MetricTile(metrics, "IP Objetivo", "—")
        self.tile_ip.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_prog = MetricTile(metrics, "Progreso", "0 / 0")
        self.tile_prog.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_open = MetricTile(metrics, "Abiertos / Probables", "0", COLORS["success"])
        self.tile_open.grid(row=0, column=2, padx=5, sticky="ew")
        self.tile_other = MetricTile(metrics, "Cerrados / Filtrados", "0 / 0")
        self.tile_other.grid(row=0, column=3, padx=(5, 0), sticky="ew")

        # --- Pestañas ---
        self.tabs = create_tabview(self)
        self.tabs.grid(row=4, column=0, sticky="nsew")

        tab_res = self.tabs.add("Puertos Encontrados")
        tab_local = self.tabs.add("Puertos Locales (netstat)")
        tab_pkt = self.tabs.add("Paquetes TCP SYN / UDP")

        tab_res.grid_columnconfigure(0, weight=1)
        tab_res.grid_rowconfigure(0, weight=1)
        tab_local.grid_columnconfigure(0, weight=1)
        tab_local.grid_rowconfigure(0, weight=1)
        tab_pkt.grid_columnconfigure(0, weight=1)
        tab_pkt.grid_rowconfigure(1, weight=1)

        self.txt_results = create_mono_textbox(tab_res)
        self.txt_results.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")
        self.txt_results._textbox.tag_configure("open", foreground=COLORS["success"])
        self.txt_results._textbox.tag_configure("closed", foreground=COLORS["text_muted"])
        self.txt_results._textbox.tag_configure("filtered", foreground=COLORS["warning"])
        self.txt_results._textbox.tag_configure("hdr", foreground=COLORS["primary"])

        self.txt_local = create_mono_textbox(tab_local)
        self.txt_local.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

        # Barra de inspección de paquete TCP SYN / UDP
        pkt_bar = ctk.CTkFrame(tab_pkt, fg_color="transparent")
        pkt_bar.grid(row=0, column=0, padx=8, pady=(8, 4), sticky="ew")
        ctk.CTkLabel(pkt_bar, text="Puerto a inspeccionar:", font=FONTS["small_bold"], text_color=COLORS["text"]).pack(
            side="left", padx=(0, 6)
        )
        self.inspect_port_entry = ctk.CTkEntry(
            pkt_bar, width=84, font=FONTS["mono_bold"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.inspect_port_entry.insert(0, "80")
        self.inspect_port_entry.pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            pkt_bar,
            text="Construir Paquete",
            height=30,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._render_packet_example,
        ).pack(side="left")

        self.txt_pkt = create_mono_textbox(tab_pkt)
        self.txt_pkt.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="nsew")

        self._toggle_mode()
        set_textbox_content(
            self.txt_results,
            "Elige destino, protocolo (TCP, UDP o AMBOS) y rango de puertos, luego pulsa 'Escanear Puertos'.",
        )
        set_textbox_content(
            self.txt_local,
            "Pulsa 'Puertos Locales' arriba para consultar los puertos TCP y UDP abiertos actualmente en tu PC.",
        )
        self._render_packet_example()

    def _toggle_mode(self) -> None:
        self.custom_entry.configure(state="normal" if self.mode_var.get() == "custom" else "disabled")

    def on_show(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if iface:
            self.header.set_badge(f"{iface.ip}  |  TCP / UDP")

    def _handle_back(self) -> None:
        self._on_stop()
        self._on_back()

    def _on_stop(self) -> None:
        if self._stop_event:
            self._stop_event.set()
        self.stop_btn.configure(state="disabled")

    def _resolve_ports_list(self) -> list[int]:
        mode = self.mode_var.get()
        if mode == "common":
            return list(COMMON_PORT_LIST)
        if mode == "well_known":
            return list(range(1, 1025))
        return parse_port_spec(self.custom_entry.get())

    def _on_start(self) -> None:
        if self._running:
            return
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning("Destino requerido", "Ingresa una IP o dominio objetivo.")
            return

        try:
            ports = self._resolve_ports_list()
            timeout_ms = max(80, min(5000, int(self.timeout_entry.get().strip())))
            workers = max(1, min(128, int(self.workers_entry.get().strip())))
        except ValueError as exc:
            messagebox.showerror("Parámetros inválidos", str(exc))
            return

        protocol = self.proto_seg.get()
        total_probes = len(ports) * (2 if protocol == "AMBOS" else 1)

        self._running = True
        self._stop_event = threading.Event()
        self._target_input = target
        self._target_ip = ""
        self._entries = []
        self._open_live = 0

        self.progress.set(0)
        self.scan_btn.configure(state="disabled", text="Escaneando...")
        self.stop_btn.configure(state="normal")
        self.tile_ip.set_value("Resolviendo...", COLORS["warning"])
        self.tile_prog.set_value(f"0 / {total_probes}")
        self.tile_open.set_value("0", COLORS["success"])
        self.tile_other.set_value("0 / 0")
        self.txt_results.configure(state="normal")
        self.txt_results.delete("1.0", "end")
        header = (
            f"{'PUERTO':<8} {'PROTO':<6} {'ESTADO':<18} {'SERVICIO':<16} {'LATENCIA':<11} {'BANNER / RESPUESTA'}\n"
            + ("-" * 90)
            + "\n"
        )
        self.txt_results.insert("end", header, "hdr")
        self.txt_results.configure(state="disabled")
        self.tabs.set("Puertos Encontrados")

        stop_ev = self._stop_event
        grab_banner = bool(self.banner_var.get())

        def _worker() -> None:
            try:
                def _on_res(entry: PortScanEntry, done: int, total: int) -> None:
                    if done % 10 == 0 or entry.state in ("Abierto", "Abierto|Filtrado") or done == total:
                        self.after(0, lambda e=entry, d=done, t=total: self._on_progress(e, d, t))

                target_ip, results = run_port_scan(
                    target=target,
                    ports=ports,
                    timeout_ms=timeout_ms,
                    max_workers=workers,
                    grab_banner=grab_banner,
                    protocol=protocol,
                    on_result=_on_res,
                    stop_event=stop_ev,
                )
                self.after(0, lambda: self._finish_scan(target_ip, results))
            except Exception as exc:
                self.after(0, lambda e=exc: self._render_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_progress(self, entry: PortScanEntry, done: int, total: int) -> None:
        self.progress.set(done / total if total else 1.0)
        self.tile_prog.set_value(f"{done} / {total}")
        if entry.state in ("Abierto", "Abierto|Filtrado"):
            self._open_live += 1
            self.tile_open.set_value(str(self._open_live), COLORS["success"])
            if entry.state == "Abierto":
                self.inspect_port_entry.delete(0, "end")
                self.inspect_port_entry.insert(0, str(entry.port))
            tag = "open" if entry.state == "Abierto" else "filtered"
            self.txt_results.configure(state="normal")
            line = (
                f"{entry.port:<8} {entry.protocol:<6} {entry.state:<18} {entry.service:<16} "
                f"{entry.latency_ms:>6.1f} ms   {entry.banner}\n"
            )
            self.txt_results.insert("end", line, tag)
            self.txt_results.configure(state="disabled")

    def _finish_scan(self, target_ip: str, results: list[PortScanEntry]) -> None:
        self._running = False
        self._target_ip = target_ip
        self._entries = results
        self.progress.set(1.0)
        self.scan_btn.configure(state="normal", text="Escanear Puertos")
        self.stop_btn.configure(state="disabled")

        self.tile_ip.set_value(target_ip)
        open_n = sum(1 for e in results if e.state == "Abierto")
        uncertain_n = sum(1 for e in results if e.state == "Abierto|Filtrado")
        closed_n = sum(1 for e in results if e.state == "Cerrado")
        filt_n = len(results) - open_n - uncertain_n - closed_n

        self.tile_prog.set_value(f"{len(results)} / {len(results)}")
        open_txt = f"{open_n} (+{uncertain_n} UDP?)" if uncertain_n else str(open_n)
        self.tile_open.set_value(open_txt, COLORS["success"] if (open_n + uncertain_n) > 0 else COLORS["text"])
        self.tile_other.set_value(f"{closed_n} / {filt_n}")
        self._refresh_table()
        self._render_packet_example()

    def _refresh_table(self) -> None:
        if not self._entries:
            return
        rows = filter_scan_entries(self._entries, hide_closed=bool(self.hide_closed_var.get()))

        self.txt_results.configure(state="normal")
        self.txt_results.delete("1.0", "end")
        header = (
            f"{'PUERTO':<8} {'PROTO':<6} {'ESTADO':<18} {'SERVICIO':<16} {'LATENCIA':<11} {'BANNER / RESPUESTA'}\n"
            + ("-" * 90)
            + "\n"
        )
        self.txt_results.insert("end", header, "hdr")

        if not rows:
            self.txt_results.insert(
                "end",
                "Todos los puertos respondieron Cerrado. Desmarca 'Ocultar cerrados' para ver la lista completa.\n",
                "closed",
            )
        else:
            for e in rows:
                tag = "open" if e.state == "Abierto" else ("closed" if e.state == "Cerrado" else "filtered")
                line = (
                    f"{e.port:<8} {e.protocol:<6} {e.state:<18} {e.service:<16} "
                    f"{e.latency_ms:>6.1f} ms   {e.banner}\n"
                )
                self.txt_results.insert("end", line, tag)
        self.txt_results.configure(state="disabled")

    def _on_show_local_ports(self) -> None:
        rows = get_local_listening_ports()
        lines = [
            f"PUERTOS LOCALES EN ESCUCHA EN ESTA PC ({len(rows)} sockets TCP LISTEN / UDP activos)",
            "=" * 84,
            f"{'PROTO':<7} {'IP LOCAL':<18} {'PUERTO':<9} {'ESTADO':<10} {'SERVICIO'}",
            "-" * 84,
        ]
        for r in rows:
            proto = str(r["protocol"])
            port = int(r["port"])  # type: ignore[arg-type]
            svc = lookup_service(port, proto)
            lines.append(f"{proto:<7} {str(r['ip']):<18} {port:<9} {str(r['state']):<10} {svc}")
        set_textbox_content(self.txt_local, "\n".join(lines))
        self.tabs.set("Puertos Locales (netstat)")

    def _render_packet_example(self) -> None:
        try:
            dport = max(1, min(65535, int(self.inspect_port_entry.get().strip())))
        except ValueError:
            dport = 80
        iface: Optional[NetworkInterface] = self.get_iface()
        src_ip = iface.ip if iface else "127.0.0.1"
        dst_ip = self._target_ip or "127.0.0.1"
        proto = self.proto_seg.get()

        lines: list[str] = []
        if proto in ("TCP", "AMBOS"):
            pkt = build_tcp_syn_packet(src_ip=src_ip, dst_ip=dst_ip, src_port=54321, dst_port=dport)
            lines.extend(
                [
                    "ESCANEO TCP CONNECT (3-WAY HANDSHAKE)",
                    "-" * 74,
                    "  • Abierto  : SYN -> SYN-ACK -> ACK",
                    "  • Cerrado  : SYN -> RST-ACK (ECONNREFUSED / WinError 10061)",
                    "  • Filtrado : SYN -> Sin respuesta (Timeout)",
                    "",
                    f"PAQUETE TCP SYN (IPv4 20 B + TCP 20 B) HACIA PUERTO {dport}",
                    "-" * 74,
                    format_hex_dump(pkt),
                    "",
                ]
            )
            for rng, name, val in describe_tcp_packet_fields(pkt):
                lines.append(f"Bytes {rng:<7} | {name:<26} | {val}")

        if proto in ("UDP", "AMBOS"):
            if lines:
                lines.append("")
            udp_pkt = build_ipv4_udp_packet(src_ip=src_ip, src_port=54321, dst_ip=dst_ip, dst_port=dport, payload=b"\x00")
            lines.extend(
                [
                    "ESCANEO UDP (SONDEO SIN CONEXIÓN)",
                    "-" * 74,
                    "  • Abierto          : El servicio responde datos UDP",
                    "  • Cerrado          : ICMP Type 3 Code 3 Port Unreachable (WinError 10054)",
                    "  • Abierto|Filtrado : Sin respuesta (servidor silencioso como Chat UDP o firewall)",
                    "",
                    f"DATAGRAMA UDP SONDA (IPv4 20 B + UDP 8 B + 1 B) HACIA PUERTO {dport}",
                    "-" * 74,
                    format_hex_dump(udp_pkt),
                    "",
                ]
            )
            for rng, name, val in describe_udp_packet_fields(udp_pkt):
                lines.append(f"Bytes {rng:<7} | {name:<26} | {val}")

        set_textbox_content(self.txt_pkt, "\n".join(lines))

    def _render_error(self, msg: str) -> None:
        self._running = False
        self.scan_btn.configure(state="normal", text="Escanear Puertos")
        self.stop_btn.configure(state="disabled")
        self.tile_ip.set_value("Error", COLORS["danger"])
        messagebox.showerror("Error en Scanner de Puertos", msg)

    def _on_export(self, fmt: str) -> None:
        if not self._entries:
            messagebox.showinfo("Sin datos", "Primero ejecuta un escaneo de puertos.")
            return
        hide_closed = bool(self.hide_closed_var.get())
        ext = ".csv" if fmt == "csv" else ".txt"
        path = filedialog.asksaveasfilename(
            title="Guardar reporte de Puertos",
            defaultextension=ext,
            filetypes=[("Archivo", f"*{ext}"), ("Todos", "*.*")],
            initialfile=f"puertos_{self._target_ip or 'host'}{ext}",
        )
        if not path:
            return
        content = (
            format_port_scan_csv(self._entries, hide_closed=hide_closed)
            if fmt == "csv"
            else format_port_scan_txt(self._target_input, self._target_ip, self._entries, hide_closed=hide_closed)
        )
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        messagebox.showinfo("Guardado", f"Reporte guardado en:\n{path}")
