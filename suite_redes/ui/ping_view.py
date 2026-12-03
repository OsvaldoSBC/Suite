"""Mini app: Ping ICMP con armado byte a byte, filtros y estadísticas en vivo."""

from __future__ import annotations

import threading
from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.arp_proto import format_hex_dump
from core.icmp_proto import (
    IcmpProbeResult,
    describe_ipv4_icmp_fields,
    estimate_os_from_ttl,
)
from core.net_utils import NetworkInterface
from core.ping_tool import PingStats, format_ping_report, run_ping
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


class PingView(ctk.CTkFrame):
    """Vista de Ping ICMP (Echo Request / Echo Reply)."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._on_back = on_back
        self._stop_event: Optional[threading.Event] = None
        self._running = False
        self._target_input = ""
        self._target_ip = ""
        self._results: list[IcmpProbeResult] = []
        self._stats: Optional[PingStats] = None
        self._live_lines: list[str] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        iface: Optional[NetworkInterface] = self.get_iface()
        badge = f"{iface.ip}  |  GW {iface.gateway}" if iface else "Sin interfaz"

        self.header = MiniAppHeader(
            self,
            title="Ping ICMP",
            subtitle="Sondas ICMP Echo Request / Reply con checksum RFC 1071, filtros y latencia",
            badge_text=badge,
            on_back=self._handle_back,
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Controles ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctrl.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(ctrl, text="Host / IP:", font=FONTS["body_bold"], text_color=COLORS["text"]).grid(
            row=0, column=0, padx=(14, 6), pady=(10, 4), sticky="w"
        )
        self.target_entry = ctk.CTkEntry(
            ctrl,
            placeholder_text="Ej. 8.8.8.8 o google.com",
            font=FONTS["mono_bold"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=34,
            corner_radius=6,
        )
        self.target_entry.grid(row=0, column=1, padx=6, pady=(10, 4), sticky="ew")
        default_target = iface.gateway if (iface and iface.gateway != "—") else "8.8.8.8"
        self.target_entry.insert(0, default_target)
        self.target_entry.bind("<Return>", lambda _e: self._on_start())

        self.start_btn = ctk.CTkButton(
            ctrl,
            text="Iniciar Ping",
            height=34,
            width=116,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_start,
        )
        self.start_btn.grid(row=0, column=2, padx=6, pady=(10, 4))

        self.stop_btn = ctk.CTkButton(
            ctrl,
            text="Detener",
            height=34,
            width=86,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            state="disabled",
            command=self._on_stop,
        )
        self.stop_btn.grid(row=0, column=3, padx=6, pady=(10, 4))

        ctk.CTkButton(
            ctrl,
            text="Exportar .txt",
            height=34,
            width=100,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_export,
        ).grid(row=0, column=4, padx=(6, 14), pady=(10, 4))

        # Parámetros segunda fila
        opts = ctk.CTkFrame(ctrl, fg_color="transparent")
        opts.grid(row=1, column=0, columnspan=5, padx=14, pady=(2, 10), sticky="ew")

        ctk.CTkLabel(opts, text="Paquetes:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.count_entry = ctk.CTkEntry(
            opts, width=54, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.count_entry.insert(0, "4")
        self.count_entry.pack(side="left", padx=(0, 8))

        self.cont_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            opts,
            text="Continuo",
            variable=self.cont_var,
            font=FONTS["small_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_continuous,
        ).pack(side="left", padx=(0, 14))

        ctk.CTkLabel(opts, text="TTL:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.ttl_entry = ctk.CTkEntry(
            opts, width=52, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.ttl_entry.insert(0, "64")
        self.ttl_entry.pack(side="left", padx=(0, 14))

        ctk.CTkLabel(opts, text="Timeout (ms):", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.timeout_entry = ctk.CTkEntry(
            opts, width=64, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.timeout_entry.insert(0, "1500")
        self.timeout_entry.pack(side="left", padx=(0, 14))

        ctk.CTkLabel(opts, text="Payload (B):", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.size_entry = ctk.CTkEntry(
            opts, width=58, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.size_entry.insert(0, "32")
        self.size_entry.pack(side="left")

        # --- Métricas ---
        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        metrics.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.tile_ip = MetricTile(metrics, "IP Resuelta", "—")
        self.tile_ip.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_loss = MetricTile(metrics, "Enviados / Recibidos", "0 / 0")
        self.tile_loss.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_rtt = MetricTile(metrics, "RTT (Mín / Prom / Máx)", "—", COLORS["primary"])
        self.tile_rtt.grid(row=0, column=2, padx=5, sticky="ew")
        self.tile_ttl = MetricTile(metrics, "TTL Respuesta", "—")
        self.tile_ttl.grid(row=0, column=3, padx=(5, 0), sticky="ew")

        # --- Pestañas ---
        self.tabs = create_tabview(self)
        self.tabs.grid(row=3, column=0, sticky="nsew")

        tab_live = self.tabs.add("Resultados en Vivo")
        tab_hex = self.tabs.add("Paquetes IPv4 / ICMP (Hex)")
        tab_fields = self.tabs.add("Campos Byte a Byte")
        tab_filters = self.tabs.add("5 Filtros de Recepción")

        for t in (tab_live, tab_hex, tab_fields, tab_filters):
            t.grid_columnconfigure(0, weight=1)
            t.grid_rowconfigure(0, weight=1)

        self.txt_live = create_mono_textbox(tab_live)
        self.txt_live.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

        self.txt_hex = create_mono_textbox(tab_hex)
        self.txt_hex.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

        self.txt_fields = create_mono_textbox(tab_fields)
        self.txt_fields.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

        self.filters_box = ctk.CTkScrollableFrame(tab_filters, fg_color=COLORS["bg_inset"])
        self.filters_box.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")
        self.filters_box.grid_columnconfigure(0, weight=1)

        set_textbox_content(
            self.txt_live,
            "Ingresa una IP o dominio (ej. 8.8.8.8, 1.1.1.1 o tu puerta de enlace) y pulsa 'Iniciar Ping'.",
        )

    def _toggle_continuous(self) -> None:
        self.count_entry.configure(state="disabled" if self.cont_var.get() else "normal")

    def on_show(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if iface:
            self.header.set_badge(f"{iface.ip}  |  GW {iface.gateway}")

    def _handle_back(self) -> None:
        self._on_stop()
        self._on_back()

    def _on_stop(self) -> None:
        if self._stop_event:
            self._stop_event.set()
        self.stop_btn.configure(state="disabled")

    def _on_start(self) -> None:
        if self._running:
            return
        target = self.target_entry.get().strip()
        if not target:
            messagebox.showwarning("Destino requerido", "Ingresa una IP o dominio destino.")
            return

        try:
            count = 0 if self.cont_var.get() else max(1, min(200, int(self.count_entry.get().strip())))
            ttl = max(1, min(255, int(self.ttl_entry.get().strip())))
            timeout_ms = max(100, min(15000, int(self.timeout_entry.get().strip())))
            payload_size = max(8, min(1400, int(self.size_entry.get().strip())))
        except ValueError:
            messagebox.showerror("Parámetros inválidos", "Verifica que paquetes, TTL, timeout y tamaño sean enteros válidos.")
            return

        iface: Optional[NetworkInterface] = self.get_iface()
        src_ip = iface.ip if iface else "0.0.0.0"

        self._running = True
        self._stop_event = threading.Event()
        self._target_input = target
        self._results = []
        self._stats = None
        self._live_lines = [
            f"Haciendo ping a {target} con {payload_size} bytes de datos (TTL inicial={ttl}):",
            "-" * 78,
        ]
        set_textbox_content(self.txt_live, "\n".join(self._live_lines))
        set_textbox_content(self.txt_hex, "Enviando sondas ICMP...")
        set_textbox_content(self.txt_fields, "Esperando respuesta ICMP...")

        self.start_btn.configure(state="disabled", text="Enviando...")
        self.stop_btn.configure(state="normal")
        self.tile_ip.set_value("Resolviendo...", COLORS["warning"])
        self.tile_loss.set_value("0 / 0")
        self.tile_rtt.set_value("—")
        self.tile_ttl.set_value("—")

        stop_ev = self._stop_event

        def _worker() -> None:
            try:
                def _on_probe(res: IcmpProbeResult, stats: PingStats) -> None:
                    self.after(0, lambda r=res, s=stats: self._append_probe(r, s))

                target_ip, all_res, final_stats = run_ping(
                    target=target,
                    src_ip=src_ip,
                    count=count,
                    ttl=ttl,
                    timeout_ms=timeout_ms,
                    payload_size=payload_size,
                    on_probe=_on_probe,
                    stop_event=stop_ev,
                )
                self.after(0, lambda: self._finish_ping(target_ip, all_res, final_stats))
            except Exception as exc:
                self.after(0, lambda e=exc: self._render_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _append_probe(self, res: IcmpProbeResult, stats: PingStats) -> None:
        self._target_ip = res.target_ip
        self._results.append(res)
        self._stats = stats

        self.tile_ip.set_value(res.target_ip)
        loss_color = COLORS["success"] if stats.lost == 0 else (COLORS["warning"] if stats.received > 0 else COLORS["danger"])
        self.tile_loss.set_value(f"{stats.sent} / {stats.received} ({stats.loss_pct:.0f}% pérd.)", loss_color)

        if stats.min_ms is not None and stats.avg_ms is not None and stats.max_ms is not None:
            self.tile_rtt.set_value(f"{stats.min_ms:.1f} / {stats.avg_ms:.1f} / {stats.max_ms:.1f} ms", COLORS["primary"])
        if res.reply_ttl is not None:
            self.tile_ttl.set_value(f"{res.reply_ttl} ({estimate_os_from_ttl(res.reply_ttl).split(' ')[0]})")

        if res.success and res.rtt_ms is not None:
            rtt_txt = "<1 ms" if res.rtt_ms < 1.0 else f"{res.rtt_ms:.2f} ms"
            line = (
                f"Seq={res.sequence:<3} | Respuesta desde {res.responder_ip:<15} | "
                f"bytes={res.payload_size} | tiempo={rtt_txt:<9} | TTL={res.reply_ttl}"
            )
        else:
            src_txt = f" ({res.responder_ip})" if res.responder_ip else ""
            line = f"Seq={res.sequence:<3} | {res.status_label}{src_txt}"

        self._live_lines.append(line)
        set_textbox_content(self.txt_live, "\n".join(self._live_lines))
        self.txt_live.see("end")
        self._render_packet_details(res)

    def _render_packet_details(self, res: IcmpProbeResult) -> None:
        hex_parts = [
            f"ICMP ECHO REQUEST (Seq={res.sequence}, ID=0x{res.identifier:04x}, TTL={res.sent_ttl})",
            "-" * 74,
            format_hex_dump(res.request_packet),
        ]
        if res.reply_packet:
            hex_parts.extend(
                [
                    "",
                    f"RESPUESTA ICMP RECIBIDA (Desde {res.responder_ip}, Estado: {res.status_label})",
                    "-" * 74,
                    format_hex_dump(res.reply_packet),
                ]
            )
        set_textbox_content(self.txt_hex, "\n".join(hex_parts))

        field_lines = [f"CAMPOS BYTE A BYTE — SOLICITUD ICMP (Seq={res.sequence})", "-" * 74]
        for rng, name, val in describe_ipv4_icmp_fields(res.request_packet):
            field_lines.append(f"Bytes {rng:<7} | {name:<28} | {val}")
        if res.reply_packet:
            field_lines.extend(["", "CAMPOS BYTE A BYTE — RESPUESTA ICMP", "-" * 74])
            for rng, name, val in describe_ipv4_icmp_fields(res.reply_packet):
                field_lines.append(f"Bytes {rng:<7} | {name:<28} | {val}")
        set_textbox_content(self.txt_fields, "\n".join(field_lines))

        for child in self.filters_box.winfo_children():
            child.destroy()

        if not res.filters:
            ctk.CTkLabel(
                self.filters_box,
                text=f"Sin Echo Reply exitoso para validar filtros ({res.status_label}).",
                font=FONTS["body"],
                text_color=COLORS["warning"],
            ).pack(anchor="w", padx=12, pady=12)
        else:
            for chk in res.filters:
                bg = COLORS["success_bg"] if chk.passed else COLORS["danger_bg"]
                fg = COLORS["success"] if chk.passed else COLORS["danger"]
                row = ctk.CTkFrame(self.filters_box, fg_color=bg, corner_radius=6)
                row.pack(fill="x", padx=6, pady=3)
                row.grid_columnconfigure(1, weight=1)

                ctk.CTkLabel(
                    row,
                    text="PASA" if chk.passed else "FALLA",
                    font=FONTS["small_bold"],
                    text_color=fg,
                    width=64,
                ).grid(row=0, column=0, padx=10, pady=8)

                ctk.CTkLabel(
                    row,
                    text=f"{chk.name}\nEsperado: {chk.expected}   |   Recibido: {chk.observed}",
                    font=FONTS["mono_sm"],
                    text_color=COLORS["text"],
                    justify="left",
                    anchor="w",
                ).grid(row=0, column=1, padx=8, pady=8, sticky="w")

    def _finish_ping(self, target_ip: str, results: list[IcmpProbeResult], stats: PingStats) -> None:
        self._running = False
        self._target_ip = target_ip
        self._results = results
        self._stats = stats
        self.start_btn.configure(state="normal", text="Iniciar Ping")
        self.stop_btn.configure(state="disabled")
        self.tile_ip.set_value(target_ip)

        summary = [
            "",
            f"--- Estadísticas Ping para {target_ip} ---",
            f"Paquetes: enviados = {stats.sent}, recibidos = {stats.received}, perdidos = {stats.lost} ({stats.loss_pct:.1f}% perdidos)",
        ]
        if stats.min_ms is not None and stats.avg_ms is not None and stats.max_ms is not None:
            summary.append(
                f"Tiempos (ms): Mínimo = {stats.min_ms:.2f} ms, Máximo = {stats.max_ms:.2f} ms, Promedio = {stats.avg_ms:.2f} ms"
            )
        if stats.last_ttl is not None:
            summary.append(f"Sistema estimado por TTL ({stats.last_ttl}): {estimate_os_from_ttl(stats.last_ttl)}")

        self._live_lines.extend(summary)
        set_textbox_content(self.txt_live, "\n".join(self._live_lines))
        self.txt_live.see("end")

    def _render_error(self, msg: str) -> None:
        self._running = False
        self.start_btn.configure(state="normal", text="Iniciar Ping")
        self.stop_btn.configure(state="disabled")
        self.tile_ip.set_value("Error", COLORS["danger"])
        messagebox.showerror("Error en Ping", msg)

    def _on_export(self) -> None:
        if not self._results or not self._stats:
            messagebox.showinfo("Sin datos", "Primero ejecuta una prueba de Ping.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar reporte Ping",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile=f"ping_{self._target_ip or 'resultado'}.txt",
        )
        if not path:
            return
        report = format_ping_report(self._target_input, self._target_ip, self._results, self._stats)
        with open(path, "w", encoding="utf-8") as f:
            f.write(report)
        messagebox.showinfo("Guardado", f"Reporte guardado en:\n{path}")
