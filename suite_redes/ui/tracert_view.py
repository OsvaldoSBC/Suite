"""Mini app: Tracert ICMP (rastreo salto a salto manipulando TTL de IPv4)."""

from __future__ import annotations

import threading
from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.arp_proto import format_hex_dump
from core.icmp_proto import describe_ipv4_icmp_fields
from core.net_utils import NetworkInterface
from core.tracert_tool import (
    TracertHop,
    format_probe_ms,
    format_tracert_report,
    run_tracert,
)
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


class TracertView(ctk.CTkFrame):
    """Vista de Tracert ICMP (TTL progresivo 1..N)."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._on_back = on_back
        self._stop_event: Optional[threading.Event] = None
        self._running = False
        self._target_input = ""
        self._target_ip = ""
        self._hops: list[TracertHop] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        iface: Optional[NetworkInterface] = self.get_iface()
        badge = f"{iface.ip}  |  GW {iface.gateway}" if iface else "Sin interfaz"

        self.header = MiniAppHeader(
            self,
            title="Tracert (ICMP TTL)",
            subtitle="Descubre routers intermedios incrementando TTL=1, 2, 3... hasta recibir Echo Reply",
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
        self.target_entry.insert(0, "8.8.8.8")
        self.target_entry.bind("<Return>", lambda _e: self._on_start())

        self.start_btn = ctk.CTkButton(
            ctrl,
            text="Iniciar Rastreo",
            height=34,
            width=126,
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

        # Opciones
        opts = ctk.CTkFrame(ctrl, fg_color="transparent")
        opts.grid(row=1, column=0, columnspan=5, padx=14, pady=(2, 10), sticky="ew")

        ctk.CTkLabel(opts, text="Máx. saltos:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.hops_entry = ctk.CTkEntry(
            opts, width=52, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.hops_entry.insert(0, "30")
        self.hops_entry.pack(side="left", padx=(0, 14))

        ctk.CTkLabel(opts, text="Sondas/salto:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.probes_entry = ctk.CTkEntry(
            opts, width=44, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.probes_entry.insert(0, "3")
        self.probes_entry.pack(side="left", padx=(0, 14))

        ctk.CTkLabel(opts, text="Timeout (ms):", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 4)
        )
        self.timeout_entry = ctk.CTkEntry(
            opts, width=62, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.timeout_entry.insert(0, "1200")
        self.timeout_entry.pack(side="left", padx=(0, 14))

        self.dns_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts,
            text="Resolver DNS inverso",
            variable=self.dns_var,
            font=FONTS["small_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
        ).pack(side="left")

        # --- Métricas ---
        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        metrics.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.tile_dst = MetricTile(metrics, "IP Destino", "—")
        self.tile_dst.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_hop = MetricTile(metrics, "Salto Actual (TTL)", "—")
        self.tile_hop.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_total = MetricTile(metrics, "Saltos Descubiertos", "0", COLORS["primary"])
        self.tile_total.grid(row=0, column=2, padx=5, sticky="ew")
        self.tile_state = MetricTile(metrics, "Estado", "Listo")
        self.tile_state.grid(row=0, column=3, padx=(5, 0), sticky="ew")

        # --- Pestañas ---
        self.tabs = create_tabview(self)
        self.tabs.grid(row=3, column=0, sticky="nsew")

        tab_route = self.tabs.add("Ruta Salto a Salto")
        tab_proto = self.tabs.add("Paquete TTL / ICMP")

        for t in (tab_route, tab_proto):
            t.grid_columnconfigure(0, weight=1)
            t.grid_rowconfigure(0, weight=1)

        self.hops_scroll = ctk.CTkScrollableFrame(tab_route, fg_color=COLORS["bg_inset"])
        self.hops_scroll.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")
        self.hops_scroll.grid_columnconfigure(0, weight=1)

        self.txt_proto = create_mono_textbox(tab_proto)
        self.txt_proto.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

        self._show_empty_hint()

    def _show_empty_hint(self) -> None:
        for w in self.hops_scroll.winfo_children():
            w.destroy()
        ctk.CTkLabel(
            self.hops_scroll,
            text="Ingresa una IP o dominio y pulsa 'Iniciar Rastreo' para descubrir cada router del camino.",
            font=FONTS["body"],
            text_color=COLORS["text_dim"],
        ).pack(anchor="w", padx=12, pady=12)
        set_textbox_content(
            self.txt_proto,
            "Al finalizar o hacer clic en un salto verás aquí el paquete ICMP enviado con TTL=N y la respuesta Time Exceeded / Echo Reply.",
        )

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
            max_hops = max(1, min(64, int(self.hops_entry.get().strip())))
            probes = max(1, min(3, int(self.probes_entry.get().strip())))
            timeout_ms = max(100, min(10000, int(self.timeout_entry.get().strip())))
        except ValueError:
            messagebox.showerror("Parámetros inválidos", "Verifica que saltos, sondas y timeout sean enteros válidos.")
            return

        iface: Optional[NetworkInterface] = self.get_iface()
        src_ip = iface.ip if iface else "0.0.0.0"
        resolve_dns = bool(self.dns_var.get())

        self._running = True
        self._stop_event = threading.Event()
        self._target_input = target
        self._target_ip = ""
        self._hops = []

        for w in self.hops_scroll.winfo_children():
            w.destroy()
        self._render_table_header()

        self.start_btn.configure(state="disabled", text="Rastreando...")
        self.stop_btn.configure(state="normal")
        self.tile_dst.set_value("Resolviendo...", COLORS["warning"])
        self.tile_hop.set_value("TTL = 1")
        self.tile_total.set_value("0")
        self.tile_state.set_value("En curso...", COLORS["warning"])

        stop_ev = self._stop_event

        def _worker() -> None:
            try:
                def _on_hop(hop: TracertHop) -> None:
                    self.after(0, lambda h=hop: self._append_hop(h))

                target_ip, hops = run_tracert(
                    target=target,
                    src_ip=src_ip,
                    max_hops=max_hops,
                    probes_per_hop=probes,
                    timeout_ms=timeout_ms,
                    resolve_dns=resolve_dns,
                    on_hop=_on_hop,
                    stop_event=stop_ev,
                )
                self.after(0, lambda: self._finish_tracert(target_ip, hops, stop_ev.is_set()))
            except Exception as exc:
                self.after(0, lambda e=exc: self._render_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_table_header(self) -> None:
        hdr = ctk.CTkFrame(self.hops_scroll, fg_color=COLORS["secondary"], corner_radius=6)
        hdr.pack(fill="x", padx=4, pady=(4, 4))
        cols = [("TTL", 48), ("Sonda 1", 74), ("Sonda 2", 74), ("Sonda 3", 74), ("IP Router / Host", 150), ("Detalle ICMP / DNS", 260)]
        for idx, (text, w) in enumerate(cols):
            ctk.CTkLabel(
                hdr,
                text=text,
                font=FONTS["small_bold"],
                text_color=COLORS["text"],
                width=w,
                anchor="w",
            ).grid(row=0, column=idx, padx=6, pady=6, sticky="w")

    def _append_hop(self, hop: TracertHop) -> None:
        self._hops.append(hop)
        self.tile_hop.set_value(f"TTL = {hop.ttl}")
        self.tile_total.set_value(str(len(self._hops)))

        if hop.reached_destination:
            bg = COLORS["success_bg"]
            fg = COLORS["success"]
        elif hop.responder_ip:
            bg = COLORS["bg_card"]
            fg = COLORS["text"]
        else:
            bg = COLORS["warning_bg"]
            fg = COLORS["warning"]

        row = ctk.CTkFrame(self.hops_scroll, fg_color=bg, corner_radius=6, cursor="hand2")
        row.pack(fill="x", padx=4, pady=2)

        p = [format_probe_ms(hop.rtts_ms[i]) if i < len(hop.rtts_ms) else "—" for i in range(3)]
        ip_txt = hop.responder_ip or "*  *  *"
        detail_txt = f"{hop.hostname}  —  {hop.status_label}" if hop.hostname else hop.status_label

        values = [
            (f"{hop.ttl:>2}", 48, FONTS["mono_bold"], fg),
            (p[0], 74, FONTS["mono_sm"], COLORS["text"]),
            (p[1], 74, FONTS["mono_sm"], COLORS["text"]),
            (p[2], 74, FONTS["mono_sm"], COLORS["text"]),
            (ip_txt, 150, FONTS["mono_bold"], fg),
            (detail_txt, 260, FONTS["small"], COLORS["text_dim"]),
        ]
        for idx, (val, w, fnt, col) in enumerate(values):
            lbl = ctk.CTkLabel(row, text=val, width=w, font=fnt, text_color=col, anchor="w")
            lbl.grid(row=0, column=idx, padx=6, pady=6, sticky="w")
            lbl.bind("<Button-1>", lambda _e, h=hop: self._inspect_hop(h))
        row.bind("<Button-1>", lambda _e, h=hop: self._inspect_hop(h))

        if hop.sample_reply or hop.ttl == 1:
            self._inspect_hop(hop)

    def _inspect_hop(self, hop: TracertHop) -> None:
        lines = [
            f"INSPECCIÓN DEL SALTO {hop.ttl}  (TTL enviado = {hop.ttl})",
            "-" * 74,
            "1) Paquete ICMP Echo Request enviado:",
            format_hex_dump(hop.sample_request) if hop.sample_request else "Sin datos",
        ]
        if hop.sample_reply:
            lines.extend(
                [
                    "",
                    f"2) Respuesta ICMP recibida desde {hop.responder_ip} ({hop.status_label}):",
                    format_hex_dump(hop.sample_reply),
                    "",
                    "3) Campos byte a byte de la respuesta:",
                ]
            )
            for rng, name, val in describe_ipv4_icmp_fields(hop.sample_reply):
                lines.append(f"Bytes {rng:<7} | {name:<28} | {val}")
        else:
            lines.extend(["", f"2) Sin respuesta ICMP ({hop.status_label}) — el router no devolvió Time Exceeded."])
        set_textbox_content(self.txt_proto, "\n".join(lines))

    def _finish_tracert(self, target_ip: str, hops: list[TracertHop], stopped: bool) -> None:
        self._running = False
        self._target_ip = target_ip
        self._hops = hops
        self.start_btn.configure(state="normal", text="Iniciar Rastreo")
        self.stop_btn.configure(state="disabled")
        self.tile_dst.set_value(target_ip)
        self.tile_total.set_value(str(len(hops)))

        reached = any(h.reached_destination for h in hops)
        if stopped:
            self.tile_state.set_value("Detenido", COLORS["warning"])
        elif reached:
            self.tile_state.set_value("Destino alcanzado", COLORS["success"])
        else:
            self.tile_state.set_value("Máx. saltos", COLORS["warning"])

    def _render_error(self, msg: str) -> None:
        self._running = False
        self.start_btn.configure(state="normal", text="Iniciar Rastreo")
        self.stop_btn.configure(state="disabled")
        self.tile_state.set_value("Error", COLORS["danger"])
        messagebox.showerror("Error en Tracert", msg)

    def _on_export(self) -> None:
        if not self._hops:
            messagebox.showinfo("Sin datos", "Primero ejecuta un rastreo Tracert.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar reporte Tracert",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile=f"tracert_{self._target_ip or 'ruta'}.txt",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(format_tracert_report(self._target_input, self._target_ip, self._hops))
        messagebox.showinfo("Guardado", f"Reporte guardado en:\n{path}")
