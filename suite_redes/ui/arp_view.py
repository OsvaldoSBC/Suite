"""Mini app: Protocolo ARP con diseño plano, cálido y sobrio."""

from __future__ import annotations

import threading
from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.arp_proto import (
    ArpResolutionResult,
    describe_arp_fields,
    format_hex_dump,
    resolve_arp,
)
from core.net_utils import NetworkInterface, get_arp_table
from ui.theme import COLORS, FONTS, CardFrame, MetricTile, MiniAppHeader


class ArpView(ctk.CTkFrame):
    """Vista de Protocolo ARP."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._last_result: Optional[ArpResolutionResult] = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        iface: Optional[NetworkInterface] = self.get_iface()
        badge = f"{iface.ip}  |  {iface.mac}" if iface else "Sin interfaz activa"

        self.header = MiniAppHeader(
            self,
            title="Protocolo ARP",
            subtitle="Solicitud y respuesta ARP byte a byte con validación de 5 filtros",
            badge_text=badge,
            on_back=on_back,
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Entradas ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctrl.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            ctrl,
            text="IP Destino:",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
        ).grid(row=0, column=0, padx=(14, 8), pady=10, sticky="w")

        self.ip_entry = ctk.CTkEntry(
            ctrl,
            placeholder_text="Ej. 192.168.1.254",
            font=FONTS["mono_bold"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=34,
            corner_radius=6,
        )
        self.ip_entry.grid(row=0, column=1, padx=6, pady=10, sticky="ew")
        if iface and iface.gateway != "—":
            self.ip_entry.insert(0, iface.gateway)
        elif iface:
            self.ip_entry.insert(0, iface.ip)
        self.ip_entry.bind("<Return>", lambda _e: self._on_resolve())

        self.resolve_btn = ctk.CTkButton(
            ctrl,
            text="Enviar Solicitud ARP",
            height=34,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_resolve,
        )
        self.resolve_btn.grid(row=0, column=2, padx=6, pady=10)

        ctk.CTkButton(
            ctrl,
            text="Tabla ARP (arp -a)",
            height=34,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_show_arp_cache,
        ).grid(row=0, column=3, padx=6, pady=10)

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
        ).grid(row=0, column=4, padx=(6, 14), pady=10)

        # --- Métricas ---
        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        metrics.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.tile_src = MetricTile(metrics, "IP Origen", iface.ip if iface else "—")
        self.tile_src.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_dst = MetricTile(metrics, "IP Destino", "—")
        self.tile_dst.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_mac = MetricTile(metrics, "MAC Resuelta", "—", COLORS["primary"])
        self.tile_mac.grid(row=0, column=2, padx=5, sticky="ew")
        self.tile_ms = MetricTile(metrics, "Estado", "Listo")
        self.tile_ms.grid(row=0, column=3, padx=(5, 0), sticky="ew")

        # --- Pestañas internas ---
        self.tabs = ctk.CTkTabview(
            self,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=8,
            segmented_button_fg_color=COLORS["bg_inset"],
            segmented_button_selected_color=COLORS["primary"],
            segmented_button_selected_hover_color=COLORS["primary_hover"],
            segmented_button_unselected_color=COLORS["bg_inset"],
            segmented_button_unselected_hover_color=COLORS["secondary"],
            text_color=COLORS["text"],
        )
        self.tabs.grid(row=3, column=0, sticky="nsew")

        tab_frames = self.tabs.add("Tramas Solicitud / Respuesta")
        tab_fields = self.tabs.add("Campos Byte a Byte")
        tab_filters = self.tabs.add("5 Filtros de Recepción")
        tab_cache = self.tabs.add("Caché ARP del Sistema")

        for t in (tab_frames, tab_fields, tab_filters, tab_cache):
            t.grid_columnconfigure(0, weight=1)
            t.grid_rowconfigure(0, weight=1)

        self.txt_frames = self._make_textbox(tab_frames)
        self.txt_fields = self._make_textbox(tab_fields)
        self.txt_cache = self._make_textbox(tab_cache)

        self.filters_box = ctk.CTkScrollableFrame(tab_filters, fg_color=COLORS["bg_inset"])
        self.filters_box.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")
        self.filters_box.grid_columnconfigure(0, weight=1)

        self._set_text(
            self.txt_frames,
            "Ingresa una IP destino de tu red local y pulsa 'Enviar Solicitud ARP'.",
        )

    def _make_textbox(self, parent) -> ctk.CTkTextbox:
        tb = ctk.CTkTextbox(
            parent,
            font=FONTS["mono"],
            fg_color=COLORS["bg_inset"],
            text_color=COLORS["text"],
            border_width=0,
            corner_radius=6,
            wrap="none",
        )
        tb.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")
        return tb

    def on_show(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if iface:
            self.header.set_badge(f"{iface.ip}  |  {iface.mac}")
            self.tile_src.set_value(iface.ip)

    def _set_text(self, box: ctk.CTkTextbox, content: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", content)
        box.configure(state="disabled")

    def _on_resolve(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if not iface:
            messagebox.showwarning("Sin interfaz", "No hay una interfaz de red IPv4 activa.")
            return

        target_ip = self.ip_entry.get().strip()
        if not target_ip:
            messagebox.showwarning("IP requerida", "Ingresa una dirección IPv4 destino.")
            return

        self.resolve_btn.configure(state="disabled", text="Resolviendo...")
        self.tile_dst.set_value(target_ip)
        self.tile_mac.set_value("Esperando...", COLORS["warning"])
        self.tile_ms.set_value("Consultando...", COLORS["warning"])

        def _worker():
            try:
                res = resolve_arp(iface.ip, iface.mac, target_ip)
                self.after(0, lambda: self._render_result(res))
            except Exception as exc:
                self.after(0, lambda e=exc: self._render_error(str(e)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_error(self, msg: str) -> None:
        self.resolve_btn.configure(state="normal", text="Enviar Solicitud ARP")
        self.tile_mac.set_value("Error", COLORS["danger"])
        self.tile_ms.set_value(msg[:38], COLORS["danger"])
        messagebox.showerror("Error en consulta ARP", msg)

    def _render_result(self, res: ArpResolutionResult) -> None:
        self.resolve_btn.configure(state="normal", text="Enviar Solicitud ARP")
        self._last_result = res

        self.tile_src.set_value(res.src_ip)
        self.tile_dst.set_value(res.target_ip)
        if res.success and res.target_mac:
            self.tile_mac.set_value(res.target_mac, COLORS["success"])
            self.tile_ms.set_value(f"{res.elapsed_ms:.2f} ms (OK)", COLORS["success"])
        else:
            self.tile_mac.set_value("Sin respuesta", COLORS["danger"])
            self.tile_ms.set_value(f"{res.elapsed_ms:.1f} ms (Err {res.win32_error})", COLORS["danger"])

        sections = [
            f"SOLICITUD ARP — de {res.src_ip} ({res.src_mac}) a {res.target_ip} [Broadcast FF:FF:FF:FF:FF:FF]",
            "-" * 74,
            format_hex_dump(res.request_frame),
            "",
        ]
        if res.reply_frame:
            sections.extend(
                [
                    f"RESPUESTA ARP — de {res.target_ip} ({res.target_mac}) a {res.src_ip} ({res.src_mac})",
                    "-" * 74,
                    format_hex_dump(res.reply_frame),
                    "",
                    f"=> La MAC de {res.target_ip} es: {res.target_mac}",
                ]
            )
        else:
            sections.append(res.error_message)
        self._set_text(self.txt_frames, "\n".join(sections))

        field_lines = ["CAMPO POR BYTE — SOLICITUD ARP", "-" * 74]
        for byte_rng, name, val in describe_arp_fields(res.request_frame):
            field_lines.append(f"Bytes {byte_rng:<7} | {name:<28} | {val}")
        if res.reply_frame:
            field_lines.extend(["", "CAMPO POR BYTE — RESPUESTA ARP", "-" * 74])
            for byte_rng, name, val in describe_arp_fields(res.reply_frame):
                field_lines.append(f"Bytes {byte_rng:<7} | {name:<28} | {val}")
        self._set_text(self.txt_fields, "\n".join(field_lines))

        for child in self.filters_box.winfo_children():
            child.destroy()

        if not res.filters:
            ctk.CTkLabel(
                self.filters_box,
                text="No se recibió respuesta ARP para evaluar los 5 filtros.",
                font=FONTS["body"],
                text_color=COLORS["danger"],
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

    def _on_show_arp_cache(self) -> None:
        rows = get_arp_table()
        lines = [
            f"Caché ARP actual del equipo ({len(rows)} entradas)",
            "-" * 68,
            f"{'IP':<18} {'MAC':<20} {'Tipo':<14} {'Interfaz'}",
            "-" * 68,
        ]
        for r in rows:
            lines.append(f"{r['ip']:<18} {r['mac']:<20} {r['tipo']:<14} {r['indice']}")
        self._set_text(self.txt_cache, "\n".join(lines))
        self.tabs.set("Caché ARP del Sistema")

    def _on_export(self) -> None:
        if not self._last_result:
            messagebox.showinfo("Sin datos", "Primero ejecuta una consulta ARP.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar reporte ARP",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile=f"arp_{self._last_result.target_ip}.txt",
        )
        if not path:
            return
        content = self.txt_frames.get("1.0", "end") + "\n\n" + self.txt_fields.get("1.0", "end")
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        messagebox.showinfo("Guardado", f"Reporte guardado en:\n{path}")
