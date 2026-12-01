"""Mini app: Scanner ARP resistente con diseño plano, cálido y sobrio."""

from __future__ import annotations

import ipaddress
import socket
import threading
from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.arp_proto import build_arp_reply_frame, build_arp_request_frame, format_hex_dump
from core.arp_scanner import (
    ArpHostEntry,
    analyze_targets_scope,
    build_cidr_targets,
    build_ip_range_targets,
    build_subnet_targets,
    format_scan_report_csv,
    format_scan_report_txt,
    run_arp_scan,
)
from core.net_utils import NetworkInterface, flush_arp_cache, mac_str_to_bytes
from ui.theme import COLORS, FONTS, CardFrame, MetricTile, MiniAppHeader


class ScannerView(ctk.CTkFrame):
    """Escáner ARP del segmento local (Subred actual, Rango IP o CIDR)."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._stop_event: Optional[threading.Event] = None
        self._results: list[ArpHostEntry] = []
        self._seen_ips: set[str] = set()
        self._on_back = on_back

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        iface: Optional[NetworkInterface] = self.get_iface()
        badge = f"{iface.network_cidr}  |  {iface.mac}" if iface else "Sin interfaz"

        self.header = MiniAppHeader(
            self,
            title="Scanner ARP",
            subtitle="Barrido local automático según máscara, rango IP o CIDR con reintento Wi-Fi",
            badge_text=badge,
            on_back=self._handle_back,
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Controles ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctrl.grid_columnconfigure(6, weight=1)

        self.mode_var = ctk.StringVar(value="auto")
        ctk.CTkRadioButton(
            ctrl,
            text="Subred actual",
            variable=self.mode_var,
            value="auto",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_mode,
        ).grid(row=0, column=0, padx=(14, 10), pady=(10, 4), sticky="w")

        ctk.CTkRadioButton(
            ctrl,
            text="Rango IP:",
            variable=self.mode_var,
            value="range",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_mode,
        ).grid(row=0, column=1, padx=(4, 4), pady=(10, 4), sticky="w")

        self.start_entry = ctk.CTkEntry(
            ctrl, width=128, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.start_entry.grid(row=0, column=2, padx=2, pady=(10, 4))

        ctk.CTkLabel(ctrl, text="a", font=FONTS["body"], text_color=COLORS["text_dim"]).grid(
            row=0, column=3, padx=4, pady=(10, 4)
        )

        self.end_entry = ctk.CTkEntry(
            ctrl, width=128, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.end_entry.grid(row=0, column=4, padx=(2, 10), pady=(10, 4))

        ctk.CTkRadioButton(
            ctrl,
            text="CIDR:",
            variable=self.mode_var,
            value="cidr",
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            command=self._toggle_mode,
        ).grid(row=0, column=5, padx=(4, 4), pady=(10, 4), sticky="e")

        self.cidr_entry = ctk.CTkEntry(
            ctrl, width=148, font=FONTS["mono_sm"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.cidr_entry.grid(row=0, column=6, padx=4, pady=(10, 4), sticky="ew")

        self.scan_btn = ctk.CTkButton(
            ctrl,
            text="Iniciar Escaneo",
            height=32,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_start,
        )
        self.scan_btn.grid(row=0, column=7, padx=(8, 4), pady=(10, 4))

        self.stop_btn = ctk.CTkButton(
            ctrl,
            text="Detener",
            width=76,
            height=32,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            state="disabled",
            font=FONTS["small_bold"],
            command=self._on_stop,
        )
        self.stop_btn.grid(row=0, column=8, padx=(4, 14), pady=(10, 4))

        # Fila 1: opciones + exportar + aviso
        opts = ctk.CTkFrame(ctrl, fg_color="transparent")
        opts.grid(row=1, column=0, columnspan=9, padx=14, pady=(2, 10), sticky="ew")

        self.retry_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            opts,
            text="Reintentar sin respuesta (Wi-Fi / reposo)",
            variable=self.retry_var,
            font=FONTS["small"],
            text_color=COLORS["text_dim"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            checkbox_width=18,
            checkbox_height=18,
        ).pack(side="left", padx=(0, 14))

        self.flush_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            opts,
            text="Limpiar caché ARP antes (si es admin)",
            variable=self.flush_var,
            font=FONTS["small"],
            text_color=COLORS["text_dim"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            checkbox_width=18,
            checkbox_height=18,
        ).pack(side="left", padx=(0, 14))

        self.names_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            opts,
            text="Resolver nombres",
            variable=self.names_var,
            font=FONTS["small"],
            text_color=COLORS["text_dim"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            checkbox_width=18,
            checkbox_height=18,
        ).pack(side="left")

        ctk.CTkButton(
            opts,
            text="CSV",
            width=54,
            height=28,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=lambda: self._on_export("csv"),
        ).pack(side="right", padx=(4, 0))

        ctk.CTkButton(
            opts,
            text="Exportar .txt",
            width=92,
            height=28,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=lambda: self._on_export("txt"),
        ).pack(side="right", padx=4)

        self.notice_lbl = ctk.CTkLabel(
            ctrl,
            text="",
            font=FONTS["small"],
            text_color=COLORS["warning"],
            anchor="w",
        )
        self.notice_lbl.grid(row=2, column=0, columnspan=9, padx=14, pady=(0, 6), sticky="w")
        self.notice_lbl.grid_remove()

        # --- Métricas + Progreso ---
        status_row = ctk.CTkFrame(self, fg_color="transparent")
        status_row.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        status_row.grid_columnconfigure((0, 1, 2), weight=1)

        self.tile_progress = MetricTile(status_row, "Progreso", "0 / 0")
        self.tile_progress.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_found = MetricTile(status_row, "Equipos Activos", "0", COLORS["primary"])
        self.tile_found.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_pass = MetricTile(status_row, "Estado / Pasada", "Listo")
        self.tile_pass.grid(row=0, column=2, padx=(5, 0), sticky="ew")

        self.prog_bar = ctk.CTkProgressBar(
            status_row,
            height=6,
            progress_color=COLORS["primary"],
            fg_color=COLORS["bg_inset"],
        )
        self.prog_bar.set(0)
        self.prog_bar.grid(row=1, column=0, columnspan=3, pady=(8, 0), sticky="ew")

        # --- Lista de hosts + Inspector ARP ---
        split = ctk.CTkFrame(self, fg_color="transparent")
        split.grid(row=3, column=0, sticky="nsew")
        split.grid_columnconfigure(0, weight=3)
        split.grid_columnconfigure(1, weight=2)
        split.grid_rowconfigure(0, weight=1)

        left_card = CardFrame(split)
        left_card.grid(row=0, column=0, padx=(0, 5), sticky="nsew")
        left_card.grid_columnconfigure(0, weight=1)
        left_card.grid_rowconfigure(1, weight=1)

        hdr = ctk.CTkLabel(
            left_card,
            text=f"  {'#':<4} {'Dirección IP':<17} {'Dirección MAC':<19} {'Tiempo':<9} {'Nota'}",
            font=FONTS["mono_bold"],
            text_color=COLORS["text_dim"],
            anchor="w",
        )
        hdr.grid(row=0, column=0, padx=10, pady=(10, 4), sticky="ew")

        self.host_list = ctk.CTkScrollableFrame(left_card, fg_color=COLORS["bg_inset"], corner_radius=6)
        self.host_list.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        self.host_list.grid_columnconfigure(0, weight=1)

        right_card = CardFrame(split)
        right_card.grid(row=0, column=1, padx=(5, 0), sticky="nsew")
        right_card.grid_columnconfigure(0, weight=1)
        right_card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            right_card,
            text="Trama ARP del host seleccionado",
            font=FONTS["title_md"],
            text_color=COLORS["text"],
            anchor="w",
        ).grid(row=0, column=0, padx=14, pady=(10, 4), sticky="w")

        self.detail_box = ctk.CTkTextbox(
            right_card,
            font=FONTS["mono_sm"],
            fg_color=COLORS["bg_inset"],
            text_color=COLORS["text"],
            corner_radius=6,
            wrap="none",
        )
        self.detail_box.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")
        self._set_detail("Haz clic en un host encontrado para ver su Solicitud/Respuesta ARP.")

        self._sync_iface_defaults()
        self._toggle_mode()

    def _handle_back(self) -> None:
        if self._stop_event:
            self._stop_event.set()
        self._on_back()

    def on_show(self) -> None:
        self._sync_iface_defaults()

    def _sync_iface_defaults(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if not iface:
            self.header.set_badge("Sin interfaz activa")
            return
        self.header.set_badge(f"{iface.network_cidr}  |  {iface.mac}")
        targets, _, _ = build_subnet_targets(iface.ip, iface.mask)
        first_ip = targets[0] if targets else iface.ip
        last_ip = targets[-1] if targets else iface.ip

        for entry, val in (
            (self.start_entry, first_ip),
            (self.end_entry, last_ip),
            (self.cidr_entry, iface.network_cidr),
        ):
            prev = entry.cget("state")
            entry.configure(state="normal")
            entry.delete(0, "end")
            entry.insert(0, val)
            entry.configure(state=prev)

    def _toggle_mode(self) -> None:
        mode = self.mode_var.get()
        self.start_entry.configure(state="normal" if mode == "range" else "disabled")
        self.end_entry.configure(state="normal" if mode == "range" else "disabled")
        self.cidr_entry.configure(state="normal" if mode == "cidr" else "disabled")

    def _set_notice(self, messages: list[str]) -> None:
        if not messages:
            self.notice_lbl.grid_remove()
            return
        self.notice_lbl.configure(text=" • ".join(messages))
        self.notice_lbl.grid()

    def _set_detail(self, text: str) -> None:
        self.detail_box.configure(state="normal")
        self.detail_box.delete("1.0", "end")
        self.detail_box.insert("1.0", text)
        self.detail_box.configure(state="disabled")

    def _on_start(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if not iface:
            messagebox.showwarning("Sin interfaz", "No hay interfaz IPv4 activa.")
            return

        notices: list[str] = []
        mode = self.mode_var.get()
        try:
            if mode == "auto":
                targets, truncated, desc = build_subnet_targets(iface.ip, iface.mask)
                if truncated:
                    notices.append(f"Red amplia detectada; se escanea {desc}. Usa 'Rango IP' para otro bloque.")
            elif mode == "range":
                targets, truncated = build_ip_range_targets(self.start_entry.get(), self.end_entry.get())
                if truncated:
                    notices.append(f"Rango acotado a los primeros {len(targets):,} hosts por seguridad.")
            else:
                targets, truncated = build_cidr_targets(self.cidr_entry.get())
                if truncated:
                    notices.append(f"CIDR acotado a los primeros {len(targets):,} hosts por seguridad.")
        except Exception as exc:
            messagebox.showerror("Rango inválido", str(exc))
            return

        notices.extend(analyze_targets_scope(targets, iface.ip, iface.mask))

        if self.flush_var.get():
            _, flush_msg = flush_arp_cache(iface.index)
            notices.append(flush_msg)

        self._set_notice(notices)

        for w in self.host_list.winfo_children():
            w.destroy()
        self._results = []
        self._seen_ips = set()
        self._stop_event = threading.Event()
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.prog_bar.set(0)
        self.tile_progress.set_value(f"0 / {len(targets)}")
        self.tile_found.set_value("0", COLORS["primary"])
        self.tile_pass.set_value("Pasada 1 (ARP directo)")

        retry_missed = self.retry_var.get()
        resolve_names = self.names_var.get()

        def _on_progress(done: int, total: int, entry: Optional[ArpHostEntry], pass_num: int):
            self.after(0, lambda d=done, t=total, e=entry, p=pass_num: self._update_progress(d, t, e, p))

        def _worker():
            res = run_arp_scan(
                targets=targets,
                src_ip=iface.ip,
                src_mac=iface.mac,
                gateway_ip="" if iface.gateway == "—" else iface.gateway,
                retry_missed=retry_missed,
                resolve_names=resolve_names,
                stop_event=self._stop_event,
                on_progress=_on_progress,
            )
            self.after(0, lambda r=res: self._finish_scan(r))

        threading.Thread(target=_worker, daemon=True).start()

    def _update_progress(
        self, done: int, total: int, entry: Optional[ArpHostEntry], pass_num: int
    ) -> None:
        if total > 0:
            self.prog_bar.set(done / total)
        self.tile_progress.set_value(f"{done} / {total}")
        self.tile_pass.set_value("Pasada 1 (ARP)" if pass_num == 1 else "Pasada 2 (Reintento Wi-Fi)")
        if entry is not None and entry.ip not in self._seen_ips:
            self._seen_ips.add(entry.ip)
            self._results.append(entry)
            self.tile_found.set_value(str(len(self._results)), COLORS["success"])
            self._add_host_row(len(self._results), entry)

    def _finish_scan(self, sorted_results: list[ArpHostEntry]) -> None:
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self._results = sorted_results
        for w in self.host_list.winfo_children():
            w.destroy()
        for idx, entry in enumerate(sorted_results, start=1):
            self._add_host_row(idx, entry)
        self.tile_found.set_value(str(len(sorted_results)), COLORS["success"])
        stopped = self._stop_event is not None and self._stop_event.is_set()
        self.tile_pass.set_value("Detenido" if stopped else "Completado", COLORS["success"] if not stopped else COLORS["warning"])

    def _add_host_row(self, idx: int, entry: ArpHostEntry) -> None:
        extra = f"{entry.hostname} · {entry.note}" if entry.hostname else entry.note
        line = f"{idx:<4} {entry.ip:<17} {entry.mac:<19} {entry.elapsed_ms:>5.1f} ms  {extra}"
        btn = ctk.CTkButton(
            self.host_list,
            text=line,
            font=FONTS["mono_sm"],
            anchor="w",
            height=26,
            fg_color="transparent",
            hover_color=COLORS["bg_card_hover"],
            text_color=COLORS["text"],
            command=lambda e=entry: self._inspect_host(e),
        )
        btn.pack(fill="x", padx=2, pady=1)

    def _inspect_host(self, entry: ArpHostEntry) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if not iface:
            return
        req = build_arp_request_frame(iface.mac_bytes, iface.ip_bytes, socket.inet_aton(entry.ip))
        rep = build_arp_reply_frame(
            iface.mac_bytes, iface.ip_bytes, mac_str_to_bytes(entry.mac), socket.inet_aton(entry.ip)
        )
        host_lbl = f"{entry.ip} ({entry.hostname})" if entry.hostname else entry.ip
        text = "\n".join(
            [
                f"Host: {host_lbl}  |  MAC: {entry.mac} ({entry.note})",
                "",
                "Solicitud ARP (60 bytes):",
                format_hex_dump(req),
                "",
                "Respuesta ARP (60 bytes):",
                format_hex_dump(rep),
            ]
        )
        self._set_detail(text)

    def _on_stop(self) -> None:
        if self._stop_event:
            self._stop_event.set()
        self.stop_btn.configure(state="disabled")

    def _on_export(self, fmt: str) -> None:
        if not self._results:
            messagebox.showinfo("Sin resultados", "Ejecuta un escaneo primero.")
            return
        iface = self.get_iface()
        ext = f".{fmt}"
        path = filedialog.asksaveasfilename(
            title=f"Exportar escaneo ARP ({fmt.upper()})",
            defaultextension=ext,
            filetypes=[(fmt.upper(), f"*{ext}"), ("Todos", "*.*")],
            initialfile=f"scanner_arp{ext}",
        )
        if not path:
            return
        data = (
            format_scan_report_csv(self._results)
            if fmt == "csv"
            else format_scan_report_txt(self._results, iface.label if iface else "Local")
        )
        with open(path, "w", encoding="utf-8") as f:
            f.write(data)
        messagebox.showinfo("Exportado", f"Archivo guardado en:\n{path}")
