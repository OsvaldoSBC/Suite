"""Mini app: Analizador de Tramas LLC con diseño plano, cálido y sobrio."""

from __future__ import annotations

from tkinter import filedialog, messagebox
import customtkinter as ctk

from core.llc_analyzer import (
    SAMPLE_FRAMES,
    LlcAnalysisResult,
    analyze_llc_frame,
    format_llc_report,
    parse_frames_batch,
    parse_hex_frame,
)
from ui.theme import COLORS, FONTS, CardFrame, MetricTile, MiniAppHeader


class LlcView(ctk.CTkFrame):
    """Decodificador de tramas MAC + LLC (DSAP, SSAP, Control I/S/U)."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._batch_items: list[tuple[str, bytes]] = []
        self._last_results: list[LlcAnalysisResult] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self.header = MiniAppHeader(
            self,
            title="Analizador de Tramas LLC",
            subtitle="Decodifica Encabezado MAC, DSAP (I/G), SSAP (C/R) y Control (I, S y U)",
            badge_text="IEEE 802.2 / HDLC",
            on_back=on_back,
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Entrada y ejemplos ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctrl.grid_columnconfigure(1, weight=1)

        top_bar = ctk.CTkFrame(ctrl, fg_color="transparent")
        top_bar.grid(row=0, column=0, columnspan=2, padx=14, pady=(10, 6), sticky="ew")

        ctk.CTkLabel(top_bar, text="Ejemplos:", font=FONTS["small_bold"], text_color=COLORS["text_dim"]).pack(
            side="left", padx=(0, 6)
        )
        sample_names = list(SAMPLE_FRAMES.keys())
        self.sample_menu = ctk.CTkOptionMenu(
            top_bar,
            values=sample_names,
            command=self._on_pick_sample,
            fg_color=COLORS["bg_inset"],
            button_color=COLORS["secondary"],
            button_hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text"],
            font=FONTS["small"],
            width=235,
            height=30,
            corner_radius=6,
        )
        self.sample_menu.pack(side="left", padx=4)

        self.batch_menu = ctk.CTkOptionMenu(
            top_bar,
            values=["Lote: —"],
            command=self._on_pick_batch_item,
            fg_color=COLORS["bg_inset"],
            button_color=COLORS["secondary"],
            button_hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text"],
            font=FONTS["small"],
            width=140,
            height=30,
            corner_radius=6,
        )
        self.batch_menu.pack(side="left", padx=6)

        ctk.CTkButton(
            top_bar,
            text="Exportar .txt",
            width=92,
            height=30,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_export,
        ).pack(side="right", padx=(4, 0))

        ctk.CTkButton(
            top_bar,
            text="Cargar Archivo",
            width=105,
            height=30,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_load_file,
        ).pack(side="right", padx=4)

        ctk.CTkButton(
            top_bar,
            text="Analizar Trama",
            width=120,
            height=30,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["small_bold"],
            command=self._on_analyze,
        ).pack(side="right", padx=4)

        self.hex_input = ctk.CTkTextbox(
            ctrl,
            height=76,
            font=FONTS["mono_sm"],
            fg_color=COLORS["bg_inset"],
            text_color=COLORS["text"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=6,
        )
        self.hex_input.grid(row=1, column=0, columnspan=2, padx=14, pady=(0, 10), sticky="ew")

        # --- Métricas ---
        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        metrics.grid_columnconfigure((0, 1, 2), weight=1)

        self.tile_dd = MetricTile(metrics, "MAC Destino (DD)", "—")
        self.tile_dd.grid(row=0, column=0, padx=(0, 5), pady=(0, 5), sticky="ew")
        self.tile_df = MetricTile(metrics, "MAC Fuente (DF)", "—")
        self.tile_df.grid(row=0, column=1, padx=5, pady=(0, 5), sticky="ew")
        self.tile_len = MetricTile(metrics, "Longitud / EtherType", "—")
        self.tile_len.grid(row=0, column=2, padx=(5, 0), pady=(0, 5), sticky="ew")

        self.tile_dsap = MetricTile(metrics, "DSAP (Protocolo / I-G)", "—")
        self.tile_dsap.grid(row=1, column=0, padx=(0, 5), sticky="ew")
        self.tile_ssap = MetricTile(metrics, "SSAP (Protocolo / C-R)", "—")
        self.tile_ssap.grid(row=1, column=1, padx=5, sticky="ew")
        self.tile_ctrl = MetricTile(metrics, "Control (I / S / U)", "—", COLORS["primary"])
        self.tile_ctrl.grid(row=1, column=2, padx=(5, 0), sticky="ew")

        # --- Reporte completo ---
        out_card = CardFrame(self)
        out_card.grid(row=3, column=0, sticky="nsew")
        out_card.grid_columnconfigure(0, weight=1)
        out_card.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            out_card,
            text="Análisis completo y desglose bit a bit",
            font=FONTS["title_md"],
            text_color=COLORS["text"],
            anchor="w",
        ).grid(row=0, column=0, padx=14, pady=(10, 4), sticky="w")

        self.out_box = ctk.CTkTextbox(
            out_card,
            font=FONTS["mono"],
            fg_color=COLORS["bg_inset"],
            text_color=COLORS["text"],
            corner_radius=6,
            wrap="none",
        )
        self.out_box.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")

        self._on_pick_sample(sample_names[-1])
        self.sample_menu.set(sample_names[-1])

    def _on_pick_sample(self, name: str) -> None:
        self.hex_input.delete("1.0", "end")
        self.hex_input.insert("1.0", SAMPLE_FRAMES[name])
        self._on_analyze(custom_name=name)

    def _on_load_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Cargar archivo de tramas hexadecimales",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                raw_txt = f.read()
            items = parse_frames_batch(raw_txt)
        except Exception as exc:
            messagebox.showerror("Error al leer tramas", str(exc))
            return

        self._batch_items = items
        self._last_results = [analyze_llc_frame(raw, name) for name, raw in items]
        names = [name for name, _ in items]
        self.batch_menu.configure(values=names)
        self.batch_menu.set(names[0])
        self._show_batch_item(0)

    def _on_pick_batch_item(self, name: str) -> None:
        for idx, (n, _) in enumerate(self._batch_items):
            if n == name:
                self._show_batch_item(idx)
                return

    def _show_batch_item(self, idx: int) -> None:
        _, raw = self._batch_items[idx]
        hex_str = " ".join(f"{b:02x}" for b in raw)
        self.hex_input.delete("1.0", "end")
        self.hex_input.insert("1.0", hex_str)
        self._render_result(self._last_results[idx])

    def _on_analyze(self, custom_name: str = "Trama ingresada") -> None:
        txt = self.hex_input.get("1.0", "end").strip()
        if not txt:
            return
        try:
            raw = parse_hex_frame(txt)
            res = analyze_llc_frame(raw, name=custom_name)
        except Exception as exc:
            messagebox.showerror("Trama inválida", str(exc))
            return
        self._last_results = [res]
        self._render_result(res)

    def _render_result(self, res: LlcAnalysisResult) -> None:
        self.tile_dd.set_value(res.mac_dst)
        self.tile_df.set_value(res.mac_src)
        if not res.is_llc:
            self.tile_len.set_value(f"0x{res.len_or_type:04X} ({res.ethertype_name})", COLORS["warning"])
            self.tile_dsap.set_value("No aplica (Ethernet II)")
            self.tile_ssap.set_value("No aplica (Ethernet II)")
            self.tile_ctrl.set_value(res.frame_type, COLORS["warning"])
        else:
            self.tile_len.set_value(f"{res.len_or_type} bytes (0x{res.len_or_type:04X})")
            self.tile_dsap.set_value(f"0x{res.dsap_byte:02X} • {res.dsap_protocol[:22]} | {res.dsap_ig}")
            self.tile_ssap.set_value(f"0x{res.ssap_byte:02X} • {res.ssap_protocol[:22]} | {res.ssap_cr}")
            self.tile_ctrl.set_value(res.control_summary[:44], COLORS["primary"])

        self.out_box.configure(state="normal")
        self.out_box.delete("1.0", "end")
        self.out_box.insert("1.0", format_llc_report(res))
        self.out_box.configure(state="disabled")

    def _on_export(self) -> None:
        if not self._last_results:
            messagebox.showinfo("Sin resultados", "Analiza una trama primero.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar análisis LLC",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile="analisis_llc.txt",
        )
        if not path:
            return
        content = "\n".join(format_llc_report(r) for r in self._last_results)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        messagebox.showinfo("Guardado", f"Análisis guardado en:\n{path}")
