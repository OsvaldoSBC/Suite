"""Mini app: Calculadora IP con diseño plano, cálido y sobrio."""

from __future__ import annotations

from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.ip_calc import (
    CalcMode,
    SubnetPlan,
    calculate_subnets,
    classify_ip,
    export_hosts_to_file,
    export_subnets_to_file,
    prefix_to_mask_str,
)
from ui.theme import COLORS, FONTS, CardFrame, MetricTile, MiniAppHeader


PAGE_SIZE = 100


class IpCalcView(ctk.CTkFrame):
    """Calculadora de Direccionamiento IP."""

    def __init__(self, master, get_iface, on_back, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._plan: Optional[SubnetPlan] = None
        self._selected_subnet_idx: Optional[int] = None
        self._sub_page = 0
        self._host_page = 0

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        self.header = MiniAppHeader(
            self,
            title="Calculadora IP",
            subtitle="Clasificación (pública/privada/clases), subnetting, supernetting, hosts y exportación",
            badge_text="Modo clásico: 2ⁿ - 2",
            on_back=on_back,
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Entradas ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctrl.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(ctrl, text="Dir IP:", font=FONTS["body_bold"], text_color=COLORS["text"]).grid(
            row=0, column=0, padx=(14, 8), pady=(10, 6), sticky="w"
        )
        self.ip_entry = ctk.CTkEntry(
            ctrl,
            font=FONTS["mono_bold"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=34,
            corner_radius=6,
        )
        self.ip_entry.insert(0, "190.0.0.0")
        self.ip_entry.grid(row=0, column=1, padx=6, pady=(10, 6), sticky="ew")
        self.ip_entry.bind("<KeyRelease>", lambda _e: self._refresh_ip_preview())
        self.ip_entry.bind("<Return>", lambda _e: self._on_calculate())

        self.preview_lbl = ctk.CTkLabel(
            ctrl,
            text="Clase B  •  Pública  •  Base: 255.255.0.0 (/16)",
            font=FONTS["mono_sm"],
            text_color=COLORS["text_dim"],
            fg_color=COLORS["bg_inset"],
            corner_radius=6,
            padx=10,
            pady=5,
        )
        self.preview_lbl.grid(row=0, column=2, columnspan=4, padx=(8, 14), pady=(10, 6), sticky="e")

        # --- Ficha de clasificación automática ---
        cls_box = ctk.CTkFrame(ctrl, fg_color=COLORS["bg_inset"], corner_radius=6)
        cls_box.grid(row=1, column=0, columnspan=6, padx=14, pady=(0, 6), sticky="ew")
        cls_box.grid_columnconfigure(0, weight=1)

        self.cls_summary_lbl = ctk.CTkLabel(
            cls_box,
            text="Tipo de red: —   •   Clase: —   •   Base: —",
            font=FONTS["small_bold"],
            text_color=COLORS["text"],
            anchor="w",
            justify="left",
        )
        self.cls_summary_lbl.grid(row=0, column=0, padx=10, pady=(6, 1), sticky="ew")

        self.cls_detail_lbl = ctk.CTkLabel(
            cls_box,
            text="IP binaria: —",
            font=FONTS["mono_sm"],
            text_color=COLORS["text_dim"],
            anchor="w",
            justify="left",
        )
        self.cls_detail_lbl.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="ew")

        self.mode_var = ctk.StringVar(value="hosts")
        mode_box = ctk.CTkFrame(ctrl, fg_color="transparent")
        mode_box.grid(row=2, column=0, columnspan=2, padx=(14, 6), pady=(4, 10), sticky="w")

        for val, text in [("hosts", "Hosts"), ("subnets", "Subredes"), ("prefix", "Prefijo (/)")]:
            ctk.CTkRadioButton(
                mode_box,
                text=text,
                variable=self.mode_var,
                value=val,
                font=FONTS["body_bold"],
                text_color=COLORS["text"],
                fg_color=COLORS["primary"],
                hover_color=COLORS["primary_hover"],
                command=self._on_mode_change,
            ).pack(side="left", padx=(0, 14))

        self.val_entry = ctk.CTkEntry(
            mode_box,
            width=105,
            font=FONTS["mono_bold"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=32,
            corner_radius=6,
        )
        self.val_entry.insert(0, "100")
        self.val_entry.pack(side="left", padx=(4, 0))
        self.val_entry.bind("<Return>", lambda _e: self._on_calculate())

        self.rule_classic_var = ctk.BooleanVar(value=True)
        self.switch_classic = ctk.CTkSwitch(
            ctrl,
            text="Regla clásica (2ⁿ-2 y 192.168 /16)",
            variable=self.rule_classic_var,
            font=FONTS["small"],
            text_color=COLORS["text_dim"],
            progress_color=COLORS["primary"],
            button_color=COLORS["text"],
            fg_color=COLORS["bg_inset"],
            command=self._refresh_ip_preview,
        )
        self.switch_classic.grid(row=2, column=2, padx=8, pady=(4, 10), sticky="e")

        ctk.CTkLabel(ctrl, text="Base /:", font=FONTS["small"], text_color=COLORS["text_dim"]).grid(
            row=2, column=3, padx=(6, 2), pady=(4, 10), sticky="e"
        )
        self.override_prefix_entry = ctk.CTkEntry(
            ctrl,
            width=50,
            placeholder_text="auto",
            font=FONTS["mono_sm"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=30,
            corner_radius=6,
        )
        self.override_prefix_entry.grid(row=2, column=4, padx=(0, 8), pady=(4, 10))
        self.override_prefix_entry.bind("<KeyRelease>", lambda _e: self._refresh_ip_preview())
        self.override_prefix_entry.bind("<Return>", lambda _e: self._on_calculate())

        ctk.CTkButton(
            ctrl,
            text="Calcular",
            width=105,
            height=34,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_calculate,
        ).grid(row=2, column=5, padx=(0, 14), pady=(4, 10))

        # --- Métricas ---
        res_row = ctk.CTkFrame(self, fg_color="transparent")
        res_row.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        res_row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.tile_clase = MetricTile(res_row, "Clase / Tipo de red", "—")
        self.tile_clase.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_subredes = MetricTile(res_row, "Subredes", "—", COLORS["primary"])
        self.tile_subredes.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_hosts = MetricTile(res_row, "Hosts / Subred", "—", COLORS["primary"])
        self.tile_hosts.grid(row=0, column=2, padx=5, sticky="ew")
        self.tile_mask = MetricTile(res_row, "M. Subred / Prefijo", "—")
        self.tile_mask.grid(row=0, column=3, padx=(5, 0), sticky="ew")

        self.bin_lbl = ctk.CTkLabel(
            res_row,
            text="Máscara binaria: —",
            font=FONTS["mono_sm"],
            text_color=COLORS["text_dim"],
            anchor="w",
        )
        self.bin_lbl.grid(row=1, column=0, columnspan=4, padx=4, pady=(5, 0), sticky="w")

        # --- Paneles lado a lado: Subredes | Hosts ---
        split = ctk.CTkFrame(self, fg_color="transparent")
        split.grid(row=3, column=0, sticky="nsew")
        split.grid_columnconfigure((0, 1), weight=1)
        split.grid_rowconfigure(0, weight=1)

        sub_card = CardFrame(split)
        sub_card.grid(row=0, column=0, padx=(0, 5), sticky="nsew")
        sub_card.grid_columnconfigure(0, weight=1)
        sub_card.grid_rowconfigure(1, weight=1)

        sub_top = ctk.CTkFrame(sub_card, fg_color="transparent")
        sub_top.grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")
        sub_top.grid_columnconfigure(0, weight=1)
        self.sub_title = ctk.CTkLabel(
            sub_top, text="Lista de Subredes", font=FONTS["title_md"], text_color=COLORS["text"], anchor="w"
        )
        self.sub_title.grid(row=0, column=0, sticky="w")

        self.goto_entry = ctk.CTkEntry(
            sub_top, width=78, placeholder_text="# Subred", font=FONTS["mono_sm"],
            fg_color=COLORS["bg_inset"], border_color=COLORS["border"], border_width=1,
            text_color=COLORS["text"], corner_radius=6,
        )
        self.goto_entry.grid(row=0, column=1, padx=4)
        self.goto_entry.bind("<Return>", lambda _e: self._on_goto_subnet())

        ctk.CTkButton(
            sub_top, text="Ir", width=40, height=28, corner_radius=6,
            fg_color=COLORS["secondary"], hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"], command=self._on_goto_subnet,
        ).grid(row=0, column=2, padx=2)

        ctk.CTkButton(
            sub_top, text="Guardar .txt", width=92, height=28, corner_radius=6,
            fg_color=COLORS["secondary"], hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"], font=FONTS["small_bold"], command=self._on_export_subnets,
        ).grid(row=0, column=3, padx=(4, 0))

        self.sub_list = ctk.CTkScrollableFrame(sub_card, fg_color=COLORS["bg_inset"], corner_radius=6)
        self.sub_list.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="nsew")
        self.sub_list.grid_columnconfigure(0, weight=1)

        sub_nav = ctk.CTkFrame(sub_card, fg_color="transparent")
        sub_nav.grid(row=2, column=0, padx=10, pady=(0, 8), sticky="ew")
        self.sub_prev_btn = self._nav_btn(sub_nav, "◀ Ant.", lambda: self._page_subnets(-1))
        self.sub_prev_btn.pack(side="left")
        self.sub_page_lbl = ctk.CTkLabel(sub_nav, text="Página 1", font=FONTS["small"], text_color=COLORS["text_dim"])
        self.sub_page_lbl.pack(side="left", padx=10)
        self.sub_next_btn = self._nav_btn(sub_nav, "Sig. ▶", lambda: self._page_subnets(1))
        self.sub_next_btn.pack(side="right")

        host_card = CardFrame(split)
        host_card.grid(row=0, column=1, padx=(5, 0), sticky="nsew")
        host_card.grid_columnconfigure(0, weight=1)
        host_card.grid_rowconfigure(1, weight=1)

        host_top = ctk.CTkFrame(host_card, fg_color="transparent")
        host_top.grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")
        host_top.grid_columnconfigure(0, weight=1)
        self.host_title = ctk.CTkLabel(
            host_top, text="Lista de Hosts", font=FONTS["title_md"], text_color=COLORS["text"], anchor="w"
        )
        self.host_title.grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            host_top, text="Guardar .txt", width=92, height=28, corner_radius=6,
            fg_color=COLORS["secondary"], hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"], font=FONTS["small_bold"], command=self._on_export_hosts,
        ).grid(row=0, column=1)

        self.host_list = ctk.CTkScrollableFrame(host_card, fg_color=COLORS["bg_inset"], corner_radius=6)
        self.host_list.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="nsew")
        self.host_list.grid_columnconfigure(0, weight=1)

        host_nav = ctk.CTkFrame(host_card, fg_color="transparent")
        host_nav.grid(row=2, column=0, padx=10, pady=(0, 8), sticky="ew")
        self.host_prev_btn = self._nav_btn(host_nav, "◀ Ant.", lambda: self._page_hosts(-1))
        self.host_prev_btn.pack(side="left")
        self.host_page_lbl = ctk.CTkLabel(host_nav, text="—", font=FONTS["small"], text_color=COLORS["text_dim"])
        self.host_page_lbl.pack(side="left", padx=10)
        self.host_next_btn = self._nav_btn(host_nav, "Sig. ▶", lambda: self._page_hosts(1))
        self.host_next_btn.pack(side="right")

        self._refresh_ip_preview()
        self._on_calculate()

    def _nav_btn(self, parent, text: str, cmd) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text=text,
            width=70,
            height=26,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small"],
            command=cmd,
        )

    def _parse_ip_input(self) -> tuple[str, Optional[int]]:
        raw = self.ip_entry.get().strip()
        if "/" in raw:
            ip_part, pref_part = raw.split("/", 1)
            return ip_part.strip(), int(pref_part.strip())
        return raw, None

    def _current_base_prefix(self) -> int:
        try:
            raw_ip, inline_prefix = self._parse_ip_input()
            cls = classify_ip(raw_ip, respect_class_private_rules=self.rule_classic_var.get())
            ov_raw = self.override_prefix_entry.get().strip().lstrip("/")
            if ov_raw:
                pref = int(ov_raw)
                if 1 <= pref <= 32:
                    return pref
            if inline_prefix is not None and 1 <= inline_prefix <= 32:
                return inline_prefix
            return cls.base_prefix or 24
        except Exception:
            return 24

    def _on_mode_change(self) -> None:
        if self.mode_var.get() != "prefix":
            return
        raw = self.val_entry.get().strip().lstrip("/")
        try:
            n = int(raw)
        except ValueError:
            n = -1
        if not (1 <= n <= 32):
            base_pref = self._current_base_prefix()
            suggested = min(30, base_pref + 2) if base_pref < 30 else base_pref
            self.val_entry.delete(0, "end")
            self.val_entry.insert(0, str(suggested))

    def _refresh_ip_preview(self) -> None:
        self.header.set_badge(
            "Modo clásico: 2ⁿ - 2" if self.rule_classic_var.get() else "Modo CIDR estándar"
        )
        try:
            raw_ip, inline_prefix = self._parse_ip_input()
            cls = classify_ip(raw_ip, respect_class_private_rules=self.rule_classic_var.get())
            ov_raw = self.override_prefix_entry.get().strip().lstrip("/")
            if ov_raw:
                base_pref = int(ov_raw)
                if not (1 <= base_pref <= 31):
                    raise ValueError("Prefijo fuera de rango")
            elif inline_prefix is not None:
                if not (1 <= inline_prefix <= 31):
                    raise ValueError("Prefijo fuera de rango")
                base_pref = inline_prefix
            else:
                base_pref = cls.base_prefix

            if not cls.subnettable and not ov_raw and inline_prefix is None:
                active_base = "N/A"
                base_txt = "No subnettable"
            elif base_pref > 0:
                base_mask = prefix_to_mask_str(base_pref)
                mask_int = (0xFFFFFFFF << (32 - base_pref)) & 0xFFFFFFFF
                net_int = cls.ip_int & mask_int
                net_str = ".".join(str((net_int >> s) & 0xFF) for s in (24, 16, 8, 0))
                active_base = f"{net_str}/{base_pref}"
                base_txt = f"{base_mask} (/{base_pref})"
            else:
                active_base = "No aplica"
                base_txt = "No aplica"

            if cls.subnettable:
                self.preview_lbl.configure(
                    text=f"{cls.clase}  •  {cls.tipo_red}  •  Base: {base_txt}",
                    text_color=COLORS["text_dim"],
                )
            else:
                self.preview_lbl.configure(
                    text=f"{cls.clase}  •  {cls.tipo_red}  •  No subnettable",
                    text_color=COLORS["warning"],
                )

            self.cls_summary_lbl.configure(
                text=(
                    f"Tipo de red: {cls.tipo_red}   •   {cls.clase} · {cls.first_octet_rule}"
                    f"   •   Base: {base_txt}   •   Red base: {active_base}"
                ),
                text_color=COLORS["text"],
            )
            detail = f"IP binaria: {cls.ip_bin}"
            if cls.note:
                detail += f"   •   {cls.note}"
            self.cls_detail_lbl.configure(text=detail, text_color=COLORS["text_dim"])
        except Exception:
            self.preview_lbl.configure(text="IP o prefijo base inválido", text_color=COLORS["text_muted"])
            self.cls_summary_lbl.configure(
                text="Ingresa una dirección IPv4 válida (ej. 192.168.1.0 o 190.0.0.0/16).",
                text_color=COLORS["text_muted"],
            )
            self.cls_detail_lbl.configure(text="IP binaria: —", text_color=COLORS["text_muted"])

    def _on_calculate(self) -> None:
        try:
            ip_str, inline_prefix = self._parse_ip_input()
        except ValueError:
            messagebox.showerror("IP inválida", "El formato de IP/prefijo no es válido.")
            return

        mode: CalcMode = self.mode_var.get()  # type: ignore
        try:
            raw_val = self.val_entry.get().strip()
            if mode == "prefix":
                raw_val = raw_val.lstrip("/")
            val = int(raw_val)
        except ValueError:
            messagebox.showerror("Valor inválido", "Ingresa un número entero para Hosts, Subredes o Prefijo.")
            return

        override_raw = self.override_prefix_entry.get().strip().lstrip("/")
        try:
            override_prefix = int(override_raw) if override_raw else inline_prefix
        except ValueError:
            messagebox.showerror("Prefijo base inválido", "El campo 'Base /' debe ser un número entero (1 a 31).")
            return

        try:
            plan = calculate_subnets(
                ip_str=ip_str,
                mode=mode,
                value=val,
                respect_class_private_rules=self.rule_classic_var.get(),
                classful_minus_two=self.rule_classic_var.get(),
                override_base_prefix=override_prefix,
            )
        except Exception as exc:
            messagebox.showerror("Error en cálculo IP", str(exc))
            return

        self._plan = plan
        self._sub_page = 0
        self._host_page = 0

        tipo_short = plan.classification.tipo_red.split(" (")[0]
        clase_txt = f"{plan.classification.clase} · {tipo_short}"
        if plan.base_prefix != plan.classification.base_prefix:
            clase_txt = f"{clase_txt} (/{plan.base_prefix})"
        self.tile_clase.set_value(clase_txt)
        self.tile_mask.set_value(f"{plan.subnet_mask} (/{plan.new_prefix})")

        if plan.operation_kind == "supernetting":
            summary = plan.get_supernet_summary()
            self.tile_subredes.set_label("Redes agrupadas")
            self.tile_subredes.set_value(f"{plan.subnet_count:,} (/{plan.base_prefix})", COLORS["primary"])
            self.tile_hosts.set_label("Hosts (Superred)")
            self.tile_hosts.set_value(f"{summary.host_count:,}", COLORS["primary"])
            op_txt = (
                f"Supernetting (/{plan.base_prefix} → /{plan.new_prefix}, "
                f"{abs(plan.subnet_bits)} bits agrupados)"
            )
            self._selected_subnet_idx = 0
        elif plan.operation_kind == "single":
            self.tile_subredes.set_label("Redes")
            self.tile_subredes.set_value("1 (sin subdividir)", COLORS["primary"])
            self.tile_hosts.set_label("Hosts utilizables")
            self.tile_hosts.set_value(f"{plan.hosts_per_subnet:,}", COLORS["primary"])
            op_txt = f"Red única (/{plan.base_prefix} = /{plan.new_prefix})"
            self._selected_subnet_idx = 1
        else:
            self.tile_subredes.set_label("Subredes")
            self.tile_subredes.set_value(f"{plan.subnet_count:,}", COLORS["primary"])
            self.tile_hosts.set_label("Hosts / Subred")
            self.tile_hosts.set_value(f"{plan.hosts_per_subnet:,}", COLORS["primary"])
            op_txt = f"Subnetting (/{plan.base_prefix} → /{plan.new_prefix}, +{plan.subnet_bits} bits)"
            self._selected_subnet_idx = 1 if plan.subnet_count >= 1 else None

        self.bin_lbl.configure(text=f"{op_txt}   •   Máscara binaria: {plan.subnet_mask_bin}")

        self._render_subnets_page()
        if self._selected_subnet_idx is not None:
            self._select_subnet(self._selected_subnet_idx)

    def _render_subnets_page(self) -> None:
        for w in self.sub_list.winfo_children():
            w.destroy()
        if not self._plan:
            return

        total = self._plan.subnet_count
        start = self._sub_page * PAGE_SIZE + 1
        end = min(total, start + PAGE_SIZE - 1)
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)

        if self._plan.operation_kind == "supernetting":
            summary = self._plan.get_supernet_summary()
            self.sub_title.configure(
                text=f"Superred {summary.cidr} ({total:,} redes /{self._plan.base_prefix})"
            )
            is_sup_sel = self._selected_subnet_idx == 0
            ctk.CTkButton(
                self.sub_list,
                text=(
                    f"★ Superred completa: {summary.cidr}  "
                    f"({summary.host_count:,} hosts · Bcast: {summary.broadcast_ip})"
                ),
                font=FONTS["mono_sm"],
                anchor="w",
                height=28,
                fg_color=COLORS["primary"] if is_sup_sel else COLORS["secondary"],
                hover_color=COLORS["primary_hover"] if is_sup_sel else COLORS["secondary_hover"],
                text_color=COLORS["white"] if is_sup_sel else COLORS["text"],
                command=lambda: self._select_subnet(0),
            ).pack(fill="x", padx=2, pady=(2, 4))
        elif self._plan.operation_kind == "single":
            self.sub_title.configure(text="Red Única (sin subdividir)")
        else:
            self.sub_title.configure(text=f"Lista de Subredes ({total:,})")

        self.sub_page_lbl.configure(text=f"Pág. {self._sub_page + 1}/{total_pages} ({start}..{end})")
        self.sub_prev_btn.configure(state="normal" if self._sub_page > 0 else "disabled")
        self.sub_next_btn.configure(state="normal" if end < total else "disabled")

        for idx in range(start, end + 1):
            sub = self._plan.get_subnet(idx)
            is_sel = idx == self._selected_subnet_idx
            suffix = "Red agrupada" if self._plan.operation_kind == "supernetting" else f"Bcast: {sub.broadcast_ip}"
            btn = ctk.CTkButton(
                self.sub_list,
                text=f"{idx:>4}.  {sub.cidr:<20}  ({suffix})",
                font=FONTS["mono_sm"],
                anchor="w",
                height=26,
                fg_color=COLORS["primary"] if is_sel else "transparent",
                hover_color=COLORS["primary_hover"] if is_sel else COLORS["bg_card_hover"],
                text_color=COLORS["white"] if is_sel else COLORS["text"],
                command=lambda i=idx: self._select_subnet(i),
            )
            btn.pack(fill="x", padx=2, pady=1)

    def _page_subnets(self, delta: int) -> None:
        if not self._plan:
            return
        total_pages = max(1, (self._plan.subnet_count + PAGE_SIZE - 1) // PAGE_SIZE)
        self._sub_page = max(0, min(total_pages - 1, self._sub_page + delta))
        self._render_subnets_page()

    def _on_goto_subnet(self) -> None:
        if not self._plan:
            return
        try:
            idx = int(self.goto_entry.get().strip())
        except ValueError:
            return
        if self._plan.operation_kind == "supernetting" and idx == 0:
            self._select_subnet(0)
            return
        if not (1 <= idx <= self._plan.subnet_count):
            messagebox.showwarning("Fuera de rango", f"Elige una subred entre 1 y {self._plan.subnet_count}.")
            return
        self._sub_page = (idx - 1) // PAGE_SIZE
        self._select_subnet(idx)

    def _select_subnet(self, idx: int) -> None:
        self._selected_subnet_idx = idx
        self._host_page = 0
        self._render_subnets_page()
        self._render_hosts_page()

    def _current_host_total(self) -> int:
        if not self._plan or self._selected_subnet_idx is None:
            return 0
        if self._plan.operation_kind == "supernetting" and self._selected_subnet_idx == 0:
            return self._plan.get_supernet_summary().host_count
        return self._plan.get_subnet(self._selected_subnet_idx).host_count

    def _render_hosts_page(self) -> None:
        for w in self.host_list.winfo_children():
            w.destroy()
        if not self._plan or self._selected_subnet_idx is None:
            return

        is_full_sup = self._plan.operation_kind == "supernetting" and self._selected_subnet_idx == 0
        if is_full_sup:
            target = self._plan.get_supernet_summary()
            self.host_title.configure(text=f"Hosts de Superred: {target.cidr} ({target.host_count:,})")
            hosts = self._plan.get_subnet_hosts(
                1,
                start=self._host_page * PAGE_SIZE + 1,
                count=PAGE_SIZE,
                full_supernet=True,
            )
        else:
            target = self._plan.get_subnet(self._selected_subnet_idx)
            label_kind = "Red agrupada" if self._plan.operation_kind == "supernetting" else "Subred"
            self.host_title.configure(text=f"Hosts de {label_kind} #{target.index}: {target.cidr}")
            hosts = self._plan.get_subnet_hosts(
                self._selected_subnet_idx,
                start=self._host_page * PAGE_SIZE + 1,
                count=PAGE_SIZE,
                full_supernet=False,
            )

        total = target.host_count
        start = self._host_page * PAGE_SIZE + 1
        end = min(total, start + PAGE_SIZE - 1) if total > 0 else 0
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)

        self.host_page_lbl.configure(
            text=f"Pág. {self._host_page + 1}/{total_pages} ({start}..{end})" if total > 0 else "Sin hosts"
        )
        self.host_prev_btn.configure(state="normal" if self._host_page > 0 else "disabled")
        self.host_next_btn.configure(state="normal" if end < total else "disabled")

        for j, ip_str in hosts:
            ctk.CTkLabel(
                self.host_list,
                text=f"{j:>5}.  {ip_str} /{target.prefix}",
                font=FONTS["mono_sm"],
                text_color=COLORS["text"],
                anchor="w",
            ).pack(fill="x", padx=8, pady=1)

    def _page_hosts(self, delta: int) -> None:
        if not self._plan or self._selected_subnet_idx is None:
            return
        total = self._current_host_total()
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        self._host_page = max(0, min(total_pages - 1, self._host_page + delta))
        self._render_hosts_page()

    def _on_export_subnets(self) -> None:
        if not self._plan:
            return
        path = filedialog.asksaveasfilename(
            title="Guardar lista de subredes",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile=f"subredes_{self._plan.classification.ip}.txt",
        )
        if not path:
            return
        written = export_subnets_to_file(self._plan, path)
        extra = (
            f"\n(Acotado a {written:,} de {self._plan.subnet_count:,} subredes totales)."
            if written < self._plan.subnet_count
            else ""
        )
        messagebox.showinfo("Guardado", f"Se guardaron {written:,} subredes en:\n{path}{extra}")

    def _on_export_hosts(self) -> None:
        if not self._plan or self._selected_subnet_idx is None:
            return
        is_full_sup = self._plan.operation_kind == "supernetting" and self._selected_subnet_idx == 0
        sub_idx = 1 if is_full_sup else self._selected_subnet_idx
        default_name = (
            f"hosts_superred_{self._plan.classification.ip}.txt"
            if is_full_sup
            else f"hosts_subred_{sub_idx}.txt"
        )
        path = filedialog.asksaveasfilename(
            title="Guardar hosts",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile=default_name,
        )
        if not path:
            return
        total_hosts = self._current_host_total()
        written = export_hosts_to_file(self._plan, sub_idx, path, full_supernet=is_full_sup)
        extra = (
            f"\n(Acotado a {written:,} de {total_hosts:,} hosts totales)."
            if written < total_hosts
            else ""
        )
        messagebox.showinfo("Guardado", f"Se guardaron {written:,} hosts en:\n{path}{extra}")
