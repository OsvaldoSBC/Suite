"""Menú principal simple, plano y cálido con acceso directo a cada mini app."""

from __future__ import annotations

from typing import Callable, Optional
import customtkinter as ctk

from core.net_utils import NetworkInterface
from ui.theme import COLORS, FONTS, CardFrame


MINI_APPS = [
    {
        "key": "arp",
        "title": "Protocolo ARP",
        "desc": "Resuelve la MAC de una IP, arma las tramas byte a byte y valida los 5 filtros.",
    },
    {
        "key": "scanner",
        "title": "Scanner ARP",
        "desc": "Escanea equipos activos en tu red local y exporta la tabla IP y MAC.",
    },
    {
        "key": "ip_calc",
        "title": "Calculadora IP",
        "desc": "Identifica clase o red privada y calcula subredes, máscara y hosts.",
    },
    {
        "key": "llc",
        "title": "Analizador LLC",
        "desc": "Decodifica tramas Ethernet 802.3 / LLC (DSAP, SSAP y campo Control).",
    },
]


class HubView(ctk.CTkFrame):
    """Pantalla principal limpia con 4 botones planos para las mini apps."""

    def __init__(
        self,
        master,
        interfaces: list[NetworkInterface],
        selected_iface: Optional[NetworkInterface],
        on_select_iface: Callable[[str], None],
        on_refresh_ifaces: Callable[[], None],
        on_open_app: Callable[[str], None],
        **kwargs,
    ):
        super().__init__(master, fg_color="transparent", **kwargs)
        self._on_open_app = on_open_app
        self._on_select_iface = on_select_iface
        self._interfaces = interfaces

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # --- Cabecera simple ---
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(4, 14))
        top.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            top,
            text="Suite de Redes",
            font=FONTS["title_xl"],
            text_color=COLORS["text"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            top,
            text="Elige una herramienta para abrirla",
            font=FONTS["body"],
            text_color=COLORS["text_dim"],
            anchor="w",
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        # --- Barra de interfaz compacta y plana ---
        net_bar = CardFrame(self)
        net_bar.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        net_bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            net_bar,
            text="Red:",
            font=FONTS["body_bold"],
            text_color=COLORS["text_dim"],
        ).grid(row=0, column=0, padx=(14, 8), pady=(10, 4), sticky="w")

        labels = [i.label for i in interfaces] or ["Sin interfaces IPv4 activas"]
        self.iface_menu = ctk.CTkOptionMenu(
            net_bar,
            values=labels,
            command=self._on_select_iface,
            fg_color=COLORS["bg_inset"],
            button_color=COLORS["secondary"],
            button_hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text"],
            font=FONTS["body"],
            height=30,
            corner_radius=6,
        )
        self.iface_menu.grid(row=0, column=1, padx=4, pady=(10, 4), sticky="ew")
        if selected_iface:
            self.iface_menu.set(selected_iface.label)

        ctk.CTkButton(
            net_bar,
            text="Actualizar",
            width=92,
            height=30,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=on_refresh_ifaces,
        ).grid(row=0, column=2, padx=(6, 14), pady=(10, 4), sticky="e")

        self.net_summary = ctk.CTkLabel(
            net_bar,
            text=self._format_iface_line(selected_iface),
            font=FONTS["mono_sm"],
            text_color=COLORS["text_dim"],
            anchor="w",
        )
        self.net_summary.grid(row=1, column=0, columnspan=3, padx=14, pady=(2, 10), sticky="w")

        # --- Cuadrícula 2x2 de botones planos y uniformes ---
        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.grid(row=2, column=0, sticky="nsew", pady=(0, 12))
        grid.grid_columnconfigure((0, 1), weight=1, uniform="col")
        grid.grid_rowconfigure((0, 1), weight=1, uniform="row")

        for idx, app in enumerate(MINI_APPS):
            r, c = divmod(idx, 2)
            card = self._build_app_button(grid, app)
            pad_r = (0, 7) if c == 0 else (7, 0)
            pad_b = (0, 7) if r == 0 else (7, 0)
            card.grid(row=r, column=c, padx=pad_r, pady=pad_b, sticky="nsew")

        # --- Pie discreto ---
        ctk.CTkLabel(
            self,
            text="Próximamente: Chat  ·  Ping  ·  Tracert  ·  Scanner de Puertos",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="center",
        ).grid(row=3, column=0, pady=(2, 0))

    @staticmethod
    def _format_iface_line(iface: Optional[NetworkInterface]) -> str:
        if not iface:
            return "Sin adaptador IPv4 activo"
        return (
            f"IP: {iface.ip}   |   MAC: {iface.mac}   |   "
            f"Máscara: {iface.mask} (/{iface.prefix})   |   Puerta de enlace: {iface.gateway}"
        )

    def _build_app_button(self, parent, app: dict) -> ctk.CTkFrame:
        card = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=10,
            cursor="hand2",
        )
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(1, weight=1)

        title_lbl = ctk.CTkLabel(
            card,
            text=app["title"],
            font=("Segoe UI", 19, "bold"),
            text_color=COLORS["text"],
            anchor="w",
        )
        title_lbl.grid(row=0, column=0, padx=20, pady=(20, 6), sticky="w")

        desc_lbl = ctk.CTkLabel(
            card,
            text=app["desc"],
            font=FONTS["body"],
            text_color=COLORS["text_dim"],
            anchor="nw",
            justify="left",
            wraplength=390,
        )
        desc_lbl.grid(row=1, column=0, padx=20, pady=(0, 12), sticky="nsew")

        open_btn = ctk.CTkButton(
            card,
            text="Abrir",
            width=96,
            height=34,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=lambda k=app["key"]: self._on_open_app(k),
        )
        open_btn.grid(row=2, column=0, padx=20, pady=(0, 18), sticky="w")

        def _on_enter(_evt):
            card.configure(fg_color=COLORS["bg_card_hover"])

        def _on_leave(_evt):
            card.configure(fg_color=COLORS["bg_card"])

        def _on_click(_evt):
            self._on_open_app(app["key"])

        for w in (card, title_lbl, desc_lbl):
            w.bind("<Enter>", _on_enter)
            w.bind("<Leave>", _on_leave)
            w.bind("<Button-1>", _on_click)

        return card

    def update_interfaces(
        self,
        interfaces: list[NetworkInterface],
        selected_iface: Optional[NetworkInterface],
    ) -> None:
        self._interfaces = interfaces
        labels = [i.label for i in interfaces] or ["Sin interfaces IPv4 activas"]
        self.iface_menu.configure(values=labels)
        if selected_iface:
            self.iface_menu.set(selected_iface.label)
        else:
            self.iface_menu.set(labels[0])
        self.net_summary.configure(text=self._format_iface_line(selected_iface))
