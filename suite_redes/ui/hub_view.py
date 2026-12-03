"""Menú principal con cuadrícula centrada de botones cuadrados con ícono."""

from __future__ import annotations

from typing import Callable, Optional
import customtkinter as ctk

from core.net_utils import NetworkInterface
from ui.theme import COLORS, FONTS, CardFrame


MINI_APPS = [
    {
        "key": "arp",
        "icon": "⇄",
        "title": "Protocolo ARP",
        "hint": "Tramas y 5 filtros",
    },
    {
        "key": "scanner",
        "icon": "◎",
        "title": "Scanner ARP",
        "hint": "Equipos en subred",
    },
    {
        "key": "ip_calc",
        "icon": "⊞",
        "title": "Calculadora IP",
        "hint": "Clases y subredes",
    },
    {
        "key": "llc",
        "icon": "▤",
        "title": "Analizador LLC",
        "hint": "Tramas 802.2 / HDLC",
    },
    {
        "key": "chat",
        "icon": "✉",
        "title": "Chat UDP / TCP",
        "hint": "UDP y TCP Srv/Cli",
    },
    {
        "key": "ping",
        "icon": "◉",
        "title": "Ping ICMP",
        "hint": "Echo Request / Reply",
    },
    {
        "key": "tracert",
        "icon": "⤴",
        "title": "Tracert",
        "hint": "Ruta por saltos TTL",
    },
    {
        "key": "port_scanner",
        "icon": "⛨",
        "title": "Scanner Puertos",
        "hint": "TCP · UDP · Local",
    },
]

TILE_SIZE = 158


class HubView(ctk.CTkFrame):
    """Pantalla principal con botones cuadrados compactos centrados en pantalla."""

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
        top.grid(row=0, column=0, sticky="ew", pady=(2, 10))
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
        net_bar.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        net_bar.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            net_bar,
            text="Red:",
            font=FONTS["body_bold"],
            text_color=COLORS["text_dim"],
        ).grid(row=0, column=0, padx=(14, 8), pady=(9, 4), sticky="w")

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
        self.iface_menu.grid(row=0, column=1, padx=4, pady=(9, 4), sticky="ew")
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
        ).grid(row=0, column=2, padx=(6, 14), pady=(9, 4), sticky="e")

        self.net_summary = ctk.CTkLabel(
            net_bar,
            text=self._format_iface_line(selected_iface),
            font=FONTS["mono_sm"],
            text_color=COLORS["text_dim"],
            anchor="w",
        )
        self.net_summary.grid(row=1, column=0, columnspan=3, padx=14, pady=(2, 9), sticky="w")

        # --- Escenario centrado con botones cuadrados compactos (4 x 2) ---
        center_stage = ctk.CTkFrame(self, fg_color="transparent")
        center_stage.grid(row=2, column=0, sticky="nsew")
        center_stage.grid_columnconfigure((0, 2), weight=1)
        center_stage.grid_columnconfigure(1, weight=0)
        center_stage.grid_rowconfigure((0, 2), weight=1)
        center_stage.grid_rowconfigure(1, weight=0)

        tiles_grid = ctk.CTkFrame(center_stage, fg_color="transparent")
        tiles_grid.grid(row=1, column=1)

        for idx, app in enumerate(MINI_APPS):
            r, c = divmod(idx, 4)
            tile = self._build_square_tile(tiles_grid, app)
            tile.grid(row=r, column=c, padx=8, pady=8)

        # --- Pie discreto ---
        ctk.CTkLabel(
            self,
            text="8 herramientas activas  ·  Capas 2, 3 y 4 (ARP, LLC, IP, ICMP, UDP y TCP)",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="center",
        ).grid(row=3, column=0, pady=(4, 0))

    @staticmethod
    def _format_iface_line(iface: Optional[NetworkInterface]) -> str:
        if not iface:
            return "Sin adaptador IPv4 activo"
        return (
            f"IP: {iface.ip}   |   MAC: {iface.mac}   |   "
            f"Máscara: {iface.mask} (/{iface.prefix})   |   Puerta de enlace: {iface.gateway}"
        )

    def _build_square_tile(self, parent, app: dict) -> ctk.CTkFrame:
        card = ctk.CTkFrame(
            parent,
            width=TILE_SIZE,
            height=TILE_SIZE,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=12,
            cursor="hand2",
        )
        card.pack_propagate(False)
        card.grid_propagate(False)

        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center")

        icon_box = ctk.CTkFrame(
            inner,
            width=50,
            height=50,
            corner_radius=12,
            fg_color=COLORS["accent_soft"],
            border_width=0,
        )
        icon_box.pack(pady=(0, 10))
        icon_box.pack_propagate(False)

        icon_lbl = ctk.CTkLabel(
            icon_box,
            text=app["icon"],
            font=("Segoe UI Symbol", 24, "bold"),
            text_color=COLORS["primary"],
        )
        icon_lbl.place(relx=0.5, rely=0.5, anchor="center")

        title_lbl = ctk.CTkLabel(
            inner,
            text=app["title"],
            font=FONTS["body_bold"],
            text_color=COLORS["text"],
            anchor="center",
        )
        title_lbl.pack(pady=(0, 2))

        hint_lbl = ctk.CTkLabel(
            inner,
            text=app["hint"],
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="center",
        )
        hint_lbl.pack()

        def _on_enter(_evt):
            card.configure(fg_color=COLORS["bg_card_hover"], border_color=COLORS["primary"])
            icon_box.configure(fg_color=COLORS["primary"])
            icon_lbl.configure(text_color=COLORS["white"])

        def _on_leave(_evt):
            card.configure(fg_color=COLORS["bg_card"], border_color=COLORS["border"])
            icon_box.configure(fg_color=COLORS["accent_soft"])
            icon_lbl.configure(text_color=COLORS["primary"])

        def _on_click(_evt):
            self._on_open_app(app["key"])

        for w in (card, inner, icon_box, icon_lbl, title_lbl, hint_lbl):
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
