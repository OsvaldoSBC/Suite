"""Sistema de diseño plano, cálido y sobrio para Suite de Redes."""

from __future__ import annotations

import customtkinter as ctk


# Paleta plana cálida y sobria (papel crema + arena + terracota mate)
COLORS = {
    "bg_app": "#F3EDE4",         # Fondo general crema cálido
    "bg_card": "#FAF7F2",        # Superficie de tarjetas plana
    "bg_card_hover": "#EBE3D8",  # Hover sutil uniforme
    "bg_inset": "#EAE2D7",       # Inputs, listas y áreas de texto
    "border": "#DDD4C8",         # Borde único discreto (sin colores llamativos)
    "primary": "#7A3E3E",        # Terracota / vino mate para acción principal
    "primary_hover": "#633131",
    "secondary": "#E2D9CE",      # Botones secundarios sólidos
    "secondary_hover": "#D5C9BB",
    "accent": "#7A3E3E",         # Un solo acento cálido en toda la app
    "accent_soft": "#EFE4E1",    # Fondo suave del mismo tono cálido
    "success": "#2D6A4F",
    "success_bg": "#E4EFE9",
    "warning": "#8A5A19",
    "warning_bg": "#F3E9D8",
    "danger": "#9B3434",
    "danger_bg": "#F2E2E2",
    "text": "#28231F",           # Carbón cálido
    "text_dim": "#5C534B",       # Texto secundario
    "text_muted": "#8A7F75",     # Texto discreto
    "white": "#FFFFFF",
}

FONTS = {
    "title_xl": ("Segoe UI", 22, "bold"),
    "title_lg": ("Segoe UI", 17, "bold"),
    "title_md": ("Segoe UI", 14, "bold"),
    "body": ("Segoe UI", 13),
    "body_bold": ("Segoe UI", 13, "bold"),
    "small": ("Segoe UI", 11),
    "small_bold": ("Segoe UI", 11, "bold"),
    "mono": ("Consolas", 12),
    "mono_bold": ("Consolas", 12, "bold"),
    "mono_sm": ("Consolas", 11),
}


def setup_appearance() -> None:
    """Configura el tema claro plano global."""
    ctk.set_appearance_mode("light")


class CardFrame(ctk.CTkFrame):
    """Contenedor plano con borde sutil uniforme."""

    def __init__(self, master, **kwargs):
        kwargs.setdefault("fg_color", COLORS["bg_card"])
        kwargs.setdefault("border_color", COLORS["border"])
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("corner_radius", 8)
        super().__init__(master, **kwargs)


class MetricTile(ctk.CTkFrame):
    """Bloque plano y limpio para mostrar un dato clave sin adornos."""

    def __init__(self, master, label: str, value: str = "—", accent: str | None = None, **kwargs):
        super().__init__(
            master,
            fg_color=COLORS["bg_inset"],
            border_width=0,
            corner_radius=6,
            **kwargs,
        )
        self.lbl = ctk.CTkLabel(
            self,
            text=label,
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="w",
        )
        self.lbl.pack(fill="x", padx=10, pady=(6, 0))

        self.val = ctk.CTkLabel(
            self,
            text=value,
            font=FONTS["mono_bold"],
            text_color=accent or COLORS["text"],
            anchor="w",
        )
        self.val.pack(fill="x", padx=10, pady=(1, 7))

    def set_label(self, label: str) -> None:
        self.lbl.configure(text=label)

    def set_value(self, value: str, color: str | None = None) -> None:
        self.val.configure(text=value, text_color=color or COLORS["text"])


class MiniAppHeader(ctk.CTkFrame):
    """Encabezado plano unificado para cada mini app con botón de regreso."""

    def __init__(self, master, title: str, subtitle: str, badge_text: str, on_back, back_text: str = "← Menú", **kwargs):
        super().__init__(
            master,
            fg_color=COLORS["bg_card"],
            border_color=COLORS["border"],
            border_width=1,
            corner_radius=8,
            **kwargs,
        )
        self.grid_columnconfigure(1, weight=1)

        ctk.CTkButton(
            self,
            text=back_text,
            width=88,
            height=32,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["body_bold"],
            command=on_back,
        ).grid(row=0, column=0, padx=(12, 14), pady=10, sticky="w")

        title_box = ctk.CTkFrame(self, fg_color="transparent")
        title_box.grid(row=0, column=1, pady=8, sticky="w")
        ctk.CTkLabel(
            title_box,
            text=title,
            font=FONTS["title_lg"],
            text_color=COLORS["text"],
            anchor="w",
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_box,
            text=subtitle,
            font=FONTS["small"],
            text_color=COLORS["text_dim"],
            anchor="w",
        ).pack(anchor="w")

        self.badge = ctk.CTkLabel(
            self,
            text=badge_text,
            font=FONTS["mono_sm"],
            text_color=COLORS["text_dim"],
            fg_color=COLORS["bg_inset"],
            corner_radius=6,
            padx=10,
            pady=5,
        )
        self.badge.grid(row=0, column=2, padx=12, pady=10, sticky="e")

    def set_badge(self, text: str) -> None:
        self.badge.configure(text=text)


def create_tabview(master) -> ctk.CTkTabview:
    """Crea un CTkTabview con la paleta plana y cálida unificada."""
    return ctk.CTkTabview(
        master,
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


def create_mono_textbox(master, wrap: str = "none") -> ctk.CTkTextbox:
    """Crea un cuadro de texto monoespaciado de solo lectura/registro."""
    return ctk.CTkTextbox(
        master,
        font=FONTS["mono"],
        fg_color=COLORS["bg_inset"],
        text_color=COLORS["text"],
        border_width=0,
        corner_radius=6,
        wrap=wrap,
    )


def set_textbox_content(box: ctk.CTkTextbox, content: str) -> None:
    """Reemplaza de manera segura el contenido de un CTkTextbox."""
    box.configure(state="normal")
    box.delete("1.0", "end")
    box.insert("1.0", content)
    box.configure(state="disabled")
