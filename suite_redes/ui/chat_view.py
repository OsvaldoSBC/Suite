"""Mini app: Chat UDP y TCP (Servidor / Cliente) con inspección de paquetes."""

from __future__ import annotations

from datetime import datetime
import queue
from tkinter import filedialog, messagebox
from typing import Optional
import customtkinter as ctk

from core.arp_proto import format_hex_dump
from core.net_utils import NetworkInterface
from core.port_scanner import describe_tcp_packet_fields
from core.tcp_chat import TcpChatClient, TcpChatServer
from core.udp_chat import (
    ChatMessage,
    UdpChatNode,
    compute_subnet_broadcast,
    describe_udp_packet_fields,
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


class ChatView(ctk.CTkFrame):
    """Vista de Chat unificada con modos UDP, TCP Servidor y TCP Cliente."""

    def __init__(self, master, get_iface, on_back, is_child_window: bool = False, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.get_iface = get_iface
        self._is_child_window = is_child_window
        self._udp_node = UdpChatNode()
        self._tcp_server = TcpChatServer()
        self._tcp_client = TcpChatClient()
        self._messages: list[ChatMessage] = []
        self._sent_count = 0
        self._recv_count = 0
        self._incoming_queue: queue.SimpleQueue[tuple[str, object]] = queue.SimpleQueue()
        self._poll_job: Optional[str] = None
        self._mode = "UDP"
        self._child_windows: list[tuple[ctk.CTkToplevel, "ChatView"]] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(3, weight=1)

        iface: Optional[NetworkInterface] = self.get_iface()
        badge = f"{iface.ip}  |  UDP / TCP" if iface else "UDP / TCP"

        self.header = MiniAppHeader(
            self,
            title="Chat UDP / TCP",
            subtitle="Mensajería por datagramas UDP (unicast/broadcast) o flujo TCP (Servidor / Cliente)",
            badge_text=badge,
            on_back=on_back,
            back_text="✕ Cerrar" if is_child_window else "← Menú",
        )
        self.header.grid(row=0, column=0, sticky="ew", pady=(0, 10))

        # --- Controles ---
        ctrl = CardFrame(self)
        ctrl.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        ctrl.grid_columnconfigure(2, weight=1)
        ctrl.grid_columnconfigure(6, weight=1)

        # Fila 0: Modo + Alias + Exportar
        top_mode = ctk.CTkFrame(ctrl, fg_color="transparent")
        top_mode.grid(row=0, column=0, columnspan=8, padx=14, pady=(10, 4), sticky="ew")
        top_mode.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(top_mode, text="Modo:", font=FONTS["small_bold"], text_color=COLORS["text"]).grid(
            row=0, column=0, padx=(0, 6), sticky="w"
        )
        self.mode_seg = ctk.CTkSegmentedButton(
            top_mode,
            values=["UDP", "TCP Servidor", "TCP Cliente"],
            font=FONTS["small_bold"],
            fg_color=COLORS["bg_inset"],
            selected_color=COLORS["primary"],
            selected_hover_color=COLORS["primary_hover"],
            unselected_color=COLORS["bg_inset"],
            unselected_hover_color=COLORS["secondary"],
            text_color=COLORS["text"],
            command=self._on_mode_change,
        )
        self.mode_seg.set("UDP")
        self.mode_seg.grid(row=0, column=1, padx=(0, 14), sticky="w")

        ctk.CTkLabel(top_mode, text="Alias:", font=FONTS["small_bold"], text_color=COLORS["text"]).grid(
            row=0, column=2, padx=(0, 6), sticky="w"
        )
        self.alias_entry = ctk.CTkEntry(
            top_mode,
            width=140,
            font=FONTS["body"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            corner_radius=6,
        )
        self.alias_entry.insert(0, "Usuario")
        self.alias_entry.grid(row=0, column=3, padx=(0, 12), sticky="w")

        self.prefix_alias_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            top_mode,
            text="Prefijar [Alias]",
            variable=self.prefix_alias_var,
            font=FONTS["small_bold"],
            text_color=COLORS["text"],
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
        ).grid(row=0, column=4, padx=(0, 12), sticky="e")

        ctk.CTkButton(
            top_mode,
            text="Exportar .txt",
            height=30,
            width=92,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_export,
        ).grid(row=0, column=5, padx=(0, 6), sticky="e")

        if not self._is_child_window:
            ctk.CTkButton(
                top_mode,
                text="+ Nueva Ventana",
                height=30,
                width=124,
                corner_radius=6,
                fg_color=COLORS["primary"],
                hover_color=COLORS["primary_hover"],
                text_color=COLORS["white"],
                font=FONTS["small_bold"],
                command=self._on_open_second_window,
            ).grid(row=0, column=6, sticky="e")

        # Fila 1: Configuración local y botón de acción principal
        local_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        local_row.grid(row=1, column=0, columnspan=8, padx=14, pady=(2, 4), sticky="ew")
        local_row.grid_columnconfigure(3, weight=1)

        ctk.CTkLabel(local_row, text="Puerto local:", font=FONTS["small_bold"], text_color=COLORS["text"]).grid(
            row=0, column=0, padx=(0, 6), sticky="w"
        )
        self.local_port_entry = ctk.CTkEntry(
            local_row, width=78, font=FONTS["mono_bold"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.local_port_entry.insert(0, "5000")
        self.local_port_entry.grid(row=0, column=1, padx=(0, 14))

        ctk.CTkLabel(local_row, text="Escuchar en:", font=FONTS["small_bold"], text_color=COLORS["text"]).grid(
            row=0, column=2, padx=(0, 6), sticky="w"
        )
        self.bind_menu = ctk.CTkOptionMenu(
            local_row,
            values=self._bind_choices(iface),
            fg_color=COLORS["bg_inset"],
            button_color=COLORS["secondary"],
            button_hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            dropdown_fg_color=COLORS["bg_card"],
            dropdown_hover_color=COLORS["bg_card_hover"],
            dropdown_text_color=COLORS["text"],
            font=FONTS["mono_sm"],
            height=30,
            corner_radius=6,
        )
        self.bind_menu.grid(row=0, column=3, padx=(0, 12), sticky="ew")

        self.action_btn = ctk.CTkButton(
            local_row,
            text="Iniciar Escucha",
            height=32,
            width=142,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_toggle_active,
        )
        self.action_btn.grid(row=0, column=4, sticky="e")

        # Fila 2: Destino / Servidor remoto
        net_row = ctk.CTkFrame(ctrl, fg_color="transparent")
        net_row.grid(row=2, column=0, columnspan=8, padx=14, pady=(2, 10), sticky="ew")
        net_row.grid_columnconfigure(1, weight=1)

        self.dst_ip_lbl = ctk.CTkLabel(net_row, text="IP Destino:", font=FONTS["small_bold"], text_color=COLORS["text"])
        self.dst_ip_lbl.grid(row=0, column=0, padx=(0, 6), sticky="w")
        self.dst_ip_entry = ctk.CTkEntry(
            net_row, font=FONTS["mono_bold"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.dst_ip_entry.insert(0, "127.0.0.1")
        self.dst_ip_entry.grid(row=0, column=1, padx=(0, 12), sticky="ew")

        self.dst_port_lbl = ctk.CTkLabel(net_row, text="Puerto dest.:", font=FONTS["small_bold"], text_color=COLORS["text"])
        self.dst_port_lbl.grid(row=0, column=2, padx=(0, 6), sticky="w")
        self.dst_port_entry = ctk.CTkEntry(
            net_row, width=78, font=FONTS["mono_bold"], fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"], border_width=1, text_color=COLORS["text"], corner_radius=6,
        )
        self.dst_port_entry.insert(0, "5000")
        self.dst_port_entry.grid(row=0, column=3, padx=(0, 10))

        self.btn_localhost = ctk.CTkButton(
            net_row, text="Localhost", width=82, height=30, corner_radius=6,
            fg_color=COLORS["secondary"], hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"], font=FONTS["small_bold"],
            command=self._set_localhost_target,
        )
        self.btn_localhost.grid(row=0, column=4, padx=(0, 6))

        self.btn_bcast = ctk.CTkButton(
            net_row, text="Broadcast LAN", width=106, height=30, corner_radius=6,
            fg_color=COLORS["secondary"], hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"], font=FONTS["small_bold"],
            command=self._set_broadcast_target,
        )
        self.btn_bcast.grid(row=0, column=5)

        # --- Métricas ---
        metrics = ctk.CTkFrame(self, fg_color="transparent")
        metrics.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        metrics.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.tile_status = MetricTile(metrics, "Estado Socket", "Detenido")
        self.tile_status.grid(row=0, column=0, padx=(0, 5), sticky="ew")
        self.tile_port = MetricTile(metrics, "Puerto / Conexión", "—")
        self.tile_port.grid(row=0, column=1, padx=5, sticky="ew")
        self.tile_counts = MetricTile(metrics, "Enviados / Recibidos", "0 / 0", COLORS["primary"])
        self.tile_counts.grid(row=0, column=2, padx=5, sticky="ew")
        self.tile_last = MetricTile(metrics, "Último Paquete", "—")
        self.tile_last.grid(row=0, column=3, padx=(5, 0), sticky="ew")

        # --- Pestañas ---
        self.tabs = create_tabview(self)
        self.tabs.grid(row=3, column=0, sticky="nsew")

        tab_chat = self.tabs.add("Sala de Chat")
        tab_pkt = self.tabs.add("Inspección de Paquete (UDP / TCP)")

        tab_chat.grid_columnconfigure(0, weight=1)
        tab_chat.grid_rowconfigure(0, weight=1)
        tab_pkt.grid_columnconfigure(0, weight=1)
        tab_pkt.grid_rowconfigure(0, weight=1)

        self.chat_log = create_mono_textbox(tab_chat, wrap="word")
        self.chat_log.grid(row=0, column=0, padx=8, pady=(8, 6), sticky="nsew")
        self.chat_log._textbox.tag_configure("out", foreground=COLORS["primary"])
        self.chat_log._textbox.tag_configure("in", foreground=COLORS["success"])
        self.chat_log._textbox.tag_configure("sys", foreground=COLORS["text_muted"])

        composer = ctk.CTkFrame(tab_chat, fg_color="transparent")
        composer.grid(row=1, column=0, padx=8, pady=(0, 8), sticky="ew")
        composer.grid_columnconfigure(0, weight=1)

        self.msg_entry = ctk.CTkEntry(
            composer,
            placeholder_text="Escribe un mensaje y pulsa Enter...",
            font=FONTS["body"],
            fg_color=COLORS["bg_inset"],
            border_color=COLORS["border"],
            border_width=1,
            text_color=COLORS["text"],
            height=36,
            corner_radius=6,
        )
        self.msg_entry.grid(row=0, column=0, padx=(0, 8), sticky="ew")
        self.msg_entry.bind("<Return>", lambda _e: self._on_send())

        self.send_btn = ctk.CTkButton(
            composer,
            text="Enviar",
            width=112,
            height=36,
            corner_radius=6,
            fg_color=COLORS["primary"],
            hover_color=COLORS["primary_hover"],
            text_color=COLORS["white"],
            font=FONTS["body_bold"],
            command=self._on_send,
        )
        self.send_btn.grid(row=0, column=1, padx=(0, 6))

        ctk.CTkButton(
            composer,
            text="Limpiar",
            width=78,
            height=36,
            corner_radius=6,
            fg_color=COLORS["secondary"],
            hover_color=COLORS["secondary_hover"],
            text_color=COLORS["text"],
            font=FONTS["small_bold"],
            command=self._on_clear,
        ).grid(row=0, column=2)

        self.txt_pkt = create_mono_textbox(tab_pkt)
        self.txt_pkt.grid(row=0, column=0, padx=8, pady=8, sticky="nsew")

        self._apply_mode_controls()
        self._append_system(
            "Modo UDP listo: pulsa 'Iniciar Escucha' para abrir tu puerto. "
            "También puedes cambiar arriba a 'TCP Servidor' o 'TCP Cliente'."
        )
        set_textbox_content(
            self.txt_pkt,
            "Envía o recibe un mensaje UDP o TCP para inspeccionar su encabezado IPv4 + Transporte + Payload.",
        )

    @staticmethod
    def _bind_choices(iface: Optional[NetworkInterface]) -> list[str]:
        choices = ["0.0.0.0 (Todas)", "127.0.0.1 (Localhost)"]
        if iface and iface.ip:
            choices.append(iface.ip)
        return choices

    def on_show(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        if iface:
            self.header.set_badge(f"{iface.ip}  |  UDP / TCP")
            self.bind_menu.configure(values=self._bind_choices(iface))

    def _stop_all_transports(self) -> None:
        if self._poll_job is not None:
            try:
                self.after_cancel(self._poll_job)
            except Exception:
                pass
            self._poll_job = None
        self._udp_node.stop()
        self._tcp_server.stop()
        self._tcp_client.stop()

    def cleanup(self) -> None:
        """Cierra sockets UDP/TCP activos y ventanas hijas al salir de la aplicación."""
        for win, child_view in list(self._child_windows):
            child_view.cleanup()
            try:
                if win.winfo_exists():
                    win.destroy()
            except Exception:
                pass
        self._child_windows.clear()
        self._stop_all_transports()

    def _on_open_second_window(self) -> None:
        """Abre otra ventana independiente de Chat preconfigurada para probar de inmediato."""
        idx = len(self._child_windows) + 2
        win = ctk.CTkToplevel(self)
        win.title(f"Suite de Redes — Chat #{idx}")
        win.geometry("960x640")
        win.minsize(860, 560)
        win.configure(fg_color=COLORS["bg_app"])
        win.grid_columnconfigure(0, weight=1)
        win.grid_rowconfigure(0, weight=1)

        def _close_child() -> None:
            child_view.cleanup()
            self._child_windows = [(w, v) for w, v in self._child_windows if w is not win]
            try:
                if win.winfo_exists():
                    win.destroy()
            except Exception:
                pass

        child_view = ChatView(
            win,
            get_iface=self.get_iface,
            on_back=_close_child,
            is_child_window=True,
        )
        child_view.grid(row=0, column=0, padx=16, pady=16, sticky="nsew")

        # Preconfiguración inteligente según cómo esté la ventana principal
        parent_port = self.local_port_entry.get().strip() or "5000"
        try:
            next_port = str(min(65535, int(parent_port) + idx - 1))
        except ValueError:
            next_port = "5001"

        child_view.alias_entry.delete(0, "end")
        child_view.alias_entry.insert(0, f"Usuario {idx}")

        if self._mode == "TCP Servidor":
            child_view.mode_seg.set("TCP Cliente")
            child_view._on_mode_change("TCP Cliente")
            child_view.dst_ip_entry.delete(0, "end")
            child_view.dst_ip_entry.insert(0, "127.0.0.1")
            child_view.dst_port_entry.delete(0, "end")
            child_view.dst_port_entry.insert(0, parent_port)
        else:
            child_view.local_port_entry.delete(0, "end")
            child_view.local_port_entry.insert(0, next_port)
            child_view.dst_ip_entry.delete(0, "end")
            child_view.dst_ip_entry.insert(0, "127.0.0.1")
            child_view.dst_port_entry.delete(0, "end")
            child_view.dst_port_entry.insert(0, parent_port)

        win.protocol("WM_DELETE_WINDOW", _close_child)
        self._child_windows.append((win, child_view))
        win.lift()
        win.focus_force()

    def _is_active(self) -> bool:
        if self._mode == "UDP":
            return self._udp_node.is_running
        if self._mode == "TCP Servidor":
            return self._tcp_server.is_running
        return self._tcp_client.is_connected

    def _on_mode_change(self, new_mode: str) -> None:
        if new_mode == self._mode:
            return
        if self._is_active():
            self._stop_all_transports()
            self._append_system(f"Se cerró la sesión anterior de {self._mode}.")
        self._mode = new_mode
        self._apply_mode_controls()
        self.tile_status.set_value("Detenido")
        self.tile_port.set_value("—")

    def _apply_mode_controls(self) -> None:
        if self._mode == "UDP":
            self.local_port_entry.configure(state="normal")
            self.bind_menu.configure(state="normal")
            self.dst_ip_entry.configure(state="normal")
            self.dst_port_entry.configure(state="normal")
            self.btn_localhost.configure(state="normal")
            self.btn_bcast.configure(state="normal")
            self.dst_ip_lbl.configure(text="IP Destino:")
            self.dst_port_lbl.configure(text="Puerto dest.:")
            self.action_btn.configure(text="Iniciar Escucha", fg_color=COLORS["primary"])
            self.send_btn.configure(text="Enviar UDP")
        elif self._mode == "TCP Servidor":
            self.local_port_entry.configure(state="normal")
            self.bind_menu.configure(state="normal")
            self.dst_ip_entry.configure(state="disabled")
            self.dst_port_entry.configure(state="disabled")
            self.btn_localhost.configure(state="disabled")
            self.btn_bcast.configure(state="disabled")
            self.dst_ip_lbl.configure(text="IP Destino:")
            self.dst_port_lbl.configure(text="Puerto dest.:")
            self.action_btn.configure(text="Iniciar Servidor", fg_color=COLORS["primary"])
            self.send_btn.configure(text="Enviar TCP")
        else:  # TCP Cliente
            self.local_port_entry.configure(state="disabled")
            self.bind_menu.configure(state="disabled")
            self.dst_ip_entry.configure(state="normal")
            self.dst_port_entry.configure(state="normal")
            self.btn_localhost.configure(state="normal")
            self.btn_bcast.configure(state="disabled")
            self.dst_ip_lbl.configure(text="IP Servidor:")
            self.dst_port_lbl.configure(text="Puerto Srv.:")
            self.action_btn.configure(text="Conectar TCP", fg_color=COLORS["primary"])
            self.send_btn.configure(text="Enviar TCP")

    def _poll_incoming(self) -> None:
        while True:
            try:
                kind, payload = self._incoming_queue.get_nowait()
            except queue.Empty:
                break
            if kind == "msg":
                self._on_incoming(payload)  # type: ignore[arg-type]
            elif kind == "peer":
                cnt, note = payload  # type: ignore[misc]
                self._append_system(note)
                if self._mode == "TCP Servidor" and self._tcp_server.is_running:
                    self.tile_status.set_value(f"Servidor ({cnt} cli.)", COLORS["success"])
            elif kind == "disc":
                self._append_system(str(payload))
                if self._mode == "TCP Cliente":
                    self.action_btn.configure(text="Conectar TCP", fg_color=COLORS["primary"])
                    self.tile_status.set_value("Desconectado", COLORS["warning"])
                    self.tile_port.set_value("—")
            elif kind == "err":
                self._append_system(f"Error socket: {payload}")

        if self._is_active():
            self._poll_job = self.after(50, self._poll_incoming)
        else:
            self._poll_job = None

    def _set_localhost_target(self) -> None:
        self.dst_ip_entry.delete(0, "end")
        self.dst_ip_entry.insert(0, "127.0.0.1")

    def _set_broadcast_target(self) -> None:
        iface: Optional[NetworkInterface] = self.get_iface()
        bcast = compute_subnet_broadcast(iface.ip, iface.mask) if iface else "255.255.255.255"
        self.dst_ip_entry.delete(0, "end")
        self.dst_ip_entry.insert(0, bcast)

    def _on_toggle_active(self) -> None:
        if self._is_active():
            self._stop_all_transports()
            self._apply_mode_controls()
            self.tile_status.set_value("Detenido")
            self.tile_port.set_value("—")
            self._append_system(f"Sesión {self._mode} cerrada.")
            return

        iface: Optional[NetworkInterface] = self.get_iface()
        display_ip = iface.ip if iface else "127.0.0.1"
        bind_choice = self.bind_menu.get().split(" ")[0].strip()

        if self._mode == "UDP":
            try:
                port = int(self.local_port_entry.get().strip())
                bound_port = self._udp_node.start(
                    local_port=port,
                    bind_ip=bind_choice,
                    local_display_ip=display_ip,
                    on_message=lambda m: self._incoming_queue.put(("msg", m)),
                    on_error=lambda err: self._incoming_queue.put(("err", err)),
                )
            except Exception as exc:
                messagebox.showerror("Error UDP", str(exc))
                return
            self.action_btn.configure(text="Detener Escucha", fg_color=COLORS["danger"])
            self.tile_status.set_value("UDP Escuchando", COLORS["success"])
            self.tile_port.set_value(f"{bind_choice}:{bound_port}", COLORS["success"])
            self._append_system(f"Escuchando UDP en {bind_choice}:{bound_port} (SO_BROADCAST activo).")
            self._poll_job = self.after(50, self._poll_incoming)

        elif self._mode == "TCP Servidor":
            try:
                port = int(self.local_port_entry.get().strip())
                bound_port = self._tcp_server.start(
                    local_port=port,
                    bind_ip=bind_choice,
                    local_display_ip=display_ip,
                    on_message=lambda m: self._incoming_queue.put(("msg", m)),
                    on_peer_event=lambda cnt, note: self._incoming_queue.put(("peer", (cnt, note))),
                    on_error=lambda err: self._incoming_queue.put(("err", err)),
                )
            except Exception as exc:
                messagebox.showerror("Error Servidor TCP", str(exc))
                return
            self.action_btn.configure(text="Detener Servidor", fg_color=COLORS["danger"])
            self.tile_status.set_value("Servidor (0 cli.)", COLORS["success"])
            self.tile_port.set_value(f"TCP {bind_choice}:{bound_port}", COLORS["success"])
            self._append_system(f"Servidor TCP escuchando en {bind_choice}:{bound_port}. Esperando clientes...")
            self._poll_job = self.after(50, self._poll_incoming)

        else:  # TCP Cliente
            srv_ip = self.dst_ip_entry.get().strip()
            try:
                srv_port = int(self.dst_port_entry.get().strip())
                loc_ip, loc_port = self._tcp_client.connect(
                    target_ip=srv_ip,
                    target_port=srv_port,
                    local_display_ip=display_ip,
                    on_message=lambda m: self._incoming_queue.put(("msg", m)),
                    on_disconnect=lambda reason: self._incoming_queue.put(("disc", reason)),
                    on_error=lambda err: self._incoming_queue.put(("err", err)),
                )
            except Exception as exc:
                messagebox.showerror("No se pudo conectar por TCP", str(exc))
                return
            self.action_btn.configure(text="Desconectar", fg_color=COLORS["danger"])
            self.tile_status.set_value("TCP Conectado", COLORS["success"])
            self.tile_port.set_value(f"{loc_ip}:{loc_port} -> {srv_ip}:{srv_port}", COLORS["success"])
            self._append_system(f"Conectado por TCP a {srv_ip}:{srv_port} desde puerto local {loc_port}.")
            self._poll_job = self.after(50, self._poll_incoming)

    def _on_send(self) -> None:
        if not self._is_active():
            self._on_toggle_active()
            if not self._is_active():
                return

        text = self.msg_entry.get().strip()
        if not text:
            return
        alias = self.alias_entry.get()
        include_alias = bool(self.prefix_alias_var.get())

        try:
            if self._mode == "UDP":
                dst_ip = self.dst_ip_entry.get().strip()
                dst_port = int(self.dst_port_entry.get().strip())
                msg = self._udp_node.send_message(dst_ip, dst_port, text, alias=alias, include_alias=include_alias)
            elif self._mode == "TCP Servidor":
                msg = self._tcp_server.send_message(text, alias=alias, include_alias=include_alias)
            else:
                msg = self._tcp_client.send_message(text, alias=alias, include_alias=include_alias)
        except Exception as exc:
            messagebox.showerror(f"Error al enviar ({self._mode})", str(exc))
            return

        self.msg_entry.delete(0, "end")
        self._sent_count += 1
        self._record_message(msg)

    def _on_incoming(self, msg: ChatMessage) -> None:
        self._recv_count += 1
        self._record_message(msg)

    def _record_message(self, msg: ChatMessage) -> None:
        self._messages.append(msg)
        self.tile_counts.set_value(f"{self._sent_count} / {self._recv_count}", COLORS["primary"])
        self.tile_last.set_value(f"{len(msg.raw_bytes)} B ({msg.protocol} {msg.direction})")

        if msg.direction == "OUT":
            line = (
                f"[{msg.timestamp}] [{msg.protocol}] TÚ ({msg.src_ip}:{msg.src_port}) -> "
                f"{msg.dst_ip}:{msg.dst_port} ({len(msg.raw_bytes)} B): {msg.text}\n"
            )
            tag = "out"
        else:
            line = (
                f"[{msg.timestamp}] [{msg.protocol}] {msg.src_ip}:{msg.src_port} -> "
                f"TÚ ({len(msg.raw_bytes)} B): {msg.text}\n"
            )
            tag = "in"

        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", line, tag)
        self.chat_log.configure(state="disabled")
        self.chat_log.see("end")

        self._render_packet_inspection(msg)

    def _append_system(self, text: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.chat_log.configure(state="normal")
        self.chat_log.insert("end", f"[{ts}] [SISTEMA] {text}\n", "sys")
        self.chat_log.configure(state="disabled")
        self.chat_log.see("end")

    def _render_packet_inspection(self, msg: ChatMessage) -> None:
        direction_lbl = "PAQUETE ENVIADO" if msg.direction == "OUT" else "PAQUETE RECIBIDO"
        hdr_title = "IPv4 20 B + UDP 8 B + PAYLOAD" if msg.protocol == "UDP" else "IPv4 20 B + TCP 20 B + PAYLOAD"
        fields = (
            describe_udp_packet_fields(msg.ip_packet)
            if msg.protocol == "UDP"
            else describe_tcp_packet_fields(msg.ip_packet)
        )
        lines = [
            f"[{msg.protocol}] {direction_lbl} — {msg.src_ip}:{msg.src_port} -> {msg.dst_ip}:{msg.dst_port}",
            "-" * 74,
            format_hex_dump(msg.ip_packet),
            "",
            f"CAMPOS BYTE A BYTE ({hdr_title})",
            "-" * 74,
        ]
        for rng, name, val in fields:
            lines.append(f"Bytes {rng:<7} | {name:<28} | {val}")
        set_textbox_content(self.txt_pkt, "\n".join(lines))

    def _on_clear(self) -> None:
        self._messages.clear()
        self._sent_count = 0
        self._recv_count = 0
        self.tile_counts.set_value("0 / 0", COLORS["primary"])
        self.tile_last.set_value("—")
        set_textbox_content(self.chat_log, "")
        self._append_system("Historial limpiado.")

    def _on_export(self) -> None:
        content = self.chat_log.get("1.0", "end").strip()
        if not content:
            messagebox.showinfo("Sin mensajes", "No hay mensajes en el chat para exportar.")
            return
        path = filedialog.asksaveasfilename(
            title="Guardar historial de Chat",
            defaultextension=".txt",
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
            initialfile="chat_redes_historial.txt",
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(content + "\n")
        messagebox.showinfo("Guardado", f"Historial guardado en:\n{path}")
