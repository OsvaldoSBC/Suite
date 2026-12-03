"""Punto de entrada de la Suite de Redes (Hub principal con mini apps internas)."""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Optional

try:
    import customtkinter as ctk
except ModuleNotFoundError:
    _venv_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv", "Scripts", "python.exe")
    if (
        __name__ == "__main__"
        and os.path.isfile(_venv_py)
        and os.path.normcase(os.path.abspath(sys.executable)) != os.path.normcase(os.path.abspath(_venv_py))
    ):
        raise SystemExit(subprocess.call([_venv_py, os.path.abspath(__file__), *sys.argv[1:]]))
    raise

from core.net_utils import NetworkInterface, list_active_interfaces
from ui.arp_view import ArpView
from ui.chat_view import ChatView
from ui.hub_view import HubView
from ui.ip_calc_view import IpCalcView
from ui.llc_view import LlcView
from ui.ping_view import PingView
from ui.port_scanner_view import PortScannerView
from ui.scanner_view import ScannerView
from ui.theme import COLORS, setup_appearance
from ui.tracert_view import TracertView


class SuiteRedesApp(ctk.CTk):
    """Ventana principal de la aplicación con navegación Hub <-> Mini Apps."""

    def __init__(self) -> None:
        super().__init__()
        setup_appearance()

        self.title("Suite de Redes")
        self.geometry("1040x690")
        self.minsize(920, 620)
        self.configure(fg_color=COLORS["bg_app"])

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.interfaces: list[NetworkInterface] = list_active_interfaces()
        self.selected_iface: Optional[NetworkInterface] = (
            self.interfaces[0] if self.interfaces else None
        )

        self.container = ctk.CTkFrame(self, fg_color="transparent")
        self.container.grid(row=0, column=0, padx=18, pady=18, sticky="nsew")
        self.container.grid_columnconfigure(0, weight=1)
        self.container.grid_rowconfigure(0, weight=1)

        self.hub_view = HubView(
            self.container,
            interfaces=self.interfaces,
            selected_iface=self.selected_iface,
            on_select_iface=self._on_select_iface,
            on_refresh_ifaces=self._on_refresh_ifaces,
            on_open_app=self._open_view,
        )

        self.views: dict[str, ctk.CTkFrame] = {
            "hub": self.hub_view,
            "arp": ArpView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "scanner": ScannerView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "ip_calc": IpCalcView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "llc": LlcView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "chat": ChatView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "ping": PingView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "tracert": TracertView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
            "port_scanner": PortScannerView(self.container, self.get_selected_iface, lambda: self._open_view("hub")),
        }

        for v in self.views.values():
            v.grid(row=0, column=0, sticky="nsew")

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._open_view("hub")

    def get_selected_iface(self) -> Optional[NetworkInterface]:
        return self.selected_iface

    def _on_select_iface(self, label: str) -> None:
        for iface in self.interfaces:
            if iface.label == label:
                self.selected_iface = iface
                break
        self.hub_view.update_interfaces(self.interfaces, self.selected_iface)

    def _on_refresh_ifaces(self) -> None:
        self.interfaces = list_active_interfaces()
        prev_name = self.selected_iface.name if self.selected_iface else None
        self.selected_iface = next(
            (i for i in self.interfaces if i.name == prev_name),
            self.interfaces[0] if self.interfaces else None,
        )
        self.hub_view.update_interfaces(self.interfaces, self.selected_iface)

    def _open_view(self, key: str) -> None:
        view = self.views[key]
        if hasattr(view, "on_show"):
            view.on_show()
        view.tkraise()

    def _on_close(self) -> None:
        for view in self.views.values():
            if hasattr(view, "cleanup"):
                view.cleanup()
            if hasattr(view, "_on_stop"):
                view._on_stop()
        self.destroy()


def main() -> None:
    app = SuiteRedesApp()
    app.mainloop()


if __name__ == "__main__":
    main()
