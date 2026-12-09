"""
Scan Dashboard – real-time scan output, host/port table, and session
persistence.  The dashboard drives nmap via subprocess in a background thread
and streams events to the GUI through a thread-safe queue.

Layout
──────
┌────────────────────────────────────────────────────────────────┐
│ [target input]  [preset ▼]  [ports]  [▶ Run]  [📂 Load]  [💾 Save] │
├─────────────────┬──────────────────────────────────────────────┤
│  Hosts table    │  Port / service detail for selected host      │
│  (filterable)   │                                              │
├─────────────────┴──────────────────────────────────────────────┤
│  Live output log (scrolling text)                              │
└────────────────────────────────────────────────────────────────┘
"""
from __future__ import annotations

import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import tkinter as tk
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import customtkinter as ctk

from gui.styles import (
    ACCENT, ACCENT_HOVER, BG_CARD, BG_SECONDARY, BTN_CORNER, CARD_CORNER,
    FONT_H1, FONT_H2, FONT_MONO_SM, FONT_SMALL, PAD, PAD_S,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SUCCESS,
)
from redscan.conflict_manager import ConflictManager, _INFO as _ConflictInfo
from redscan.preset_io import _community_store
from redscan.preset_library import PRESET_CATALOGUE, ScanPreset, get_by_key
from redscan.reporting import generate_html_report, generate_markdown_report
from redscan.utils import atomic_write_text, is_privileged_user

_OPEN_PORT_RE = re.compile(r"(?P<port>\d+)/(?P<proto>tcp|udp)\s+open\s+(?P<service>\S+)(?:\s+(?P<version>.*))?")
_HOST_RE = re.compile(r"Nmap scan report for (.+)")
_OS_RE = re.compile(r"OS details?: (.+)")

# Shared conflict manager instance (stateless, safe to share)
_conflict_manager = ConflictManager()

# Path to user-saved Command-Factory presets.
_USER_PRESETS_PATH = Path.home() / ".redscan_presets.json"

# Optional XML enrichment via the root-level xml_parser module.
# The module lives alongside this package so a sys.path lookup is needed when
# running from an installed location rather than directly from the source root.
try:
    from xml_parser import parse_nmap_xml as _parse_nmap_xml  # type: ignore[import]
    _XML_PARSER_AVAILABLE = True
except ImportError:
    import sys as _sys
    _sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    try:
        from xml_parser import parse_nmap_xml as _parse_nmap_xml  # type: ignore[import]
        _XML_PARSER_AVAILABLE = True
    except ImportError:
        _parse_nmap_xml = None  # type: ignore[assignment]
        _XML_PARSER_AVAILABLE = False


class HostRecord:
    """Holds parsed data for a single scanned host."""

    def __init__(self, host: str) -> None:
        self.host = host
        self.ports: list[dict[str, Any]] = []
        self.os_guess: str = "Unknown"
        self.status: str = "up"
        self.hostnames: list[str] = []
        self.first_seen: str = datetime.now().isoformat(timespec="seconds")
        self.last_seen: str = self.first_seen
        self.scan_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "ports": self.ports,
            "os_guess": self.os_guess,
            "status": self.status,
            "hostnames": self.hostnames,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "scan_id": self.scan_id,
        }

    @staticmethod
    def from_dict(d: dict[str, Any]) -> "HostRecord":
        r = HostRecord(d["host"])
        r.ports = d["ports"]
        r.os_guess = d.get("os_guess", "Unknown")
        r.status = d.get("status", "up")
        r.hostnames = d.get("hostnames", [])
        r.first_seen = d.get("first_seen", datetime.now().isoformat(timespec="seconds"))
        r.last_seen = d.get("last_seen", r.first_seen)
        r.scan_id = d.get("scan_id", "")
        return r


def _is_root_runtime() -> bool:
    return is_privileged_user()


def _normalize_host_label(raw: str) -> str:
    """Normalize nmap host label to a stable key.

    Examples:
      "scanme.nmap.org (45.33.32.156)" -> "45.33.32.156"
      "45.33.32.156" -> "45.33.32.156"
      "example.local" -> "example.local"
    """
    raw = raw.strip()
    m = re.search(r"\(([^)]+)\)$", raw)
    if m:
        return m.group(1).strip()
    return raw


class DashboardView(ctk.CTkFrame):
    """Main scan dashboard with real-time output and host/port table."""

    _LOG_MAX_LINES = 2000

    def __init__(
        self,
        master: ctk.CTk | ctk.CTkFrame,
        on_ai_insights: Callable[[list[HostRecord], str], None],
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self._on_ai_insights = on_ai_insights
        self._hosts: dict[str, HostRecord] = {}
        self._current_host: str | None = None
        self._scan_process: subprocess.Popen[str] | None = None
        self._process_lock = threading.Lock()
        self._event_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._running = False
        self._stopped_by_user = False
        self._scan_token = 0
        self._command_used = ""
        self._scan_id = ""
        self._log_lines = 0
        # Temporary XML output file for post-scan enrichment (set per scan).
        self._xml_tempfile: str | None = None
        # Optional full ScanPreset override (preserves custom script_args / imported presets).
        self._custom_preset_obj: ScanPreset | None = None
        # User-defined presets loaded from ~/.redscan_presets.json.
        # Maps display-name to nmap command string.
        self._user_presets: dict[str, str] = {}

        self._build()
        self._poll_events()
        # Defer user preset loading until the event loop is running.
        self.after(200, self._load_user_presets)
        self.after(250, self._refresh_ports_gate)

    # ── Build ────────────────────────────────────────────────────────────────

    def _build(self) -> None:
        self.rowconfigure(0, weight=0)
        self.rowconfigure(1, weight=1)
        self.rowconfigure(2, weight=0, minsize=180)
        self.columnconfigure(0, weight=1)

        # ── Row 0: control bar ───────────────────────────────────────────────
        ctrl = ctk.CTkFrame(self, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        ctrl.grid(row=0, column=0, sticky="ew", padx=PAD, pady=(PAD, 0))

        ctk.CTkLabel(ctrl, text="Target:", font=FONT_SMALL).pack(side="left", padx=(PAD, PAD_S))
        self._target_var = tk.StringVar(value="")
        ctk.CTkEntry(ctrl, textvariable=self._target_var, width=180, font=FONT_SMALL).pack(
            side="left", padx=(0, PAD)
        )

        preset_keys = ["(none)"] + [p.key for p in PRESET_CATALOGUE]
        self._preset_var = tk.StringVar(value="(none)")
        self._setting_preset = False
        self._preset_var.trace_add("write", lambda *_: self._on_preset_var_changed())
        ctk.CTkLabel(ctrl, text="Preset:", font=FONT_SMALL).pack(side="left")
        self._preset_combo = ctk.CTkComboBox(
            ctrl,
            values=preset_keys,
            variable=self._preset_var,
            width=200,
            font=FONT_SMALL,
        )
        self._preset_combo.pack(side="left", padx=(PAD_S, PAD))

        ctk.CTkLabel(ctrl, text="Timing:", font=FONT_SMALL).pack(side="left")
        self._timing_var = tk.StringVar(value="-T3")
        self._timing_combo = ctk.CTkComboBox(
            ctrl,
            values=["-T0", "-T1", "-T2", "-T3", "-T4", "-T5"],
            variable=self._timing_var,
            width=70,
            font=FONT_SMALL,
        )
        self._timing_combo.pack(side="left", padx=(PAD_S, PAD))

        ctk.CTkLabel(ctrl, text="Ports:", font=FONT_SMALL).pack(side="left")
        self._ports_var = tk.StringVar(value="1-1024")
        self._ports_entry = ctk.CTkEntry(ctrl, textvariable=self._ports_var, width=120, font=FONT_SMALL)
        self._ports_entry.pack(side="left", padx=(PAD_S, PAD))
        self._ports_status_lbl = ctk.CTkLabel(ctrl, text="", font=FONT_SMALL, text_color=TEXT_MUTED)
        self._ports_status_lbl.pack(side="left", padx=(0, PAD))

        is_root = _is_root_runtime()
        priv_text = "ROOT / ADMIN" if is_root else "STANDARD USER"
        priv_color = TEXT_SUCCESS if is_root else "#f39c12"
        ctk.CTkLabel(ctrl, text=f"Privileges: {priv_text}", font=FONT_SMALL, text_color=priv_color).pack(
            side="left", padx=(0, PAD)
        )

        self._run_btn = ctk.CTkButton(
            ctrl, text="▶  Run Scan",
            fg_color=ACCENT, hover_color=ACCENT_HOVER,
            corner_radius=BTN_CORNER, width=110,
            command=self._start_scan,
        )
        self._run_btn.pack(side="left", padx=(0, PAD_S))

        ctk.CTkButton(
            ctrl, text="⏹  Stop",
            fg_color="#4a2020", hover_color="#6a3030",
            corner_radius=BTN_CORNER, width=80,
            command=self._stop_scan,
        ).pack(side="left", padx=(0, PAD))

        ctk.CTkButton(
            ctrl, text="📑  Report",
            fg_color="#1a3a5a", hover_color="#2a5a7a",
            corner_radius=BTN_CORNER, width=90,
            command=self._export_report,
        ).pack(side="right", padx=(0, PAD))

        ctk.CTkButton(
            ctrl, text="💾  Save Session",
            fg_color="#1a3a1a", hover_color="#2a5a2a",
            corner_radius=BTN_CORNER,
            command=self._save_session,
        ).pack(side="right", padx=(0, PAD_S))

        ctk.CTkButton(
            ctrl, text="📂  Load Session",
            fg_color="#1a2a3a", hover_color="#2a4a5a",
            corner_radius=BTN_CORNER,
            command=self._load_session,
        ).pack(side="right", padx=(0, PAD_S))

        ctk.CTkButton(
            ctrl, text="📥  Import XML",
            fg_color="#1a2a3a", hover_color="#2a4a5a",
            corner_radius=BTN_CORNER, width=105,
            command=self._import_xml,
        ).pack(side="right", padx=(0, PAD_S))

        # ── Row 1: hosts table + port details ────────────────────────────────
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.grid(row=1, column=0, sticky="nsew", padx=PAD, pady=PAD_S)
        mid.rowconfigure(0, weight=1)
        mid.columnconfigure(0, weight=1, minsize=260)
        mid.columnconfigure(1, weight=3)

        # Hosts panel
        host_panel = ctk.CTkFrame(mid, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        host_panel.grid(row=0, column=0, sticky="nsew", padx=(0, PAD_S))
        host_panel.rowconfigure(1, weight=1)
        host_panel.columnconfigure(0, weight=1)

        ctk.CTkLabel(host_panel, text="Discovered Hosts", font=FONT_H2, anchor="w").grid(
            row=0, column=0, padx=PAD, pady=PAD_S, sticky="w"
        )

        # Filter entry
        filter_row = ctk.CTkFrame(host_panel, fg_color="transparent")
        filter_row.grid(row=1, column=0, columnspan=2, sticky="ew", padx=PAD_S, pady=(0, PAD_S))
        ctk.CTkLabel(filter_row, text="🔍", font=FONT_SMALL, width=20).pack(side="left")
        self._filter_var = tk.StringVar()
        self._filter_var.trace_add("write", self._on_filter_change)
        ctk.CTkEntry(
            filter_row,
            textvariable=self._filter_var,
            placeholder_text="Filter hosts…",
            font=FONT_SMALL,
        ).pack(side="left", fill="x", expand=True, padx=(PAD_S, 0))

        self._host_listbox = tk.Listbox(
            host_panel,
            bg="#0d1b2a",
            fg=TEXT_PRIMARY,
            selectbackground="#1a4a6a",
            activestyle="none",
            font=("Courier New", 11),
            borderwidth=0,
            highlightthickness=0,
        )
        self._host_listbox.grid(row=2, column=0, sticky="nsew", padx=PAD_S, pady=PAD_S)
        self._host_listbox.bind("<<ListboxSelect>>", self._on_host_select)

        host_scroll = tk.Scrollbar(host_panel, command=self._host_listbox.yview)
        host_scroll.grid(row=2, column=1, sticky="ns")
        self._host_listbox.configure(yscrollcommand=host_scroll.set)
        host_panel.rowconfigure(2, weight=1)

        # Port details panel
        detail_panel = ctk.CTkFrame(mid, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        detail_panel.grid(row=0, column=1, sticky="nsew")
        detail_panel.rowconfigure(1, weight=1)
        detail_panel.columnconfigure(0, weight=1)

        detail_hdr = ctk.CTkFrame(detail_panel, fg_color="transparent")
        detail_hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=PAD, pady=PAD_S)
        self._detail_host_lbl = ctk.CTkLabel(
            detail_hdr, text="Select a host →", font=FONT_H2, anchor="w"
        )
        self._detail_host_lbl.pack(side="left")
        self._show_advanced_var = tk.BooleanVar(value=False)
        ctk.CTkSwitch(
            detail_hdr,
            text="Advanced",
            variable=self._show_advanced_var,
            command=lambda: self._refresh_port_table(self._current_host) if self._current_host else None,
            width=90,
        ).pack(side="right", padx=(0, PAD_S))

        self._ai_btn = ctk.CTkButton(
            detail_hdr,
            text="🤖  AI Insights",
            fg_color="#4a1a6a",
            hover_color="#6a2a8a",
            corner_radius=BTN_CORNER,
            command=self._trigger_ai,
        )
        self._ai_btn.pack(side="right")

        # Stats row
        stats_row = ctk.CTkFrame(detail_panel, fg_color="transparent")
        stats_row.grid(row=1, column=0, sticky="ew", padx=PAD, pady=(0, PAD_S))

        self._stat_hosts = self._make_stat(stats_row, "Hosts", "0")
        self._stat_open = self._make_stat(stats_row, "Open Ports", "0")
        self._stat_services = self._make_stat(stats_row, "Services", "0")
        self._stat_os = self._make_stat(stats_row, "OS Guesses", "0")

        # Port table using text widget (for simplicity and real-time streaming)
        self._port_table = ctk.CTkTextbox(
            detail_panel,
            font=FONT_MONO_SM,
            fg_color="#0d1b2a",
            text_color="#aaddff",
        )
        self._port_table.grid(row=2, column=0, sticky="nsew", padx=PAD_S, pady=(0, PAD_S))
        detail_panel.rowconfigure(2, weight=1)

        # ── Row 2: live log ───────────────────────────────────────────────────
        log_frame = ctk.CTkFrame(self, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        log_frame.grid(row=2, column=0, sticky="nsew", padx=PAD, pady=(0, PAD))
        log_frame.rowconfigure(1, weight=1)
        log_frame.columnconfigure(0, weight=1)

        log_hdr = ctk.CTkFrame(log_frame, fg_color="transparent")
        log_hdr.grid(row=0, column=0, sticky="ew", padx=PAD, pady=PAD_S)

        ctk.CTkLabel(log_hdr, text="Live Output", font=FONT_H2, anchor="w").pack(side="left")

        ctk.CTkButton(
            log_hdr, text="Clear Log",
            fg_color="#2a1a1a", hover_color="#3a2a2a",
            corner_radius=BTN_CORNER, width=90, font=FONT_SMALL,
            command=lambda: self._log_text.delete("1.0", "end"),
        ).pack(side="right")

        self._log_text = ctk.CTkTextbox(
            log_frame,
            font=FONT_MONO_SM,
            fg_color="#0a1020",
            text_color="#88cc88",
        )
        self._log_text.grid(row=1, column=0, sticky="nsew", padx=PAD_S, pady=(0, PAD_S))

        # Status bar
        self._status_var = tk.StringVar(value="Ready")
        ctk.CTkLabel(self, textvariable=self._status_var, font=FONT_SMALL, text_color=TEXT_MUTED, anchor="w").grid(
            row=3, column=0, sticky="w", padx=PAD, pady=(0, PAD_S)
        )
        self.rowconfigure(3, weight=0)

    def _make_stat(self, parent: ctk.CTkFrame, label: str, value: str) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color=BG_CARD, corner_radius=8)
        box.pack(side="left", padx=PAD_S, pady=PAD_S)
        ctk.CTkLabel(box, text=label, font=FONT_SMALL, text_color=TEXT_MUTED).pack(padx=PAD, pady=(PAD_S, 0))
        lbl = ctk.CTkLabel(box, text=value, font=FONT_H1, text_color=TEXT_SUCCESS)
        lbl.pack(padx=PAD, pady=(0, PAD_S))
        return lbl

    # ── Scan execution ────────────────────────────────────────────────────────

    def _on_preset_var_changed(self) -> None:
        if not self._setting_preset:
            self._custom_preset_obj = None
        self._refresh_ports_gate()

    def _resolve_active_preset(self, preset_key: str) -> ScanPreset | None:
        if preset_key == "(none)":
            return None
        if self._custom_preset_obj is not None and self._custom_preset_obj.key == preset_key:
            return self._custom_preset_obj
        preset = get_by_key(preset_key)
        if preset is not None:
            return preset
        return next((p for p in _community_store.all() if p.key == preset_key), None)

    @staticmethod
    def _inject_ox_flag(parts: list[str], xml_path: str | None) -> list[str]:
        if not xml_path or "-oX" in parts:
            return list(parts)
        updated = list(parts)
        # Insert -oX before trailing target argument when one exists after 'nmap'.
        if len(updated) >= 2 and not updated[-1].startswith("-"):
            updated.insert(-1, "-oX")
            updated.insert(-1, xml_path)
        else:
            updated.extend(["-oX", xml_path])
        return updated

    def _build_command(self) -> list[str]:
        target = self._target_var.get().strip()
        preset_key = self._preset_var.get()
        ports_str = self._ports_var.get().strip()

        # ── User preset: run the stored command, replacing the original target
        # with the current dashboard target. ──────────────────────────────────
        if preset_key in self._user_presets:
            import shlex
            try:
                parts = shlex.split(self._user_presets[preset_key])
            except ValueError:
                parts = self._user_presets[preset_key].split()
            if len(parts) > 1 and not parts[-1].startswith("-"):
                parts = parts[:-1] + ([target] if target else [])
            elif target:
                parts.append(target)
            self._xml_tempfile = self._new_xml_tempfile()
            parts = self._inject_ox_flag(parts, self._xml_tempfile)
            self._command_used = " ".join(parts)
            return parts

        # ── Normal / imported preset / fallback ───────────────────────────────
        preset = self._resolve_active_preset(preset_key)

        cmd: list[str] = ["nmap"]
        timing_val = self._timing_var.get()
        if preset:
            cmd.extend(preset.flags)
            if preset.scripts:
                cmd.extend(["--script", ",".join(preset.scripts)])
            if preset.script_args:
                cmd.extend(["--script-args", ",".join(preset.script_args)])
            # Overwrite preset timing if user selected something else, or if preset lacks timing
            cmd = [f for f in cmd if not (f.startswith("-T") and len(f) == 3 and f[2].isdigit())]
            cmd.append(timing_val)
        else:
            cmd.extend(["-sT", "-sV", timing_val])

        if ports_str and ConflictManager.needs_ports_input(cmd):
            cmd.extend(["-p", ports_str])

        self._xml_tempfile = self._new_xml_tempfile()
        if self._xml_tempfile:
            cmd.extend(["-oX", self._xml_tempfile])

        cmd.append(target)
        return cmd

    def _refresh_ports_gate(self) -> None:
        """Disable Ports input when active scan flags already define port scope."""
        preset_key = self._preset_var.get()
        preset = self._resolve_active_preset(preset_key)
        cmd: list[str] = ["nmap"]
        timing_val = self._timing_var.get()
        if preset:
            cmd.extend(preset.flags)
            cmd = [f for f in cmd if not (f.startswith("-T") and len(f) == 3 and f[2].isdigit())]
            cmd.append(timing_val)
        else:
            cmd.extend(["-sT", "-sV", timing_val])

        if ConflictManager.needs_ports_input(cmd):
            self._ports_entry.configure(state="normal", text_color=TEXT_PRIMARY)
            self._ports_status_lbl.configure(text="")
            return

        flags = set(cmd)
        if "-sn" in flags:
            reason = "disabled — ping-only scan"
        elif "-p-" in flags:
            reason = "disabled — all 65535 ports"
        elif "-F" in flags:
            reason = "disabled — top-100 ports"
        elif "--top-ports" in flags:
            reason = "disabled — --top-ports set"
        elif "-p" in flags or any(f.startswith("-p") and len(f) > 2 for f in flags):
            reason = "disabled — preset defines ports"
        else:
            reason = "disabled"

        self._ports_entry.configure(state="disabled", text_color="#777")
        self._ports_status_lbl.configure(text=f"({reason})")

    @staticmethod
    def _new_xml_tempfile() -> str | None:
        """Create a temp file for nmap XML output.  Returns None on failure."""
        try:
            fd, path = tempfile.mkstemp(prefix="redscan_", suffix=".xml")
            os.close(fd)
            return path
        except OSError:
            return None

    @staticmethod
    def _cleanup_xml_tempfile(path: str | None) -> None:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass

    def _log_preflight_warnings(self, cmd: list[str]) -> tuple[list[str], list[_ConflictInfo]]:
        """Run the dynamic conflict manager against *cmd*."""
        target = self._target_var.get().strip()
        ports_str = self._ports_var.get().strip()
        clean_cmd, messages = _conflict_manager.apply(
            cmd, target, ports_str, is_privileged_user()
        )
        for _, text in messages:
            self._log(text + "\n")

        return clean_cmd, messages

    def _confirm_existing_session(self, *, clear_port_table: bool = True) -> bool | None:
        """Ask the user whether to start fresh (True), append (False), or cancel (None)."""
        if not self._hosts:
            return True

        dialog = ctk.CTkToplevel(self)
        dialog.title("Existing Session")
        dialog.geometry("450x200")

        def _apply() -> None:
            try:
                if dialog.winfo_exists():
                    dialog.transient(self.winfo_toplevel())
                    dialog.grab_set()
            except tk.TclError:
                pass

        dialog.after(100, _apply)

        result: list[bool | None] = [None]

        def on_yes() -> None:
            result[0] = True
            dialog.destroy()

        def on_no() -> None:
            result[0] = False
            dialog.destroy()

        def on_cancel() -> None:
            dialog.destroy()

        msg = (
            "You have an existing session. Do you want to start a NEW session (wiping old results)?\n\n"
            "Click 'Yes' to start fresh.\n"
            "Click 'No' to continue and append to the current session."
        )
        ctk.CTkLabel(dialog, text=msg, wraplength=400, justify="left").pack(pady=20, padx=20)
        btn_frame = ctk.CTkFrame(dialog, fg_color="transparent")
        btn_frame.pack(pady=10)

        ctk.CTkButton(btn_frame, text="Yes (Start Fresh)", command=on_yes, width=120, fg_color="#e74c3c", hover_color="#c0392b").pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text="No (Append)", command=on_no, width=120, fg_color="#2ecc71", hover_color="#27ae60").pack(side="left", padx=5)
        ctk.CTkButton(btn_frame, text="Cancel", command=on_cancel, width=80, fg_color="transparent", border_width=1).pack(side="left", padx=5)

        self.wait_window(dialog)
        answer = result[0]
        if answer is True:
            self._hosts.clear()
            self._current_host = None
            self._host_listbox.delete(0, "end")
            if clear_port_table:
                self._port_table.delete("1.0", "end")
            self._detail_host_lbl.configure(text="Select a host →")
            self._log_text.delete("1.0", "end")
            self._log_lines = 0
            self._update_stats()
        elif answer is False:
            self._log_text.insert("end", "\n" + "=" * 60 + "\n[*] APPENDING NEW SCAN\n" + "=" * 60 + "\n\n")
            self._log_text.see("end")
        return answer

    def _start_scan(self) -> None:
        if self._running:
            return
        if not shutil.which("nmap"):
            _error_dialog(
                self,
                "Nmap Not Found",
                "The 'nmap' binary was not found in PATH.\n\n"
                "Install Nmap (e.g. sudo apt install nmap) or use Smart Scan for built-in discovery.",
            )
            return
        if not self._target_var.get().strip():
            self._status_var.set("Enter a target IP/hostname before running.")
            _error_dialog(self, "Missing Target", "Please enter a target IP, hostname, or CIDR range.")
            return

        if self._hosts:
            if self._confirm_existing_session(clear_port_table=True) is None:
                return
        else:
            self._hosts.clear()
            self._current_host = None
            self._host_listbox.delete(0, "end")
            self._port_table.delete("1.0", "end")
            self._log_text.delete("1.0", "end")
            self._log_lines = 0

        self._scan_id = str(uuid.uuid4())
        self._scan_token += 1
        token = self._scan_token
        self._stopped_by_user = False
        self._running = True
        self._run_btn.configure(state="disabled")

        cmd = self._build_command()
        cmd, preflight_msgs = self._log_preflight_warnings(cmd)
        if ConflictManager.has_errors(preflight_msgs):
            error_texts = [
                text for sev, text in preflight_msgs if sev == "error"
            ]
            self._cleanup_xml_tempfile(self._xml_tempfile)
            self._xml_tempfile = None
            self._running = False
            self._run_btn.configure(state="normal")
            self._status_var.set("Scan blocked — fix errors first.")
            _error_dialog(
                self,
                "Scan Blocked — Error Detected",
                "\n\n".join(error_texts),
            )
            return
        self._command_used = " ".join(cmd)
        self._log(f"[*] Starting scan: {self._command_used}\n")
        self._status_var.set("Scanning…")

        threading.Thread(
            target=self._scan_worker,
            args=(cmd, token, self._xml_tempfile),
            daemon=True,
        ).start()

    def _scan_worker(
        self,
        cmd: list[str],
        token: int,
        xml_path: str | None,
    ) -> None:
        returncode: int | None = None
        proc: subprocess.Popen[str] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            with self._process_lock:
                self._scan_process = proc
            current_host: str | None = None
            if proc.stdout is not None:
                for line in proc.stdout:
                    self._event_queue.put({"type": "line", "text": line.rstrip(), "token": token})
                    # Parse host (ignore explicit "[host down]" ping-sweep messages)
                    if "[host down]" in line.lower():
                        continue
                    m_host = _HOST_RE.search(line)
                    if m_host:
                        current_host = _normalize_host_label(m_host.group(1))
                        self._event_queue.put({"type": "new_host", "host": current_host, "token": token})
                    m_port = _OPEN_PORT_RE.search(line)
                    if m_port and current_host:
                        self._event_queue.put({
                            "type": "open_port",
                            "host": current_host,
                            "port": m_port.group("port"),
                            "proto": m_port.group("proto"),
                            "service": m_port.group("service"),
                            "version": (m_port.group("version") or "").strip(),
                            "token": token,
                        })
                    m_os = _OS_RE.search(line)
                    if m_os and current_host:
                        self._event_queue.put({"type": "os", "host": current_host, "os": m_os.group(1), "token": token})

            returncode = proc.wait()
        except FileNotFoundError:
            self._event_queue.put({"type": "line", "text": "[!] nmap not found in PATH", "token": token})
        except Exception as exc:
            self._event_queue.put({"type": "line", "text": f"[!] Error: {exc}", "token": token})
        finally:
            with self._process_lock:
                if self._scan_process is proc:
                    self._scan_process = None
            self._event_queue.put({
                "type": "done",
                "returncode": returncode,
                "token": token,
                "xml_path": xml_path,
            })

    def _stop_scan(self) -> None:
        self._stopped_by_user = True
        with self._process_lock:
            proc = self._scan_process
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self._cleanup_xml_tempfile(self._xml_tempfile)
        self._xml_tempfile = None
        self._running = False
        self._run_btn.configure(state="normal")
        self._status_var.set("Scan stopped by user.")

    # ── Event polling (called from Tk main thread) ────────────────────────────

    def _poll_events(self) -> None:
        try:
            while True:
                event = self._event_queue.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(100, self._poll_events)

    def _handle_event(self, event: dict[str, Any]) -> None:
        if event.get("token") not in (None, self._scan_token):
            return
        etype = event["type"]

        if etype == "line":
            self._log(event["text"] + "\n")

        elif etype == "new_host":
            host = event["host"]
            if host not in self._hosts:
                self._hosts[host] = HostRecord(host)
                self._hosts[host].scan_id = self._scan_id
                self._host_listbox.insert("end", f"  {host}")
                self._update_stats()
            self._hosts[host].last_seen = datetime.now().isoformat(timespec="seconds")

        elif etype == "open_port":
            host = event["host"]
            if host not in self._hosts:
                self._hosts[host] = HostRecord(host)
                self._hosts[host].scan_id = self._scan_id
                self._host_listbox.insert("end", f"  {host}")

            existing_port = next(
                (p for p in self._hosts[host].ports if str(p["port"]) == str(event["port"]) and p["proto"] == event["proto"]),
                None,
            )
            if existing_port:
                existing_port["state"] = "open"
                if event.get("service"):
                    existing_port["service"] = event["service"]
                if event.get("version"):
                    existing_port["version"] = event["version"]
            else:
                self._hosts[host].ports.append({
                    "port": event["port"],
                    "proto": event["proto"],
                    "state": "open",
                    "service": event["service"],
                    "version": event["version"],
                    "scripts": [],
                    "reason": "",
                    "extrainfo": "",
                    "cpe": [],
                })
            self._hosts[host].last_seen = datetime.now().isoformat(timespec="seconds")
            self._update_stats()
            if self._current_host == host:
                self._refresh_port_table(host)

        elif etype == "os":
            host = event["host"]
            if host in self._hosts:
                self._hosts[host].os_guess = event["os"]

        elif etype == "done":
            xml_path = event.get("xml_path") or self._xml_tempfile
            self._xml_tempfile = None
            if self._stopped_by_user:
                self._cleanup_xml_tempfile(xml_path)
                return
            returncode = event.get("returncode")
            self._running = False
            self._run_btn.configure(state="normal")
            if returncode is not None and returncode != 0:
                self._status_var.set(
                    f"Scan finished with error (exit code {returncode}) at "
                    f"{datetime.now().strftime('%H:%M:%S')}"
                )
                self._log(f"[!] nmap exited with code {returncode}\n")
            else:
                self._status_var.set(
                    f"Scan complete — {len(self._hosts)} host(s) found at "
                    f"{datetime.now().strftime('%H:%M:%S')}"
                )
            if xml_path:
                self._enrich_from_xml(xml_path)

    # ── Display helpers ───────────────────────────────────────────────────────

    def _log(self, text: str) -> None:
        self._log_lines += text.count("\n") or 1
        if self._log_lines > self._LOG_MAX_LINES:
            excess = self._log_lines - self._LOG_MAX_LINES
            self._log_text.delete("1.0", f"{excess + 1}.0")
            self._log_lines = self._LOG_MAX_LINES
        self._log_text.insert("end", text)
        self._log_text.see("end")

    def _on_filter_change(self, *_: Any) -> None:
        """Re-populate the host listbox with hosts matching the filter text."""
        query = self._filter_var.get().strip().lower()
        self._host_listbox.delete(0, "end")
        for host in self._hosts:
            if not query or query in host.lower():
                self._host_listbox.insert("end", f"  {host}")

    def reload_user_presets(self) -> None:
        """Reload Command-Factory presets from ~/.redscan_presets.json."""
        self._load_user_presets()

    def _load_user_presets(self) -> None:
        """Load Command-Factory presets from ~/.redscan_presets.json."""
        if not _USER_PRESETS_PATH.exists():
            return
        try:
            entries: list[dict[str, Any]] = json.loads(_USER_PRESETS_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(entries, list):
            return
        self._user_presets.clear()
        added: list[str] = []
        for item in entries:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            command = str(item.get("command", "")).strip()
            if name and command:
                display = f"[user] {name}"
                self._user_presets[display] = command
                added.append(display)
        base_values = ["(none)"] + [p.key for p in PRESET_CATALOGUE]
        self._preset_combo.configure(values=base_values + [k for k in added if k not in base_values])

    def _enrich_from_xml(self, xml_path: str) -> None:
        """Parse nmap's XML output and update host records with richer data.

        The text-based parser captures port/proto/service/version via regex.
        The XML output additionally provides:
          - Accurate service product strings (e.g. "nginx 1.18.0")
          - OS detection matches with confidence percentages
          - NSE script output per port

        We merge this data into existing host records (updating in place) and
        clean up the temp file afterwards.
        """
        if not _XML_PARSER_AVAILABLE or _parse_nmap_xml is None:
            self._log(
                "[i] XML enrichment unavailable (xml_parser module not found). "
                "Version/OS data from the text stream only.\n"
            )
            try:
                os.unlink(xml_path)
            except OSError:
                pass
            return
        try:
            scan_info = _parse_nmap_xml(xml_path)
        except Exception as exc:
            self._log(f"[!] XML enrichment failed: {exc}\n")
            scan_info = None
        finally:
            try:
                os.unlink(xml_path)
            except OSError:
                pass

        if not scan_info or not scan_info.get("hosts"):
            return

        for host_data in scan_info["hosts"]:
            # Resolve primary IP address
            ip = next(
                (a["addr"] for a in host_data.get("addresses", []) if a.get("type") == "ipv4"),
                None,
            ) or next(
                (a["addr"] for a in host_data.get("addresses", []) if a.get("addr")),
                None,
            )
            if not ip:
                continue

            # The dashboard may have recorded the host under its hostname
            # ("hostname.local") or its IP.  Try both.
            record = self._hosts.get(ip)
            if record is None:
                # Also try the first hostname listed by nmap
                hostnames = host_data.get("hostnames", [])
                for hn in hostnames:
                    record = self._hosts.get(hn)
                    if record:
                        break
            if record is None:
                continue  # Host not tracked by the text parser (shouldn't happen)

            # ── OS guess ──────────────────────────────────────────────────────
            os_matches = host_data.get("os_matches", [])
            if os_matches:
                best = os_matches[0]
                record.os_guess = f"{best['name']} ({best.get('accuracy', '?')}%)"
            record.hostnames = [str(h) for h in host_data.get("hostnames", []) if h]

            # ── Port enrichment ───────────────────────────────────────────────
            # Build a lookup by (port, protocol) from the XML.
            xml_ports: dict[tuple[str, str], dict[str, Any]] = {}
            for p in host_data.get("ports", []):
                xml_ports[(str(p["port"]), str(p.get("protocol", "tcp")))] = p

            # Update existing port records with richer version data.
            for port_rec in record.ports:
                key = (str(port_rec["port"]), str(port_rec.get("proto", "tcp")))
                xml_p = xml_ports.get(key)
                if xml_p:
                    product = xml_p.get("product", "").strip()
                    version = xml_p.get("version", "").strip()
                    full_version = f"{product} {version}".strip()
                    if full_version:
                        port_rec["version"] = full_version
                    if xml_p.get("service") and xml_p["service"] != "Unknown":
                        port_rec["service"] = xml_p["service"]
                    port_rec["state"] = xml_p.get("state", port_rec.get("state", "open"))
                    port_rec["scripts"] = list(xml_p.get("scripts", []))
                    port_rec["reason"] = xml_p.get("reason", "")
                    port_rec["extrainfo"] = xml_p.get("extrainfo", "")
                    port_rec["cpe"] = [c for c in xml_p.get("cpe", []) if c]

            # Add any ports that were in the XML but missed by the text regex
            # (rare but possible for filtered/closed ports shown in XML).
            existing_keys = {
                (str(p["port"]), str(p.get("proto", "tcp"))) for p in record.ports
            }
            for (port_num, proto), xml_p in xml_ports.items():
                if (port_num, proto) not in existing_keys:
                    product = xml_p.get("product", "").strip()
                    version = xml_p.get("version", "").strip()
                    record.ports.append({
                        "port": port_num,
                        "proto": proto,
                        "state": xml_p.get("state", "open"),
                        "service": xml_p.get("service", "unknown"),
                        "version": f"{product} {version}".strip(),
                        "scripts": list(xml_p.get("scripts", [])),
                        "reason": xml_p.get("reason", ""),
                        "extrainfo": xml_p.get("extrainfo", ""),
                        "cpe": [c for c in xml_p.get("cpe", []) if c],
                    })

        # Re-render the currently-selected host table with enriched data.
        if self._current_host:
            self._refresh_port_table(self._current_host)
        self._update_stats()

    def _on_host_select(self, _: tk.Event) -> None:  # type: ignore[type-arg]
        sel = self._host_listbox.curselection()
        if not sel:
            return
        label = self._host_listbox.get(sel[0]).strip()
        self._current_host = label
        self._detail_host_lbl.configure(text=label)
        self._refresh_port_table(label)

    def _refresh_port_table(self, host: str) -> None:
        self._port_table.delete("1.0", "end")
        if host not in self._hosts:
            return
        record = self._hosts[host]
        hostnames = f" ({', '.join(record.hostnames)})" if record.hostnames else ""
        self._port_table.insert("end", f"HOST: {record.host}{hostnames}   OS: {record.os_guess}\n")
        self._port_table.insert(
            "end",
            f"SCAN ID: {record.scan_id or 'n/a'}   First Seen: {record.first_seen}   Last Seen: {record.last_seen}\n",
        )
        self._port_table.insert("end", "─" * 70 + "\n")
        self._port_table.insert("end", f"{'PORT':<8}{'PROTO':<8}{'STATE':<10}{'SERVICE':<16}{'VERSION'}\n")
        self._port_table.insert("end", "─" * 70 + "\n")
        advanced = self._show_advanced_var.get()
        for p in record.ports:
            port_s = str(p.get("port") or "")
            proto_s = str(p.get("proto") or "tcp")
            state_s = str(p.get("state") or "open")
            service_s = str(p.get("service") or "unknown")
            version_s = str(p.get("version") or "")
            self._port_table.insert(
                "end",
                f"{port_s:<8}{proto_s:<8}{state_s:<10}{service_s:<16}{version_s}\n",
            )
            scripts = p.get("scripts", [])
            if isinstance(scripts, list) and scripts:
                ids = ", ".join(str(s.get("id", "")) for s in scripts[:3] if isinstance(s, dict) and s.get("id"))
                if ids:
                    self._port_table.insert("end", f"   ↳ NSE: {ids}\n")
                if advanced:
                    for s in scripts[:2]:
                        if isinstance(s, dict):
                            raw_out = (s.get("output") or "").strip()
                            out_lines = raw_out.splitlines()
                            if out_lines:
                                self._port_table.insert("end", f"      • {s.get('id', 'script')}: {out_lines[0][:120]}\n")
            if advanced:
                if p.get("reason"):
                    self._port_table.insert("end", f"      reason: {p.get('reason')}\n")
                if p.get("extrainfo"):
                    self._port_table.insert("end", f"      extra: {p.get('extrainfo')}\n")
                cpes = p.get("cpe", [])
                if isinstance(cpes, list) and cpes:
                    self._port_table.insert("end", f"      cpe: {', '.join(str(c) for c in cpes[:2])}\n")

    def _update_stats(self) -> None:
        total_ports = sum(
            1 for h in self._hosts.values() for p in h.ports if p.get("state", "open") == "open"
        )
        services = {
            p["service"]
            for h in self._hosts.values()
            for p in h.ports
            if p.get("state", "open") == "open"
        }
        os_count = sum(1 for h in self._hosts.values() if h.os_guess != "Unknown")
        self._stat_hosts.configure(text=str(len(self._hosts)))
        self._stat_open.configure(text=str(total_ports))
        self._stat_services.configure(text=str(len(services)))
        self._stat_os.configure(text=str(os_count))

    def _trigger_ai(self) -> None:
        self._on_ai_insights(list(self._hosts.values()), self._command_used)

    # ── Session persistence ───────────────────────────────────────────────────

    def _save_session(self) -> None:
        from tkinter import filedialog, messagebox
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("RedScan Session", "*.json")],
        )
        if not path:
            return
        data = {
            "saved_at": datetime.now().isoformat(),
            "command": self._command_used,
            "hosts": [h.to_dict() for h in self._hosts.values()],
        }
        try:
            atomic_write_text(Path(path), json.dumps(data, indent=2))
            self._status_var.set(f"Session saved → {path}")
        except OSError as exc:
            messagebox.showerror("Save Failed", f"Could not save session file:\n{exc}")

    def _load_session(self) -> None:
        from tkinter import filedialog, messagebox
        path = filedialog.askopenfilename(
            filetypes=[("RedScan Session", "*.json")]
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            messagebox.showerror(
                "Load Failed",
                f"Could not read session file:\n{exc}",
            )
            return
        self._hosts.clear()
        self._current_host = None
        self._host_listbox.delete(0, "end")
        self._port_table.delete("1.0", "end")
        self._detail_host_lbl.configure(text="Select a host →")
        for hd in data.get("hosts", []):
            try:
                record = HostRecord.from_dict(hd)
            except (KeyError, TypeError):
                continue  # skip malformed host records; load what we can
            self._hosts[record.host] = record
            self._host_listbox.insert("end", f"  {record.host}")
        self._command_used = data.get("command", "")
        if self._hosts:
            first_host = next(iter(self._hosts))
            self._host_listbox.selection_set(0)
            self._current_host = first_host
            self._detail_host_lbl.configure(text=first_host)
            self._refresh_port_table(first_host)
        self._update_stats()
        self._status_var.set(
            f"Session loaded — {len(self._hosts)} host(s) from {data.get('saved_at', 'unknown')}"
        )

    def _import_xml(self) -> None:
        """Import an existing Nmap XML (-oX) output file into the dashboard."""
        from tkinter import filedialog, messagebox
        if not _XML_PARSER_AVAILABLE or _parse_nmap_xml is None:
            messagebox.showerror("XML Parser Unavailable", "xml_parser module could not be loaded.")
            return
        path = filedialog.askopenfilename(
            title="Import Nmap XML Scan File",
            filetypes=[("Nmap XML files", "*.xml"), ("All files", "*")],
        )
        if not path:
            return
        parsed = _parse_nmap_xml(path)
        if not isinstance(parsed, dict) or not parsed.get("hosts"):
            messagebox.showwarning("Import Failed", "No hosts found in the selected Nmap XML file.")
            return
        for h in parsed["hosts"]:
            ip = next((a["addr"] for a in h.get("addresses", []) if a.get("type") == "ipv4"), None)
            if not ip and h.get("addresses"):
                ip = h["addresses"][0].get("addr")
            if ip and ip not in self._hosts:
                self._hosts[ip] = HostRecord(ip)
                self._host_listbox.insert("end", f"  {ip}")
        self._enrich_from_xml(path)
        if parsed.get("args") and parsed["args"] != "Unknown":
            self._command_used = str(parsed["args"])
        if self._hosts and self._current_host is None:
            first_host = next(iter(self._hosts))
            self._host_listbox.selection_set(0)
            self._current_host = first_host
            self._detail_host_lbl.configure(text=first_host)
            self._refresh_port_table(first_host)
        self._status_var.set(f"Imported Nmap XML: {len(self._hosts)} host(s) loaded")

    def _export_report(self) -> None:
        """Export current dashboard findings as a self-contained HTML or Markdown report."""
        from tkinter import filedialog, messagebox
        if not self._hosts:
            messagebox.showinfo("No Results", "Run a scan or import results before exporting a report.")
            return
        path = filedialog.asksaveasfilename(
            title="Export Engagement Report",
            defaultextension=".html",
            filetypes=[("HTML report", "*.html"), ("Markdown report", "*.md"), ("All files", "*")],
        )
        if not path:
            return
        hosts_payload = [h.to_dict() for h in self._hosts.values()]
        cmds = [self._command_used] if self._command_used else []
        try:
            if path.lower().endswith(".md"):
                content = generate_markdown_report(
                    target=self._target_var.get().strip(),
                    hosts=hosts_payload,
                    commands=cmds,
                )
            else:
                content = generate_html_report(
                    target=self._target_var.get().strip(),
                    hosts=hosts_payload,
                    commands=cmds,
                )
            Path(path).write_text(content, encoding="utf-8")
            self._status_var.set(f"Report exported to {Path(path).name}")
        except OSError as exc:
            messagebox.showerror("Export Failed", str(exc))

    # ── External API ─────────────────────────────────────────────────────────

    def set_preset(self, preset: ScanPreset | str) -> None:
        """Public API: select a preset by key or full ScanPreset object."""
        self._setting_preset = True
        try:
            if isinstance(preset, ScanPreset):
                self._custom_preset_obj = preset
                preset_key = preset.key
            else:
                self._custom_preset_obj = None
                preset_key = preset
            values = list(self._preset_combo.cget("values"))
            if preset_key not in values:
                self._preset_combo.configure(values=values + [preset_key])
            self._preset_var.set(preset_key)
        finally:
            self._setting_preset = False
        self._refresh_ports_gate()

    def focus_ports(self, ports: list[int]) -> None:
        """Highlight or select a host matching *ports* and populate Ports entry."""
        if not ports:
            return
        port_strs = {str(p) for p in ports}
        if ConflictManager.needs_ports_input(["nmap", "-sT"]):
            self._ports_var.set(",".join(str(p) for p in ports[:20]))
        for idx, (host, rec) in enumerate(self._hosts.items()):
            if any(str(p.get("port")) in port_strs for p in rec.ports):
                self._host_listbox.selection_clear(0, "end")
                self._host_listbox.selection_set(idx)
                self._host_listbox.see(idx)
                self._current_host = host
                self._detail_host_lbl.configure(text=host)
                self._refresh_port_table(host)
                break

    def start_scan(self) -> None:
        """Public API: start a scan with the current target / preset / ports."""
        self._start_scan()

    def run_custom_command(self, command_str: str) -> None:
        """Called from Command Factory or Smart Scan to run a free-form command string."""
        import shlex
        if not shutil.which("nmap"):
            _error_dialog(
                self,
                "Nmap Not Found",
                "The 'nmap' binary was not found in PATH.\n\nInstall Nmap to run enumeration commands.",
            )
            return
        if self._running:
            _error_dialog(self, "Scan Already Running", "Stop the current scan before starting another.")
            return
        try:
            parts = shlex.split(command_str)
        except ValueError:
            parts = command_str.split()
        if not parts:
            return

        if self._hosts:
            answer = self._confirm_existing_session(clear_port_table=False)
            if answer is None:
                return
            if answer is True:
                self._scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        else:
            self._scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            self._log_text.delete("1.0", "end")
            self._log_lines = 0

        target = parts[-1] if len(parts) > 1 and not parts[-1].startswith("-") else "127.0.0.1"
        self._target_var.set(target)
        self._preset_var.set("(none)")
        self._ports_var.set("")
        self._refresh_ports_gate()

        self._scan_token += 1
        token = self._scan_token
        self._stopped_by_user = False
        self._running = True
        self._run_btn.configure(state="disabled")

        clean_cmd, preflight_msgs = self._log_preflight_warnings(parts)
        if ConflictManager.has_errors(preflight_msgs):
            error_texts = [text for sev, text in preflight_msgs if sev == "error"]
            self._running = False
            self._run_btn.configure(state="normal")
            self._status_var.set("Scan blocked — fix errors first.")
            _error_dialog(
                self,
                "Scan Blocked — Error Detected",
                "\n\n".join(error_texts),
            )
            return

        # Inject XML enrichment output unless the custom command already chose -oX.
        if "-oX" not in clean_cmd:
            self._xml_tempfile = self._new_xml_tempfile()
            clean_cmd = self._inject_ox_flag(clean_cmd, self._xml_tempfile)
        else:
            self._xml_tempfile = None

        self._command_used = " ".join(clean_cmd)
        self._log(f"[*] Command Factory → {self._command_used}\n")
        self._status_var.set("Scanning…")
        threading.Thread(
            target=self._scan_worker,
            args=(clean_cmd, token, self._xml_tempfile),
            daemon=True,
        ).start()

    def load_from_smart_scan(
        self, endpoints: list[dict[str, Any]], rate: float
    ) -> None:
        """Populate the dashboard with open endpoints discovered by Smart Scan.

        Because Smart Scan uses TCP connect probes (no -sV), service names and
        version strings are not available.  The port table shows "—" for those
        fields and prompts the user to run a -sV scan for full enumeration.
        """
        self._hosts.clear()
        self._current_host = None
        self._host_listbox.delete(0, "end")
        self._port_table.delete("1.0", "end")
        self._log_text.delete("1.0", "end")

        for ep in endpoints:
            host = str(ep["host"])
            port = str(ep["port"])
            if host not in self._hosts:
                self._hosts[host] = HostRecord(host)
                self._host_listbox.insert("end", f"  {host}")
            self._hosts[host].ports.append({
                "port": port,
                "proto": "tcp",
                "state": "open",
                "service": ep.get("service") or "—",
                "version": ep.get("banner") or "(Smart Scan — run -sV for details)",
            })

        self._command_used = (
            f"[Smart Scan adaptive discovery — {rate:.0f} probes/s]"
        )
        self._update_stats()
        self._log(
            f"[*] Smart Scan results loaded — "
            f"{len(self._hosts)} host(s), {len(endpoints)} open port(s) "
            f"at {rate:.0f} probes/s\n"
            "[!] Service names not available — "
            "run a -sV enumeration scan on these ports for full details.\n"
        )
        self._status_var.set(
            f"Smart Scan: {len(self._hosts)} host(s), "
            f"{len(endpoints)} open port(s) discovered"
        )


# ---------------------------------------------------------------------------
# Module-level helper dialogs
# ---------------------------------------------------------------------------

def _error_dialog(parent: ctk.CTkFrame, title: str, message: str) -> None:
    """Show a blocking error dialog that cannot be dismissed accidentally.

    Uses a red accent colour to distinguish it from informational dialogs.
    """
    from gui.styles import FONT_SMALL, PAD
    import customtkinter as _ctk

    dlg = _ctk.CTkToplevel(parent)
    dlg.title(title)
    dlg.geometry("480x200")
    def _apply() -> None:
        try:
            if dlg.winfo_exists():
                dlg.transient(parent.winfo_toplevel())
                dlg.grab_set()
        except tk.TclError:
            pass
    dlg.after(100, _apply)
    dlg.configure(fg_color="#1a0a0a")

    _ctk.CTkLabel(
        dlg,
        text="⛔  " + title,
        font=("Segoe UI", 13, "bold"),
        text_color="#e94560",
    ).pack(padx=PAD, pady=(PAD, 0), anchor="w")

    _ctk.CTkLabel(
        dlg,
        text=message,
        font=FONT_SMALL,
        text_color="#ffbbbb",
        wraplength=440,
        justify="left",
    ).pack(padx=PAD, pady=PAD, fill="x")

    _ctk.CTkButton(
        dlg,
        text="Dismiss",
        fg_color="#5a1a1a",
        hover_color="#8a2a2a",
        command=dlg.destroy,
    ).pack(pady=(0, PAD))
