"""
Smart Scan panel – adaptive PID+AIMD discovery layer.

Enhancements in this revision
──────────────────────────────
• Root-privilege warning banner
• Basic config (always visible) + collapsible Advanced Options section
  (PID/AIMD sliders, probe type, fragmented-packets toggle)
• Inline parameter descriptions on every slider/field
• Live packet-feed tab (per-probe events streamed in real time, capped)
• Breakpoint handoff dialog after the scan:
    – summary stats + recommended nmap timing template
    – scan-type picker, command preview
    – "Run Nmap Scan" / "Copy Command" / "Dashboard Only" buttons
"""
from __future__ import annotations

import asyncio
import os
import queue
import shlex
import threading
import time
import tkinter as tk
import tkinter.messagebox as messagebox
from typing import Any, Callable, cast

import customtkinter as ctk

from gui.styles import (
    ACCENT, ACCENT_HOVER, BG_CARD, BG_SECONDARY, BTN_CORNER, CARD_CORNER,
    FONT_H1, FONT_H2, FONT_MONO_SM, FONT_SMALL, PAD, PAD_S,
    TEXT_MUTED, TEXT_SUCCESS,
)
from redscan.models import (
    _PROFILE_DEFAULTS,
    DiscoveryConfig,
    DiscoveryStats,
    Endpoint,
    ProbeResult,
    ProbeType,
    ScanProfile,
)
from redscan.preset_library import PRESET_CATALOGUE, ScanPreset
from redscan.reporting import generate_html_report, generate_markdown_report
from redscan.smart_scan import SmartScanModule
from redscan.utils import expand_targets, is_privileged_user

# ── Timing & condition descriptions ──────────────────────────────────────────

_T_LEVELS: list[tuple[float | None, str, str]] = [
    (5.0,   "T5", "Insane — very fast LAN (RTT < 5 ms)"),
    (20.0,  "T4", "Aggressive — fast network (RTT 5–20 ms)"),
    (100.0, "T3", "Normal — typical internet (RTT 20–100 ms)"),
    (300.0, "T2", "Polite — slow connection (RTT 100–300 ms)"),
    (None,  "T1", "Sneaky — congested / long-haul (RTT > 300 ms)"),
]

_PROFILE_LABEL_TO_KEY: dict[str, ScanProfile] = {
    "Auto": "auto",
    "Stealth": "stealth",
    "Balanced": "balanced",
    "Aggressive": "aggressive",
    "Polite": "polite",
}

_CONDITION_DESCRIPTIONS: dict[str, str] = {
    "lan": "Fast LAN (<5 ms RTT) — high link capacity detected",
    "metro": "Metro / Regional (5–35 ms RTT) — clean path",
    "wan": "Internet WAN (35–150 ms RTT) — moderate latency",
    "high_latency": "High-Latency WAN (>150 ms RTT) — extended RTO",
    "congested": "Congested Path — queuing latency inflation detected",
    "rate_limited": "Rate-Limited / IPS Drops — conservative pacing active",
    "unknown": "No RTT replies observed (filtered or all-timeout)",
}


def _recommend_timing(
    rtt_ms: float | None,
    stats: DiscoveryStats | None = None,
) -> tuple[str, str]:
    if stats is not None:
        t_lvl = stats.recommended_nmap_timing
        cond = stats.network_profile
        cond_desc = _CONDITION_DESCRIPTIONS.get(cond, cond)
        return t_lvl, cond_desc
    if rtt_ms is None:
        return "T3", "Normal (no RTT data available)"
    for threshold, level, desc in _T_LEVELS:
        if threshold is None or rtt_ms < threshold:
            return level, desc
    return "T1", "Sneaky — congested / long-haul"


# ── Port preset lists ────────────────────────────────────────────────────────

# ~24 ports that are most frequently found open in practice
_PORTS_COMMON: list[int] = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017,
]

# ~1 100 ports: all well-known (1-1024) + frequently-found high ports
_PORTS_TOP1000: list[int] = sorted(
    set(range(1, 1025)) | {
        1025, 1026, 1027, 1028, 1029, 1030, 1080, 1099, 1100, 1110, 1194,
        1241, 1337, 1352, 1433, 1434, 1521, 1604, 1723, 1900, 1935, 1999,
        2000, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2100, 2121, 2222,
        2323, 2376, 2377, 2379, 2380, 2381, 2383, 2484, 2525, 2638, 3000,
        3001, 3128, 3268, 3269, 3306, 3389, 3690, 4000, 4001, 4045, 4190,
        4333, 4444, 4567, 4662, 4848, 4899, 4984, 5000, 5001, 5005, 5050,
        5060, 5061, 5190, 5222, 5269, 5357, 5432, 5555, 5631, 5666, 5800,
        5900, 5985, 5986, 6000, 6001, 6346, 6379, 6443, 6667, 6881, 7001,
        7002, 7070, 7443, 7777, 7878, 8000, 8001, 8008, 8009, 8010, 8080,
        8081, 8082, 8083, 8088, 8090, 8180, 8192, 8443, 8500, 8800, 8888,
        8983, 9000, 9001, 9042, 9050, 9080, 9090, 9091, 9100, 9200, 9418,
        9999, 10000, 10001, 10010, 10080, 10250, 10255, 11211, 11311, 12345,
        15672, 16010, 16379, 20000, 22222, 27017, 27018, 27019, 28017, 30000,
        32768, 37777, 49152, 49153, 49154, 49155, 49156, 49157, 50000, 50001,
        50070, 55553, 60000, 61616, 62078, 65000,
    }
)

# Categories excluded from the post-scan preset picker (we already know live
# hosts and open ports, so port scans and host-discovery are redundant)
_EXCLUDED_PRESET_CATS = {"Host Discovery", "Port Scanning"}

# ── Follow-up nmap scan templates ────────────────────────────────────────────

_HANDOFF_SCANS: list[tuple[str, str]] = [
    ("Quick SYN Scan",          "-sS -sV"),
    ("Full Service Detection",  "-sS -sV --version-intensity 9"),
    ("OS + Version Detection",  "-sS -sV -O"),
    ("Vulnerability Scripts",   "-sS --script=vuln"),
    ("Full TCP Connect",        "-sT -sV"),
    ("Aggressive (-A)",         "-A"),
    ("UDP Top Ports",           "-sU --top-ports 200"),
    ("Stealth FIN Scan",        "-sF"),
    ("NULL Scan",               "-sN"),
    ("XMAS Scan",               "-sX"),
]

# ── Labelled slider with description ─────────────────────────────────────────


class _LabeledSlider(ctk.CTkFrame):
    """Label + slider + numeric readout with an optional description line."""

    def __init__(
        self,
        master: ctk.CTkFrame,
        label: str,
        from_: float,
        to: float,
        default: float,
        fmt: str = "{:.3f}",
        desc: str = "",
        **kwargs: object,
    ) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self._fmt = fmt
        self._var = tk.DoubleVar(value=default)
        self._var.trace_add("write", self._update_readout)

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(fill="x")
        ctk.CTkLabel(row, text=label, font=FONT_SMALL, width=200, anchor="w").pack(side="left")
        self._readout = ctk.CTkLabel(row, text=fmt.format(default), font=FONT_MONO_SM, width=70, anchor="e")
        self._readout.pack(side="right")

        ctk.CTkSlider(
            self, from_=from_, to=to, variable=self._var, progress_color=ACCENT,
        ).pack(fill="x", padx=PAD_S, pady=(0, 0))

        if desc:
            ctk.CTkLabel(
                self, text=desc, font=("Segoe UI", 9), text_color=TEXT_MUTED,
                wraplength=320, justify="left", anchor="w",
            ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

    def _update_readout(self, *_: object) -> None:
        self._readout.configure(text=self._fmt.format(self._var.get()))

    @property
    def value(self) -> float:
        return self._var.get()

    def set(self, val: float) -> None:
        self._var.set(val)


# ── Main view ────────────────────────────────────────────────────────────────


class SmartScanView(ctk.CTkFrame):
    """Smart Scan configuration panel and results viewer."""

    def __init__(
        self,
        master: ctk.CTk | ctk.CTkFrame,
        on_hosts_discovered: Callable[[list[dict[str, Any]], float], None],
        on_run_nmap_command: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self._on_hosts_discovered = on_hosts_discovered
        self._on_run_nmap = on_run_nmap_command
        self._running = False
        self._adv_visible = False
        self._ui_queue: queue.Queue[dict[str, Any]] = queue.Queue()
        self._build()
        self._poll_ui_events()

    # ── Build ─────────────────────────────────────────────────────────────────

    def _build(self) -> None:
        ctk.CTkLabel(
            self, text="⚡  Smart Scan (Adaptive PID+AIMD)", font=FONT_H1, anchor="w",
        ).pack(fill="x", padx=PAD, pady=(PAD, 0))
        ctk.CTkLabel(
            self,
            text=(
                "Automatically calibrates probe rate using RTT feedback. "
                "Basic settings below are sufficient for most use cases. "
                "Expand Advanced Options for fine-grained PID/AIMD tuning and packet-type selection."
            ),
            font=FONT_SMALL, text_color=TEXT_MUTED, wraplength=900,
            justify="left", anchor="w",
        ).pack(fill="x", padx=PAD, pady=(0, PAD_S))

        # Root privilege warning ──────────────────────────────────────────────
        is_root = is_privileged_user()

        if not is_root:
            warn = ctk.CTkFrame(self, fg_color="#2a1a0a", corner_radius=6)
            warn.pack(fill="x", padx=PAD, pady=(0, PAD_S))
            ctk.CTkLabel(
                warn,
                text=(
                    "⚠  Smart Scan sends raw TCP probes and requires root / Administrator "
                    "privileges for full functionality.  TCP SYN and UDP probe types will "
                    "automatically fall back to TCP Connect when running without root."
                ),
                font=FONT_SMALL, text_color="#ffcc88",
                wraplength=880, justify="left", anchor="w",
            ).pack(padx=PAD_S, pady=PAD_S)

        # Body (two columns) ──────────────────────────────────────────────────
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=PAD, pady=(0, PAD_S))
        body.columnconfigure(0, weight=1, minsize=340)
        body.columnconfigure(1, weight=2)

        # ── Left: config form ─────────────────────────────────────────────────
        cfg_frame = ctk.CTkScrollableFrame(
            body, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER,
            label_text="Scan Configuration",
        )
        cfg_frame.grid(row=0, column=0, sticky="nsew", padx=(0, PAD_S))

        # Basic parameters (always visible)
        self._profile_var    = tk.StringVar(value="Auto")
        self._target_var     = tk.StringVar(value="192.168.1.0/24")
        self._exclude_var    = tk.StringVar(value="")
        self._port_mode_var  = tk.StringVar(value="Common")
        self._port_custom_var = tk.StringVar(value="22,80,443,8080")
        self._calib_host_var = tk.StringVar(value="")
        self._calib_port_var = tk.IntVar(value=53)

        ctk.CTkLabel(cfg_frame, text="Scan Strategy / Profile:", font=FONT_SMALL, anchor="w").pack(
            fill="x", padx=PAD_S, pady=(PAD_S, 0))
        ctk.CTkSegmentedButton(
            cfg_frame,
            values=list(_PROFILE_LABEL_TO_KEY),
            variable=self._profile_var,
            command=self._on_profile_change,
        ).pack(fill="x", padx=PAD_S, pady=(2, 0))
        ctk.CTkLabel(
            cfg_frame,
            text=(
                "Auto: target-aware pacing & dynamic RTT timeouts.  "
                "Stealth: low per-host pps, high jitter & shuffled/interleaved order.  "
                "Polite: conservative rate for fragile hosts.  "
                "Aggressive: fast LAN/congested-aware throughput."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            wraplength=310, justify="left", anchor="w",
        ).pack(fill="x", padx=PAD_S, pady=(2, PAD_S))

        self._add_field(cfg_frame, "Target(s) (CIDR / range / comma-separated IPs):", self._target_var,
            "e.g. 192.168.1.0/24, 10.0.0.1-50, or 2001:db8::/64.  "
            "The scanner interleaves across hosts to minimize per-IP burst detection.")
        self._add_field(cfg_frame, "Exclude Target(s) (optional):", self._exclude_var,
            "Out-of-scope IPs, CIDRs, or ranges to never probe (e.g. 192.168.1.1,10.0.0.0/28).")

        # Port selector ───────────────────────────────────────────────────────
        ctk.CTkLabel(cfg_frame, text="Ports to probe:", font=FONT_SMALL, anchor="w").pack(
            fill="x", padx=PAD_S, pady=(PAD_S, 0))
        ctk.CTkSegmentedButton(
            cfg_frame,
            values=["Top 1000", "Common", "All Ports", "Custom"],
            variable=self._port_mode_var,
            command=self._on_port_mode_change,
        ).pack(fill="x", padx=PAD_S, pady=(2, 0))
        ctk.CTkLabel(
            cfg_frame,
            text=(
                "Top 1000: well-known ports + common services (~1 100 ports).  "
                "Common: 24 frequently-open ports.  "
                "All Ports: full 1–65 535 range (very slow).  "
                "Custom: comma-separated numbers or ranges, e.g. 80,443,8000-8100."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            wraplength=310, justify="left", anchor="w",
        ).pack(fill="x", padx=PAD_S, pady=(2, PAD_S))
        # Custom entry container — always in pack order, content shown/hidden
        self._port_custom_container = ctk.CTkFrame(cfg_frame, fg_color="transparent")
        self._port_custom_container.pack(fill="x")
        self._port_custom_entry = ctk.CTkEntry(
            self._port_custom_container, textvariable=self._port_custom_var, font=FONT_SMALL,
        )
        # Hidden by default (mode starts at "Common")
        self._add_field(cfg_frame, "Upstream Calibration Anchor (blank = target-aware auto):", self._calib_host_var,
            "Optional external host/gateway to detect local uplink congestion.  "
            "Leave blank to calibrate RTT, jitter, and drops strictly from target traffic.")
        self._add_field(cfg_frame, "Calibration Port:", self._calib_port_var,
            "Port on the optional calibration anchor to probe (e.g. 53 or 80).")

        ctk.CTkFrame(cfg_frame, height=1, fg_color="#2a4a6a").pack(fill="x", pady=PAD)

        # Advanced options toggle ─────────────────────────────────────────────
        self._adv_btn = ctk.CTkButton(
            cfg_frame, text="⚙  Advanced Options ▶",
            fg_color="#1a2a3a", hover_color="#2a4a6a",
            corner_radius=BTN_CORNER, font=FONT_SMALL,
            command=self._toggle_advanced,
        )
        self._adv_btn.pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

        # Advanced options frame (hidden by default) ──────────────────────────
        self._adv_frame = ctk.CTkFrame(cfg_frame, fg_color="transparent")

        ctk.CTkLabel(self._adv_frame, text="Rate Controller", font=FONT_H2, anchor="w").pack(
            fill="x", padx=PAD_S)

        self._s_r_min   = _LabeledSlider(self._adv_frame, "R_min (probes/s)",  1,   500,  10, "{:.0f}",
            "Minimum probe rate enforced after AIMD backoffs.  Keep ≥ 5 for reasonable throughput.")
        self._s_r_max   = _LabeledSlider(self._adv_frame, "R_max (probes/s)", 10, 20000, 10000, "{:.0f}",
            "Hard cap on probe rate.  Increase for fast LANs; lower for congested links or stealth.")
        self._s_r_init  = _LabeledSlider(self._adv_frame, "Initial Rate",      1,  20000, 150, "{:.0f}",
            "Probe rate before initial RTT telemetry settles.  25–150 prevents initial packet bursts.")
        self._s_alpha   = _LabeledSlider(self._adv_frame, "EWMA α (smoothing)", 0.01, 0.99, 0.2,
            "Controls how quickly filtered RTT tracks new samples.  Higher = more reactive; lower = smoother.")
        self._s_delta   = _LabeledSlider(self._adv_frame, "δ RTT target margin (ms)", 0, 20, 3, "{:.1f}",
            "Extra ms added to RTT_base to form the PID target.  A 2–5 ms margin avoids oscillation.")
        self._s_kp      = _LabeledSlider(self._adv_frame, "Kp (proportional gain)",  0, 0.5, 0.04,
            "Proportional PID term.  Increase for faster rate adjustment; too high causes oscillation.")
        self._s_ki      = _LabeledSlider(self._adv_frame, "Ki (integral gain)",      0, 0.1, 0.008,
            "Integral term eliminates steady-state error.  Keep very small (< 0.01) to avoid wind-up.")
        self._s_kd      = _LabeledSlider(self._adv_frame, "Kd (derivative gain)",    0, 0.1, 0.01,
            "Derivative term dampens rapid RTT changes.  Helps with sudden RTT spikes; too high amplifies noise.")
        self._s_beta    = _LabeledSlider(self._adv_frame, "β AIMD backoff factor",   0.1, 0.95, 0.5,
            "Multiplicative decrease on loss / throttling: new_rate = β × rate.")
        self._s_loss_w  = _LabeledSlider(self._adv_frame, "Loss window (s)",         0.5, 30, 10.0, "{:.1f}",
            "Rolling window over which calibration/rate-limit events are counted.")
        self._s_loss_thr= _LabeledSlider(self._adv_frame, "Loss threshold (count)",  1, 50, 2,  "{:.0f}",
            "Loss/throttling events within the loss window that trigger AIMD backoff.")
        self._s_timeout = _LabeledSlider(self._adv_frame, "Connect timeout (s)",     0.05, 5, 0.6,
            "Initial fallback timeout before per-target SRTT+4*RTTVAR timeout calibration engages.")
        self._s_calib_n = _LabeledSlider(self._adv_frame, "Calibration ratio N",     1, 512, 256, "{:.0f}",
            "Optional anchor probe every N target probes when an upstream anchor host is set.")
        self._s_jitter  = _LabeledSlider(self._adv_frame, "Timing jitter ratio",     0.0, 0.80, 0.25, "{:.2f}",
            "Randomizes inter-probe intervals (±ratio) to break periodic IDS timing signatures.")
        self._s_per_host = _LabeledSlider(self._adv_frame, "Per-host max pps (0=Auto)", 0, 500, 0, "{:.0f}",
            "Caps probes/sec against any single target IP.  0 = automatic per strategy & host count.")
        self._s_cooldown = _LabeledSlider(self._adv_frame, "Backoff cooldown (s)",   0.0, 15.0, 2.0, "{:.1f}",
            "Recovery hold after firewall rate-limit or loss detection before ramping speed back up.")

        for sl in [
            self._s_r_min, self._s_r_max, self._s_r_init,
            self._s_alpha, self._s_delta,
            self._s_kp, self._s_ki, self._s_kd, self._s_beta,
            self._s_loss_w, self._s_loss_thr, self._s_timeout, self._s_calib_n,
            self._s_jitter, self._s_per_host, self._s_cooldown,
        ]:
            sl.pack(fill="x", padx=PAD_S, pady=1)

        # Probe options ───────────────────────────────────────────────────────
        ctk.CTkFrame(self._adv_frame, height=1, fg_color="#2a4a6a").pack(
            fill="x", pady=PAD, padx=PAD_S)
        ctk.CTkLabel(self._adv_frame, text="Probe Options", font=FONT_H2, anchor="w").pack(
            fill="x", padx=PAD_S)

        ctk.CTkLabel(self._adv_frame, text="Probe Type:", font=FONT_SMALL, anchor="w").pack(
            fill="x", padx=PAD_S, pady=(PAD_S, 0))
        self._probe_type_var = tk.StringVar(value="tcp_connect")
        is_root_val = is_privileged_user()

        probe_values = ["tcp_connect", "udp", "icmp", "tcp_syn"] if is_root_val else ["tcp_connect", "udp", "icmp"]
        
        ctk.CTkSegmentedButton(
            self._adv_frame,
            values=probe_values,
            variable=self._probe_type_var,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "tcp_connect — full TCP handshake (no root needed).\n"
                "udp — send a UDP datagram; ICMP port-unreachable = closed.\n"
                "icmp — ICMP echo ping (checks host liveness, ignores port).\n"
                "tcp_syn — half-open SYN scan (requires root; fastest & stealthy)."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

        self._fragmented_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self._adv_frame, text="Use fragmented IP packets",
            variable=self._fragmented_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(0, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Splits probe packets into small IP fragments to evade some firewalls "
                "and IDS rules.  Requires root; not applicable to tcp_connect / icmp types."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD))

        # ── Host-up prefilter & adaptive port ordering ────────────────────────
        ctk.CTkFrame(self._adv_frame, height=1, fg_color="#2a4a6a").pack(
            fill="x", pady=PAD, padx=PAD_S)
        ctk.CTkLabel(self._adv_frame, text="Discovery Optimisations", font=FONT_H2, anchor="w").pack(
            fill="x", padx=PAD_S)

        self._host_prefilter_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self._adv_frame, text="Host-up prefilter (quiet liveness check)",
            variable=self._host_prefilter_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(PAD_S, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Confirms reachable hosts before probing ports.  Uses quiet TCP port checks "
                "in Stealth strategy and ICMP + TCP fallback otherwise."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

        self._adaptive_ports_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            self._adv_frame, text="Adaptive port ordering",
            variable=self._adaptive_ports_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(0, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Prioritizes historically and commonly open ports first so key findings "
                "surface early in long scans."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

        self._randomize_order_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            self._adv_frame, text="Host-interleaved & shuffled order (anti-IDS)",
            variable=self._randomize_order_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(0, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Interleaves probes round-robin across targets and shuffles ports within "
                "priority tiers to avoid predictable sequential bursts."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

        self._adaptive_timeout_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            self._adv_frame, text="Adaptive per-target timeout (SRTT + 4*RTTVAR)",
            variable=self._adaptive_timeout_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(0, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Dynamically tunes socket timeouts per target host from observed RTT and jitter "
                "instead of relying on a fixed timeout."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

        self._grab_banners_var = tk.BooleanVar(value=True)
        ctk.CTkCheckBox(
            self._adv_frame, text="Grab service banners & TLS certs",
            variable=self._grab_banners_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(0, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Non-intrusively reads initial service greetings, HTTP Server headers, and TLS "
                "certificate metadata on open TCP ports."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD))

        # ── Custom DNS ────────────────────────────────────────────────────────
        ctk.CTkFrame(self._adv_frame, height=1, fg_color="#2a4a6a").pack(
            fill="x", pady=PAD, padx=PAD_S)
        ctk.CTkLabel(self._adv_frame, text="Network Options", font=FONT_H2, anchor="w").pack(
            fill="x", padx=PAD_S)

        self._dns_server_var = tk.StringVar(value="")
        self._add_field(self._adv_frame, "Custom DNS Server (optional):", self._dns_server_var,
            "IP address of a DNS server to use when resolving hostnames.  Leave blank to "
            "use the system resolver.  Useful in isolated networks or for testing "
            "split-horizon DNS setups.  e.g. 1.1.1.1 or 192.168.1.1")

        # ── Checkpoint ───────────────────────────────────────────────────────
        self._checkpoint_var = tk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            self._adv_frame, text="Enable scan progress checkpoint",
            variable=self._checkpoint_var, fg_color=ACCENT, hover_color=ACCENT_HOVER,
        ).pack(padx=PAD_S, pady=(PAD_S, 0), anchor="w")
        ctk.CTkLabel(
            self._adv_frame,
            text=(
                "Periodically saves discovered endpoints to ~/.redscan_scan.ckpt so the "
                "scan can be resumed after a crash or manual abort.  The file is deleted "
                "on clean completion."
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED,
            justify="left", anchor="w", wraplength=310,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD))

        # Action buttons ──────────────────────────────────────────────────────
        self._run_btn = ctk.CTkButton(
            cfg_frame, text="⚡  Start Smart Scan",
            fg_color=ACCENT, hover_color=ACCENT_HOVER, corner_radius=BTN_CORNER,
            command=self._start_scan,
        )
        self._run_btn.pack(fill="x", padx=PAD_S, pady=PAD)
        ctk.CTkButton(
            cfg_frame, text="⏹  Stop",
            fg_color="#4a1a1a", hover_color="#6a2a2a", corner_radius=BTN_CORNER,
            command=self._stop_scan,
        ).pack(fill="x", padx=PAD_S, pady=(0, PAD))

        # ── Right: live output ─────────────────────────────────────────────────
        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew")
        right.rowconfigure(1, weight=1)
        right.rowconfigure(2, weight=2)
        right.columnconfigure(0, weight=1)

        # Stat cards ──────────────────────────────────────────────────────────
        cards = ctk.CTkFrame(right, fg_color="transparent")
        cards.grid(row=0, column=0, sticky="ew")
        self._card_rate      = self._stat_card(cards, "Current Rate", "—")
        self._card_rtt       = self._stat_card(cards, "Filtered RTT", "—")
        self._card_condition = self._stat_card(cards, "Condition", "AUTO")
        self._card_open      = self._stat_card(cards, "Open Ports", "0")
        self._card_total     = self._stat_card(cards, "Probes Sent", "0")
        self._card_dropped   = self._stat_card(cards, "Timeouts", "0")

        # Rate mini-chart ─────────────────────────────────────────────────────
        chart_frame = ctk.CTkFrame(right, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        chart_frame.grid(row=1, column=0, sticky="nsew", pady=(PAD, PAD_S))
        ctk.CTkLabel(chart_frame, text="Rate History", font=FONT_H2, anchor="w").pack(
            padx=PAD, pady=PAD_S, anchor="w")
        self._rate_canvas = tk.Canvas(chart_frame, bg="#0a1220", height=100, highlightthickness=0)
        self._rate_canvas.pack(fill="both", expand=True, padx=PAD_S, pady=(0, PAD_S))
        self._rate_history: list[float] = []

        # Tabview: Live Feed | Discovery Log ──────────────────────────────────
        tab_frame = ctk.CTkTabview(right, fg_color=BG_SECONDARY)
        tab_frame.grid(row=2, column=0, sticky="nsew")
        tab_frame.add("📡  Live Feed")
        tab_frame.add("📋  Discovery Log")

        self._live_feed = ctk.CTkTextbox(
            tab_frame.tab("📡  Live Feed"),
            font=FONT_MONO_SM, fg_color="#080e18", text_color="#cccccc",
        )
        self._live_feed.pack(fill="both", expand=True)
        self._feed_count = 0
        self._FEED_MAX = 800

        self._log = ctk.CTkTextbox(
            tab_frame.tab("📋  Discovery Log"),
            font=FONT_MONO_SM, fg_color="#080e18", text_color="#88ddaa",
        )
        self._log.pack(fill="both", expand=True)

        self._status_var = tk.StringVar(value="Idle")
        ctk.CTkLabel(
            self, textvariable=self._status_var,
            font=FONT_SMALL, text_color=TEXT_MUTED, anchor="w",
        ).pack(fill="x", padx=PAD, pady=(0, PAD))

    # ── Port mode ─────────────────────────────────────────────────────────────

    def _on_port_mode_change(self, mode: str) -> None:
        if mode == "Custom":
            self._port_custom_entry.pack(fill="x", padx=PAD_S, pady=(0, PAD_S))
        else:
            self._port_custom_entry.pack_forget()

    def _get_ports(self) -> list[int]:
        mode = self._port_mode_var.get()
        if mode == "Top 1000":
            return list(_PORTS_TOP1000)
        if mode == "Common":
            return list(_PORTS_COMMON)
        if mode == "All Ports":
            return list(range(1, 65536))
        # Custom
        raw = self._port_custom_var.get().strip()
        ports: list[int] = []
        for part in raw.split(","):
            part = part.strip()
            if "-" in part:
                try:
                    a_s, b_s = part.split("-", 1)
                    a, b = int(a_s), int(b_s)
                    if a > b:
                        a, b = b, a
                    a = max(1, a)
                    b = min(65535, b)
                    if a <= b:
                        ports.extend(range(a, b + 1))
                except (ValueError, TypeError):
                    pass
            elif part.isdigit():
                p = int(part)
                if 1 <= p <= 65535:
                    ports.append(p)
        return ports or [80]

    # ── Advanced toggle ───────────────────────────────────────────────────────

    def _toggle_advanced(self) -> None:
        self._adv_visible = not self._adv_visible
        if self._adv_visible:
            self._adv_frame.pack(fill="x", padx=PAD_S, pady=(0, PAD_S),
                                 before=self._run_btn)
            self._adv_btn.configure(text="⚙  Advanced Options ▼")
        else:
            self._adv_frame.pack_forget()
            self._adv_btn.configure(text="⚙  Advanced Options ▶")

    # ── Field helpers ─────────────────────────────────────────────────────────

    def _add_field(
        self,
        parent: ctk.CTkFrame | ctk.CTkScrollableFrame,
        label: str,
        var: tk.Variable,
        desc: str = "",
    ) -> None:
        ctk.CTkLabel(parent, text=label, font=FONT_SMALL, anchor="w").pack(
            fill="x", padx=PAD_S, pady=(PAD_S, 0))
        ctk.CTkEntry(parent, textvariable=var, font=FONT_SMALL).pack(
            fill="x", padx=PAD_S, pady=(0, 0))
        if desc:
            ctk.CTkLabel(
                parent, text=desc, font=("Segoe UI", 9), text_color=TEXT_MUTED,
                wraplength=310, justify="left", anchor="w",
            ).pack(fill="x", padx=PAD_S, pady=(0, PAD_S))

    def _stat_card(self, parent: ctk.CTkFrame, label: str, value: str) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color=BG_CARD, corner_radius=8)
        box.pack(side="left", padx=PAD_S, pady=PAD_S)
        ctk.CTkLabel(box, text=label, font=FONT_SMALL, text_color=TEXT_MUTED).pack(
            padx=PAD, pady=(PAD_S, 0))
        lbl = ctk.CTkLabel(box, text=value, font=FONT_H1, text_color=TEXT_SUCCESS)
        lbl.pack(padx=PAD, pady=(0, PAD_S))
        return lbl

    def _on_profile_change(self, label: str) -> None:
        key = _PROFILE_LABEL_TO_KEY.get(label, "auto")
        defaults = _PROFILE_DEFAULTS.get(key, {})
        if "r_min" in defaults:
            self._s_r_min.set(float(defaults["r_min"]))
        if "r_max" in defaults:
            self._s_r_max.set(float(defaults["r_max"]))
        if "initial_rate" in defaults:
            self._s_r_init.set(float(defaults["initial_rate"]))
        if "jitter_ratio" in defaults:
            self._s_jitter.set(float(defaults["jitter_ratio"]))
        if "per_host_max_pps" in defaults:
            self._s_per_host.set(float(defaults["per_host_max_pps"] or 0.0))
        if "backoff_cooldown_s" in defaults:
            self._s_cooldown.set(float(defaults["backoff_cooldown_s"]))
        if "randomize_order" in defaults:
            self._randomize_order_var.set(bool(defaults["randomize_order"]))
        if "host_prefilter" in defaults:
            self._host_prefilter_var.set(bool(defaults["host_prefilter"]))

    # ── Config builder ────────────────────────────────────────────────────────

    def _build_config(self) -> DiscoveryConfig:
        checkpoint_path: str | None = None
        if self._checkpoint_var.get():
            checkpoint_path = str(os.path.expanduser("~/.redscan_scan.ckpt"))
        dns = self._dns_server_var.get().strip() or None
        try:
            calib_port = int(self._calib_port_var.get())
        except (tk.TclError, ValueError) as exc:
            raise ValueError("Calibration port must be an integer between 1 and 65535.") from exc
        profile_key = _PROFILE_LABEL_TO_KEY.get(self._profile_var.get(), "auto")
        per_host = self._s_per_host.value
        raw_excludes = [t.strip() for t in self._exclude_var.get().split(",") if t.strip()]
        return DiscoveryConfig(
            scan_profile=profile_key,
            calibration_host=self._calib_host_var.get().strip(),
            calibration_port=calib_port,
            calibration_ratio=max(1, int(self._s_calib_n.value)),
            connect_timeout_s=self._s_timeout.value,
            ewma_alpha=self._s_alpha.value,
            target_delta_ms=self._s_delta.value,
            kp=self._s_kp.value,
            ki=self._s_ki.value,
            kd=self._s_kd.value,
            r_min=self._s_r_min.value,
            r_max=self._s_r_max.value,
            initial_rate=self._s_r_init.value,
            loss_window_s=self._s_loss_w.value,
            loss_threshold=max(1, int(self._s_loss_thr.value)),
            aimd_beta=self._s_beta.value,
            probe_type=cast(ProbeType, self._probe_type_var.get()),
            fragmented=self._fragmented_var.get(),
            adaptive_timeout=self._adaptive_timeout_var.get(),
            jitter_ratio=self._s_jitter.value,
            randomize_order=self._randomize_order_var.get(),
            per_host_max_pps=per_host if per_host > 0 else None,
            backoff_cooldown_s=self._s_cooldown.value,
            host_prefilter=self._host_prefilter_var.get(),
            adaptive_port_ordering=self._adaptive_ports_var.get(),
            checkpoint_path=checkpoint_path,
            dns_server=dns,
            exclude_hosts=raw_excludes,
            grab_banners=self._grab_banners_var.get(),
        )

    def _parse_targets(self) -> list[Endpoint]:
        raw = self._target_var.get().strip()
        if not raw:
            return []
        ports = self._get_ports()

        _MAX_HOSTS = 65_534
        _MAX_ENDPOINTS = 250_000
        raw_excludes = [t.strip() for t in self._exclude_var.get().split(",") if t.strip()]
        hosts = expand_targets([raw], raw_excludes, max_hosts=_MAX_HOSTS)

        if len(hosts) * len(ports) > _MAX_ENDPOINTS:
            raise ValueError(
                f"Target expansion ({len(hosts):,} hosts × {len(ports):,} ports = "
                f"{len(hosts) * len(ports):,} probes) exceeds the {_MAX_ENDPOINTS:,} "
                f"endpoint safety cap. Narrow the CIDR or use a smaller port preset."
            )

        return [Endpoint(host=h, port=p) for h in hosts for p in ports]

    # ── Scan execution ────────────────────────────────────────────────────────

    def _poll_ui_events(self) -> None:
        batch: list[tuple[ProbeResult, bool]] = []
        latest_stats: tuple[float, float | None, int, int, int] | None = None
        done_payload: tuple[list[dict[str, Any]], float, DiscoveryStats | None] | None = None
        log_lines: list[str] = []

        try:
            while True:
                ev = self._ui_queue.get_nowait()
                etype = ev["type"]
                if etype == "probe":
                    batch.append((ev["result"], ev["is_calib"]))
                elif etype == "stats":
                    latest_stats = ev["args"]
                elif etype == "log":
                    log_lines.append(ev["text"])
                elif etype == "done":
                    done_payload = (ev["all_open"], ev["final_rate"], ev["stats"])
        except queue.Empty:
            pass

        if self.winfo_exists():
            if batch:
                self._update_live_feed_batch(batch)
            for msg in log_lines:
                self._log_msg(msg)
            if latest_stats is not None:
                self._update_live(*latest_stats)
            if done_payload is not None:
                self._scan_done(*done_payload)
            self.after(60, self._poll_ui_events)

    def _start_scan(self) -> None:
        if self._running:
            return

        try:
            cfg = self._build_config()
            endpoints = self._parse_targets()
        except Exception as exc:
            messagebox.showerror("Invalid Smart Scan Configuration", str(exc))
            return

        if not endpoints:
            messagebox.showwarning("Missing Target", "Enter at least one target IP, CIDR, or hostname.")
            return

        # ── Checkpoint resume prompt ──────────────────────────────────────────
        _resume = False
        if self._checkpoint_var.get():
            ckpt_path = os.path.expanduser("~/.redscan_scan.ckpt")
            if os.path.exists(ckpt_path):
                _resume = messagebox.askyesno(
                    "Resume Scan",
                    "A previous scan checkpoint was found.\n\n"
                    "Would you like to resume from where it left off?\n\n"
                    "Click 'Yes' to resume, 'No' to start fresh.",
                )
                if not _resume:
                    try:
                        os.unlink(ckpt_path)
                    except OSError:
                        pass
        self._running = True
        self._run_btn.configure(state="disabled")
        self._rate_history.clear()
        self._draw_rate_chart()
        self._card_condition.configure(text=cfg.scan_profile.upper())
        self._card_open.configure(text="0")
        self._card_total.configure(text="0")
        self._card_dropped.configure(text="0")
        self._log.delete("1.0", "end")
        self._live_feed.delete("1.0", "end")
        self._feed_count = 0
        self._status_var.set("Smart scan running…")
        self._log_msg(
            f"[*] Strategy={cfg.scan_profile}  Probing {len(endpoints)} endpoint(s) "
            f"via {cfg.probe_type}  jitter={cfg.jitter_ratio:.0%}"
            f"{' (resume)' if _resume else ''}\n"
        )
        threading.Thread(
            target=self._scan_thread, args=(cfg, endpoints, _resume), daemon=True
        ).start()

    def _scan_thread(self, cfg: DiscoveryConfig, endpoints: list[Endpoint], resume: bool = False) -> None:
        module = SmartScanModule(cfg)
        loop = asyncio.new_event_loop()

        all_open: list[dict[str, Any]] = []
        final_rate_box: list[float] = [cfg.initial_rate]
        final_stats_box: list[DiscoveryStats | None] = [None]

        def _on_probe(result: ProbeResult, is_calib: bool) -> None:
            self._ui_queue.put({"type": "probe", "result": result, "is_calib": is_calib})

        def _on_progress(
            rate: float,
            rtt_ms: float | None,
            open_c: int,
            total_c: int,
            timeout_c: int,
        ) -> None:
            self._ui_queue.put({
                "type": "stats",
                "args": (rate, rtt_ms, open_c, total_c, timeout_c),
            })

        async def _run() -> None:
            if not self._running:
                return
            output = await module.discovery_pass(
                endpoints,
                per_probe_callback=_on_probe,
                resume=resume,
                is_running=lambda: self._running,
                progress_callback=_on_progress,
            )
            total = output.stats.total_count
            total_dropped = output.stats.timeout_count
            open_count = len(output.open_endpoints)
            for ep in output.open_endpoints:
                probe_res = next(
                    (r for r in output.all_results if r.endpoint == ep and r.status == "open"),
                    None,
                )
                entry: dict[str, Any] = {"host": ep.host, "port": ep.port}
                if probe_res is not None:
                    if probe_res.service_hint:
                        entry["service"] = probe_res.service_hint
                    if probe_res.banner:
                        entry["banner"] = probe_res.banner
                all_open.append(entry)
                rtt_str = (
                    f"{probe_res.rtt_ms:.1f}ms"
                    if probe_res and probe_res.rtt_ms is not None else "—"
                )
                svc_str = f"  [{probe_res.service_hint}]" if (probe_res and probe_res.service_hint) else ""
                banner_str = (
                    f"  {probe_res.banner.splitlines()[0][:70]}"
                    if (probe_res and probe_res.banner) else ""
                )
                self._ui_queue.put({
                    "type": "log",
                    "text": f"[+] OPEN  {ep.host}:{ep.port}  rtt={rtt_str}{svc_str}{banner_str}\n",
                })
            final_rate_box[0] = output.stats.final_rate
            final_stats_box[0] = output.stats
            self._ui_queue.put({
                "type": "stats",
                "args": (
                    output.stats.final_rate,
                    output.stats.calibration_rtt_filtered_ms,
                    open_count,
                    total,
                    total_dropped,
                ),
            })

        try:
            loop.run_until_complete(_run())
        finally:
            loop.close()
            self._ui_queue.put({
                "type": "done",
                "all_open": all_open,
                "final_rate": final_rate_box[0],
                "stats": final_stats_box[0],
            })

    def _stop_scan(self) -> None:
        self._running = False

    def _scan_done(
        self,
        all_open: list[dict[str, Any]],
        final_rate: float,
        stats: DiscoveryStats | None,
    ) -> None:
        self._running = False
        self._run_btn.configure(state="normal")
        cond = stats.network_profile.upper() if stats else "DONE"
        self._card_condition.configure(text=cond)
        if stats is not None:
            if stats.rate_limited_hosts:
                self._log_msg(
                    f"[!] Firewall rate-limiting detected on: {', '.join(stats.rate_limited_hosts)}\n"
                )
            if stats.recommended_nmap_flags:
                self._log_msg(
                    f"[*] Network condition: {stats.network_profile}  "
                    f"Suggested Nmap: -{stats.recommended_nmap_timing} "
                    f"{' '.join(stats.recommended_nmap_flags)}\n"
                )
        msg = f"Smart scan complete — {len(all_open)} open endpoint(s) found ({cond})"
        self._status_var.set(msg)
        self._log_msg(f"[*] {msg}\n")
        # Always show the breakpoint dialog (even with zero results)
        self._show_breakpoint_dialog(all_open, final_rate, stats)

    # ── Live feed ─────────────────────────────────────────────────────────────

    def _update_live_feed_batch(self, batch: list[tuple[ProbeResult, bool]]) -> None:
        if not self.winfo_exists():
            return
        lines = []
        for result, is_calib in batch:
            ts = time.strftime("%H:%M:%S")
            ep = result.endpoint
            status = result.status.upper()
            rtt = f"  rtt={result.rtt_ms:.1f}ms" if result.rtt_ms else ""
            kind = "CALIB" if is_calib else status
            lines.append(f"[{ts}] {kind:<7} {ep.host}:{ep.port}{rtt}\n")

        self._feed_count += len(lines)
        if self._feed_count > self._FEED_MAX:
            delete_count = self._feed_count - self._FEED_MAX
            self._live_feed.delete("1.0", f"{int(delete_count) + 1}.0")
            self._feed_count = self._FEED_MAX

        self._live_feed.insert("end", "".join(lines))
        self._live_feed.see("end")

    # ── UI update helpers ─────────────────────────────────────────────────────

    def _update_live(
        self, rate: float, rtt: float | None,
        open_c: int, total: int, dropped: int = 0,
    ) -> None:
        self._card_rate.configure(text=f"{rate:.0f}/s")
        self._card_rtt.configure(text=f"{rtt:.1f}ms" if rtt is not None else "—")
        self._card_open.configure(text=str(open_c))
        self._card_total.configure(text=str(total))
        self._card_dropped.configure(text=str(dropped))
        self._rate_history.append(rate)
        if len(self._rate_history) > 200:
            self._rate_history.pop(0)
        self._draw_rate_chart()

    def _log_msg(self, msg: str) -> None:
        self._log.insert("end", msg)
        self._log.see("end")

    def _draw_rate_chart(self) -> None:
        c = self._rate_canvas
        c.delete("all")
        w = c.winfo_width() or 500
        h = c.winfo_height() or 100
        data = self._rate_history[-w:]
        if not data or max(data) == 0:
            return
        max_v = max(data)
        pts: list[float] = []
        step = w / max(len(data) - 1, 1)
        for i, v in enumerate(data):
            x = i * step
            y = h - (v / max_v) * (h - 10) - 5
            pts.extend([x, y])
        if len(pts) >= 4:
            c.create_line(pts, fill=ACCENT, width=2, smooth=True)

    # ── Breakpoint handoff dialog ─────────────────────────────────────────────

    def _show_breakpoint_dialog(
        self,
        all_open: list[dict[str, Any]],
        final_rate: float,
        stats: DiscoveryStats | None,
    ) -> None:
        popup = ctk.CTkToplevel(self)
        popup.title("🔍 Smart Scan Complete — Results & Next Steps")
        popup.geometry("920x680")
        popup.resizable(True, True)
        def _apply() -> None:
            try:
                if popup.winfo_exists():
                    popup.transient(self.winfo_toplevel())
                    popup.grab_set()
            except tk.TclError:
                pass
        popup.after(100, _apply)

        unique_hosts = sorted({r["host"] for r in all_open})
        unique_ports = sorted({int(r["port"]) for r in all_open})
        rtt = stats.calibration_rtt_filtered_ms if stats else None
        t_level, t_desc = _recommend_timing(rtt, stats)
        net_profile = stats.network_profile if stats else "unknown"
        jitter_ms = stats.jitter_ms if stats else None
        eff_rto = stats.effective_timeout_s if stats else None
        rate_limited = list(stats.rate_limited_hosts) if stats else []
        adaptive_flags = list(stats.recommended_nmap_flags) if stats else []

        # ── Left: scan summary ────────────────────────────────────────────────
        left = ctk.CTkFrame(popup, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        left.pack(side="left", fill="both", expand=True, padx=(PAD, PAD_S), pady=PAD)

        ctk.CTkLabel(left, text="📊 Scan Results", font=FONT_H1, anchor="w").pack(
            fill="x", padx=PAD, pady=(PAD, PAD_S))

        def _stat(lbl: str, val: str) -> None:
            row = ctk.CTkFrame(left, fg_color="transparent")
            row.pack(fill="x", padx=PAD, pady=1)
            ctk.CTkLabel(row, text=lbl, font=FONT_SMALL, text_color=TEXT_MUTED, width=160, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=val, font=FONT_SMALL, anchor="w").pack(side="left")

        _stat("Open endpoints:", str(len(all_open)))
        _stat("Unique hosts:", str(len(unique_hosts)))
        _stat("Unique ports:", ", ".join(map(str, unique_ports[:12])) + ("…" if len(unique_ports) > 12 else "") or "—")
        _stat("Network condition:", net_profile.upper())
        _stat("Final scan rate:", f"{final_rate:.0f} probes/s")
        _stat("Filtered RTT:", f"{rtt:.1f} ms" if rtt is not None else "—")
        _stat("Jitter (RTTVAR):", f"{jitter_ms:.1f} ms" if jitter_ms is not None else "—")
        _stat("Adaptive timeout:", f"{eff_rto:.2f} s" if eff_rto is not None else "—")
        if rate_limited:
            _stat("Rate-limited hosts:", ", ".join(rate_limited[:4]) + ("…" if len(rate_limited) > 4 else ""))

        ctk.CTkFrame(left, height=1, fg_color="#2a4a6a").pack(fill="x", padx=PAD, pady=PAD_S)

        ctk.CTkLabel(left, text="Network-Aware Nmap Recommendation:", font=FONT_SMALL, anchor="w").pack(
            fill="x", padx=PAD)
        ctk.CTkLabel(left, text=f"  -{t_level}  {' '.join(adaptive_flags)}", font=FONT_H2, text_color=ACCENT, anchor="w").pack(
            fill="x", padx=PAD)
        ctk.CTkLabel(left, text=f"  {t_desc}", font=("Segoe UI", 9), text_color=TEXT_MUTED, anchor="w").pack(
            fill="x", padx=PAD, pady=(0, PAD_S))

        ctk.CTkFrame(left, height=1, fg_color="#2a4a6a").pack(fill="x", padx=PAD, pady=PAD_S)

        ctk.CTkLabel(left, text="Discovered hosts:", font=FONT_SMALL, anchor="w").pack(
            fill="x", padx=PAD)
        hosts_box = ctk.CTkTextbox(left, font=FONT_MONO_SM, fg_color="#080e18", text_color="#88ddaa")
        hosts_box.pack(fill="both", expand=True, padx=PAD, pady=(0, PAD))
        hosts_box.insert("end", "\n".join(unique_hosts) if unique_hosts else "(none)")
        hosts_box.configure(state="disabled")

        # ── Right: preset picker ─────────────────────────────────────────────
        right = ctk.CTkFrame(popup, fg_color=BG_SECONDARY, corner_radius=CARD_CORNER)
        right.pack(side="right", fill="both", expand=True, padx=(PAD_S, PAD), pady=PAD)

        ctk.CTkLabel(right, text="🎯 Choose Follow-up Scan", font=FONT_H1, anchor="w").pack(
            fill="x", padx=PAD, pady=(PAD, PAD_S))

        # Context summary line
        ports_summary = ", ".join(map(str, unique_ports[:6])) + ("…" if len(unique_ports) > 6 else "") or "none"
        ctk.CTkLabel(
            right,
            text=(
                f"{len(unique_hosts)} host(s) · ports {ports_summary} · "
                f"timing -{t_level}  ({t_desc})"
            ),
            font=("Segoe UI", 9), text_color=TEXT_MUTED, anchor="w", wraplength=480,
        ).pack(fill="x", padx=PAD, pady=(0, PAD_S))

        ctk.CTkFrame(right, height=1, fg_color="#2a4a6a").pack(fill="x", padx=PAD, pady=(0, PAD_S))

        ctk.CTkLabel(
            right,
            text="Select a scan profile.  Port scans and host-discovery presets are hidden "
                 "because ports and live hosts are already known.",
            font=("Segoe UI", 9), text_color=TEXT_MUTED, anchor="w", wraplength=480,
            justify="left",
        ).pack(fill="x", padx=PAD, pady=(0, PAD_S))

        # ── Helper: build nmap command from preset + discovered data ──────────
        def _run_preset(preset: ScanPreset) -> None:
            parts: list[str] = ["nmap", f"-{t_level}"]
            if unique_ports:
                parts.append(f"-p{','.join(map(str, unique_ports))}")
            # Add preset flags, stripping -T? so we don't duplicate timing
            preset_flag_set = set()
            for flag in preset.flags:
                if not (flag.startswith("-T") and len(flag) == 3 and flag[2].isdigit()):
                    parts.append(flag)
                    preset_flag_set.add(flag.split("=")[0])
            # Append observed network-aware timing/rate parameters when not set by preset
            skip_next = False
            for tok in adaptive_flags:
                if skip_next:
                    skip_next = False
                    continue
                if tok.startswith("--") and tok in preset_flag_set:
                    # Skip option token (and its value if paired)
                    skip_next = tok in {"--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout", "--max-rate", "--scan-delay"}
                    continue
                parts.append(tok)
            if preset.scripts:
                parts.append(f"--script={','.join(preset.scripts)}")
            if preset.script_args:
                parts.extend(["--script-args", ",".join(preset.script_args)])
            # Targets: discovered live hosts; fall back to config target
            raw_targets = unique_hosts if unique_hosts else [
                t.strip() for t in self._target_var.get().split(",") if t.strip()
            ]
            parts.extend(raw_targets)
            cmd = " ".join(shlex.quote(p) for p in parts)
            if self._on_run_nmap:
                self._on_run_nmap(cmd)
            popup.destroy()

        # ── Scrollable preset list ────────────────────────────────────────────
        scroll = ctk.CTkScrollableFrame(right, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=PAD_S, pady=(0, PAD_S))

        visible_presets = [
            p for p in PRESET_CATALOGUE
            if p.category not in _EXCLUDED_PRESET_CATS and not p.no_port_scan
        ]

        current_cat: str | None = None
        for preset in visible_presets:
            # Category heading
            if preset.category != current_cat:
                current_cat = preset.category
                ctk.CTkLabel(
                    scroll,
                    text=f"── {preset.category} ──",
                    font=FONT_H2, text_color=ACCENT, anchor="w",
                ).pack(fill="x", padx=PAD_S, pady=(PAD_S, 2))

            # Preset card
            card = ctk.CTkFrame(scroll, fg_color=BG_CARD, corner_radius=6)
            card.pack(fill="x", padx=PAD_S, pady=2)
            card.columnconfigure(0, weight=1)
            card.columnconfigure(1, weight=0)

            info = ctk.CTkFrame(card, fg_color="transparent")
            info.grid(row=0, column=0, sticky="nsew", padx=PAD_S, pady=PAD_S)

            name_row = ctk.CTkFrame(info, fg_color="transparent")
            name_row.pack(fill="x")
            ctk.CTkLabel(
                name_row, text=preset.name, font=FONT_SMALL, anchor="w",
            ).pack(side="left")
            if preset.requires_root:
                ctk.CTkLabel(
                    name_row, text=" root ",
                    font=("Segoe UI", 8), fg_color="#4a1a00",
                    corner_radius=3, text_color="#ffaa44",
                ).pack(side="left", padx=(PAD_S, 0))

            desc = preset.description
            if len(desc) > 110:
                desc = desc[:107] + "…"
            ctk.CTkLabel(
                info, text=desc,
                font=("Segoe UI", 9), text_color=TEXT_MUTED,
                anchor="w", wraplength=340, justify="left",
            ).pack(fill="x")

            ctk.CTkButton(
                card, text="▶  Run",
                fg_color=ACCENT, hover_color=ACCENT_HOVER,
                corner_radius=BTN_CORNER, font=FONT_SMALL,
                width=80,
                command=lambda p=preset: _run_preset(p),
            ).grid(row=0, column=1, sticky="e", padx=PAD_S, pady=PAD_S)

        # ── Bottom: export + close ────────────────────────────────────────────
        btn_row = ctk.CTkFrame(right, fg_color="transparent")
        btn_row.pack(fill="x", padx=PAD, pady=(0, PAD))

        def _export_json() -> None:
            import json as _json
            import tkinter.filedialog as _fd
            path = _fd.asksaveasfilename(
                title="Export results as JSON",
                defaultextension=".json",
                filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
            )
            if not path:
                return
            data = {
                "target": self._target_var.get().strip(),
                "timing_recommendation": t_level,
                "open_endpoints": all_open,
                "stats": {
                    "open": len(all_open),
                    "unique_hosts": len(unique_hosts),
                    "final_rate_pps": round(final_rate, 2),
                    "rtt_ms": round(rtt, 2) if rtt else None,
                },
            }
            try:
                with open(path, "w") as f:
                    _json.dump(data, f, indent=2)
            except OSError as exc:
                import tkinter.messagebox as _mb
                _mb.showerror("Export Failed", str(exc))

        def _export_csv() -> None:
            import csv
            import tkinter.filedialog as _fd
            path = _fd.asksaveasfilename(
                title="Export results as CSV",
                defaultextension=".csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            )
            if not path:
                return
            try:
                with open(path, "w", newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=["host", "port", "service", "banner"], extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(all_open)
            except OSError as exc:
                import tkinter.messagebox as _mb
                _mb.showerror("Export Failed", str(exc))

        def _export_report() -> None:
            import tkinter.filedialog as _fd
            from pathlib import Path as _Path
            path = _fd.asksaveasfilename(
                title="Export Smart Scan Engagement Report",
                defaultextension=".html",
                filetypes=[("HTML report", "*.html"), ("Markdown report", "*.md"), ("All files", "*.*")],
            )
            if not path:
                return
            hosts_map: dict[str, list[dict[str, Any]]] = {}
            for item in all_open:
                hosts_map.setdefault(str(item["host"]), []).append({
                    "port": item["port"],
                    "proto": "tcp",
                    "state": "open",
                    "service": item.get("service", "unknown"),
                    "banner": item.get("banner", ""),
                })
            hosts_payload = [
                {"host": h, "status": "up", "os_guess": "Unknown", "ports": plist}
                for h, plist in hosts_map.items()
            ]
            stats_dict = stats.model_dump() if stats else None
            try:
                if path.lower().endswith(".md"):
                    content = generate_markdown_report(
                        target=self._target_var.get().strip(),
                        hosts=hosts_payload,
                        smart_stats=stats_dict,
                    )
                else:
                    content = generate_html_report(
                        target=self._target_var.get().strip(),
                        hosts=hosts_payload,
                        smart_stats=stats_dict,
                    )
                _Path(path).write_text(content, encoding="utf-8")
            except OSError as exc:
                import tkinter.messagebox as _mb
                _mb.showerror("Export Failed", str(exc))

        ctk.CTkButton(
            btn_row, text="💾 JSON",
            fg_color="#1a3a2a", hover_color="#2a5a3a",
            corner_radius=BTN_CORNER, command=_export_json,
        ).pack(side="left", fill="x", expand=True, padx=(0, PAD_S))
        ctk.CTkButton(
            btn_row, text="📄 CSV",
            fg_color="#1a3a2a", hover_color="#2a5a3a",
            corner_radius=BTN_CORNER, command=_export_csv,
        ).pack(side="left", fill="x", expand=True, padx=(0, PAD_S))
        ctk.CTkButton(
            btn_row, text="📑 Report",
            fg_color="#1a3a5a", hover_color="#2a5a7a",
            corner_radius=BTN_CORNER, command=_export_report,
        ).pack(side="left", fill="x", expand=True, padx=(0, PAD_S))
        ctk.CTkButton(
            btn_row, text="📊 Dashboard",
            fg_color="#1a3a5a", hover_color="#2a4a6a",
            corner_radius=BTN_CORNER,
            command=lambda: (
                self._on_hosts_discovered(all_open, final_rate) if all_open else None,
                popup.destroy(),
            ),
        ).pack(side="left", fill="x", expand=True, padx=(0, PAD_S))
        ctk.CTkButton(
            btn_row, text="Close",
            fg_color="transparent", hover_color="#2a2a3a",
            corner_radius=BTN_CORNER, command=popup.destroy,
        ).pack(side="left", fill="x", expand=True)
