from __future__ import annotations

import asyncio
import contextlib
import heapq
import ipaddress
import os
import random
import socket as _socket
import ssl
import struct
import subprocess
import threading
import time
from collections import deque
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Any, Callable

from .models import (
    DiscoveryConfig,
    DiscoveryOutput,
    DiscoveryStats,
    Endpoint,
    ProbeResult,
)
from .utils import expand_targets, is_privileged_user

_COMMON_WEIGHTS: dict[int, int] = {
    80: 100, 443: 100, 22: 95, 21: 80, 25: 75, 53: 70,
    3306: 70, 5432: 65, 3389: 65, 8080: 60, 8443: 55,
    445: 55, 139: 50, 110: 50, 143: 50, 23: 45, 8888: 40,
    6379: 40, 27017: 38, 9200: 35, 9300: 35, 2181: 30,
}

# Precomputed minimal protocol probes for noisy/common UDP services.
_UDP_PROTOCOL_PROBES: dict[int, bytes] = {
    # Minimal DNS query header (transaction 0x241a, root NS query)
    53: b"\x24\x1a\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01",
    # NTP client mode-3 request (48 bytes)
    123: b"\x1b" + b"\x00" * 47,
    # Minimal SNMPv1 public GetRequest
    161: bytes.fromhex(
        "302602010004067075626c6963a019020471b4b568020100020100300b300906052b060102010500"
    ),
    # SSDP M-SEARCH probe
    1900: (
        b"M-SEARCH * HTTP/1.1\r\n"
        b"HOST:239.255.255.250:1900\r\n"
        b'MAN:"ssdp:discover"\r\n'
        b"MX:1\r\n"
        b"ST:ssdp:all\r\n\r\n"
    ),
}


def _udp_payload_for_port(port: int) -> bytes:
    """Return a lightweight protocol-appropriate or random entropy UDP payload."""
    static = _UDP_PROTOCOL_PROBES.get(port)
    if static is not None:
        return static
    return os.urandom(random.randint(4, 12))


def await_fallback_probe(endpoint: Endpoint, timeout_s: float) -> ProbeResult:
    """Synchronous TCP-connect fallback used when raw socket permission fails."""
    import socket as _s

    start = time.perf_counter()
    sock: _s.socket | None = None
    try:
        sock = _s.socket(_s.AF_INET6 if ":" in endpoint.host else _s.AF_INET, _s.SOCK_STREAM)
        sock.settimeout(timeout_s)
        sock.connect((endpoint.host, endpoint.port))
        rtt_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(endpoint=endpoint, status="open", rtt_ms=rtt_ms)
    except ConnectionRefusedError:
        rtt_ms = (time.perf_counter() - start) * 1000.0
        return ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)
    except _s.timeout:
        return ProbeResult(endpoint=endpoint, status="timeout")
    except Exception as exc:
        return ProbeResult(endpoint=endpoint, status="error", error=str(exc))
    finally:
        if sock is not None:
            sock.close()


@dataclass
class TargetNetworkState:
    """Per-host RTT, jitter, and firewall drop / rate-limit state."""

    host: str
    srtt_ms: float | None = None
    rttvar_ms: float | None = None
    min_rtt_ms: float | None = None
    responded_probes: int = 0
    timeout_probes: int = 0
    consecutive_timeouts: int = 0
    recent_outcomes: deque[bool] = field(default_factory=lambda: deque(maxlen=16))
    last_probe_ts: float = 0.0
    cooldown_until: float = 0.0
    rate_limited: bool = False
    firewall_silent: bool = False

    def record_response(self, rtt_ms: float) -> None:
        self.responded_probes += 1
        self.consecutive_timeouts = 0
        self.firewall_silent = False
        self.recent_outcomes.append(True)
        if self.min_rtt_ms is None or rtt_ms < self.min_rtt_ms:
            self.min_rtt_ms = rtt_ms
        if self.srtt_ms is None:
            self.srtt_ms = rtt_ms
            self.rttvar_ms = max(rtt_ms * 0.5, 5.0)
        else:
            prev_var = self.rttvar_ms if self.rttvar_ms is not None else 5.0
            self.rttvar_ms = 0.75 * prev_var + 0.25 * abs(self.srtt_ms - rtt_ms)
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * rtt_ms

    def record_timeout(self, cooldown_s: float) -> bool:
        """Record timeout and return True when a new firewall rate-limit surge is detected."""
        self.timeout_probes += 1
        self.consecutive_timeouts += 1
        self.recent_outcomes.append(False)

        if self.responded_probes >= 2:
            drop_ratio = sum(1 for ok in self.recent_outcomes if not ok) / len(self.recent_outcomes)
            if self.consecutive_timeouts >= 4 or (len(self.recent_outcomes) >= 8 and drop_ratio >= 0.55):
                newly_limited = not self.rate_limited
                self.rate_limited = True
                self.cooldown_until = max(self.cooldown_until, time.monotonic() + cooldown_s)
                return newly_limited
        elif self.consecutive_timeouts >= 8:
            self.firewall_silent = True
        return False

    def effective_timeout(self, cfg: DiscoveryConfig) -> float:
        if not cfg.adaptive_timeout or self.srtt_ms is None:
            return cfg.connect_timeout_s
        var = self.rttvar_ms if self.rttvar_ms is not None else max(self.srtt_ms * 0.25, 5.0)
        rto_s = (self.srtt_ms + 4.0 * var + 15.0) / 1000.0
        return max(cfg.min_timeout_s, min(cfg.max_timeout_s, rto_s))


class TargetNetworkTracker:
    """Aggregates TargetNetworkState across all scanned target IPs."""

    def __init__(self, cfg: DiscoveryConfig) -> None:
        self._cfg = cfg
        self._hosts: dict[str, TargetNetworkState] = {}

    def get(self, host: str) -> TargetNetworkState:
        state = self._hosts.get(host)
        if state is None:
            state = TargetNetworkState(host=host)
            self._hosts[host] = state
        return state

    def all_states(self) -> list[TargetNetworkState]:
        return list(self._hosts.values())

    def average_timeout(self) -> float:
        timeouts = [s.effective_timeout(self._cfg) for s in self._hosts.values() if s.srtt_ms is not None]
        if not timeouts:
            return self._cfg.connect_timeout_s
        return sum(timeouts) / len(timeouts)

    def aggregate_jitter_ms(self) -> float | None:
        vars_ = [s.rttvar_ms for s in self._hosts.values() if s.rttvar_ms is not None]
        if not vars_:
            return None
        return round(sum(vars_) / len(vars_), 2)

    def rate_limited_hosts(self) -> list[str]:
        return sorted(h for h, s in self._hosts.items() if s.rate_limited)


class AdaptiveRateController:
    """Scale-invariant PID + AIMD rate controller with jitter headroom & backoff cooldown."""

    def __init__(self, cfg: DiscoveryConfig) -> None:
        self.cfg = cfg
        self.rate = cfg.initial_rate
        self._e_prev = 0.0
        self._e_prev2 = 0.0
        self._rtt_filtered: float | None = None
        self._rtt_base: float | None = None
        self._rtt_jitter: float | None = None
        self._timeout_events: deque[float] = deque()
        self._warmup_count: int = 0
        self._cooldown_until: float = 0.0

    def calibration_update(self, rtt_ms: float) -> None:
        prev_filtered = self._rtt_filtered
        if self._rtt_filtered is None:
            self._rtt_filtered = rtt_ms
            self._rtt_jitter = 0.0
        else:
            alpha = self.cfg.ewma_alpha
            self._rtt_filtered = (1 - alpha) * self._rtt_filtered + alpha * rtt_ms
            diff = abs(rtt_ms - prev_filtered) if prev_filtered is not None else 0.0
            prev_jitter = self._rtt_jitter or 0.0
            self._rtt_jitter = (1 - alpha) * prev_jitter + alpha * diff

        self._warmup_count += 1
        if self._warmup_count >= self.cfg.rtt_base_warmup_samples:
            if self._rtt_base is None:
                self._rtt_base = self._rtt_filtered
            else:
                self._rtt_base = min(self._rtt_base, self._rtt_filtered)

    def register_timeout(self) -> None:
        """Record a loss / rate-limit event inside the sliding loss window."""
        now = time.monotonic()
        self._timeout_events.append(now)
        self._prune_timeout_events(now)

    def _prune_timeout_events(self, now: float) -> None:
        while self._timeout_events and (now - self._timeout_events[0]) > self.cfg.loss_window_s:
            self._timeout_events.popleft()

    def control_update(self) -> None:
        if self._rtt_filtered is None:
            return
        if self._rtt_base is None:
            self._rtt_base = self._rtt_filtered

        now = time.monotonic()
        self._prune_timeout_events(now)

        # Loss / rate-limit burst: AIMD multiplicative decrease + cooldown
        if len(self._timeout_events) >= self.cfg.loss_threshold:
            self.rate = max(self.cfg.r_min, self.cfg.aimd_beta * self.rate)
            self._timeout_events.clear()
            self._e_prev = 0.0
            self._e_prev2 = 0.0
            self._cooldown_until = now + self.cfg.backoff_cooldown_s
            return

        # Scale-invariant PID using bounded jitter-aware latency headroom
        jitter_cap = max(self.cfg.target_delta_ms, 0.35 * self._rtt_base)
        jitter_margin = min(0.5 * (self._rtt_jitter or 0.0), jitter_cap)
        rtt_target = self._rtt_base + max(self.cfg.target_delta_ms, jitter_margin)
        denom = max(rtt_target, 5.0)
        e_t = (rtt_target - self._rtt_filtered) / denom

        pid_rel = (
            self.cfg.kp * (e_t - self._e_prev)
            + self.cfg.ki * e_t
            + self.cfg.kd * (e_t - 2 * self._e_prev + self._e_prev2)
        )
        # During post-backoff recovery, keep upward step conservative to prevent re-triggering IDS/IPS.
        max_up = 0.05 if now < self._cooldown_until else 0.25
        rel_step = max(-0.35, min(max_up, 2.0 * pid_rel))
        new_rate = self.rate * (1.0 + rel_step)
        self.rate = max(self.cfg.r_min, min(self.cfg.r_max, new_rate))

        self._e_prev2 = self._e_prev
        self._e_prev = e_t

    @property
    def filtered_rtt_ms(self) -> float | None:
        return self._rtt_filtered

    @property
    def base_rtt_ms(self) -> float | None:
        return self._rtt_base

    @property
    def jitter_ms(self) -> float | None:
        return self._rtt_jitter


def build_nmap_recommendations(
    cfg: DiscoveryConfig,
    *,
    srtt_ms: float | None,
    rtt_base_ms: float | None,
    jitter_ms: float | None,
    final_rate: float,
    total_count: int,
    timeout_count: int,
    rate_limited_hosts: list[str],
    multi_host: bool = False,
) -> tuple[str, str, list[str]]:
    """Classify observed network condition and derive Nmap timing/RTT/rate flags."""
    timeout_ratio = timeout_count / max(total_count, 1)
    effective_rtt = srtt_ms if srtt_ms is not None else rtt_base_ms
    congestion_delta = (
        (srtt_ms - rtt_base_ms)
        if (srtt_ms is not None and rtt_base_ms is not None)
        else 0.0
    )

    if rate_limited_hosts or (total_count >= 5 and timeout_ratio >= 0.45):
        net_profile = "rate_limited"
    elif rtt_base_ms is not None and congestion_delta > max(15.0, 0.5 * rtt_base_ms):
        net_profile = "congested"
    elif effective_rtt is None:
        net_profile = "unknown"
    elif effective_rtt < 5.0:
        net_profile = "lan"
    elif effective_rtt < 35.0:
        net_profile = "metro"
    elif effective_rtt < 150.0:
        net_profile = "wan"
    else:
        net_profile = "high_latency"

    if cfg.scan_profile in ("stealth", "polite"):
        t_level = "T2"
    elif net_profile == "rate_limited":
        t_level = "T2"
    elif net_profile == "congested":
        t_level = "T3"
    elif net_profile == "lan":
        t_level = "T5" if cfg.scan_profile == "aggressive" else "T4"
    elif net_profile in ("metro", "wan"):
        t_level = "T4" if net_profile == "metro" and timeout_ratio < 0.1 else "T3"
    elif net_profile == "high_latency":
        t_level = "T2"
    else:
        t_level = "T3"

    flags: list[str] = []
    if effective_rtt is not None:
        var = jitter_ms if jitter_ms is not None else max(effective_rtt * 0.25, 5.0)
        min_rtt = max(20, int(effective_rtt * 0.7))
        init_rtt = max(min_rtt + 10, int(effective_rtt + 2.0 * var))
        max_rtt = max(init_rtt + 50, min(5000, int(effective_rtt + 4.0 * var + 40.0)))
        flags.extend([
            "--min-rtt-timeout", f"{min_rtt}ms",
            "--initial-rtt-timeout", f"{init_rtt}ms",
            "--max-rtt-timeout", f"{max_rtt}ms",
        ])

    if net_profile == "rate_limited" or cfg.scan_profile in ("stealth", "polite"):
        max_rate = max(5, int(final_rate * 0.5))
        flags.extend(["--max-rate", str(max_rate)])
        if net_profile == "rate_limited":
            flags.extend(["--scan-delay", "50ms"])
    elif net_profile == "congested":
        max_rate = max(15, int(final_rate * 0.7))
        flags.extend(["--max-rate", str(max_rate)])
    else:
        max_rate = max(20, int(final_rate * 0.9))
        flags.extend(["--max-rate", str(max_rate)])

    if multi_host or cfg.scan_profile == "stealth":
        flags.append("--randomize-hosts")

    return net_profile, t_level, flags


_TLS_PORTS: frozenset[int] = frozenset({443, 465, 636, 990, 993, 995, 8443, 9443})
_HTTP_PORTS: frozenset[int] = frozenset({80, 3000, 5000, 8000, 8008, 8080, 8888, 9000})
_PORT_HINTS: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    27017: "mongodb",
}


def _infer_service_hint(port: int, banner: str | None, tls_info: dict[str, Any] | None) -> str | None:
    if banner:
        low = banner.lower()
        if low.startswith("ssh-"):
            return "ssh"
        if "http/" in low:
            return "https" if (tls_info or port in _TLS_PORTS) else "http"
        if low.startswith("220") and ("ftp" in low or port == 21):
            return "ftp"
        if low.startswith("220"):
            return "smtp"
        if low.startswith("+ok"):
            return "pop3"
        if low.startswith("* ok"):
            return "imap"
        if "redis" in low or low.startswith("-err"):
            return "redis"
        if "mysql" in low or "mariadb" in low:
            return "mysql"
    if tls_info:
        return _PORT_HINTS.get(port, "tls")
    return _PORT_HINTS.get(port)


class _RawSynMultiplexer:
    """Shared raw-socket SYN sender and single-thread receiver demultiplexer.

    Eliminates per-probe raw-socket contention under concurrency and sends an
    explicit RST when SYN-ACK arrives so target half-open queues stay clean.
    """

    def __init__(self, *, fragmented: bool = False) -> None:
        self.fragmented = fragmented
        self.available = False
        self._send_sock: _socket.socket | None = None
        self._recv_sock: _socket.socket | None = None
        self._lock = threading.Lock()
        self._pending: dict[
            tuple[str, int, int],
            tuple[asyncio.AbstractEventLoop, asyncio.Future[ProbeResult], Endpoint, int, float],
        ] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        try:
            send_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_RAW, _socket.IPPROTO_RAW)
            send_sock.setsockopt(_socket.IPPROTO_IP, _socket.IP_HDRINCL, 1)
            recv_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_RAW, _socket.IPPROTO_TCP)
            recv_sock.settimeout(0.1)
        except (PermissionError, OSError):
            self.available = False
            return False

        self._send_sock = send_sock
        self._recv_sock = recv_sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._thread.start()
        self.available = True
        return True

    def _send_rst(
        self,
        src_addr: bytes,
        dst_addr: bytes,
        src_port: int,
        dst_port: int,
        seq_num: int,
    ) -> None:
        if self._send_sock is None:
            return
        tcp_doff = 5 << 4
        rst_flag = 0x004
        base_hdr = struct.pack(
            "!HHLLBBHHH",
            src_port, dst_port, seq_num, 0, tcp_doff, rst_flag, 0, 0, 0,
        )
        pseudo = struct.pack("!4s4sBBH", src_addr, dst_addr, 0, _socket.IPPROTO_TCP, len(base_hdr))
        cksum = SmartScanModule._ip_checksum(pseudo + base_hdr)
        tcp_hdr = struct.pack(
            "!HHLLBBHHH",
            src_port, dst_port, seq_num, 0, tcp_doff, rst_flag, 0, cksum, 0,
        )
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            (4 << 4) + 5, 0, 0, random.randint(1, 65535), 0, 64, _socket.IPPROTO_TCP, 0, src_addr, dst_addr,
        )
        with contextlib.suppress(OSError):
            self._send_sock.sendto(ip_hdr + tcp_hdr, (_socket.inet_ntoa(dst_addr), 0))

    def _recv_loop(self) -> None:
        assert self._recv_sock is not None
        while not self._stop.is_set():
            try:
                raw, _ = self._recv_sock.recvfrom(2048)
            except _socket.timeout:
                continue
            except OSError:
                break

            if len(raw) < 40:
                continue
            ip_hdr_len = (raw[0] & 0x0F) * 4
            if ip_hdr_len < 20 or len(raw) < ip_hdr_len + 14:
                continue
            remote_ip = _socket.inet_ntoa(raw[12:16])
            local_addr = raw[16:20]
            remote_addr = raw[12:16]
            tcp_raw = raw[ip_hdr_len:]
            r_src_port, r_dst_port = struct.unpack("!HH", tcp_raw[0:4])
            key = (remote_ip, r_src_port, r_dst_port)

            with self._lock:
                entry = self._pending.get(key)
                if entry is None:
                    continue
                loop, fut, endpoint, seq_num, start = entry
                tcp_flags = tcp_raw[13]
                ack_num = struct.unpack("!L", tcp_raw[8:12])[0]
                rtt_ms = (time.perf_counter() - start) * 1000.0

                if (tcp_flags & 0x12) == 0x12 and ack_num == ((seq_num + 1) & 0xFFFFFFFF):
                    self._pending.pop(key, None)
                    self._send_rst(local_addr, remote_addr, r_dst_port, r_src_port, ack_num)
                    res = ProbeResult(endpoint=endpoint, status="open", rtt_ms=rtt_ms)
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(lambda f=fut, r=res: f.done() or f.set_result(r))
                elif tcp_flags & 0x04:
                    self._pending.pop(key, None)
                    res = ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)
                    with contextlib.suppress(RuntimeError):
                        loop.call_soon_threadsafe(lambda f=fut, r=res: f.done() or f.set_result(r))

    @staticmethod
    def _resolve_outbound_src(dst_ip: str, dst_port: int) -> str | None:
        sock = None
        try:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            sock.connect((dst_ip, dst_port))
            src_ip = sock.getsockname()[0]
            return src_ip if src_ip and src_ip != "0.0.0.0" else None
        except OSError:
            return None
        finally:
            if sock is not None:
                sock.close()

    async def probe(self, endpoint: Endpoint, timeout_s: float) -> ProbeResult | None:
        """Send a raw SYN via the shared mux; return None if fallback to TCP connect is needed."""
        if not self.available or self._send_sock is None or ":" in endpoint.host:
            return None
        try:
            dst_ip = await asyncio.to_thread(_socket.gethostbyname, endpoint.host)
        except OSError as exc:
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))

        src_ip = self._resolve_outbound_src(dst_ip, endpoint.port)
        if not src_ip:
            return None

        src_addr = _socket.inet_aton(src_ip)
        dst_addr = _socket.inet_aton(dst_ip)
        loop = asyncio.get_running_loop()
        src_port = random.randint(32768, 60999)
        seq_num = random.randint(0, 0xFFFFFFFF)
        key = (dst_ip, endpoint.port, src_port)
        fut: asyncio.Future[ProbeResult] = loop.create_future()
        start = time.perf_counter()

        with self._lock:
            while key in self._pending:
                src_port = random.randint(32768, 60999)
                key = (dst_ip, endpoint.port, src_port)
            self._pending[key] = (loop, fut, endpoint, seq_num, start)

        try:
            packets = SmartScanModule._build_syn_packets(
                src_addr, dst_addr, src_port, endpoint.port, seq_num, self.fragmented
            )
            for pkt in packets:
                self._send_sock.sendto(pkt, (dst_ip, 0))
            return await asyncio.wait_for(fut, timeout=timeout_s)
        except asyncio.TimeoutError:
            return ProbeResult(endpoint=endpoint, status="timeout")
        except PermissionError:
            return None
        except OSError as exc:
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))
        finally:
            with self._lock:
                self._pending.pop(key, None)

    def close(self) -> None:
        self._stop.set()
        self.available = False
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=0.5)
        for sock in (self._send_sock, self._recv_sock):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
        self._send_sock = None
        self._recv_sock = None
        with self._lock:
            for loop, fut, *_ in self._pending.values():
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(lambda f=fut: f.done() or f.cancel())
            self._pending.clear()


class SmartScanModule:
    # Fallback hard ceiling on in-flight coroutines; Little's Law governs live window.
    _MAX_INFLIGHT = 2048

    def __init__(self, cfg: DiscoveryConfig | None = None) -> None:
        self.cfg = cfg or DiscoveryConfig()
        self.controller = AdaptiveRateController(self.cfg)
        self._syn_mux: _RawSynMultiplexer | None = None

    async def _probe(self, endpoint: Endpoint, timeout_s: float | None = None) -> ProbeResult:
        """Dispatch to the probe implementation selected by cfg.probe_type."""
        effective_timeout = self.cfg.connect_timeout_s if timeout_s is None else timeout_s
        pt = self.cfg.probe_type
        if pt == "udp":
            return await self._probe_udp(endpoint, effective_timeout)
        if pt == "icmp":
            return await self._probe_icmp(endpoint, effective_timeout)
        if pt == "tcp_syn":
            if not is_privileged_user():
                return await self._probe_tcp_connect(endpoint, effective_timeout)
            if self._syn_mux is not None and self._syn_mux.available:
                res = await self._syn_mux.probe(endpoint, effective_timeout)
                if res is not None:
                    if res.status == "open" and self.cfg.grab_banners:
                        banner, hint, tls_info = await self._grab_tcp_banner(endpoint)
                        res = res.model_copy(update={"banner": banner, "service_hint": hint, "tls_info": tls_info})
                    return res
            res = await self._probe_tcp_syn_raw(endpoint, effective_timeout)
            if res.status == "open" and self.cfg.grab_banners:
                banner, hint, tls_info = await self._grab_tcp_banner(endpoint)
                res = res.model_copy(update={"banner": banner, "service_hint": hint, "tls_info": tls_info})
            return res
        return await self._probe_tcp_connect(endpoint, effective_timeout)

    # ── Banner & TLS inspection ──────────────────────────────────────────────

    @staticmethod
    def _extract_tls_cert_info(cert: dict[str, Any] | None) -> dict[str, Any] | None:
        if not cert:
            return None
        subject_parts = []
        for rdn in cert.get("subject", ()):
            for k, v in rdn:
                if k == "commonName":
                    subject_parts.append(v)
        issuer_parts = []
        for rdn in cert.get("issuer", ()):
            for k, v in rdn:
                if k in ("organizationName", "commonName"):
                    issuer_parts.append(v)
        sans = [val for typ, val in cert.get("subjectAltName", ()) if typ == "DNS"][:6]
        return {
            "subject_cn": subject_parts[0] if subject_parts else None,
            "issuer": ", ".join(issuer_parts) if issuer_parts else None,
            "not_after": cert.get("notAfter"),
            "sans": sans,
        }

    async def _grab_tcp_banner(
        self,
        endpoint: Endpoint,
        existing_reader: asyncio.StreamReader | None = None,
        existing_writer: asyncio.StreamWriter | None = None,
    ) -> tuple[str | None, str | None, dict[str, Any] | None]:
        """Non-intrusively read service greeting, HTTP Server header, or TLS cert metadata."""
        timeout = self.cfg.banner_timeout_s
        af = _socket.AF_INET6 if ":" in endpoint.host else _socket.AF_INET
        banner: str | None = None
        tls_info: dict[str, Any] | None = None

        if endpoint.port in _TLS_PORTS:
            writer = None
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(endpoint.host, endpoint.port, family=af, ssl=ctx),
                    timeout=max(timeout, 0.75),
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is not None:
                    tls_info = self._extract_tls_cert_info(ssl_obj.getpeercert())
                req = f"HEAD / HTTP/1.0\r\nHost: {endpoint.host}\r\nConnection: close\r\n\r\n".encode()
                writer.write(req)
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(512), timeout=timeout)
                banner = raw.decode(errors="replace").strip()[:220] or None
            except Exception:
                pass
            finally:
                if writer is not None:
                    writer.close()
                    with contextlib.suppress(Exception):
                        await writer.wait_closed()
            return banner, _infer_service_hint(endpoint.port, banner, tls_info), tls_info

        reader = existing_reader
        writer = existing_writer
        owns_conn = False
        try:
            if reader is None or writer is None:
                owns_conn = True
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(endpoint.host, endpoint.port, family=af),
                    timeout=max(timeout, 0.5),
                )
            if endpoint.port in _HTTP_PORTS:
                req = f"HEAD / HTTP/1.0\r\nHost: {endpoint.host}\r\nConnection: close\r\n\r\n".encode()
                writer.write(req)
                await writer.drain()
                raw = await asyncio.wait_for(reader.read(512), timeout=timeout)
                banner = raw.decode(errors="replace").strip()[:220] or None
            else:
                with contextlib.suppress(asyncio.TimeoutError):
                    raw = await asyncio.wait_for(reader.read(512), timeout=timeout)
                    decoded = raw.decode(errors="replace").strip()
                    if decoded:
                        banner = decoded[:220]
        except Exception:
            pass
        finally:
            if owns_conn and writer is not None:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()

        return banner, _infer_service_hint(endpoint.port, banner, tls_info), tls_info

    # ── Probe implementations ─────────────────────────────────────────────────

    async def _probe_tcp_connect(self, endpoint: Endpoint, timeout_s: float) -> ProbeResult:
        """Full-handshake TCP connect probe (works without root, supports IPv4+IPv6)."""
        start = time.perf_counter()
        writer = None
        af = _socket.AF_INET6 if ":" in endpoint.host else _socket.AF_INET
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(endpoint.host, endpoint.port, family=af),
                timeout=timeout_s,
            )
            rtt_ms = (time.perf_counter() - start) * 1000.0
            banner: str | None = None
            service_hint: str | None = None
            tls_info: dict[str, Any] | None = None
            if self.cfg.grab_banners:
                if endpoint.port in _TLS_PORTS:
                    writer.close()
                    with contextlib.suppress(Exception):
                        await writer.wait_closed()
                    writer = None
                    banner, service_hint, tls_info = await self._grab_tcp_banner(endpoint)
                else:
                    banner, service_hint, tls_info = await self._grab_tcp_banner(endpoint, reader, writer)
            return ProbeResult(
                endpoint=endpoint,
                status="open",
                rtt_ms=rtt_ms,
                banner=banner,
                service_hint=service_hint,
                tls_info=tls_info,
            )
        except asyncio.TimeoutError:
            return ProbeResult(endpoint=endpoint, status="timeout")
        except ConnectionRefusedError:
            rtt_ms = (time.perf_counter() - start) * 1000.0
            return ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)
        except OSError as exc:
            if exc.errno in {111, 61, 104, 54, 10061, 10054}:
                rtt_ms = (time.perf_counter() - start) * 1000.0
                return ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))
        except Exception as exc:  # pragma: no cover
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()

    async def _probe_udp(self, endpoint: Endpoint, timeout_s: float) -> ProbeResult:
        """Protocol-aware UDP probe distinguishing real replies from filtered timeouts."""
        loop = asyncio.get_running_loop()
        try:
            result: ProbeResult = await asyncio.wait_for(
                loop.run_in_executor(None, self._udp_probe_sync, endpoint, timeout_s),
                timeout=timeout_s + 1.0,
            )
            return result
        except asyncio.TimeoutError:
            return ProbeResult(endpoint=endpoint, status="timeout")

    def _udp_probe_sync(self, endpoint: Endpoint, timeout_s: float | None = None) -> ProbeResult:
        timeout = self.cfg.connect_timeout_s if timeout_s is None else timeout_s
        start = time.perf_counter()
        af = _socket.AF_INET6 if ":" in endpoint.host else _socket.AF_INET
        sock = _socket.socket(af, _socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.connect((endpoint.host, endpoint.port))
            sock.send(_udp_payload_for_port(endpoint.port))
            try:
                sock.recv(256)
                rtt_ms = (time.perf_counter() - start) * 1000.0
                return ProbeResult(endpoint=endpoint, status="open", rtt_ms=rtt_ms)
            except _socket.timeout:
                # No reply and no ICMP Port-Unreachable -> filtered/open|filtered timeout
                return ProbeResult(endpoint=endpoint, status="timeout")
        except ConnectionRefusedError:
            rtt_ms = (time.perf_counter() - start) * 1000.0
            return ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)
        except OSError as exc:
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))
        finally:
            sock.close()

    async def _probe_icmp(self, endpoint: Endpoint, timeout_s: float) -> ProbeResult:
        """ICMP echo probe using system ping."""
        loop = asyncio.get_running_loop()
        try:
            result: ProbeResult = await asyncio.wait_for(
                loop.run_in_executor(None, self._icmp_probe_sync, endpoint, timeout_s),
                timeout=timeout_s * 4 + 2.0,
            )
            return result
        except asyncio.TimeoutError:
            return ProbeResult(endpoint=endpoint, status="timeout")

    def _icmp_probe_sync(self, endpoint: Endpoint, timeout_s: float | None = None) -> ProbeResult:
        timeout = self.cfg.connect_timeout_s if timeout_s is None else timeout_s
        wait_s = max(1, int(round(timeout)))
        start = time.perf_counter()
        try:
            if os.name == "nt":
                cmd = ["ping", "-n", "1", "-w", str(max(200, int(timeout * 1000))), endpoint.host]
            else:
                cmd = ["ping", "-c", "1", "-W", str(wait_s), endpoint.host]
            res = subprocess.run(cmd, capture_output=True, timeout=wait_s + 2)
            rtt_ms = (time.perf_counter() - start) * 1000.0
            if res.returncode == 0:
                return ProbeResult(endpoint=endpoint, status="open", rtt_ms=rtt_ms)
            return ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)
        except Exception as exc:
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))

    # ── Raw TCP SYN probe ────────────────────────────────────────────────────

    async def _probe_tcp_syn_raw(self, endpoint: Endpoint, timeout_s: float) -> ProbeResult:
        """Half-open TCP SYN probe using raw sockets (requires root)."""
        loop = asyncio.get_running_loop()
        try:
            result: ProbeResult = await asyncio.wait_for(
                loop.run_in_executor(None, self._tcp_syn_probe_sync, endpoint, timeout_s),
                timeout=timeout_s + 1.0,
            )
            return result
        except asyncio.TimeoutError:
            return ProbeResult(endpoint=endpoint, status="timeout")

    @staticmethod
    def _ip_checksum(data: bytes) -> int:
        """Compute the RFC 791 Internet checksum."""
        if len(data) % 2:
            data += b"\x00"
        s = sum((data[i] << 8) + data[i + 1] for i in range(0, len(data), 2))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    @staticmethod
    def _build_syn_packets(
        src_addr: bytes,
        dst_addr: bytes,
        src_port: int,
        dst_port: int,
        seq_num: int,
        fragmented: bool,
    ) -> list[bytes]:
        """Craft IPv4+TCP SYN packet(s), optionally split into RFC-compliant 8-byte IP fragments."""
        tcp_flags_syn = 0x002
        win_size = random.choice([29200, 64240, 65535]) if not fragmented else 8192
        ttl = random.choice([64, 64, 128])
        ip_id = random.randint(1, 65535)

        if fragmented:
            # 20-byte header splits cleanly on 8-byte boundary (8 + 12)
            options = b""
            tcp_doff = 5 << 4
        else:
            # Standard OS-realistic TCP options: MSS(1460) + SACK Permitted + NOP + WScale(7) (12 bytes)
            options = b"\x02\x04\x05\xb4\x04\x02\x01\x03\x03\x07\x01\x01"
            tcp_doff = ((20 + len(options)) // 4) << 4

        base_hdr = struct.pack(
            "!HHLLBBHHH",
            src_port,
            dst_port,
            seq_num,
            0,
            tcp_doff,
            tcp_flags_syn,
            _socket.htons(win_size),
            0,
            0,
        )
        tcp_body = base_hdr + options
        pseudo = struct.pack("!4s4sBBH", src_addr, dst_addr, 0, _socket.IPPROTO_TCP, len(tcp_body))
        tcp_cksum = SmartScanModule._ip_checksum(pseudo + tcp_body)

        final_tcp = (
            struct.pack(
                "!HHLLBBHHH",
                src_port,
                dst_port,
                seq_num,
                0,
                tcp_doff,
                tcp_flags_syn,
                _socket.htons(win_size),
                tcp_cksum,
                0,
            )
            + options
        )

        ip_ver_ihl = (4 << 4) + 5
        if not fragmented:
            ip_hdr = struct.pack(
                "!BBHHHBBH4s4s",
                ip_ver_ihl, 0, 0, ip_id, 0, ttl, _socket.IPPROTO_TCP, 0, src_addr, dst_addr,
            )
            return [ip_hdr + final_tcp]

        # Fragment 1: first 8 bytes (MF bit = 0x2000, offset = 0)
        frag1_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            ip_ver_ihl, 0, 0, ip_id, 0x2000, ttl, _socket.IPPROTO_TCP, 0, src_addr, dst_addr,
        )
        # Fragment 2: remaining 12 bytes (MF = 0, offset = 1 chunk = 8 bytes)
        frag2_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            ip_ver_ihl, 0, 0, ip_id, 0x0001, ttl, _socket.IPPROTO_TCP, 0, src_addr, dst_addr,
        )
        return [frag1_hdr + final_tcp[:8], frag2_hdr + final_tcp[8:]]

    def _tcp_syn_probe_sync(self, endpoint: Endpoint, timeout_s: float | None = None) -> ProbeResult:
        """Build and send a raw TCP SYN packet; parse the response."""
        timeout = self.cfg.connect_timeout_s if timeout_s is None else timeout_s
        start = time.perf_counter()
        try:
            if ":" in endpoint.host:
                return await_fallback_probe(endpoint, timeout)

            dst_ip = _socket.gethostbyname(endpoint.host)
            dst_port = endpoint.port
            src_port = random.randint(32768, 60999)
            seq_num = random.randint(0, 0xFFFFFFFF)

            src_ip = ""
            route_sock = None
            try:
                route_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
                route_sock.connect((dst_ip, dst_port))
                src_ip = route_sock.getsockname()[0]
            except OSError:
                src_ip = ""
            finally:
                if route_sock is not None:
                    route_sock.close()

            if not src_ip:
                try:
                    src_ip = _socket.gethostbyname(_socket.gethostname())
                except (_socket.gaierror, _socket.herror, OSError):
                    src_ip = "0.0.0.0"

            src_addr = _socket.inet_aton(src_ip)
            dst_addr = _socket.inet_aton(dst_ip)
            packets = self._build_syn_packets(
                src_addr, dst_addr, src_port, dst_port, seq_num, self.cfg.fragmented
            )

            send_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_RAW, _socket.IPPROTO_RAW)
            send_sock.setsockopt(_socket.IPPROTO_IP, _socket.IP_HDRINCL, 1)

            recv_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_RAW, _socket.IPPROTO_TCP)
            recv_sock.settimeout(timeout)

            try:
                for pkt in packets:
                    send_sock.sendto(pkt, (dst_ip, 0))
                deadline = time.perf_counter() + timeout

                while time.perf_counter() < deadline:
                    try:
                        recv_sock.settimeout(max(0.01, deadline - time.perf_counter()))
                        raw, _ = recv_sock.recvfrom(1024)
                    except _socket.timeout:
                        break

                    if len(raw) < 40:
                        continue
                    ip_hdr_len = (raw[0] & 0x0F) * 4
                    if ip_hdr_len < 20 or raw[12:16] != dst_addr:
                        continue
                    tcp_raw = raw[ip_hdr_len:]
                    if len(tcp_raw) < 14:
                        continue

                    r_dst_port, r_src_port = struct.unpack("!HH", tcp_raw[0:4])
                    if r_dst_port != src_port or r_src_port != dst_port:
                        continue

                    tcp_resp_flags = tcp_raw[13]
                    ack_num = struct.unpack("!L", tcp_raw[8:12])[0]
                    rtt_ms = (time.perf_counter() - start) * 1000.0

                    if tcp_resp_flags & 0x12 == 0x12 and ack_num == ((seq_num + 1) & 0xFFFFFFFF):
                        return ProbeResult(endpoint=endpoint, status="open", rtt_ms=rtt_ms)
                    if tcp_resp_flags & 0x04:
                        return ProbeResult(endpoint=endpoint, status="closed", rtt_ms=rtt_ms)

                return ProbeResult(endpoint=endpoint, status="timeout")
            finally:
                send_sock.close()
                recv_sock.close()

        except PermissionError:
            return await_fallback_probe(endpoint, timeout)
        except Exception as exc:
            return ProbeResult(endpoint=endpoint, status="error", error=str(exc))

    # ── Host-up prefilter ────────────────────────────────────────────────────

    async def host_prefilter_pass(self, hosts: list[str]) -> set[str]:
        """Identify reachable hosts while minimizing noisy ICMP bursts in stealth mode."""
        if not hosts:
            return set()

        loop = asyncio.get_running_loop()
        prefer_tcp = self.cfg.scan_profile == "stealth"

        async def _check_host(host: str) -> str | None:
            if not prefer_tcp:
                try:
                    res = await asyncio.wait_for(
                        loop.run_in_executor(None, self._icmp_probe_sync, Endpoint(host=host, port=1), 1.5),
                        timeout=3.0,
                    )
                    if res.status == "open":
                        return host
                except Exception:
                    pass
            # Quiet TCP liveness fallback (open or RST proves host is alive without ICMP)
            for probe_port in (443, 80, 22):
                res = await self._probe_tcp_connect(Endpoint(host=host, port=probe_port), timeout_s=min(1.0, self.cfg.connect_timeout_s))
                if res.status in ("open", "closed"):
                    return host
            if prefer_tcp:
                try:
                    res = await asyncio.wait_for(
                        loop.run_in_executor(None, self._icmp_probe_sync, Endpoint(host=host, port=1), 1.5),
                        timeout=3.0,
                    )
                    if res.status == "open":
                        return host
                except Exception:
                    pass
            return None

        tasks = [asyncio.create_task(_check_host(h)) for h in hosts]
        live: set[str] = set()
        for coro in asyncio.as_completed(tasks):
            h = await coro
            if h:
                live.add(h)
        return live

    # ── Adaptive port ordering & stealth endpoint scheduling ─────────────────

    @staticmethod
    def order_ports_adaptively(ports: list[int]) -> list[int]:
        """Reorder distinct *ports* by prevalence weights and historical open-port frequency."""
        history_weights: dict[int, int] = {}
        try:
            from redscan.history import ScanHistoryStore  # type: ignore[attr-defined]

            for entry in ScanHistoryStore().list_entries(limit=50):
                for p in getattr(entry, "open_ports", ()):
                    history_weights[p] = min(120, history_weights.get(p, 0) + 10)
        except Exception:
            pass

        def _weight(p: int) -> int:
            return max(_COMMON_WEIGHTS.get(p, 0), history_weights.get(p, 0))

        return sorted(dict.fromkeys(ports), key=_weight, reverse=True)

    @classmethod
    def schedule_endpoints(
        cls,
        endpoints: list[Endpoint],
        *,
        adaptive_ordering: bool = True,
        randomize: bool = True,
    ) -> list[Endpoint]:
        """Schedule probes via tier-shuffled priority ports + round-robin host interleaving.

        Prevents hammering a single target IP with consecutive sequential port probes,
        reducing detectability against per-host rate-based IDS/IPS rules.
        """
        if len(endpoints) <= 1:
            return list(endpoints)

        by_host: dict[str, list[int]] = {}
        for ep in endpoints:
            by_host.setdefault(ep.host, []).append(ep.port)

        hosts = list(by_host.keys())
        if randomize and len(hosts) > 1:
            random.shuffle(hosts)

        # Build per-host port schedule
        host_queues: dict[str, deque[int]] = {}
        for host in hosts:
            raw_ports = list(dict.fromkeys(by_host[host]))
            if adaptive_ordering:
                ordered = cls.order_ports_adaptively(raw_ports)
                if randomize:
                    high = [p for p in ordered if _COMMON_WEIGHTS.get(p, 0) >= 75]
                    mid = [p for p in ordered if 30 <= _COMMON_WEIGHTS.get(p, 0) < 75]
                    low = [p for p in ordered if _COMMON_WEIGHTS.get(p, 0) < 30]
                    random.shuffle(high)
                    random.shuffle(mid)
                    random.shuffle(low)
                    ordered = high + mid + low
            elif randomize:
                ordered = raw_ports
                random.shuffle(ordered)
            else:
                ordered = raw_ports
            host_queues[host] = deque(ordered)

        scheduled: list[Endpoint] = []
        active = deque(hosts)
        while active:
            host = active.popleft()
            q = host_queues[host]
            if q:
                scheduled.append(Endpoint(host=host, port=q.popleft()))
            if q:
                active.append(host)
        return scheduled

    # ── Hostname resolution ───────────────────────────────────────────────────

    @staticmethod
    def _query_dns_server(hostname: str, dns_server: str, qtype: int) -> str | None:
        """Query a custom DNS server via UDP with TCP fallback on truncation."""
        encoded_parts = []
        for part in hostname.split("."):
            part_bytes = part.encode("idna")
            if not (1 <= len(part_bytes) <= 63):
                raise ValueError(f"Invalid DNS label: {part}")
            encoded_parts.append(bytes([len(part_bytes)]) + part_bytes)
        qname = b"".join(encoded_parts) + b"\x00"
        txid = random.randint(0, 65535)
        header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        query = header + qname + struct.pack("!HH", qtype, 1)

        resp = b""
        udp_sock = None
        try:
            udp_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            udp_sock.settimeout(2.0)
            udp_sock.sendto(query, (dns_server, 53))
            resp, _ = udp_sock.recvfrom(512)
        finally:
            if udp_sock is not None:
                udp_sock.close()

        if len(resp) < 12:
            return None
        r_txid, r_flags = struct.unpack("!HH", resp[:4])
        if r_txid != txid:
            return None

        # TC bit (0x0200): retry over TCP port 53
        if r_flags & 0x0200:
            tcp_sock = None
            try:
                tcp_sock = _socket.create_connection((dns_server, 53), timeout=2.0)
                tcp_sock.sendall(struct.pack("!H", len(query)) + query)
                len_hdr = tcp_sock.recv(2)
                if len(len_hdr) == 2:
                    msg_len = struct.unpack("!H", len_hdr)[0]
                    chunks: list[bytes] = []
                    got = 0
                    while got < msg_len:
                        chunk = tcp_sock.recv(min(4096, msg_len - got))
                        if not chunk:
                            break
                        chunks.append(chunk)
                        got += len(chunk)
                    resp = b"".join(chunks)
            except OSError:
                pass
            finally:
                if tcp_sock is not None:
                    tcp_sock.close()

        pos = 12
        while pos < len(resp) and resp[pos] != 0:
            pos += resp[pos] + 1
        pos += 5
        while pos + 12 <= len(resp):
            if resp[pos] & 0xC0 == 0xC0:
                pos += 2
            else:
                while pos < len(resp) and resp[pos] != 0:
                    pos += resp[pos] + 1
                pos += 1
            if pos + 10 > len(resp):
                break
            rtype, _rclass, _rttl, rdlen = struct.unpack("!HHIH", resp[pos : pos + 10])
            pos += 10
            if pos + rdlen > len(resp):
                break
            rdata = resp[pos : pos + rdlen]
            pos += rdlen
            if rtype == 1 and rdlen == 4:
                return _socket.inet_ntoa(rdata)
            if rtype == 28 and rdlen == 16:
                return _socket.inet_ntop(_socket.AF_INET6, rdata)
        return None

    @staticmethod
    def resolve_host(hostname: str, dns_server: str | None = None) -> str:
        """Resolve *hostname* to an IP address string (custom UDP/TCP A+AAAA with system fallback)."""
        try:
            ipaddress.ip_address(hostname)
            return hostname
        except ValueError:
            pass

        if dns_server:
            for qtype in (1, 28):
                try:
                    resolved = SmartScanModule._query_dns_server(hostname, dns_server, qtype)
                    if resolved:
                        return resolved
                except Exception:
                    pass

        return _socket.gethostbyname(hostname)

    # ── Adaptive discovery orchestration ──────────────────────────────────────

    def _effective_per_host_pps(self, distinct_host_count: int) -> float | None:
        if self.cfg.per_host_max_pps is not None:
            return self.cfg.per_host_max_pps
        if self.cfg.scan_profile == "auto" and distinct_host_count >= 4:
            return 50.0
        return None

    def _next_jitter_interval(self) -> float:
        base = 1.0 / max(self.controller.rate, 1.0)
        j = self.cfg.jitter_ratio
        if j <= 0.0:
            return base
        return base * random.uniform(max(0.05, 1.0 - j), 1.0 + j)

    async def discovery_pass(
        self,
        endpoints: list[Endpoint],
        per_probe_callback: Callable[[ProbeResult, bool], None] | None = None,
        resume: bool = False,
        is_running: Callable[[], bool] | None = None,
        progress_callback: Callable[[float, float | None, int, int, int], None] | None = None,
    ) -> DiscoveryOutput:
        """Run network-aware, low-detectability adaptive discovery over *endpoints*."""
        mux: _RawSynMultiplexer | None = None
        if self.cfg.probe_type == "tcp_syn" and is_privileged_user():
            mux = _RawSynMultiplexer(fragmented=self.cfg.fragmented)
            if mux.start():
                self._syn_mux = mux
        try:
            return await self._discovery_pass_impl(
                endpoints,
                per_probe_callback=per_probe_callback,
                resume=resume,
                is_running=is_running,
                progress_callback=progress_callback,
            )
        finally:
            if mux is not None:
                mux.close()
            self._syn_mux = None

    async def discovery_stream(
        self,
        endpoints: list[Endpoint],
        resume: bool = False,
        is_running: Callable[[], bool] | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        """Stream live open-endpoint, telemetry-stats, and final-summary events from a single pass."""
        ev_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        loop = asyncio.get_running_loop()

        def _on_probe(result: ProbeResult, is_calib: bool) -> None:
            if not is_calib and result.status == "open":
                ev_queue.put_nowait({
                    "type": "open",
                    "host": result.endpoint.host,
                    "port": result.endpoint.port,
                    "rtt_ms": result.rtt_ms,
                    "banner": result.banner,
                    "service_hint": result.service_hint,
                    "tls_info": result.tls_info,
                })

        def _on_progress(
            rate: float,
            rtt_ms: float | None,
            open_c: int,
            total_c: int,
            timeout_c: int,
        ) -> None:
            ev_queue.put_nowait({
                "type": "stats",
                "total": total_c,
                "open": open_c,
                "timeout": timeout_c,
                "rate": rate,
                "rtt_ms": rtt_ms,
            })

        async def _runner() -> DiscoveryOutput:
            try:
                return await self.discovery_pass(
                    endpoints,
                    per_probe_callback=_on_probe,
                    resume=resume,
                    is_running=is_running,
                    progress_callback=_on_progress,
                )
            finally:
                loop.call_soon_threadsafe(ev_queue.put_nowait, None)

        task = asyncio.create_task(_runner())
        try:
            while True:
                item = await ev_queue.get()
                if item is None:
                    break
                yield item
            output = await task
            yield {
                "type": "summary",
                "stats": output.stats.model_dump(),
                "open_endpoints": [ep.model_dump() for ep in output.open_endpoints],
            }
        finally:
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

    async def _discovery_pass_impl(
        self,
        endpoints: list[Endpoint],
        per_probe_callback: Callable[[ProbeResult, bool], None] | None = None,
        resume: bool = False,
        is_running: Callable[[], bool] | None = None,
        progress_callback: Callable[[float, float | None, int, int, int], None] | None = None,
    ) -> DiscoveryOutput:
        if self.cfg.exclude_hosts and endpoints:
            raw_hosts = list(dict.fromkeys(ep.host for ep in endpoints))
            allowed_hosts = set(expand_targets(raw_hosts, self.cfg.exclude_hosts))
            endpoints = [ep for ep in endpoints if ep.host in allowed_hosts]

        if not endpoints:
            return DiscoveryOutput(
                open_endpoints=[],
                all_results=[],
                stats=DiscoveryStats(
                    total_count=0,
                    final_rate=self.controller.rate,
                    network_profile="unknown",
                ),
            )

        # ── Optional custom DNS resolution (cached per host) ─────────────────
        if self.cfg.dns_server:
            dns_cache: dict[str, str] = {}
            for ep in endpoints:
                if ep.host not in dns_cache:
                    try:
                        dns_cache[ep.host] = await asyncio.to_thread(
                            self.resolve_host, ep.host, self.cfg.dns_server
                        )
                    except Exception:
                        dns_cache[ep.host] = ep.host
            endpoints = [Endpoint(host=dns_cache[ep.host], port=ep.port) for ep in endpoints]

        # ── Optional host-up prefilter ────────────────────────────────────────
        if self.cfg.host_prefilter:
            distinct_hosts = list(dict.fromkeys(ep.host for ep in endpoints))
            live_hosts = await self.host_prefilter_pass(distinct_hosts)
            if live_hosts:
                endpoints = [ep for ep in endpoints if ep.host in live_hosts]

        # ── Host-interleaved & priority-shuffled scheduling ───────────────────
        endpoints = self.schedule_endpoints(
            endpoints,
            adaptive_ordering=self.cfg.adaptive_port_ordering,
            randomize=self.cfg.randomize_order,
        )

        # ── Optional checkpoint resume ────────────────────────────────────────
        checkpoint = None
        prior_map: dict[str, dict] = {}
        if self.cfg.checkpoint_path:
            from .scan_checkpoint import ScanCheckpoint

            checkpoint = ScanCheckpoint(self.cfg.checkpoint_path)
            if resume and checkpoint.exists:
                for item in checkpoint.load() or []:
                    if isinstance(item, dict) and "host" in item and "port" in item:
                        prior_map[f"{item['host']}:{item['port']}"] = item

        prior_results: list[ProbeResult] = []
        if resume and prior_map:
            remaining: list[Endpoint] = []
            for ep in endpoints:
                item = prior_map.get(f"{ep.host}:{ep.port}")
                if item is not None:
                    prior_results.append(
                        ProbeResult(
                            endpoint=ep,
                            status=item.get("status", "open"),  # type: ignore[arg-type]
                            rtt_ms=item.get("rtt_ms"),
                        )
                    )
                else:
                    remaining.append(ep)
            endpoints = remaining

        tracker = TargetNetworkTracker(self.cfg)
        distinct_hosts_all = list(dict.fromkeys(ep.host for ep in endpoints))
        base_host_pps = self._effective_per_host_pps(len(distinct_hosts_all))

        # ── Optional calibration anchor probe ─────────────────────────────────
        if self.cfg.calibration_host:
            calib_test = await self._probe(
                Endpoint(host=self.cfg.calibration_host, port=self.cfg.calibration_port),
                timeout_s=self.cfg.connect_timeout_s,
            )
            if calib_test.rtt_ms is not None and (
                calib_test.status == "open" or not self.cfg.calibration_requires_open
            ):
                self.controller.calibration_update(calib_test.rtt_ms)
            elif not self.cfg.target_aware_calibration:
                import warnings

                warnings.warn(
                    f"Calibration endpoint {self.cfg.calibration_host}:{self.cfg.calibration_port} "
                    "did not provide an RTT baseline sample.",
                    RuntimeWarning,
                    stacklevel=2,
                )

        results: list[ProbeResult] = list(prior_results)
        open_count = sum(1 for r in results if r.status == "open")
        timeout_count = sum(1 for r in results if r.status == "timeout")
        closed_count = sum(1 for r in results if r.status == "closed")
        error_count = sum(1 for r in results if r.status == "error")

        queue = deque(endpoints)
        deferred: list[tuple[float, int, Endpoint]] = []
        defer_seq = 0
        in_flight: dict[asyncio.Task[ProbeResult], bool] = {}
        calibration_counter = 0
        last_control = time.monotonic()
        last_progress = last_control
        next_dispatch_ts = last_control
        _checkpoint_interval = 50
        _checkpoint_counter = 0
        stopped_early = False

        try:
            import resource

            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            if soft < 10000:
                resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, 65535), hard))
        except Exception:
            pass

        def _compute_max_inflight() -> int:
            # Little's Law: L = lambda * W (caps bursts at low stealth rates while scaling on LAN)
            avg_rto = max(0.10, min(2.5, tracker.average_timeout()))
            window = max(2.0, self.controller.rate * avg_rto)
            return max(1, min(self._MAX_INFLIGHT, int(window)))

        while queue or deferred or in_flight:
            if is_running and not is_running():
                stopped_early = True
                pending_tasks = list(in_flight)
                for task in pending_tasks:
                    task.cancel()
                if pending_tasks:
                    await asyncio.gather(*pending_tasks, return_exceptions=True)
                in_flight.clear()
                break

            now = time.monotonic()
            while deferred and deferred[0][0] <= now:
                _, _, ready_ep = heapq.heappop(deferred)
                queue.append(ready_ep)

            max_inflight = _compute_max_inflight()
            dispatched_this_tick = 0

            while queue and len(in_flight) < max_inflight:
                if is_running and not is_running():
                    break
                ep = queue.popleft()
                host_state = tracker.get(ep.host)

                # Per-host rate & rate-limit cooldown check
                now = time.monotonic()
                host_pps = base_host_pps
                if host_state.rate_limited:
                    host_pps = max(1.0, (host_pps or self.controller.rate) * 0.4)
                elif host_state.firewall_silent and (host_pps is None or host_pps > 15.0):
                    host_pps = 15.0

                min_host_gap = (1.0 / host_pps) if host_pps else 0.0
                host_ready_ts = max(host_state.cooldown_until, host_state.last_probe_ts + min_host_gap)

                if now < host_ready_ts:
                    defer_seq += 1
                    heapq.heappush(deferred, (host_ready_ts, defer_seq, ep))
                    continue

                # Global smooth jittered token pacing
                if next_dispatch_ts > now:
                    wait_s = next_dispatch_ts - now
                    if wait_s >= 0.002:
                        await asyncio.sleep(min(wait_s, 0.25))
                        now = time.monotonic()
                        if is_running and not is_running():
                            queue.appendleft(ep)
                            break

                host_state.last_probe_ts = now
                eff_timeout = host_state.effective_timeout(self.cfg)
                in_flight[asyncio.create_task(self._probe(ep, eff_timeout))] = False
                calibration_counter += 1
                dispatched_this_tick += 1

                if self.cfg.calibration_host and calibration_counter % self.cfg.calibration_ratio == 0:
                    calib_ep = Endpoint(host=self.cfg.calibration_host, port=self.cfg.calibration_port)
                    in_flight[asyncio.create_task(self._probe(calib_ep, self.cfg.connect_timeout_s))] = True

                next_dispatch_ts = max(now, next_dispatch_ts) + self._next_jitter_interval()
                if dispatched_this_tick >= 64:
                    await asyncio.sleep(0)
                    break

            if not in_flight and not queue and deferred:
                sleep_for = max(0.005, min(0.2, deferred[0][0] - time.monotonic()))
                await asyncio.sleep(sleep_for)
                continue

            if in_flight:
                done, pending = await asyncio.wait(
                    set(in_flight),
                    timeout=0.05,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in done:
                    is_calibration_task = in_flight.pop(task, False)
                    try:
                        result = task.result()
                    except asyncio.CancelledError:
                        continue
                    except Exception as exc:
                        if is_calibration_task:
                            continue
                        result = ProbeResult(
                            endpoint=Endpoint(host="unknown", port=1),
                            status="error",
                            error=str(exc),
                        )

                    if per_probe_callback is not None:
                        per_probe_callback(result, is_calibration_task)

                    if is_calibration_task:
                        accept_closed = not self.cfg.calibration_requires_open
                        if result.status == "open" and result.rtt_ms is not None:
                            self.controller.calibration_update(result.rtt_ms)
                        elif accept_closed and result.status == "closed" and result.rtt_ms is not None:
                            self.controller.calibration_update(result.rtt_ms)
                        elif result.status == "timeout":
                            self.controller.register_timeout()
                    else:
                        results.append(result)
                        host_state = tracker.get(result.endpoint.host)
                        if result.status == "open":
                            open_count += 1
                        elif result.status == "timeout":
                            timeout_count += 1
                            if host_state.record_timeout(self.cfg.backoff_cooldown_s):
                                # Host transitioned into firewall drop / rate-limit state -> signal controller
                                self.controller.register_timeout()
                        elif result.status == "closed":
                            closed_count += 1
                        else:
                            error_count += 1

                        if result.status in ("open", "closed") and result.rtt_ms is not None:
                            host_state.record_response(result.rtt_ms)
                            if self.cfg.target_aware_calibration:
                                self.controller.calibration_update(result.rtt_ms)

                        _checkpoint_counter += 1
                        if checkpoint and _checkpoint_counter % _checkpoint_interval == 0:
                            checkpoint.save([
                                {
                                    "host": r.endpoint.host,
                                    "port": r.endpoint.port,
                                    "status": r.status,
                                    "rtt_ms": r.rtt_ms,
                                }
                                for r in results
                            ])

                pending_map = {task: in_flight[task] for task in pending}
                in_flight.clear()
                in_flight.update(pending_map)

            now = time.monotonic()
            # Adapt control loop frequency to path RTT (down to 100ms on fast links)
            rtt_s = (self.controller.filtered_rtt_ms or 50.0) / 1000.0
            eff_ctrl_interval = min(self.cfg.control_interval_s, max(0.10, rtt_s * 4.0))
            if now - last_control >= eff_ctrl_interval:
                self.controller.control_update()
                last_control = now

            if progress_callback is not None and (now - last_progress >= 0.25):
                progress_callback(
                    self.controller.rate,
                    self.controller.filtered_rtt_ms,
                    open_count,
                    len(results),
                    timeout_count,
                )
                last_progress = now

        open_eps = [r.endpoint for r in results if r.status == "open"]
        handoff_map: dict[str, list[int]] = {}
        for ep in open_eps:
            handoff_map.setdefault(ep.host, []).append(ep.port)
        for h in handoff_map:
            handoff_map[h].sort()

        rate_limited = tracker.rate_limited_hosts()
        jitter = tracker.aggregate_jitter_ms() or (
            round(self.controller.jitter_ms, 2) if self.controller.jitter_ms is not None else None
        )
        net_profile, nmap_t, nmap_flags = build_nmap_recommendations(
            self.cfg,
            srtt_ms=self.controller.filtered_rtt_ms,
            rtt_base_ms=self.controller.base_rtt_ms,
            jitter_ms=jitter,
            final_rate=self.controller.rate,
            total_count=len(results),
            timeout_count=timeout_count,
            rate_limited_hosts=rate_limited,
            multi_host=len(distinct_hosts_all) > 1,
        )

        stats = DiscoveryStats(
            open_count=open_count,
            timeout_count=timeout_count,
            closed_count=closed_count,
            error_count=error_count,
            total_count=len(results),
            final_rate=self.controller.rate,
            calibration_rtt_base_ms=self.controller.base_rtt_ms,
            calibration_rtt_filtered_ms=self.controller.filtered_rtt_ms,
            network_profile=net_profile,
            jitter_ms=jitter,
            effective_timeout_s=round(tracker.average_timeout(), 3),
            timeout_ratio=round(timeout_count / max(len(results), 1), 3),
            rate_limited_hosts=rate_limited,
            recommended_nmap_timing=nmap_t,
            recommended_nmap_flags=nmap_flags,
            open_ports_by_host=handoff_map,
        )

        if progress_callback is not None:
            progress_callback(
                self.controller.rate,
                self.controller.filtered_rtt_ms,
                open_count,
                len(results),
                timeout_count,
            )

        if checkpoint:
            if stopped_early:
                checkpoint.save([
                    {
                        "host": r.endpoint.host,
                        "port": r.endpoint.port,
                        "status": r.status,
                        "rtt_ms": r.rtt_ms,
                    }
                    for r in results
                ])
            else:
                checkpoint.clear()

        return DiscoveryOutput(open_endpoints=open_eps, all_results=results, stats=stats)

    async def deep_enumeration_handoff(self, discovery: DiscoveryOutput) -> dict[str, list[int]]:
        handoff: dict[str, list[int]] = {}
        for ep in discovery.open_endpoints:
            handoff.setdefault(ep.host, []).append(ep.port)
        for host in handoff:
            handoff[host].sort()
        return handoff
