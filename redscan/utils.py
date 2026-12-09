"""Shared runtime, target-scope, and persistence utilities for RedScan."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

_CAP_NET_RAW_BIT = 13


def _has_linux_cap_net_raw() -> bool:
    """Return True if the Linux process holds CAP_NET_RAW in CapEff."""
    status_path = Path("/proc/self/status")
    if not status_path.exists():
        return False
    try:
        for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("CapEff:"):
                hex_val = line.split(":", 1)[1].strip()
                cap_eff = int(hex_val, 16)
                return bool(cap_eff & (1 << _CAP_NET_RAW_BIT))
    except (OSError, ValueError):
        return False
    return False


def is_privileged_user() -> bool:
    """Return True if the process can use raw sockets (root, CAP_NET_RAW, or Admin)."""
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid):
        if geteuid() == 0:
            return True
        if _has_linux_cap_net_raw():
            return True
        return False
    windll = getattr(ctypes, "windll", None)
    if windll is not None:
        try:
            return bool(windll.shell32.IsUserAnAdmin() != 0)
        except Exception:
            return False
    return False


def check_system_capabilities() -> dict[str, Any]:
    """Inspect runtime capabilities needed for real-world network scanning."""
    nmap_path = shutil.which("nmap")
    return {
        "nmap_available": nmap_path is not None,
        "nmap_path": nmap_path,
        "raw_socket_capable": is_privileged_user(),
    }


def _expand_single_token(token: str, *, max_hosts: int) -> list[str]:
    """Expand a single IP, CIDR, IPv4 range (a-b or ip-ip), or hostname."""
    cleaned = token.strip()
    if not cleaned:
        return []

    if "/" in cleaned:
        net = ipaddress.ip_network(cleaned, strict=False)
        if net.num_addresses > max_hosts + 2:
            raise ValueError(
                f"CIDR {cleaned} expands to {net.num_addresses:,} addresses (limit {max_hosts:,})."
            )
        if net.num_addresses == 1:
            return [str(net.network_address)]
        return [str(ip) for ip in net.hosts()]

    if "-" in cleaned:
        left, right = cleaned.split("-", 1)
        left = left.strip()
        right = right.strip()
        try:
            start_ip = ipaddress.IPv4Address(left)
        except ValueError:
            # Might be a hostname containing a hyphen (e.g. my-host.local)
            return [cleaned]

        if right.isdigit():
            last_octet = int(right)
            if not (0 <= last_octet <= 255):
                raise ValueError(f"Invalid IPv4 range end octet in '{cleaned}'")
            octets = left.split(".")
            end_ip = ipaddress.IPv4Address(".".join(octets[:3] + [str(last_octet)]))
        else:
            try:
                end_ip = ipaddress.IPv4Address(right)
            except ValueError:
                return [cleaned]

        start_int = int(start_ip)
        end_int = int(end_ip)
        if end_int < start_int:
            start_int, end_int = end_int, start_int
        count = end_int - start_int + 1
        if count > max_hosts:
            raise ValueError(f"IP range {cleaned} expands to {count:,} hosts (limit {max_hosts:,}).")
        return [str(ipaddress.IPv4Address(i)) for i in range(start_int, end_int + 1)]

    return [cleaned]


def expand_targets(
    target_tokens: list[str],
    exclude_tokens: list[str] | None = None,
    *,
    max_hosts: int = 65_534,
) -> list[str]:
    """Expand target IPs/CIDRs/ranges/hostnames and subtract excluded scope hosts."""
    excluded_exact: set[str] = set()
    excluded_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

    for raw_tok in exclude_tokens or []:
        for t in raw_tok.split(","):
            t = t.strip()
            if not t:
                continue
            if "/" in t:
                try:
                    excluded_nets.append(ipaddress.ip_network(t, strict=False))
                    continue
                except ValueError:
                    pass
            for item in _expand_single_token(t, max_hosts=max_hosts):
                excluded_exact.add(item.lower())

    def _is_excluded(host: str) -> bool:
        if host.lower() in excluded_exact:
            return True
        if excluded_nets:
            try:
                ip_obj = ipaddress.ip_address(host)
                return any(ip_obj in net for net in excluded_nets)
            except ValueError:
                return False
        return False

    seen: set[str] = set()
    expanded: list[str] = []
    for raw_tok in target_tokens:
        for piece in raw_tok.split(","):
            piece = piece.strip()
            if not piece:
                continue
            for host in _expand_single_token(piece, max_hosts=max_hosts):
                if host not in seen and not _is_excluded(host):
                    seen.add(host)
                    expanded.append(host)
                    if len(expanded) > max_hosts:
                        raise ValueError(f"Expanded targets exceed maximum cap of {max_hosts:,} hosts.")
    return expanded


def atomic_write_text(
    path: Path,
    content: str,
    *,
    encoding: str = "utf-8",
    mode: int | None = None,
) -> None:
    """Atomically write *content* to *path* using a same-directory temporary file.

    When *mode* is specified (e.g. ``0o600`` for credential configs), permissions
    are applied to the temporary file before replacing the target.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as handle:
            handle.write(content)
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
