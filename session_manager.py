from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from redscan.utils import atomic_write_text

# Temp file paths for session management
_REDSCAN_DIR = os.path.expanduser("~/.redscan")
os.makedirs(_REDSCAN_DIR, exist_ok=True)
TEMP_SESSION_FILE = os.path.join(_REDSCAN_DIR, "redscan_session.json")
TEMP_XML_FILE = os.path.join(_REDSCAN_DIR, "redscan_temp_scan_results.xml")


def _empty_session(target: str | None = None) -> dict[str, Any]:
    return {
        "session_target": target,
        "focus_ip": None,
        "scan_history": [],
        "hosts": {},  # "192.168.1.5": {status, hostnames, os_guesses, open_ports}
    }


def _normalize_session(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        return _empty_session()
    hosts = data.get("hosts")
    scan_history = data.get("scan_history")
    return {
        "session_target": data.get("session_target"),
        "focus_ip": data.get("focus_ip"),
        "scan_history": scan_history if isinstance(scan_history, list) else [],
        "hosts": hosts if isinstance(hosts, dict) else {},
    }


def get_current_session() -> dict[str, Any]:
    """Return the current session dict from disk, or an empty session structure."""
    if not os.path.exists(TEMP_SESSION_FILE):
        return _empty_session()

    try:
        raw = Path(TEMP_SESSION_FILE).read_text(encoding="utf-8")
        return _normalize_session(json.loads(raw))
    except (OSError, json.JSONDecodeError):
        return _empty_session()


def save_current_session(session_data: dict[str, Any]) -> None:
    """Atomically write the session dictionary to the temp file."""
    atomic_write_text(Path(TEMP_SESSION_FILE), json.dumps(session_data, indent=4))


def clear_current_session() -> None:
    """Delete the current temp session data to start fresh."""
    if os.path.exists(TEMP_SESSION_FILE):
        try:
            os.remove(TEMP_SESSION_FILE)
        except OSError:
            pass


def update_session(target: str, insights: dict[str, Any] | None) -> None:
    """Merge newly parsed insights from xml_parser into the current session."""
    if not insights or not insights.get("hosts"):
        return

    session = get_current_session()
    hosts_map: dict[str, Any] = session["hosts"]

    # If the root target changed, reset the session explicitly
    if session.get("session_target") != target:
        session = _empty_session(target)
        hosts_map = session["hosts"]

    for host in insights["hosts"]:
        primary_ip = None
        for addr in host.get("addresses", []):
            if addr.get("type") == "ipv4":
                primary_ip = addr.get("addr")
                break
        if not primary_ip and host.get("addresses"):
            primary_ip = host["addresses"][0].get("addr")

        if not primary_ip:
            continue

        if primary_ip not in hosts_map:
            hosts_map[primary_ip] = {
                "status": "Unknown",
                "hostnames": [],
                "os_guesses": [],
                "open_ports": {},
            }

        h_record = hosts_map[primary_ip]

        if session.get("focus_ip") is None and host.get("status") == "up":
            session["focus_ip"] = primary_ip

        if host.get("status", "Unknown") != "Unknown":
            h_record["status"] = host["status"]

        for hn in host.get("hostnames", []):
            if hn and hn not in h_record["hostnames"]:
                h_record["hostnames"].append(hn)

        if host.get("os_matches"):
            h_record["os_guesses"] = host["os_matches"]

        for p in host.get("ports", []):
            if p.get("state") == "open":
                port_id = str(p["port"])
                h_record["open_ports"][port_id] = {
                    "protocol": p.get("protocol", "tcp"),
                    "service": p.get("service", "Unknown"),
                    "product": p.get("product", ""),
                    "version": p.get("version", ""),
                }

    save_current_session(session)


def record_discovered_ports(target: str, open_ports: list[int]) -> None:
    """Record port-prober discoveries into the current session."""
    if not target:
        return
    session = get_current_session()
    if session.get("session_target") != target:
        session = _empty_session(target)
    hosts_map: dict[str, Any] = session["hosts"]
    if target not in hosts_map:
        hosts_map[target] = {
            "status": "up",
            "hostnames": [],
            "os_guesses": [],
            "open_ports": {},
        }
    if session.get("focus_ip") is None:
        session["focus_ip"] = target
    for port in open_ports:
        hosts_map[target]["open_ports"].setdefault(
            str(port),
            {
                "protocol": "tcp",
                "service": "Unknown",
                "product": "",
                "version": "",
            },
        )
    save_current_session(session)


def add_history_log(command_str: str, target: str | None = None) -> None:
    """Append a timestamped command string to the session history."""
    session = get_current_session()
    if not session.get("session_target") and target:
        session["session_target"] = target
    if session.get("session_target"):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        session["scan_history"].append({"timestamp": timestamp, "command": command_str})
        save_current_session(session)


def set_focus_ip(ip: str) -> bool:
    """Set the focus IP for the dashboard."""
    session = get_current_session()
    if ip in session["hosts"]:
        session["focus_ip"] = ip
        save_current_session(session)
        return True
    return False


def clear_temp_files(temp_xml_file: str) -> None:
    """Delete temporary files left over from unclean exits."""
    if os.path.exists(TEMP_SESSION_FILE):
        try:
            os.remove(TEMP_SESSION_FILE)
        except OSError:
            pass

    if temp_xml_file and os.path.exists(temp_xml_file):
        try:
            os.remove(temp_xml_file)
        except OSError:
            pass


def export_session(filepath: str) -> bool:
    """Export the temp session to a permanent file."""
    session = get_current_session()
    if not session.get("session_target"):
        print("[!] Cannot save an empty session.")
        return False

    try:
        atomic_write_text(Path(filepath), json.dumps(session, indent=4))
        print(f"[*] Session saved successfully to {filepath}")
        return True
    except OSError as e:
        print(f"[!] Failed to save session: {e}")
        return False


def import_session(filepath: str) -> str | None:
    """Load a saved session file into the temp session and return the target."""
    if not os.path.exists(filepath):
        print(f"[!] File '{filepath}' not found.")
        return None

    try:
        data = json.loads(Path(filepath).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "session_target" not in data or "hosts" not in data:
            print("[!] Invalid session file format.")
            return None

        normalized = _normalize_session(data)
        save_current_session(normalized)
        print(f"[*] Session loaded successfully for target: {normalized['session_target']}")
        return normalized["session_target"]
    except (OSError, json.JSONDecodeError) as e:
        print(f"[!] Failed to load session: {e}")
        return None
