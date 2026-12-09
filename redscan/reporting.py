"""Unified engagement report generator (Markdown, HTML, and JSON)."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any


def generate_markdown_report(
    *,
    title: str = "RedScan Engagement Report",
    target: str = "",
    hosts: list[dict[str, Any]] | None = None,
    smart_stats: dict[str, Any] | None = None,
    commands: list[str] | None = None,
    analysis: dict[str, Any] | None = None,
    diff: dict[str, Any] | None = None,
) -> str:
    """Build a structured Markdown security assessment report."""
    ts = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        f"# {title}",
        "",
        f"- **Generated:** {ts}",
    ]
    if target:
        lines.append(f"- **Scope / Target:** `{target}`")
    if commands:
        lines.append(f"- **Primary Command:** `{commands[0]}`")
    lines.append("")

    if smart_stats:
        lines.extend([
            "## Network Telemetry (Smart Scan)",
            "",
            f"- **Detected Condition:** `{smart_stats.get('network_profile', 'unknown')}`",
            f"- **Open / Total Probes:** {smart_stats.get('open_count', 0)} / {smart_stats.get('total_count', 0)}",
            f"- **Final Rate:** {smart_stats.get('final_rate', 0):.0f} probes/s",
            f"- **Filtered RTT:** {smart_stats.get('calibration_rtt_filtered_ms') or '—'} ms",
            f"- **Jitter (RTTVAR):** {smart_stats.get('jitter_ms') or '—'} ms",
            f"- **Adaptive Timeout:** {smart_stats.get('effective_timeout_s') or '—'} s",
            f"- **Suggested Nmap Timing:** `-{smart_stats.get('recommended_nmap_timing', 'T3')}` "
            f"`{' '.join(smart_stats.get('recommended_nmap_flags') or [])}`",
        ])
        limited = smart_stats.get("rate_limited_hosts") or []
        if limited:
            lines.append(f"- **Rate-Limited Hosts:** {', '.join(limited)}")
        lines.append("")

    if diff:
        lines.extend([
            "## Baseline Diff (Since Previous Scan)",
            "",
            f"- **Newly Opened Ports:** {', '.join(map(str, diff.get('new_open_ports') or [])) or 'None'}",
            f"- **Closed / Missing Since Last:** {', '.join(map(str, diff.get('closed_since_last') or [])) or 'None'}",
            f"- **Unchanged Open Ports:** {', '.join(map(str, diff.get('unchanged_open_ports') or [])) or 'None'}",
            "",
        ])

    if analysis:
        lines.extend([
            "## Risk & AI Analysis",
            "",
            f"- **Provider:** `{analysis.get('provider', 'unknown')}`",
            f"- **Risk Level:** **{str(analysis.get('risk_level', 'medium')).upper()}**",
            "",
            analysis.get("summary", ""),
            "",
        ])
        recs = analysis.get("recommendations") or []
        if recs:
            lines.append("### Recommendations")
            lines.append("")
            for i, rec in enumerate(recs, 1):
                lines.append(f"{i}. {rec}")
            lines.append("")

    if hosts:
        lines.extend(["## Discovered Hosts & Services", ""])
        for h in hosts:
            host_addr = h.get("host", "unknown")
            lines.append(f"### `{host_addr}` (status: {h.get('status', 'up')}, OS: {h.get('os_guess', 'Unknown')})")
            lines.append("")
            ports = h.get("ports") or []
            if ports:
                lines.append("| Port | Proto | State | Service | Version / Banner |")
                lines.append("|------|-------|-------|---------|------------------|")
                for p in ports:
                    ver = p.get("version") or p.get("banner") or ""
                    ver_clean = str(ver).replace("\n", " ").replace("|", "\\|")[:100]
                    lines.append(
                        f"| {p.get('port')} | {p.get('proto', 'tcp')} | "
                        f"{p.get('state', 'open')} | {p.get('service', 'unknown')} | {ver_clean} |"
                    )
                lines.append("")
            else:
                lines.append("_No open ports recorded._\n")

    return "\n".join(lines).rstrip() + "\n"


def generate_html_report(
    *,
    title: str = "RedScan Engagement Report",
    target: str = "",
    hosts: list[dict[str, Any]] | None = None,
    smart_stats: dict[str, Any] | None = None,
    commands: list[str] | None = None,
    analysis: dict[str, Any] | None = None,
    diff: dict[str, Any] | None = None,
) -> str:
    """Build a self-contained dark-mode HTML engagement report."""
    esc = html.escape
    ts = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    risk = str((analysis or {}).get("risk_level", "medium")).lower()
    risk_color = {"high": "#e74c3c", "medium": "#f39c12", "low": "#2ecc71"}.get(risk, "#888")

    host_sections: list[str] = []
    for h in hosts or []:
        rows = []
        for p in h.get("ports") or []:
            info = p.get("version") or p.get("banner") or ""
            rows.append(
                "<tr>"
                f"<td>{esc(str(p.get('port', '')))}</td>"
                f"<td>{esc(str(p.get('proto', 'tcp')))}</td>"
                f"<td>{esc(str(p.get('state', 'open')))}</td>"
                f"<td>{esc(str(p.get('service', 'unknown')))}</td>"
                f"<td><code>{esc(str(info)[:140])}</code></td>"
                "</tr>"
            )
        table_html = (
            "<table><thead><tr><th>Port</th><th>Proto</th><th>State</th><th>Service</th><th>Version / Banner</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            if rows
            else "<p class='muted'>No open ports recorded.</p>"
        )
        host_sections.append(
            f"<section class='card'><h3>{esc(str(h.get('host', 'unknown')))}</h3>"
            f"<p class='muted'>Status: {esc(str(h.get('status', 'up')))} · OS: {esc(str(h.get('os_guess', 'Unknown')))}</p>"
            f"{table_html}</section>"
        )

    telemetry_html = ""
    if smart_stats:
        telemetry_html = (
            "<section class='card'><h2>Network Telemetry</h2><ul>"
            f"<li><strong>Condition:</strong> {esc(str(smart_stats.get('network_profile', 'unknown')).upper())}</li>"
            f"<li><strong>Probes (Open/Total):</strong> {smart_stats.get('open_count', 0)} / {smart_stats.get('total_count', 0)}</li>"
            f"<li><strong>Final Rate:</strong> {smart_stats.get('final_rate', 0):.0f} pps</li>"
            f"<li><strong>RTT / Jitter:</strong> {smart_stats.get('calibration_rtt_filtered_ms') or '—'} ms / "
            f"{smart_stats.get('jitter_ms') or '—'} ms</li>"
            f"<li><strong>Adaptive Timeout:</strong> {smart_stats.get('effective_timeout_s') or '—'} s</li>"
            "</ul></section>"
        )

    diff_html = ""
    if diff:
        diff_html = (
            "<section class='card'><h2>Baseline Diff</h2><ul>"
            f"<li><strong>New Open Ports:</strong> {esc(', '.join(map(str, diff.get('new_open_ports') or [])) or 'None')}</li>"
            f"<li><strong>Closed Since Last:</strong> {esc(', '.join(map(str, diff.get('closed_since_last') or [])) or 'None')}</li>"
            "</ul></section>"
        )

    analysis_html = ""
    if analysis:
        rec_items = "".join(f"<li>{esc(str(r))}</li>" for r in (analysis.get("recommendations") or []))
        analysis_html = (
            "<section class='card'><h2>Risk &amp; Recommendations</h2>"
            f"<p><span class='badge' style='background:{risk_color}'>{esc(risk.upper())}</span> "
            f"<span class='muted'>Provider: {esc(str(analysis.get('provider', '')))}</span></p>"
            f"<p>{esc(str(analysis.get('summary', '')))}</p>"
            f"<ol>{rec_items}</ol></section>"
        )

    cmd_html = f"<p class='muted'>Command: <code>{esc(commands[0])}</code></p>" if commands else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{esc(title)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background:#0b1120; color:#e2e8f0; margin:2rem; line-height:1.5; }}
  h1,h2,h3 {{ color:#f8fafc; }}
  .card {{ background:#111c33; border:1px solid #1e3357; border-radius:8px; padding:1rem 1.25rem; margin-bottom:1rem; }}
  .muted {{ color:#94a3b8; font-size:0.9rem; }}
  .badge {{ color:#fff; padding:2px 8px; border-radius:4px; font-weight:700; font-size:0.85rem; }}
  table {{ width:100%; border-collapse:collapse; margin-top:0.5rem; }}
  th,td {{ text-align:left; padding:6px 8px; border-bottom:1px solid #1e3357; font-size:0.9rem; }}
  code {{ background:#0a1020; padding:2px 5px; border-radius:4px; color:#7dd3fc; }}
</style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <p class="muted">Generated: {esc(ts)} · Target: <code>{esc(target or 'N/A')}</code></p>
  {cmd_html}
  {telemetry_html}
  {diff_html}
  {analysis_html}
  <h2>Discovered Hosts &amp; Services</h2>
  {''.join(host_sections) or '<p class="muted">No hosts discovered.</p>'}
</body>
</html>
"""


def generate_json_report(**kwargs: Any) -> str:
    payload = {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        **kwargs,
    }
    return json.dumps(payload, indent=2)
