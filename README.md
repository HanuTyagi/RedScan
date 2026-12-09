# RedScan – Network Intelligence Platform

A network reconnaissance and enumeration platform combining a **target-aware adaptive Smart Scan engine**, a **visual CustomTkinter desktop GUI**, a **FastAPI REST/streaming/jobs service**, and **AI-assisted analysis**.

---

## Features

| Layer | Description |
|---|---|
| ⚡ **Smart Scan** | Target-aware PID+AIMD rate controller with per-host SRTT/RTTVAR adaptive timeouts, stealth/polite/balanced/aggressive/auto profiles, jittered host-interleaved scheduling, shared raw-SYN demultiplexing, IP fragmentation, protocol-aware UDP probes, banner/TLS inspection, and scope exclusions |
| 🎯 **Preset Library** | 80+ expert scanning profiles across 9 categories; presets can belong to multiple categories simultaneously |
| 🔧 **Command Factory** | Visual flag canvas builder with real-time conflict resolution and "Save as Preset" |
| 📊 **Scan Dashboard** | Real-time host/port table, Nmap XML import & enrichment, HTML/Markdown engagement reports, session save/load |
| 🤖 **AI Insights** | Pluggable LLM analysis via OpenAI (`gpt-4o`), Google Gemini (`google-genai` Interactions API, `gemini-4-hydrogen`), or offline Mock; `0600` config persistence + env-var key fallback |
| 🌐 **FastAPI Service** | Sync/streaming/async-job scan API with `X-API-Key` timing-safe auth, proxy-gated rate limiting, baseline diffing, and Markdown/HTML report generation |
| 🧠 **Conflict Manager** | Rule-based engine that auto-fixes silent incompatibilities and flags privilege/safety/performance issues before every scan |

---

## Preset Library

### Categories (9)

| Icon | Category | Preset Count |
|---|---|---|
| 🔍 | Host Discovery | 8 |
| 🚪 | Port Scanning | 10 |
| 📋 | Service Enumeration | 8 |
| 🛡 | Vulnerability Scanning | 12 |
| 🌐 | Web Application | 9 |
| 🥷 | Stealth & Evasion | 8 |
| ⚙️ | Service-Specific | 14 |
| 🖧 | Network Infrastructure | 5 |
| 🔑 | Authentication & Credentials | 8 |

Cross-category presets (e.g. `snmp_sweep`, `smb_vuln`) appear in *all* their listed
categories — the browser shows the same preset card under each relevant heading without
duplicating the underlying object.

### Navigation (Lazy Loading)

The Preset Library uses a two-stage navigation model:

1. **Landing page** — 3-column grid of category tiles showing icon, name, and preset count.
2. **Category page** — 2-column card grid for the selected category, with a ← Back button.
3. **Search mode** — typing in the search bar performs a cross-category full-text search (name, description, flags, script names).

---

## Dynamic Conflict Manager

`redscan/conflict_manager.py` provides a **rule-based** conflict engine evaluated before every scan. Rules are data objects — adding a new rule requires no changes to the dashboard or any other caller.

### Rule types

| Type | Behaviour |
|---|---|
| `auto_fix` | Mutates the command list silently and logs an advisory |
| `warning` | Logs a warning without mutating the command |
| `error` | Blocks execution until resolved |
| `info` | Logs a neutral informational note |

### Built-in rules

| Rule name | Trigger | Action |
|---|---|---|
| `host_discovery_drops_ports` | `-sn` with a non-empty ports field | auto_fix |
| `host_discovery_removes_embedded_port_flags` | `-sn` with `-p`/`-p-`/`-F`/`--top-ports` | auto_fix |
| `sn_plus_sv_incompatible` | `-sn` + `-sV` | auto_fix – removes `-sV` |
| `sn_plus_sc_incompatible` | `-sn` + `-sC` | auto_fix – removes `-sC` |
| `frag_with_connect_scan` | `-f`/`-ff`/`--mtu` + `-sT` | auto_fix – removes frag flags |
| `conflicting_scan_types` | `-sS` + `-sT` | auto_fix – removes `-sT` |
| `dns_brute_needs_domain` | `dns-brute` script + IP/localhost target | warning |
| `raw_socket_without_root` | Raw-socket flag without root/`CAP_NET_RAW` privileges | error |
| `udp_allports_very_slow` | `-sU -p-` | warning |
| `stealth_defeated_by_aggressive_timing` | Stealth scan type + `-T5` | warning |
| `os_detect_without_root` | `-O` without root/`CAP_NET_RAW` | warning |
| `script_with_host_discovery_only` | `--script` + `-sn` | warning |
| `decoy_with_connect_scan` | `-D` + `-sT` | warning |
| `localhost_vuln_scan` | `vuln` script against localhost | info |
| `aggressive_timing_with_brute` | `-T5` + brute-force script | warning |

---

## Quick Start

### Prerequisites

```bash
pip install -r requirements.txt
# Nmap binary in PATH is used for Nmap execution/enrichment
# A desktop display (X11 or Wayland) is required for the GUI
```

### Launch the GUI

```bash
python gui_main.py
```

### Run the API server

```bash
# Optional: enable auth, trusted proxy headers, and custom rate limit
REDSCAN_API_KEY=secret REDSCAN_RATE_LIMIT=20 uvicorn app:app --reload
```

API endpoints:

- `GET  /health`            (service health, Nmap availability, raw-socket capability, active job count)
- `POST /scan`              (expand targets/exclusions, run Smart Scan, optional Nmap execution, baseline diff & AI analysis)
- `POST /scan/stream`       (continuous NDJSON event stream from a single `SmartScanModule.discovery_stream` pass)
- `POST /jobs`              (enqueue background scan job → `202 Accepted` with `job_id`)
- `GET  /jobs`              (list background scan jobs)
- `GET  /jobs/{job_id}`     (poll job progress and final `ScanResponse`)
- `POST /jobs/{job_id}/cancel` (cancel an active scan job cleanly)
- `POST /report`            (render a `ScanResponse` into Markdown or self-contained HTML via `?fmt=markdown|html`)
- `GET  /history`           (recent scan records, `limit` in `1..200`)
- `DELETE /history`         (clear all history)

### CLI (legacy)

```bash
python scan.py
```

---

## GUI Overview

```
┌──────────────┬─────────────────────────────────────────────────────┐
│  🛡 RedScan  │                                                     │
│──────────────│         Main Content Area                           │
│ 🎯 Presets   │  (switches between views on sidebar click)          │
│ 🔧 Factory   │                                                     │
│ 📊 Dashboard │                                                     │
│ ⚡ Smart Scan│                                                     │
│ 🤖 AI Insight│                                                     │
└──────────────┴─────────────────────────────────────────────────────┘
```

- **Preset Library** – Search/filter 80+ scans across 9 categories, import/export custom presets, and manage favourites.
- **Command Factory** – Visual flag canvas with conflict resolution, diff highlighting, and *Save as Preset*.
- **Scan Dashboard** – Live Nmap execution, XML import (`📥 Import XML`), post-scan XML enrichment, session save/load, and HTML/Markdown engagement reports (`📑 Report`).
- **Smart Scan** – Select strategy (`Auto`, `Stealth`, `Balanced`, `Aggressive`, `Polite`), specify target ranges/CIDRs and out-of-scope exclusions, tune PID/AIMD/jitter/per-host rate sliders, grab banners/TLS cert metadata, view detected network condition & rate-limiting, and launch Nmap with dynamically tuned RTT/rate flags or export reports.
- **AI Insights** – Configure OpenAI, Google Gemini (`google-genai` Interactions API), or offline Mock (or use `GEMINI_API_KEY` / `OPENAI_API_KEY` environment variables), stream responses, compare providers side-by-side, and export Markdown summaries.

---

## Repository Layout

```
redscan/
  api.py              FastAPI endpoints (auth, rate limiting, async jobs, streaming, reports)
  ai_history.py       Thread-safe AI Q&A history store (0600 permissions)
  command_factory.py  Graph-based nmap command assembler (networkx)
  conflict_manager.py Rule-based nmap command conflict engine
  favourites.py       Persistent preset favourites store
  history.py          Thread-safe JSON scan history store (tracks open ports for learning/diffing)
  llm.py              Shared OpenAI, Gemini (google-genai), and Mock LLM providers
  models.py           Pydantic schemas & scope/budget validation
  orchestrator.py     End-to-end discovery, optional Nmap XML execution, baseline diff & LLM pipeline
  preset_io.py        Community preset import/export
  preset_library.py   80+ ScanPreset definitions across 9 categories
  presets.py          Preset lookup and conflict normalization
  reporting.py        Markdown, HTML, and JSON engagement report generators
  runtime_parser.py   Async incremental Nmap stdout parser
  scan_checkpoint.py  Atomic checkpoint persistence for crash/abort resume
  smart_scan.py       Target-aware adaptive scanner (SRTT/RTTVAR, PID+AIMD, raw SYN mux, banners)
  utils.py            Scope expansion/exclusions, Linux CAP_NET_RAW check, atomic file writes

gui/
  app.py              CTk main window + sidebar navigation
  styles.py           Colour palette, fonts, layout constants
  views/
    preset_browser.py Scrollable preset card library
    command_factory.py Visual flag canvas
    dashboard.py      Real-time scan results table, XML import, session & report I/O
    smart_scan.py     Adaptive scan config panel, telemetry & rate chart
    llm_panel.py      LLM settings, streaming chat, comparison & severity tagging

gui_main.py           GUI entry point
app.py                FastAPI entry point (uvicorn)
main.py / scan.py     Interactive CLI scanners
port_prober.py        Async standalone port prober
session_manager.py    CLI session persistence helper
xml_parser.py         Nmap XML parser & insight formatter
```

---

## Static Verification

```bash
python -m compileall -q redscan gui app.py gui_main.py main.py scan.py port_prober.py session_manager.py xml_parser.py
ruff check --ignore W293,W291 redscan gui app.py gui_main.py main.py scan.py port_prober.py session_manager.py xml_parser.py
ty check redscan main.py scan.py port_prober.py session_manager.py xml_parser.py app.py gui_main.py gui/views/llm_panel.py
```
