from __future__ import annotations

import asyncio
import hmac
import json
import os
import threading
import time
import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse

from .history import ScanHistoryStore
from .models import (
    CommandBuildRequest,
    DiscoveryConfig,
    Endpoint,
    ScanHistoryEntry,
    ScanJobStatus,
    ScanRequest,
    ScanResponse,
)
from .orchestrator import RedScanOrchestrator
from .reporting import generate_html_report, generate_markdown_report
from .smart_scan import SmartScanModule
from .utils import check_system_capabilities, expand_targets

app = FastAPI(title="RedScan", version="2.1.0")

# Module-level history store (file-backed, thread-safe).
_history_store = ScanHistoryStore()

# ── Async Job Registry ────────────────────────────────────────────────────────
_MAX_JOBS = 100
_jobs: dict[str, ScanJobStatus] = {}
_job_tasks: dict[str, asyncio.Task[None]] = {}
_job_cancel_flags: dict[str, bool] = {}

# ── Optional API key auth ─────────────────────────────────────────────────────
_API_KEY_ENV = "REDSCAN_API_KEY"


def _require_api_key(request: Request) -> None:
    required = os.environ.get(_API_KEY_ENV)
    if not required:
        return
    provided = request.headers.get("X-API-Key", "")
    if not hmac.compare_digest(provided, required):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header")


# ── Per-IP rate limiter ───────────────────────────────────────────────────────
_RATE_LIMIT_WINDOW_S = 60.0
_MAX_RATE_BUCKETS = 10_000
_rate_buckets: dict[str, list[float]] = {}
_rate_lock = threading.Lock()


def _parse_rate_limit() -> int:
    raw = os.environ.get("REDSCAN_RATE_LIMIT", "10").strip()
    try:
        return int(raw)
    except ValueError:
        return 10


def _client_ip_from_request(request: Request) -> str:
    trust_proxy = os.environ.get("REDSCAN_TRUST_PROXY", "").strip().lower() in {
        "1", "true", "yes", "on",
    }
    if trust_proxy:
        forwarded_for = request.headers.get("X-Forwarded-For", "")
        if forwarded_for:
            first = forwarded_for.split(",")[0].strip()
            if first:
                return first
    return request.client.host if request.client else "unknown"


def _prune_stale_buckets(window_start: float) -> None:
    stale_ips = [
        ip for ip, timestamps in _rate_buckets.items()
        if not timestamps or timestamps[-1] < window_start
    ]
    for ip in stale_ips:
        del _rate_buckets[ip]
    while len(_rate_buckets) >= _MAX_RATE_BUCKETS:
        oldest_ip = min(_rate_buckets, key=lambda k: _rate_buckets[k][-1])
        del _rate_buckets[oldest_ip]


def _check_rate_limit(request: Request) -> None:
    rate_limit_max = _parse_rate_limit()
    if rate_limit_max <= 0:
        return

    client_ip = _client_ip_from_request(request)
    now = time.monotonic()
    window_start = now - _RATE_LIMIT_WINDOW_S

    with _rate_lock:
        _prune_stale_buckets(window_start)
        times = _rate_buckets.get(client_ip, [])
        while times and times[0] < window_start:
            times.pop(0)
        if len(times) >= rate_limit_max:
            raise HTTPException(
                status_code=429,
                detail=(
                    f"Rate limit exceeded: max {rate_limit_max} requests per "
                    f"{int(_RATE_LIMIT_WINDOW_S)}s"
                ),
            )
        times.append(now)
        _rate_buckets[client_ip] = times


ApiKeyDep = Annotated[None, Depends(_require_api_key)]
_guards = [Depends(_require_api_key), Depends(_check_rate_limit)]


def _resolve_preset_or_400(orchestrator: RedScanOrchestrator, preset_key: str):
    try:
        return orchestrator.presets.resolve_conflicts(orchestrator.presets.get(preset_key))
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _evict_old_jobs() -> None:
    if len(_jobs) < _MAX_JOBS:
        return
    finished = [
        jid for jid, st in _jobs.items()
        if st.status in ("completed", "cancelled", "failed")
    ]
    for jid in finished[: max(1, len(_jobs) - _MAX_JOBS + 1)]:
        _jobs.pop(jid, None)
        _job_tasks.pop(jid, None)
        _job_cancel_flags.pop(jid, None)


# ── Endpoints ─────────────────────────────────────────────────────────────────


@app.get("/health")
async def health() -> dict[str, Any]:
    caps = check_system_capabilities()
    active_jobs = sum(1 for st in _jobs.values() if st.status in ("pending", "running"))
    return {
        "status": "ok",
        "active_jobs": active_jobs,
        **caps,
    }


@app.post("/scan", response_model=ScanResponse, dependencies=_guards)
async def scan(request: ScanRequest) -> ScanResponse:
    orchestrator = RedScanOrchestrator(history_store=_history_store)
    _resolve_preset_or_400(orchestrator, request.preset_key)
    response = await orchestrator.run(request)
    await asyncio.to_thread(_history_store.record, request, response)
    return response


@app.post("/jobs", response_model=ScanJobStatus, status_code=202, dependencies=_guards)
async def create_scan_job(request: ScanRequest) -> ScanJobStatus:
    """Enqueue an asynchronous background scan job and return immediately with job_id."""
    orchestrator = RedScanOrchestrator(history_store=_history_store)
    _resolve_preset_or_400(orchestrator, request.preset_key)

    _evict_old_jobs()
    job_id = str(uuid.uuid4())
    now_iso = datetime.now(tz=timezone.utc).isoformat()
    job = ScanJobStatus(
        job_id=job_id,
        status="pending",
        created_at=now_iso,
        updated_at=now_iso,
        progress={"open": 0, "total": 0, "rate": 0.0},
    )
    _jobs[job_id] = job
    _job_cancel_flags[job_id] = False

    def _on_progress(rate: float, rtt_ms: float | None, open_c: int, total_c: int, timeout_c: int) -> None:
        st = _jobs.get(job_id)
        if st is not None:
            st.progress = {
                "rate": round(rate, 1),
                "rtt_ms": round(rtt_ms, 2) if rtt_ms is not None else None,
                "open": open_c,
                "total": total_c,
                "timeouts": timeout_c,
            }
            st.updated_at = datetime.now(tz=timezone.utc).isoformat()

    async def _runner() -> None:
        job.status = "running"
        job.updated_at = datetime.now(tz=timezone.utc).isoformat()
        try:
            res = await orchestrator.run(
                request,
                is_running=lambda: not _job_cancel_flags.get(job_id, False),
                progress_callback=_on_progress,
            )
            if _job_cancel_flags.get(job_id, False):
                job.status = "cancelled"
                job.result = res
            else:
                await asyncio.to_thread(_history_store.record, request, res)
                job.status = "completed"
                job.result = res
        except asyncio.CancelledError:
            job.status = "cancelled"
        except Exception as exc:
            job.status = "failed"
            job.error = str(exc)
        finally:
            job.updated_at = datetime.now(tz=timezone.utc).isoformat()

    _job_tasks[job_id] = asyncio.create_task(_runner())
    return job


@app.get("/jobs", response_model=list[ScanJobStatus], dependencies=[Depends(_require_api_key)])
async def list_jobs() -> list[ScanJobStatus]:
    return list(_jobs.values())


@app.get("/jobs/{job_id}", response_model=ScanJobStatus, dependencies=[Depends(_require_api_key)])
async def get_job(job_id: str) -> ScanJobStatus:
    job = _jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return job


@app.post("/jobs/{job_id}/cancel", response_model=ScanJobStatus, dependencies=[Depends(_require_api_key)])
async def cancel_job(job_id: str) -> ScanJobStatus:
    job = _jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    _job_cancel_flags[job_id] = True
    job.updated_at = datetime.now(tz=timezone.utc).isoformat()
    if job.status in ("pending", "running"):
        job.status = "cancelled"
    return job


@app.post("/report", dependencies=[Depends(_require_api_key)])
async def build_report(
    scan_response: ScanResponse,
    fmt: Annotated[str, Query(pattern="^(markdown|html)$")] = "markdown",
    target: str = "",
) -> Any:
    """Render a ScanResponse into a Markdown or self-contained HTML engagement report."""
    hosts_payload: list[dict[str, Any]] = []
    ports_by_host: dict[str, list[dict[str, Any]]] = {}
    for res in scan_response.discovery.all_results:
        if res.status == "open":
            ports_by_host.setdefault(res.endpoint.host, []).append({
                "port": res.endpoint.port,
                "proto": "tcp",
                "state": "open",
                "service": res.service_hint or "unknown",
                "banner": res.banner or "",
            })
    for host, plist in ports_by_host.items():
        hosts_payload.append({"host": host, "status": "up", "os_guess": "Unknown", "ports": plist})

    report_target = target or (hosts_payload[0]["host"] if hosts_payload else "")
    report_stats = scan_response.discovery.stats.model_dump()
    report_cmds = (
        scan_response.executed_commands
        or ([scan_response.command.command_str] if scan_response.command.command_str else [])
    )
    report_analysis = scan_response.analysis.model_dump()
    if fmt == "html":
        return HTMLResponse(
            generate_html_report(
                target=report_target,
                hosts=hosts_payload,
                smart_stats=report_stats,
                commands=report_cmds,
                analysis=report_analysis,
                diff=scan_response.diff,
            )
        )
    return PlainTextResponse(
        generate_markdown_report(
            target=report_target,
            hosts=hosts_payload,
            smart_stats=report_stats,
            commands=report_cmds,
            analysis=report_analysis,
            diff=scan_response.diff,
        )
    )


@app.get("/history", response_model=list[ScanHistoryEntry], dependencies=[Depends(_require_api_key)])
async def get_history(limit: Annotated[int, Query(ge=1, le=200)] = 50) -> list[ScanHistoryEntry]:
    return await asyncio.to_thread(_history_store.list_entries, limit=limit)


@app.delete("/history", dependencies=_guards)
async def clear_history() -> dict[str, str]:
    await asyncio.to_thread(_history_store.clear)
    return {"status": "cleared"}


@app.post("/scan/stream", dependencies=_guards)
async def scan_stream(request: ScanRequest, http_request: Request) -> StreamingResponse:
    """Stream live NDJSON events from a single continuous Smart Scan pass."""
    orchestrator = RedScanOrchestrator(history_store=_history_store)
    preset = _resolve_preset_or_400(orchestrator, request.preset_key)
    expanded_hosts = expand_targets(request.target_hosts, request.exclude_hosts)

    async def event_stream() -> AsyncIterator[bytes]:
        cfg = DiscoveryConfig(
            scan_profile=request.scan_profile,
            calibration_host=request.calibration_endpoint.host,
            calibration_port=request.calibration_endpoint.port,
            exclude_hosts=list(request.exclude_hosts),
            grab_banners=request.grab_banners,
        )
        module = SmartScanModule(cfg)
        endpoints = [Endpoint(host=h, port=p) for h in expanded_hosts for p in request.ports]
        last_stats: dict[str, Any] = {}
        stop_flag = [False]

        async for ev in module.discovery_stream(
            endpoints,
            is_running=lambda: not stop_flag[0],
        ):
            if await http_request.is_disconnected():
                stop_flag[0] = True
                return
            if ev["type"] == "summary":
                last_stats = ev.get("stats", {})
                continue
            yield (json.dumps(ev) + "\n").encode()

        enumeration_target = expanded_hosts[0] if expanded_hosts else ""
        timing = f"-{last_stats.get('recommended_nmap_timing', 'T3')}" if last_stats else "-T3"
        extra_flags = list(last_stats.get("recommended_nmap_flags") or [])
        cmd = orchestrator.factory.build(
            CommandBuildRequest(
                target=enumeration_target,
                preset=preset,
                ports=request.ports,
                timing=timing,
                extra_flags=extra_flags,
            )
        ) if enumeration_target else None

        yield (json.dumps({
            "type": "done",
            "command": cmd.command_str if cmd else "",
            "network_profile": last_stats.get("network_profile", "unknown"),
            "rate_limited_hosts": last_stats.get("rate_limited_hosts", []),
        }) + "\n").encode()

    return StreamingResponse(event_stream(), media_type="application/x-ndjson")
