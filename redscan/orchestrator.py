from __future__ import annotations

import asyncio
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .command_factory import CommandFactoryEngine
from .history import ScanHistoryStore
from .llm import LLMAnalysisPipeline, MockLLMProvider, resolve_configured_provider
from .models import (
    CommandBuildRequest,
    CommandBuildResult,
    DiscoveryConfig,
    Endpoint,
    LLMAnalysisRequest,
    ScanRequest,
    ScanResponse,
)
from .presets import PresetManager
from .smart_scan import SmartScanModule
from .utils import expand_targets


class RedScanOrchestrator:
    def __init__(self, history_store: ScanHistoryStore | None = None) -> None:
        self.presets = PresetManager()
        self.factory = CommandFactoryEngine()
        self.smart_scan = SmartScanModule()
        self.llm = LLMAnalysisPipeline()
        self._history = history_store or ScanHistoryStore()

    @staticmethod
    def _compute_baseline_diff(
        target_hosts: list[str],
        current_open_ports: list[int],
        history: ScanHistoryStore,
    ) -> dict[str, Any] | None:
        target_set = set(target_hosts)
        prior_entries = history.list_entries(limit=100)
        matching = None
        for entry in reversed(prior_entries):
            try:
                prior_targets = set(expand_targets(entry.target_hosts))
            except ValueError:
                prior_targets = set(entry.target_hosts)
            if prior_targets & target_set:
                matching = entry
                break
        if matching is None:
            return None
        prev_ports = set(matching.open_ports)
        curr_ports = set(current_open_ports)
        return {
            "previous_scan_id": matching.scan_id,
            "previous_timestamp": matching.timestamp,
            "new_open_ports": sorted(curr_ports - prev_ports),
            "closed_since_last": sorted(prev_ports - curr_ports),
            "unchanged_open_ports": sorted(curr_ports & prev_ports),
        }

    @staticmethod
    async def _run_nmap_xml(cmd: list[str]) -> list[dict[str, Any]]:
        """Execute an Nmap command writing XML to a temp file and return parsed host dicts."""
        if not shutil.which("nmap") or not cmd:
            return []

        fd, tmp_name = tempfile.mkstemp(prefix="redscan_orch_", suffix=".xml")
        import os
        os.close(fd)
        tmp_path = Path(tmp_name)
        full_cmd = [cmd[0], "-oX", str(tmp_path), *cmd[1:]]
        try:
            proc = await asyncio.create_subprocess_exec(
                *full_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                await asyncio.wait_for(proc.communicate(), timeout=300.0)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                return []

            from xml_parser import parse_nmap_xml  # type: ignore[import]

            parsed = parse_nmap_xml(str(tmp_path))
            if isinstance(parsed, dict):
                return list(parsed.get("hosts", []))
            return []
        except Exception:
            return []
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass

    async def run(
        self,
        request: ScanRequest,
        *,
        is_running: Any = None,
        progress_callback: Any = None,
    ) -> ScanResponse:
        # Fail fast if preset_key is invalid before running network discovery.
        preset = self.presets.resolve_conflicts(self.presets.get(request.preset_key))

        expanded_hosts = expand_targets(request.target_hosts, request.exclude_hosts)
        cfg = DiscoveryConfig(
            scan_profile=request.scan_profile,
            calibration_host=request.calibration_endpoint.host,
            calibration_port=request.calibration_endpoint.port,
            exclude_hosts=list(request.exclude_hosts),
            grab_banners=request.grab_banners,
        )
        self.smart_scan = SmartScanModule(cfg)

        endpoints = [Endpoint(host=h, port=p) for h in expanded_hosts for p in request.ports]
        discovery = await self.smart_scan.discovery_pass(
            endpoints,
            is_running=is_running,
            progress_callback=progress_callback,
        )
        handoff = await self.smart_scan.deep_enumeration_handoff(discovery)

        live_hosts_with_ports = [h for h in expanded_hosts if handoff.get(h)]
        hosts_for_commands = live_hosts_with_ports or (expanded_hosts[:1] if expanded_hosts else [])

        built_commands: list[CommandBuildResult] = []
        for host in hosts_for_commands:
            built_commands.append(
                self.factory.build(
                    CommandBuildRequest(
                        target=host,
                        preset=preset,
                        ports=handoff.get(host, []),
                        timing=f"-{discovery.stats.recommended_nmap_timing}",
                        extra_flags=list(discovery.stats.recommended_nmap_flags),
                    )
                )
            )

        primary_command = (
            max(built_commands, key=lambda c: len(c.command))
            if built_commands
            else CommandBuildResult(command=[], command_str="", graph_nodes=[])
        )

        nmap_findings: list[dict[str, Any]] = []
        if request.execute_nmap and built_commands and shutil.which("nmap"):
            for built in built_commands[:10]:
                if built.command:
                    nmap_findings.extend(await self._run_nmap_xml(built.command))

        runtime_findings: list[dict[str, Any]] = []
        for r in discovery.all_results:
            if r.status == "open" and (r.banner or r.tls_info or r.service_hint):
                runtime_findings.append({
                    "host": r.endpoint.host,
                    "port": r.endpoint.port,
                    "service_hint": r.service_hint,
                    "banner": r.banner,
                    "tls_info": r.tls_info,
                })
        for host_info in nmap_findings:
            runtime_findings.append({"nmap_host": host_info})

        provider = resolve_configured_provider() if request.use_configured_llm else MockLLMProvider()
        self.llm = LLMAnalysisPipeline(provider)
        target_label = ", ".join(expanded_hosts[:4]) + ("..." if len(expanded_hosts) > 4 else "")
        analysis = await self.llm.run(
            LLMAnalysisRequest(
                target=target_label,
                open_endpoints=discovery.open_endpoints,
                runtime_findings=runtime_findings,
                nmap_command=primary_command.command_str,
            )
        )

        diff = self._compute_baseline_diff(
            expanded_hosts,
            sorted({ep.port for ep in discovery.open_endpoints}),
            self._history,
        )

        return ScanResponse(
            discovery=discovery,
            command=primary_command,
            analysis=analysis,
            executed_commands=[c.command_str for c in built_commands],
            nmap_findings=nmap_findings,
            diff=diff,
        )
