from __future__ import annotations

import shlex

import networkx as nx

from .conflict_manager import ConflictManager
from .models import CommandBuildRequest, CommandBuildResult

def _condense_ports(ports: list[int]) -> str:
    if not ports:
        return ""
    sorted_ports = sorted(set(ports))
    ranges = []
    start = sorted_ports[0]
    end = sorted_ports[0]
    for p in sorted_ports[1:]:
        if p == end + 1:
            end = p
        else:
            ranges.append(f"{start}-{end}" if start != end else str(start))
            start = p
            end = p
    ranges.append(f"{start}-{end}" if start != end else str(start))
    return ",".join(ranges)


class CommandFactoryEngine:
    """Node/graph-based command constructor."""

    def build(self, request: CommandBuildRequest) -> CommandBuildResult:
        graph = nx.DiGraph()
        graph.add_node("binary", args=["nmap"])
        preset_flags = list(request.preset.flags)
        timing = request.timing.strip() if request.timing else ""
        if timing.isdigit():
            timing = f"-T{timing}"
        elif timing and timing.upper().startswith("T") and timing[1:].isdigit():
            timing = f"-{timing.upper()}"
        if timing:
            preset_flags = [
                f for f in preset_flags
                if not (f.startswith("-T") and len(f) == 3 and f[2].isdigit())
            ]
        graph.add_node("preset_flags", args=preset_flags)
        # Connect binary → preset_flags so topological_sort always places
        # "nmap" first.  Without this edge the isolated node could appear
        # anywhere in the sorted output.
        graph.add_edge("binary", "preset_flags")

        if timing:
            graph.add_node("timing", args=[timing])
        else:
            graph.add_node("timing", args=[])
        graph.add_edge("preset_flags", "timing")

        invalid_ports = [p for p in request.ports if not (1 <= p <= 65535)]
        if invalid_ports:
            raise ValueError(f"Port(s) out of range (1..65535): {invalid_ports[:5]}")
        ports = sorted(set(request.ports))
        if ports and ConflictManager.needs_ports_input(preset_flags):
            graph.add_node("ports", args=["-p", _condense_ports(ports)])
        else:
            graph.add_node("ports", args=[])
        graph.add_edge("timing", "ports")

        if request.preset.scripts:
            graph.add_node("scripts", args=["--script", ",".join(request.preset.scripts)])
        else:
            graph.add_node("scripts", args=[])
        graph.add_edge("ports", "scripts")

        if request.preset.script_args:
            graph.add_node("script_args", args=["--script-args", ",".join(request.preset.script_args)])
        else:
            graph.add_node("script_args", args=[])
        graph.add_edge("scripts", "script_args")

        if request.extra_flags:
            graph.add_node("adaptive_flags", args=list(request.extra_flags))
        else:
            graph.add_node("adaptive_flags", args=[])
        graph.add_edge("script_args", "adaptive_flags")

        target = request.target.strip()
        graph.add_node("target", args=[target] if target else [])
        graph.add_edge("adaptive_flags", "target")

        ordered_nodes = list(nx.topological_sort(graph))
        command: list[str] = []
        for node in ordered_nodes:
            command.extend(graph.nodes[node]["args"])

        command_str = " ".join(shlex.quote(part) for part in command)
        return CommandBuildResult(command=command, command_str=command_str, graph_nodes=ordered_nodes)
