from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator


def _validate_target_token(host: str) -> str:
    cleaned = host.strip()
    if not cleaned:
        raise ValueError("Target host cannot be empty")
    if cleaned.startswith("-"):
        raise ValueError("Target host cannot start with '-'")
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("Target host cannot contain whitespace or control characters")
    return cleaned


class Endpoint(BaseModel):
    host: str = Field(min_length=1)
    port: int = Field(ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def _clean_host(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("host cannot be empty")
        return cleaned


ProbeType = Literal["tcp_connect", "udp", "icmp", "tcp_syn"]
ScanProfile = Literal["auto", "stealth", "balanced", "aggressive", "polite"]

_PROFILE_DEFAULTS: dict[str, dict[str, Any]] = {
    "auto": {
        "r_min": 10.0,
        "r_max": 10000.0,
        "initial_rate": 150.0,
        "jitter_ratio": 0.25,
        "backoff_cooldown_s": 2.0,
    },
    "stealth": {
        "r_min": 5.0,
        "r_max": 150.0,
        "initial_rate": 25.0,
        "jitter_ratio": 0.45,
        "per_host_max_pps": 5.0,
        "host_prefilter": False,
        "randomize_order": True,
        "backoff_cooldown_s": 4.0,
    },
    "polite": {
        "r_min": 5.0,
        "r_max": 100.0,
        "initial_rate": 15.0,
        "jitter_ratio": 0.35,
        "per_host_max_pps": 4.0,
        "backoff_cooldown_s": 5.0,
    },
    "balanced": {
        "r_min": 20.0,
        "r_max": 3000.0,
        "initial_rate": 150.0,
        "jitter_ratio": 0.25,
        "per_host_max_pps": 40.0,
        "backoff_cooldown_s": 2.0,
    },
    "aggressive": {
        "r_min": 100.0,
        "r_max": 20000.0,
        "initial_rate": 1500.0,
        "jitter_ratio": 0.10,
        "per_host_max_pps": None,
        "backoff_cooldown_s": 1.0,
    },
}


class ProbeResult(BaseModel):
    endpoint: Endpoint
    status: Literal["open", "closed", "timeout", "error"]
    rtt_ms: float | None = None
    error: str | None = None
    banner: str | None = None
    service_hint: str | None = None
    tls_info: dict[str, Any] | None = None


class DiscoveryConfig(BaseModel):
    scan_profile: ScanProfile = "auto"
    calibration_host: str = "127.0.0.1"
    calibration_port: int = Field(default=22, ge=1, le=65535)
    calibration_ratio: int = Field(default=256, ge=1)
    connect_timeout_s: float = Field(default=0.6, gt=0)
    control_interval_s: float = Field(default=1.0, gt=0)
    ewma_alpha: float = Field(default=0.2, gt=0, le=1)
    target_delta_ms: float = Field(default=3.0, ge=0)
    kp: float = Field(default=0.04, ge=0)
    ki: float = Field(default=0.008, ge=0)
    kd: float = Field(default=0.01, ge=0)
    r_min: float = Field(default=10.0, gt=0)
    r_max: float = Field(default=10000.0, gt=0)
    initial_rate: float = Field(default=150.0, gt=0)
    loss_window_s: float = Field(default=10.0, gt=0)
    loss_threshold: int = Field(default=2, ge=1)
    aimd_beta: float = Field(default=0.5, gt=0, lt=1)
    # Number of calibration samples collected before RTT_base is locked in.
    # Prevents the first (often elevated) sample from setting an artificially
    # high baseline that allows the scanner to run too fast before it has
    # meaningful RTT data.
    rtt_base_warmup_samples: int = Field(default=5, ge=1)
    # Probe-type selection.  tcp_connect works without root; udp/icmp/tcp_syn
    # require elevated privileges on most operating systems.
    probe_type: ProbeType = "tcp_connect"
    # When True the engine splits raw TCP SYN probe packets into small IP
    # fragments (evasion technique).  Applies to tcp_syn when running as root.
    fragmented: bool = False

    # ── Network awareness & stealth pacing options ────────────────────────────

    # Derive dynamic per-target socket timeout from observed SRTT + 4*RTTVAR.
    adaptive_timeout: bool = True
    min_timeout_s: float = Field(default=0.12, gt=0)
    max_timeout_s: float = Field(default=3.0, gt=0)

    # Randomized inter-probe jitter fraction in [0, 0.9] to defeat periodic IDS timing.
    jitter_ratio: float = Field(default=0.25, ge=0.0, le=0.9)

    # Round-robin host interleaving + intra-tier port shuffling instead of bursts.
    randomize_order: bool = True

    # Maximum probe rate permitted per individual target host (None = auto).
    per_host_max_pps: float | None = Field(default=None, gt=0)

    # Use live target responses (open/closed RTT & drop rate) directly for
    # network-condition sensing; optional calibration_host acts as path anchor.
    target_aware_calibration: bool = True

    # Cooldown hold (seconds) after an AIMD loss / rate-limit event.
    backoff_cooldown_s: float = Field(default=2.0, ge=0.0)

    # ── Enhancement features ──────────────────────────────────────────────────

    # Run a fast host-liveness sweep before port probing to skip offline hosts.
    # In stealth mode prefers quiet TCP common-port probes over ICMP echo floods.
    host_prefilter: bool = False

    # Reorder ports so those most frequently seen open are probed early.
    adaptive_port_ordering: bool = True

    # Path to write/read a scan-progress checkpoint JSON file.  Set to a
    # non-empty string to enable crash-recovery; the file is removed on clean
    # completion.  Default None = disabled.
    checkpoint_path: str | None = None

    # Optional DNS server (e.g. "1.1.1.1") used when resolving hostnames
    # before probing.  None = use the system resolver.
    dns_server: str | None = None

    # Calibration policy: when True, only SYN-ACK/open calibration replies are
    # accepted as RTT samples (paper-aligned assumption of known-open endpoint).
    # Set False to also accept RST/closed replies in constrained environments.
    calibration_requires_open: bool = True

    # Scope exclusions (IPs, CIDRs, IPv4 ranges, or hostnames never probed).
    exclude_hosts: list[str] = Field(default_factory=list)

    # Lightweight non-intrusive service banner & TLS certificate inspection on open TCP ports.
    grab_banners: bool = False
    banner_timeout_s: float = Field(default=0.35, gt=0)

    @model_validator(mode="after")
    def _validate_rate_bounds(self) -> "DiscoveryConfig":
        explicit = set(self.model_fields_set)
        defaults = _PROFILE_DEFAULTS.get(self.scan_profile, {})
        for field_name, val in defaults.items():
            if field_name not in explicit:
                setattr(self, field_name, val)

        if self.min_timeout_s > self.max_timeout_s:
            raise ValueError("min_timeout_s must be <= max_timeout_s")
        if self.r_min > self.r_max:
            raise ValueError("r_min must be <= r_max")
        if "initial_rate" not in explicit:
            self.initial_rate = min(max(self.initial_rate, self.r_min), self.r_max)
        if not (self.r_min <= self.initial_rate <= self.r_max):
            raise ValueError("initial_rate must be within [r_min, r_max]")
        return self


class DiscoveryStats(BaseModel):
    open_count: int = 0
    timeout_count: int = 0
    closed_count: int = 0
    error_count: int = 0
    total_count: int = 0
    final_rate: float
    calibration_rtt_base_ms: float | None = None
    calibration_rtt_filtered_ms: float | None = None
    network_profile: str = "balanced"
    jitter_ms: float | None = None
    effective_timeout_s: float | None = None
    timeout_ratio: float = 0.0
    rate_limited_hosts: list[str] = Field(default_factory=list)
    recommended_nmap_timing: str = "T3"
    recommended_nmap_flags: list[str] = Field(default_factory=list)
    open_ports_by_host: dict[str, list[int]] = Field(default_factory=dict)


class DiscoveryOutput(BaseModel):
    open_endpoints: list[Endpoint]
    all_results: list[ProbeResult]
    stats: DiscoveryStats


class PresetScanConfig(BaseModel):
    name: str
    description: str
    flags: list[str] = Field(default_factory=list)
    scripts: list[str] = Field(default_factory=list)
    script_args: list[str] = Field(default_factory=list)
    requires_ports: bool = False


class CommandBuildRequest(BaseModel):
    target: str
    preset: PresetScanConfig
    ports: list[int] = Field(default_factory=list)
    timing: str | None = None
    extra_flags: list[str] = Field(default_factory=list)


class CommandBuildResult(BaseModel):
    command: list[str]
    command_str: str
    graph_nodes: list[str]


class ParsedRuntimeEvent(BaseModel):
    kind: Literal["line", "open_port", "done"]
    raw: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class LLMAnalysisRequest(BaseModel):
    target: str
    open_endpoints: list[Endpoint] = Field(default_factory=list)
    runtime_findings: list[dict[str, Any]] = Field(default_factory=list)
    nmap_command: str = ""


class LLMAnalysisResult(BaseModel):
    provider: str
    summary: str
    risk_level: Literal["low", "medium", "high"]
    recommendations: list[str]


class ScanRequest(BaseModel):
    target_hosts: list[str] = Field(min_length=1, max_length=1024)
    exclude_hosts: list[str] = Field(default_factory=list, max_length=1024)
    ports: list[int] = Field(default_factory=lambda: [22, 80, 443], max_length=65535)
    calibration_endpoint: Endpoint = Field(default_factory=lambda: Endpoint(host="127.0.0.1", port=22))
    preset_key: str = "safe_discovery"
    scan_profile: ScanProfile = "auto"
    grab_banners: bool = False
    execute_nmap: bool = False
    use_configured_llm: bool = True

    @field_validator("target_hosts", "exclude_hosts")
    @classmethod
    def _validate_hosts(cls, hosts: list[str]) -> list[str]:
        return [_validate_target_token(h) for h in hosts]

    @field_validator("ports")
    @classmethod
    def _validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if not (1 <= port <= 65535):
                raise ValueError(f"Port {port} out of range 1-65535")
        return ports

    @model_validator(mode="after")
    def _validate_endpoint_budget(self) -> "ScanRequest":
        from .utils import expand_targets

        expanded_hosts = expand_targets(self.target_hosts, self.exclude_hosts, max_hosts=100_000)
        if len(expanded_hosts) * len(self.ports) > 100_000:
            raise ValueError("Requested scan exceeds maximum budget of 100,000 endpoints")
        return self


class ScanResponse(BaseModel):
    discovery: DiscoveryOutput
    command: CommandBuildResult
    analysis: LLMAnalysisResult
    executed_commands: list[str] = Field(default_factory=list)
    nmap_findings: list[dict[str, Any]] = Field(default_factory=list)
    diff: dict[str, Any] | None = None


class ScanJobStatus(BaseModel):
    job_id: str
    status: Literal["pending", "running", "completed", "cancelled", "failed"]
    created_at: str
    updated_at: str
    progress: dict[str, Any] = Field(default_factory=dict)
    result: ScanResponse | None = None
    error: str | None = None


class ScanHistoryEntry(BaseModel):
    scan_id: str
    timestamp: str
    target_hosts: list[str]
    preset_key: str
    open_count: int
    open_ports: list[int] = Field(default_factory=list)
    command_str: str
    risk_level: str
