from __future__ import annotations

import inspect
import json
import os
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable

from .models import LLMAnalysisRequest, LLMAnalysisResult

# Callback type for streaming tokens: receives one text chunk at a time.
TokenCallback = Callable[[str], None] | None

_DEFAULT_GEMINI_MODEL = "gemini-4-hydrogen"
_LEGACY_GEMINI_MODELS = {
    "gemini-1.5-flash": "gemini-4-hydrogen",
    "gemini-1.5-flash-8b": "gemini-3.5-flash-lite",
    "gemini-1.5-pro": "gemini-4-neon",
    "gemini-2.0-flash": "gemini-4-hydrogen",
    "gemini-2.0-flash-lite": "gemini-3.5-flash-lite",
    "gemini-2.5-flash": "gemini-4-hydrogen",
    "gemini-2.5-pro": "gemini-4-neon",
}
_RECOMMENDED_MODELS = [
    "gpt-4o",
    "gemini-4-hydrogen",
    "gemini-4-neon",
    "gemini-4-carbon",
    "gemini-3.5-flash-lite",
]
_CONFIG_PATH = Path.home() / ".redscan_config.json"


def _normalize_gemini_model(model: str) -> str:
    cleaned = (model or "").strip()
    if not cleaned:
        return _DEFAULT_GEMINI_MODEL
    return _LEGACY_GEMINI_MODELS.get(cleaned, cleaned)


def _resolve_api_key(provider_name: str, configured_key: str) -> str:
    key = (configured_key or "").strip()
    if key:
        return key
    if provider_name == "OpenAI":
        return os.getenv("OPENAI_API_KEY", "").strip()
    if provider_name == "Gemini":
        return (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or "").strip()
    return ""


async def _close_if_supported(obj: Any, *method_names: str) -> None:
    for name in method_names:
        closer = getattr(obj, name, None)
        if callable(closer):
            try:
                res = closer()
                if inspect.isawaitable(res):
                    await res
            except Exception:
                pass
            break


def _build_default_prompt(request: LLMAnalysisRequest, context: str = "insights") -> str:
    findings_text = "\n".join(
        f"  {e.host}:{e.port}" for e in request.open_endpoints
    ) or "(none)"
    command_line = f"Nmap command: {request.nmap_command}\n\n" if request.nmap_command else ""
    findings_json = json.dumps(request.runtime_findings[:25], indent=2)

    if context == "next_steps":
        return (
            f"You are a penetration testing assistant.\n"
            f"Target: '{request.target}'\n\n{command_line}"
            f"Open endpoints:\n{findings_text}\n\n"
            f"Service & banner findings:\n{findings_json}\n\n"
            "Suggest 3-5 specific follow-up commands or techniques to deepen the assessment."
        )

    return (
        f"You are a network security analyst.\n"
        f"Analyse scan findings for target '{request.target}':\n\n{command_line}"
        f"Open endpoints:\n{findings_text}\n\n"
        f"Service, banner, & script findings:\n{findings_json}\n\n"
        "Provide:\n"
        "1. Executive risk summary (low/medium/high).\n"
        "2. Risk Level: <low|medium|high>.\n"
        "3. Three prioritized, actionable remediation steps as a numbered list."
    )


def _parse_llm_response(raw: str, provider: str) -> LLMAnalysisResult:
    """Parse free-form LLM output into structured LLMAnalysisResult."""
    lower = raw.lower()
    level_match = re.search(
        r"\b(?:overall\s+)?risk(?:\s+level|\s+posture)[\s*]*[:\-][\s*]*(high|medium|low)\b(?!\s*/)",
        lower,
    )
    if level_match:
        risk: str = level_match.group(1)
    else:
        fallback_match = re.search(
            r"\brisk[\s*]*[:\-][\s*]*(high|medium|low)\b(?!\s*/)|\b(high|medium|low)\s+risk\b",
            lower,
        )
        risk = (fallback_match.group(1) or fallback_match.group(2)) if fallback_match else "medium"
    if risk not in {"low", "medium", "high"}:
        risk = "medium"

    recs = [
        m.strip()
        for m in re.findall(r"(?m)^\s*\d+[.)]\s+(.+)$", raw)
        if m.strip()
    ]
    if not recs:
        recs = [
            m.strip()
            for m in re.findall(r"\d+\.\s+([^\n]+?)(?=(?:\s+\d+\.\s|$))", raw)
            if m.strip()
        ]
    if not recs:
        for line in raw.splitlines():
            stripped = line.strip()
            if stripped.startswith("-"):
                recs.append(stripped.lstrip("-) ").strip())
    if not recs:
        recs = [raw[:200]]

    if len(raw) > 500:
        boundary = re.search(r"[.!?][^.!?]*$", raw[:500])
        summary = raw[:boundary.end()].rstrip() if boundary else raw[:500]
    else:
        summary = raw

    return LLMAnalysisResult(
        provider=provider,
        summary=summary,
        risk_level=risk,  # type: ignore[arg-type]
        recommendations=recs[:5],
    )


class LLMProvider(ABC):
    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    async def analyze(self, request: LLMAnalysisRequest, context: str = "insights") -> LLMAnalysisResult: ...

    async def analyze_raw(self, prompt: str) -> LLMAnalysisResult:
        return LLMAnalysisResult(
            provider=self.name,
            summary="(Raw prompt mode not supported by this provider.)",
            risk_level="low",
            recommendations=[],
        )

    async def stream_raw(
        self,
        prompt: str,
        history: list[dict[str, str]] | None = None,
        on_token: TokenCallback = None,
        system_prompt: str = "",
    ) -> LLMAnalysisResult:
        result = await self.analyze_raw(prompt)
        if on_token is not None:
            on_token(result.summary)
        return result


class OpenAIProvider(LLMProvider):
    def __init__(self, api_key: str, model: str = "gpt-4o") -> None:
        self._key = api_key
        self._model = model or "gpt-4o"

    @property
    def name(self) -> str:
        return f"openai/{self._model}"

    async def analyze(self, request: LLMAnalysisRequest, context: str = "insights") -> LLMAnalysisResult:
        return await self.analyze_raw(_build_default_prompt(request, context=context))

    async def analyze_raw(self, prompt: str) -> LLMAnalysisResult:
        key = _resolve_api_key("OpenAI", self._key)
        if not key:
            return LLMAnalysisResult(
                provider=self.name,
                summary="[OpenAI error] Missing API key. Set a key in Settings or OPENAI_API_KEY.",
                risk_level="low",
                recommendations=[],
            )
        client: Any = None
        try:
            import openai  # type: ignore[import]

            client = openai.AsyncOpenAI(api_key=key)
            messages: list[Any] = [{"role": "user", "content": prompt}]
            resp = await client.chat.completions.create(
                model=self._model,
                messages=messages,
                max_tokens=800,
            )
            raw = resp.choices[0].message.content or ""
            return _parse_llm_response(raw, self.name)
        except Exception as exc:
            return LLMAnalysisResult(
                provider=self.name,
                summary=f"[OpenAI error] {exc}",
                risk_level="low",
                recommendations=[],
            )
        finally:
            if client is not None:
                await _close_if_supported(client, "close", "aclose")

    async def stream_raw(
        self,
        prompt: str,
        history: list[dict[str, str]] | None = None,
        on_token: TokenCallback = None,
        system_prompt: str = "",
    ) -> LLMAnalysisResult:
        key = _resolve_api_key("OpenAI", self._key)
        if not key:
            err = "[OpenAI streaming error] Missing API key. Set a key in Settings or OPENAI_API_KEY."
            if on_token is not None:
                on_token(err)
            return LLMAnalysisResult(provider=self.name, summary=err, risk_level="low", recommendations=[])
        client: Any = None
        try:
            import openai  # type: ignore[import]

            client = openai.AsyncOpenAI(api_key=key)
            messages: list[Any] = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            if history:
                messages.extend(history)
            messages.append({"role": "user", "content": prompt})
            full_text = ""
            stream = await client.chat.completions.create(
                model=self._model,
                messages=messages,
                max_tokens=800,
                stream=True,
            )
            async for chunk in stream:
                try:
                    if chunk.choices and len(chunk.choices) > 0:
                        delta = chunk.choices[0].delta.content or ""
                        if delta:
                            full_text += delta
                            if on_token is not None:
                                on_token(delta)
                except (AttributeError, IndexError, KeyError):
                    continue
            return _parse_llm_response(full_text, self.name)
        except Exception as exc:
            err = f"[OpenAI streaming error] {exc}"
            if on_token is not None:
                on_token(err)
            return LLMAnalysisResult(provider=self.name, summary=err, risk_level="low", recommendations=[])
        finally:
            if client is not None:
                await _close_if_supported(client, "close", "aclose")


class GeminiProvider(LLMProvider):
    """Gemini provider backed by the google-genai Interactions API."""

    def __init__(self, api_key: str, model: str = _DEFAULT_GEMINI_MODEL) -> None:
        self._key = api_key
        self._model = _normalize_gemini_model(model)

    @property
    def name(self) -> str:
        return f"gemini/{self._model}"

    @staticmethod
    def _build_interaction_input(
        prompt: str,
        history: list[dict[str, str]] | None = None,
    ) -> str | list[dict[str, Any]]:
        steps: list[dict[str, Any]] = []
        for msg in history or []:
            text = msg.get("content", "")
            if not text:
                continue
            step_type = "model_output" if msg.get("role") == "assistant" else "user_input"
            steps.append({"type": step_type, "content": [{"type": "text", "text": text}]})
        if not steps:
            return prompt
        steps.append({"type": "user_input", "content": [{"type": "text", "text": prompt}]})
        return steps

    @staticmethod
    def _extract_interaction_text(interaction: Any) -> str:
        raw = getattr(interaction, "output_text", None) or ""
        if raw:
            return str(raw)
        parts: list[str] = []
        for step in getattr(interaction, "steps", None) or []:
            if getattr(step, "type", None) == "model_output":
                for item in getattr(step, "content", None) or []:
                    text = getattr(item, "text", None)
                    if text:
                        parts.append(str(text))
        return "".join(parts)

    async def analyze(self, request: LLMAnalysisRequest, context: str = "insights") -> LLMAnalysisResult:
        return await self.analyze_raw(_build_default_prompt(request, context=context))

    async def analyze_raw(self, prompt: str) -> LLMAnalysisResult:
        key = _resolve_api_key("Gemini", self._key)
        if not key:
            return LLMAnalysisResult(
                provider=self.name,
                summary="[Gemini error] Missing API key. Set a key in Settings or GEMINI_API_KEY.",
                risk_level="low",
                recommendations=[],
            )
        client: Any = None
        try:
            from google import genai

            client = genai.Client(api_key=key)
            interaction = await client.aio.interactions.create(
                model=self._model,
                input=prompt,
                stream=False,
            )
            return _parse_llm_response(self._extract_interaction_text(interaction), self.name)
        except Exception as exc:
            return LLMAnalysisResult(
                provider=self.name,
                summary=f"[Gemini error] {exc}",
                risk_level="low",
                recommendations=[],
            )
        finally:
            if client is not None:
                aio_client = getattr(client, "aio", None)
                if aio_client is not None:
                    await _close_if_supported(aio_client, "aclose")
                await _close_if_supported(client, "close")

    async def stream_raw(
        self,
        prompt: str,
        history: list[dict[str, str]] | None = None,
        on_token: TokenCallback = None,
        system_prompt: str = "",
    ) -> LLMAnalysisResult:
        key = _resolve_api_key("Gemini", self._key)
        if not key:
            err = "[Gemini streaming error] Missing API key. Set a key in Settings or GEMINI_API_KEY."
            if on_token is not None:
                on_token(err)
            return LLMAnalysisResult(provider=self.name, summary=err, risk_level="low", recommendations=[])
        client: Any = None
        try:
            from google import genai

            client = genai.Client(api_key=key)
            create_kwargs: dict[str, Any] = {
                "model": self._model,
                "input": self._build_interaction_input(prompt, history),
                "stream": True,
            }
            if system_prompt:
                create_kwargs["system_instruction"] = system_prompt

            stream: Any = await client.aio.interactions.create(**create_kwargs)
            full_text = ""
            async for event in stream:
                if getattr(event, "event_type", None) == "step.delta":
                    delta = getattr(event, "delta", None)
                    if getattr(delta, "type", None) == "text":
                        token = getattr(delta, "text", "") or ""
                        if token:
                            full_text += token
                            if on_token is not None:
                                on_token(token)
            return _parse_llm_response(full_text, self.name)
        except Exception as exc:
            err = f"[Gemini streaming error] {exc}"
            if on_token is not None:
                on_token(err)
            return LLMAnalysisResult(provider=self.name, summary=err, risk_level="low", recommendations=[])
        finally:
            if client is not None:
                aio_client = getattr(client, "aio", None)
                if aio_client is not None:
                    await _close_if_supported(aio_client, "aclose")
                await _close_if_supported(client, "close")


class MockLLMProvider(LLMProvider):
    @property
    def name(self) -> str:
        return "mock"

    async def stream_raw(
        self,
        prompt: str,
        history: list[dict[str, str]] | None = None,
        on_token: TokenCallback = None,
        system_prompt: str = "",
    ) -> LLMAnalysisResult:
        is_next_steps = "follow-up" in prompt.lower() or "what" in prompt.lower()
        if is_next_steps:
            result = LLMAnalysisResult(
                provider=self.name,
                summary="Mock next-steps: deepen service enumeration and check for default credentials.",
                risk_level="medium",
                recommendations=[
                    "Run nmap -sV -sC -p <open_ports> <target> for service fingerprinting.",
                    "Use searchsploit or Metasploit to look up CVEs for detected service versions.",
                    "Check for default credentials on exposed management services.",
                ],
            )
        else:
            result = LLMAnalysisResult(
                provider=self.name,
                summary="Mock analysis: review the prompt above and configure a real provider for live results.\nConfidence: 42",
                risk_level="medium",
                recommendations=[
                    "Configure OpenAI or Gemini in ⚙ Settings for real analysis.",
                    "Validate service versions detected in the scan.",
                    "Review least-privilege network access policies.",
                ],
            )
        if on_token is not None:
            on_token(result.summary + "\n\n")
            for i, rec in enumerate(result.recommendations, 1):
                on_token(f"{i}. {rec}\n")
            on_token("\nConfidence: 42")
        return result

    async def analyze(self, request: LLMAnalysisRequest, context: str = "insights") -> LLMAnalysisResult:
        high_risk_ports = {21, 23, 445, 3389}
        open_ports = {endpoint.port for endpoint in request.open_endpoints}
        risky = sorted(open_ports & high_risk_ports)

        cmd_info = f" (command: `{request.nmap_command}`)" if request.nmap_command else ""

        if context == "next_steps":
            summary = (
                f"Based on open ports{cmd_info}, consider: deeper service enumeration "
                "with -sV, script scanning with -sC, and targeted exploit checks."
            )
            return LLMAnalysisResult(
                provider=self.name,
                summary=summary,
                risk_level="medium",
                recommendations=[
                    "Run nmap -sV -sC -p <open_ports> <target> for service fingerprinting.",
                    "Use searchsploit or Metasploit to look up CVEs for detected service versions.",
                    "Check for default credentials on exposed management services.",
                ],
            )

        if risky:
            risk = "high"
            summary = f"High-risk exposed services detected on ports: {', '.join(map(str, risky))}{cmd_info}."
            recs = [
                "Restrict exposure with firewall rules.",
                "Enforce strong authentication and patch management.",
            ]
        elif open_ports:
            risk = "medium"
            summary = f"Reachable services discovered{cmd_info}; investigate versions and hardening posture."
            recs = ["Validate service versions.", "Review least-privilege network access."]
        else:
            risk = "low"
            summary = f"No open ports discovered in current scan scope{cmd_info}."
            recs = ["Expand scan scope if appropriate.", "Re-run periodically for drift detection."]

        return LLMAnalysisResult(
            provider=self.name,
            summary=summary,
            risk_level=risk,  # type: ignore[arg-type]
            recommendations=recs,
        )


def build_provider(provider_name: str, key: str, model: str = "") -> LLMProvider:
    if provider_name == "OpenAI":
        return OpenAIProvider(key, model or "gpt-4o")
    if provider_name == "Gemini":
        return GeminiProvider(key, _normalize_gemini_model(model))
    return MockLLMProvider()


def resolve_configured_provider() -> LLMProvider:
    """Resolve the active LLM provider from ~/.redscan_config.json or env vars, falling back to Mock."""
    if _CONFIG_PATH.exists():
        try:
            cfg = json.loads(_CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(cfg, dict):
                pname = cfg.get("provider", "Mock (offline)")
                key = cfg.get("api_key", "")
                model = cfg.get("model", "")
                if pname in ("OpenAI", "Gemini") and _resolve_api_key(pname, key):
                    return build_provider(pname, key, model)
        except (OSError, json.JSONDecodeError):
            pass

    if _resolve_api_key("Gemini", ""):
        return GeminiProvider("")
    if _resolve_api_key("OpenAI", ""):
        return OpenAIProvider("")
    return MockLLMProvider()


class LLMAnalysisPipeline:
    def __init__(self, provider: LLMProvider | None = None) -> None:
        self.provider = provider or MockLLMProvider()

    async def run(self, request: LLMAnalysisRequest, context: str = "insights") -> LLMAnalysisResult:
        return await self.provider.analyze(request, context=context)

    async def run_raw(self, prompt: str) -> LLMAnalysisResult:
        return await self.provider.analyze_raw(prompt)

    async def stream_raw(
        self,
        prompt: str,
        history: list[dict[str, str]] | None = None,
        on_token: TokenCallback = None,
        system_prompt: str = "",
    ) -> LLMAnalysisResult:
        return await self.provider.stream_raw(
            prompt,
            history=history,
            on_token=on_token,
            system_prompt=system_prompt,
        )
