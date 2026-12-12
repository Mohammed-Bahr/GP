"""LLM provider base class and OpenAI-compatible provider.

Providers abstract the underlying LLM API so the SOC can use different providers
(OpenAI-compatible, local Ollama, etc.) without changing orchestration logic.

All provider implementations must:
- Never expose API keys to prompts or logs
- Support structured output (JSON schema validation)
- Support configurable timeouts and retries
- Report token usage for audit and cost tracking
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from autonomous_soc.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class LLMRequest:
    """A request to an LLM provider."""

    request_id: str = field(default_factory=lambda: str(uuid4()))
    role: str = ""
    system_prompt: str = ""
    user_prompt: str = ""
    model_id: str = ""
    temperature: float = 0.0
    top_p: float = 1.0
    max_tokens: int = 4096
    timeout_seconds: float = 60.0
    response_format: dict[str, Any] | None = None  # JSON schema for structured output


@dataclass
class LLMResponse:
    """A response from an LLM provider."""

    request_id: str = ""
    role: str = ""
    model_id: str = ""
    content: str = ""
    raw_response: dict[str, Any] | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    latency_seconds: float = 0.0
    provider: str = ""
    error: str | None = None
    success: bool = True


class LLMProvider:
    """Abstract base class for LLM providers.

    All providers must implement generate() and health_check().
    Providers must never log or expose API keys.
    """

    def __init__(
        self,
        provider_name: str,
        model_id: str,
        api_key: str | None = None,
        endpoint: str | None = None,
        temperature: float = 0.0,
        top_p: float = 1.0,
        max_tokens: int = 4096,
        timeout_seconds: float = 60.0,
        max_retries: int = 3,
        retry_backoff_seconds: float = 1.0,
    ) -> None:
        self.provider_name = provider_name
        self.model_id = model_id
        self._api_key = api_key  # Never log or expose
        self.endpoint = endpoint
        self.temperature = temperature
        self.top_p = top_p
        self.max_tokens = max_tokens
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.retry_backoff_seconds = retry_backoff_seconds

    def api_key(self) -> str | None:
        """Return the API key (for internal use only, never log)."""
        return self._api_key

    async def generate(self, request: LLMRequest) -> LLMResponse:
        """Generate a completion from the provider.

        Must be implemented by subclasses.
        """
        raise NotImplementedError

    async def health_check(self) -> bool:
        """Check if the provider is reachable and responsive.

        Returns True if healthy, False otherwise.
        """
        raise NotImplementedError

    def supports_structured_output(self) -> bool:
        """Return True if the provider supports JSON schema structured output."""
        return False

    def estimate_tokens(self, text: str) -> int:
        """Estimate token count for a text string.

        Uses a simple character-based approximation (4 chars ≈ 1 token).
        Subclasses can override with more accurate tokenizers.
        """
        if not text:
            return 0
        return max(1, len(text) // 4)


class OpenAICompatibleProvider(LLMProvider):
    """OpenAI-compatible LLM provider.

    Supports any provider with an OpenAI-compatible chat completions API
    (OpenAI, Ollama, local LLMs, etc.).

    Uses httpx for HTTP requests with configurable timeouts and retries.
    """

    def __init__(
        self,
        provider_name: str = "openai_compatible",
        model_id: str = "gpt-3.5-turbo",
        api_key: str | None = None,
        endpoint: str | None = None,
        temperature: float = 0.0,
        top_p: float = 1.0,
        max_tokens: int = 4096,
        timeout_seconds: float = 60.0,
        max_retries: int = 3,
        retry_backoff_seconds: float = 1.0,
    ) -> None:
        super().__init__(
            provider_name=provider_name,
            model_id=model_id,
            api_key=api_key,
            endpoint=endpoint,
            temperature=temperature,
            top_p=top_p,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            retry_backoff_seconds=retry_backoff_seconds,
        )
        self._client: Any = None  # httpx.AsyncClient, initialized lazily

    async def _get_client(self) -> Any:
        """Get or create the httpx client."""
        if self._client is None:
            import httpx

            self._client = httpx.AsyncClient(
                timeout=self.timeout_seconds,
                headers={
                    "Content-Type": "application/json",
                },
            )
        return self._client

    async def generate(self, request: LLMRequest) -> LLMResponse:
        """Generate a completion using the OpenAI-compatible API."""
        import time

        import httpx

        start_time = time.time()

        try:
            client = await self._get_client()

            headers = {"Content-Type": "application/json"}
            if self._api_key:
                headers["Authorization"] = f"Bearer {self._api_key}"

            payload: dict[str, Any] = {
                "model": request.model_id or self.model_id,
                "messages": [
                    {"role": "system", "content": request.system_prompt},
                    {"role": "user", "content": request.user_prompt},
                ],
                "temperature": request.temperature,
                "top_p": request.top_p,
                "max_tokens": request.max_tokens,
                "stream": False,
            }

            # Add response format if structured output is requested
            if request.response_format:
                payload["response_format"] = {
                    "type": "json_schema",
                    "json_schema": request.response_format,
                }

            for attempt in range(self.max_retries + 1):
                try:
                    response = await client.post(
                        f"{self.endpoint}/chat/completions",
                        headers=headers,
                        json=payload,
                    )
                    response.raise_for_status()
                    data = response.json()

                    content = ""
                    if data.get("choices"):
                        content = data["choices"][0].get("message", {}).get("content", "")

                    usage = data.get("usage", {})
                    input_tokens = usage.get("prompt_tokens", 0)
                    output_tokens = usage.get("completion_tokens", 0)
                    total_tokens = usage.get("total_tokens", input_tokens + output_tokens)

                    return LLMResponse(
                        request_id=request.request_id,
                        role=request.role,
                        model_id=request.model_id or self.model_id,
                        content=content,
                        raw_response=data,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        total_tokens=total_tokens,
                        latency_seconds=time.time() - start_time,
                        provider=self.provider_name,
                        success=True,
                    )

                except httpx.HTTPStatusError as exc:
                    if attempt < self.max_retries:
                        await self._sleep_with_backoff(attempt)
                        continue
                    return LLMResponse(
                        request_id=request.request_id,
                        role=request.role,
                        model_id=request.model_id or self.model_id,
                        content="",
                        raw_response=None,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        latency_seconds=time.time() - start_time,
                        provider=self.provider_name,
                        error=f"HTTP {exc.response.status_code}: {exc.response.text[:200]}",
                        success=False,
                    )
                except (httpx.ConnectError, httpx.TimeoutException) as exc:
                    if attempt < self.max_retries:
                        await self._sleep_with_backoff(attempt)
                        continue
                    return LLMResponse(
                        request_id=request.request_id,
                        role=request.role,
                        model_id=request.model_id or self.model_id,
                        content="",
                        raw_response=None,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        latency_seconds=time.time() - start_time,
                        provider=self.provider_name,
                        error=f"Connection error: {exc!s}",
                        success=False,
                    )
                except Exception as exc:  # noqa: BLE001
                    return LLMResponse(
                        request_id=request.request_id,
                        role=request.role,
                        model_id=request.model_id or self.model_id,
                        content="",
                        raw_response=None,
                        input_tokens=0,
                        output_tokens=0,
                        total_tokens=0,
                        latency_seconds=time.time() - start_time,
                        provider=self.provider_name,
                        error=f"Unexpected error: {exc!s}",
                        success=False,
                    )

        except Exception as exc:  # noqa: BLE001
            return LLMResponse(
                request_id=request.request_id,
                role=request.role,
                model_id=request.model_id or self.model_id,
                content="",
                raw_response=None,
                input_tokens=0,
                output_tokens=0,
                total_tokens=0,
                latency_seconds=time.time() - start_time,
                provider=self.provider_name,
                error=f"Provider error: {exc!s}",
                success=False,
            )

    async def _sleep_with_backoff(self, attempt: int) -> None:
        """Sleep with exponential backoff before retry."""
        import asyncio

        delay = self.retry_backoff_seconds * (2**attempt)
        await asyncio.sleep(min(delay, 30.0))

    async def health_check(self) -> bool:
        """Check if the provider is reachable."""
        try:
            client = await self._get_client()
            response = await client.get(
                f"{self.endpoint}/models",
                headers={"Authorization": f"Bearer {self._api_key}"}
                if self._api_key
                else {},
                timeout=5.0,
            )
            return response.status_code == 200
        except Exception:
            return False

    def supports_structured_output(self) -> bool:
        """OpenAI-compatible providers support JSON schema structured output."""
        return True

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None


__all__ = [
    "LLMRequest",
    "LLMResponse",
    "LLMProvider",
    "OpenAICompatibleProvider",
]
