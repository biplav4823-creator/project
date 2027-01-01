import contextvars
import json
import os
import time
from collections.abc import Callable, Iterator
from typing import Any

import requests

from core.redact import redact, redact_error_payload, redact_value, safe_error_message

from .config import (
    LLM_PROVIDER,
    OLLAMA_MODEL,
    OLLAMA_URL,
    OMNIROUTE_BASE_URL,
    OMNIROUTE_MODEL,
)

# Optional callback for model-call event emission
_model_event_callback: Callable[[dict], None] | None = None

# Context variable for current job_id
_current_job_id: contextvars.ContextVar[str] = contextvars.ContextVar(
    "job_id", default="unknown"
)

# Generous upper bound on provider JSON responses; guards against oversized payloads.
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


def set_model_event_callback(callback: Callable[[dict], None] | None) -> None:
    """Set a callback to receive model-call events for observability."""
    global _model_event_callback
    _model_event_callback = callback


def set_job_id(job_id: str) -> contextvars.Token:
    """Set the current job ID for model-call events."""
    return _current_job_id.set(job_id)


def reset_job_id(token: contextvars.Token) -> None:
    """Reset the current job ID."""
    _current_job_id.reset(token)


def _emit_model_event(
    provider: str,
    model: str,
    prompt_chars: int,
    response_chars: int,
    latency_ms: int,
    success: bool,
    error: Any = None,
) -> None:
    """Emit a model-call event if callback is registered."""
    if _model_event_callback:
        try:
            err_payload = None
            sealed_b64 = None
            if error is not None:
                if isinstance(error, BaseException):
                    retryable = isinstance(
                        error, (requests.Timeout, requests.ConnectionError)
                    )
                    err_payload = redact_error_payload(
                        error,
                        provider=provider,
                        retryable=retryable,
                        correlation_id=_current_job_id.get(),
                    )
                elif isinstance(error, dict):
                    sealed_b64 = error.get("sealed_error_b64")
                    if sealed_b64 is not None:
                        error = {
                            k: v for k, v in error.items() if k != "sealed_error_b64"
                        }
                    err_payload = redact_value(error)
                else:
                    err_payload = redact_error_payload(
                        RuntimeError(redact(error)),
                        provider=provider,
                        retryable=False,
                        correlation_id=_current_job_id.get(),
                    )
            event = {
                "event_type": "model_call",
                "job_id": _current_job_id.get(),
                "payload": {
                    "provider": provider,
                    "model": model,
                    "prompt_chars": prompt_chars,
                    "response_chars": response_chars,
                    "latency_ms": latency_ms,
                    "success": success,
                    "error": err_payload,
                },
            }
            if sealed_b64 is not None:
                event["sealed_error_b64"] = sealed_b64
            _model_event_callback(event)
        except Exception:  # noqa: BLE001, S110 -- provider fallback/telemetry-never-break
            pass  # Never let event emission break the main flow


def _maybe_seal_error(payload: dict[str, Any]) -> dict[str, Any]:
    """Optionally seal the redacted error payload (env-gated, default off).

    When crypto seal is enabled and a public key is configured, adds a
    ``sealed_error_b64`` field to a copy of the payload. Returns the payload
    unchanged if disabled, keys are missing, the payload is too large, or
    sealing fails (fail-open to the already-redacted payload).
    """
    try:
        import base64 as _b64
        import json as _json

        import core.crypto_seal as cs
        from core.config import crypto_seal_config

        cfg = crypto_seal_config()
        if not cfg.get("enabled"):
            return payload
        ec_pub = cfg.get("ec_public_pem")
        rsa_pub = cfg.get("rsa_public_pem")
        if ec_pub is None and rsa_pub is None:
            return payload
        data = _json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        if len(data) > cs.MAX_PLAINTEXT:
            return payload
        aad = cfg.get("aad")
        if aad is None:
            aad = b"jarvis-secret-v1"
        if ec_pub is not None:
            res = cs.seal_ecdh(data, ec_public_pem=ec_pub, aad=aad)
        else:
            res = cs.seal_rsa(data, rsa_public_pem=rsa_pub, aad=aad)
        if not res.ok:
            return payload
        sealed = _b64.urlsafe_b64encode(res.value).rstrip(b"=").decode("ascii")
        out = {k: v for k, v in payload.items() if k != "error"}
        out["sealed_error_b64"] = sealed
        return out
    except Exception:  # noqa: BLE001 -- sealing is optional, never break errors
        return payload


_active_model = OMNIROUTE_MODEL


def _api_key():
    key = os.getenv("OMNIROUTE_API_KEY", "").strip()
    if not key:
        raise RuntimeError("OMNIROUTE_API_KEY is not set in this terminal.")
    return key


def _request_omniroute(operation, request):
    """Make an OmniRoute request with actionable, secret-safe errors."""
    pending_error = None
    try:
        response = request()
        response.raise_for_status()
        return response
    except requests.Timeout:
        pending_error = RuntimeError(
            f"OmniRoute {operation} timed out. Check gateway health "
            "and provider response time."
        )
    except requests.ConnectionError:
        pending_error = RuntimeError(
            f"OmniRoute {operation} failed: cannot connect to "
            f"{OMNIROUTE_BASE_URL}. Check that the gateway is running "
            "and OMNIROUTE_BASE_URL is correct."
        )
    except requests.HTTPError as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        status_text = f"HTTP {status}" if status is not None else "an HTTP error"
        pending_error = RuntimeError(
            f"OmniRoute {operation} failed with {status_text}. "
            "Check the API key, endpoint path, and gateway logs."
        )
    raise pending_error from None


def _error_summary(error):
    """Return concise diagnostic text without exposing response bodies."""
    if isinstance(error, RuntimeError):
        return _scrub(error)
    if isinstance(error, requests.Timeout):
        return "request timed out"
    if isinstance(error, requests.ConnectionError):
        return "connection failed; the service may be stopped or unreachable"
    if isinstance(error, requests.HTTPError):
        status = getattr(getattr(error, "response", None), "status_code", None)
        return f"HTTP {status}" if status is not None else "HTTP error"
    return type(error).__name__


def list_omniroute_models():
    response = _request_omniroute(
        "model discovery",
        lambda: requests.get(
            f"{OMNIROUTE_BASE_URL}/models",
            headers={"Authorization": f"Bearer {_api_key()}"},
            timeout=30,
        ),
    )
    data = response.json()
    return sorted(
        {
            item["id"]
            for item in data.get("data", [])
            if isinstance(item, dict) and item.get("id")
        }
    )


def get_active_model():
    return _active_model


def set_active_model(model_id):
    global _active_model
    model_id = model_id.strip()
    if not model_id:
        return False
    if model_id not in set(list_omniroute_models()):
        return False
    _active_model = model_id
    return True


def _response_size(response):
    headers = getattr(response, "headers", None)
    size = None
    if headers is not None and hasattr(headers, "get"):
        try:
            cl = headers.get("Content-Length")
            if cl is None:
                cl = headers.get("content-length")
            if cl is not None:
                size = int(cl)
        except (TypeError, ValueError, AttributeError):
            size = None
    if size is None:
        content = getattr(response, "content", None)
        if isinstance(content, (bytes, bytearray, str)):
            size = len(content)
        else:
            size = 0
    return size


def _declared_size(response):
    """Return the Content-Length header when present, else None."""
    headers = getattr(response, "headers", None)
    if headers is None or not hasattr(headers, "get"):
        return None
    try:
        value = headers.get("Content-Length")
        if value is None:
            value = headers.get("content-length")
        if value is None:
            return None
        return int(value)
    except (TypeError, ValueError, AttributeError):
        return None


def _stream_iterator(response):
    iter_content = getattr(response, "iter_content", None)
    if not callable(iter_content):
        return None
    try:
        iterator = iter(iter_content(chunk_size=8192))
    except TypeError:
        return None
    if not isinstance(iterator, Iterator):
        return None
    return iterator


def _read_limited(response, max_bytes=None):
    """Read a provider body, enforcing max_bytes before it completes.

    Streams 8192-byte chunks when the response supports it and raises as soon
    as the accumulated size exceeds max_bytes. Falls back to the already
    materialized payload (or response.json()) for non-streaming responses.
    """
    if max_bytes is None:
        max_bytes = MAX_RESPONSE_BYTES

    declared = _declared_size(response)
    if declared is not None and declared > max_bytes:
        raise RuntimeError(f"Provider response exceeded size cap ({declared} bytes)")

    iterator = _stream_iterator(response)
    if iterator is not None:
        chunks = []
        total = 0
        for chunk in iterator:
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError(
                    f"Provider response exceeded size cap ({total} bytes)"
                )
            chunks.append(bytes(chunk))
        else:
            data = b"".join(chunks)
            if len(data) > max_bytes:
                raise RuntimeError(
                    f"Provider response exceeded size cap ({len(data)} bytes)"
                )
            return data

    content = getattr(response, "content", None)
    if isinstance(content, str):
        content = content.encode("utf-8")
    if isinstance(content, (bytes, bytearray, memoryview)) and len(content) > 0:
        data = bytes(content)
        if len(data) > max_bytes:
            raise RuntimeError(
                f"Provider response exceeded size cap ({len(data)} bytes)"
            )
        return data

    payload = response.json()
    if isinstance(payload, str):
        return payload.encode("utf-8")
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _ask_omniroute(messages, model):
    start = time.monotonic()
    prompt_chars = sum(len(m.get("content", "")) for m in messages)
    pending_error = None
    try:
        response = _request_omniroute(
            "chat completion",
            lambda: requests.post(
                f"{OMNIROUTE_BASE_URL}/chat/completions",
                headers={
                    "Authorization": f"Bearer {_api_key()}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "messages": messages,
                    "stream": False,
                    "max_tokens": 2048,
                },
                timeout=120,
                stream=True,
            ),
        )
        data = json.loads(_read_limited(response, MAX_RESPONSE_BYTES))
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError("OmniRoute returned no completion choices.")
        finish_reason = choices[0].get("finish_reason")
        if finish_reason in ("length", "max_tokens"):
            raise RuntimeError(
                f"Provider response was truncated (finish_reason={finish_reason})."
            )

        content = (choices[0].get("message") or {}).get("content")
        if isinstance(content, str) and content.strip():
            answer = content.strip()
        elif isinstance(content, list):
            parts = [
                part.get("text", "")
                for part in content
                if isinstance(part, dict) and part.get("type") == "text"
            ]
            answer = "\n".join(part for part in parts if part).strip()
            if not answer:
                raise RuntimeError("Selected model returned no text response.")
        else:
            raise RuntimeError("Selected model returned no text response.")

        latency_ms = int((time.monotonic() - start) * 1000)
        _emit_model_event(
            "omniroute", model, prompt_chars, len(answer), latency_ms, True
        )
        return answer
    except Exception as e:
        latency_ms = int((time.monotonic() - start) * 1000)
        err = redact_error_payload(
            e,
            provider="omniroute",
            retryable=isinstance(e, (requests.Timeout, requests.ConnectionError)),
            correlation_id=_current_job_id.get(),
        )
        err = _maybe_seal_error(err)
        _emit_model_event("omniroute", model, prompt_chars, 0, latency_ms, False, err)
        redacted_message, changed = safe_error_message(e)
        if changed:
            pending_error = RuntimeError(redacted_message)
        else:
            raise
    if pending_error is not None:
        raise pending_error from None


def _ask_ollama(messages, ollama_url=None, ollama_model=None):
    start = time.monotonic()
    prompt_chars = sum(len(m.get("content", "")) for m in messages)
    model = ollama_model or OLLAMA_MODEL
    url = (ollama_url or OLLAMA_URL).rstrip("/")
    if not url.endswith("/api/chat"):
        url += "/api/chat"
    pending_error = None
    try:
        response = requests.post(
            url,
            json={"model": model, "messages": messages, "stream": False},
            timeout=120,
            stream=True,
        )
        response.raise_for_status()
        payload = json.loads(_read_limited(response, MAX_RESPONSE_BYTES))
        answer = ((payload.get("message") or {}).get("content") or "").strip()
        if not answer:
            raise RuntimeError("Ollama returned no text response.")

        latency_ms = int((time.monotonic() - start) * 1000)
        _emit_model_event("ollama", model, prompt_chars, len(answer), latency_ms, True)
        return answer
    except Exception as e:
        latency_ms = int((time.monotonic() - start) * 1000)
        err = redact_error_payload(
            e,
            provider="ollama",
            retryable=isinstance(e, (requests.Timeout, requests.ConnectionError)),
            correlation_id=_current_job_id.get(),
        )
        err = _maybe_seal_error(err)
        _emit_model_event("ollama", model, prompt_chars, 0, latency_ms, False, err)
        redacted_message, changed = safe_error_message(e)
        if changed:
            pending_error = RuntimeError(redacted_message)
        else:
            raise
    if pending_error is not None:
        raise pending_error from None


_LAST_PROVIDER = {"provider": None, "model": None}


def _scrub(text):
    return redact(text)


def _attributed(provider, model, answer):
    _LAST_PROVIDER["provider"] = provider
    _LAST_PROVIDER["model"] = model
    return answer


def last_provider():
    """Provider/model that produced the most recent successful answer."""
    return dict(_LAST_PROVIDER)


def ask_messages(messages, ollama_url=None, ollama_model=None):
    if LLM_PROVIDER not in ("ollama", "omniroute"):
        raise ValueError(f"Unknown LLM_PROVIDER: {LLM_PROVIDER!r}")
    if LLM_PROVIDER == "ollama":
        pending_error = None
        try:
            return _attributed(
                "ollama",
                ollama_model or OLLAMA_MODEL,
                _ask_ollama(messages, ollama_url, ollama_model),
            )
        except Exception as caught:
            redacted_message, changed = safe_error_message(caught)
            if changed:
                pending_error = RuntimeError(redacted_message)
            else:
                raise
        if pending_error is not None:
            raise pending_error from None
    pending_message = None
    try:
        _model = get_active_model()
        return _attributed("omniroute", _model, _ask_omniroute(messages, _model))
    except Exception as omni_error:  # noqa: BLE001 -- provider fallback/telemetry-never-break
        omni_summary = _error_summary(omni_error)
        try:
            return _attributed(
                "ollama",
                ollama_model or OLLAMA_MODEL,
                _ask_ollama(messages, ollama_url, ollama_model),
            )
        except Exception as ollama_error:  # noqa: BLE001 -- provider fallback/telemetry-never-break
            pending_message = (
                "Both OmniRoute and Ollama failed. "
                f"OmniRoute: {omni_summary}; "
                f"Ollama: {_error_summary(ollama_error)}"
            )
    raise RuntimeError(
        _scrub(pending_message or "Both OmniRoute and Ollama failed.")
    ) from None


def ask_ollama(prompt, system=None):
    messages = []
    if system:
        messages.append({"role": "system", "content": system})
    messages.append({"role": "user", "content": prompt})
    return ask_messages(messages)
