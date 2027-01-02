import json
import os
from collections.abc import Iterator
from urllib.parse import urlsplit, urlunsplit

import requests

from .config import (
    LLM_PROVIDER,
    OLLAMA_URL,
    OMNIROUTE_BASE_URL,
)

MAX_RESPONSE_BYTES = 10 * 1024 * 1024


def _safe_url(value):
    """Remove URL credentials and query parameters before reporting a URL."""
    try:
        parsed = urlsplit(str(value))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return "<invalid-url>"

        hostname = parsed.hostname
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        port = parsed.port
        netloc = hostname + (f":{port}" if port is not None else "")
        path = parsed.path.rstrip("/")
        return urlunsplit((parsed.scheme, netloc, path, "", ""))
    except (TypeError, ValueError):
        return "<invalid-url>"


def _valid_url(value):
    """Accept only clean HTTP(S) base URLs without embedded secrets."""
    try:
        parsed = urlsplit(str(value))
        return (
            parsed.scheme in ("http", "https")
            and parsed.hostname is not None
            and parsed.port != 0
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
        )
    except (TypeError, ValueError):
        return False


def _origin(value):
    """Return (scheme, hostname, port) for an HTTP(S) URL, else None."""
    try:
        parsed = urlsplit(str(value))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme.lower(), parsed.hostname.lower(), port)


def _declared_size(response):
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


def _read_limited(response, max_bytes=MAX_RESPONSE_BYTES):
    """Read a response body, enforcing max_bytes before the body completes.

    Streams the response with iter_content and raises as soon as the accumulated
    size exceeds max_bytes, so an oversized payload is never fully downloaded.
    Non-streaming response doubles fall back to their already-materialized
    payload so callers can decode JSON without a full-download live path.
    """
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
    if isinstance(content, (bytes, bytearray, memoryview)):
        data = bytes(content)
        if len(data) > max_bytes:
            raise RuntimeError(
                f"Provider response exceeded size cap ({len(data)} bytes)"
            )
        return data

    payload = response.json()
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _result(provider, url, status, reachable, detail, **extra):
    return {
        "provider": provider,
        "status": status,
        "reachable": reachable,
        "url": _safe_url(url),
        "detail": detail,
        **extra,
    }


def _transport_failure(provider, url, exc, **extra):
    if isinstance(exc, requests.Timeout):
        status = "timeout"
        detail = "The request timed out."
    elif isinstance(exc, requests.ConnectionError):
        status = "unreachable"
        detail = (
            "Cannot connect. Check that the service is running and the URL is correct."
        )
    else:
        status = "request_error"
        detail = "The request failed. Check the service configuration and logs."

    return _result(provider, url, status, False, detail, **extra)


def _http_failure(provider, url, status_code, api_key_configured=False):
    extra = {"http_status": status_code}
    if provider == "omniroute":
        extra["api_key_configured"] = api_key_configured

    if status_code in (401, 403):
        if provider == "omniroute" and not api_key_configured:
            return _result(
                provider,
                url,
                "authentication_required",
                True,
                "The endpoint is reachable but requires credentials.",
                **extra,
            )
        return _result(
            provider,
            url,
            "authentication_rejected",
            True,
            "The endpoint is reachable but rejected the credentials or permissions.",
            **extra,
        )

    if status_code == 404:
        status = "endpoint_not_found"
        detail = "The service responded, but this endpoint was not found."
    elif status_code >= 500:
        status = "server_error"
        detail = "The service returned a server-side error."
    else:
        status = "http_error"
        detail = "The service returned an unsuccessful HTTP status."

    return _result(provider, url, status, True, detail, **extra)


def _extract_names(payload, collection_key, name_key):
    if not isinstance(payload, dict):
        return None

    items = payload.get(collection_key)
    if not isinstance(items, list):
        return None

    names = sorted(
        {
            item[name_key]
            for item in items
            if isinstance(item, dict)
            and isinstance(item.get(name_key), str)
            and item[name_key].strip()
        }
    )
    return names


def probe_omniroute(base_url=None, api_key=None, timeout=4):
    """Probe the configured OpenAI-compatible model catalog without running a model."""
    base_url = (OMNIROUTE_BASE_URL if base_url is None else str(base_url)).rstrip("/")
    origin = _origin(base_url)
    configured_origin = _origin(OMNIROUTE_BASE_URL)
    if api_key is None:
        api_key = (
            os.getenv("OMNIROUTE_API_KEY", "").strip()
            if origin == configured_origin
            else ""
        )
    else:
        api_key = str(api_key).strip()

    common = {"api_key_configured": bool(api_key)}
    if not _valid_url(base_url):
        return _result(
            "omniroute",
            base_url,
            "invalid_configuration",
            False,
            "Configure a valid HTTP(S) gateway base URL.",
            **common,
        )

    url = f"{base_url}/models"
    headers = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )
    except requests.Timeout as exc:
        return _transport_failure("omniroute", url, exc, **common)
    except requests.ConnectionError as exc:
        return _transport_failure("omniroute", url, exc, **common)
    except requests.RequestException as exc:
        return _transport_failure("omniroute", url, exc, **common)

    status_code = response.status_code
    if 300 <= status_code < 400:
        return _result(
            "omniroute",
            url,
            "authentication_required",
            True,
            "The gateway redirected the request; redirects are not followed. "
            "Configure the final base URL directly.",
            http_status=status_code,
            **common,
        )
    if not 200 <= status_code < 300:
        return _http_failure("omniroute", url, status_code, bool(api_key))

    try:
        payload = json.loads(_read_limited(response, MAX_RESPONSE_BYTES))
    except RuntimeError as exc:
        return _result(
            "omniroute",
            url,
            "invalid_response",
            True,
            f"{exc}",
            http_status=status_code,
            **common,
        )
    except ValueError:
        return _result(
            "omniroute",
            url,
            "invalid_response",
            True,
            "The model catalog returned invalid JSON.",
            http_status=status_code,
            **common,
        )

    models = _extract_names(payload, "data", "id")
    if models is None:
        return _result(
            "omniroute",
            url,
            "invalid_response",
            True,
            "The response did not contain the expected model catalog.",
            http_status=status_code,
            **common,
        )

    return _result(
        "omniroute",
        url,
        "ready",
        True,
        "The model catalog responded successfully.",
        http_status=status_code,
        model_count=len(models),
        models=models[:12],
        **common,
    )


def probe_ollama(base_url=None, timeout=4):
    """Probe Ollama's local model catalog without generating a response."""
    base_url = (OLLAMA_URL if base_url is None else str(base_url)).rstrip("/")

    if not _valid_url(base_url):
        return _result(
            "ollama",
            base_url,
            "invalid_configuration",
            False,
            "Configure a valid HTTP(S) Ollama base URL.",
        )

    if base_url.endswith("/api/tags"):
        url = base_url
    elif base_url.endswith("/api"):
        url = f"{base_url}/tags"
    else:
        url = f"{base_url}/api/tags"

    try:
        response = requests.get(url, timeout=timeout, stream=True)
    except requests.Timeout as exc:
        return _transport_failure("ollama", url, exc)
    except requests.ConnectionError as exc:
        return _transport_failure("ollama", url, exc)
    except requests.RequestException as exc:
        return _transport_failure("ollama", url, exc)

    status_code = response.status_code
    if not 200 <= status_code < 300:
        return _http_failure("ollama", url, status_code)

    try:
        payload = json.loads(_read_limited(response, MAX_RESPONSE_BYTES))
    except RuntimeError as exc:
        return _result(
            "ollama",
            url,
            "invalid_response",
            True,
            f"{exc}",
            http_status=status_code,
        )
    except ValueError:
        return _result(
            "ollama",
            url,
            "invalid_response",
            True,
            "The model catalog returned invalid JSON.",
            http_status=status_code,
        )

    models = _extract_names(payload, "models", "name")
    if models is None:
        return _result(
            "ollama",
            url,
            "invalid_response",
            True,
            "The response did not contain the expected model catalog.",
            http_status=status_code,
        )

    return _result(
        "ollama",
        url,
        "ready",
        True,
        "The local model catalog responded successfully.",
        http_status=status_code,
        model_count=len(models),
        models=models[:12],
    )


def diagnose_providers(timeout=4):
    """Return a secret-safe snapshot of configured model-provider readiness."""
    return {
        "active_provider": LLM_PROVIDER,
        "omniroute": probe_omniroute(timeout=timeout),
        "ollama": probe_ollama(timeout=timeout),
    }


def main():
    print(json.dumps(diagnose_providers(), indent=2))


if __name__ == "__main__":
    main()
