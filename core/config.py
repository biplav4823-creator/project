import base64
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


def load_env():
    env_file = BASE_DIR / ".env"
    if env_file.exists():
        for line in env_file.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                os.environ.setdefault(key.strip(), value.strip())


load_env()

_PLACEHOLDER_VALUES = {
    "change-me",
    "example.com",
    "example.org",
    "example.net",
    "example",
    "test",
}
_EXAMPLE_HOSTS = {"example.com", "example.org", "example.net"}


def _env_value(name, default):
    raw = os.getenv(name)
    if raw is None:
        return default
    value = raw.strip()
    if not value or value in _PLACEHOLDER_VALUES:
        return default
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return default
    if host is not None and host.lower() in _EXAMPLE_HOSTS:
        return default
    return value


OLLAMA_URL = _env_value("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = _env_value("OLLAMA_MODEL", "qwen3.5:4b")
JARVIS_NAME = _env_value("JARVIS_NAME", "JARVIS")

DATA_DIR.mkdir(exist_ok=True)

OMNIROUTE_BASE_URL = _env_value(
    "OMNIROUTE_BASE_URL", "http://127.0.0.1:20128/v1"
).rstrip("/")
OMNIROUTE_MODEL = _env_value("OMNIROUTE_MODEL", "auto/coding")
LLM_PROVIDER = _env_value("LLM_PROVIDER", "omniroute").lower()

# ---------------------------------------------------------------------------
# Optional, env-gated crypto seal configuration (default OFF).
# ---------------------------------------------------------------------------
_CRYPTO_MODE_OFF = ("off", "false", "0", "no", "disabled", "")


def _crypto_seal_mode() -> str:
    return os.getenv("JARVIS_CRYPTO_SEAL_MODE", "off").strip().lower()


def crypto_seal_config() -> dict[str, Any]:
    """Parse crypto-seal configuration from the environment at call time.

    Never raises and never logs key material. Returns a dict with keys:
    enabled, mode, aad, rsa_public_pem, rsa_private_pem, ec_public_pem,
    ec_private_pem, error_code. On ANY base64 decode failure returns
    {"enabled": False, "error_code": "B64_DECODE_FAILED"}.
    """
    mode = _crypto_seal_mode()
    enabled = mode not in _CRYPTO_MODE_OFF
    aad = os.getenv("JARVIS_CRYPTO_AAD", "jarvis-secret-v1").encode("utf-8")
    b64vars = (
        ("rsa_public_pem", "JARVIS_RSA_PUBLIC_KEY_B64"),
        ("rsa_private_pem", "JARVIS_RSA_PRIVATE_KEY_B64"),
        ("ec_public_pem", "JARVIS_EC_PUBLIC_KEY_B64"),
        ("ec_private_pem", "JARVIS_EC_PRIVATE_KEY_B64"),
    )
    decoded: dict[str, bytes | None] = {}
    for key, env in b64vars:
        raw = os.getenv(env)
        if raw is None or raw == "":
            decoded[key] = None
            continue
        try:
            decoded[key] = base64.b64decode(raw, validate=True)
        except Exception:  # noqa: BLE001 -- fail closed on any decode error
            return {"enabled": False, "error_code": "B64_DECODE_FAILED"}
    return {
        "enabled": enabled,
        "mode": mode,
        "aad": aad,
        "rsa_public_pem": decoded["rsa_public_pem"],
        "rsa_private_pem": decoded["rsa_private_pem"],
        "ec_public_pem": decoded["ec_public_pem"],
        "ec_private_pem": decoded["ec_private_pem"],
        "error_code": None,
    }
