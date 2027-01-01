"""Placeholder filtering for env-driven configuration values."""

import importlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENV_EXAMPLE = ROOT / ".env.example"

CONFIG_DEFAULTS = {
    "OLLAMA_URL": "http://localhost:11434",
    "OLLAMA_MODEL": "qwen3.5:4b",
    "JARVIS_NAME": "JARVIS",
    "OMNIROUTE_BASE_URL": "http://127.0.0.1:20128/v1",
    "OMNIROUTE_MODEL": "auto/coding",
    "LLM_PROVIDER": "omniroute",
}

PLACEHOLDER_EXAMPLE = {
    "OLLAMA_URL": "http://example.com/api/chat",
    "OLLAMA_MODEL": "change-me",
    "JARVIS_NAME": "change-me",
    "OMNIROUTE_BASE_URL": "https://example.org/v1",
    "OMNIROUTE_MODEL": "test",
    "LLM_PROVIDER": "change-me",
    "OMNIROUTE_API_KEY": "change-me",
}


def parse_env_example(path):
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def reload_core_config():
    from core import config

    return importlib.reload(config)


@pytest.fixture(autouse=True)
def _restore_core_config():
    yield
    from core import config

    importlib.reload(config)


def test_env_example_vars_are_empty():
    example = parse_env_example(ENV_EXAMPLE)
    for key in (
        "OLLAMA_URL",
        "OLLAMA_MODEL",
        "JARVIS_NAME",
        "OMNIROUTE_BASE_URL",
        "OMNIROUTE_MODEL",
        "LLM_PROVIDER",
        "OMNIROUTE_API_KEY",
    ):
        assert example[key] == ""


def test_env_example_values_fall_back_to_defaults(monkeypatch):
    example = parse_env_example(ENV_EXAMPLE)
    for key, value in example.items():
        monkeypatch.setenv(key, value)
    config = reload_core_config()
    for name, default in CONFIG_DEFAULTS.items():
        assert getattr(config, name) == default


def test_placeholder_literals_fall_back_to_defaults(monkeypatch):
    for key, value in PLACEHOLDER_EXAMPLE.items():
        monkeypatch.setenv(key, value)
    config = reload_core_config()
    for name, default in CONFIG_DEFAULTS.items():
        assert getattr(config, name) == default


def test_real_values_are_kept(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://localhost:11434/api/chat")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.2:3b")
    monkeypatch.setenv("JARVIS_NAME", "JARVIS Test")
    monkeypatch.setenv("OMNIROUTE_BASE_URL", "http://127.0.0.1:20128/v1")
    monkeypatch.setenv("OMNIROUTE_MODEL", "auto/coding")
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    config = reload_core_config()
    assert config.OLLAMA_URL == "http://localhost:11434/api/chat"
    assert config.OLLAMA_MODEL == "llama3.2:3b"
    assert config.JARVIS_NAME == "JARVIS Test"
    assert config.OMNIROUTE_BASE_URL == "http://127.0.0.1:20128/v1"
    assert config.OMNIROUTE_MODEL == "auto/coding"
    assert config.LLM_PROVIDER == "ollama"


def test_env_value_filters_placeholders(monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "change-me")
    from core import config

    assert config._env_value("OLLAMA_MODEL", "default") == "default"


def test_env_value_filters_example_host_urls(monkeypatch):
    monkeypatch.setenv("OMNIROUTE_BASE_URL", "https://example.com/v1")
    from core import config

    assert config._env_value("OMNIROUTE_BASE_URL", "default") == "default"


def test_env_value_keeps_real_urls(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://localhost:11434")
    from core import config

    assert config._env_value("OLLAMA_URL", "default") == "http://localhost:11434"


def test_jarvis_constants_are_env_driven():
    source = (ROOT / "jarvis.py").read_text(encoding="utf-8")
    assert (
        'OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434/api/chat")'
        in source
    )
    assert 'MODEL = os.getenv("OLLAMA_MODEL", "qwen3.5:4b")' in source
    assert 'OLLAMA_URL = "http://localhost:11434/api/chat"' not in source
    assert 'MODEL = "llama3.2:3b"' not in source
