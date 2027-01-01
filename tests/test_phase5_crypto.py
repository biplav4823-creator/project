"""Phase 5 crypto seal contract tests.

Covers the Phase 5 audit open items:
- unknown JARVIS_CRYPTO_SEAL_MODE does not enable sealing
- _scrub fails closed (returns "<redacted>") when redact raises
- crypto_seal_config decodes public keys only (private keys set to None)
"""

from core.config import crypto_seal_config
from core.crypto_seal import _scrub


def test_unknown_mode_disables_seal(monkeypatch):
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "bogus")
    monkeypatch.delenv("JARVIS_RSA_PUBLIC_KEY_B64", raising=False)
    monkeypatch.delenv("JARVIS_EC_PUBLIC_KEY_B64", raising=False)
    cfg = crypto_seal_config()
    assert cfg["mode"] == "bogus"
    assert cfg["enabled"] is False


def test_on_mode_enables_seal(monkeypatch):
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.delenv("JARVIS_RSA_PUBLIC_KEY_B64", raising=False)
    monkeypatch.delenv("JARVIS_EC_PUBLIC_KEY_B64", raising=False)
    cfg = crypto_seal_config()
    assert cfg["mode"] == "on"
    assert cfg["enabled"] is True


def test_scrub_redact_raises_returns_redacted(monkeypatch):
    import core.redact as redact_module

    def _redact_raises(text):
        raise RuntimeError("redact boom")

    monkeypatch.setattr(redact_module, "redact", _redact_raises)
    assert _scrub("raw secret text") == "<redacted>"


def test_config_invalid_private_b64_ignored(monkeypatch):
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv("JARVIS_RSA_PRIVATE_KEY_B64", "!!!not-base64!!!")
    monkeypatch.setenv("JARVIS_EC_PRIVATE_KEY_B64", "also-not-base64")
    monkeypatch.delenv("JARVIS_RSA_PUBLIC_KEY_B64", raising=False)
    monkeypatch.delenv("JARVIS_EC_PUBLIC_KEY_B64", raising=False)
    cfg = crypto_seal_config()
    assert cfg["error_code"] is None
    assert cfg["rsa_public_pem"] is None
    assert cfg["ec_public_pem"] is None
    assert cfg["rsa_private_pem"] is None
    assert cfg["ec_private_pem"] is None
