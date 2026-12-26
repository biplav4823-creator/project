"""WAVE-3 integration tests: env-gated crypto sealing in llm error paths."""

from __future__ import annotations

import base64
import json

from core import llm
from core.config import crypto_seal_config
from core.crypto_seal import (
    MAX_PLAINTEXT,
    generate_ec_keypair,
    generate_rsa_keypair,
    open_ecdh_b64,
    open_rsa_b64,
)


def test_config_disabled_by_default(monkeypatch):
    monkeypatch.delenv("JARVIS_CRYPTO_SEAL_MODE", raising=False)
    cfg = crypto_seal_config()
    assert cfg["enabled"] is False
    assert cfg["error_code"] is None


def test_config_b64_decode_failure_disabled(monkeypatch):
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv("JARVIS_EC_PUBLIC_KEY_B64", "!!!not-base64!!!")
    cfg = crypto_seal_config()
    assert cfg["enabled"] is False
    assert cfg["error_code"] == "B64_DECODE_FAILED"


def test_maybe_seal_error_disabled_returns_payload_unchanged(monkeypatch):
    monkeypatch.delenv("JARVIS_CRYPTO_SEAL_MODE", raising=False)
    payload = {"error_type": "RuntimeError", "message_redacted": "[REDACTED] boom"}
    result = llm._maybe_seal_error(dict(payload))
    assert result == payload
    assert "sealed_error_b64" not in result


def test_maybe_seal_error_ec_roundtrip(monkeypatch):
    kp = generate_ec_keypair()
    assert kp.ok
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv(
        "JARVIS_EC_PUBLIC_KEY_B64", base64.b64encode(kp.value[1]).decode("ascii")
    )
    monkeypatch.setenv(
        "JARVIS_EC_PRIVATE_KEY_B64", base64.b64encode(kp.value[0]).decode("ascii")
    )

    payload = {
        "error_type": "RuntimeError",
        "message_redacted": "upstream failure",
        "provider": "ollama",
    }
    sealed = llm._maybe_seal_error(dict(payload))
    assert "sealed_error_b64" in sealed
    assert sealed["sealed_error_b64"] != ""

    b64 = sealed["sealed_error_b64"]
    opened = open_ecdh_b64(b64, ec_private_pem=kp.value[0])
    assert opened.ok, f"open_ecdh_b64 failed: {opened.error_code}"
    plaintext = json.loads(opened.value.decode("utf-8"))
    assert plaintext == payload


def test_maybe_seal_error_rsa_roundtrip(monkeypatch):
    kp = generate_rsa_keypair()
    assert kp.ok
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv(
        "JARVIS_RSA_PUBLIC_KEY_B64", base64.b64encode(kp.value[1]).decode("ascii")
    )
    monkeypatch.setenv(
        "JARVIS_RSA_PRIVATE_KEY_B64", base64.b64encode(kp.value[0]).decode("ascii")
    )

    payload = {"error_type": "RuntimeError", "message_redacted": "upstream failure"}
    sealed = llm._maybe_seal_error(dict(payload))
    assert "sealed_error_b64" in sealed
    b64 = sealed["sealed_error_b64"]
    opened = open_rsa_b64(b64, rsa_private_pem=kp.value[0])
    assert opened.ok, f"open_rsa_b64 failed: {opened.error_code}"
    assert json.loads(opened.value.decode("utf-8")) == payload


def test_maybe_seal_error_bad_key_returns_unchanged(monkeypatch):
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv("JARVIS_EC_PUBLIC_KEY_B64", "!!!invalid-base64!!!")
    payload = {"error_type": "RuntimeError", "message_redacted": "boom"}
    result = llm._maybe_seal_error(dict(payload))
    assert result == payload
    assert "sealed_error_b64" not in result


def test_maybe_seal_error_oversize_skipped(monkeypatch):
    kp = generate_ec_keypair()
    assert kp.ok
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv(
        "JARVIS_EC_PUBLIC_KEY_B64", base64.b64encode(kp.value[1]).decode("ascii")
    )
    monkeypatch.setenv(
        "JARVIS_EC_PRIVATE_KEY_B64", base64.b64encode(kp.value[0]).decode("ascii")
    )
    big = "x" * (MAX_PLAINTEXT + 1000)
    payload = {"error_type": "RuntimeError", "message_redacted": big}
    result = llm._maybe_seal_error(dict(payload))
    assert result == payload
    assert "sealed_error_b64" not in result


def test_llm_event_payload_additive_when_disabled():
    captured = []
    llm.set_model_event_callback(captured.append)
    try:
        from unittest import mock

        with mock.patch.object(
            llm.requests, "post", side_effect=RuntimeError("boom secret-key-here")
        ):
            try:
                llm._ask_ollama(
                    [{"role": "user", "content": "hi"}], "http://127.0.0.1:1", "m1"
                )
            except Exception:  # noqa: BLE001, S110 -- adversarial probe must not raise
                pass
    finally:
        llm.set_model_event_callback(None)
    assert len(captured) == 1
    event = captured[0]
    assert event["payload"]["success"] is False
    err_obj = event["payload"]["error"]
    assert isinstance(err_obj, dict)
    assert "sealed_error_b64" not in err_obj
    assert "sealed_error_b64" not in event


def test_llm_event_payload_sealed_when_enabled(monkeypatch):
    kp = generate_ec_keypair()
    assert kp.ok
    monkeypatch.setenv("JARVIS_CRYPTO_SEAL_MODE", "on")
    monkeypatch.setenv(
        "JARVIS_EC_PUBLIC_KEY_B64", base64.b64encode(kp.value[1]).decode("ascii")
    )
    monkeypatch.setenv(
        "JARVIS_EC_PRIVATE_KEY_B64", base64.b64encode(kp.value[0]).decode("ascii")
    )

    captured = []
    llm.set_model_event_callback(captured.append)
    try:
        sec = "sk-PENTEST_LEAK_" + "A" * 40
        combo = f"plain={sec} b64={base64.b64encode(sec.encode()).decode()}"
        from unittest import mock

        with mock.patch.object(llm.requests, "post", side_effect=RuntimeError(combo)):
            try:
                llm._ask_ollama(
                    [{"role": "user", "content": "hi"}], "http://127.0.0.1:1", "m1"
                )
            except Exception:  # noqa: BLE001, S110 -- adversarial probe must not raise
                pass
    finally:
        llm.set_model_event_callback(None)
    assert len(captured) == 1
    event = captured[0]
    assert "sealed_error_b64" in event
    b64 = event["sealed_error_b64"]
    err_obj = event["payload"]["error"]
    assert isinstance(err_obj, dict)
    assert "sealed_error_b64" not in err_obj
    opened = open_ecdh_b64(b64, ec_private_pem=kp.value[0])
    assert opened.ok, f"open_ecdh_b64 failed: {opened.error_code}"
    plaintext = json.loads(opened.value.decode("utf-8"))
    assert plaintext == err_obj
    assert sec not in json.dumps(plaintext)
    assert sec not in b64
