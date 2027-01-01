def test_readiness_audit_main(capsys):
    import core.readiness_audit as ra

    rc = ra.main([])
    out = capsys.readouterr().out
    assert rc == 0
    assert "SUMMARY" in out
    assert "FAIL" not in out


def test_maybe_seal_error_drops_readable_error(monkeypatch):
    import core.config as cfgmod
    import core.crypto_seal as cs
    import core.llm as llmmod

    class R:
        ok = True
        value = b"abc"

    monkeypatch.setattr(
        cs,
        "seal_ecdh",
        lambda data, ec_public_pem=None, aad=None: R(),
    )
    monkeypatch.setattr(
        cfgmod,
        "crypto_seal_config",
        lambda: {
            "enabled": True,
            "ec_public_pem": "PEM",
            "rsa_public_pem": None,
            "aad": b"x",
        },
    )
    payload = {"error": {"boom": "secret"}}
    out = llmmod._maybe_seal_error(payload)
    assert "error" not in out
    assert "sealed_error_b64" in out
