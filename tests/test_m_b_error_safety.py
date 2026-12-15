"""M-B: Error safety across all sinks, debug-mode redaction, schema, and lint guard."""

from __future__ import annotations

import base64
import io
import json
import logging
import os
import pathlib
import re
import tempfile
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _planted() -> str:
    return "sk-" + "MB_SINK_" + "9876543210"


def _forbidden_forms(sec: str) -> list[str]:
    b64 = base64.b64encode(sec.encode("utf-8")).decode("ascii")
    url = urllib.parse.quote(sec, safe="")
    # Include plain, base64, url-encoded, and >=8 char suffixes/prefixes
    forms = [sec, b64, url]
    if len(sec) >= 12:
        forms.append(sec[:12])
        forms.append(sec[-12:])
    return forms


def test_model_call_error_schema_and_redaction():
    import core.llm as llm

    sec = _planted()
    captured = []
    llm.set_model_event_callback(captured.append)
    try:
        with mock.patch.object(
            llm.requests,
            "post",
            side_effect=RuntimeError(f"upstream failed {sec} " + "x" * 600),
        ):
            with pytest.raises(RuntimeError):
                llm._ask_ollama(
                    [{"role": "user", "content": "hi"}], "http://127.0.0.1:1", "m1"
                )
    finally:
        llm.set_model_event_callback(None)

    assert len(captured) == 1
    payload = captured[0]["payload"]
    err_obj = payload.get("error")
    assert isinstance(err_obj, dict), (
        f"Expected structured error dict, got {type(err_obj)}: {err_obj!r}"
    )
    for key in (
        "error_type",
        "message_redacted",
        "provider",
        "retryable",
        "correlation_id",
    ):
        assert key in err_obj, f"Missing {key} in error schema"
    assert len(err_obj["message_redacted"]) <= 500
    for f in _forbidden_forms(sec):
        assert f not in json.dumps(captured[0])


def test_debug_mode_still_redacts_in_recovery(monkeypatch):
    from core.recovery import Recovery

    sec = _planted()
    monkeypatch.setenv("JARVIS_DEBUG_ERRORS", "1")
    dec = Recovery().recover(RuntimeError(f"debug boom {sec}"))
    dumped = json.dumps(dec.metadata)
    assert sec not in dumped
    assert sec[-12:] not in dumped


def test_sink_sweep_10_plus_origins(tmp_path, monkeypatch):
    import core.llm as llm
    from core.agent import Agent
    from core.artifacts import ArtifactStore
    from core.errors import classify
    from core.memory import MemoryStore
    from core.recovery import Recovery
    from core.state_store import StateStore
    from core.trace import build_trace
    from core.vault import SecretBroker
    from tools.system import run_cmd

    sec = _planted()
    b64_sec = base64.b64encode(sec.encode("utf-8")).decode("ascii")
    url_sec = urllib.parse.quote(sec, safe="")
    combo = f"plain={sec} b64={b64_sec} url={url_sec}"

    sinks: list[str] = []
    events_captured: list[dict] = []
    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    root_logger = logging.getLogger()
    root_logger.addHandler(handler)

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    monkeypatch.setenv("JARVIS_DEBUG_ERRORS", "1")

    try:
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            # 1. core.llm._ask_ollama
            llm.set_model_event_callback(events_captured.append)
            with mock.patch.object(
                llm.requests, "post", side_effect=RuntimeError(combo)
            ):
                try:
                    llm._ask_ollama(
                        [{"role": "user", "content": "hi"}], "http://127.0.0.1:1", "m"
                    )
                except Exception as e:
                    pass

            # 2. core.llm._ask_omniroute
            with mock.patch.object(
                llm.requests, "post", side_effect=RuntimeError(combo)
            ):
                try:
                    llm._ask_omniroute([{"role": "user", "content": "hi"}], "m")
                except Exception:
                    pass

            # 3. core.llm.ask_messages (both fail)
            with (
                mock.patch.object(
                    llm, "_ask_omniroute", side_effect=RuntimeError(combo)
                ),
                mock.patch.object(llm, "_ask_ollama", side_effect=RuntimeError(combo)),
            ):
                try:
                    llm.ask_messages([{"role": "user", "content": "hi"}])
                except Exception as e:
                    sinks.append(str(e))
            llm.set_model_event_callback(None)

            # 4. tools.system.run_cmd exception path
            with mock.patch("tools.system.subprocess.run", side_effect=OSError(combo)):
                sinks.append(json.dumps(run_cmd({"cmd": ["echo", "hi"]})))

            # 5. core.recovery.Recovery
            dec = Recovery().recover(RuntimeError(combo))
            sinks.append(json.dumps(dec.metadata))

            # 6. core.errors.classify & core.llm._error_summary
            info = classify(RuntimeError(combo))
            sinks.append(json.dumps(info.to_dict()))
            sinks.append(llm._error_summary(RuntimeError(combo)))

            # 7. core.agent / Orchestrator + StateStore + Trace
            db_path = str(tmp_path / "sink_state.sqlite")
            store = StateStore(db_path)
            agent = Agent()
            agent.orchestrator.state_store = store
            agent.register_tool(
                "boom_tool",
                "Boom",
                lambda args: (_ for _ in ()).throw(RuntimeError(combo)),
                risk="low",
            )
            state = agent.run("boom_tool")
            sinks.append(json.dumps(store.get_events(state.job_id)))
            sinks.append(json.dumps(agent.get_trace(state.job_id)))

            # 8. core.memory.MemoryStore
            mem = MemoryStore(str(tmp_path / "mem.sqlite"))
            mid = mem.add(f"note {combo}", namespace="test", source="unit")
            sinks.append(json.dumps(mem.search("note", namespace="test")))

            # 9. core.artifacts.ArtifactStore
            art = ArtifactStore(str(tmp_path / "art"))
            aid = art.put(b"safe bytes", kind="note", producer={"detail": combo})
            sinks.append(json.dumps(art.info(aid)))

            # 10. core.vault.SecretBroker
            broker = SecretBroker({"k1": sec})
            sinks.append(repr(broker))
            sinks.append(broker.scrub(combo))
    finally:
        root_logger.removeHandler(handler)
        llm.set_model_event_callback(None)

    sinks.append(json.dumps(events_captured))
    sinks.append(log_stream.getvalue())
    sinks.append(stdout_buf.getvalue())
    sinks.append(stderr_buf.getvalue())

    all_sinks = "\n".join(sinks)
    for forbidden in _forbidden_forms(sec):
        assert forbidden not in all_sinks, f"Leaked form {forbidden!r} into sinks!"


def test_lint_guard_no_raw_exception_stringification():
    banned = re.compile(
        r"(?:\bstr\((?:e|exc|err|error)\)|\brepr\((?:e|exc|err|error)\)|traceback\.format_exc\(|logging\.exception\()"
    )
    allowed_files = {"core/redact.py"}
    violations = []
    for folder in ("core", "tools", "voice", "capabilities"):
        for p in sorted((ROOT / folder).rglob("*.py")):
            rel = p.relative_to(ROOT).as_posix()
            if rel in allowed_files:
                continue
            for lineno, line in enumerate(
                p.read_text(encoding="utf-8", errors="replace").splitlines(), 1
            ):
                stripped = line.strip()
                if (
                    stripped.startswith("#")
                    or stripped.startswith('"""')
                    or stripped.startswith("``")
                    or "no raw str(exc)" in stripped
                ):
                    continue
                if banned.search(line):
                    violations.append(f"{rel}:{lineno}: {stripped}")
    assert not violations, "Banned raw exception stringification found:\n" + "\n".join(
        violations
    )
