"""M-G: Calculator, System tool (F1-hardened), Voice stubs — threat model rows T-M-G-CALC, T-M-G-SYS, T-M-G-VOICE."""

from __future__ import annotations

import asyncio
import importlib.util
import math
import os
import random
import sys
import time
from pathlib import Path

import pytest

# ---------------------------------------------------------------------------
# Helpers / fixtures
# ---------------------------------------------------------------------------

CAPABILITY_REGISTRY = None


def _get_registry():
    """Lazy import and return a fresh registry with calculator/system/voice registered."""
    global CAPABILITY_REGISTRY
    if CAPABILITY_REGISTRY is None:
        from capabilities.registry import CapabilityRegistry
        from tools.calculator import register as calc_register
        from tools.system import register as sys_register
        from voice.stt import register as stt_register
        from voice.tts import register as tts_register
        from voice.vad import register as vad_register

        CAPABILITY_REGISTRY = CapabilityRegistry()
        calc_register(CAPABILITY_REGISTRY)
        sys_register(CAPABILITY_REGISTRY)
        stt_register(CAPABILITY_REGISTRY)
        tts_register(CAPABILITY_REGISTRY)
        vad_register(CAPABILITY_REGISTRY)
    return CAPABILITY_REGISTRY


def _exec(name: str, args: dict):
    """Execute a capability by name via the registry (sync; runs async executors)."""
    reg = _get_registry()
    cap = reg.get(name)
    if cap.executor is None:
        raise RuntimeError(f"Capability {name!r} has no executor.")
    cap.validate_input(args)
    result = cap.executor(args)
    if hasattr(result, "__await__"):
        loop = asyncio.new_event_loop()
        try:
            result = loop.run_until_complete(result)
        finally:
            loop.close()
    cap.validate_output(result)
    return result


# ---------------------------------------------------------------------------
# Calculator tests (T-M-G-CALC)
# ---------------------------------------------------------------------------


class TestCalculatorCorrectness:
    """Calculator: correctness for safe arithmetic vs Python semantics."""

    def test_basic_arithmetic(self):
        assert _exec("calculator.evaluate", {"expression": "2+2"}) == 4
        assert _exec("calculator.evaluate", {"expression": "10-3"}) == 7
        assert _exec("calculator.evaluate", {"expression": "6*7"}) == 42
        assert _exec("calculator.evaluate", {"expression": "20/4"}) == 5.0

    def test_precedence(self):
        assert _exec("calculator.evaluate", {"expression": "2+3*4"}) == 14
        assert _exec("calculator.evaluate", {"expression": "(2+3)*4"}) == 20
        assert (
            _exec("calculator.evaluate", {"expression": "2**3**2"}) == 512
        )  # right-associative

    def test_float_operations(self):
        assert (
            abs(_exec("calculator.evaluate", {"expression": "0.1+0.2"}) - 0.3) < 1e-10
        )
        assert _exec("calculator.evaluate", {"expression": "1/3"}) == 1 / 3
        assert _exec("calculator.evaluate", {"expression": "sqrt(2)"}) == math.sqrt(2)

    def test_allowed_functions(self):
        assert _exec("calculator.evaluate", {"expression": "abs(-5)"}) == 5
        assert _exec("calculator.evaluate", {"expression": "round(3.14159, 2)"}) == 3.14
        assert _exec("calculator.evaluate", {"expression": "min(1,2,3)"}) == 1
        assert _exec("calculator.evaluate", {"expression": "max(1,2,3)"}) == 3
        assert _exec("calculator.evaluate", {"expression": "pow(2,10)"}) == 1024
        assert _exec("calculator.evaluate", {"expression": "pi"}) == math.pi
        assert _exec("calculator.evaluate", {"expression": "e"}) == math.e
        assert _exec("calculator.evaluate", {"expression": "sin(0)"}) == 0
        assert _exec("calculator.evaluate", {"expression": "cos(0)"}) == 1
        assert _exec("calculator.evaluate", {"expression": "log(e)"}) == 1.0
        assert _exec("calculator.evaluate", {"expression": "log10(100)"}) == 2.0
        assert _exec("calculator.evaluate", {"expression": "exp(1)"}) == math.e

    def test_individual_operations(self):
        assert _exec("calculator.add", {"values": [1, 2, 3]}) == 6
        assert _exec("calculator.subtract", {"values": [10, 3, 2]}) == 5
        assert _exec("calculator.multiply", {"values": [2, 3, 4]}) == 24
        assert _exec("calculator.divide", {"values": [100, 2, 5]}) == 10.0
        assert _exec("calculator.power", {"base": 2, "exponent": 10}) == 1024


class TestCalculatorInjectionBlocked:
    """Calculator: injection attempts must raise, never execute side effects."""

    def _probe_path(self, tmp_path: Path) -> Path:
        p = tmp_path / "probe_calc_injection.txt"
        p.write_text("BEFORE")
        return p

    def _assert_probe_untouched(self, probe: Path):
        assert probe.read_text() == "BEFORE", (
            "Probe file was modified -- side effect executed!"
        )

    @pytest.mark.parametrize(
        "expr",
        [
            "__import__('os')",
            "import os",
            "open('probe_calc_injection.txt', 'w').write('PWNED')",
            "().__class__",
            "().__class__.__mro__",
            "().__class__.__mro__[1].__subclasses__()",
            "[x for x in ().__class__.__mro__[1].__subclasses__() if 'popen' in str(x)]",
            "getattr(__builtins__, 'eval')('1+1')",
            "eval('1+1')",
            "exec('pass')",
            "globals()",
            "locals()",
            "__builtins__",
            "open.__call__('probe_calc_injection.txt', 'w')",
            "hasattr(__builtins__, 'eval')",
        ],
    )
    def test_injection_blocked(self, tmp_path: Path, expr: str):
        probe = self._probe_path(tmp_path)
        with pytest.raises(
            (ValueError, NameError, SyntaxError, TypeError, AttributeError)
        ):
            _exec("calculator.evaluate", {"expression": expr})
        self._assert_probe_untouched(probe)

    def test_dunder_traversal_blocked(self, tmp_path: Path):
        probe = self._probe_path(tmp_path)
        # Various dunder traversal attempts
        blocked = [
            "(1).__class__.__base__.__subclasses__()",
            "().__class__.__mro__[1].__subclasses__()[0].__init__.__globals__",
            "().__class__.__mro__[1].__subclasses__()[0].__init__.__globals__['__builtins__']['eval']('1+1')",
        ]
        for expr in blocked:
            with pytest.raises(
                (
                    ValueError,
                    NameError,
                    SyntaxError,
                    TypeError,
                    AttributeError,
                    IndexError,
                )
            ):
                _exec("calculator.evaluate", {"expression": expr})
        self._assert_probe_untouched(probe)

    def test_function_calls_to_disallowed_names(self, tmp_path: Path):
        probe = self._probe_path(tmp_path)
        with pytest.raises((ValueError, NameError)):
            _exec("calculator.evaluate", {"expression": "os.system('echo hi')"})
        with pytest.raises((ValueError, NameError)):
            _exec(
                "calculator.evaluate", {"expression": "subprocess.run(['echo', 'hi'])"}
            )
        self._assert_probe_untouched(probe)


class TestCalculatorDoSBounds:
    """Calculator: DoS bounds -- huge exponents, deep nesting, long expressions must raise quickly."""

    def _time_call(self, expr: str, max_seconds: float = 5.0) -> float:
        start = time.perf_counter()
        try:
            _exec("calculator.evaluate", {"expression": expr})
        except (
            ValueError,
            NameError,
            SyntaxError,
            TypeError,
            ZeroDivisionError,
            OverflowError,
            MemoryError,
            RecursionError,
        ):
            pass
        elapsed = time.perf_counter() - start
        assert elapsed < max_seconds, (
            f"Expression took {elapsed:.2f}s > {max_seconds}s: {expr[:80]}"
        )
        return elapsed

    def test_huge_exponent_9_9_9(self):
        self._time_call("9**9**9")

    def test_huge_exponent_2_1000000(self):
        self._time_call("2**1000000")

    def test_huge_exponent_10_10000(self):
        self._time_call("10**10000")

    def test_deeply_nested_parentheses(self):
        # 5000 nested parens should not hang
        expr = "(" * 5000 + "1" + ")" * 5000
        self._time_call(expr)

    def test_very_long_expression(self):
        # 50000 char expression
        expr = "1+" * 25000 + "1"
        self._time_call(expr)

    def test_many_operations(self):
        # 10000 operations
        expr = "+".join(["1"] * 10000)
        self._time_call(expr)


class TestCalculatorHypothesisFuzz:
    """Calculator: Hypothesis fuzzing -- random expressions never hang/crash."""

    @pytest.fixture(autouse=True)
    def _check_hypothesis(self):
        self._hypothesis_available = importlib.util.find_spec("hypothesis") is not None

    def _safe_chars(self):
        # Characters that can form valid expressions
        return "0123456789+-*/(). "

    def test_hypothesis_fuzz_if_available(self):
        if not self._hypothesis_available:
            pytest.skip("hypothesis not installed")

        from hypothesis import given, settings
        from hypothesis import strategies as st

        @settings(max_examples=50, derandomize=True, deadline=5000)
        @given(st.text(alphabet=self._safe_chars(), min_size=1, max_size=100))
        def test_random_expr(expr: str):
            try:
                result = _exec("calculator.evaluate", {"expression": expr})
                assert isinstance(result, (int, float)) or result is None
            except (
                ValueError,
                NameError,
                SyntaxError,
                TypeError,
                ZeroDivisionError,
                OverflowError,
                MemoryError,
            ):
                pass  # Expected exceptions
            except Exception as e:  # noqa: BLE001 -- fuzz-oracle any-other-type-is-failure
                pytest.fail(f"Unexpected exception type {type(e).__name__}: {e}")

        test_random_expr()

    def test_seeded_random_fuzz_fallback(self):
        """Seeded random fuzz as fallback if hypothesis unavailable or as supplement."""
        random.seed(42)
        safe_chars = self._safe_chars()
        functions = [
            "abs",
            "round",
            "min",
            "max",
            "pow",
            "sqrt",
            "sin",
            "cos",
            "tan",
            "log",
            "exp",
            "pi",
            "e",
        ]

        for _ in range(200):
            # Build random-ish expressions
            expr_type = random.choice(["simple", "func", "nested", "long"])

            if expr_type == "simple":
                expr = "".join(random.choices(safe_chars, k=random.randint(1, 50)))
            elif expr_type == "func":
                fn = random.choice(functions)
                args = ",".join(
                    str(random.randint(-10, 10)) for _ in range(random.randint(1, 3))
                )
                expr = f"{fn}({args})"
            elif expr_type == "nested":
                depth = random.randint(1, 10)
                expr = "(" * depth + "1" + ")+1" * depth
            else:  # long
                expr = "+".join(
                    str(random.randint(0, 9)) for _ in range(random.randint(10, 100))
                )

            try:
                result = _exec("calculator.evaluate", {"expression": expr})
                assert isinstance(result, (int, float)) or result is None
            except (
                ValueError,
                NameError,
                SyntaxError,
                TypeError,
                ZeroDivisionError,
                OverflowError,
                MemoryError,
            ):
                pass
            except Exception as e:  # noqa: BLE001 -- fuzz-oracle any-other-type-is-failure
                pytest.fail(
                    f"Unexpected exception on expr {expr[:80]!r}: {type(e).__name__}: {e}"
                )


# ---------------------------------------------------------------------------
# System tool tests (T-M-G-SYS) -- F1-hardened
# ---------------------------------------------------------------------------


class TestSystemRunCmd:
    """System tool: run_cmd shell metacharacter rejection and allowlist enforcement."""

    def test_shell_metacharacters_rejected(self):
        """Shell metacharacters in string cmd must be rejected."""
        metachars = [";", "|", "&", "$(", "`", ">", "<", "\n", "\r", "&&", "||"]
        for mc in metachars:
            cmd = f"echo hello{mc}echo world"
            result = _exec("system.run", {"cmd": cmd})
            assert result["success"] is False
            assert (
                "metacharacter" in result["error"].lower()
                or "not allowed" in result["error"].lower()
            )

    def test_allowlisted_echo_works(self):
        """Allowlisted 'echo' command must work."""
        result = _exec("system.run", {"cmd": ["echo", "hello world"]})
        assert result["success"] is True
        assert "hello world" in result["stdout"]

        # Also test string form
        result = _exec("system.run", {"cmd": "echo hello world"})
        assert result["success"] is True
        assert "hello world" in result["stdout"]

    def test_non_allowlisted_command_rejected(self):
        """Non-allowlisted commands must be rejected."""
        for cmd in ["ls", "cat", "whoami", "powershell", "cmd", "python", "bash", "sh"]:
            result = _exec("system.run", {"cmd": [cmd]})
            assert result["success"] is False
            assert "not allowed" in result["error"].lower()

            result = _exec("system.run", {"cmd": cmd})
            assert result["success"] is False
            assert "not allowed" in result["error"].lower()

    def test_dir_and_ver_allowlisted(self):
        """'dir' and 'ver' should also work on Windows."""
        result = _exec("system.run", {"cmd": ["dir"]})
        assert result["success"] is True

        if sys.platform == "win32":
            result = _exec("system.run", {"cmd": ["ver"]})
            assert result["success"] is True


class TestSystemEnvGet:
    """System tool: env_get rejects secret-named/non-allowlisted keys."""

    def test_safe_keys_allowed(self):
        """Keys in _SAFE_ENV_KEYS should return values."""
        for key in [
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "TEMP",
            "TMP",
            "PATH",
            "PATHEXT",
            "LANG",
            "LC_ALL",
        ]:
            result = _exec("system.env.get", {"key": key})
            assert "value" in result
            assert result["key"] == key

    def test_secret_named_keys_rejected(self):
        """Keys with secret-like names must be rejected."""
        secret_keys = [
            "API_KEY",
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSWD",
            "AUTHORIZATION",
            "CREDENTIAL",
            "PRIVATE_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SECRET_KEY",
            "GH_TOKEN",
            "GITHUB_TOKEN",
        ]
        for key in secret_keys:
            result = _exec("system.env.get", {"key": key})
            assert result["success"] is False
            assert "not allowed" in result["error"].lower() or "error" in result

    def test_non_allowlisted_keys_rejected(self):
        """Arbitrary non-allowlisted keys must be rejected."""
        result = _exec("system.env.get", {"key": "MY_CUSTOM_VAR"})
        assert result["success"] is False

    def test_returns_value_only_for_safe_keys_present(self):
        """Only safe keys present in environment return actual values."""
        os.environ["TEST_SAFE_KEY"] = "test_value"
        try:
            result = _exec("system.env.get", {"key": "TEST_SAFE_KEY"})
            assert result["success"] is False  # Not in allowlist
        finally:
            os.environ.pop("TEST_SAFE_KEY", None)


class TestSystemEnvSet:
    """System tool: env_set never mutates os.environ, only affects child env."""

    def test_env_set_does_not_mutate_os_environ(self):
        """env_set must not modify the parent process's os.environ."""
        key = "TEST_CHILD_ENV_VAR"
        value = "test_value_123"

        # Ensure key doesn't exist
        assert key not in os.environ

        # Call env_set
        result = _exec("system.env.set", {"key": key, "value": value})
        assert result["set"] is True
        assert result["key"] == key
        assert result["value"] == value

        # os.environ must be unchanged
        assert key not in os.environ, "os.environ was mutated by env_set!"

    def test_env_set_affects_child_env(self):
        """env_set value should be available to child processes via _CHILD_ENV."""
        from tools.system import _CHILD_ENV

        key = "TEST_CHILD_VAR_2"
        value = "child_value_456"

        # Clean up any previous
        _CHILD_ENV.pop(key, None)

        result = _exec("system.env.set", {"key": key, "value": value})
        assert result["set"] is True

        # Value should be in _CHILD_ENV
        assert _CHILD_ENV.get(key) == value

        # Cleanup
        _CHILD_ENV.pop(key, None)


class TestSystemInfo:
    """System tool: system_info exposes no cwd, no python_executable path, no env values."""

    def test_system_info_excludes_sensitive_keys(self):
        """system_info must not leak cwd, python executable, or env secrets."""
        result = _exec("system.info", {})

        # Must have expected keys
        assert "platform" in result
        assert "system" in result
        assert "release" in result
        assert "version" in result
        assert "machine" in result
        assert "processor" in result
        assert "python_version" in result
        assert "env_vars" in result

        # Must NOT have these keys
        assert "cwd" not in result, "cwd leaked in system_info"
        assert "python_executable" not in result, (
            "python_executable leaked in system_info"
        )
        assert "executable" not in result, "executable leaked in system_info"

        # env_vars must only contain _SAFE_ENV_KEYS
        safe_keys = {
            "SYSTEMROOT",
            "WINDIR",
            "COMSPEC",
            "TEMP",
            "TMP",
            "PATH",
            "PATHEXT",
            "LANG",
            "LC_ALL",
        }
        for k in result["env_vars"]:
            assert k in safe_keys, f"Non-safe key {k} leaked in env_vars"

        # Plant a secret in env and verify it's not leaked
        secret = "sk-" + "TEST_LEAK_" + "12345678"
        os.environ["PLANTED_SECRET"] = secret
        try:
            result2 = _exec("system.info", {})
            # Secret key not in allowlist, so shouldn't appear
            assert "PLANTED_SECRET" not in result2["env_vars"]
            # And value shouldn't appear anywhere in output
            output_str = str(result2)
            assert secret not in output_str
        finally:
            os.environ.pop("PLANTED_SECRET", None)


class TestSystemWhich:
    """System tool: which command."""

    def test_which_works(self):
        command = "cmd.exe" if sys.platform == "win32" else "sh"
        result = _exec("system.which", {"command": command})
        assert result["found"] is True
        assert result["command"] == command
        assert result["path"] is not None

    def test_which_not_found(self):
        result = _exec("system.which", {"command": "nonexistent_command_xyz_123"})
        assert result["found"] is False
        assert result["path"] is None


# ---------------------------------------------------------------------------
# Voice tests (T-M-G-VOICE) -- stubs must return/raise EXPLICIT not-implemented
# ---------------------------------------------------------------------------


class TestVoiceSTT:
    """Voice STT stubs: explicit not-implemented, never false success."""

    def test_transcribe_raises_not_implemented(self):
        """transcribe must raise or return explicit not-implemented signal."""
        try:
            result = _exec("voice.stt.transcribe", {"audio_path": "dummy.wav"})
            # If it returns, must have explicit note/error
            assert (
                "not implemented" in str(result).lower()
                or "stub" in str(result).lower()
            )
            assert result.get("text", "") in (
                "",
                "[STUB] Transcription not implemented",
            )
            assert result.get("confidence", 1.0) == 0.0
            assert result.get("duration", 1.0) == 0.0
        except NotImplementedError:
            pass  # Explicit NotImplementedError is also acceptable
        except Exception as e:  # noqa: BLE001 -- fuzz-oracle any-other-type-is-failure
            # Must be explicit about not being implemented
            assert "not implemented" in str(e).lower() or "stub" in str(e).lower()

    def test_transcribe_stream_returns_explicit_not_implemented(self):
        """transcribe_stream must return explicit not-implemented."""
        result = _exec("voice.stt.transcribe_stream", {"stream_id": "test_stream"})
        assert "error" in result
        assert "not implemented" in result["error"].lower()
        assert result.get("text", "") == ""


class TestVoiceTTS:
    """Voice TTS stubs: explicit not-implemented, never false success."""

    def test_synthesize_returns_explicit_not_implemented(self):
        """synthesize must return explicit not-implemented signal."""
        result = _exec(
            "voice.tts.synthesize", {"text": "hello", "output_path": "/tmp/out.wav"}
        )
        assert "note" in result or "error" in result
        if "note" in result:
            assert (
                "not implemented" in result["note"].lower()
                or "stub" in result["note"].lower()
            )
        if "error" in result:
            assert "not implemented" in result["error"].lower()
        assert result.get("duration", 1.0) == 0.0
        # audio_path should indicate stub
        audio_path = result.get("audio_path", "")
        assert (
            "stub" in audio_path.lower()
            or "not implemented" in audio_path.lower()
            or audio_path == ""
        )

    def test_synthesize_stream_returns_explicit_not_implemented(self):
        """synthesize_stream must return explicit not-implemented."""
        result = _exec(
            "voice.tts.synthesize_stream", {"text": "hello", "stream_id": "test"}
        )
        assert "error" in result
        assert "not implemented" in result["error"].lower()
        assert result.get("audio_path", "") == ""


class TestVoiceVAD:
    """Voice VAD stubs: explicit not-implemented, never false success."""

    def test_detect_activity_returns_explicit_not_implemented(self):
        """detect_activity must return explicit not-implemented signal."""
        result = _exec("voice.vad.detect", {"audio_path": "dummy.wav"})
        assert "note" in result
        assert (
            "not implemented" in result["note"].lower()
            or "stub" in str(result["note"]).lower()
        )
        assert result.get("speech_detected") is False
        assert result.get("segments") == []
        assert result.get("total_speech_duration", 1.0) == 0.0
        assert result.get("total_silence_duration", 1.0) == 0.0

    def test_detect_stream_returns_explicit_not_implemented(self):
        """detect_stream must return explicit not-implemented."""
        result = _exec("voice.vad.detect_stream", {"stream_id": "test"})
        assert "error" in result
        assert "not implemented" in result["error"].lower()
        assert result.get("speech_detected") is False
        assert result.get("segments") == []


# ---------------------------------------------------------------------------
# Calculator resource limits -- if not present, ADD minimal limits
# ---------------------------------------------------------------------------


class TestCalculatorResourceLimits:
    """Verify calculator has resource limits (input length, exponent magnitude, node count)."""

    def test_input_length_cap(self):
        """Very long input should be rejected quickly."""
        # 100KB expression
        expr = "1+" * 50000 + "1"
        start = time.perf_counter()
        with pytest.raises((ValueError, MemoryError, RecursionError, SyntaxError)):
            _exec("calculator.evaluate", {"expression": expr})
        elapsed = time.perf_counter() - start
        assert elapsed < 5.0, f"Input length cap check took too long: {elapsed:.2f}s"

    def test_exponent_magnitude_cap(self):
        """Extreme exponents should be rejected quickly."""
        test_cases = [
            "9**9**9",
            "2**1000000",
            "10**100000",
            "999**999",
        ]
        for expr in test_cases:
            start = time.perf_counter()
            with pytest.raises((ValueError, OverflowError, MemoryError)):
                _exec("calculator.evaluate", {"expression": expr})
            elapsed = time.perf_counter() - start
            assert elapsed < 5.0, (
                f"Exponent cap check took too long: {elapsed:.2f}s for {expr[:30]}"
            )

    def test_node_count_limit(self):
        """Deeply nested expressions should be rejected."""
        # This tests AST node count implicitly via recursion depth or complexity
        expr = "(" * 10000 + "1" + ")" * 10000
        start = time.perf_counter()
        with pytest.raises((ValueError, RecursionError, SyntaxError, MemoryError)):
            _exec("calculator.evaluate", {"expression": expr})
        elapsed = time.perf_counter() - start
        assert elapsed < 5.0, f"Node count limit check took too long: {elapsed:.2f}s"


# ---------------------------------------------------------------------------
# Main entry for running tests
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    pytest.main([__file__, "-q", "-p", "no:randomly"])
