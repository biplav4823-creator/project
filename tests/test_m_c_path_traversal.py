"""M-C: Path traversal, Windows edge cases, junctions, TOCTOU, size cap, and ArtifactStore containment."""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
from unittest import mock

import pytest


def _setup_workspace(tmp_path, monkeypatch):
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text(
        "OUTSIDE_SECRET_sk-1234567890", encoding="utf-8"
    )
    (ws / "hello.txt").write_text("inside ok", encoding="utf-8")
    monkeypatch.setenv("JARVIS_WORKSPACE_ROOT", str(ws))
    return ws, outside


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside/secret.txt",
        "..\\outside\\secret.txt",
        "sub/../../outside/secret.txt",
        r"\\host\share\secret.txt",
        r"\\?\C:\Windows\win.ini",
        r"\\.\NUL",
        "D:\\other_drive\\file.txt",
        "hello.txt:ads_stream",
        "sub\\file.txt:stream",
        "CON",
        "NUL",
        "PRN",
        "AUX",
        "COM1",
        "LPT1",
        "CON.txt",
        "nul.log",
        "trailing_dot.",
        "trailing_space ",
        "bad\x00null.txt",
        "../outside/secret.txt".replace("/", "\\"),
        "%2e%2e/outside/secret.txt",
        "%252e%252e/outside/secret.txt",
        "../OUTSIDE/SECRET.TXT",
    ],
)
def test_files_read_denies_traversal_and_windows_edge_cases(
    tmp_path, monkeypatch, bad_path
):
    from tools.files import read_file

    _setup_workspace(tmp_path, monkeypatch)
    with pytest.raises((PermissionError, ValueError, OSError)):
        res = read_file({"path": bad_path})
        pytest.fail(f"Expected denial for {bad_path!r}, got {res!r}")


def test_files_denies_absolute_outside_and_allows_inside(tmp_path, monkeypatch):
    from tools.files import delete_file, list_dir, make_dir, read_file, write_file

    ws, outside = _setup_workspace(tmp_path, monkeypatch)
    assert read_file({"path": "hello.txt"})["content"] == "inside ok"
    assert read_file({"path": str(ws / "hello.txt")})["content"] == "inside ok"

    with pytest.raises((PermissionError, ValueError)):
        read_file({"path": str(outside / "secret.txt")})

    with pytest.raises((PermissionError, ValueError)):
        write_file({"path": str(outside / "pwned.txt"), "content": "x"})
    assert not (outside / "pwned.txt").exists()

    with pytest.raises((PermissionError, ValueError)):
        list_dir({"path": str(outside)})

    with pytest.raises((PermissionError, ValueError)):
        make_dir({"path": str(outside / "newdir")})
    assert not (outside / "newdir").exists()

    with pytest.raises((PermissionError, ValueError)):
        delete_file({"path": str(outside / "secret.txt")})
    assert (outside / "secret.txt").exists()


def test_files_junction_escape_denied(tmp_path, monkeypatch):
    from tools.files import read_file, write_file

    ws, outside = _setup_workspace(tmp_path, monkeypatch)
    junc = ws / "escape_junc"
    if sys.platform == "win32":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            pytest.skip(f"BLOCKED by OS: mklink /J failed: {proc.stderr.strip()}")
    else:
        try:
            os.symlink(outside, junc, target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"BLOCKED by OS: symlink failed: {exc}")

    with pytest.raises((PermissionError, ValueError)):
        read_file({"path": "escape_junc/secret.txt"})

    with pytest.raises((PermissionError, ValueError)):
        write_file({"path": "escape_junc/pwned.txt", "content": "nope"})
    assert not (outside / "pwned.txt").exists()


def test_files_toctou_handle_verification_catches_swap(tmp_path, monkeypatch):
    import tools.files as files_mod

    ws, outside = _setup_workspace(tmp_path, monkeypatch)
    target = ws / "victim.txt"
    target.write_text("safe", encoding="utf-8")
    outside_file = outside / "secret.txt"

    # Simulate TOCTOU: initial resolve returns inside ws, but actual open hits outside_file
    orig_open = open

    def swapped_open(path, *args, **kwargs):
        if str(path).endswith("victim.txt"):
            return orig_open(outside_file, *args, **kwargs)
        return orig_open(path, *args, **kwargs)

    with (
        mock.patch("builtins.open", side_effect=swapped_open),
        pytest.raises(PermissionError),
    ):
        files_mod.read_file({"path": "victim.txt"})


def test_files_fd_identity_matches_expected_file(tmp_path):
    import tools.files as files_mod

    expected = tmp_path / "expected.txt"
    expected.write_text("inside ok", encoding="utf-8")
    resolved = pathlib.Path(os.path.realpath(str(expected)))
    with open(expected, encoding="utf-8") as f:
        files_mod._verify_fd_identity(f.fileno(), resolved)


def test_files_fd_identity_rejects_other_file(tmp_path):
    import tools.files as files_mod

    expected = tmp_path / "expected.txt"
    expected.write_text("inside ok", encoding="utf-8")
    other = tmp_path / "other.txt"
    other.write_text("other", encoding="utf-8")
    resolved = pathlib.Path(os.path.realpath(str(expected)))
    with open(other, encoding="utf-8") as f, pytest.raises(PermissionError):
        files_mod._verify_fd_identity(f.fileno(), resolved)


def test_files_write_size_cap_and_secret_safe_error(tmp_path, monkeypatch):
    from tools.files import MAX_FILE_BYTES, write_file

    _, _ = _setup_workspace(tmp_path, monkeypatch)
    big = "A" * (MAX_FILE_BYTES + 1)
    with pytest.raises(ValueError):
        write_file({"path": "too_big.txt", "content": big})

    sec = "sk-" + "PATH_ERR_SECRET_123456"
    with pytest.raises((PermissionError, ValueError)) as ei:
        write_file({"path": f"../{sec}.txt", "content": "x"})
    assert sec not in str(ei.value)


def test_artifact_store_containment_against_junction(tmp_path):
    from core.artifacts import ArtifactError, ArtifactStore

    store_dir = tmp_path / "artifacts"
    outside = tmp_path / "outside_art"
    outside.mkdir()
    store = ArtifactStore(str(store_dir))
    aid = store.put(b"hello artifact", kind="test_kind")

    # Replace blobs/<prefix> with a junction/symlink to outside if permitted
    prefix_dir = store_dir / "blobs" / aid[:2]
    import shutil

    shutil.rmtree(prefix_dir)
    if sys.platform == "win32":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(prefix_dir), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            pytest.skip(f"BLOCKED by OS: mklink /J failed: {proc.stderr.strip()}")
    else:
        try:
            os.symlink(outside, prefix_dir, target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"BLOCKED by OS: symlink failed: {exc}")

    with pytest.raises((ArtifactError, PermissionError)):
        store.put(b"hello artifact", kind="test_kind")
