"""Формат v1: имена, nonce, определение типа файла по содержимому."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import write_bytes

from sfp_lite.encrypt_file import encrypt_file
from sfp_lite.errors import InvalidFormatError
from sfp_lite.format import (
    FileKind,
    chunk_nonce,
    sniff_file_kind,
    validate_original_name,
)

FIXTURES = Path(__file__).parent / "fixtures" / "legacy"


@pytest.mark.parametrize("name", ["report.pdf", "Отчёт 2026 — финал.pdf", "archive.tar.gz", "a"])
def test_valid_original_names(name) -> None:
    assert validate_original_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "../evil.txt",
        "..\\evil.txt",
        "folder/file.txt",
        "folder\\file.txt",
        "",
        "..",
        ".",
        "bad:name.txt",
        "trailing-space.txt ",
        "dot-end.",
        "ctrl\x01name.txt",
    ],
)
def test_invalid_original_names(name) -> None:
    with pytest.raises(InvalidFormatError):
        validate_original_name(name)


def test_chunk_nonce_unique_per_counter() -> None:
    prefix = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    nonces = {chunk_nonce(prefix, counter) for counter in range(1000)}
    assert len(nonces) == 1000
    assert all(len(nonce) == 12 for nonce in nonces)
    assert chunk_nonce(prefix, 0) != chunk_nonce(b"\x00" * 8, 0)


def test_sniff_by_content_not_extension(tmp_path, public_key) -> None:
    source = write_bytes(tmp_path / "secret.txt", b"top secret")
    encrypted = tmp_path / "renamed-anything.bin"  # расширение не .sfpl — не важно
    encrypt_file(source, encrypted, public_key)
    assert sniff_file_kind(encrypted) is FileKind.SFPLITE

    assert sniff_file_kind(FIXTURES / "plain_terminal.txt.encrypted") is FileKind.LEGACY_TERMINAL
    assert sniff_file_kind(FIXTURES / "plain_gui.txt") is FileKind.UNKNOWN
    assert sniff_file_kind(FIXTURES / "plain_gui.txt.encrypted") is FileKind.UNKNOWN
