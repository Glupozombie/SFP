"""Совместимость чтения старых форматов на эталонных файлах оригинала.

Файлы в fixtures/legacy созданы ИСХОДНЫМ кодом Glupozombie/SFP
(GUI-шифрователь и terminal_version), а не SFP Lite.
Подробности и SHA-256 — в fixtures/legacy/README.md.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from conftest import LEGACY_FIXTURE_PASSWORD

from sfp_lite.decrypt_file import decrypt_file_auto, decrypt_path
from sfp_lite.errors import AuthenticationFailedError, LegacyPasswordRequiredError, SfpLiteError
from sfp_lite.files import sha256_file

FIXTURES = Path(__file__).parent / "fixtures" / "legacy"

# SHA-256 открытых (восстановленных) текстов фикстур, посчитаны при создании.
GUI_PLAIN_SHA256 = "1eea61ee5ca03bf93d56e29a2ab81e37d5a3629ed62bb9b127c59bf44dd3860a"
TERMINAL_PLAIN_SHA256 = "586adb766f2a8a9fd2e0d49fc6c0f7c0b4b471879f5f08f14f41a126919d61c0"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_fixture_plaintexts_themselves_match_expected_hashes() -> None:
    assert sha256_file(FIXTURES / "plain_gui.txt") == GUI_PLAIN_SHA256
    assert sha256_file(FIXTURES / "plain_terminal.txt") == TERMINAL_PLAIN_SHA256
    assert sha256_file(FIXTURES / "empty.bin") == EMPTY_SHA256


def test_legacy_gui_format(tmp_path) -> None:
    destination = tmp_path / "restored.txt"
    decrypt_file_auto(
        FIXTURES / "plain_gui.txt.encrypted",
        destination,
        None,
        legacy_password=LEGACY_FIXTURE_PASSWORD,
    )
    assert sha256_file(destination) == GUI_PLAIN_SHA256


def test_legacy_gui_empty_file(tmp_path) -> None:
    destination = tmp_path / "empty.bin"
    decrypt_file_auto(
        FIXTURES / "empty.bin.encrypted",
        destination,
        None,
        legacy_password=LEGACY_FIXTURE_PASSWORD,
    )
    assert destination.read_bytes() == b""
    assert sha256_file(destination) == EMPTY_SHA256


def test_legacy_terminal_format(tmp_path) -> None:
    destination = tmp_path / "restored_terminal.txt"
    decrypt_file_auto(
        FIXTURES / "plain_terminal.txt.encrypted",
        destination,
        None,
        legacy_password=LEGACY_FIXTURE_PASSWORD,
    )
    assert sha256_file(destination) == TERMINAL_PLAIN_SHA256


@pytest.mark.parametrize(
    "fixture_name",
    ["plain_gui.txt.encrypted", "plain_terminal.txt.encrypted", "empty.bin.encrypted"],
)
def test_legacy_wrong_password(tmp_path, fixture_name) -> None:
    destination = tmp_path / "should_not_exist"
    with pytest.raises(AuthenticationFailedError):
        decrypt_file_auto(
            FIXTURES / fixture_name,
            destination,
            None,
            legacy_password="точно-неверный-пароль",
        )
    assert not destination.exists()
    assert [p for p in tmp_path.iterdir() if ".part-" in p.name] == []


def test_legacy_password_required(tmp_path) -> None:
    destination = tmp_path / "out.txt"
    with pytest.raises(LegacyPasswordRequiredError):
        decrypt_file_auto(FIXTURES / "plain_gui.txt.encrypted", destination, None)
    assert not destination.exists()


def test_plain_text_is_not_accepted_as_legacy(tmp_path) -> None:
    destination = tmp_path / "out.txt"
    with pytest.raises(SfpLiteError):
        decrypt_file_auto(
            FIXTURES / "plain_gui.txt",
            destination,
            None,
            legacy_password=LEGACY_FIXTURE_PASSWORD,
        )
    assert not destination.exists()


def test_legacy_folder(tmp_path) -> None:
    source = tmp_path / "legacy_folder"
    source.mkdir()
    for name in ("plain_gui.txt.encrypted", "plain_terminal.txt.encrypted", "empty.bin.encrypted"):
        shutil.copy(FIXTURES / name, source / name)
    output_dir = tmp_path / "restored_folder"

    result = decrypt_path(source, output_dir, None, legacy_password=LEGACY_FIXTURE_PASSWORD)
    assert result.is_full_success, [o.message for o in result.failed]
    assert sha256_file(output_dir / "plain_gui.txt") == GUI_PLAIN_SHA256
    assert sha256_file(output_dir / "plain_terminal.txt") == TERMINAL_PLAIN_SHA256
    assert (output_dir / "empty.bin").read_bytes() == b""
