"""Криптографические негативные проверки: подделки не должны проходить."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import deterministic_bytes, write_bytes

from sfp_lite.decrypt_file import (
    decrypt_file_auto,
    decrypt_sfplite_file,
)
from sfp_lite.encrypt_file import encrypt_file
from sfp_lite.errors import (
    AuthenticationFailedError,
    InvalidFormatError,
    KeyFileError,
    SfpLiteError,
    UnsupportedVersionError,
)
from sfp_lite.format import MAGIC, ContainerHeader
from sfp_lite.keys_private import load_private_key
from sfp_lite.keys_public import load_public_key


def _encrypted(tmp_path: Path, public_key, data: bytes = b"secret-data" * 100, name: str = "report.txt") -> Path:
    source = write_bytes(tmp_path / "src" / name, data)
    destination = tmp_path / "enc" / (name + ".sfpl")
    encrypt_file(source, destination, public_key)
    return destination


def assert_no_output_and_no_temp(output_dir: Path, destination: Path) -> None:
    assert not destination.exists(), "при ошибке аутентификации результат публиковать нельзя"
    leftovers = [p for p in output_dir.rglob("*") if ".part-" in p.name] if output_dir.exists() else []
    assert leftovers == [], f"остался временный файл: {leftovers}"


def test_wrong_private_key(tmp_path, private_key, public_key, other_private_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(AuthenticationFailedError):
        decrypt_sfplite_file(encrypted, destination, other_private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_decrypt_without_private_key(tmp_path, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    with pytest.raises(KeyFileError):
        decrypt_file_auto(encrypted, tmp_path / "out" / "report.txt", None)


def test_tampered_ciphertext_last_byte(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    raw = bytearray(encrypted.read_bytes())
    raw[-1] ^= 0xFF  # тег последнего чанка / шифротекст
    tampered = write_bytes(tmp_path / "tampered.sfpl", bytes(raw))
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(AuthenticationFailedError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_tampered_header_name(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key, name="report.txt")
    raw = bytearray(encrypted.read_bytes())
    # Имя внутри заголовка начинается после MAGIC+ver+suite+fingerprint+
    # ephemeral+wrap_nonce+wrapped_dek+prefix+name_len = 150.
    raw[150] ^= 0x01
    tampered = write_bytes(tmp_path / "tampered_name.sfpl", bytes(raw))
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(AuthenticationFailedError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_tampered_fingerprint(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    raw = bytearray(encrypted.read_bytes())
    raw[len(MAGIC) + 4] ^= 0xFF  # первый байт отпечатка
    tampered = write_bytes(tmp_path / "tampered_fp.sfpl", bytes(raw))
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(AuthenticationFailedError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_truncated_tail(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    raw = encrypted.read_bytes()
    tampered = write_bytes(tmp_path / "trunc.sfpl", raw[:-10])
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(SfpLiteError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_truncated_header(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    raw = encrypted.read_bytes()
    tampered = write_bytes(tmp_path / "trunc_header.sfpl", raw[:20])
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(InvalidFormatError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_trailing_garbage(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    tampered = write_bytes(tmp_path / "trailing.sfpl", encrypted.read_bytes() + b"X")
    destination = tmp_path / "out" / "report.txt"
    with pytest.raises(InvalidFormatError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_unsupported_version(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    raw = bytearray(encrypted.read_bytes())
    raw[len(MAGIC) : len(MAGIC) + 2] = (99).to_bytes(2, "big")
    tampered = write_bytes(tmp_path / "v99.sfpl", bytes(raw))
    with pytest.raises(UnsupportedVersionError):
        decrypt_sfplite_file(tampered, tmp_path / "out" / "report.txt", private_key)


def test_unsupported_suite(tmp_path, private_key, public_key) -> None:
    encrypted = _encrypted(tmp_path, public_key)
    raw = bytearray(encrypted.read_bytes())
    raw[len(MAGIC) + 2 : len(MAGIC) + 4] = (99).to_bytes(2, "big")
    tampered = write_bytes(tmp_path / "suite99.sfpl", bytes(raw))
    with pytest.raises(UnsupportedVersionError):
        decrypt_sfplite_file(tampered, tmp_path / "out" / "report.txt", private_key)


def test_swapped_chunks_rejected(tmp_path, private_key, public_key) -> None:
    data = deterministic_bytes(200_000, 21)
    encrypted = _encrypted(tmp_path, public_key, data=data, name="big.bin")
    raw = bytearray(encrypted.read_bytes())
    with encrypted.open("rb") as stream:
        ContainerHeader.parse(stream)
        header_len = stream.tell()
    record = 9 + 64 * 1024 + 16  # заголовок чанка + шифротекст + тег
    first = bytes(raw[header_len : header_len + record])
    second = bytes(raw[header_len + record : header_len + 2 * record])
    raw[header_len : header_len + record] = second
    raw[header_len + record : header_len + 2 * record] = first
    tampered = write_bytes(tmp_path / "swapped.sfpl", bytes(raw))
    destination = tmp_path / "out" / "big.bin"
    with pytest.raises(SfpLiteError):
        decrypt_sfplite_file(tampered, destination, private_key)
    assert_no_output_and_no_temp(tmp_path / "out", destination)


def test_missing_key_files(tmp_path) -> None:
    with pytest.raises(KeyFileError):
        load_public_key(tmp_path / "no_public.pem")
    with pytest.raises(KeyFileError):
        load_private_key(tmp_path / "no_private.pem", "какой-нибудь пароль")


def test_plain_file_is_not_sfplite(tmp_path, private_key) -> None:
    plain = write_bytes(tmp_path / "plain.txt", b"hello")
    with pytest.raises(InvalidFormatError):
        decrypt_sfplite_file(plain, tmp_path / "out" / "plain.txt", private_key)
