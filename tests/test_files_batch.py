"""Файловые гарантии: без случайных перезаписей, честный батч, отмена."""

from __future__ import annotations

import shutil
import threading
from pathlib import Path

import pytest
from conftest import deterministic_bytes, write_bytes

from sfp_lite.decrypt_file import decrypt_path, decrypt_sfplite_file
from sfp_lite.encrypt_file import encrypt_file, encrypt_path
from sfp_lite.errors import (
    AlreadyEncryptedError,
    DestinationExistsError,
    OperationCancelledError,
    SfpLiteError,
)
from sfp_lite.files import sha256_file

FIXTURES = Path(__file__).parent / "fixtures" / "legacy"


def test_encrypt_refuses_existing_destination(tmp_path, public_key) -> None:
    source = write_bytes(tmp_path / "a.txt", b"data")
    destination = write_bytes(tmp_path / "a.txt.sfpl", b"keep me")
    with pytest.raises(DestinationExistsError):
        encrypt_file(source, destination, public_key)
    assert destination.read_bytes() == b"keep me"

    encrypt_file(source, destination, public_key, overwrite=True)
    assert destination.read_bytes() != b"keep me"


def test_decrypt_refuses_existing_destination(tmp_path, private_key, public_key) -> None:
    source = write_bytes(tmp_path / "a.txt", b"data-x")
    encrypted = tmp_path / "a.txt.sfpl"
    encrypt_file(source, encrypted, public_key)
    destination = write_bytes(tmp_path / "out" / "a.txt", b"old content")
    with pytest.raises(DestinationExistsError):
        decrypt_sfplite_file(encrypted, destination, private_key)
    assert destination.read_bytes() == b"old content"


def test_already_encrypted_input_rejected(tmp_path, public_key) -> None:
    source = write_bytes(tmp_path / "a.txt", b"data-y")
    encrypted = tmp_path / "a.txt.sfpl"
    encrypt_file(source, encrypted, public_key)

    with pytest.raises(AlreadyEncryptedError):
        encrypt_file(encrypted, tmp_path / "again.sfpl", public_key)

    legacy_copy = tmp_path / "old.txt.encrypted"
    shutil.copy(FIXTURES / "plain_gui.txt.encrypted", legacy_copy)
    with pytest.raises(AlreadyEncryptedError):
        encrypt_file(legacy_copy, tmp_path / "legacy_again.sfpl", public_key)


def test_partial_folder_failure_is_honest(tmp_path, public_key) -> None:
    source = tmp_path / "folder"
    write_bytes(source / "good.txt", b"good")
    # Уже зашифрованный файл внутри папки — честный одиночный провал батча.
    real_encrypted_source = write_bytes(tmp_path / "seed.txt", b"seed")
    seed_encrypted = tmp_path / "seed.txt.sfpl"
    encrypt_file(real_encrypted_source, seed_encrypted, public_key)
    shutil.copy(seed_encrypted, source / "already.sfpl")

    result = encrypt_path(source, tmp_path / "out_folder", public_key)
    assert not result.is_full_success
    assert len(result.succeeded) == 1
    assert len(result.failed) == 1
    assert result.failed[0].message
    assert (tmp_path / "out_folder" / "good.txt.sfpl").is_file()


def test_cancelled_encrypt_leaves_nothing(tmp_path, public_key) -> None:
    source = write_bytes(tmp_path / "cancel.txt", deterministic_bytes(10000, 31))
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(OperationCancelledError):
        encrypt_path(source, tmp_path / "out", public_key, cancel_event=cancel)
    assert list((tmp_path / "out").glob("*")) == [] if (tmp_path / "out").exists() else True
    assert not list(tmp_path.rglob(".cancel.txt.sfpl.part-*"))


def test_cancelled_decrypt_leaves_nothing(tmp_path, private_key, public_key) -> None:
    source = write_bytes(tmp_path / "cancel.txt", deterministic_bytes(10000, 32))
    encrypted = tmp_path / "cancel.txt.sfpl"
    encrypt_file(source, encrypted, public_key)

    cancel = threading.Event()
    cancel.set()
    with pytest.raises(OperationCancelledError):
        decrypt_path(encrypted, tmp_path / "out", private_key, cancel_event=cancel)
    assert not (tmp_path / "out" / "cancel.txt").exists()
    assert not list(tmp_path.rglob("*.part-*"))


def test_output_inside_source_rejected(tmp_path, public_key) -> None:
    folder = tmp_path / "folder"
    write_bytes(folder / "a.txt", b"x")
    with pytest.raises(SfpLiteError):
        encrypt_path(folder, folder / "inside", public_key)


def test_source_unchanged_after_encrypt_and_decrypt(tmp_path, private_key, public_key) -> None:
    source = write_bytes(tmp_path / "keep" / "doc.pdf", deterministic_bytes(9999, 33))
    before = sha256_file(source)
    encrypted_dir = tmp_path / "enc"
    encrypt_path(source, encrypted_dir, public_key)
    decrypted_dir = tmp_path / "dec"
    decrypt_path(encrypted_dir / "doc.pdf.sfpl", decrypted_dir, private_key)
    assert sha256_file(source) == before
    assert sha256_file(decrypted_dir / "doc.pdf") == before
