"""Транзакционность ключевых операций: искусственный отказ на публикации."""

from __future__ import annotations

import pytest

from sfp_lite import files as files_module
from sfp_lite.errors import SfpLiteError
from sfp_lite.keys_private import (
    change_private_key_password,
    generate_key_pair,
    load_private_key,
    restore_private_key,
)
from sfp_lite.keys_public import fingerprint_of

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another long passphrase 2026"


def _fail_second_publish(monkeypatch):
    """Пропустить публикацию закрытого ключа, уронить публикацию открытого."""
    original = files_module.publish_temp_file
    calls = {"count": 0}

    def flaky(temp_path, destination, *, overwrite=False):
        calls["count"] += 1
        if calls["count"] == 2:
            raise SfpLiteError("искусственный сбой второй публикации (тест)")
        return original(temp_path, destination, overwrite=overwrite)

    monkeypatch.setattr(files_module, "publish_temp_file", flaky)
    return calls


def test_generate_failure_leaves_no_half_pair(tmp_path, monkeypatch) -> None:
    private_path = tmp_path / "k.pem"
    public_path = tmp_path / "k_public.pem"
    _fail_second_publish(monkeypatch)
    with pytest.raises(SfpLiteError):
        generate_key_pair(PASSWORD, private_path, public_path)
    assert not private_path.exists(), "после сбоя второй записи закрытый ключ обязан откатиться"
    assert not public_path.exists()


def test_generate_overwrite_failure_preserves_old_working_pair(tmp_path, monkeypatch) -> None:
    private_path = tmp_path / "k.pem"
    public_path = tmp_path / "k_public.pem"
    old_fingerprint = generate_key_pair(PASSWORD, private_path, public_path)
    old_bytes = private_path.read_bytes()

    _fail_second_publish(monkeypatch)
    with pytest.raises(SfpLiteError):
        generate_key_pair(NEW_PASSWORD, private_path, public_path, overwrite=True)

    # Старый рабочий ключ не повреждён и открывается старым паролем.
    assert fingerprint_of(load_private_key(private_path, PASSWORD).public_key()) == old_fingerprint
    assert private_path.read_bytes() == old_bytes


def test_restore_failure_preserves_current_key(tmp_path, monkeypatch) -> None:
    from sfp_lite.keys_private import backup_private_key

    private_path = tmp_path / "k.pem"
    public_path = tmp_path / "k_public.pem"
    old_fingerprint = generate_key_pair(PASSWORD, private_path, public_path)
    backup_path = tmp_path / "backup.pem"
    backup_private_key(private_path, backup_path)

    _fail_second_publish(monkeypatch)
    with pytest.raises(SfpLiteError):
        restore_private_key(backup_path, PASSWORD, private_path, public_path, overwrite=True)

    assert fingerprint_of(load_private_key(private_path, PASSWORD).public_key()) == old_fingerprint


def test_change_password_failure_preserves_old_password(tmp_path, monkeypatch) -> None:
    private_path = tmp_path / "k.pem"
    public_path = tmp_path / "k_public.pem"
    fingerprint = generate_key_pair(PASSWORD, private_path, public_path)
    before = private_path.read_bytes()

    def boom(temp_path, destination, *, overwrite=False):
        raise SfpLiteError("искусственный сбой публикации (тест)")

    monkeypatch.setattr(files_module, "publish_temp_file", boom)
    with pytest.raises(SfpLiteError):
        change_private_key_password(private_path, PASSWORD, NEW_PASSWORD)

    assert private_path.read_bytes() == before
    assert fingerprint_of(load_private_key(private_path, PASSWORD).public_key()) == fingerprint
