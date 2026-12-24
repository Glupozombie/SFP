"""Управление ключевой парой: генерация, запасные копии, отпечатки, импорт."""

from __future__ import annotations

import pytest

from sfp_lite.errors import (
    DestinationExistsError,
    KeyFileError,
    PrivateKeyUnlockError,
    SfpLiteError,
)
from sfp_lite.keys_private import (
    backup_private_key,
    change_private_key_password,
    generate_key_pair,
    keypair_matches,
    load_private_key,
    restore_private_key,
    save_private_key,
)
from sfp_lite.keys_public import (
    fingerprint_of,
    import_public_key,
    load_public_key,
    save_public_key,
)

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "another long passphrase 2026"


def test_generate_and_unlock(tmp_path) -> None:
    private_path = tmp_path / "decryptor_private.pem"
    public_path = tmp_path / "decryptor_private_public.pem"
    fingerprint = generate_key_pair(PASSWORD, private_path, public_path)

    public_key = load_public_key(public_path)
    assert fingerprint_of(public_key) == fingerprint
    private_key = load_private_key(private_path, PASSWORD)
    assert fingerprint_of(private_key.public_key()) == fingerprint

    with pytest.raises(PrivateKeyUnlockError):
        load_private_key(private_path, "неверный пароль вообще")
    with pytest.raises(PrivateKeyUnlockError):
        load_private_key(private_path, "")


def test_generate_refuses_overwrite_and_short_password(tmp_path) -> None:
    private_path = tmp_path / "k.pem"
    public_path = tmp_path / "k_public.pem"
    generate_key_pair(PASSWORD, private_path, public_path)
    with pytest.raises(DestinationExistsError):
        generate_key_pair(PASSWORD, private_path, public_path)
    with pytest.raises(KeyFileError):
        generate_key_pair("short", tmp_path / "x.pem", tmp_path / "x_public.pem")


def test_encryptor_import_rejects_private_key(tmp_path) -> None:
    private_path = tmp_path / "decryptor_private.pem"
    public_path = tmp_path / "public.pem"
    generate_key_pair(PASSWORD, private_path, public_path)

    destination = tmp_path / "encryptor_public.pem"
    with pytest.raises(KeyFileError):
        import_public_key(private_path, destination)
    assert not destination.exists(), "Encryptor не должен был принять закрытый ключ"

    fingerprint = import_public_key(public_path, destination)
    assert fingerprint == fingerprint_of(load_public_key(public_path))
    with pytest.raises(DestinationExistsError):
        import_public_key(public_path, destination)


def test_backup_and_restore(tmp_path) -> None:
    private_path = tmp_path / "decryptor_private.pem"
    public_path = tmp_path / "decryptor_private_public.pem"
    fingerprint = generate_key_pair(PASSWORD, private_path, public_path)

    backup_path = tmp_path / "backup.pem"
    backup_private_key(private_path, backup_path)

    restored_private = tmp_path / "restored" / "k.pem"
    restored_public = tmp_path / "restored" / "k_public.pem"
    restored_fingerprint = restore_private_key(backup_path, PASSWORD, restored_private, restored_public)
    assert restored_fingerprint == fingerprint
    assert keypair_matches(load_private_key(restored_private, PASSWORD), load_public_key(restored_public))

    # Битый backup не должен ничего создавать и ничего затирать.
    bad_backup = tmp_path / "bad_backup.pem"
    bad_backup.write_bytes(b"this is not a key")
    new_private = tmp_path / "newbad" / "k.pem"
    new_public = tmp_path / "newbad" / "k_public.pem"
    with pytest.raises(SfpLiteError):
        restore_private_key(bad_backup, PASSWORD, new_private, new_public)
    assert not new_private.exists()

    before = private_path.read_bytes()
    with pytest.raises(SfpLiteError):
        restore_private_key(bad_backup, PASSWORD, private_path, public_path, overwrite=True)
    assert private_path.read_bytes() == before, "битый backup затер текущий ключ!"


def test_change_password(tmp_path) -> None:
    private_path = tmp_path / "k.pem"
    public_path = tmp_path / "k_public.pem"
    fingerprint = generate_key_pair(PASSWORD, private_path, public_path)

    with pytest.raises(PrivateKeyUnlockError):
        change_private_key_password(private_path, "старый-неверный-пароль", NEW_PASSWORD)

    assert change_private_key_password(private_path, PASSWORD, NEW_PASSWORD) == fingerprint
    with pytest.raises(PrivateKeyUnlockError):
        load_private_key(private_path, PASSWORD)
    assert fingerprint_of(load_private_key(private_path, NEW_PASSWORD).public_key()) == fingerprint


def test_keypair_matches_and_save_public(tmp_path, private_key, public_key, other_public_key) -> None:
    assert keypair_matches(private_key, public_key)
    assert not keypair_matches(private_key, other_public_key)
    assert not keypair_matches(private_key, object())

    path = tmp_path / "pub.pem"
    save_public_key(public_key, path)
    with pytest.raises(DestinationExistsError):
        save_public_key(public_key, path)
    save_public_key(public_key, path, overwrite=True)
    assert fingerprint_of(load_public_key(path)) == fingerprint_of(public_key)


def test_save_and_load_private_directly(tmp_path, private_key) -> None:
    path = tmp_path / "direct.pem"
    save_private_key(private_key, PASSWORD, path)
    assert fingerprint_of(load_private_key(path, PASSWORD).public_key()) == fingerprint_of(private_key.public_key())


def test_private_key_file_is_v2_scrypt_and_owner_only(tmp_path) -> None:
    """Новый формат файла ключа: v2-рамка, не PEM-OpenSSL, права 0600 на POSIX."""
    import os
    import stat

    private_path = tmp_path / "decryptor_private.pem"
    public_path = tmp_path / "decryptor_private_public.pem"
    generate_key_pair(PASSWORD, private_path, public_path)

    data = private_path.read_bytes()
    assert data.startswith(b"-----BEGIN SFP LITE ENCRYPTED PRIVATE KEY-----")
    assert b"BEGIN ENCRYPTED PRIVATE KEY" not in data, "старый OpenSSL-формат больше не пишет save"
    # Открытый текст ключа в файле не должен встречаться даже в base64 — проверяем разблокировку
    assert fingerprint_of(load_private_key(private_path, PASSWORD).public_key())
    if os.name == "posix":
        mode = stat.S_IMODE(private_path.stat().st_mode)
        assert mode & 0o077 == 0, f"файл закрытого ключа доступен не только владельцу: {oct(mode)}"


def test_old_pkcs8_key_still_loads_and_upgrades_on_change(tmp_path) -> None:
    """Совместимость: файл старого формата (BestAvailableEncryption) читается, после смены пароля — v2."""
    from cryptography.hazmat.primitives import serialization

    from sfp_lite.keys_private import MIN_PASSWORD_LENGTH  # noqa: F401  (документируем порог)

    legacy_path = tmp_path / "legacy.pem"
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    legacy_key = X25519PrivateKey.generate()
    legacy_pem = legacy_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(PASSWORD.encode("utf-8")),
    )
    legacy_path.write_bytes(legacy_pem)

    loaded = load_private_key(legacy_path, PASSWORD)
    assert fingerprint_of(loaded.public_key()) == fingerprint_of(legacy_key.public_key())

    change_private_key_password(legacy_path, PASSWORD, NEW_PASSWORD)
    assert legacy_path.read_bytes().startswith(b"-----BEGIN SFP LITE ENCRYPTED PRIVATE KEY-----")
    assert fingerprint_of(load_private_key(legacy_path, NEW_PASSWORD).public_key()) == fingerprint_of(
        legacy_key.public_key()
    )


def test_low_order_public_key_rejected(tmp_path) -> None:
    """Нулевой открытый ключ (точка малого порядка) нельзя импортировать/сохранить."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    zero_key = X25519PublicKey.from_public_bytes(b"\x00" * 32)
    path = tmp_path / "zero.pem"
    path.write_bytes(
        zero_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    with pytest.raises(KeyFileError):
        load_public_key(path)
    with pytest.raises(KeyFileError):
        save_public_key(zero_key, tmp_path / "zero2.pem")
