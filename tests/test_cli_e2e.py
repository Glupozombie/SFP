"""End-to-end сценарий через CLI обоих приложений (как новый пользователь)."""

from __future__ import annotations

import os
import subprocess
import sys

from conftest import deterministic_bytes, write_bytes

from sfp_lite.decryptor_app import main as decryptor_main
from sfp_lite.encryptor_app import main as encryptor_main
from sfp_lite.files import sha256_file

PASSWORD = "cli-e2e correct passphrase 2026"


def test_cli_full_scenario(tmp_path, monkeypatch) -> None:
    data_dir = tmp_path / "appdata"
    monkeypatch.setenv("SFP_LITE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SFP_LITE_PASSWORD", PASSWORD)

    transfer = tmp_path / "transfer"
    transfer.mkdir()
    public_export = transfer / "public.pem"

    assert decryptor_main(["init"]) == 0
    assert decryptor_main(["export-public", str(public_export), "--force"]) == 0
    assert encryptor_main(["import-public", str(public_export), "--force"]) == 0

    fp_decryptor = subprocess.run(
        [sys.executable, "-m", "sfp_lite.decryptor_app", "fingerprint"],
        capture_output=True,
        text=True,
        env={**os.environ, "SFP_LITE_DATA_DIR": str(data_dir)},
    )
    fp_encryptor = subprocess.run(
        [sys.executable, "-m", "sfp_lite.encryptor_app", "fingerprint"],
        capture_output=True,
        text=True,
        env={**os.environ, "SFP_LITE_DATA_DIR": str(data_dir)},
    )
    assert fp_decryptor.returncode == 0, fp_decryptor.stderr
    assert fp_encryptor.returncode == 0, fp_encryptor.stderr
    assert fp_decryptor.stdout.strip() == fp_encryptor.stdout.strip() != ""

    source = tmp_path / "documents"
    write_bytes(source / "note.txt", "важный документ".encode())
    write_bytes(source / "sub" / "photo.png", b"\x89PNG" + deterministic_bytes(4096, 41))
    (source / "empty_sub").mkdir(parents=True)

    encrypted_dir = tmp_path / "encrypted_here"
    assert encryptor_main(["encrypt", str(source), "-o", str(encrypted_dir)]) == 0
    assert (encrypted_dir / "empty_sub").is_dir()

    restored_dir = tmp_path / "restored_here"
    assert decryptor_main(["decrypt", str(encrypted_dir), "-o", str(restored_dir)]) == 0

    for relative in ("note.txt", "sub/photo.png"):
        assert sha256_file(restored_dir / relative) == sha256_file(source / relative)

    # Неверный пароль хранилища: код != 0 и восстановленного файла нет.
    monkeypatch.setenv("SFP_LITE_PASSWORD", "wrong password entirely")
    bad_out = tmp_path / "bad_out"
    code = decryptor_main(["decrypt", str(encrypted_dir / "note.txt.sfpl"), "-o", str(bad_out)])
    assert code == 1
    assert not (bad_out / "note.txt").exists()
    assert not list(bad_out.rglob("*.part-*")) if bad_out.exists() else True


def test_encrypt_without_imported_key_fails(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SFP_LITE_DATA_DIR", str(tmp_path / "empty_appdata"))
    source = write_bytes(tmp_path / "x.txt", b"x")
    code = encryptor_main(["encrypt", str(source), "-o", str(tmp_path / "out")])
    assert code == 1
    assert not (tmp_path / "out" / "x.txt.sfpl").exists()


def test_decrypt_without_keypair_fails(tmp_path, monkeypatch) -> None:
    data_dir = tmp_path / "appdata2"
    monkeypatch.setenv("SFP_LITE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("SFP_LITE_PASSWORD", PASSWORD)
    public_export = tmp_path / "pub.pem"
    assert decryptor_main(["init"]) == 0
    assert decryptor_main(["export-public", str(public_export), "--force"]) == 0
    assert encryptor_main(["import-public", str(public_export), "--force"]) == 0

    source = write_bytes(tmp_path / "y.txt", b"y-data")
    encrypted_dir = tmp_path / "enc_y"
    assert encryptor_main(["encrypt", str(source), "-o", str(encrypted_dir)]) == 0

    # Теперь «другой компьютер»: каталог данных пуст, закрытого ключа нет.
    monkeypatch.setenv("SFP_LITE_DATA_DIR", str(tmp_path / "no_keys_here"))
    code = decryptor_main(["decrypt", str(encrypted_dir / "y.txt.sfpl"), "-o", str(tmp_path / "out_y")])
    assert code == 1
    assert not (tmp_path / "out_y" / "y.txt").exists()
