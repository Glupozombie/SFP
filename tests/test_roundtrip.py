"""Round-trip проверки: зашифровал → расшифровал → SHA-256 совпал байт в байт."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import deterministic_bytes, write_bytes

from sfp_lite.decrypt_file import decrypt_path
from sfp_lite.encrypt_file import encrypt_path
from sfp_lite.files import sha256_file
from sfp_lite.format import CHUNK_SIZE


def _roundtrip_one(tmp_path: Path, name: str, data: bytes, private_key, public_key) -> None:
    source = write_bytes(tmp_path / "src" / name, data)
    source_hash = sha256_file(source)
    encrypted_dir = tmp_path / "encrypted"
    decrypted_dir = tmp_path / "decrypted"

    enc_result = encrypt_path(source, encrypted_dir, public_key)
    assert enc_result.is_full_success, enc_result.outcomes
    encrypted = encrypted_dir / (name + ".sfpl")
    assert encrypted.is_file()
    assert sha256_file(source) == source_hash, "исходник не должен измениться"

    dec_result = decrypt_path(encrypted, decrypted_dir, private_key)
    assert dec_result.is_full_success, dec_result.outcomes
    restored = decrypted_dir / name
    assert restored.is_file()
    assert sha256_file(restored) == source_hash


@pytest.mark.parametrize(
    ("name", "data"),
    [
        ("note.txt", "Привет, мир! Русский текст и перенос строки.\n".encode()),
        ("photo.png", b"\x89PNG\r\n\x1a\n" + deterministic_bytes(4096, 1)),
        ("document.pdf", b"%PDF-1.7\n" + deterministic_bytes(8192, 2)),
        ("archive.zip", b"PK\x03\x04" + deterministic_bytes(8192, 3)),
        ("empty.bin", b""),
        ("no_extension", deterministic_bytes(1234, 4)),
        ("archive.tar.gz", deterministic_bytes(3000, 5)),
        ("exact-one-chunk.bin", deterministic_bytes(CHUNK_SIZE, 6)),
        ("one-chunk-plus-one.bin", deterministic_bytes(CHUNK_SIZE + 1, 7)),
        ("big-two-megabytes.bin", deterministic_bytes(2 * 1024 * 1024 + 17, 8)),
    ],
    ids=[
        "text-ru",
        "png",
        "pdf",
        "zip",
        "empty",
        "no-extension",
        "double-extension",
        "exact-chunk",
        "chunk-plus-one",
        "big-file",
    ],
)
def test_roundtrip_single_files(tmp_path, name, data, private_key, public_key) -> None:
    _roundtrip_one(tmp_path, name, data, private_key, public_key)


def test_unicode_name(tmp_path, private_key, public_key) -> None:
    _roundtrip_one(
        tmp_path,
        "Отчёт по продажам — финал (копия).pdf",
        deterministic_bytes(5000, 9),
        private_key,
        public_key,
    )


def test_folder_recursive_and_empty_dirs(tmp_path, private_key, public_key) -> None:
    source = tmp_path / "src_folder"
    write_bytes(source / "a.txt", b"root file")
    write_bytes(source / "sub" / "b.bin", deterministic_bytes(7000, 10))
    write_bytes(source / "sub" / "deep" / "c.pdf", b"%PDF-" + deterministic_bytes(100, 11))
    write_bytes(source / "sub" / "empty_inside.bin", b"")
    (source / "empty_dir").mkdir(parents=True)
    (source / "sub" / "another_empty").mkdir(parents=True)

    def tree_hashes(root: Path) -> dict[str, str]:
        return {p.relative_to(root).as_posix(): sha256_file(p) for p in sorted(root.rglob("*")) if p.is_file()}

    before = tree_hashes(source)
    encrypted_dir = tmp_path / "enc_folder"
    decrypted_dir = tmp_path / "dec_folder"

    enc_result = encrypt_path(source, encrypted_dir, public_key)
    assert enc_result.is_full_success, [o for o in enc_result.outcomes if not o.ok]
    assert (encrypted_dir / "empty_dir").is_dir(), "пустая папка потерялась при шифровании"
    assert (encrypted_dir / "sub" / "another_empty").is_dir()

    dec_result = decrypt_path(encrypted_dir, decrypted_dir, private_key)
    assert dec_result.is_full_success, [o for o in dec_result.outcomes if not o.ok]
    assert (decrypted_dir / "empty_dir").is_dir(), "пустая папка потерялась при расшифровании"
    assert tree_hashes(decrypted_dir) == before
    assert tree_hashes(source) == before, "исходная папка изменилась"


def test_empty_folder(tmp_path, private_key, public_key) -> None:
    source = tmp_path / "empty_folder"
    source.mkdir()

    enc_result = encrypt_path(source, tmp_path / "enc", public_key)
    # В пустой папке файлов нет: пакет пуст, но сама папка-результат создана.
    assert enc_result.total == 0
    assert (tmp_path / "enc").is_dir()

    dec_result = decrypt_path(tmp_path / "enc", tmp_path / "dec", private_key)
    assert dec_result.total == 0
    assert (tmp_path / "dec").is_dir()


def test_encrypt_multiple_files_via_encrypt_paths(tmp_path, private_key, public_key) -> None:
    """Несколько выбранных файлов: encrypt_paths шифрует каждый в общий каталог."""
    from sfp_lite.decrypt_file import decrypt_file_auto
    from sfp_lite.encrypt_file import encrypt_paths

    sources = []
    for name, content in [("один.txt", b"one"), ("два.bin", bytes(range(256)) * 10)]:
        p = tmp_path / "src" / name
        p.parent.mkdir(exist_ok=True)
        p.write_bytes(content)
        sources.append(p)

    out_dir = tmp_path / "vault"
    result = encrypt_paths(sources, out_dir, public_key)
    assert result.is_full_success

    for src in sources:
        restored = tmp_path / "restored" / src.name
        restored.parent.mkdir(exist_ok=True)
        decrypt_file_auto(out_dir / (src.name + ".sfpl"), restored, private_key)
        assert restored.read_bytes() == src.read_bytes()
