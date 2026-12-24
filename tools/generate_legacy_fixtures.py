#!/usr/bin/env python3
"""Пересоздать эталонные legacy-фикстуры из исходного кода оригинального SFP.

Скрипт НЕ заменяет зафиксированные фикстуры при обычном запуске тестов.
Он нужен для проверяемости происхождения: берёт честный чекаут оригинала
(переменная окружения ``ORIGINAL_SFP_DIR``), ставит туда tkinter-заглушку
(криптоклассам оригинала окно не нужно, а модуль GUI импортируется целиком),
шифрует известные открытые тексты оригинальными encrypt_file и только
потом копирует результат в ``tests/fixtures/legacy/``.

Пример::

    ORIGINAL_SFP_DIR=/path/to/SFP python tools/generate_legacy_fixtures.py

Зависимости окружения: те же, что у оригинала (pycryptodome, cryptography).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sys
import types
from pathlib import Path

FIXTURE_PASSWORD = "legacy-fixture-password-1"
GUI_PLAIN = "Привет! Это тестовый файл legacy GUI формата SFP.\nВторая строка: 12345.\n"
TERMINAL_PLAIN = "Привет! Это тестовый файл terminal формата SFA_ENCRYPTED_FILE_V1.\nВторая строка: 67890.\n"


def _install_tkinter_stub() -> None:
    """Подменить tkinter пустыми классами, чтобы импорты оригинала не требовали окна/дисплея."""
    tk = types.ModuleType("tkinter")
    for sub in ("filedialog", "simpledialog", "messagebox", "ttk"):
        module = types.ModuleType(f"tkinter.{sub}")
        setattr(tk, sub, module)
        sys.modules[f"tkinter.{sub}"] = module

    class _Dummy:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __getattr__(self, _name: str) -> _Dummy:
            return _Dummy()

    tk.Tk = _Dummy  # type: ignore[attr-defined]
    tk.Label = _Dummy  # type: ignore[attr-defined]
    tk.Button = _Dummy  # type: ignore[attr-defined]
    tk.Frame = _Dummy  # type: ignore[attr-defined]
    tk.Canvas = _Dummy  # type: ignore[attr-defined]
    sys.modules["tkinter"] = tk


def _load_module(name: str, path: Path) -> types.ModuleType:
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover
        raise RuntimeError(f"Cannot load module from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    original_dir = os.environ.get("ORIGINAL_SFP_DIR")
    if not original_dir:
        print("Задайте ORIGINAL_SFP_DIR — путь к чекауту Glupozombie/SFP.", file=sys.stderr)
        return 2
    original = Path(original_dir)
    fixtures_dir = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "legacy"
    fixtures_dir.mkdir(parents=True, exist_ok=True)

    _install_tkinter_stub()
    sys.path.insert(0, str(original))
    work_dir = fixtures_dir.parent / "legacy_generation_tmp"
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True)
    os.chdir(work_dir)
    try:
        # --- GUI-формат: оригинальный encryptor.py / decryptor.py ---
        sys.path.insert(0, str(original))
        from decryptor import SecureFileDecryptor  # noqa: E402
        from encryptor import SecureFileEncryptor  # noqa: E402

        encryptor = SecureFileEncryptor()
        decryptor = SecureFileDecryptor()

        gui_plain = work_dir / "plain_gui.txt"
        gui_plain.write_text(GUI_PLAIN, encoding="utf-8")
        gui_encrypted = Path(encryptor.encrypt_file(str(gui_plain), FIXTURE_PASSWORD))

        empty_plain = work_dir / "empty.bin"
        empty_plain.write_bytes(b"")
        empty_encrypted = Path(encryptor.encrypt_file(str(empty_plain), FIXTURE_PASSWORD))

        # Самопроверка оригиналом: его же дешифратор обязан вернуть исходники.
        for encrypted, plain in ((gui_encrypted, gui_plain), (empty_plain and empty_encrypted, empty_plain)):
            restored = Path(decryptor.decrypt_file(str(encrypted), FIXTURE_PASSWORD))
            assert restored.read_bytes() == plain.read_bytes(), "original round-trip mismatch"

        # --- Terminal-формат: оригинальный terminal_version/*.py ---
        terminal_encrypt = _load_module("legacy_terminal_encrypt", original / "terminal_version" / "encrypt_file.py")
        terminal_decrypt = _load_module("legacy_terminal_decrypt", original / "terminal_version" / "decrypt_file.py")
        terminal_plain = work_dir / "plain_terminal.txt"
        terminal_plain.write_text(TERMINAL_PLAIN, encoding="utf-8")
        assert terminal_encrypt.encrypt_file(str(terminal_plain), FIXTURE_PASSWORD) is True
        terminal_encrypted = work_dir / "plain_terminal.txt.encrypted"
        assert terminal_decrypt.decrypt_file(str(terminal_encrypted), FIXTURE_PASSWORD) is True
        assert terminal_plain.read_bytes() == TERMINAL_PLAIN.encode("utf-8")

        for source, name in (
            (gui_plain, "plain_gui.txt"),
            (gui_encrypted, "plain_gui.txt.encrypted"),
            (empty_plain, "empty.bin"),
            (empty_encrypted, "empty.bin.encrypted"),
            (terminal_plain, "plain_terminal.txt"),
            (terminal_encrypted, "plain_terminal.txt.encrypted"),
        ):
            shutil.copy(source, fixtures_dir / name)
            print(f"{name}: sha256={hashlib.sha256((fixtures_dir / name).read_bytes()).hexdigest()}")
        print("Фикстуры пересозданы оригинальным кодом. Обновите README рядом, если хеши изменились.")
        return 0
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
