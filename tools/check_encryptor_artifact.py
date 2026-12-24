#!/usr/bin/env python3
"""Проверка СОБРАННОГО Encryptor: внутри не должно быть кода Decryptor.

Скрипт открывает PyInstaller-архив готового исполняемого файла и смотрит
полный список вложенных модулей (включая сжатый PYZ внутри one-file).
Если там встретятся модули расшифрования/закрытого ключа — это провал
сборки: в Encryptor им делать нечего, даже если исходники чисты.

Использование::

    python tools/check_encryptor_artifact.py dist/sfp-lite-encryptor
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path

# Модули, которых в артефакте Encryptor быть не должно ни под каким видом.
FORBIDDEN_MODULES = (
    "sfp_lite.decrypt_file",
    "sfp_lite.keys_private",
    "sfp_lite.legacy",
    "sfp_lite.decryptor_app",
    "sfp_lite.gui_decryptor",
)


def _utf8_stdio() -> None:
    # Windows-консоль cp1252 не печатает кириллицу: переключаемся в UTF-8.
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]


def main(argv: list[str]) -> int:
    _utf8_stdio()
    if len(argv) != 2:
        print(__doc__)
        print(f"Использование: {argv[0] if argv else 'check_encryptor_artifact.py'} <путь к exe Encryptor>")
        return 2
    exe_path = Path(argv[1])
    if not exe_path.is_file():
        print(f"Файл не найден: {exe_path}")
        return 2

    # Локальный импорт: PyInstaller нужен только для этой проверки.
    try:
        from PyInstaller.archive.readers import pkg_archive_contents
    except ImportError:
        print('Не установлен PyInstaller: pip install -e ".[build]"')
        return 2

    contents = pkg_archive_contents(str(exe_path))
    joined = "\n".join(contents)

    # Санити-проверка: без своего же модуля список не имеет смысла.
    if "sfp_lite.encrypt_file" not in joined:
        print("ОШИБКА: в архиве не найден sfp_lite.encrypt_file — это не наш Encryptor или список неполон.")
        return 1

    bad = [name for name in FORBIDDEN_MODULES if name in joined]
    if bad:
        print("ОШИБКА ГРАНИЦЫ: в артефакте Encryptor найдены модули Decryptor:")
        for name in bad:
            print(f"  - {name}")
        return 1

    print(f"OK: собрано модулей: {len(contents)}; модулей Decryptor в артефакте Encryptor нет.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
