#!/usr/bin/env python3
"""Сборка отдельных исполняемых приложений Encryptor и Decryptor через PyInstaller.

Примеры::

    pip install pyinstaller
    python tools/build_executables.py

Скрипт собирает ДВА отдельных файла из двух отдельных точек входа
(``run_encryptor.py`` и ``run_decryptor.py``). Граница приложений при этом
не нарушается: Encryptor собирается только из своих модулей и не тянет
модули Decryptor (это дополнительно проверяет тест границы на исходниках).

PyInstaller не входит в зависимости проекта: он нужен только тому, кто
сам собирает бинарники на своей ОС.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def build_one(entry: str, name: str, dist_dir: Path) -> None:
    print(f"Собираю {name} из {entry} …")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--onefile",
            "--clean",
            "--noconfirm",
            "--name",
            name,
            "--paths",
            str(ROOT),
            "--distpath",
            str(dist_dir),
            "--workpath",
            str(ROOT / "build" / "pyinstaller"),
            "--specpath",
            str(ROOT / "build"),
            entry,
        ],
        cwd=str(ROOT),
        check=True,
    )


def main() -> int:
    dist_dir = ROOT / "dist"
    build_one("run_encryptor.py", "sfp-lite-encryptor", dist_dir)
    build_one("run_decryptor.py", "sfp-lite-decryptor", dist_dir)
    print(f"Готово. Отдельные приложения лежат в {dist_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
