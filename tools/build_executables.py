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

import contextlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _emit_github_errors(output: str) -> None:
    """Продублировать хвост лога PyInstaller как ::error:: аннотации GitHub.

    Аннотации видны через API check-run, даже когда сырые логи job-а
    неудобно доставать; каждая строка — отдельное сообщение об ошибке.
    """
    tail = output.strip().splitlines()[-25:]
    for line in tail:
        escaped = line.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")[:400]
        print(f"::error title=Сборка PyInstaller::{escaped}")


def build_one(entry: str, name: str, dist_dir: Path) -> None:
    print(f"Собираю {name} из {entry} …")
    result = subprocess.run(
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
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.stdout:
        print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    if result.returncode != 0:
        _emit_github_errors(result.stdout + "\n" + result.stderr)
        raise subprocess.CalledProcessError(result.returncode, result.args)


def main() -> int:
    # Консоль Windows по умолчанию cp1252: русские print-ы без UTF-8 падают
    # с UnicodeEncodeError ещё до запуска PyInstaller (поймано на Windows CI).
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    dist_dir = ROOT / "dist"
    try:
        build_one("run_encryptor.py", "sfp-lite-encryptor", dist_dir)
        build_one("run_decryptor.py", "sfp-lite-decryptor", dist_dir)
    except subprocess.CalledProcessError as exc:
        # Частая причина на «голой» системной сборке Python: нет shared
        # libpython (Debian без libpython3.11). Подсказываем, а не падаем трейсом.
        print(
            f"ОШИБКА: PyInstaller завершился с кодом {exc.returncode}. Частые причины: не установлен "
            'PyInstaller (pip install -e ".[build]") или у локальной сборки Python нет shared '
            "библиотеки libpython — используйте официальную сборку Python или виртуальное окружение от неё.",
            file=sys.stderr,
        )
        return 1
    print(f"Готово. Отдельные приложения лежат в {dist_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
