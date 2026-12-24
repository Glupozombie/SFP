#!/usr/bin/env python3
"""Smoke-проверка собранных приложений: запуск, --help, отсутствие decrypt у Encryptor.

Запуск::

    python tools/smoke_built_apps.py dist

Проверяет, что ОБА отдельных исполняемых файла запускаются и печатают
справку, а у Encryptor нет команды расшифрования (неизвестная команда
честно отклоняется argparse с кодом 2).
"""

from __future__ import annotations

import contextlib
import subprocess
import sys
from pathlib import Path


def _exe(dist_dir: Path, stem: str) -> Path:
    name = stem + (".exe" if sys.platform.startswith("win") else "")
    return dist_dir / name


def _run(exe: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(exe), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False
    )


def _utf8_stdio() -> None:
    # Windows-консоль cp1252 не печатает кириллицу: переключаемся в UTF-8.
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]


def main(argv: list[str]) -> int:
    _utf8_stdio()
    dist_dir = Path(argv[1]) if len(argv) > 1 else Path("dist")
    encryptor = _exe(dist_dir, "sfp-lite-encryptor")
    decryptor = _exe(dist_dir, "sfp-lite-decryptor")
    for exe in (encryptor, decryptor):
        if not exe.is_file():
            print(f"ОШИБКА: не найден собранный файл {exe}")
            return 1
        help_result = _run(exe, "--help")
        if help_result.returncode != 0 or "usage" not in (help_result.stdout + help_result.stderr).lower():
            print(f"ОШИБКА: {exe} --help завершился с кодом {help_result.returncode}")
            print(help_result.stdout)
            print(help_result.stderr, file=sys.stderr)
            return 1
        print(f"OK: {exe.name} --help работает")

    bogus = _run(encryptor, "decrypt", "--help")
    if bogus.returncode == 0:
        print("ОШИБКА: у Encryptor появилась команда decrypt — границы приложений нарушены.")
        return 1
    print("OK: у Encryptor нет команды расшифрования")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
