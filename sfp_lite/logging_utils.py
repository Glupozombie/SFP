"""Настройка журналов (логов) приложений SFP Lite.

Правила безопасности журналов:
* в лог пишутся только безопасные сведения: имена файлов, счётчики,
  типы ошибок человеческим текстом;
* никогда не пишутся пароли, ключи, содержимое файлов и секреты;
* журнал лежит в каталоге данных приложения (см. ``app_paths``),
  а не в текущей рабочей папке, где его легко потерять или опубликовать.
"""

from __future__ import annotations

import contextlib
import logging
import sys
from pathlib import Path

from .app_paths import log_path

_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"


def ensure_utf8_stdio() -> None:
    """Переключить консоль в UTF-8, где это возможно (важно на Windows).

    Русские сообщения в консоли cp1252 (английская Windows из коробки)
    иначе роняют print с UnicodeEncodeError. Замена непечатаемых символов
    (errors="replace") гарантирует: печать никогда не падает из-за кодировки.
    В тестах поток может быть StringIO без reconfigure — тогда просто пропускаем.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        with contextlib.suppress(ValueError, OSError):
            reconfigure(encoding="utf-8", errors="replace")


def setup_logging(app_name: str, *, also_console: bool = True) -> logging.Logger:
    """Настроить и вернуть журнал приложения ``encryptor`` или ``decryptor``.

    Args:
        app_name: имя приложения («encryptor»/«decryptor») для файла журнала.
        also_console: дублировать сообщения в консоль (для CLI удобно).

    Returns:
        Настроенный ``logging.Logger`` с именем ``sfp_lite.<приложение>``.
    """
    ensure_utf8_stdio()
    logger = logging.getLogger(f"sfp_lite.{app_name}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if logger.handlers:
        return logger

    path: Path = log_path(app_name)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(logging.Formatter(_FORMAT))
        logger.addHandler(file_handler)
    except OSError:
        # Журнал на диске — удобство, а не условие работы: не падаем из-за него.
        pass

    if also_console:
        console = logging.StreamHandler()
        console.setLevel(logging.INFO)
        console.setFormatter(logging.Formatter(_FORMAT))
        logger.addHandler(console)
    return logger
