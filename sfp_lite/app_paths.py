"""Где SFP Lite хранит свои служебные файлы (ключи и журналы).

Никакой магии «найти конфиг в реестре Windows»: используется один понятный
каталог данных пользователя под управлением ОС:

* Windows:  %APPDATA%\\SFP Lite\\        (обычно C:\\Users\\<имя>\\AppData\\Roaming\\SFP Lite)
* macOS:    ~/Library/Application Support/SFP Lite/
* Linux:    $XDG_DATA_HOME/sfp-lite/ или ~/.local/share/sfp-lite/

Для автоматических тестов и отладки каталог можно переопределить переменной
окружения ``SFP_LITE_DATA_DIR`` (см. ``app_data_dir``).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Имена служебных файлов внутри каталога данных. Всё просто и предсказуемо.
ENCRYPTOR_PUBLIC_KEY_NAME = "encryptor_public.pem"
DECRYPTOR_PRIVATE_KEY_NAME = "decryptor_private.pem"
ENCRYPTOR_LOG_NAME = "encryptor.log"
DECRYPTOR_LOG_NAME = "decryptor.log"


def app_data_dir() -> Path:
    """Каталог данных SFP Lite для текущей ОС (может ещё не существовать)."""
    override = os.environ.get("SFP_LITE_DATA_DIR")
    if override:
        return Path(override).expanduser()

    if sys.platform.startswith("win"):
        base = Path(os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming")))
        return base / "SFP Lite"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "SFP Lite"

    # Linux и остальные Unix-подобные системы: уважаем XDG.
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / "sfp-lite"
    return Path.home() / ".local" / "share" / "sfp-lite"


def encryptor_public_key_path() -> Path:
    """Путь к единственному публичному ключу, который знает Encryptor."""
    return app_data_dir() / ENCRYPTOR_PUBLIC_KEY_NAME


def decryptor_private_key_path() -> Path:
    """Путь к ЗАШИФРОВАННОМУ паролем закрытому ключу (только Decryptor)."""
    return app_data_dir() / DECRYPTOR_PRIVATE_KEY_NAME


def decryptor_public_key_path() -> Path:
    """Путь к companion-открытому ключу Decryptor (для показа отпечатка).

    Companion-файл создаётся рядом с закрытым ключом при генерации пары,
    чтобы отпечаток можно было показать без ввода пароля. Содержит только
    открытый ключ — секретов в нём нет. Имя совпадает с правилом
    ``keys_private.companion_public_path`` для файла по умолчанию.
    """
    return app_data_dir() / "decryptor_private_public.pem"


def log_path(app_name: str) -> Path:
    """Путь к журналу приложения: ``encryptor`` или ``decryptor``."""
    name = ENCRYPTOR_LOG_NAME if app_name == "encryptor" else DECRYPTOR_LOG_NAME
    return app_data_dir() / "logs" / name


def ensure_parent_dir(path: Path) -> Path:
    """Создать родительский каталог файла (если надо) и вернуть путь."""
    path.parent.mkdir(parents=True, exist_ok=True)
    return path
