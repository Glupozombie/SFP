"""Общие фикстуры тестов SFP Lite.

Пароль фикстур ниже — только для тестовых файлов в репозитории. Он ничего
не защищает и придуман, чтобы тесты были воспроизводимы.
"""

from __future__ import annotations

import logging
import random
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# Пароль, которым были зашифрованы эталонные файлы старого формата
# (см. tests/fixtures/legacy/README.md). Только для тестов!
LEGACY_FIXTURE_PASSWORD = "legacy-fixture-password-1"


@pytest.fixture(autouse=True)
def _close_app_log_handlers():
    """Закрывать файловые обработчики логов между тестами.

    Иначе FileHandler одного теста продолжает держать файл во временной
    папке следующего теста (особенно заметно на Windows).
    """
    yield
    for name in ("sfp_lite.encryptor", "sfp_lite.decryptor"):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)


@pytest.fixture(scope="session")
def private_key() -> X25519PrivateKey:
    """Основная тестовая пара (объект в памяти, быстро)."""
    return X25519PrivateKey.generate()


@pytest.fixture(scope="session")
def public_key(private_key: X25519PrivateKey):
    return private_key.public_key()


@pytest.fixture(scope="session")
def other_private_key() -> X25519PrivateKey:
    """Чужая пара — для проверок «не тот ключ»."""
    return X25519PrivateKey.generate()


@pytest.fixture(scope="session")
def other_public_key(other_private_key: X25519PrivateKey):
    return other_private_key.public_key()


def deterministic_bytes(size: int, seed: int = 42) -> bytes:
    """Детерминированные псевдослучайные байты заданной длины."""
    return random.Random(seed).randbytes(size)


def write_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path
