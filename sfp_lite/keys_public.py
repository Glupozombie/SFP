"""Открытый ключ X25519: загрузка, проверка, отпечаток.

Этот модуль безопасен для Encryptor: здесь нет работы с закрытым ключом
получателя. Encryptor импортирует только отсюда — и физически не имеет
доступа к закрытому ключу получателя. (Одноразовый эфемерный ключ внутри
``ensure_usable_public_key`` нужен лишь для проверки входного открытого
ключа и не является ключом Decryptor.)
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .errors import DestinationExistsError, KeyFileError


def raw_public_bytes(public_key: X25519PublicKey) -> bytes:
    """Необработанные 32 байта открытого ключа (так он хранится в контейнере)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_key_to_pem(public_key: X25519PublicKey) -> bytes:
    """Открытый ключ в текстовом PEM-виде (SubjectPublicKeyInfo) — такой файл удобно пересылать."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def fingerprint_of(public_key: X25519PublicKey) -> bytes:
    """Отпечаток ключа: SHA-256 от его 32 необработанных байт.

    Отпечаток публичен и не является секретом. Именно он пишется в заголовок
    каждого зашифрованного файла, чтобы Decryptor сразу видел: «этот файл
    для моего ключа или для чужого?».
    """
    return hashlib.sha256(raw_public_bytes(public_key)).digest()


def format_fingerprint(fingerprint: bytes) -> str:
    """Человекочитаемый вид отпечатка: группы из 4 шестнадцатеричных цифр."""
    hex_text = fingerprint.hex().upper()
    return " ".join(hex_text[i : i + 4] for i in range(0, len(hex_text), 4))


def ensure_usable_public_key(public_key: X25519PublicKey) -> None:
    """Отклонить открытые ключи точек малого порядка (small-order).

    Для таких ключей X25519-обмен даёт предсказуемый (нулевой) общий
    секрет, и тогда «упаковку» ключа данных мог бы посчитать кто угодно.
    Проверка — пробный обмен с одноразовым эфемерным ключом: это не ключ
    получателя и не расшифрование, а проверка, что результат обмена зависит
    от обеих сторон (contributory behavior). Нормальный ключ проверку проходит.
    """
    ephemeral_private = X25519PrivateKey.generate()
    try:
        shared_secret = ephemeral_private.exchange(public_key)
    except Exception as exc:  # .backend отклонил точку — ключ непригоден
        raise KeyFileError("Открытый ключ не проходит проверку X25519 и не может использоваться.") from exc
    if shared_secret == b"\x00" * 32:
        raise KeyFileError(
            "Открытый ключ относится к точкам малого порядка X25519: файлы для него "
            "мог бы расшифровать любой желающий. Такой ключ использовать нельзя."
        )


def load_public_key(path: Path) -> X25519PublicKey:
    """Загрузить и проверить открытый ключ X25519 из PEM-файла.

    Args:
        path: файл открытого ключа (PEM).

    Returns:
        Объект открытого ключа X25519.

    Raises:
        KeyFileError: файла нет, это не PEM, это закрытый ключ или ключ не X25519.
    """
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise KeyFileError(f"Не удалось прочитать файл открытого ключа {path}: {exc}") from exc

    # Самая важная защита Encryptor: если сюда случайно попал закрытый ключ,
    # отказываемся громко и сразу, а не «молча пользуемся чем дали».
    if b"PRIVATE KEY" in data:
        raise KeyFileError(
            "Указанный файл содержит ЗАКРЫТЫЙ ключ. Encryptor принимает только "
            "открытый ключ и никогда не должен видеть закрытый."
        )

    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, TypeError) as exc:
        raise KeyFileError(f"Файл {path} не является корректным открытым ключом в формате PEM.") from exc

    if not isinstance(key, X25519PublicKey):
        raise KeyFileError("Этот ключ не является ключом X25519, который использует SFP Lite.")
    ensure_usable_public_key(key)
    return key


def save_public_key(public_key: X25519PublicKey, path: Path, *, overwrite: bool = False) -> None:
    """Сохранить открытый ключ в PEM-файл (по умолчанию — не перезаписывать существующий)."""
    ensure_usable_public_key(public_key)
    if path.exists() and not overwrite:
        raise DestinationExistsError(
            f"Файл уже существует: {path}. Если это осознанная замена, укажите --force/overwrite."
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(public_key_to_pem(public_key))


def import_public_key(source_path: Path, destination_path: Path, *, overwrite: bool = False) -> bytes:
    """Импортировать открытый ключ в Encryptor: проверить и скопировать.

    Returns:
        Отпечаток импортированного ключа (32 байта).

    Raises:
        KeyFileError: исходный файл не является корректным открытым ключом X25519
            (в том числе если это закрытый ключ).
        DestinationExistsError: ключ уже установлен и замена не разрешена.
    """
    public_key = load_public_key(source_path)
    save_public_key(public_key, destination_path, overwrite=overwrite)
    return fingerprint_of(public_key)
