"""Закрытый ключ: генерация пары, хранение под паролем, резервные копии.

ВНИМАНИЕ: этот модуль — только для SFP Lite Decryptor. Encryptor его не
импортирует (это проверяется автоматическим тестом-«сторожем»).

Ключевые идеи простыми словами:

* Пара ключей X25519: открытый можно отдавать кому угодно, закрытый —
  главный секрет. Из открытого закрытый не восстанавливается никак.
* Закрытый ключ никогда не лежит на диске «как есть»: библиотека
  ``cryptography`` сохраняет его в формате PKCS#8, зашифрованным паролем
  пользователя (BestAvailableEncryption: PBKDF2 + AES-256 внутри OpenSSL).
* Резервная копия закрытого ключа — это просто копия ЭТОГО зашифрованного
  файла. Без пароля она бесполезна даже в чужих руках.
"""

from __future__ import annotations

import hmac
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from . import files as files_module
from .errors import DestinationExistsError, KeyFileError, PrivateKeyUnlockError
from .keys_public import fingerprint_of, public_key_to_pem

# Минимум, который программа требует от пароля закрытого ключа.
# Это не «надёжность пароля вообще» (надёжный пароль длиннее и случайнее),
# а защита от пустого и совсем короткого случайного значения.
MIN_PASSWORD_LENGTH = 8


def companion_public_path(private_path: Path) -> Path:
    """Путь к companion-открытому ключу рядом с закрытым: ``имя.pem`` → ``имя_public.pem``."""
    return private_path.with_name(private_path.stem + "_public.pem")


def check_password_strength(password: str) -> None:
    """Отклонить совсем короткий/пустой пароль понятным сообщением."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise KeyFileError(
            f"Пароль слишком короткий: нужно минимум {MIN_PASSWORD_LENGTH} символов. Придумайте длинную фразу-пароль."
        )


def _write_bytes_atomically(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Записать байты во временный файл и только потом опубликовать результат."""
    if path.exists() and not overwrite:
        raise DestinationExistsError(f"Файл уже существует: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = files_module.make_temp_path(path)
    try:
        temp_path.write_bytes(data)
        files_module.publish_temp_file(temp_path, path, overwrite=overwrite)
    except BaseException:
        files_module.cleanup_best_effort(temp_path)
        raise


def save_private_key(private_key: X25519PrivateKey, password: str, path: Path, *, overwrite: bool = False) -> None:
    """Сохранить закрытый ключ в файл, зашифровав паролем (PKCS#8 + BestAvailableEncryption)."""
    check_password_strength(password)
    data = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    _write_bytes_atomically(path, data, overwrite=overwrite)


def load_private_key(path: Path, password: str) -> X25519PrivateKey:
    """Разблокировать закрытый ключ паролем.

    Raises:
        KeyFileError: файла нет или внутри не ключ X25519.
        PrivateKeyUnlockError: пароль неверный или файл повреждён.
    """
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise KeyFileError(f"Не удалось прочитать файл закрытого ключа {path}: {exc}") from exc
    if not password:
        raise PrivateKeyUnlockError("Пароль от закрытого ключа пустой. Введите пароль ещё раз.")
    try:
        key = serialization.load_pem_private_key(data, password=password.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        # cryptography одинаково ругается и на неверный пароль, и на битый файл —
        # различить их надёжно нельзя, поэтому сообщение честно говорит об обоих.
        raise PrivateKeyUnlockError(
            "Не удалось разблокировать закрытый ключ: неверный пароль или повреждённый файл ключа."
        ) from exc
    if not isinstance(key, X25519PrivateKey):
        raise KeyFileError("Файл содержит ключ, который не является ключом X25519.")
    return key


def generate_key_pair(password: str, private_path: Path, public_path: Path, *, overwrite: bool = False) -> bytes:
    """Сгенерировать новую пару X25519 и сохранить обе части.

    Returns:
        Отпечаток открытого ключа (32 байта) — его удобно сверить с тем,
        что импортирует Encryptor.

    Raises:
        KeyFileError: пароль слишком короткий.
        DestinationExistsError: один из файлов уже существует и замена не разрешена.
    """
    check_password_strength(password)
    if not overwrite:
        for candidate in (private_path, public_path):
            if candidate.exists():
                raise DestinationExistsError(
                    f"Файл уже существует: {candidate}. Укажите другое имя или разрешите перезапись."
                )
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    save_private_key(private_key, password, private_path, overwrite=overwrite)
    _write_bytes_atomically(public_path, public_key_to_pem(public_key), overwrite=overwrite)
    return fingerprint_of(public_key)


def backup_private_key(private_path: Path, backup_path: Path, *, overwrite: bool = False) -> None:
    """Сделать резервную копию ЗАШИФРОВАННОГО паролем файла закрытого ключа.

    Пароль для копирования не нужен: копируется уже защищённый файл.
    Главное — хранить копию отдельно от оригинала и не забывать пароль:
    восстановить закрытый ключ без пароля невозможно.
    """
    if private_path.resolve() == backup_path.resolve():
        raise KeyFileError("Файл резервной копии совпадает с исходным файлом ключа.")
    try:
        data = private_path.read_bytes()
    except OSError as exc:
        raise KeyFileError(f"Не удалось прочитать закрытый ключ {private_path}: {exc}") from exc
    _write_bytes_atomically(backup_path, data, overwrite=overwrite)


def restore_private_key(
    backup_path: Path,
    password: str,
    private_path: Path,
    public_path: Path,
    *,
    overwrite: bool = False,
) -> bytes:
    """Восстановить закрытый ключ из резервной копии, сначала проверив пароль.

    Порядок важен: сначала проверяем, что копия открывается этим паролем,
    и только потом что-либо записываем. Битый backup текущий ключ не тронет.

    Returns:
        Отпечаток восстановленного открытого ключа.
    """
    if not overwrite and private_path.exists():
        raise DestinationExistsError(
            f"Закрытый ключ уже существует: {private_path}. "
            "Восстановление поверх запрещено без явного разрешения (overwrite)."
        )
    private_key = load_private_key(backup_path, password)  # проверка ДО записи
    data = backup_path.read_bytes()
    _write_bytes_atomically(private_path, data, overwrite=overwrite)
    public_key = private_key.public_key()
    _write_bytes_atomically(public_path, public_key_to_pem(public_key), overwrite=overwrite)
    return fingerprint_of(public_key)


def change_private_key_password(path: Path, old_password: str, new_password: str) -> bytes:
    """Сменить пароль закрытого ключа: разблокировать старым, сохранить новым.

    Returns:
        Отпечаток ключа (не меняется — меняется только защита на диске).
    """
    check_password_strength(new_password)
    private_key = load_private_key(path, old_password)
    save_private_key(private_key, new_password, path, overwrite=True)
    return fingerprint_of(private_key.public_key())


def keypair_matches(
    private_key: X25519PrivateKey,
    public_key: object,
) -> bool:
    """Совпадает ли открытый ключ с закрытым? Сравниваем отпечатки.

    Параметр ``public_key`` типизирован как ``object`` намеренно: сюда можно
    передать результат загрузки из файла и безопасно получить ``False``,
    если это оказался не X25519-ключ.
    """
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

    if not isinstance(public_key, X25519PublicKey):
        return False
    return hmac.compare_digest(fingerprint_of(private_key.public_key()), fingerprint_of(public_key))
