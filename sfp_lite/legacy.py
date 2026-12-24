"""Чтение СТАРЫХ форматов SFP (только Decryptor, только чтение).

Здесь живут две независимые реализации «как раньше» — точные копии логики
оригинала, подтверждённые тестами на файлах, созданных исходным кодом
оригинала (см. tests/fixtures/legacy/ и docs/ORIGINAL_PROJECT_AUDIT.md):

1. GUI-формат (бывшие ``encryptor.py``/``decryptor.py``): без заголовка,
   ``IV(16) || шифротекст || HMAC-SHA256(32) || соль(32)``.
   Ключ — PBKDF2 с HMAC-SHA1 (!), 100 000 итераций; в оригинале ключ
   шифрования и ключ HMAC получались ОДИНАКОВЫМИ.
2. Terminal-формат (``terminal_version/``): заголовок
   ``SFA_ENCRYPTED_FILE_V1\\n``, ``соль(16) || IV(16) || HMAC(32) || шифротекст``.
   Ключ — PBKDF2-HMAC-SHA256, 100 000 итераций; ключ HMAC = SHA256(ключ+соль).

Новый Encryptor эти форматы никогда не пишет. Писатель здесь один —
память: старые форматы по построению целиком читались в ОЗУ, поэтому
и чтение сделано целиком (HMAC проверяется ДО расшифрования, как
и в оригинале). Для новых файлов Decryptor использует потоковое чтение.
"""

from __future__ import annotations

import hashlib
import hmac as hmac_module
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.padding import PKCS7

from . import files as files_module
from .errors import AuthenticationFailedError, InvalidFormatError, LegacyPasswordRequiredError
from .format import LEGACY_TERMINAL_MAGIC

# Параметры оригинала. Менять их НЕЛЬЗЯ: файлы перестанут читаться.
LEGACY_PBKDF2_ITERATIONS = 100_000
_GUI_MIN_SIZE = 16 + 16 + 32 + 32  # IV + минимум 1 блок шифротекста + HMAC + соль


def _require_legacy_password(password: str | None) -> str:
    if not password:
        raise LegacyPasswordRequiredError(
            "Этот файл зашифрован СТАРЫМ форматом SFP и требует пароль от того, старого пароля. "
            "Укажите его при расшифровании."
        )
    return password


def _derive_key(password: str, salt: bytes, hash_algorithm) -> bytes:  # type: ignore[no-untyped-def]
    """PBKDF2 из старого кода. ``hash_algorithm`` различает два старых формата."""
    kdf = PBKDF2HMAC(
        algorithm=hash_algorithm,
        length=32,
        salt=salt,
        iterations=LEGACY_PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def _decrypt_cbc_unpad_and_write(key: bytes, iv: bytes, ciphertext: bytes, temp_path: Path) -> None:
    """AES-CBC расшифрование + PKCS7 снятия padding; HMAC уже проверен вызывающим."""
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    # У cryptography AES.block_size уже в БИТАХ (128), а PKCS7 тоже ждёт биты.
    unpadder = PKCS7(algorithms.AES.block_size).unpadder()
    try:
        plaintext = unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise InvalidFormatError("Не удалось убрать padding старого формата: файл повреждён.") from exc
    with temp_path.open("wb") as out:
        out.write(plaintext)
        files_module.sync_open_file(out)


def decrypt_legacy_gui_to_temp(source: Path, temp_path: Path, password: str | None) -> None:
    """Прочитать старый GUI-формат (без заголовка) во временный файл.

    HMAC проверяется первым; при неверном пароле файл результата не появляется.
    """
    password = _require_legacy_password(password)
    data = source.read_bytes()
    if len(data) < _GUI_MIN_SIZE or (len(data) - 96) % 16 != 0:
        raise InvalidFormatError(
            "Файл слишком короткий или повреждён для старого GUI-формата SFP. "
            "Если это обычный файл, он не является зашифрованным SFP."
        )
    iv = data[:16]
    ciphertext = data[16:-64]
    stored_hmac = data[-64:-32]
    salt = data[-32:]

    # Оригинальная особенность: PBKDF2 без явного указания хэша давал HMAC-SHA1,
    # и ключи шифрования и HMAC выходили одинаковыми. Воспроизводим точно.
    key = _derive_key(password, salt, hashes.SHA1())
    expected_hmac = hmac_module.new(key, ciphertext + salt, hashlib.sha256).digest()
    if not hmac_module.compare_digest(stored_hmac, expected_hmac):
        raise AuthenticationFailedError("Проверка HMAC старого формата провалена: неверный пароль или файл повреждён.")
    _decrypt_cbc_unpad_and_write(key, iv, ciphertext, temp_path)


def decrypt_legacy_terminal_to_temp(source: Path, temp_path: Path, password: str | None) -> None:
    """Прочитать старый terminal-формат ``SFA_ENCRYPTED_FILE_V1`` во временный файл."""
    password = _require_legacy_password(password)
    data = source.read_bytes()
    if not data.startswith(LEGACY_TERMINAL_MAGIC):
        raise InvalidFormatError("Файл не начинается с заголовка SFA_ENCRYPTED_FILE_V1.")
    offset = len(LEGACY_TERMINAL_MAGIC)
    needed = offset + 16 + 16 + 32 + 16  # соль + IV + HMAC + минимум 1 блок
    if len(data) < needed:
        raise InvalidFormatError("Файл усечён: не хватает заголовка старого terminal-формата.")
    salt = data[offset : offset + 16]
    iv = data[offset + 16 : offset + 32]
    stored_hmac = data[offset + 32 : offset + 64]
    ciphertext = data[offset + 64 :]
    if len(ciphertext) % 16 != 0:
        raise InvalidFormatError("Шифротекст старого terminal-формата повреждён (не кратен 16 байт).")

    key = _derive_key(password, salt, hashes.SHA256())
    hmac_key = hashlib.sha256(key + salt).digest()
    expected_hmac = hmac_module.new(hmac_key, ciphertext, hashlib.sha256).digest()
    if not hmac_module.compare_digest(stored_hmac, expected_hmac):
        raise AuthenticationFailedError(
            "Проверка HMAC старого terminal-формата провалена: неверный пароль или файл повреждён."
        )
    _decrypt_cbc_unpad_and_write(key, iv, ciphertext, temp_path)
