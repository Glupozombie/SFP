"""Закрытый ключ: генерация пары, хранение под паролем, резервные копии.

ВНИМАНИЕ: этот модуль — только для SFP Lite Decryptor. Encryptor его не
импортирует (это проверяется автоматическим тестом-«сторожем»).

Как защищён закрытый ключ на диске (формат v2, с 2026-12):

* Сырье закрытого ключа X25519 (32 байта) шифруется AES-256-GCM ключом,
  выведенным из пароля пользователя через **scrypt** (памятно-трудная
  функция: перебор офлайн дорог не только по времени, но и по памяти).
  Параметры scrypt (n, r, p), случайная соль и nonce лежат в заголовке
  файла и входят в AAD, поэтому подменить их незаметно нельзя:
  расшифрование просто не пройдёт.
* Результат записан в PEM-подобной рамке ``SFP LITE ENCRYPTED PRIVATE
  KEY`` (base64), чтобы файл остался текстовым и с расширением ``.pem``.
* Файл создаётся сразу с правами только владельца: ``0600`` на
  POSIX-системах; на Windows права ограничиваются ACL через ``icacls``
  (доступ только текущему пользователю, без наследования). Если
  ограничить доступ не удалось, операция честно прерывается ошибкой —
  ключ вслепую не публикуем.
* Старые файлы через OpenSSL ``BestAvailableEncryption``
  (PKCS#8/PBES2, PBKDF2-HMAC-SHA256 всего с 2048 итерациями — проверено
  по ASN.1) продолжают **читаться**: загрузчик различает форматы.
  Сохранение всегда пишет v2, так что смена пароля или восстановление
  из старой копии автоматически обновляет защиту до scrypt.

Пара «закрытый + companion-открытый» публикуется транзакционно:
сначала оба файла полностью записываются во временные, а если вторая
публикация падает, первая откатывается (новый файл удаляется, старый
при overwrite восстанавливается из сохранённых байтов). Companion-файл
не является источником истины: открытый ключ всегда можно заново
вывести из закрытого (``export-public`` / ``fingerprint`` делают это,
если companion отсутствует).
"""

from __future__ import annotations

import base64
import getpass
import hmac
import os
import stat
import struct
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import files as files_module
from .errors import DestinationExistsError, KeyFileError, PrivateKeyUnlockError
from .keys_public import fingerprint_of, public_key_to_pem

# Минимум, который программа требует от пароля закрытого ключа: длинная
# фраза из нескольких слов практичнее правил «цифра+символ». Это только
# нижняя граница против пустых/случайных значений, а не рекомендация.
MIN_PASSWORD_LENGTH = 12

# --- Формат v2 защищённого закрытого ключа -----------------------------------
_V2_HEADER_LINE = b"-----BEGIN SFP LITE ENCRYPTED PRIVATE KEY-----"
_V2_FOOTER_LINE = b"-----END SFP LITE ENCRYPTED PRIVATE KEY-----"
# Параметры scrypt по умолчанию: n=2^15, r=8, p=1 — около 32 МиБ памяти
# и десятые доли секунды на разблокировке; перебору это сильно дороже
# чистого PBKDF2. Параметры записаны в файле, их можно будет поднять
# для новых файлов без поломки старых.
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_SALT_SIZE = 16
_SCRYPT_KEY_SIZE = 32
# Разумные границы при чтении ЧУЖОГО файла ключа: огромный n в заголовке
# не должен превращать разблокировку в способ исчерпать память.
_SCRYPT_MAX_MEMORY = 256 * 1024 * 1024
_PARAMS = struct.Struct(">III")  # n, r, p — big-endian, как везде в проекте


def companion_public_path(private_path: Path) -> Path:
    """Путь к companion-открытому ключу рядом с закрытым: ``имя.pem`` → ``имя_public.pem``."""
    return private_path.with_name(private_path.stem + "_public.pem")


def check_password_strength(password: str) -> None:
    """Отклонить совсем короткий/пустой пароль понятным сообщением."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise KeyFileError(
            f"Пароль слишком короткий: нужно минимум {MIN_PASSWORD_LENGTH} символов. "
            "Придумайте длинную фразу-пароль из нескольких слов."
        )


# --- Права доступа к файлу закрытого ключа -----------------------------------


def restrict_file_permissions(path: Path) -> None:
    """Ограничить файл закрытого ключа доступом только его владельцу.

    POSIX: chmod 0600 и проверка результата. Windows: icacls убирает
    наследованные права и выдаёт доступ только текущему пользователю.

    Raises:
        KeyFileError: ограничить доступ не удалось. Вызывающий код обязан
            в этом случае НЕ публиковать файл с ключом.
    """
    if os.name == "posix":
        os.chmod(path, 0o600)
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise KeyFileError(
                f"Не удалось ограничить права файла ключа {path} только владельцем (текущий режим {oct(mode)}). "
                "Операция прервана: ключ в незащищённом виде не сохранён."
            )
        return
    if os.name == "nt":
        username = os.environ.get("USERNAME") or getpass.getuser()
        try:
            result = subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:F"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise KeyFileError(
                f"Не удалось ограничить доступ к файлу ключа {path} средствами Windows (icacls): {exc}. "
                "Операция прервана: ключ не сохранён."
            ) from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise KeyFileError(
                f"Windows не позволила ограничить доступ к файлу ключа {path} (icacls). Операция прервана, ключ не сохранён. {detail}"
            )
        return
    # Нестандартная платформа: пробуем обычный chmod, иначе честно падаем.
    try:
        os.chmod(path, 0o600)
    except OSError as exc:
        raise KeyFileError(f"Не удалось ограничить права файла ключа {path}: {exc}") from exc


# --- Запись байтов с предварительной публикацией ------------------------------


def _stage_temp_file(destination: Path, data: bytes, *, restrict: bool) -> Path:
    """Полностью записать данные во временный файл рядом с назначением.

    Для закрытого ключа временный файл сразу создаётся с правами 0600
    (на Windows дополнительно применяется ACL) и fsync-ится ДО публикации:
    на диске не бывает момента, когда ключ лежит в открытом доступе.
    """
    temp_path = files_module.make_temp_path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    mode = 0o600 if restrict else 0o666
    try:
        fd = os.open(temp_path, flags, mode)
    except FileExistsError as exc:  # случайное имя занято — не должно мешать другим
        raise KeyFileError(f"Временный файл ключа неожиданно существует: {temp_path}") from exc
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if restrict:
            restrict_file_permissions(temp_path)
    except BaseException:
        files_module.cleanup_best_effort(temp_path)
        raise
    return temp_path


def _write_bytes_atomically(path: Path, data: bytes, *, overwrite: bool = False, restrict: bool = False) -> None:
    """Записать байты во временный файл и только потом опубликовать результат."""
    if path.exists() and not overwrite:
        raise DestinationExistsError(f"Файл уже существует: {path}")
    temp_path = _stage_temp_file(path, data, restrict=restrict)
    try:
        files_module.publish_temp_file(temp_path, path, overwrite=overwrite)
    except BaseException:
        files_module.cleanup_best_effort(temp_path)
        raise


def _publish_key_pair(
    private_path: Path,
    public_path: Path,
    private_data: bytes,
    public_data: bytes,
    *,
    overwrite: bool,
) -> None:
    """Транзакционно опубликовать пару файлов ключей.

    Оба файла сначала целиком пишутся во временные. Если публикация
    второго падает, первый откатывается: при создании новой пары файл
    закрытого ключа просто удаляется; при явной перезаписи прежние
    байты обоих файлов восстанавливаются. Битое состояние «закрытый
    есть, открытого нет» (или наоборот) после сбоя не остаётся.
    """
    if not overwrite:
        for candidate in (private_path, public_path):
            if candidate.exists():
                raise DestinationExistsError(
                    f"Файл уже существует: {candidate}. Укажите другое имя или разрешите перезапись."
                )
    # При перезаписи прежние байты закрытого ключа нужны для отката, если
    # публикация открытого ключа после этого упадёт. Открытый файл при
    # своей неудачной публикации либо остался прежним, либо отсутствует —
    # os.replace не оставляет половин.
    old_private = private_path.read_bytes() if overwrite and private_path.is_file() else None

    temp_private = _stage_temp_file(private_path, private_data, restrict=True)
    temp_public: Path | None = None
    published_private = False
    try:
        temp_public = _stage_temp_file(public_path, public_data, restrict=False)
        files_module.publish_temp_file(temp_private, private_path, overwrite=overwrite)
        published_private = True
        files_module.publish_temp_file(temp_public, public_path, overwrite=overwrite)
    except BaseException:
        if published_private:
            # Откат первой публикации — best effort: если и он упал, ошибка
            # об исходном сбое всё равно важнее, а след в логах останется.
            try:
                if old_private is not None:
                    _write_bytes_atomically(private_path, old_private, overwrite=True, restrict=True)
                else:
                    files_module.cleanup_best_effort(private_path)
            except OSError:
                pass
        raise
    finally:
        # Успешный publish_temp_file сам удаляет свой temp; повторный
        # cleanup безвреден и убирает temp, до которого не дошло дело.
        files_module.cleanup_best_effort(temp_private)
        if temp_public is not None:
            files_module.cleanup_best_effort(temp_public)


# --- Формат v2: scrypt + AES-256-GCM ------------------------------------------


def _derive_v2_key(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=_SCRYPT_KEY_SIZE, n=n, r=r, p=p).derive(password.encode("utf-8"))


def _encode_private_key_v2(private_key: X25519PrivateKey, password: str) -> bytes:
    """Зашифровать закрытый ключ паролем в формат v2 (scrypt + AES-256-GCM)."""
    check_password_strength(password)
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    salt = os.urandom(_SCRYPT_SALT_SIZE)
    nonce = os.urandom(12)
    params = _PARAMS.pack(_SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    aad = _V2_HEADER_LINE + params + salt + nonce
    key = _derive_v2_key(password, salt, _SCRYPT_N, _SCRYPT_R, _SCRYPT_P)
    ciphertext = AESGCM(key).encrypt(nonce, raw_private, aad)
    body = params + salt + nonce + ciphertext
    encoded = base64.b64encode(body).decode("ascii")
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    text = "\n".join([_V2_HEADER_LINE.decode("ascii"), *lines, _V2_FOOTER_LINE.decode("ascii")]) + "\n"
    return text.encode("ascii")


def _decode_private_key_v2(data: bytes, password: str) -> X25519PrivateKey:
    """Расшифровать закрытый ключ формата v2. Неверный пароль = PrivateKeyUnlockError."""
    try:
        body_b64 = b"".join(
            line.strip() for line in data.splitlines() if line.strip() and not line.startswith(b"-----")
        )
        body = base64.b64decode(body_b64, validate=True)
    except Exception as exc:  # битая base64-обёртка — тот же класс отказа, что и пароль
        raise PrivateKeyUnlockError(
            "Не удалось разблокировать закрытый ключ: неверный пароль или повреждённый файл ключа."
        ) from exc
    min_length = _PARAMS.size + _SCRYPT_SALT_SIZE + 12 + 16
    if len(body) < min_length:
        raise KeyFileError("Файл ключа повреждён: слишком короткое содержимое (формат v2).")
    n, r, p = _PARAMS.unpack(body[: _PARAMS.size])
    # Границы проверяются ДО дорогой деривации: чужой заголовок не должен
    # заставлять программу выделять гигабайты памяти.
    if (
        n < 2**10
        or n > 2**20
        or n & (n - 1) != 0
        or not (1 <= r <= 64)
        or not (1 <= p <= 16)
        or 128 * n * r > _SCRYPT_MAX_MEMORY
    ):
        raise KeyFileError("Файл ключа повреждён: неправдоподобные параметры защиты (формат v2).")
    offset = _PARAMS.size
    salt = body[offset : offset + _SCRYPT_SALT_SIZE]
    offset += _SCRYPT_SALT_SIZE
    nonce = body[offset : offset + 12]
    offset += 12
    ciphertext = body[offset:]
    aad = _V2_HEADER_LINE + body[:offset]
    try:
        key = _derive_v2_key(password, salt, n, r, p)
        raw_private = AESGCM(key).decrypt(nonce, ciphertext, aad)
        return X25519PrivateKey.from_private_bytes(raw_private)
    except InvalidTag as exc:
        raise PrivateKeyUnlockError(
            "Не удалось разблокировать закрытый ключ: неверный пароль или повреждённый файл ключа."
        ) from exc
    except ValueError as exc:
        raise KeyFileError("Файл ключа повреждён: содержимое не является ключом X25519 (формат v2).") from exc


def _is_v2_data(data: bytes) -> bool:
    return data.startswith(_V2_HEADER_LINE)


# --- Публичные операции ---------------------------------------------------------


def save_private_key(private_key: X25519PrivateKey, password: str, path: Path, *, overwrite: bool = False) -> None:
    """Сохранить закрытый ключ в файл формата v2 (scrypt + AES-256-GCM, права только владельца)."""
    data = _encode_private_key_v2(private_key, password)
    _write_bytes_atomically(path, data, overwrite=overwrite, restrict=True)


def load_private_key(path: Path, password: str) -> X25519PrivateKey:
    """Разблокировать закрытый ключ паролем (формат v2 или старый PKCS#8).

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
    if _is_v2_data(data):
        return _decode_private_key_v2(data, password)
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
    """Сгенерировать новую пару X25519 и транзакционно сохранить обе части.

    Returns:
        Отпечаток открытого ключа (32 байта) — его удобно сверить с тем,
        что импортирует Encryptor.

    Raises:
        KeyFileError: пароль слишком короткий.
        DestinationExistsError: один из файлов уже существует и замена не разрешена.
    """
    check_password_strength(password)
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    _publish_key_pair(
        private_path,
        public_path,
        _encode_private_key_v2(private_key, password),
        public_key_to_pem(public_key),
        overwrite=overwrite,
    )
    return fingerprint_of(public_key)


def backup_private_key(private_path: Path, backup_path: Path, *, overwrite: bool = False) -> None:
    """Сделать резервную копию ЗАШИФРОВАННОГО паролем файла закрытого ключа.

    Пароль для копирования не нужен: копируется уже защищённый файл,
    и он так же получает права только владельца. Главное — хранить копию
    отдельно от оригинала и не забывать пароль: восстановить закрытый
    ключ без пароля невозможно.
    """
    if private_path.resolve() == backup_path.resolve():
        raise KeyFileError("Файл резервной копии совпадает с исходным файлом ключа.")
    try:
        data = private_path.read_bytes()
    except OSError as exc:
        raise KeyFileError(f"Не удалось прочитать закрытый ключ {private_path}: {exc}") from exc
    _write_bytes_atomically(backup_path, data, overwrite=overwrite, restrict=True)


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
    Восстановленный файл всегда записывается в формате v2 (scrypt):
    старая копия формата PKCS#8 при восстановлении получает современную
    защиту тем же паролем.

    Returns:
        Отпечаток восстановленного открытого ключа.
    """
    if not overwrite and private_path.exists():
        raise DestinationExistsError(
            f"Закрытый ключ уже существует: {private_path}. "
            "Восстановление поверх запрещено без явного разрешения (overwrite)."
        )
    private_key = load_private_key(backup_path, password)  # проверка ДО записи
    public_key = private_key.public_key()
    _publish_key_pair(
        private_path,
        public_path,
        _encode_private_key_v2(private_key, password),
        public_key_to_pem(public_key),
        overwrite=overwrite,
    )
    return fingerprint_of(public_key)


def change_private_key_password(path: Path, old_password: str, new_password: str) -> bytes:
    """Сменить пароль закрытого ключа: разблокировать старым, сохранить новым в формате v2.

    Публикация атомарна: при любом сбое на диске остаётся прежний файл
    с прежним паролем.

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
