"""Общий безопасный формат файла SFP Lite v1 (без каких-либо секретов).

Этот модуль импортируют ОБА приложения — Encryptor и Decryptor. Здесь нет
ни закрытых ключей, ни паролей: только константы формата, чтение заголовка
и проверка имени исходного файла.

Как устроен контейнер (подробно — в документации docs/FILE_FORMAT.md)::

    MAGIC "SFP_LITE_V1\\n"      12 байт   — узнаваемый «заголовок-контейнер»
    версия формата             u16 BE    — сейчас только 1
    номер криптографического набора  u16 BE — сейчас только 1
    отпечаток открытого ключа  32 байта  — SHA-256 открытого ключа получателя
    эфемерный открытый ключ    32 байта  — свежий X25519 open key ЭТОГО файла
    nonce упаковки DEK         12 байт
    упакованный ключ данных    48 байт   — DEK (32) + тег GCM (16)
    префикс nonce чанков       8 байт    — случайный для каждого файла
    длина имени                u16 BE
    имя исходного файла        UTF-8     — только имя, без пути!
    исходный размер            u64 BE
    размер чанка               u32 BE
    --- дальше чанки данных ---
    счётчик u32 | флаги u8 | длина u32 | зашифрованные данные + тег GCM

Все мультибайтовые числа — big-endian (старший байт первым), по традиции
сетевых протоколов: так формат одинаково читается на любом компьютере.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import BinaryIO

from .errors import InvalidFormatError, UnsupportedVersionError

# --- Волшебное число и версия -------------------------------------------------
# MAGIC обязан быть уникальным и заметным: по нему программа понимает,
# что перед ней именно контейнер SFP Lite, а не случайный файл.
MAGIC = b"SFP_LITE_V1\n"
FORMAT_VERSION = 1
# Номер криптографического набора: 1 = X25519 + HKDF-SHA256 + AES-256-GCM.
# Если когда-нибудь появится набор 2, старые программы честно скажут
# «не поддерживается», а не попытаются расшифровать неправильно.
SUITE_ID = 1

# Расширение зашифрованных файлов Lite. Оно ДОБАВЛЯЕТСЯ к исходному имени:
# "отчёт.pdf" -> "отчёт.pdf.sfpl". Так никогда не теряется исходное расширение.
ENCRYPTED_SUFFIX = ".sfpl"

# Заголовок старого terminal-формата. Нужен только Decryptor-у для чтения
# уже существующих файлов; новый Encryptor этот формат никогда не пишет.
LEGACY_TERMINAL_MAGIC = b"SFA_ENCRYPTED_FILE_V1\n"

# --- Размеры полей (в байтах) ---------------------------------------------------
FINGERPRINT_SIZE = 32  # SHA-256 от открытого ключа
PUBLIC_KEY_SIZE = 32  # необработанные байты ключа X25519
WRAP_NONCE_SIZE = 12  # nonce AES-GCM (стандартная длина 96 бит)
DEK_SIZE = 32  # ключ данных на 256 бит
GCM_TAG_SIZE = 16  # тег подлинности AES-GCM
WRAPPED_DEK_SIZE = DEK_SIZE + GCM_TAG_SIZE  # 48 байт в файле
FILE_NONCE_PREFIX_SIZE = 8  # случайный префикс + u32 счётчик = 12 байт nonce чанка

# --- Чанки ----------------------------------------------------------------------
# Файл шифруется потоково кусочками по 64 КиБ. Больше чанка — меньше
# служебных накладных расходов, но больше памяти. 64 КиБ — удобный баланс.
CHUNK_SIZE = 64 * 1024
MIN_CHUNK_SIZE = 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # разумный предел при чтении чужого заголовка
FLAG_LAST = 0x01  # флаг «это последний чанк» в заголовке чанка

# Строка контекста (info) для HKDF: разные протоколы получают разные ключи,
# даже если случайно используют одинаковый общий секрет.
HKDF_INFO = b"SFP Lite v1 | DEK wrapping | X25519 + HKDF-SHA256 + AES-256-GCM"

# Предварительно собранные «конструкторы» бинарных полей.
_U16 = struct.Struct(">H")  # unsigned short, big-endian
_U32 = struct.Struct(">I")  # unsigned int, big-endian
_U64 = struct.Struct(">Q")  # unsigned long long, big-endian
_CHUNK_HEADER = struct.Struct(">IBI")  # счётчик чанка, флаги, длина шифротекста

MAX_ORIGINAL_NAME_BYTES = 255  # разумный предел имени файла в UTF-8


class FileKind(Enum):
    """Что за файл перед нами — определяем ПО СОДЕРЖИМОМУ, а не по расширению."""

    SFPLITE = "sfplite"  # новый формат Lite
    LEGACY_TERMINAL = "legacy_terminal"  # старый terminal-формат с заголовком
    UNKNOWN = "unknown"  # нет узнаваемого заголовка (возможен старый GUI-формат без заголовка)


def read_exact(stream: BinaryIO, size: int, what: str) -> bytes:
    """Прочитать ровно ``size`` байт или поднять понятную ошибку об усечении.

    Args:
        stream: открытый бинарный поток (файл).
        size: сколько байт нужно.
        what: человеческое имя поля, для текста ошибки.

    Raises:
        InvalidFormatError: поток закончился раньше времени (файл усечён).
    """
    data = stream.read(size)
    if len(data) != size:
        raise InvalidFormatError(
            f"Файл повреждён или усечён: не хватает данных ({what}, нужно {size} байт, есть {len(data)})."
        )
    return data


@dataclass(frozen=True)
class ContainerHeader:
    """Заголовок контейнера SFP Lite v1: все метаданные одного файла в одном месте."""

    fingerprint: bytes  # отпечаток ключа получателя (32 байта)
    ephemeral_public: bytes  # эфемерный открытый ключ этого файла (32 байта)
    wrap_nonce: bytes  # nonce упаковки DEK (12 байт)
    wrapped_dek: bytes  # упакованный ключ данных (48 байт)
    file_nonce_prefix: bytes  # префикс nonce чанков (8 байт)
    original_name: str  # исходное имя файла (только имя, не путь)
    original_size: int  # исходный размер в байтах
    chunk_size: int  # размер чанка открытого текста при шифровании

    # -- Аутентифицированные данные (AAD) -----------------------------------
    # AAD — это «подпись» на метаданных: AES-GCM проверяет, что эти байты
    # не меняли. Сюда попадает всё, кроме самой упаковки DEK: её nonce и
    # шифротекст подлинны уже по построению (проверка тега GCM при распаковке).
    def authenticated_bytes(self) -> bytes:
        """Канонический байтовый вид метаданных для AAD (одинаков у шифратора и дешифратора)."""
        name_bytes = self.original_name.encode("utf-8")
        return b"".join(
            [
                MAGIC,
                _U16.pack(FORMAT_VERSION),
                _U16.pack(SUITE_ID),
                self.fingerprint,
                self.ephemeral_public,
                self.file_nonce_prefix,
                _U16.pack(len(name_bytes)),
                name_bytes,
                _U64.pack(self.original_size),
                _U32.pack(self.chunk_size),
            ]
        )

    def chunk_aad(self, counter: int, flags: int) -> bytes:
        """AAD одного чанка: метаданные файла + номер чанка + его флаги.

        Благодаря счётчику и флагам в AAD нельзя незаметно:
        поменять чанки местами, продублировать чанк или стереть флаг «последний».
        """
        return self.authenticated_bytes() + _U32.pack(counter) + bytes([flags])

    # -- Сериализация --------------------------------------------------------
    def to_bytes(self) -> bytes:
        """Превратить заголовок в байты ровно в порядке файла."""
        name_bytes = self.original_name.encode("utf-8")
        return b"".join(
            [
                MAGIC,
                _U16.pack(FORMAT_VERSION),
                _U16.pack(SUITE_ID),
                self.fingerprint,
                self.ephemeral_public,
                self.wrap_nonce,
                self.wrapped_dek,
                self.file_nonce_prefix,
                _U16.pack(len(name_bytes)),
                name_bytes,
                _U64.pack(self.original_size),
                _U32.pack(self.chunk_size),
            ]
        )

    @classmethod
    def parse(cls, stream: BinaryIO) -> ContainerHeader:
        """Прочитать и проверить заголовок из начала открытого контейнера.

        Raises:
            InvalidFormatError: структура сломана, имя файла небезопасно и т.п.
            UnsupportedVersionError: версия или набор не поддерживаются.
        """
        magic = read_exact(stream, len(MAGIC), "заголовок контейнера")
        if magic != MAGIC:
            raise InvalidFormatError("Это не контейнер SFP Lite: не совпадает заголовок файла.")

        version = _U16.unpack(read_exact(stream, 2, "версия формата"))[0]
        if version != FORMAT_VERSION:
            raise UnsupportedVersionError(
                f"Версия формата контейнера {version} не поддерживается "
                f"(программа SFP Lite понимает версию {FORMAT_VERSION}). "
                "Файл создан более новой версией программы?"
            )

        suite = _U16.unpack(read_exact(stream, 2, "набор алгоритмов"))[0]
        if suite != SUITE_ID:
            raise UnsupportedVersionError(
                f"Криптографический набор {suite} не поддерживается (поддерживается только {SUITE_ID})."
            )

        # Дальше читаем поля строго по размеру. Любое несоответствие —
        # InvalidFormatError с указанием, какого поля не хватило.
        fingerprint = read_exact(stream, FINGERPRINT_SIZE, "отпечаток ключа")
        ephemeral_public = read_exact(stream, PUBLIC_KEY_SIZE, "эфемерный открытый ключ")
        wrap_nonce = read_exact(stream, WRAP_NONCE_SIZE, "nonce упаковки ключа данных")
        wrapped_dek = read_exact(stream, WRAPPED_DEK_SIZE, "упакованный ключ данных")
        file_nonce_prefix = read_exact(stream, FILE_NONCE_PREFIX_SIZE, "префикс nonce чанков")

        name_len = _U16.unpack(read_exact(stream, 2, "длина исходного имени"))[0]
        if name_len == 0 or name_len > MAX_ORIGINAL_NAME_BYTES:
            raise InvalidFormatError(f"Некорректная длина исходного имени файла: {name_len}.")
        raw_name = read_exact(stream, name_len, "исходное имя файла")
        try:
            original_name = raw_name.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidFormatError("Исходное имя файла не является корректным UTF-8.") from exc
        validate_original_name(original_name)

        original_size = _U64.unpack(read_exact(stream, 8, "исходный размер файла"))[0]
        chunk_size = _U32.unpack(read_exact(stream, 4, "размер чанка"))[0]
        if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
            raise InvalidFormatError(f"Некорректный размер чанка в заголовке: {chunk_size} байт.")

        return cls(
            fingerprint=fingerprint,
            ephemeral_public=ephemeral_public,
            wrap_nonce=wrap_nonce,
            wrapped_dek=wrapped_dek,
            file_nonce_prefix=file_nonce_prefix,
            original_name=original_name,
            original_size=original_size,
            chunk_size=chunk_size,
        )


def validate_original_name(name: str) -> str:
    """Проверить, что исходное имя можно безопасно использовать как имя файла.

    Имя приходит ИЗ зашифрованного контейнера (его писал шифратор, но файл
    мог быть подменён). Поэтому при расшифровании имя проходит строгую
    проверку: никакого выхода за папку назначения («../»), разделителей
    пути, управляющих символов и служебных имён.

    Returns:
        То же имя, если оно безопасно.

    Raises:
        InvalidFormatError: имя пустое или небезопасное.
    """
    if not name or name in {".", ".."}:
        raise InvalidFormatError("В контейнере пустое или недопустимое исходное имя файла.")
    if len(name.encode("utf-8")) > MAX_ORIGINAL_NAME_BYTES:
        raise InvalidFormatError("Исходное имя файла слишком длинное для контейнера SFP Lite.")
    forbidden = [
        ("/" in name, "разделитель папок '/'"),
        ("\\" in name, "разделитель папок '\\'"),
        ("\x00" in name, "символ конца строки (NUL)"),
        (":" in name, "двоеточие ':' (недопустимо в именах на Windows)"),
        (any(ord(ch) < 32 for ch in name), "управляющие символы"),
        (name != name.strip(), "пробелы по краям имени"),
        (name.endswith("."), "точку в конце имени"),
    ]
    for is_bad, what in forbidden:
        if is_bad:
            raise InvalidFormatError(f"Небезопасное исходное имя файла в контейнере: {what}.")
    return name


def chunk_nonce(file_nonce_prefix: bytes, counter: int) -> bytes:
    """Nonce (12 байт) для чанка: случайный префикс файла + счётчик чанка.

    Ключ данных DEK у каждого файла свой и случайный, поэтому пара
    (DEK, nonce) никогда не повторяется: префикс уникален для файла,
    а счётчик уникален внутри файла.
    """
    return file_nonce_prefix + _U32.pack(counter)


def pack_chunk_header(counter: int, flags: int, ciphertext_len: int) -> bytes:
    """Заголовок чанка: счётчик, флаги и длина шифротекста (включая тег)."""
    return _CHUNK_HEADER.pack(counter, flags, ciphertext_len)


def read_chunk_header(stream: BinaryIO) -> tuple[int, int, int]:
    """Прочитать заголовок очередного чанка. EOF здесь обработает вызывающий код."""
    raw = read_exact(stream, _CHUNK_HEADER.size, "заголовок чанка данных")
    counter, flags, ciphertext_len = _CHUNK_HEADER.unpack(raw)
    return counter, flags, ciphertext_len


def sniff_file_kind(path: Path) -> FileKind:
    """Определить тип файла по первым байтам содержимого (не по расширению!).

    Старый GUI-формат заголовка не имеет, поэтому возвращает ``UNKNOWN``:
    его позже пытается прочитать Decryptor и проверяет HMAC.
    """
    with path.open("rb") as stream:
        head = stream.read(len(LEGACY_TERMINAL_MAGIC))
    if head.startswith(MAGIC):
        return FileKind.SFPLITE
    if head.startswith(LEGACY_TERMINAL_MAGIC):
        return FileKind.LEGACY_TERMINAL
    return FileKind.UNKNOWN


def looks_encrypted(path: Path) -> bool:
    """«Похож ли» путь на уже зашифрованный файл (для защиты от повторного шифрования).

    Признаки: расширение .sfpl/.encrypted ИЛИ узнаваемый магический заголовок
    внутри. Расширения одного недостаточно — всегда смотрим и в содержимое.
    """
    lowered = path.name.casefold()
    if lowered.endswith(ENCRYPTED_SUFFIX) or lowered.endswith(".encrypted"):
        return True
    try:
        return sniff_file_kind(path) is not FileKind.UNKNOWN
    except OSError:
        return False
