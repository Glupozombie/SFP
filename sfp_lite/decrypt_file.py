"""Расшифрование SFP Lite — код только для приложения Decryptor.

Здесь и только здесь используется закрытый ключ получателя. Логика строгая:

1. Заголовок проверяется по структуре, а отпечаток в нём сверяется
   с нашим закрытым ключом. Чужой файл отклоняется сразу.
2. Ключ данных (DEK) восстанавливается обратным обменом X25519 + HKDF
   и AES-GCM распаковкой. Ошибка тега = отказ.
3. Каждый чанк расшифровывается и проверяется ДО записи как «хороший»:
   счётчик, длина, флаг последнего чанка и тег GCM с AAD.
4. Plaintext пишется во временный файл. Настоящее имя результата
   появляется только после последнего чанка, проверки размера
   и fsync — через атомарную публикацию (см. ``sfp_lite.files``).
   При любой ошибке временный файл удаляется, готового результата нет.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import files as files_module
from .errors import (
    AuthenticationFailedError,
    DestinationExistsError,
    InvalidFormatError,
    KeyFileError,
    SfpLiteError,
)
from .format import (
    FLAG_LAST,
    GCM_TAG_SIZE,
    HKDF_INFO,
    ContainerHeader,
    FileKind,
    chunk_nonce,
    read_chunk_header,
    read_exact,
    sniff_file_kind,
)
from .keys_public import fingerprint_of
from .legacy import decrypt_legacy_gui_to_temp, decrypt_legacy_terminal_to_temp

BytesProgressCallback = Callable[[int], None]
_DECRYPTABLE_SUFFIXES = (".sfpl", ".encrypted")


def _auth_failed(message: str) -> AuthenticationFailedError:
    return AuthenticationFailedError(message)


def _legacy_destination_name(source_name: str) -> str:
    """Имя восстановленного файла для старого формата (как в оригинале)."""
    if source_name.casefold().endswith(".encrypted"):
        return source_name[: -len(".encrypted")]
    return source_name + ".decrypted"


def _sfplite_destination_name(source: Path) -> str:
    """Имя результата для .sfpl: из заголовка, если прочитался, иначе без суффикса."""
    try:
        with source.open("rb") as stream:
            header = ContainerHeader.parse(stream)
        return header.original_name
    except (OSError, SfpLiteError):
        # Заголовок не читается — ошибку честно покажет сам обработчик файла.
        # Планировщику пакетной обработки нужно хоть какое-то имя назначения.
        name = source.name
        if name.casefold().endswith(".sfpl"):
            name = name[: -len(".sfpl")]
        return name or (source.name + ".decrypted")


def _is_decrypt_candidate(path: Path) -> bool:
    """Похож ли файл на зашифрованный (новый формат, legacy-заголовок или .encrypted)."""
    if path.name.casefold().endswith(_DECRYPTABLE_SUFFIXES):
        return True
    try:
        return sniff_file_kind(path) is not FileKind.UNKNOWN
    except OSError:
        return False


def _planned_destination(source: Path, output_dir: Path, relative_parent: Path) -> Path:
    kind = sniff_file_kind(source) if source.is_file() else FileKind.UNKNOWN
    if kind is FileKind.SFPLITE:
        restored_name = _sfplite_destination_name(source)
    elif kind is FileKind.LEGACY_TERMINAL:
        restored_name = _legacy_destination_name(source.name)
    elif source.name.casefold().endswith(".sfpl"):
        restored_name = _sfplite_destination_name(source)
    else:
        restored_name = _legacy_destination_name(source.name)
    return output_dir / relative_parent / restored_name


def decrypt_sfplite_file(
    source: Path,
    destination: Path,
    private_key: X25519PrivateKey,
    *,
    overwrite: bool = False,
    cancel_event: threading.Event | None = None,
    on_bytes_progress: BytesProgressCallback | None = None,
) -> Path:
    """Расшифровать один контейнер SFP Lite v1 закрытым ключом.

    Raises:
        DestinationExistsError: назначение занято и перезапись не разрешена.
        InvalidFormatError: контейнер сломан/усечён/подменён по структуре.
        AuthenticationFailedError: чужой ключ или провалена проверка подлинности
            (DEK не распаковался или хотя бы один чанк не прошёл тег GCM).
            В этом случае файла результата и временного файла не остаётся.
        OperationCancelledError: отмена пользователем, результат не публикуется.
    """
    if not source.is_file():
        raise SfpLiteError(f"Не найден файл для расшифрования: {source}")
    if destination.exists() and not overwrite:
        raise DestinationExistsError(
            f"Файл результата уже существует: {destination}. Выберите другое имя/папку или явно разрешите перезапись."
        )
    destination.parent.mkdir(parents=True, exist_ok=True)

    temp_path = files_module.make_temp_path(destination)
    plain_bytes_done = 0
    try:
        with source.open("rb") as fin, temp_path.open("wb") as fout:
            header = ContainerHeader.parse(fin)

            # 1) Этот файл вообще для нашего ключа?
            expected_fingerprint = fingerprint_of(private_key.public_key())
            if not _constant_time_equal(header.fingerprint, expected_fingerprint):
                raise _auth_failed(
                    "Файл зашифрован для другого закрытого ключа: отпечаток ключа "
                    "получателя в заголовке не совпадает с вашим ключом."
                )

            # 2) Восстановить ключ данных: обратный обмен X25519.
            try:
                ephemeral_public = X25519PublicKey.from_public_bytes(header.ephemeral_public)
                shared_secret = private_key.exchange(ephemeral_public)
            except ValueError as exc:
                raise InvalidFormatError("Некорректный эфемерный открытый ключ в заголовке контейнера.") from exc
            if shared_secret == b"\x00" * 32:
                # Эфемерная точка малого порядка: общий секрет предсказуем,
                # продолжать нельзя даже если тег упаковки вдруг совпал бы.
                raise InvalidFormatError("Некорректный эфемерный открытый ключ в заголовке контейнера.")
            wrapping_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=header.fingerprint,
                info=HKDF_INFO,
            ).derive(shared_secret)
            try:
                data_key = AESGCM(wrapping_key).decrypt(
                    header.wrap_nonce,
                    header.wrapped_dek,
                    header.authenticated_bytes(),
                )
            except InvalidTag as exc:
                raise _auth_failed(
                    "Не удалось распаковать ключ данных: заголовок изменён, файл повреждён или ключ не подходит."
                ) from exc
            if len(data_key) != 32:
                raise _auth_failed("Восстановленный ключ данных имеет неверную длину.")

            # 3) Поток чанков. Пока не увидим LAST и не проверим размер,
            #    временный файл — не результат.
            data_cipher = AESGCM(data_key)
            expected_counter = 0
            finished = False
            while not finished:
                if expected_counter > 0xFFFF_FFFF:
                    raise InvalidFormatError("Счётчик чанков контейнера вышел за пределы формата.")
                files_module.check_cancelled(cancel_event)
                counter, flags, ciphertext_len = read_chunk_header(fin)
                if counter != expected_counter:
                    raise InvalidFormatError(
                        f"Нарушена последовательность чанков: ожидался чанк {expected_counter}, найден {counter}."
                    )
                if flags & ~FLAG_LAST:
                    raise InvalidFormatError(f"Недопустимые флаги чанка {counter}: {flags}.")
                if ciphertext_len < GCM_TAG_SIZE or ciphertext_len > header.chunk_size + GCM_TAG_SIZE:
                    raise InvalidFormatError(f"Некорректная длина чанка {counter}: {ciphertext_len} байт.")
                ciphertext = read_exact(fin, ciphertext_len, f"данные чанка {counter}")
                try:
                    plaintext = data_cipher.decrypt(
                        chunk_nonce(header.file_nonce_prefix, counter),
                        ciphertext,
                        header.chunk_aad(counter, flags),
                    )
                except InvalidTag as exc:
                    raise _auth_failed(
                        f"Проверка подлинности чанка {counter} провалена: данные изменены или повреждены."
                    ) from exc
                is_last = bool(flags & FLAG_LAST)
                if not is_last and len(plaintext) != header.chunk_size:
                    raise InvalidFormatError(f"Непоследний чанк {counter} короче заявленного размера чанка.")
                fout.write(plaintext)
                plain_bytes_done += len(plaintext)
                if on_bytes_progress is not None:
                    on_bytes_progress(plain_bytes_done)
                expected_counter += 1
                finished = is_last

            # После LAST лишних байт быть не должно: иначе это подделка/склейка.
            trailing = fin.read(1)
            if trailing:
                raise InvalidFormatError("После последнего чанка найдены лишние данные.")

            if plain_bytes_done != header.original_size:
                raise InvalidFormatError(
                    f"Размер восстановленных данных ({plain_bytes_done}) не совпадает "
                    f"с заголовком ({header.original_size}). Файл повреждён."
                )
            files_module.sync_open_file(fout)

        files_module.publish_temp_file(temp_path, destination, overwrite=overwrite)
    except BaseException:
        # Ни готового результата, ни temp после ошибки/отмены не остаётся.
        files_module.cleanup_best_effort(temp_path)
        raise
    return destination


def _constant_time_equal(left: bytes, right: bytes) -> bool:
    """Сравнение без ранней остановки по первому несовпавшему байту."""
    import hmac as _hmac

    return _hmac.compare_digest(left, right)


def _decrypt_legacy_file(
    source: Path,
    destination: Path,
    *,
    legacy_terminal: bool,
    legacy_password: str | None,
    overwrite: bool,
) -> Path:
    if destination.exists() and not overwrite:
        raise DestinationExistsError(
            f"Файл результата уже существует: {destination}. Выберите другое имя/папку или явно разрешите перезапись."
        )
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp_path = files_module.make_temp_path(destination)
    try:
        if legacy_terminal:
            decrypt_legacy_terminal_to_temp(source, temp_path, legacy_password)
        else:
            decrypt_legacy_gui_to_temp(source, temp_path, legacy_password)
        files_module.publish_temp_file(temp_path, destination, overwrite=overwrite)
    except BaseException:
        files_module.cleanup_best_effort(temp_path)
        raise
    return destination


def decrypt_file_auto(
    source: Path,
    destination: Path,
    private_key: X25519PrivateKey | None,
    *,
    legacy_password: str | None = None,
    overwrite: bool = False,
    cancel_event: threading.Event | None = None,
    on_bytes_progress: BytesProgressCallback | None = None,
) -> Path:
    """Расшифровать один файл любого поддерживаемого формата по его заголовку/содержимому.

    Новый формат требует закрытый ключ. Старые форматы закрытый ключ не требуют,
    но требуют пароль старого формата (иначе LegacyPasswordRequiredError).
    """
    if not source.is_file():
        raise SfpLiteError(f"Не найден файл для расшифрования: {source}")
    kind = sniff_file_kind(source)
    if kind is FileKind.SFPLITE:
        if private_key is None:
            raise KeyFileError(
                "Для файлов SFP Lite нужен закрытый ключ. Сначала создайте или разблокируйте ключевую пару в Decryptor."
            )
        return decrypt_sfplite_file(
            source,
            destination,
            private_key,
            overwrite=overwrite,
            cancel_event=cancel_event,
            on_bytes_progress=on_bytes_progress,
        )
    if kind is FileKind.LEGACY_TERMINAL:
        return _decrypt_legacy_file(
            source,
            destination,
            legacy_terminal=True,
            legacy_password=legacy_password,
            overwrite=overwrite,
        )
    # Без заголовка единственный известный кандидат — старый GUI-формат.
    # legacy-модуль строго проверит размер и HMAC и честно откажет обычному файлу.
    return _decrypt_legacy_file(
        source,
        destination,
        legacy_terminal=False,
        legacy_password=legacy_password,
        overwrite=overwrite,
    )


def decrypt_path(
    source: Path,
    output_dir: Path,
    private_key: X25519PrivateKey | None,
    *,
    legacy_password: str | None = None,
    overwrite: bool = False,
    cancel_event: threading.Event | None = None,
    progress_cb: files_module.ProgressCallback | None = None,
    on_bytes_progress: BytesProgressCallback | None = None,
) -> files_module.BatchResult:
    """Расшифровать файл или всю папку рекурсивно в выбранный каталог.

    Структура папок повторяется, включая пустые подкаталоги. В папке
    обрабатываются только файлы-кандидаты (SFP Lite, старый terminal,
    `*.encrypted`); обычные файлы пропускаются, а не считаются ошибкой —
    так устроено и в оригинале. Исходные файлы не изменяются.
    """
    if source.is_file():
        jobs = [(source, _planned_destination(source, output_dir, Path(".")))]
    elif source.is_dir():
        files_module.ensure_output_outside_source(source, output_dir)
        files_module.mirror_directories(source, output_dir)
        jobs = []
        for path in files_module.collect_files(source):
            if not _is_decrypt_candidate(path):
                continue
            relative = path.relative_to(source)
            jobs.append((path, _planned_destination(path, output_dir, relative.parent)))
    else:
        raise SfpLiteError(f"Путь не найден или не является файлом/папкой: {source}")

    def handler(src: Path, dst: Path) -> None:
        decrypt_file_auto(
            src,
            dst,
            private_key,
            legacy_password=legacy_password,
            overwrite=overwrite,
            cancel_event=cancel_event,
            on_bytes_progress=on_bytes_progress,
        )

    return files_module.run_batch(jobs, handler, cancel_event=cancel_event, progress_cb=progress_cb)


# Совместимое короткое имя для импортов в приложениях и тестах.
decrypt_file = decrypt_sfplite_file
