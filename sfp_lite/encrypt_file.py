"""Шифрование файлов SFP Lite — код только для приложения Encryptor.

Здесь намеренно НЕТ ничего про закрытый ключ и расшифрование: на входе
только открытый ключ получателя. Поток данных защищён от повторного
использования nonce так (подробнее — docs/CRYPTOGRAPHY.md):

* каждый файл получает свежий случайный ключ данных DEK и свежий
  эфемерный ключ X25519;
* DEK «упаковывается» (шифруется) AES-256-GCM ключом, выведенным HKDF
  из общего секрета эфемерный↔получатель;
* данные шифруются потоково чанками AES-256-GCM с уникальным nonce
  «случайный префикс файла + номер чанка».
"""

from __future__ import annotations

import secrets
import threading
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import files as files_module
from .errors import (
    AlreadyEncryptedError,
    DestinationExistsError,
    InvalidFormatError,
    SfpLiteError,
)
from .format import (
    CHUNK_SIZE,
    DEK_SIZE,
    ENCRYPTED_SUFFIX,
    FLAG_LAST,
    HKDF_INFO,
    WRAP_NONCE_SIZE,
    WRAPPED_DEK_SIZE,
    ContainerHeader,
    chunk_nonce,
    looks_encrypted,
    pack_chunk_header,
    validate_original_name,
)
from .keys_public import fingerprint_of

# Колбэк «обработано уже столько байт открытого текста» (для отмены/прогресса).
BytesProgressCallback = Callable[[int], None]


def encrypt_file(
    source: Path,
    destination: Path,
    public_key: X25519PublicKey,
    *,
    overwrite: bool = False,
    cancel_event: threading.Event | None = None,
    on_bytes_progress: BytesProgressCallback | None = None,
) -> Path:
    """Зашифровать один файл открытым ключом получателя в ``destination``.

    Исходный файл только читается и никогда не изменяется.

    Raises:
        SfpLiteError: исходный файл не найден.
        AlreadyEncryptedError: файл уже выглядит зашифрованным.
        DestinationExistsError: назначение занято и перезапись не разрешена.
        InvalidFormatError: файл изменился во время чтения (размер не совпал).
        OperationCancelledError: пользователь отменил операцию (временный
            файл при этом удалён, результата нет).
    """
    if not source.is_file():
        raise SfpLiteError(f"Не найден файл для шифрования: {source}")
    if looks_encrypted(source):
        raise AlreadyEncryptedError(
            f"Файл уже выглядит зашифрованным, пропускаем: {source}. Зашифровывать зашифрованный файл ещё раз нельзя."
        )
    # Имя попадёт в заголовок контейнера; проверяем его доступность заранее,
    # чтобы отказ случился ДО долгого чтения большого файла.
    validate_original_name(source.name)
    if destination.exists() and not overwrite:
        raise DestinationExistsError(
            f"Файл результата уже существует: {destination}. Выберите другое имя/папку или явно разрешите перезапись."
        )
    destination.parent.mkdir(parents=True, exist_ok=True)

    original_size = source.stat().st_size
    fingerprint = fingerprint_of(public_key)

    # --- Гибридная часть: эфемерный ключ + упаковка ключа данных ----------
    # Эфемерный (одноразовый) закрытый ключ существует только сейчас, в памяти.
    # В файл попадает только его ОТКРЫТАЯ половина.
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public_raw = ephemeral_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    shared_secret = ephemeral_private.exchange(public_key)
    if shared_secret == b"\x00" * 32:
        # Точка малого порядка у открытого ключа получателя: общий секрет
        # получится предсказуемым для любого. Отказ до любых данных файла.
        raise InvalidFormatError("Открытый ключ получателя непригоден (точки малого порядка X25519).")
    # HKDF: ключ упаковки выводится из общего секрета; соль = отпечаток
    # получателя (привязка именно к этому ключу), info = строка контекста.
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=fingerprint,
        info=HKDF_INFO,
    ).derive(shared_secret)

    data_key = secrets.token_bytes(DEK_SIZE)  # DEK: свежий для КАЖДОГО файла
    # Сначала заголовок с временными нулями в полях упаковки: они НЕ входят
    # в AAD (см. ContainerHeader.authenticated_bytes), поэтому настоящий
    # wrap_nonce/wrapped_dek можно подставить после упаковки DEK.
    draft_header = ContainerHeader(
        fingerprint=fingerprint,
        ephemeral_public=ephemeral_public_raw,
        wrap_nonce=b"\x00" * WRAP_NONCE_SIZE,
        wrapped_dek=b"\x00" * WRAPPED_DEK_SIZE,
        file_nonce_prefix=secrets.token_bytes(8),
        original_name=source.name,
        original_size=original_size,
        chunk_size=CHUNK_SIZE,
    )
    wrap_nonce = secrets.token_bytes(WRAP_NONCE_SIZE)
    wrapped_dek = AESGCM(wrapping_key).encrypt(wrap_nonce, data_key, draft_header.authenticated_bytes())
    header = replace(draft_header, wrap_nonce=wrap_nonce, wrapped_dek=wrapped_dek)
    # Дальше ephemeral_private/shared_secret/wrapping_key больше не нужны.
    # (Надёжно «стереть» секреты из памяти Python нельзя — это честно
    # отмечено в docs/SECURITY.md; переменные просто выходят из области видимости.)

    data_cipher = AESGCM(data_key)
    temp_path = files_module.make_temp_path(destination)
    plain_bytes_done = 0
    try:
        with source.open("rb") as fin, temp_path.open("wb") as fout:
            fout.write(header.to_bytes())
            counter = 0
            # «Заглядывание вперёд» на один чанк: чтобы честно поставить
            # флаг LAST на настоящем последнем чанке (и правильно обработать
            # пустой файл и файл, кратный размеру чанка).
            current = fin.read(CHUNK_SIZE)
            while True:
                if counter > 0xFFFF_FFFF:
                    # Практически недостижимо (нужен файл >256 ТиБ), но ошибка
                    # должна быть нашим понятным исключением, а не struct.error.
                    raise InvalidFormatError("Файл слишком большой для формата SFP Lite (счётчик чанков переполнен).")
                files_module.check_cancelled(cancel_event)
                following = fin.read(CHUNK_SIZE)
                is_last = not following
                flags = FLAG_LAST if is_last else 0
                ciphertext = data_cipher.encrypt(
                    chunk_nonce(header.file_nonce_prefix, counter),
                    current,
                    header.chunk_aad(counter, flags),
                )
                fout.write(pack_chunk_header(counter, flags, len(ciphertext)))
                fout.write(ciphertext)
                plain_bytes_done += len(current)
                if on_bytes_progress is not None:
                    on_bytes_progress(plain_bytes_done)
                counter += 1
                if is_last:
                    break
                current = following

            if plain_bytes_done != original_size:
                raise InvalidFormatError(
                    "Файл изменился во время шифрования (прочитано байт не столько, "
                    "сколько было в начале). Закройте файл в других программах и повторите."
                )
            files_module.sync_open_file(fout)
        files_module.publish_temp_file(temp_path, destination, overwrite=overwrite)
    except BaseException:
        # Любой сбой (включая отмену пользователем) — временного файла нет,
        # «половинного» зашифрованного файла под настоящим именем тоже нет.
        files_module.cleanup_best_effort(temp_path)
        raise
    return destination


def encrypt_path(
    source: Path,
    output_dir: Path,
    public_key: X25519PublicKey,
    *,
    overwrite: bool = False,
    cancel_event: threading.Event | None = None,
    progress_cb: files_module.ProgressCallback | None = None,
    on_bytes_progress: BytesProgressCallback | None = None,
) -> files_module.BatchResult:
    """Зашифровать файл или всю папку (рекурсивно) в выбранный каталог результата.

    Для папки: структура каталогов повторяется в ``output_dir`` полностью,
    включая пустые подкаталоги; каждый файл получает суффикс ``.sfpl``.
    Исходная папка при этом не изменяется.
    """
    if source.is_file():
        jobs = [(source, output_dir / (source.name + ENCRYPTED_SUFFIX))]
    elif source.is_dir():
        files_module.ensure_output_outside_source(source, output_dir)
        files_module.mirror_directories(source, output_dir)
        jobs = []
        for path in files_module.collect_files(source):
            relative = path.relative_to(source)
            destination = output_dir / relative.parent / (relative.name + ENCRYPTED_SUFFIX)
            jobs.append((path, destination))
    else:
        raise SfpLiteError(f"Путь не найден или не является файлом/папкой: {source}")

    def handler(src: Path, dst: Path) -> None:
        encrypt_file(
            src,
            dst,
            public_key,
            overwrite=overwrite,
            cancel_event=cancel_event,
            on_bytes_progress=on_bytes_progress,
        )

    return files_module.run_batch(jobs, handler, cancel_event=cancel_event, progress_cb=progress_cb)


def encrypt_paths(
    sources: list[Path],
    output_dir: Path,
    public_key: X25519PublicKey,
    *,
    overwrite: bool = False,
    cancel_event: threading.Event | None = None,
    progress_cb: files_module.ProgressCallback | None = None,
    on_bytes_progress: BytesProgressCallback | None = None,
) -> files_module.BatchResult:
    """Зашифровать несколько выбранных файлов (и/или папок) в один каталог результата.

    Файлы кладутся плоско в ``output_dir`` с суффиксом ``.sfpl``; каждая папка
    обрабатывается рекурсивно под подкаталогом со своим именем. Если два файла
    из разных папок называются одинаково, второй честно получит ошибку
    «файл результата уже существует» в общем итоге — молчаливой перезаписи нет.
    """
    # Сначала честно считаем, сколько всего файлов предстоит: прогресс
    # «N из M» должен знать конечный M ещё до старта.
    total_jobs = 0
    for source in sources:
        if source.is_file():
            total_jobs += 1
        elif source.is_dir():
            total_jobs += len(files_module.collect_files(source))
        else:
            raise SfpLiteError(f"Путь не найден или не является файлом/папкой: {source}")

    combined = files_module.BatchResult()
    for source in sources:
        offset = len(combined.outcomes)

        def shifted_progress(done: int, _inner_total: int, current: Path, _offset: int = offset) -> None:
            if progress_cb is not None:
                progress_cb(_offset + done, total_jobs, current)

        if source.is_file():
            result = encrypt_path(
                source,
                output_dir,
                public_key,
                overwrite=overwrite,
                cancel_event=cancel_event,
                progress_cb=shifted_progress if progress_cb is not None else None,
                on_bytes_progress=on_bytes_progress,
            )
        else:
            result = encrypt_path(
                source,
                output_dir / source.name,
                public_key,
                overwrite=overwrite,
                cancel_event=cancel_event,
                progress_cb=shifted_progress if progress_cb is not None else None,
                on_bytes_progress=on_bytes_progress,
            )
        combined.outcomes.extend(result.outcomes)
    return combined
