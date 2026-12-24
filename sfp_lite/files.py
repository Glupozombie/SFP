"""Общие файловые операции: временные файлы, атомарная публикация, пакетная обработка.

Главные обещания этого модуля пользователю:

1. **Ничего не перезаписываем случайно.** Если файл результата уже есть,
   операция останавливается с ошибкой DestinationExistsError, пока явно
   не разрешили перезапись.
2. **Никогда не публикуем полуготовый файл.** Данные сначала пишутся во
   временный файл с «говорящим» временным именем (``.имя.part-XXXX``),
   полностью записываются и сбрасываются на диск (fsync), и только потом
   одним атомарным действием появляются под настоящим именем. Если что-то
   пошло не так — временный файл удаляется, готового «ложного» файла нет.
3. **Исходные файлы не трогаем.** Этот модуль их никогда не удаляет
   и не перезаписывает.

Атомарная публикация без перезаписи делается через жёсткую ссылку
(``os.link``): она либо создаёт файл результата целиком, либо падает
с FileExistsError, если имя уже занято. Гонки «проверил — записал» нет.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .errors import DestinationExistsError, OperationCancelledError, SfpLiteError

# Колбэк прогресса пакетной обработки: (готово файлов, всего файлов, текущий путь)
ProgressCallback = Callable[[int, int, Path], None]
# Обработчик одного файла в пакетной обработке: (источник, назначение) -> None
FileHandler = Callable[[Path, Path], None]


@dataclass(frozen=True)
class FileOutcome:
    """Итог обработки одного файла. Пакетная операция никогда не «заявляет успех», если есть хотя бы один плохой исход."""

    source: Path
    destination: Path | None
    ok: bool
    message: str = ""


@dataclass
class BatchResult:
    """Итог пакетной обработки целой папки."""

    outcomes: list[FileOutcome] = field(default_factory=list)

    @property
    def succeeded(self) -> list[FileOutcome]:
        return [o for o in self.outcomes if o.ok]

    @property
    def failed(self) -> list[FileOutcome]:
        return [o for o in self.outcomes if not o.ok]

    @property
    def total(self) -> int:
        return len(self.outcomes)

    @property
    def is_full_success(self) -> bool:
        """Успех всей операции — только если обработаны ВСЕ файлы."""
        return self.total > 0 and not self.failed


def check_cancelled(cancel_event: threading.Event | None) -> None:
    """Если пользователь нажал «Отмена» — остановиться чисто.

    Вызывается между чанками и между файлами: отмена не ломает уже
    опубликованные результаты и не оставляет временные файлы
    (их удаление — обязанность вызывающего кода в его ``finally``).
    """
    if cancel_event is not None and cancel_event.is_set():
        raise OperationCancelledError("Операция отменена пользователем.")


def make_temp_path(destination: Path) -> Path:
    """Придумать свободное имя временного файла рядом с назначением.

    Временный файл лежит в той же папке, что и результат: только так
    атомарная публикация (link/replace) работает на одном томе.
    """
    for _ in range(100):
        candidate = destination.with_name(f".{destination.name}.part-{secrets.token_hex(6)}")
        if not candidate.exists():
            return candidate
    raise SfpLiteError(f"Не удалось подобрать временное имя рядом с {destination}.")


def cleanup_best_effort(path: Path) -> None:
    """Удалить временный файл «по возможности» (ошибки молча игнорируем)."""
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def sync_open_file(stream) -> None:  # type: ignore[no-untyped-def]
    """Сбросить буферы и насильно записать данные на диск (fsync)."""
    stream.flush()
    os.fsync(stream.fileno())


def publish_temp_file(temp_path: Path, destination: Path, *, overwrite: bool = False) -> None:
    """Опубликовать готовый временный файл под настоящим именем.

    Args:
        temp_path: полностью записанный временный файл.
        destination: желаемое имя результата.
        overwrite: разрешена ли замена существующего файла.

    Raises:
        DestinationExistsError: назначение занято и перезапись не разрешена.
            Временный файл при этом НЕ удаляется вызывающим кодом автоматически —
            вызывающий обязан вызвать cleanup_best_effort в своём except.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    if overwrite:
        os.replace(temp_path, destination)
        return

    if destination.exists():
        raise DestinationExistsError(
            f"Файл результата уже существует: {destination}. Выберите другое имя/папку или явно разрешите перезапись."
        )
    try:
        os.link(temp_path, destination)  # атомарно: или создан целиком, или FileExistsError
    except FileExistsError as exc:
        raise DestinationExistsError(
            f"Файл результата уже существует: {destination}. Выберите другое имя/папку или явно разрешите перезапись."
        ) from exc
    except OSError as exc:
        # Файловая система не умеет жёсткие ссылки (например, старая FAT-флэшка).
        # Прежний вариант «проверить exists() и затем сделать os.replace» здесь
        # НЕбезопасен: между проверкой и заменой другой процесс успевает создать
        # файл, и мы молча его перезапишем. Поэтому честно отказываем: пользователь
        # может выбрать папку на файловой системе с поддержкой жёстких ссылок
        # (обычные NTFS/APFS/ext4 такую операцию поддерживают).
        raise SfpLiteError(
            f"Не удалось безопасно опубликовать файл {destination}: файловая система не поддерживает "
            "атомарное создание без перезаписи (жёсткие ссылки). Выберите другую папку результата "
            "(например, на обычном диске NTFS/APFS/ext4) или явно разрешите перезапись (--overwrite)."
        ) from exc
    cleanup_best_effort(temp_path)


def collect_files(root: Path) -> list[Path]:
    """Собрать все обычные файлы папки рекурсивно, в устойчивом порядке.

    Символьные ссылки пропускаются: следовать за ними наружу из папки,
    которую выбрал пользователь, было бы сюрпризом (и потенциальной дырой).
    """
    found = [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]
    return sorted(found, key=lambda p: p.relative_to(root).as_posix())


def mirror_directories(source_root: Path, output_root: Path) -> None:
    """Создать в папке результата ту же структуру папок, включая пустые.

    Пустые подкаталоги оригинала в SFP Lite не теряются: структура
    сохраняется полностью, а не «только там, где есть файлы».
    """
    output_root.mkdir(parents=True, exist_ok=True)
    for path in sorted(source_root.rglob("*"), key=lambda p: p.as_posix()):
        if path.is_dir() and not path.is_symlink():
            (output_root / path.relative_to(source_root)).mkdir(parents=True, exist_ok=True)


def run_batch(
    jobs: list[tuple[Path, Path]],
    handler: FileHandler,
    *,
    cancel_event: threading.Event | None = None,
    progress_cb: ProgressCallback | None = None,
) -> BatchResult:
    """Обработать список файлов по одному, собирая честный итог по каждому.

    Один плохой файл не прерывает остальные: его ошибка записывается
    в итог, а обработка продолжается. Отмена пользователя, наоборот,
    прерывает пакет сразу — но уже опубликованные файлы остаются,
    а текущий временный файл убирает сам обработчик.

    Args:
        jobs: пары (исходный путь, путь назначения).
        handler: функция обработки одного файла; при успехе обязана
            опубликовать результат сама (см. ``publish_temp_file``).
        cancel_event: флаг отмены (обычно из GUI/CLI).
        progress_cb: вызывается после каждого завершённого файла.

    Returns:
        BatchResult с исходом по каждому файлу.

    Raises:
        OperationCancelledError: пользователь отменил операцию.
    """
    result = BatchResult()
    total = len(jobs)
    for source, destination in jobs:
        check_cancelled(cancel_event)
        try:
            handler(source, destination)
        except OperationCancelledError:
            done_ok = len(result.succeeded)
            raise OperationCancelledError(
                f"Операция отменена пользователем. Успешно обработано файлов: {done_ok} из {total}."
            ) from None
        except (SfpLiteError, OSError) as exc:
            result.outcomes.append(FileOutcome(source=source, destination=destination, ok=False, message=str(exc)))
        else:
            result.outcomes.append(FileOutcome(source=source, destination=destination, ok=True))
        if progress_cb is not None:
            progress_cb(len(result.outcomes), total, source)
    return result


def sha256_file(path: Path) -> str:
    """Потоково посчитать SHA-256 файла (для сравнения исходного и восстановленного)."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def ensure_output_outside_source(source: Path, output_dir: Path) -> None:
    """Запретить папку результата внутри исходной папки (и наоборот).

    Иначе шифрование папки «сама в себя» породило бы вложенные копии
    и зацикленную обработку свежесозданных файлов.
    """
    src_resolved = source.resolve()
    out_resolved = output_dir.resolve()
    if out_resolved == src_resolved or src_resolved in out_resolved.parents:
        raise SfpLiteError(
            "Папка результата не может находиться внутри исходной папки. "
            "Выберите отдельную папку для зашифрованных/расшифрованных файлов."
        )
    if out_resolved in src_resolved.parents:
        raise SfpLiteError(
            "Исходная папка не может находиться внутри папки результата. Выберите другую папку результата."
        )
