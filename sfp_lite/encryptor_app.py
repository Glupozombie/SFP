"""Точка входа приложения SFP Lite Encryptor (только шифрование).

Это приложение знает только ОТКРЫТЫЙ ключ получателя. Оно не импортирует
модули Decryptor и не имеет доступа к закрытому ключу: граница проверяется
автоматическим тестом ``tests/test_encryptor_boundary.py``.

Запуск без аргументов открывает графическое окно. Команды командной строки::

    sfp-lite-encryptor import-public public.pem [--force]
    sfp-lite-encryptor fingerprint [--public-key PATH]
    sfp-lite-encryptor encrypt SOURCE [SOURCE ...] -o OUTPUT_DIR [--overwrite]
    sfp-lite-encryptor gui
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .app_paths import encryptor_public_key_path
from .encrypt_file import encrypt_path, encrypt_paths
from .errors import SfpLiteError
from .keys_public import fingerprint_of, format_fingerprint, import_public_key, load_public_key
from .logging_utils import setup_logging


def _load_configured_public_key(explicit_path: Path | None):  # type: ignore[no-untyped-def]
    """Загрузить открытый ключ: явный путь или установленный в Encryptor."""
    path = explicit_path or encryptor_public_key_path()
    if not path.is_file():
        raise SfpLiteError(
            f"Открытый ключ не установлен: {path}. Сначала выполните "
            "`sfp-lite-encryptor import-public <файл открытого ключа>`. "
            "Открытый ключ экспортируется из Decryptor командой export-public."
        )
    return load_public_key(path)


def _print_batch_summary(result) -> int:  # type: ignore[no-untyped-def]
    """Напечатать честный итог пакетной обработки и вернуть код возврата."""
    for outcome in result.outcomes:
        if not outcome.ok:
            print(f"ОШИБКА: {outcome.source} -> {outcome.destination}: {outcome.message}", file=sys.stderr)
    print(f"Готово: успешно {len(result.succeeded)} из {result.total}; ошибок: {len(result.failed)}.")
    if result.failed:
        print("Операция завершена НЕ полностью: есть ошибки выше. Не считайте папку готовой.")
        return 1
    return 0


def _cmd_import_public(args: argparse.Namespace) -> int:
    fingerprint = import_public_key(args.source, encryptor_public_key_path(), overwrite=args.force)
    print(f"Открытый ключ установлен. Отпечаток: {format_fingerprint(fingerprint)}")
    print("Сверьте этот отпечаток с Decryptor: они должны совпадать.")
    return 0


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    public_key = _load_configured_public_key(args.public_key)
    print(format_fingerprint(fingerprint_of(public_key)))
    return 0


def _cmd_encrypt(args: argparse.Namespace, logger) -> int:  # type: ignore[no-untyped-def]
    public_key = _load_configured_public_key(args.public_key)
    logger.info("Начало шифрования: %s", ", ".join(str(p) for p in args.sources))

    def progress(done: int, total: int, current: Path) -> None:
        print(f"[{done}/{total}] {current}")

    try:
        if len(args.sources) == 1:
            # Один источник — прежняя семантика: содержимое папки прямо в output_dir.
            result = encrypt_path(
                args.sources[0],
                args.output_dir,
                public_key,
                overwrite=args.overwrite,
                progress_cb=progress,
            )
        else:
            result = encrypt_paths(
                args.sources,
                args.output_dir,
                public_key,
                overwrite=args.overwrite,
                progress_cb=progress,
            )
    except KeyboardInterrupt:
        print("\nШифрование отменено пользователем. Уже готовые файлы остались, временных файлов нет.")
        return 130
    logger.info("Шифрование завершено: успешно %s из %s", len(result.succeeded), result.total)
    return _print_batch_summary(result)


def _run_gui() -> int:
    """Открыть графическое окно (tkinter импортируется только здесь)."""
    from .gui_encryptor import main as gui_main

    return gui_main()


def build_parser() -> argparse.ArgumentParser:
    """Собрать разбор аргументов командной строки Encryptor."""
    parser = argparse.ArgumentParser(
        prog="sfp-lite-encryptor",
        description="SFP Lite Encryptor: только шифрование файлов открытым ключом получателя.",
    )
    sub = parser.add_subparsers(dest="command")

    p_import = sub.add_parser("import-public", help="Установить открытый ключ получателя")
    p_import.add_argument("source", type=Path, help="PEM-файл открытого ключа из Decryptor")
    p_import.add_argument("--force", action="store_true", help="Заменить уже установленный ключ")

    p_fp = sub.add_parser("fingerprint", help="Показать отпечаток установленного открытого ключа")
    p_fp.add_argument("--public-key", type=Path, default=None, help="Другой файл открытого ключа")

    p_enc = sub.add_parser("encrypt", help="Зашифровать файл(ы) или папку")
    p_enc.add_argument(
        "sources",
        type=Path,
        nargs="+",
        help="Исходный файл, несколько файлов или папка",
    )
    p_enc.add_argument("-o", "--output-dir", type=Path, required=True, help="Куда положить .sfpl")
    p_enc.add_argument("--public-key", type=Path, default=None, help="Открытый ключ (по умолчанию установленный)")
    p_enc.add_argument("--overwrite", action="store_true", help="Разрешить перезапись существующих .sfpl")

    sub.add_parser("gui", help="Открыть графическое окно")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI/GUI точка входа Encryptor. Возвращает код возврата процесса."""
    logger = setup_logging("encryptor")
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        return _run_gui()

    parser = build_parser()
    args = parser.parse_args(args_list)
    try:
        if args.command == "import-public":
            return _cmd_import_public(args)
        if args.command == "fingerprint":
            return _cmd_fingerprint(args)
        if args.command == "encrypt":
            return _cmd_encrypt(args, logger)
        if args.command == "gui":
            return _run_gui()
        parser.print_help()
        return 2
    except SfpLiteError as exc:
        logger.error("%s", exc)
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
