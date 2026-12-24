"""Точка входа приложения SFP Lite Decryptor (только расшифрование).

Только здесь живут закрытый ключ и старые форматы. Команды::

    sfp-lite-decryptor init [--force]                 # создать ключевую пару
    sfp-lite-decryptor export-public DEST [--force]   # отдать открытый ключ Encryptor-у
    sfp-lite-decryptor fingerprint
    sfp-lite-decryptor backup DEST [--force]
    sfp-lite-decryptor restore BACKUP [--force]
    sfp-lite-decryptor change-password
    sfp-lite-decryptor decrypt SOURCE -o OUTPUT_DIR [--overwrite]
    sfp-lite-decryptor gui

Пароль лучше передавать не аргументом (он виден в истории shell), а через
переменную окружения: `--password-env SFP_LITE_PASSWORD` (это значение
по умолчанию) — или просто ввести в интерактивном приглашении.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from .app_paths import decryptor_private_key_path
from .decrypt_file import decrypt_path
from .errors import KeyFileError, SfpLiteError
from .files import collect_files
from .format import FileKind, sniff_file_kind
from .keys_private import (
    backup_private_key,
    change_private_key_password,
    companion_public_path,
    generate_key_pair,
    load_private_key,
    restore_private_key,
)
from .keys_public import (
    fingerprint_of,
    format_fingerprint,
    load_public_key,
    save_public_key,
)
from .logging_utils import setup_logging


def _resolve_password(explicit: str | None, env_var: str | None, *, prompt: str | None, confirm: bool = False) -> str:
    """Взять пароль: аргумент → переменная окружения → интерактивный ввод.

    Аргумент существует для автоматизации и тестов; для человека предпочтительнее
    переменная окружения или ввод без эха.
    """
    if explicit:
        return explicit
    if env_var:
        value = os.environ.get(env_var, "")
        if value:
            return value
    if prompt and sys.stdin.isatty():
        value = getpass.getpass(prompt)
        if confirm:
            repeated = getpass.getpass("Повторите пароль: ")
            if value != repeated:
                raise KeyFileError("Пароли не совпадают.")
        return value
    raise KeyFileError(
        "Не задан пароль. Укажите --password, переменную окружения "
        f"{env_var or '<имя переменной>'} или запускайте в терминале для ввода пароля."
    )


def _private_path(args: argparse.Namespace) -> Path:
    return getattr(args, "private_key", None) or decryptor_private_key_path()


def _cmd_init(args: argparse.Namespace) -> int:
    password = _resolve_password(
        args.password, args.password_env, prompt="Придумайте пароль для закрытого ключа: ", confirm=True
    )
    private_path = _private_path(args)
    public_path = companion_public_path(private_path)
    fingerprint = generate_key_pair(password, private_path, public_path, overwrite=args.force)
    print(f"Ключевая пара создана: {private_path}")
    print(f"Отпечаток открытого ключа: {format_fingerprint(fingerprint)}")
    print("Далее: export-public, затем передайте открытый ключ в Encryptor (import-public).")
    print("Сделайте backup закрытого ключа и храните его отдельно. Без пароля ключ не восстановить.")
    return 0


def _cmd_export_public(args: argparse.Namespace) -> int:
    private_path = _private_path(args)
    companion = companion_public_path(private_path)
    if companion.is_file():
        public_key = load_public_key(companion)
    else:
        password = _resolve_password(args.password, args.password_env, prompt="Пароль закрытого ключа: ")
        public_key = load_private_key(private_path, password).public_key()
    save_public_key(public_key, args.destination, overwrite=args.force)
    print(f"Открытый ключ экспортирован: {args.destination}")
    print(f"Отпечаток: {format_fingerprint(fingerprint_of(public_key))}")
    return 0


def _cmd_fingerprint(args: argparse.Namespace) -> int:
    private_path = _private_path(args)
    companion = companion_public_path(private_path)
    if companion.is_file():
        print(format_fingerprint(fingerprint_of(load_public_key(companion))))
        return 0
    password = _resolve_password(args.password, args.password_env, prompt="Пароль закрытого ключа: ")
    key = load_private_key(private_path, password)
    print(format_fingerprint(fingerprint_of(key.public_key())))
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    backup_private_key(_private_path(args), args.destination, overwrite=args.force)
    print(f"Резервная копия (зашифрованная паролем) сохранена: {args.destination}")
    print("Храните её отдельно от основного ключа. Пароль всё равно нужен при восстановлении.")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    password = _resolve_password(args.password, args.password_env, prompt="Пароль закрытого ключа: ")
    private_path = _private_path(args)
    fingerprint = restore_private_key(
        args.source,
        password,
        private_path,
        companion_public_path(private_path),
        overwrite=args.force,
    )
    print(f"Закрытый ключ восстановлен: {private_path}")
    print(f"Отпечаток: {format_fingerprint(fingerprint)}")
    return 0


def _cmd_change_password(args: argparse.Namespace) -> int:
    old_password = _resolve_password(args.old_password, args.old_password_env, prompt="Текущий пароль: ")
    new_password = _resolve_password(args.new_password, args.new_password_env, prompt="Новый пароль: ", confirm=True)
    fingerprint = change_private_key_password(_private_path(args), old_password, new_password)
    print(f"Пароль изменён. Отпечаток ключа прежний: {format_fingerprint(fingerprint)}")
    return 0


def _needs_private_key(source: Path) -> bool:
    """Нужен ли закрытый ключ для этого источника (есть ли файлы нового формата)?"""
    try:
        if source.is_file():
            return sniff_file_kind(source) is FileKind.SFPLITE
        if source.is_dir():
            return any(p.is_file() and sniff_file_kind(p) is FileKind.SFPLITE for p in collect_files(source))
    except OSError:
        return False
    return False


def _cmd_decrypt(args: argparse.Namespace, logger) -> int:  # type: ignore[no-untyped-def]
    private_path = _private_path(args)
    private_key = None
    if _needs_private_key(args.source):
        if not private_path.is_file():
            raise KeyFileError(
                f"Закрытый ключ не найден: {private_path}. Сначала выполните "
                "`sfp-lite-decryptor init` или restore из резервной копии."
            )
        password = _resolve_password(args.password, args.password_env, prompt="Пароль закрытого ключа: ")
        private_key = load_private_key(private_path, password)

    legacy_password: str | None = None
    if args.legacy_password:
        legacy_password = args.legacy_password
    elif args.legacy_password_env and os.environ.get(args.legacy_password_env):
        legacy_password = os.environ[args.legacy_password_env]

    logger.info("Начало расшифрования: %s", args.source)

    def progress(done: int, total: int, current: Path) -> None:
        print(f"[{done}/{total}] {current}")

    try:
        result = decrypt_path(
            args.source,
            args.output_dir,
            private_key,
            legacy_password=legacy_password,
            overwrite=args.overwrite,
            progress_cb=progress,
        )
    except KeyboardInterrupt:
        print("\nРасшифрование отменено пользователем. Уже готовые файлы остались, временных файлов нет.")
        return 130

    for outcome in result.outcomes:
        if not outcome.ok:
            print(f"ОШИБКА: {outcome.source} -> {outcome.destination}: {outcome.message}", file=sys.stderr)
    print(f"Готово: успешно {len(result.succeeded)} из {result.total}; ошибок: {len(result.failed)}.")
    logger.info("Расшифрование завершено: успешно %s из %s", len(result.succeeded), result.total)
    if result.failed:
        print("Операция завершена НЕ полностью: есть ошибки выше.")
        return 1
    return 0


def _run_gui() -> int:
    from .gui_decryptor import main as gui_main

    return gui_main()


def _add_password_args(parser: argparse.ArgumentParser, prefix: str = "") -> None:
    """Добавить обычные опции пароля (--password / --password-env)."""
    flag = f"--{prefix}password" if prefix else "--password"
    env_flag = f"--{prefix}password-env" if prefix else "--password-env"
    parser.add_argument(flag, default=None, help="Пароль (лучше через переменную окружения)")
    parser.add_argument(
        env_flag,
        default="SFP_LITE_PASSWORD",
        help="Имя переменной окружения с паролем (по умолчанию SFP_LITE_PASSWORD)",
    )


def _add_private_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--private-key",
        type=Path,
        default=None,
        help="Файл закрытого ключа (по умолчанию в каталоге данных Decryptor)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Собрать разбор аргументов командной строки Decryptor."""
    parser = argparse.ArgumentParser(
        prog="sfp-lite-decryptor",
        description="SFP Lite Decryptor: только расшифрование закрытым ключом (+ чтение старых форматов).",
    )
    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Создать новую ключевую пару")
    _add_private_arg(p_init)
    _add_password_args(p_init)
    p_init.add_argument("--force", action="store_true", help="Заменить существующие файлы ключей")

    p_export = sub.add_parser("export-public", help="Экспортировать открытый ключ для Encryptor")
    p_export.add_argument("destination", type=Path)
    _add_private_arg(p_export)
    _add_password_args(p_export)
    p_export.add_argument("--force", action="store_true", help="Перезаписать файл назначения")

    p_fp = sub.add_parser("fingerprint", help="Показать отпечаток ключа")
    _add_private_arg(p_fp)
    _add_password_args(p_fp)

    p_backup = sub.add_parser("backup", help="Резервная копия зашифрованного закрытого ключа")
    p_backup.add_argument("destination", type=Path)
    _add_private_arg(p_backup)
    p_backup.add_argument("--force", action="store_true", help="Перезаписать копию")

    p_restore = sub.add_parser("restore", help="Восстановить закрытый ключ из копии")
    p_restore.add_argument("source", type=Path, help="Файл резервной копии")
    _add_private_arg(p_restore)
    _add_password_args(p_restore)
    p_restore.add_argument("--force", action="store_true", help="Заменить текущий ключ")

    p_change = sub.add_parser("change-password", help="Сменить пароль закрытого ключа")
    _add_private_arg(p_change)
    _add_password_args(p_change, prefix="old-")
    _add_password_args(p_change, prefix="new-")

    p_dec = sub.add_parser("decrypt", help="Расшифровать файл или папку")
    p_dec.add_argument("source", type=Path, help="Зашифрованный файл или папка")
    p_dec.add_argument("-o", "--output-dir", type=Path, required=True, help="Куда положить восстановленное")
    _add_private_arg(p_dec)
    _add_password_args(p_dec)
    p_dec.add_argument("--legacy-password", default=None, help="Пароль старого формата SFP/SFA")
    p_dec.add_argument(
        "--legacy-password-env",
        default="SFP_LITE_LEGACY_PASSWORD",
        help="Переменная окружения с паролем старого формата (по умолчанию SFP_LITE_LEGACY_PASSWORD)",
    )
    p_dec.add_argument("--overwrite", action="store_true", help="Разрешить перезапись существующих файлов")

    sub.add_parser("gui", help="Открыть графическое окно")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI/GUI точка входа Decryptor. Возвращает код возврата процесса."""
    logger = setup_logging("decryptor")
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list:
        return _run_gui()

    parser = build_parser()
    args = parser.parse_args(args_list)
    try:
        if args.command == "init":
            return _cmd_init(args)
        if args.command == "export-public":
            return _cmd_export_public(args)
        if args.command == "fingerprint":
            return _cmd_fingerprint(args)
        if args.command == "backup":
            return _cmd_backup(args)
        if args.command == "restore":
            return _cmd_restore(args)
        if args.command == "change-password":
            return _cmd_change_password(args)
        if args.command == "decrypt":
            return _cmd_decrypt(args, logger)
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
