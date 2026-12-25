#!/usr/bin/env python3
"""Браузерное демо SFP Lite: настоящие Encryptor/Decryptor через веб-страницу.

Запуск::

    pip install -e .
    python demo/server.py            # порт из DEMO_PORT или 8000, адрес 0.0.0.0

Как устроено демо (честно, без новых зависимостей — только стандартная
библиотека Python + ядро ``sfp_lite``):

* Страница (`demo/index.html`) отправляет файлы JSON-запросами
  (base64 внутри) на локальный сервер этого скрипта.
* Сервер выполняет ТЕ ЖЕ операции, что и настольные приложения:
  создание ключевой пары, шифрование открытым ключом в настоящий
  формат ``.sfpl``, расшифрование закрытым ключом и чтение legacy.
* Сервер **не хранит состояние между запросами**: приватный ключ
  приходит в запросе расшифрования из браузера (пользователь сам
  выбрал файл backup) и удаляется вместе с временной папкой после
  ответа. Пароли не логируются и не сохраняются.

Это демо для знакомства и проверки формата совместимым способом:
настоящие секреты гонять через чью-то демо-страницу не нужно —
для этого есть настольные приложения. Лимит одного запроса — 32 МиБ
(ограничение именно демо, не формата и не настольных программ).
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath

# Сервер лежит в demo/, а пакет sfp_lite — в корне проекта рядом с ней.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sfp_lite.decrypt_file import decrypt_path  # noqa: E402
from sfp_lite.encrypt_file import encrypt_file  # noqa: E402
from sfp_lite.errors import SfpLiteError  # noqa: E402
from sfp_lite.keys_private import (  # noqa: E402
    companion_public_path,
    generate_key_pair,
    load_private_key,
)
from sfp_lite.keys_public import format_fingerprint, load_public_key  # noqa: E402

MAX_REQUEST_BYTES = 32 * 1024 * 1024  # лимит демо-запроса (не настольной программы)
MAX_FILES = 100

INDEX_PATH = Path(__file__).resolve().parent / "index.html"


class DemoError(ValueError):
    """Понятная пользователю ошибка демо (текст уйдёт в JSON-ответ)."""


def _decode_files(items: object) -> list[tuple[str, bytes]]:
    """Проверить список файлов из JSON и распаковать base64 в байты.

    Каждый элемент: ``{"name": "папка/файл.txt", "data_b64": "..."}``.
    Путь обязан быть относительным и без ``..`` — иначе выход за
    временную папку должен быть невозможен по построению.
    """
    if not isinstance(items, list) or not items:
        raise DemoError("Не передано ни одного файла. Выберите файлы в форме выше.")
    if len(items) > MAX_FILES:
        raise DemoError(f"Слишком много файлов за один раз: максимум {MAX_FILES}.")
    decoded: list[tuple[str, bytes]] = []
    for item in items:
        if not isinstance(item, dict):
            raise DemoError("Некорректный элемент списка файлов.")
        raw_name = item.get("name") or item.get("path") or ""
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise DemoError("У одного из файлов пустое имя.")
        posix = PurePosixPath(_check_relative_path(raw_name))
        data_b64 = item.get("data_b64") or ""
        try:
            data = base64.b64decode(data_b64, validate=True)
        except Exception as exc:  # битый base64 от клиента — честная ошибка формы
            raise DemoError(f"Файл {posix.name} передан с ошибкой кодирования, попробуйте ещё раз.") from exc
        decoded.append((posix.as_posix(), data))
    return decoded


def _check_relative_path(raw_name: str) -> str:
    """Относительный путь без выхода наружу: только внутри временной папки демо."""
    posix = PurePosixPath(raw_name.replace("\\", "/"))
    if posix.is_absolute() or any(part in ("..", "") for part in posix.parts):
        raise DemoError(f"Недопустимое имя файла: {raw_name!r}. Пути вида ../ запрещены.")
    return posix.as_posix()


def _write_files(root: Path, files: list[tuple[str, bytes]]) -> list[Path]:
    """Записать переданные файлы во временную папку, сохранив относительные пути."""
    written: list[Path] = []
    for relative, data in files:
        destination = root / _check_relative_path(relative)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        written.append(destination)
    return written


def _zip_directory(root: Path) -> bytes:
    """Собрать zip из всех файлов папки (имена — относительные, с сохранением структуры)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            archive.write(path, arcname=path.relative_to(root).as_posix())
    return buffer.getvalue()


def _outcomes(result) -> list[dict]:  # type: ignore[no-untyped-def]
    """Сериализовать BatchResult ядра в JSON-совместимый список."""
    return [
        {
            "source": str(outcome.source.name),
            "destination": outcome.destination.name if outcome.destination else "",
            "ok": outcome.ok,
            "message": outcome.message,
        }
        for outcome in result.outcomes
    ]


def create_keypair(password: str) -> dict:
    """Создать демо-пару ключей: вернуть открытый PEM, backup закрытого и отпечаток."""
    if not password:
        raise DemoError("Пароль пустой. Придумайте пароль для закрытого ключа демо.")
    with tempfile.TemporaryDirectory(prefix="sfp-demo-keys-") as tmp:
        root = Path(tmp)
        private_path = root / "decryptor_private.pem"
        public_path = companion_public_path(private_path)
        try:
            fingerprint = generate_key_pair(password, private_path, public_path)
        except SfpLiteError as exc:
            raise DemoError(str(exc)) from exc
        return {
            "public_pem": public_path.read_text(encoding="utf-8"),
            "private_backup_b64": base64.b64encode(private_path.read_bytes()).decode("ascii"),
            "fingerprint": format_fingerprint(fingerprint),
        }


def encrypt_files(public_pem: str, files: list[tuple[str, bytes]]) -> dict:
    """Зашифровать файлы открытым ключом из PEM (как настольный Encryptor)."""
    if not public_pem or "PUBLIC KEY" not in public_pem:
        raise DemoError("Не задан открытый ключ (PEM). Создайте пару ключей выше или вставьте PEM.")
    with tempfile.TemporaryDirectory(prefix="sfp-demo-enc-") as tmp:
        root = Path(tmp)
        input_dir = root / "in"
        output_dir = root / "out"
        input_dir.mkdir()
        public_path = root / "public.pem"
        public_path.write_text(public_pem, encoding="utf-8")
        try:
            public_key = load_public_key(public_path)  # отвергнет закрытый ключ и small-order
        except SfpLiteError as exc:
            raise DemoError(str(exc)) from exc
        sources = _write_files(input_dir, files)
        outcomes: list[dict] = []
        for source in sources:
            relative = source.relative_to(input_dir)
            destination = output_dir / relative.parent / (relative.name + ".sfpl")
            try:
                encrypt_file(source, destination, public_key)
            except SfpLiteError as exc:
                outcomes.append({"source": relative.as_posix(), "destination": "", "ok": False, "message": str(exc)})
            else:
                outcomes.append(
                    {
                        "source": relative.as_posix(),
                        "destination": (relative.parent / (relative.name + ".sfpl")).as_posix(),
                        "ok": True,
                        "message": "",
                    }
                )
        if not any(item["ok"] for item in outcomes):
            first = next(item["message"] for item in outcomes)
            raise DemoError(f"Шифрование не удалось ни для одного файла. Первая ошибка: {first}")
        return {"zip_b64": base64.b64encode(_zip_directory(output_dir)).decode("ascii"), "outcomes": outcomes}


def decrypt_files(
    private_backup_b64: str | None,
    password: str | None,
    legacy_password: str | None,
    files: list[tuple[str, bytes]],
) -> dict:
    """Расшифровать файлы закрытым ключом из backup (и/или legacy-паролем)."""
    with tempfile.TemporaryDirectory(prefix="sfp-demo-dec-") as tmp:
        root = Path(tmp)
        input_dir = root / "in"
        output_dir = root / "out"
        input_dir.mkdir()
        sources = _write_files(input_dir, files)

        private_key = None
        if private_backup_b64:
            if not password:
                raise DemoError("Для закрытого ключа нужен пароль. Введите пароль от backup-файла.")
            try:
                backup_bytes = base64.b64decode(private_backup_b64, validate=True)
            except Exception as exc:
                raise DemoError("Файл закрытого ключа передан с ошибкой кодирования.") from exc
            private_path = root / "decryptor_private.pem"
            private_path.write_bytes(backup_bytes)
            with contextlib.suppress(OSError):
                os.chmod(private_path, 0o600)
            try:
                private_key = load_private_key(private_path, password)
            except SfpLiteError as exc:
                raise DemoError(str(exc)) from exc

        try:
            if len(sources) == 1 and sources[0].parent == input_dir:
                result = decrypt_path(sources[0], output_dir, private_key, legacy_password=legacy_password or None)
            else:
                result = decrypt_path(input_dir, output_dir, private_key, legacy_password=legacy_password or None)
        except SfpLiteError as exc:
            # Пакетный путь обычно собирает ошибки по файлам сам; сюда доходит
            # только общая/host-овая причина (например, битый заголовок одиночного файла).
            raise DemoError(str(exc)) from exc

        outcomes = _outcomes(result)
        if not any(item["ok"] for item in outcomes):
            first = next((item["message"] for item in outcomes if item["message"]), "нет файлов-кандидатов")
            raise DemoError(f"Расшифрование не удалось ни для одного файла. Первая ошибка: {first}")
        return {"zip_b64": base64.b64encode(_zip_directory(output_dir)).decode("ascii"), "outcomes": outcomes}


def handle_api(kind: str, payload: dict) -> dict:
    """Единый вход API для HTTP-обработчика и тестов (без HTTP)."""
    if kind == "keypair":
        return create_keypair(str(payload.get("password") or ""))
    if kind == "encrypt":
        return encrypt_files(str(payload.get("public_pem") or ""), _decode_files(payload.get("files")))
    if kind == "decrypt":
        return decrypt_files(
            (str(payload["private_backup_b64"]) if payload.get("private_backup_b64") else None),
            (str(payload["password"]) if payload.get("password") else None),
            (str(payload["legacy_password"]) if payload.get("legacy_password") else None),
            _decode_files(payload.get("files")),
        )
    raise DemoError(f"Неизвестная операция демо: {kind}")


class DemoHandler(BaseHTTPRequestHandler):
    """HTTP-обработчик демо: статика из index.html + три JSON-операции."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - имя диктует базовый класс
        # В stdout идут только метод/путь/код — никогда содержимое и секреты.
        sys.stderr.write(f"{self.command} {self.path} -> {format % args}\n")

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - имя диктует базовый класс
        if self.path in ("/", "/index.html"):
            try:
                body = INDEX_PATH.read_bytes()
            except OSError:
                self._send_json(500, {"ok": False, "error": "Не найден файл страницы демо (demo/index.html)."})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/health":
            self._send_json(200, {"ok": True, "app": "SFP Lite web demo"})
            return
        if self.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        self._send_json(404, {"ok": False, "error": "Не найдено."})

    def do_POST(self) -> None:  # noqa: N802 - имя диктует базовый класс
        routes = {
            "/api/keypair/create": "keypair",
            "/api/encrypt": "encrypt",
            "/api/decrypt": "decrypt",
        }
        kind = routes.get(self.path)
        if kind is None:
            self._send_json(404, {"ok": False, "error": "Неизвестный адрес демо."})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_REQUEST_BYTES:
            self._send_json(413, {"ok": False, "error": "Запрос пустой или больше лимита демо (32 МиБ)."})
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            result = handle_api(kind, payload)
        except DemoError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return
        except (ValueError, UnicodeDecodeError):
            self._send_json(400, {"ok": False, "error": "Некорректный JSON-запрос."})
            return
        self._send_json(200, {"ok": True, **result})


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError, OSError):
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    port = int(os.environ.get("DEMO_PORT") or (sys.argv[1] if len(sys.argv) > 1 else "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), DemoHandler)
    print(f"SFP Lite web demo: http://0.0.0.0:{port}/  (Ctrl+C — остановить)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nДемо остановлено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
