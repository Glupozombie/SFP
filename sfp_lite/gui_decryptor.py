"""Графическое окно SFP Lite Decryptor (только расшифрование).

Как и в Encryptor, тяжёлая работа идёт в рабочем потоке, а виджеты Tk
обновляются только из главного потока через очередь событий.
Пароли набираются в диалогах главного потока и никогда не пишутся
в журнал и не отображаются обратно.
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

from .app_paths import decryptor_private_key_path
from .decrypt_file import decrypt_path
from .decryptor_app import _needs_private_key
from .errors import KeyFileError, SfpLiteError
from .keys_private import (
    backup_private_key,
    change_private_key_password,
    companion_public_path,
    generate_key_pair,
    load_private_key,
    restore_private_key,
)
from .keys_public import fingerprint_of, format_fingerprint, load_public_key, save_public_key


def _short(text: str, limit: int = 900) -> str:
    return text if len(text) <= limit else text[:limit] + "\n…(список обрезан)"


class DecryptorGui:
    """Окно дешифратора: управление ключевой парой и расшифрование файлов."""

    def __init__(self, root: tk.Tk | None = None) -> None:
        self.root = root or tk.Tk()
        self.root.title("SFP Lite Decryptor — только расшифрование")
        self.root.geometry("800x560")
        self.events: queue.Queue = queue.Queue()
        self.cancel_event = threading.Event()
        self._worker: threading.Thread | None = None

        self._build_ui()
        self._refresh_key_status()
        self.root.after(100, self._poll_events)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # --- Интерфейс ---------------------------------------------------------
    def _build_ui(self) -> None:
        tk.Label(self.root, text="SFP Lite Decryptor: только расшифрование.", font=("Segoe UI", 13, "bold")).pack(
            anchor="w", padx=10, pady=6
        )
        tk.Label(self.root, text="Закрытый ключ хранится только здесь и только под паролем.").pack(
            anchor="w", padx=10, pady=6
        )

        self.key_status = tk.StringVar(value="Ключ: …")
        tk.Label(self.root, textvariable=self.key_status, justify="left", wraplength=760).pack(
            anchor="w", padx=10, pady=6
        )

        key_buttons = tk.Frame(self.root)
        key_buttons.pack(anchor="w", padx=10, pady=6)
        specs = [
            ("Создать пару ключей…", self._create_pair),
            ("Экспорт открытого ключа…", self._export_public),
            ("Резервная копия закрытого…", self._backup),
            ("Восстановить из копии…", self._restore),
            ("Сменить пароль…", self._change_password),
        ]
        self.key_btns: list[ttk.Button] = []
        for index, (label, command) in enumerate(specs):
            button = ttk.Button(key_buttons, text=label, command=command)
            button.grid(row=index // 3, column=index % 3, padx=(0, 8), pady=3, sticky="w")
            self.key_btns.append(button)

        actions = tk.Frame(self.root)
        actions.pack(anchor="w", padx=10, pady=6)
        self.file_btn = ttk.Button(actions, text="Расшифровать файл…", command=lambda: self._choose_and_start(False))
        self.file_btn.pack(side="left", padx=(0, 8))
        self.folder_btn = ttk.Button(actions, text="Расшифровать папку…", command=lambda: self._choose_and_start(True))
        self.folder_btn.pack(side="left", padx=(0, 8))
        self.cancel_btn = ttk.Button(actions, text="Отмена", command=self._cancel, state="disabled")
        self.cancel_btn.pack(side="left")

        self.overwrite_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.root,
            text="Разрешить перезапись существующих восстановленных файлов",
            variable=self.overwrite_var,
        ).pack(anchor="w", padx=10, pady=6)

        self.progress_var = tk.DoubleVar(value=0.0)
        ttk.Progressbar(self.root, variable=self.progress_var, maximum=100).pack(fill="x", padx=10, pady=6)
        self.status_var = tk.StringVar(value="Готов к работе.")
        tk.Label(self.root, textvariable=self.status_var).pack(anchor="w", padx=10, pady=6)

        self.log_text = scrolledtext.ScrolledText(self.root, height=12, state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=10, pady=6)

    def _append_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _refresh_key_status(self) -> None:
        private_path = decryptor_private_key_path()
        companion = companion_public_path(private_path)
        if not private_path.is_file():
            self.key_status.set("Закрытый ключ не создан. Нажмите «Создать пару ключей…».")
            return
        if companion.is_file():
            try:
                fingerprint = fingerprint_of(load_public_key(companion))
                self.key_status.set(
                    f"Закрытый ключ: {private_path}\nОтпечаток открытого ключа: {format_fingerprint(fingerprint)}"
                )
                return
            except SfpLiteError:
                pass
        self.key_status.set(f"Закрытый ключ: {private_path} (отпечаток — после ввода пароля)")

    # --- Диалоги паролей (главный поток) -----------------------------------
    def _ask_password(self, title: str, prompt: str) -> str | None:
        value = simpledialog.askstring(title, prompt, show="*", parent=self.root)
        return value or None

    def _ask_new_password(self) -> str | None:
        first = self._ask_password("Новый пароль", "Придумайте пароль для закрытого ключа:")
        if first is None:
            return None
        second = self._ask_password("Подтверждение", "Повторите пароль:")
        if second is None:
            return None
        if first != second:
            messagebox.showerror(
                "Пароли не совпадают", "Введённые пароли разные. Попробуйте ещё раз.", parent=self.root
            )
            return None
        return first

    # --- Фоновые операции с ключами -----------------------------------------
    def _start_key_operation(self, title: str, operation: Callable[[], str]) -> None:
        if self._worker is not None and self._worker.is_alive():
            messagebox.showwarning("Подождите", "Сейчас выполняется другая операция.", parent=self.root)
            return
        self._set_busy(True)

        def target() -> None:
            try:
                message = operation()
            except Exception as exc:  # noqa: BLE001 — вернуть ошибку в UI
                self.events.put(("error", (title, str(exc))))
            else:
                self.events.put(("info", (title, message)))

        self._worker = threading.Thread(target=target, daemon=True)
        self._worker.start()

    def _create_pair(self) -> None:
        password = self._ask_new_password()
        if password is None:
            return
        overwrite = False
        if decryptor_private_key_path().exists():
            overwrite = messagebox.askyesno(
                "Заменить ключи?",
                "Ключевая пара уже существует. Создать НОВУЮ и заменить старую?\n"
                "Старые файлы после этого расшифровать будет нельзя!",
                parent=self.root,
            )
            if not overwrite:
                return
        private_path = decryptor_private_key_path()

        def operation() -> str:
            fingerprint = generate_key_pair(
                password, private_path, companion_public_path(private_path), overwrite=overwrite
            )
            return (
                f"Ключевая пара создана.\nОтпечаток: {format_fingerprint(fingerprint)}\n"
                "Экспортируйте открытый ключ в Encryptor и сделайте резервную копию закрытого."
            )

        self._start_key_operation("Ключи созданы", operation)

    def _export_public(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Куда сохранить открытый ключ",
            defaultextension=".pem",
            filetypes=[("Открытый ключ", "*.pem"), ("Все файлы", "*.*")],
        )
        if not destination:
            return
        dest_path = Path(destination)
        private_path = decryptor_private_key_path()
        companion = companion_public_path(private_path)

        if dest_path.exists():
            messagebox.showerror(
                "Файл существует", f"Файл уже существует: {dest_path}. Выберите другое имя.", parent=self.root
            )
            return

        # Пароль (если companion-файла нет) спрашиваем в главном потоке, до потока-воркера.
        password: str | None = None
        if not companion.is_file():
            password = self._ask_password("Пароль закрытого ключа", "Введите пароль:")
            if password is None:
                return

        def operation() -> str:
            if dest_path.exists():
                raise SfpLiteError(f"Файл уже существует: {dest_path}. Выберите другое имя.")
            if companion.is_file():
                public_key = load_public_key(companion)
            elif password is not None:
                public_key = load_private_key(private_path, password).public_key()
            else:  # pragma: no cover — guarded above
                raise KeyFileError("Не задан пароль закрытого ключа.")
            save_public_key(public_key, dest_path, overwrite=False)
            return f"Открытый ключ сохранён: {dest_path}\nОтпечаток: {format_fingerprint(fingerprint_of(public_key))}"

        self._start_key_operation("Открытый ключ экспортирован", operation)

    def _backup(self) -> None:
        destination = filedialog.asksaveasfilename(
            title="Куда сохранить резервную копию закрытого ключа",
            filetypes=[("Ключ SFP Lite", "*.pem"), ("Все файлы", "*.*")],
        )
        if not destination:
            return
        dest_path = Path(destination)
        private_path = decryptor_private_key_path()

        def operation() -> str:
            backup_private_key(private_path, dest_path, overwrite=False)
            return f"Резервная копия сохранена: {dest_path}\nХраните её отдельно. Пароль при восстановлении нужен."

        self._start_key_operation("Резервная копия готова", operation)

    def _restore(self) -> None:
        source = filedialog.askopenfilename(title="Выберите резервную копию закрытого ключа")
        if not source:
            return
        password = self._ask_password("Пароль закрытого ключа", "Введите пароль от копии:")
        if password is None:
            return
        private_path = decryptor_private_key_path()
        overwrite = False
        if private_path.exists():
            overwrite = messagebox.askyesno(
                "Заменить ключ?", "Текущий закрытый ключ существует. Заменить его из копии?", parent=self.root
            )
            if not overwrite:
                return

        def operation() -> str:
            fingerprint = restore_private_key(
                Path(source), password, private_path, companion_public_path(private_path), overwrite=overwrite
            )
            return f"Ключ восстановлен.\nОтпечаток: {format_fingerprint(fingerprint)}"

        self._start_key_operation("Ключ восстановлен", operation)

    def _change_password(self) -> None:
        old_password = self._ask_password("Текущий пароль", "Введите текущий пароль:")
        if old_password is None:
            return
        new_password = self._ask_new_password()
        if new_password is None:
            return
        private_path = decryptor_private_key_path()

        def operation() -> str:
            fingerprint = change_private_key_password(private_path, old_password, new_password)
            return f"Пароль изменён. Отпечаток прежний: {format_fingerprint(fingerprint)}"

        self._start_key_operation("Пароль изменён", operation)

    # --- Расшифрование --------------------------------------------------------
    def _choose_and_start(self, is_folder: bool) -> None:
        if is_folder:
            source_text = filedialog.askdirectory(title="Выберите папку с зашифрованными файлами")
        else:
            source_text = filedialog.askopenfilename(title="Выберите зашифрованный файл")
        if not source_text:
            return
        source = Path(source_text)
        output_text = filedialog.askdirectory(title="Выберите папку, КУДА положить восстановленное")
        if not output_text:
            return

        password: str | None = None
        if _needs_private_key(source):
            password = self._ask_password("Пароль закрытого ключа", "Введите пароль закрытого ключа:")
            if password is None:
                return
        legacy_text = simpledialog.askstring(
            "Старый формат?",
            "Если файл зашифрован СТАРЫМ SFP паролем — введите его. Для новых файлов оставьте пустым:",
            show="*",
            parent=self.root,
        )
        legacy_password = legacy_text or None
        self._start_decrypt(source, Path(output_text), password, legacy_password)

    def _start_decrypt(self, source: Path, output_dir: Path, password: str | None, legacy_password: str | None) -> None:
        self.cancel_event.clear()
        self.progress_var.set(0.0)
        self.status_var.set("Расшифрование…")
        self._set_busy(True)
        overwrite = bool(self.overwrite_var.get())  # главный поток
        private_path = decryptor_private_key_path()

        def target() -> None:
            try:
                private_key = None
                if password is not None:
                    if not private_path.is_file():
                        raise KeyFileError("Закрытый ключ не найден. Создайте пару или восстановите из копии.")
                    private_key = load_private_key(private_path, password)

                def progress(done: int, total: int, current: Path) -> None:
                    self.events.put(("progress", done, total, str(current)))

                result = decrypt_path(
                    source,
                    output_dir,
                    private_key,
                    legacy_password=legacy_password,
                    overwrite=overwrite,
                    cancel_event=self.cancel_event,
                    progress_cb=progress,
                )
            except Exception as exc:  # noqa: BLE001 — вернуть ошибку в UI
                self.events.put(("error", ("Расшифрование", str(exc))))
            else:
                self.events.put(("done", result))

        self._worker = threading.Thread(target=target, daemon=True)
        self._worker.start()
        self._append_log(f"Начало расшифрования: {source} -> {output_dir}")

    def _set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        for button in [*self.key_btns, self.file_btn, self.folder_btn]:
            button.configure(state=state)
        self.cancel_btn.configure(state="normal" if busy else "disabled")

    def _cancel(self) -> None:
        self.cancel_event.set()
        self.status_var.set("Отмена запрошена…")

    def _on_close(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            if not messagebox.askyesno("Отменить операцию?", "Операция ещё идёт. Отменить и выйти?", parent=self.root):
                return
            self.cancel_event.set()
        self.root.destroy()

    # --- События рабочего потока (главный поток) ------------------------------
    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                kind = event[0]
                if kind == "progress":
                    _, done, total, current = event
                    self.progress_var.set(100.0 * done / total if total else 0.0)
                    self.status_var.set(f"Обработано файлов: {done} из {total}. Сейчас: {current}")
                    self._append_log(f"[{done}/{total}] {current}")
                elif kind == "done":
                    self._set_busy(False)
                    result = event[1]
                    failures = "\n".join(f"• {item.source}: {item.message}" for item in result.failed[:20])
                    text = f"Успешно: {len(result.succeeded)} из {result.total}; ошибок: {len(result.failed)}."
                    if failures:
                        text += "\n\nОшибки:\n" + failures
                    self._append_log(text)
                    self.status_var.set(text.splitlines()[0])
                    if result.failed:
                        messagebox.showwarning("Завершено не полностью", _short(text), parent=self.root)
                    else:
                        messagebox.showinfo("Готово", _short(text), parent=self.root)
                elif kind == "info":
                    self._set_busy(False)
                    title, message = event[1]
                    self._append_log(message)
                    self._refresh_key_status()
                    messagebox.showinfo(title, _short(message), parent=self.root)
                elif kind == "error":
                    self._set_busy(False)
                    title, message = event[1]
                    self.status_var.set("Ошибка.")
                    self._append_log(f"{title}: {message}")
                    messagebox.showerror(title, _short(message), parent=self.root)
        except queue.Empty:
            pass
        finally:
            if self.root.winfo_exists():
                self.root.after(100, self._poll_events)

    def run(self) -> None:
        self.root.mainloop()


def main() -> int:
    """Запуск графического Decryptor."""
    app = DecryptorGui()
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
