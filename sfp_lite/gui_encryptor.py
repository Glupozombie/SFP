"""Графическое окно SFP Lite Encryptor (только шифрование).

Tkinter работает в одном «главном» потоке. Тяжёлая работа (чтение файлов,
шифрование) выполняется в отдельном рабочем потоке, а обратно в интерфейс
результаты приходят через очередь ``queue.Queue`` и обрабатываются
методом ``_poll_events`` в главном потоке. Поэтому окно не зависает,
а кнопка «Отмена» успевает сработать.

Этот модуль импортируется только при запуске GUI: в командной строке
tkinter не нужен.
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from .app_paths import encryptor_public_key_path
from .encrypt_file import encrypt_path, encrypt_paths
from .errors import SfpLiteError
from .keys_public import (
    fingerprint_of,
    format_fingerprint,
    import_public_key,
    load_public_key,
)


def _short(text: str, limit: int = 900) -> str:
    return text if len(text) <= limit else text[:limit] + "\n…(список обрезан)"


class EncryptorGui:
    """Окно шифратора: выбор открытого ключа, файла/папки и отмена операции."""

    def __init__(self, root: tk.Tk | None = None) -> None:
        self.root = root or tk.Tk()
        self.root.title("SFP Lite Encryptor — только шифрование")
        self.root.geometry("760x520")
        self.events: queue.Queue = queue.Queue()
        self.cancel_event = threading.Event()
        self._worker: threading.Thread | None = None

        self._build_ui()
        self._refresh_key_status()
        self.root.after(100, self._poll_events)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # --- Интерфейс ---------------------------------------------------------
    def _build_ui(self) -> None:
        tk.Label(
            self.root,
            text="SFP Lite Encryptor: только шифрование открытым ключом.",
            font=("Segoe UI", 13, "bold"),
        ).pack(anchor="w", padx=10, pady=6)
        tk.Label(
            self.root,
            text="Закрытого ключа здесь нет и быть не должно. Исходные файлы не изменяются.",
        ).pack(anchor="w", padx=10, pady=6)

        self.key_status = tk.StringVar(value="Открытый ключ: …")
        tk.Label(self.root, textvariable=self.key_status, justify="left", wraplength=720).pack(
            anchor="w", padx=10, pady=6
        )

        buttons = tk.Frame(self.root)
        buttons.pack(anchor="w", padx=10, pady=6)
        self.import_btn = ttk.Button(buttons, text="Импортировать открытый ключ…", command=self._import_public)
        self.import_btn.pack(side="left", padx=(0, 8))
        self.fingerprint_btn = ttk.Button(buttons, text="Обновить отпечаток", command=self._refresh_key_status)
        self.fingerprint_btn.pack(side="left")

        actions = tk.Frame(self.root)
        actions.pack(anchor="w", padx=10, pady=6)
        self.file_btn = ttk.Button(actions, text="Зашифровать файл(ы)…", command=lambda: self._choose_and_start(False))
        self.file_btn.pack(side="left", padx=(0, 8))
        self.folder_btn = ttk.Button(actions, text="Зашифровать папку…", command=lambda: self._choose_and_start(True))
        self.folder_btn.pack(side="left", padx=(0, 8))
        self.cancel_btn = ttk.Button(actions, text="Отмена", command=self._cancel, state="disabled")
        self.cancel_btn.pack(side="left")

        self.overwrite_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.root,
            text="Разрешить перезапись уже существующих .sfpl файлов",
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
        path = encryptor_public_key_path()
        if not path.is_file():
            self.key_status.set(f"Открытый ключ не установлен ({path}).\nНажмите «Импортировать открытый ключ…».")
            return
        try:
            fingerprint = fingerprint_of(load_public_key(path))
            self.key_status.set(f"Открытый ключ: {path}\nОтпечаток: {format_fingerprint(fingerprint)}")
        except SfpLiteError as exc:
            self.key_status.set(f"Открытый ключ повреждён: {exc}")

    # --- Действия пользователя (только главный поток) ----------------------
    def _import_public(self) -> None:
        source = filedialog.askopenfilename(
            title="Выберите файл ОТКРЫТОГО ключа (PEM)",
            filetypes=[("Открытый ключ", "*.pem"), ("Все файлы", "*.*")],
        )
        if not source:
            return
        overwrite = False
        if encryptor_public_key_path().exists():
            overwrite = messagebox.askyesno("Заменить ключ?", "Открытый ключ уже установлен. Заменить его новым?")
            if not overwrite:
                return
        try:
            fingerprint = import_public_key(Path(source), encryptor_public_key_path(), overwrite=overwrite)
        except SfpLiteError as exc:
            messagebox.showerror("Не удалось импортировать ключ", str(exc), parent=self.root)
            return
        self._append_log(f"Импортирован открытый ключ, отпечаток: {format_fingerprint(fingerprint)}")
        self._refresh_key_status()

    def _choose_and_start(self, is_folder: bool) -> None:
        if is_folder:
            source_text = filedialog.askdirectory(title="Выберите папку для шифрования")
            if not source_text:
                return
            sources = [Path(source_text)]
        else:
            # Несколько файлов сразу: диалог с множественным выбором.
            chosen = filedialog.askopenfilenames(title="Выберите файл(ы) для шифрования")
            if not chosen:
                return
            sources = [Path(p) for p in chosen]
        output_text = filedialog.askdirectory(title="Выберите папку, КУДА положить .sfpl")
        if not output_text:
            return
        self._start(sources, Path(output_text))

    def _start(self, sources: list[Path], output_dir: Path) -> None:
        # Всё, что связано с виджетами Tk, читаем здесь, в главном потоке,
        # и передаём рабочему потоку обычными значениями.
        self.cancel_event.clear()
        self.progress_var.set(0.0)
        self.status_var.set("Шифрование…")
        for button in (self.import_btn, self.file_btn, self.folder_btn):
            button.configure(state="disabled")
        self.cancel_btn.configure(state="normal")
        overwrite = bool(self.overwrite_var.get())
        self._worker = threading.Thread(target=self._worker_main, args=(sources, output_dir, overwrite), daemon=True)
        self._worker.start()
        self._append_log(f"Начало шифрования: {', '.join(str(s) for s in sources)} -> {output_dir}")

    def _worker_main(self, sources: list[Path], output_dir: Path, overwrite: bool) -> None:
        """Рабочий поток: здесь НЕЛЬЗЯ трогать виджеты Tk, только очередь."""
        try:
            path = encryptor_public_key_path()
            if not path.is_file():
                raise SfpLiteError("Открытый ключ не установлен. Импортируйте его кнопкой выше.")
            public_key = load_public_key(path)

            def progress(done: int, total: int, current: Path) -> None:
                self.events.put(("progress", done, total, str(current)))

            if len(sources) == 1:
                result = encrypt_path(
                    sources[0],
                    output_dir,
                    public_key,
                    overwrite=overwrite,
                    cancel_event=self.cancel_event,
                    progress_cb=progress,
                )
            else:
                result = encrypt_paths(
                    sources,
                    output_dir,
                    public_key,
                    overwrite=overwrite,
                    cancel_event=self.cancel_event,
                    progress_cb=progress,
                )
        except Exception as exc:  # noqa: BLE001 — обязаны вернуть ошибку в UI, а не потерять поток
            self.events.put(("error", str(exc)))
        else:
            self.events.put(("done", result))

    def _cancel(self) -> None:
        self.cancel_event.set()
        self.status_var.set("Отмена запрошена…")

    def _on_close(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            if not messagebox.askyesno("Отменить операцию?", "Операция ещё идёт. Отменить и выйти?", parent=self.root):
                return
            self.cancel_event.set()
        self.root.destroy()

    # --- Обработка событий рабочего потока (главный поток) -----------------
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
                    self._on_done(event[1])
                elif kind == "error":
                    self._on_error(event[1])
        except queue.Empty:
            pass
        finally:
            if self.root.winfo_exists():
                self.root.after(100, self._poll_events)

    def _finish_controls(self) -> None:
        for button in (self.import_btn, self.file_btn, self.folder_btn):
            button.configure(state="normal")
        self.cancel_btn.configure(state="disabled")

    def _on_done(self, result) -> None:  # type: ignore[no-untyped-def]
        self._finish_controls()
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

    def _on_error(self, message: str) -> None:
        self._finish_controls()
        self.status_var.set("Ошибка.")
        self._append_log(f"Ошибка: {message}")
        messagebox.showerror("Ошибка", _short(message), parent=self.root)

    def run(self) -> None:
        self.root.mainloop()


def main() -> int:
    """Запуск графического Encryptor."""
    app = EncryptorGui()
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
