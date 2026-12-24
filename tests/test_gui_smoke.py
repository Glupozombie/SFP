"""Smoke-тесты GUI: окна обоих приложений реально создаются (где есть экран/Tk).

Пропуск допустим только при действительно отсутствующих Tkinter/display —
причина пишется в отчёте pytest. В CI на Ubuntu этот тест запускается
под xvfb-run, поэтому там он обязан выполняться, а не пропускаться.
"""

from __future__ import annotations

import pytest

# importorskip ДОБАВЛЯЕТ модуль в переменную: прямой `import tkinter` выше
# превратил бы отсутствие Tkinter в ошибку коллекции вместо честного skip.
tk = pytest.importorskip("tkinter", reason="нет Tkinter в этом окружении Python")


def _make_root() -> tk.Tk:
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"нет display/Tk в этой среде: {exc}")
    root.withdraw()  # окно не показываем пользователю CI, но виджеты строим настоящие
    return root


def test_encryptor_gui_window_builds(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SFP_LITE_DATA_DIR", str(tmp_path / "enc-data"))
    from sfp_lite.gui_encryptor import EncryptorGui

    root = _make_root()
    try:
        gui = EncryptorGui(root)
        assert "Encryptor" in root.title()
        assert gui.file_btn.winfo_exists()
        assert gui.folder_btn.winfo_exists()
        assert gui.cancel_btn.winfo_exists()
    finally:
        root.destroy()


def test_decryptor_gui_window_builds(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SFP_LITE_DATA_DIR", str(tmp_path / "dec-data"))
    from sfp_lite.gui_decryptor import DecryptorGui

    root = _make_root()
    try:
        gui = DecryptorGui(root)
        assert "Decryptor" in root.title()
        assert gui.file_btn.winfo_exists()
        assert gui.folder_btn.winfo_exists()
    finally:
        root.destroy()
