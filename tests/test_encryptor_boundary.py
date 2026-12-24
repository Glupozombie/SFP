"""Граница Encryptor: в шифраторе нет кода расшифрования и закрытого ключа.

Проверка статическая (AST по исходникам), потому что запускать GUI
в тесте нельзя и не нужно: импорт — это и есть граница.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "sfp_lite"

ENCRYPTOR_MODULES = [
    "encryptor_app.py",
    "gui_encryptor.py",
    "encrypt_file.py",
    "keys_public.py",
]

FORBIDDEN_IMPORTS = {
    "sfp_lite.keys_private",
    "sfp_lite.decrypt_file",
    "sfp_lite.legacy",
    "sfp_lite.decryptor_app",
    "sfp_lite.gui_decryptor",
}

FORBIDDEN_TEXT = [
    "load_private_key",
    "keys_private",
    "decrypt_file",
    "decrypt_path",
    "decrypt_legacy",
    "X25519PrivateKey.from_public",  # бессмыслица в шифраторе — маркер чужого кода
]


def _imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = "sfp_lite"
                if node.module:
                    base = f"{base}.{node.module}"
                found.add(base)
            elif node.module:
                found.add(node.module)
    return found


@pytest.mark.parametrize("module_name", ENCRYPTOR_MODULES)
def test_encryptor_modules_do_not_import_decryptor(module_name) -> None:
    imports = _imports_of(PACKAGE / module_name)
    bad = imports & FORBIDDEN_IMPORTS
    assert not bad, f"{module_name} импортирует запрещённое: {bad}"


@pytest.mark.parametrize("module_name", ENCRYPTOR_MODULES)
def test_encryptor_modules_have_no_decryption_code(module_name) -> None:
    text = (PACKAGE / module_name).read_text(encoding="utf-8")
    for marker in FORBIDDEN_TEXT:
        assert marker not in text, f"{module_name} содержит запрещённый маркер: {marker}"


def test_gui_modules_importable_when_tk_available() -> None:
    pytest.importorskip("tkinter")
    from sfp_lite import gui_decryptor, gui_encryptor  # noqa: F401

    assert hasattr(gui_encryptor, "EncryptorGui")
    assert hasattr(gui_decryptor, "DecryptorGui")
