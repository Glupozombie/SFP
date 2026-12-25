"""Логика браузерного демо (demo/server.py) без HTTP: round-trip, ошибки, legacy."""

from __future__ import annotations

import base64
import importlib.util
import io
import zipfile
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "sfp_demo_server", Path(__file__).resolve().parent.parent / "demo" / "server.py"
)
assert _SPEC is not None and _SPEC.loader is not None
demo = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(demo)

DEMO_PASSWORD = "demo passphrase for tests 2026"
LEGACY_PASSWORD = "legacy-fixture-password-1"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "legacy"


def _zip_names(data_b64: str) -> dict[str, bytes]:
    raw = base64.b64decode(data_b64)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_demo_keypair_encrypt_decrypt_roundtrip() -> None:
    keys = demo.create_keypair(DEMO_PASSWORD)
    assert "BEGIN PUBLIC KEY" in keys["public_pem"]
    assert keys["fingerprint"]

    files = [("привет.txt", "Привет, демо!".encode()), ("sub/data.bin", bytes(range(256)) * 20)]
    encrypted = demo.encrypt_files(keys["public_pem"], files)
    assert all(item["ok"] for item in encrypted["outcomes"])
    zipped = _zip_names(encrypted["zip_b64"])
    assert set(zipped) == {"привет.txt.sfpl", "sub/data.bin.sfpl"}

    restored_input = [(name, data) for name, data in zipped.items()]
    decrypted = demo.decrypt_files(keys["private_backup_b64"], DEMO_PASSWORD, None, restored_input)
    assert all(item["ok"] for item in decrypted["outcomes"])
    restored = _zip_names(decrypted["zip_b64"])
    assert restored["привет.txt"] == files[0][1]
    assert restored["sub/data.bin"] == files[1][1]


def test_demo_encrypt_rejects_private_key_pem() -> None:
    keys = demo.create_keypair(DEMO_PASSWORD)
    private_pem = base64.b64decode(keys["private_backup_b64"]).decode("utf-8")
    with pytest.raises(demo.DemoError):
        demo.encrypt_files(private_pem, [("a.txt", b"secret")])


def test_demo_decrypt_wrong_password_rejected() -> None:
    keys = demo.create_keypair(DEMO_PASSWORD)
    encrypted = demo.encrypt_files(keys["public_pem"], [("a.txt", b"hello demo")])
    zipped = _zip_names(encrypted["zip_b64"])
    with pytest.raises(demo.DemoError):
        demo.decrypt_files(keys["private_backup_b64"], "неверный пароль демо", None, list(zipped.items()))


def test_demo_decrypt_tampered_container_no_partial_result() -> None:
    keys = demo.create_keypair(DEMO_PASSWORD)
    encrypted = demo.encrypt_files(keys["public_pem"], [("a.txt", b"hello demo world")])
    zipped = _zip_names(encrypted["zip_b64"])
    tampered = bytearray(zipped["a.txt.sfpl"])
    tampered[-1] ^= 0xFF
    with pytest.raises(demo.DemoError):
        demo.decrypt_files(keys["private_backup_b64"], DEMO_PASSWORD, None, [("a.txt.sfpl", bytes(tampered))])


def test_demo_legacy_gui_fixture() -> None:
    encrypted_bytes = (FIXTURES / "plain_gui.txt.encrypted").read_bytes()
    decrypted = demo.decrypt_files(None, None, LEGACY_PASSWORD, [("plain_gui.txt.encrypted", encrypted_bytes)])
    restored = _zip_names(decrypted["zip_b64"])
    assert restored["plain_gui.txt"] == (FIXTURES / "plain_gui.txt").read_bytes()


def test_demo_rejects_path_traversal() -> None:
    keys = demo.create_keypair(DEMO_PASSWORD)
    with pytest.raises(demo.DemoError):
        demo.encrypt_files(keys["public_pem"], [("../evil.txt", b"x")])
    with pytest.raises(demo.DemoError):  # короткий пароль — понятная ошибка демо
        demo.create_keypair("short")


def test_demo_http_health_and_index(tmp_path) -> None:
    """HTTP-слой: health отвечает, страница отдаётся, keypair работает по POST."""
    import http.client
    import json
    import threading

    server = demo.ThreadingHTTPServer(("127.0.0.1", 0), demo.DemoHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/api/health")
        resp = conn.getresponse()
        assert resp.status == 200
        assert json.loads(resp.read())["ok"] is True

        conn.request("GET", "/")
        resp = conn.getresponse()
        assert resp.status == 200
        assert "SFP Lite" in resp.read().decode("utf-8")

        body = json.dumps({"password": DEMO_PASSWORD}).encode("utf-8")
        conn.request("POST", "/api/keypair/create", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        assert resp.status == 200 and payload["ok"] is True
        assert "BEGIN PUBLIC KEY" in payload["public_pem"]
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
