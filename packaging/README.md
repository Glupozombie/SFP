# Упаковка SFP Lite

Отдельных платформенных пакетов (`.deb`, `.dmg`, установщик Windows)
в проекте нет: поддерживаемый способ поставки — Python-пакет и,
для желающих один файл без Python, сборка PyInstaller из корня репозитория:

```bash
pip install -e ".[build]"
python tools/build_executables.py
```

Скрипт `tools/build_executables.py` собирает **два отдельных**
one-file исполняемых файла — Encryptor и Decryptor — каждый со своей
точкой входа. PyInstaller не является зависимостью времени выполнения.

Проверка границы сборки: в артефакте Encryptor не должно быть кода
расшифрования и закрытого ключа. Статическая часть этой проверки —
`tests/test_encryptor_boundary.py`; дополнительно вручную сверьте,
что собранный Encryptor не содержит модуля `sfp_lite.decrypt_file`
и не принимает команд расшифрования (`--help`).
