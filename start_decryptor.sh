#!/bin/sh
# Запуск SFP Lite Decryptor (Linux/macOS). Вход из папки проекта, Python 3.11+.
exec python3 "$(dirname "$0")/run_decryptor.py" "$@"
