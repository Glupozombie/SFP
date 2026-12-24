#!/usr/bin/env python3
"""Запуск SFP Lite Encryptor для новичка (двойной клик / одна команда).

Encryptor только шифрует открытым ключом. Закрытого ключа здесь нет.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sfp_lite.encryptor_app import main

if __name__ == "__main__":
    raise SystemExit(main())
