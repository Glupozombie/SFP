#!/usr/bin/env python3
"""Запуск SFP Lite Decryptor для новичка (двойной клик / одна команда).

Decryptor хранит закрытый ключ под паролем и только расшифровывает.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sfp_lite.decryptor_app import main

if __name__ == "__main__":
    raise SystemExit(main())
