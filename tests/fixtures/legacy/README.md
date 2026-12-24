# Эталонные файлы старых форматов SFP (только для тестов)

Эти файлы созданы **не** SFP Lite, а исходным кодом оригинального проекта
[Glupozombie/SFP](https://github.com/Glupozombie/SFP):

| Файл | Чем создан | Открытый текст |
|---|---|---|
| `plain_gui.txt.encrypted` | `encryptor.py` (`SecureFileEncryptor.encrypt_file`) | `plain_gui.txt` |
| `empty.bin.encrypted` | `encryptor.py` | `empty.bin` (пустой файл) |
| `plain_terminal.txt.encrypted` | `terminal_version/encrypt_file.py` | `plain_terminal.txt` |

- Пароль всех трёх фикстур: `legacy-fixture-password-1`
  (придуман только для тестов, секретов там нет).
- SHA-256 открытых текстов:
  - `plain_gui.txt` — `1eea61ee5ca03bf93d56e29a2ab81e37d5a3629ed62bb9b127c59bf44dd3860a`
  - `plain_terminal.txt` — `586adb766f2a8a9fd2e0d49fc6c0f7c0b4b471879f5f08f14f41a126919d61c0`
  - `empty.bin` — `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- SHA-256 самих зашифрованных файлов на момент фиксации:
  - `plain_gui.txt.encrypted` — `6d0638c3404009ead7c801e27a21c0aa8ffd61a471dbfdee1fe99b6f0e5b867c`
  - `empty.bin.encrypted` — `a8e3973dd3c44ebb295f7d383606a8d4b6b7329b1547213530bdbb9b554cc7b3`
  - `plain_terminal.txt.encrypted` — `5c6dbc518d9c576de8434e30e63dea7f2a3cbb20e264ea3fe8abe1d221af7479`

Перед фиксацией round-trip исходной реализации был проверен её же
дешифратором: GUI-формат расшифрован `decryptor.py`, terminal-формат —
`terminal_version/decrypt_file.py`, содержимое совпало байт в байт.

Пересоздать фикстуры из честного чекаута оригинала можно скриптом
`tools/generate_legacy_fixtures.py` (нужна переменная окружения
`ORIGINAL_SFP_DIR`). Не редактируйте эти файлы вручную: тесты на них
проверяют именно совместимость со старыми версиями.

Примечание: у terminal-шифратора оригинала есть баг — пустой файл он
шифровать не умеет (возвращает отказ). Поэтому пустой фикстуры
в terminal-формате в наборе нет; пустой файл представлен GUI-форматом.
