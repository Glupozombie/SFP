# Старт здесь: запуск SFP Lite с нуля

Эта инструкция для человека, который впервые ставит такую программу.
Идём по шагам. Нужны только Python 3.11+ и несколько минут.

## Шаг 0. Понять идею в двух предложениях

SFP Lite — это **две разные программы**:

1. **Decryptor** (расшифровщик) создаёт секретную пару ключей и хранит
   секрет дома под паролем.
2. **Encryptor** (шифратор) получает только «открытую» половину и может
   только запечатывать файлы для Decryptor. Открыть их может только
   Decryptor с паролем.

Если вы зашифровали файлы, а потом потеряли пароль от Decryptor или сам
закрытый ключ — файлы не восстановить. Это не баг, а свойство схемы:
секрета у Encryptor просто нет.

## Шаг 1. Поставить Python и программу

1. Установите **Python 3.11 или новее** с https://www.python.org/downloads/
   (на Windows при установке отметьте «Add python.exe to PATH»).
2. Откройте терминал в папке проекта и выполните:

   ```bash
   python -m venv .venv
   ```

   Затем активируйте виртуальное окружение:

   - Windows: `.venv\Scripts\activate`
   - Linux/macOS: `source .venv/bin/activate`

3. Установите SFP Lite:

   ```bash
   pip install .
   ```

После этого команды `sfp-lite-decryptor` и `sfp-lite-encryptor` доступны
в терминале. Если вы активируете окружение каждый раз заново, команды
будут под рукой.

## Шаг 2. В Decryptor создать ключи

```bash
sfp-lite-decryptor init
```

Программа попросит придумать пароль (минимум 8 символов; лучше длинную
фразу из нескольких слов). Пароль вводится скрыто и никуда не записывается.
Запомните его и храните в менеджере паролей.

Сразу сделайте резервную копию закрытого ключа — копию уже защищённого
паролем файла — и положите её отдельно (например, на зашифрованную флешку):

```bash
sfp-lite-decryptor backup my-backup.pem
```

## Шаг 3. Передать открытый ключ в Encryptor

```bash
sfp-lite-decryptor export-public transfer-public.pem
```

Файл `transfer-public.pem` можно отправлять кому угодно и любым способом.
Теперь установите его в Encryptor:

```bash
sfp-lite-encryptor import-public transfer-public.pem
sfp-lite-encryptor fingerprint
```

Сверьте отпечаток с Decryptor (`sfp-lite-decryptor fingerprint`) — должны
совпадать. Если нет, файлы зашифруются «не тому» ключу.

## Шаг 4. Зашифровать файлы (Encryptor)

```bash
sfp-lite-encryptor encrypt ./documents -o ./encrypted
```

- Исходная папка не изменяется.
- Для каждого файла рядом в папке результата появится `имя.sfpl`,
  структура вложенных папок повторится, пустые папки сохранятся.
- Уже существующие файлы результата программа не перезапишет, пока вы
  не добавите `--overwrite`. Уже зашифрованные файлы пропускаются с ошибкой.

## Шаг 5. Расшифровать обратно (Decryptor)

```bash
sfp-lite-decryptor decrypt ./encrypted -o ./restored
```

Decryptor спросит пароль закрытого ключа, проверит подлинность каждого
куска файла и только потом покажет восстановленные файлы с исходными
именами. Если файл повреждён, программа честно скажет об ошибке
и не создаст «почти готовый» файл.

## Графические окна

Вместо команд можно запускать окна:

```bash
sfp-lite-decryptor gui
sfp-lite-encryptor gui
```

или в папке проекта: `python run_decryptor.py` / `python run_encryptor.py`
(без аргументов запускается окно). На Linux может понадобиться пакет
`python3-tk` (Ubuntu/Debian). Окна делают то же самое, что CLI выше:
Decryptor сначала создаёт пару и экспортирует открытый ключ,
Encryptor импортирует его и шифрует.

## Старые файлы SFP

Decryptor умеет читать файлы старого SFP (`.encrypted`), если указать
старый пароль:

```bash
set SFP_LITE_LEGACY_PASSWORD=...   (Windows)
export SFP_LITE_LEGACY_PASSWORD=... (Linux/macOS)
sfp-lite-decryptor decrypt ./old.encrypted -o ./restored
```

Подробнее — в [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Если что-то не работает

Сначала посмотрите [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md):
там разобраны типовые ошибки (неверный пароль, чужой ключ, существующий
файл результата, нет Tkinter и т.д.). Журналы лежат в каталоге данных
приложения (`logs/encryptor.log`, `logs/decryptor.log`), паролей
и содержимого файлов в них нет.
