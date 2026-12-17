# Инструменты разработки и локального тестирования

Этот документ собирает команды разработки, сборки, типизации и специализированных проверок безопасности CocoaSkills. Общие правила вклада описаны в [CONTRIBUTING.ru.md](../CONTRIBUTING.ru.md) и [CONTRIBUTING.md](../CONTRIBUTING.md).

## Базовое окружение и сборка

Для разработки используется `uv` и Python 3.11 или новее:

```bash
uv sync --extra dev
uv run pytest -q
uv run mypy
uv build --out-dir .temp/dist
```

Временные артефакты и логи проверок размещайте в `.temp/` или во временном каталоге вне дерева исходников.

- `pytest` и `pytest-xdist` запускают тестовый набор (`uv run pytest -q`).
- `mypy` проверяет строгую типизацию (`uv run mypy`).
- `PyYAML` входит только в dev-зависимости как независимый эталон для дифференциальных тестов frontmatter (`uv run pytest -q tests/test_frontmatter_differential.py`).
- `actionlint` проверяет workflow GitHub Actions (`actionlint .github/workflows/ci.yml`).

## Квалификация Go-тулчейна для сборок скиллов

На macOS и Linux (`amd64`, `arm64`) `csk` проверяет и при необходимости скачивает официальный архив Go **1.27.4** с проверкой SHA-256, если не задан явный Go (`CSK_GO` или `GOROOT`), нет сохранённого тулчейна в `<csk-home>/tools/store/go/` и нет подходящей установки в стандартных системных каталогах. Переменная `CSK_NO_AUTO_TOOLCHAIN=1` отключает загрузку. На Windows явный выбор через `CSK_GO` или `GOROOT` обязателен.

Квалифицированы семейства Go **1.26** (начиная с **1.26.11**) и **1.27** (начиная с **1.27.4**). Более ранние и prerelease-версии этих семейств отклоняются с `insecure_go_release`, семейства 1.25 и старше отклоняются с `unsupported_go_family`. Пороги соответствуют первым релизам с исправлениями безопасности тулчейна от 2026-11-10 (`cgo`, команда `go`, компилятор, линкер, `net/http`) и проверкой сертификатов TLS от 2026-10-19. Смена версии тулчейна меняет cache key, поэтому следующая установка или обновление пересобирает CLI.

Семейства новее 1.27 принимаются с предупреждением `untested_go_family`. Строгий отказ включается через `builds.go_future_families = "refuse"` или `CSK_GO_FUTURE_FAMILIES=refuse`. Кэш сборок хранится в `<csk-home>/builds/go-v1/`. Подробный порядок выбора Go описан в [docs/cli.md](cli.md#go-toolchain-selection).

## Специализированные проверки безопасности и границ

### Мутантные проверки аудита и переназначенных тегов

```bash
# Мутанты правил сужения секретов и review-регрессий (в одноразовых копиях)
uv run python tests/audit_secrets_mutants.py
uv run python tests/audit_secrets_mutants.py raw-echo-if
uv run pytest -q tests/test_usage_error_closure.py

# Мутанты fetch и --strict-tags
uv run python tests/repointed_tags_mutants.py
```

Логи запусков сохраняйте в `.temp/`.

### Границы `PATH` и шимов лаунчеров

`PATH` лаунчера состоит из префикса менеджера (только каталог `bin` скилла и каталог интерпретатора менеджера, независимо от манифеста) и суффикса зависимостей, разрешаемого через `tool_paths` после унаследованного `PATH`, поэтому `PATH` вызывающего процесса всегда имеет приоритет.

```bash
uv run pytest -q \
  tests/test_launcher_tool_paths.py \
  tests/test_tool_paths.py \
  tests/test_tool_paths_symlinks.py \
  tests/test_shims.py
```

### App-bundled MCP launchers (macOS, Windows, Linux)

- **macOS:** использует системный `/usr/bin/codesign` без Xcode CLT.
  ```bash
  uv run pytest -q tests/test_mcp_launchers.py tests/test_mcp_launcher_lifecycle.py
  ```
- **Windows (`wintrust.dll` / `crypt32.dll` через `ctypes`) и Linux (`/usr/bin/dpkg`, `/usr/bin/rpm`):**
  ```bash
  uv run pytest -q \
    tests/test_mcp_authenticode.py \
    tests/test_mcp_launcher_platforms.py \
    tests/test_mcp_launcher_platform_lifecycle.py
  uv run pytest -q -m csk_e2e_native tests/test_mcp_launcher_platform_native.py
  ```

### Журналы транзакций и откат (`csk recover`)

```bash
uv run pytest -q tests/test_mcp_legacy_recovery.py tests/test_transaction_commit_guard.py
```

### Инвентаризация системных алиасов MCP

Скрипты инвентаризации читают системные каталоги без запуска программ:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src uv run python .scripts/scan_mcp_evaluator_aliases.py > .temp/macos-evaluator-aliases.json
PYTHONDONTWRITEBYTECODE=1 uv run python .scripts/scan_mcp_base_commands.py > .temp/macos-base-commands.json
```

Проверенные снимки хранятся в `tests/fixtures/mcp/macos-evaluator-aliases.json`, `tests/fixtures/mcp/packaged-evaluator-aliases.json` и `tests/fixtures/mcp/base-system-commands.json`; данные политики времени выполнения находятся в `src/csk/mcp_base_commands.py`.

### Изолированный срез Linux ELF identity

Проверки описаны в [docs/design/linux-elf-identity-slice.md](design/linux-elf-identity-slice.md) (они не включают поддержку Go-сборок на Linux):

```bash
uv run pytest -q tests/test_linux_elf_identity.py
uv run mypy
```

### Лимиты входного JSON

Операторские JSON-документы ограничены 16 МиБ и 256 уровнями вложенности контейнеров. Читатели файлов принимают только обычные файлы, проверяют открытый дескриптор до чтения, отклоняют pipes и устройства и проверяют вложенность до сборки декодированной структуры. Более узкие лимиты для нативных MCP-файлов, записей реестра и локов продолжают действовать.

```bash
uv run --extra dev pytest tests/test_json_bounds.py tests/test_protocol_json.py
```

## Кроссплатформенный CI и релизы

GitHub Actions выполняет кроссплатформенную матрицу проверок на Linux, macOS и Windows (включая шесть детерминированных Windows-шардов по манифесту и классификации из `.research/`).

Порядок подготовки и публикации подписанных релизов описан в [RELEASING.md](../RELEASING.md).
