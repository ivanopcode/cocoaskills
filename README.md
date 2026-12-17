# CocoaSkills

[![PyPI](https://img.shields.io/pypi/v/cocoaskills.svg)](https://pypi.org/project/cocoaskills/)
[![Python versions](https://img.shields.io/pypi/pyversions/cocoaskills.svg)](https://pypi.org/project/cocoaskills/)
[![License](https://img.shields.io/pypi/l/cocoaskills.svg)](https://github.com/ivanopcode/cocoaskills/blob/main/LICENSE)
[![CI](https://github.com/ivanopcode/cocoaskills/actions/workflows/ci.yml/badge.svg)](https://github.com/ivanopcode/cocoaskills/actions/workflows/ci.yml)

CocoaSkills (`csk`) управляет локальным окружением AI-агентов: устанавливает пакеты скиллов и их CLI-утилиты, записывает проектные объявления MCP, собирает изолированные ролевые профили, подключает командные Git-каталоги, маршрутизирует трафик через сетевые шлюзы без передачи токенов агенту и запускает локальные модели с общим использованием VRAM. Инструмент работает с Claude Code, Codex CLI, Cursor, Gemini, OpenCode, Windsurf, Pi, Muse и Antigravity.

## Какие проблемы решает

При командной работе с AI-агентами локальные настройки быстро расходятся и ломаются:

- **Дрейф скиллов между машинами.** Ручное копирование файлов без фиксации тегов и коммитов приводит к разному поведению агентов у участников команды. `csk` описывает состав декларативно в `Skillfile.json` и `Skillfile.lock.json` и разворачивает идентичное дерево на каждой машине.
- **Засорение контекста модели.** При копировании целых репозиториев в контекст агента попадают `README`, тесты, `.git` и исходники сборки. `csk` копирует в контекст только белый список инструкций (`SKILL.md`, `references/`, `assets/`, `agents/`, `data/`), а скрипты и компилируемые бинарники хранит отдельно и подключает через шимы в `.agents/bin/`.
- **Разные форматы у разных агентов.** Каждый агент ищет скиллы и MCP в своём каталоге. `csk` ведёт один проектный манифест и сам раскладывает адаптеры для Claude Code, Codex CLI, Cursor и Gemini (OpenCode и Windsurf читают `.agents/skills/` напрямую).
- **Смешивание ролей, настроек и авторизации.** Общие каталоги `~/.claude` или `~/.codex` перемешивают инструкции и права разных проектов. `csk profile`, `csk env` и `csk run` создают изолированный управляемый домашний каталог для каждой роли и запускают агента в безопасном режиме `--permissions native` по умолчанию.
- **Утечка токенов и неконтролируемый доступ к API.** Хранение корпоративных ключей в файлах конфигурации или переменных окружения открывает их процессу агента. `csk gateway` хранит OAuth-токены в системном хранилище секретов (Keychain, Credential Manager, `secret-tool`) и поднимает на время сеанса эфемерный локальный прокси с одноразовым ключом сеанса.
- **Повторная загрузка локальных моделей в VRAM.** Несколько агентов, работающих с одной моделью, обычно поднимают отдельные копии движка. `csk local-model` подбирает квантизацию под железо офлайн, проверяет веса по SHA-256 и разделяет один запущенный движок между несколькими сеансами агентов.

## Чем отличается от самодельных подходов

**Ручное копирование папок или symlink:**
- Где ломается: при обновлениях файлы приходится разносить по всем проектам вручную, а лишние файлы репозитория попадают в контекст модели.
- Что делает `csk`: загружает и проверяет снимки, фильтрует контекст по белому списку и обновляет все файлы одной командой с откатом при ошибке.

**Git submodules или git subtree:**
- Где ломается: тащит историю репозиториев в рабочий проект, требует отдельных git-команд при переключении веток и не создаёт адаптеры для агентов.
- Что делает `csk`: кэширует репозитории локально, раскладывает только нужные файлы в локально игнорируемые каталоги и не засоряет историю проекта.

**Встроенные маркетплейсы плагинов конкретных агентов:**
- Где ломается: привязывает команду к одному агенту и не даёт единого воспроизводимого манифеста для разных инструментов.
- Что делает `csk`: хранит единые `Skillfile.json` и `catalog.json` и проецирует их в форматы поддерживаемых агентов.

**Свои скрипты синхронизации:**
- Где ломается: не проверяют граф зависимостей, контрольные суммы и правила безопасности и требуют постоянной поддержки.
- Что делает `csk`: вычисляет замыкание зависимостей, запускает статический аудит до записи на диск и фиксирует целостность маркерами.

**Границы инструмента.** CocoaSkills доставляет скиллы, записывает проектные MCP-объявления, управляет профилями, шлюзами и локальными движками на машине пользователя. `csk` не является публичным маркетплейсом, не запускает MCP-серверы, не выполняет вход в MCP-сервисы и не хранит токены в файлах конфигурации. Сравнение с внешними инструментами экосистемы вынесено в [docs/reference.md](docs/reference.md#позиционирование-и-сравнение-с-другими-инструментами).

## Установка

Требуется Python 3.11 или новее. На macOS рекомендуется Homebrew.

<details open>
<summary>Homebrew (рекомендуется на macOS; также Linux)</summary>

```bash
brew tap ivanopcode/csk
brew install cocoaskills
```

</details>

<details>
<summary>uv tool</summary>

```bash
UV_SYSTEM_CERTS=1 uv tool install cocoaskills
```

</details>

<details>
<summary>pipx</summary>

```bash
pipx install cocoaskills
```

</details>

<details>
<summary>mise</summary>

```bash
mise use -g pipx:cocoaskills@latest
```

</details>

<details>
<summary>pip</summary>

```bash
python3 -m pip install --user cocoaskills
```

</details>

<details>
<summary>Скрипт быстрой установки (только macOS и Linux)</summary>

На macOS используйте актуальный Homebrew `curl` (при необходимости выполните `brew install curl`):

```bash
"$(brew --prefix)/opt/curl/bin/curl" -fsSL https://cocoaskills.org/install.sh | sh
```

На Linux используйте системный `curl`:

```bash
curl -fsSL https://cocoaskills.org/install.sh | sh
```

</details>

Проверьте установку:

```bash
csk --version
```

Команда выводит установленную версию CocoaSkills. Для Python-экосистемы требуются `uv 0.13.4+` или `pip 26.2.2+` (включая shared venv внутри `pipx`). Настройка доверия TLS (CA bundle на macOS/Linux, Schannel на Windows), `csk bootstrap` и учётные данные приватных SSH/HTTPS-репозиториев описаны в [docs/installation.md](docs/installation.md).

## Ключевые сценарии использования

Ниже приведены шесть основных сценариев работы с `csk`. Во всех примерах используются абстрактные адреса и имена.

### 1. Скиллы в проекте, глобально и гибридно

**Проектный режим** фиксирует скиллы в файле `Skillfile.json` в корне репозитория, чтобы вся команда получала одинаковый набор. Создайте манифест, добавьте скилл и установите его:

```bash
cd /path/to/project
csk project init
csk add code-review --git git@git.example.com:team/code-review.git --tag v1.0.0
csk install
csk status
```

`csk project init` создаёт `Skillfile.json` и добавляет сгенерированные каталоги в локальный `$GIT_COMMON_DIR/info/exclude` без изменения `.gitignore`. `csk install` скачивает репозиторий, копирует инструкции в `.agents/skills/code-review/`, создаёт адаптеры агентов и шимы команд в `.agents/bin/`.

Для командных проектов с несколькими источниками, коллекциями скиллов и фиксацией хэшей в `Skillfile.lock.json` используйте `Skillfile.json` схемы 2 (коммитьте оба файла вместе):

```json
{
  "schema_version": 2,
  "project": { "alias": "my-app" },
  "agents": ["claude_code", "codex_cli", "cursor"],
  "sources": {
    "local": { "path": "." },
    "team": { "git": "https://git.example.com/team/skills-kit.git", "tag": "v1.4.0" }
  },
  "skills": [
    { "name": "local-checks", "from": "local", "directory": "skills/local-checks" },
    { "from": "team", "directory": "skills", "include": ["*"], "exclude": ["experimental"] }
  ]
}
```

Проверьте объявления командой `csk check`, установите по локу командой `csk install` и обновляйте лок явно командой `csk upgrade`. Подробности работы со схемой 2 и транспортной политикой `source-policy.json` находятся в [docs/skillfile-sources.md](docs/skillfile-sources.md).

**Глобальный и гибридный режимы** закрывают задачи за пределами одного репозитория:

```bash
# Глобальный режим: скилл доступен на машине везде, даже вне git-проектов
csk global init
csk global add task-helper --git git@git.example.com:team/task-helper.git --tag v2.0.0
csk global install

# Гибридный режим: объявлен один раз на машине и включается в выбранных проектах без коммитов
csk hybrid add workflow-lint --git git@git.example.com:team/workflow-lint.git --tag v1.2.0 --target "my-app"
csk install my-app
```

При совпадении имён скиллов действует порядок перекрытия: `проектный > гибридный > глобальный`.

### 2. Проектные MCP-серверы (`Skillfile.json` schema 3)

`Skillfile.json` схемы 3 добавляет секцию `mcp_servers` и записывает подключения MCP в локальные конфигурации агентов проекта (`claude_code`, `codex_cli`, локальный `cursor`):

```json
{
  "schema_version": 3,
  "agents": ["claude_code", "codex_cli", "cursor"],
  "skills": [],
  "mcp_servers": {
    "docs": "https://mcp.example.com/mcp",
    "tracker": {
      "server": { "transport": "http", "url": "https://tracker.example.com/api/mcp" },
      "install": {
        "headers": {
          "Authorization": { "env": "TRACKER_TOKEN", "prefix": "bearer" },
          "X-Scope": { "value": "issues,merge_requests" }
        },
        "auth": { "kind": "oauth" }
      }
    }
  }
}
```

Проверьте объявления и примените их в интерактивном терминале:

```bash
csk check
csk install
csk status
```

Если сервер запускает локальную программу (`stdio`) или читает переменную окружения, `csk install` показывает точную команду и запрашивает подтверждение `[y/N]`. Ограничения `stdio`, настройка `server.environments`, подписанные app-bundled launchers (macOS, Windows, Linux) и восстановление после сбоев описаны в [docs/mcp.md](docs/mcp.md).

### 3. Ролевые профили и изолированный запуск агентов

Профиль объединяет инструкции роли (`agent-context.json`), скиллы, MCP-серверы и модели по умолчанию в неизменяемое поколение с откатом. Каждый профиль получает изолированный домашний каталог для выбранного агента (`~/.cocoaskills/environments/homes/<профиль>/<среда>/`), не затрагивая ваши личные `~/.claude` или `~/.codex`:

```bash
# Установить ролевой профиль из Git или локальной папки
csk profile install https://git.example.com/team/code-reviewer.git --tag v1.0.0 --as reviewer

# Подготовить изолированный home для нужных сред
csk env repair --harness claude --profile reviewer
csk env repair --harness codex --profile reviewer

# Закрепить профиль и агента за проектом
csk project add api ~/work/api
csk project set api --profile reviewer --harness claude

# Проверить план запуска офлайн и запустить агента из каталога проекта
csk run api --check
cd ~/work/api && csk run .
```

По умолчанию `csk run` запускает агента в безопасном режиме `--permissions native`; `--check` проверяет план запуска без записи на диск. Личные интерактивные настройки запуска хранятся в `~/.cocoaskills/launch-defaults.json` и игнорируются в CI, скриптах и `--non-interactive`. Подробное руководство по профилям, композиции надстроек, откату поколений (`csk profile rollback`) и локальным станциям (`csk station`): [docs/guides/ru/profiles.md](docs/guides/ru/profiles.md).

### 4. Командный Git-каталог скиллов и профилей

Команда может хранить проверенные скиллы, профили, надстройки, шаблоны шлюзов и локальные модели в одном Git-репозитории с файлом `catalog.json` и подключать их по короткому имени `<каталог>/<запись>`:

```bash
# Подключить каталог команды один раз на машину
csk catalog add team https://git.example.com/team/agent-catalog.git
csk catalog show team

# Добавить скилл в проект по короткому имени (в Skillfile.json запишется прямой Git URL и тег)
csk add team/skill-review
csk install

# Установить профиль с привязкой слота шлюза и наложить командный оверлей
csk profile install team/backend-dev --as backend --bind-gateway primary=corp
csk profile compose backend add team/security-rules --weight 200
csk env repair --harness claude --profile backend
```

`csk catalog update` обновляет только локальный снимок каталога и не меняет уже установленные проекты, профили и шлюзы без явного действия оператора. Подробные руководства: [docs/guides/ru/skill-registry.md](docs/guides/ru/skill-registry.md) и [docs/guides/ru/profile-registry.md](docs/guides/ru/profile-registry.md).

### 5. Сетевой шлюз без токенов в процессе агента

Сетевой шлюз направляет обращения к моделям через сервер организации. Токены OAuth хранятся только в системном хранилище секретов, а на время каждого `csk run` поднимается эфемерный локальный прокси с одноразовым ключом сеанса и потоковой редакцией утечек токена:

```bash
# Зарегистрировать шлюз организации (секреты в аргументах запрещены)
csk gateway add corp \
  --url https://llm.corp.example \
  --auth-mode oauth_device \
  --issuer https://id.corp.example \
  --client-id agents-cli \
  --scope openid --scope llm \
  --provider-prefix anthropic=/anthropic \
  --provider-prefix openai=/openai \
  --ca-bundle /etc/ssl/certs/corp-ca.pem

# Войти по OAuth 2.0 Device Flow и проверить доступность зоны
csk gateway login corp
csk gateway status corp --online

# Закрепить шлюз за проектом и запускать параллельные терминалы
csk project set api --profile backend --harness claude --gateway corp
cd ~/work/api && csk run .
cd ~/work/api && csk run . --harness codex
```

Для закрытых контуров поддерживаются CONNECT-релей, вендорский вход через изолированный браузер (`csk env login --browser-proxy`), управляемые Desktop GUI-хосты и централизованная системная политика MDM (`/etc/cocoaskills/config.json` или `C:\ProgramData\cocoaskills\config.json`). Подробное руководство: [docs/guides/ru/gateway.md](docs/guides/ru/gateway.md).

### 6. Локальные модели и общий VRAM между агентами

`csk local-model` оценивает ресурсы машины офлайн без телеметрии, скачивает проверенные по SHA-256 веса в контент-адресуемое хранилище, компилирует закрытые пресеты движков (`llama.cpp`, `strata`, `mlx-lm`, `vllm`, `ollama`) и разделяет один экземпляр модели в памяти между несколькими агентами:

```bash
# Подобрать квантизацию под железо офлайн и установить модель из каталога
csk local-model recommend team/qwen-coder
csk local-model install team/qwen-coder \
  --quant q4_k_m --preset medium_ctx --fetcher https \
  --engine llama.cpp --lifecycle managed_shared --as coder-local

# Запустить общий движок и подключить к нему разные агенты
csk local-model start coder-local
csk run api --harness claude --backend local:coder-local
csk run api --harness codex --backend local:coder-local
csk local-model status coder-local
```

Локальные сеансы очищают облачные токены из окружения агента и защищают активный движок от остановки, пока к нему подключены живые сеансы. Подробное руководство: [docs/guides/ru/local-models.md](docs/guides/ru/local-models.md).

### Безопасность, аудит и работа в CI

Перед публикацией скилла проверяйте его структуру, манифест и сетевые контакты, а в проектах и CI используйте неинтерактивный режим и строгий аудит:

```bash
csk skill check .
csk audit --json
csk --non-interactive install --audit strict
csk doctor --all
csk gc --dry-run
```

Неинтерактивный режим включается автоматически без TTY и при наличии стандартных переменных CI (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `JENKINS_URL`, `CSK_HEADLESS`). При аварийном прерывании установки журнал транзакций можно просмотреть или откатить командой `csk recover`.

Унифицированные коды выхода CLI:

| Код | Значение |
| ---: | --- |
| `0` | Успешное завершение. |
| `1` | Ошибка ввода-вывода, сети, внешней утилиты либо находки в `csk skill check`, `csk audit` (`BLOCK`/`REQUIRE_PIN`) и `csk status --check`. |
| `2` | Ошибка аргументов или синтаксиса (без записи на диск). |
| `3` | Отказ политики, аудита, подписи, схемы, манифеста или безопасности. |
| `4` | Конфликт блокировки или активной аренды (`lease` / активные держатели локальной модели). |
| `5` | Расхождение состояния: требуется явный `update`, `recover` или `repair`. |

## Основные команды CLI

Ниже собран краткий обзор команд `v0.26.0`. Короткие формы (`csk init`, `csk install`, `csk update`, `csk status`, `csk agents`) сохранены для обратной совместимости.

<details open>
<summary>Проект (`csk project`, `add`, `remove`, `check`, `upgrade`)</summary>

```bash
csk project init [path]             # Создаёт Skillfile.json и локальный блок Git exclude
csk project add <alias> <path>      # Регистрирует проект на машине
csk project set <alias> [--profile P|inherit] [--harness H|inherit] \
    [--gateway GW|direct|inherit | --backend local:ID|inherit]
csk project install [target]        # Устанавливает объявленные скиллы и проектные MCP
csk project update                  # Выполняет git fetch для источников в skills_root
csk project status [target]         # Показывает актуальность манифеста, лока и MCP
csk project remove <alias>          # Удаляет регистрацию проекта без удаления файлов
csk project trust <add|list|remove|unbind> ...
csk project resolve [target]        # Показывает резолюцию манифеста и целевых путей
csk add <name> / csk remove <name>  # Добавляет или удаляет скилл (поддерживает <каталог>/<скилл>)
csk check [target] / csk upgrade    # Проверяет Skillfile / обновляет Skillfile.lock.json
csk list                            # Показывает зарегистрированные проекты и скиллы
```

</details>

<details>
<summary>Global и Hybrid (`csk global`, `csk hybrid`)</summary>

```bash
csk global init / add / remove / list / status / install / update / upgrade
csk hybrid add <name> --target <alias-or-glob>
csk hybrid remove <name> / list / status
```

</details>

<details>
<summary>Профили, окружения, запуск и станции (`csk profile`, `csk env`, `csk run`, `csk station`)</summary>

```bash
csk profile install <src> [--as NAME] [--bind-gateway SLOT=GW] [--dry-run] [--json]
csk profile update [name] [--all] [--dry-run] [--json]
csk profile rollback <name> [pin] [--json]
csk profile list / status [name] [--json] / remove <name> [--purge] [--dry-run] [--json]
csk profile compose <name> add|remove|list ...
csk profile exec <name> [--env ENV] -- <cmd...>

csk env status [harness] [--profile P] [--json] [--check]
csk env repair [--harness H] [--profile P] [--dry-run] [--json]
csk env materialize --harness <H> --into <dir> [--profile P]
csk env login [--browser-proxy] [--gateway GW] [--profile P] <harness>

csk run [project|path] [--harness claude|codex|antigravity|opencode|pi|muse] \
    [--profile P] [--gateway GW|direct | --backend local:ID] [--cwd DIR] \
    [--env K=V]... [--permissions native|yolo] [--model M] [--effort E] \
    [--check] [--json] [--no-defaults] [-- <native args...>]

csk station list / create / up / down / status / deliver / pause / reconcile
```

</details>

<details>
<summary>Шлюзы, каталоги и локальные модели (`csk gateway`, `csk catalog`, `csk local-model`)</summary>

```bash
csk gateway add <name> --url <https-url> [...]
csk gateway list / show <name> / status [name] [--online]
csk gateway login [name] / logout [name]
csk gateway alias <name> <slot> [--remove] / sync [name] / remove <name>

csk catalog add <name> <url> [--ref REF] [--no-gateway-templates]
csk catalog list / show <target> / update [name] / remove <name>

csk local-model search [query] / recommend <catalog>/<model>
csk local-model install <catalog>/<model> [--quant Q] [--preset P] [--engine E] [--as ID]
csk local-model add <id> --engine <E> [...] / list / show <id>
csk local-model start <id> / stop <id> [--force] / status [id] / remove <id> [--purge-blobs]
```

</details>

<details>
<summary>Конфигурация, безопасность и обслуживание (`csk config`, `csk audit`, `csk doctor`, `csk gc`, `csk recover`)</summary>

```bash
csk config get <key> / set <key> <value> / unset <key> / effective / show
csk config build-ssh add|doctor|list|remove ...
csk config build-https add|login|list|remove ...
csk skill check <dir> [--network] [--json]
csk audit [target] [--all] [--json]
csk hook approve <path> / approvals / revoke <path>
csk ignore-mode show / set exclude|gitignore
csk doctor [--all] [--json]
csk cache prune --keep-last 3 --older-than 14d --dry-run --json
csk gc [--dry-run] [--json]
csk recover [--rollback ID] [--dry-run] [--json]
csk completion <bash|zsh|fish|powershell>
csk schema [list|show <name>] [--json]
csk shell-init [--install] / csk bootstrap
```

</details>

Полный справочник команд и флагов находится в [docs/cli.md](docs/cli.md).

## Поддержка платформ

| Возможность | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Скиллы, адаптеры, `global`, `hybrid`, аудит | Поддерживается | Поддерживается ([границы проверки](docs/testing/linux-lifecycle.md)) | Поддерживается |
| Проектные MCP (`Skillfile.json` schema 3) | Поддерживается | Поддерживается | Поддерживается (`.exe`/`.com`; `.cmd`/`.bat` отклоняются) |
| Компилируемые Go-утилиты (`go-v1`, `go-repository-v1`) | Поддерживается | Отклоняется (fail-closed) | Поддерживается (требует `CSK_GO` или `GOROOT`) |
| Ролевые профили, изолированные home, `csk station`, Desktop GUI | Поддерживается | Поддерживается | Не поддерживается (POSIX only) |
| Сетевые шлюзы (`csk gateway`) и локальные модели (`csk local-model`) | Поддерживается | Поддерживается | Поддерживается (без GUI-станций; локальный движок на loopback) |

## Документация

### Русские руководства пользователя (`docs/guides/ru/`, `csk >= 0.26.0`)

- [Обзор руководств и порядок изучения](docs/guides/ru/README.md)
- [Профили агентов](docs/guides/ru/profiles.md): роли, изолированные home, композиция, `launch-defaults.json`, `csk project set` и `csk run`.
- [Реестр скиллов и единый каталог](docs/guides/ru/skill-registry.md): `catalog.json`, `csk catalog` и короткие имена `<каталог>/<скилл>`.
- [Реестр профилей](docs/guides/ru/profile-registry.md): профили, надстройки, `gateway_slot` и шаблоны шлюзов.
- [Работа со шлюзом](docs/guides/ru/gateway.md): `csk gateway`, OAuth Device Flow, `:p1`/`:p2`, `--browser-proxy`, Desktop GUI и MDM.
- [Локальные модели](docs/guides/ru/local-models.md): `csk local-model`, подбор под железо, CAS-хранилище и общий VRAM.

### Установка, настройка и эксплуатация

- [docs/installation.md](docs/installation.md): установка, доверие TLS/CA-бандлы, `bootstrap`, настройка SSH и HTTPS для приватных репозиториев.
- [docs/mcp.md](docs/mcp.md): проектные MCP-серверы (schema 3), ограничения `stdio`, заголовки HTTP, app-bundled launchers и восстановление после сбоев.
- [docs/skillfile-sources.md](docs/skillfile-sources.md): источники `Skillfile.json` schema 2, машинная транспортная политика `source-policy.json` и работа с `Skillfile.lock.json`.
- [docs/cli.md](docs/cli.md): справочник команд `csk`, флагов и правил разбора аргументов.
- [docs/ssh-key-setup.md](docs/ssh-key-setup.md): настройка SSH-ключей, агентов и ограничений ОС для приватных репозиториев сборки.
- [docs/network-gateway-and-models.md](docs/network-gateway-and-models.md): подробный англоязычный справочник по архитектуре шлюзов, каталогов, локальных моделей, MDM и Desktop GUI.
- [docs/troubleshooting.md](docs/troubleshooting.md): диагностика и решение частых ошибок установки и настройки.

### Создание скиллов и CLI-команд

- [docs/skill-authoring.md](docs/skill-authoring.md): структура репозитория скилла, `SKILL.md`, схемы `agent-skill.json` и контракт контекста.
- [docs/authoring-cli-commands.md](docs/authoring-cli-commands.md): поставка скриптовых и компилируемых Go-утилит в скиллах.
- [docs/external-build-repositories.md](docs/external-build-repositories.md): внешние репозитории сборки и брокеры учётных данных SSH/HTTPS.

### Архитектура, безопасность и разработка

- [docs/reference.md](docs/reference.md): справочник возможностей, сравнение с другими инструментами, зависимости, политика ignore и целостность хранилища.
- [ARCHITECTURE.md](ARCHITECTURE.md) и [docs/agents/ARCHITECTURE.md](docs/agents/ARCHITECTURE.md): внутренняя архитектура конвейера установки, профилей и станций.
- [SECURITY.md](SECURITY.md): модель угроз, границы изоляции и политика раскрытия уязвимостей.
- [Git в изолированном окружении](docs/sandbox-slots-and-chains.md#repository-git-commands-under-workspace-isolation) описывает поддерживаемые настройки репозитория. Команда `python -m pytest -q tests/test_v027_runtime_policy.py` проверяет политику, маскирование и слоты и выводит результат в терминал.
- [docs/development.md](docs/development.md): инструменты разработки, Go-тулчейн, мутантные проверки, лимиты JSON и CI.
- [CHANGELOG.md](CHANGELOG.md): история релизов по версиям.

## Лицензия

Проект распространяется на условиях лицензии [Apache 2.0](LICENSE).
