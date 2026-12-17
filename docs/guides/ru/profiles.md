# Профили агентов (`csk profile`, `csk env`, `csk run`)

Профиль описывает готовую «роль» ИИ-агента: его системные инструкции, набор скиллов, MCP-серверы, модели по умолчанию и требования к сетевому шлюзу.

`csk` устанавливает профиль из Git-репозитория, локальной папки или каталога команды, фиксирует точные версии всех зависимостей в неизменяемом поколении и создаёт для каждого агента **изолированный управляемый home** (`~/.cocoaskills/environments/homes/<профиль>/<среда>/`). Благодаря этому профили не ломают и не перемешивают ваши личные `~/.claude`, `~/.codex`, `~/.pi` или настройки других проектов.

> Документ актуален для **CocoaSkills (`csk`) 0.26.0 и новее**.
> Связанные руководства: [Все руководства](./README.md), [Реестр профилей](./profile-registry.md), [Реестр скиллов](./skill-registry.md), [Работа со шлюзом](./gateway.md), [Локальные модели](./local-models.md).

---

## Быстрый старт (от установки профиля до `csk run .`)

```bash
# 1. Установить профиль из Git (или каталога team/backend-dev, или локальной папки)
csk profile install https://git.example.com/acme/code-reviewer.git --as reviewer

# 2. Подготовить управляемый home для нужных сред
csk env repair --harness claude --profile reviewer
csk env repair --harness codex --profile reviewer

# 3. Зарегистрировать проект и закрепить профиль и агента по умолчанию
csk project add api ~/work/api
csk project set api --profile reviewer --harness claude

# 4. Проверить план запуска офлайн и запустить агента из каталога проекта
csk run api --check
cd ~/work/api && csk run .
```

Если профиль установлен из каталога команды — вместо длинного URL используется короткое имя `csk profile install team/backend-dev --as backend` (подробности в руководстве [Реестр профилей](./profile-registry.md)).

---

## Основные понятия

1. **Пакет** — строительный блок профиля. Вид пакета определяется главным файлом в его корне:

   | Вид пакета | Главный файл | Что даёт агенту |
   | --- | --- | --- |
   | Пакет контекста | `agent-context.json` | Инструкции (модули контекста), веса, слот шлюза и зависимости |
   | Пакет скилла | `SKILL.md` | Скилл и экспортируемые CLI-команды скилла |
   | Пакет MCP-сервера | `agent-mcp.json` | Описание `http` или `stdio` MCP-сервера |

2. **Корневой пакет и замыкание** — профиль всегда начинается с одного корневого пакета контекста. Он перечисляет зависимости в `requires`, а те — свои. `csk` вычисляет полное замыкание пакетов и сохраняет его под вашим локальным именем профиля.
3. **Поколение и `pin`** — каждая установка, обновление или добавление надстройки создаёт новое неизменяемое поколение профиля с точными версиями/коммитами всех пакетов и хешем `pin` (`sha256:...`). Предыдущие поколения сохраняются — профиль всегда можно откатить командой `csk profile rollback`.
4. **Среда (харнесс)** — конкретный агент. Поддерживаются 6 сред:

   | Флаг `--harness` | Канонический ID | Файл контекста в управляемом home |
   | --- | --- | --- |
   | `claude` | `claude_code` | `CLAUDE.md` |
   | `codex` | `codex_cli` | `AGENTS.md` |
   | `opencode` | `opencode` | `AGENTS.md` |
   | `pi` | `pi` | `AGENTS.md` |
   | `muse` | `muse` | `config/muse/AGENTS.md` |
   | `agy` | `antigravity` | `config/AGENTS.md` |

5. **Управляемый home** — изолированный каталог настроек для пары `(<профиль>, <среда>)` в `~/.cocoaskills/environments/homes/<профиль>/<среда>/`. Создаётся и обновляется командой `csk env repair`.

---

## Анатомия пакета профиля

### Структура каталога

```text
code-reviewer/
├── agent-context.json     # обязательный манифест пакета контекста
├── agent-models.json      # опционально, ТОЛЬКО в корневом пакете
└── context/
    ├── role.md            # базовые инструкции для всех агентов
    └── claude-notes.md    # дополнительные инструкции только для Claude Code
```

Пакет может лежать в корне репозитория или в подкаталоге (указывается через `--directory` или поле `directory` в `requires`).

### Манифест `agent-context.json`

```json
{
  "schema_version": 2,
  "name": "code-reviewer",
  "version": "1.0.0",
  "context": {
    "modules": [
      {"path": "role.md"},
      {"path": "claude-notes.md", "environments": ["claude_code"]}
    ]
  },
  "gateway_slot": "primary",
  "gateway_mode": "optional",
  "recommended_launch_params": {
    "claude": {"model": "opus", "effort": "high"},
    "codex": {"model": "gpt-5.4", "effort": "medium"}
  }
}
```

| Поле | Обязательно | Назначение |
| --- | --- | --- |
| `schema_version` | да | `2` (рекомендуется; поддерживает `directory` у скиллов) или `1`. |
| `name` | да | Имя пакета: латинские буквы, цифры, `.`, `_`, `-` (до 128 символов). |
| `version` | да | Версия SemVer (`1.4.0`, `2.0.0-rc.1`), без build-метаданных (`+...`). |
| `context.modules` | нет | Список модулей контекста из каталога `context/`. |
| `requires` | нет | Зависимости: `contexts`, `skills`, `mcp`. |
| `weight` | нет | Вес пакета (`0..2147483647`, по умолчанию `0`). |
| `weights` | нет | Переопределение весов зависимостей по имени (только в корневом пакете). |
| `gateway_slot` | нет | Имя слота сетевого шлюза (только в корневом пакете; запрещено в надстройках и зависимостях). |
| `gateway_mode` | нет | Обязательность слота: `required` (по умолчанию) или `optional`. Требует наличия `gateway_slot`. |
| `recommended_launch_params` | нет | Рекомендуемые безопасные `model`, `effort`, `env`, `args` (общий объект либо по именам сред; применяются только с явным `--apply-recommended-launch-params`). |
| `codex_settings` | нет | Зарезервировано в схеме 2 (допускается только `{}`). |

Любое неизвестное поле отклоняется с кодом `context_manifest_invalid`.

### Модули контекста (`context/<path>`)

Каждый элемент `context.modules[]` задаёт:
- `path` (обязательно) — относительный путь внутри `context/`;
- `class` — `root` (по умолчанию, попадает в `CLAUDE.md` / `AGENTS.md`) или `system` (попадает в системный промпт `.agent-context/system-prompt.md`);
- `environments` — список сред, которым предназначен модуль (без поля — для всех).

**Строгое требование к байтам файлов модулей:** кодировка UTF-8, переводы строк только **LF** (без CR) и **ровно один** перевод строки `\n` в конце файла (без пустой строки в хвосте). Иначе установка отказывает с `profile_module_bytes_invalid`.

#### Как доставляются системные модули (`class: "system"`)

| Среда | Механизм передачи |
| --- | --- |
| `claude_code` | `--append-system-prompt-file` (дополняет встроенный системный промпт) |
| `pi` | `--append-system-prompt` (дополняет встроенный системный промпт) |
| `codex_cli` | `model_instructions_file` (**заменяет** встроенные инструкции целиком — модуль должен быть самодостаточным!) |

Остальные среды системные модули не принимают. Временно отключить передачу системных модулей при запуске можно флагом `csk run --no-system-prompt`. Системные модули из транзитивных зависимостей глубже 1-го уровня пропускаются (в `hardened` — отказ `context_system_module_transitive`).

### Зависимости (`requires`)

```json
{
  "schema_version": 2,
  "name": "code-reviewer",
  "version": "1.1.0",
  "requires": {
    "contexts": {
      "shared-style": {"git": "https://git.example.com/acme/shared-style.git", "range": "^1.2.0"}
    },
    "skills": {
      "skill-review": {"git": "git@git.example.com:acme/skill-review.git", "tag": "v2.0.1"},
      "skill-tracker": {
        "git": "https://git.example.com/acme/skills.git",
        "range": "^3.0.0",
        "directory": "skill-tracker",
        "mode": "runtime",
        "commands": ["trk"]
      }
    },
    "mcp": {
      "docs-search": {"git": "https://git.example.com/acme/docs-search-mcp.git", "range": "latest"}
    }
  }
}
```

- **Источник `git`:** только `https://`, `ssh://` или `git@host:path` (локальные пути и `file://` в `requires` запрещены).
- **Ссылка на версию:** ровно одно из `range` (синтаксис SemVer вроде `^1.2.0` или `latest`), `tag` (`v<SemVer>`) или `revision` (полный SHA коммита). Поле `version` в манифесте обязано совпадать с тегом (`context_version_mismatch`).
- **Режимы скилла (`mode`):**
  - `full` *(по умолчанию)* — агент видит и `SKILL.md`, и все экспортируемые CLI-команды скилла (в `PATH`);
  - `context` — агент видит только `SKILL.md`, команды не экспортируются;
  - `runtime` — `SKILL.md` скрыт, экспортируются только команды из `commands` (или все команды скилла; требует `agent-skill.json`).
  - *Ограничение:* скиллы внутри профиля принимаются только с системными зависимостями (если скиллу нужна сборка из репозитория — отказ `profile_skill_runtime_unavailable`; если системной команды нет на машине — `source_member_missing`).

### MCP-серверы (`agent-mcp.json`)

```json
{
  "schema_version": 1,
  "name": "docs-search",
  "version": "1.0.0",
  "server": {
    "transport": "http",
    "url": "https://mcp.example.com/mcp",
    "env_names": ["DOCS_SEARCH_TOKEN"],
    "environments": ["claude_code", "codex_cli", "opencode", "antigravity"]
  }
}
```

- Для `transport: "http"` требуется чистый `https://`-URL (без логина, `?query` и `#fragment`); для `transport: "stdio"` — `command` (имя без пути) и `args`.
- Пакеты MCP подключаются **только** через `requires.mcp` из Git (в локальном каталоге — отказ `mcp_declaration_path_source_refused`).
- В `Claude Code` передаётся `--mcp-config` + `--strict-mcp-config`, поэтому работают строго MCP-серверы профиля (отключаются флагом `csk run --no-mcp`).
- Переменные из `env_names` попадают в агента, только если разрешены политикой в `environments.passable_env_names` (иначе отбрасываются с предупреждением `mcp_env_passthrough_dropped`; если допущенная переменная не задана при запуске — отказ `environment_required_variable_missing`).

### Модели и внутренние провайдеры (`agent-models.json`)

Файл `agent-models.json` кладётся **только в корень корневого пакета профиля** (рядом с `agent-context.json`; в оверлеях и зависимостях запрещён с кодом `profile_model_scope_invalid`).

```json
{
  "schema_version": 1,
  "models": {
    "claude_code": {"model": "sonnet", "effort": "high"},
    "codex_cli": {"model": "acme-internal/qwen-coder-32b", "effort": "medium"}
  },
  "providers": {
    "codex_cli": {
      "acme-internal": {
        "endpoint": "https://llm.internal.example/v1",
        "env_name": "ACME_LLM_API_KEY",
        "models": ["qwen-coder-32b", "qwen-coder-7b"]
      }
    }
  }
}
```

- **`models`** — задаёт модель и `effort` по умолчанию для любой из 6 сред.
- **`providers`** — позволяет подключить внутренний HTTPS-провайдер моделей напрямую для **`codex_cli`**, **`opencode`** и **`pi`** без секретов внутри профиля (ключ берётся из переменной `env_name`, которая должна быть допущена в `environments.passable_env_names` и задана в окружении запуска; иначе `profile_provider_variable_not_admitted` / `profile_provider_variable_missing`).
- **Приоритет выбора модели при запуске (от самого сильного к слабому):**
  1. Явный флаг в CLI: `csk run --model ... --effort ...` (или нативный `-- --model ...`).
  2. Личная настройка оператора под конкретный проект или профиль в `launch-defaults.json`.
  3. **`agent-models.json` корневого профиля.**
  4. Глобальная настройка оператора `defaults.launch.<среда>.model` в `launch-defaults.json`.

---

## Создание и публикация своего профиля

1. Создайте папку с `agent-context.json` и `context/*.md` (проверьте LF и ровно один `\n` в конце каждого файла).
2. Проверьте пакет без записи:
   ```bash
   csk profile install /абсолютный/путь/code-reviewer --dry-run
   ```
3. Установите локально и подготовьте управляемый home:
   ```bash
   csk profile install /абсолютный/путь/code-reviewer
   csk env repair --harness claude --profile code-reviewer
   ```
4. Проверьте сгенерированный `~/.cocoaskills/environments/homes/code-reviewer/claude_code/CLAUDE.md` и запустите:
   ```bash
   csk run --harness claude --profile code-reviewer
   ```
5. Пока правите локальную папку, подтягивайте правки через `csk profile update code-reviewer && csk env repair --harness claude --profile code-reviewer`.
6. Для публикации закоммитьте пакет в Git и поставьте тег, совпадающий с полем `version`:
   ```bash
   git tag v1.0.0 && git push origin v1.0.0
   ```

---

## Композиция профилей (надстройки и веса)

Надстройка (overlay) накладывает дополнительный пакет контекста поверх уже установленного профиля без правки корневого пакета — удобно для личных или командных правил:

```bash
# Добавить надстройку из Git или из каталога (принимаются обе формы записи)
csk profile compose reviewer add https://git.example.com/acme/team-rules.git --weight 2000
csk profile compose reviewer add team/security-rules --weight 200
csk profile compose reviewer list
csk profile compose reviewer remove team/security-rules

# Обязательно обновить управляемый home после изменения состава
csk env repair --harness claude --profile reviewer
```

**Порядок разделов по весам:** по умолчанию пакет с **большим** весом идёт в файле контекста **последним** (имеет приоритет в инструкциях). Вес определяется по убыванию приоритета:
1. `--weight` в `csk profile compose` (без флага — `default_weight` каталога или `1000`);
2. поле `weights` корневого пакета;
3. поле `weight` в `requires.contexts` родителя;
4. собственное поле `weight` пакета (по умолчанию `0`).

---

## Личные настройки запуска (`launch-defaults.json`), проекты и локальные модели

### Личные дефолты запуска (только в интерактивном терминале!)

Чтобы не вводить каждый раз `--harness`, привычные флаги или безопасные переменные окружения, в `csk 0.26.0` появился единый файл `~/.cocoaskills/launch-defaults.json` (схема v2). Настраивается через `csk config set`:

```bash
# Харнесс по умолчанию для интерактивных запусков
csk config set defaults.harness claude

# Глобальные безопасные env и аргументы для Claude
csk config set defaults.launch.claude.env.BASH_MAX_OUTPUT_LENGTH 32768
csk config set defaults.launch.claude.args '["--verbose"]'

# Настройки под конкретный профиль (например, песочница с yolo)
csk config set environments.profiles.sandbox.launch_defaults.claude.permissions yolo
csk config set environments.profiles.sandbox.launch_defaults.claude.model sonnet

# Настройки под конкретный проект
csk config set projects.api.launch_defaults.codex.effort high
```

**Правила безопасности `launch-defaults.json`:**
- Применяется **только в интерактивном TTY оператора**. В CI, скриптах, `--non-interactive` и hosted-станциях личные дефолты **полностью игнорируются** (для разового отключения в терминале есть `csk run --no-defaults`).
- Запрещённые переменные (`CLAUDE_*`, `LD_*`, `DYLD_*`, `*_PROXY`, `SSL_CERT_FILE`, ключи/токены) отклоняются с `env_reserved_name`.
- Переменная `CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=1` никогда не включается от одного `yolo` — для неё нужен явный двойной opt-in (`csk config set permissions.allow_destructive_bypass true` + `...launch_defaults.claude.allow_destructive_bypass true`), интерактивный TTY и отсутствие запрета в системной политике.

### Привязки проектов (`csk project set` и `csk run .`)

```bash
csk project add api ~/work/api
csk project set api --profile reviewer --harness claude --gateway corp

# Или переключить проект на локальную модель (csk local-model)
csk project set api --backend local:coder-local

# Снять любую привязку значением inherit
csk project set api --gateway inherit

# Запуск прямо из корня проекта
cd ~/work/api && csk run .
```

> Алиасы `gateway`, `catalog` и `local-model` зарезервированы — называть так проекты нельзя. Подробно о поиске, подборе под железо и запуске локальных моделей с общим VRAM (`csk local-model search|recommend|install|start|stop|status`) см. [Локальные модели](./local-models.md) и технический справочник [`docs/network-gateway-and-models.md`](../../network-gateway-and-models.md).

---

## Повседневные команды: запуск, утилиты, обновление, откат, удаление

```bash
# Статус профиля, всех поколений и управляемого home (офлайн, read-only)
csk profile list
csk profile status reviewer
csk env status --harness claude --profile reviewer

# Экспортировать проверенную копию управляемого home в отдельную папку
csk env materialize --harness claude --profile reviewer --into /tmp/exported-home

# Запустить CLI-команду, экспортированную скиллом профиля
csk profile exec reviewer -- trk --help
csk profile exec reviewer --env claude_code -- trk --help

# Обновить профиль (или все сразу) и синхронизировать home
csk profile update reviewer --dry-run
csk profile update reviewer          # при смене системных модулей/MCP добавьте --confirm-system-delta
csk env repair --harness claude --profile reviewer

# Откатиться на предыдущее поколение или конкретный pin
csk profile rollback reviewer
csk profile rollback reviewer sha256:42a808b5...
csk env repair --harness claude --profile reviewer

# Удалить профиль (--purge также удалит его управляемые home и историю)
csk profile remove reviewer --dry-run
csk profile remove reviewer --purge
```

> **Про флаг `--use`:** `csk profile install ... --use` (или `csk profile use <имя>`) проецирует профиль прямо в штатные каталоги `~/.claude`, `~/.codex` и др. (с `--takeover`, если там уже есть чужие файлы). Для повседневной работы лучше использовать `csk run --profile` / `csk project set` — они вообще не трогают ваши штатные каталоги.

---

## Безопасность, политика машины и хранение данных

Перед публикацией любого поколения `csk` автоматически проверяет замыкание и отказывает с кодом **`profile_audit_blocked`**, если:
1. коммит или содержимое пакета отозваны в правилах аудита машины;
2. файлы контекста содержат материал, похожий на секрет (приватный ключ, AWS-ключ, bearer-токен);
3. встроенный аудит скилла (`csk audit`) находит проблему уровня `HIGH` или `CRITICAL`.

Ключевые настройки политики в разделе `environments` системного `/etc/cocoaskills/config.json`: `source_signers`, `require_source_signers`, `mcp_package_allowlist`, `passable_env_names`, `permissions` (лок `native`/`yolo` на профиль), `overlays_allowed`, `overlay_default_weight`, `precedence`, `transitive_system_modules`, `system_module_waivers`. В `security_posture: hardened` по умолчанию требуются `source_signers`, непустой `mcp_package_allowlist`, запрещены глубокие системные модули и `passable_env_names: null`.

### Где лежат данные профилей (`~/.cocoaskills/`, переносится через `CSK_CONFIG`)

| Путь | Содержимое |
| --- | --- |
| `environments/profiles/` | Регистрации установленных профилей. |
| `environments/locks/` | Неизменяемые описания поколений (`pin`). |
| `environments/store/` | Контент-адресуемые деревья пакетов по SHA-256. |
| `environments/homes/<профиль>/<среда>/` | Изолированные управляемые home агентов. |
| `launch-defaults.json` | Интерактивные личные параметры запуска (схема v2). |

Не редактируйте `environments/` вручную — `csk` проверяет целостность при каждом запуске.

---

## Частые отказы

| Код | Причина | Что сделать |
| --- | --- | --- |
| `context_manifest_invalid` | Неизвестное поле, `schema_version` не `1`/`2`, `gateway_mode` без `gateway_slot` или запрещённый параметр в `recommended_launch_params`. | Исправьте `agent-context.json` по таблице полей. |
| `profile_module_bytes_invalid` | Модуль не в UTF-8, содержит CRLF или пустую строку в конце. | Сохраните файл с LF и ровно одним `\n` в конце. |
| `profile_module_missing` | Файл из `context.modules[].path` отсутствует в `context/`. | Проверьте путь файла. |
| `profile_install_ref_conflict` | Передан `--tag`/`--revision`/`--range` для локальной папки или `path`-записи каталога. | Уберите флаг версии. |
| `context_version_mismatch` | Поле `version` в манифесте не совпадает с тегом `v<версия>`. | Выровняйте `version` и имя тега. |
| `context_range_conflict` | Несовместимые диапазоны версий или разные источники для одного имени пакета. | Согласуйте зависимости. |
| `profile_model_scope_invalid` | `agent-models.json` оказался в оверлее или зависимости. | Перенесите файл в корневой пакет. |
| `profile_provider_variable_not_admitted` / `missing` | Переменная `env_name` провайдера не допущена в `passable_env_names` или не задана в окружении. | Добавьте имя в `passable_env_names` и экспортируйте переменную перед `csk run`. |
| `profile_audit_blocked` | Отозванный коммит, секрет в контексте или находка аудита скилла. | Удалите секрет или исправьте скилл. |
| `source_member_missing` | На машине нет системной команды, объявленной скиллом. | Установите недостающую команду. |
| `environment_home_stale` | Профиль обновился, а управляемый home ещё на старом поколении. | Выполните `csk env repair --harness <среда> --profile <профиль>`. |
| `environment_required_variable_missing` | Не задана переменная окружения, нужная MCP-серверу. | Задайте переменную перед `csk run`. |
| `profile_in_use` | Профиль выбран текущим (`--use`) или используется другим профилем как надстройка. | Снимите с текущего (`csk profile use --clear`) или уберите надстройку. |
