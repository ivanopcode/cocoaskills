# Справочник CLI CocoaSkills

Утилита командной строки `csk` управляет установкой, обновлением и аудитом пакетов скиллов для агентов искусственного интеллекта. Документ содержит полное описание командных групп, subcommands, флагов и позиционных аргументов.

## Группа: Проект

Команды группы увязывают конфигурацию скиллов с конкретным git-репозиторием и файлом `Skillfile.json`.

Манифест `Skillfile.json` поддерживается в двух вариантах схемы.

Схема 2 является основным форматом проектного Skillfile. Она объявляет источники и селекторы скиллов. Команды `csk check`, `csk install`, `csk upgrade` и `csk status` поддерживают её по умолчанию.

Схема 1 содержит список скиллов в секции `skills`. Команда `csk add` изменяет этот список. Для схем 2 и 3 редактируйте селекторы источников и примените изменения через `csk upgrade`.

### csk

Точка входа утилиты командной строки CocoaSkills. Выводит версию утилиты или справку по доступным командам.

**Синопсис:**

```bash
usage: csk [-h] [--version]
           {bootstrap,init,skill,install,update,upgrade,global,audit,status,gc,cache,add,remove,hybrid,list,project,config,shell-init} ...
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--version`: выводит версию csk и завершает работу.

**Пример использования:**

```bash
csk --version
```

Команда выводит установленную версию утилиты CocoaSkills.

### csk init

Создает манифест `Skillfile.json` и записывает управляемый блок собственных путей в `$GIT_COMMON_DIR/info/exclude`. `.gitignore` по умолчанию не создаётся и не меняется. Linked worktrees используют общий exclude-файл. Вне Git-репозитория команда отказывает без записи.

Команда берёт блокировку проекта до чтения манифеста и выбора ignore-режима. Конкурирующие `init`, `add`, `remove` и установка поэтому наблюдают завершённое изменение предыдущей команды. Блокировка общего Git exclude берётся после проектной. При замене существующего файла в POSIX его владелец, группа и режим сохраняются. Если сменить владельца или группу временного файла невозможно, csk завершает операцию до замены этого файла. Если после публикации не удалось синхронизировать родительский каталог, сообщение указывает уже опубликованный файл. Проверьте его и повторите незавершённую команду.

CocoaSkill хранит отдельный блок для каждого проекта/worktree между `# CocoaSkill project <key>` и `# End CocoaSkill project <key>`. Непрозрачный ключ определяется метаданными worktree и путём к корню проекта относительно репозитория. При обновлении меняется только собственный блок; остальные блоки и пользовательские байты остаются без изменений. Все операции записи выполняются по очереди под OS lock в постоянном файле `$GIT_COMMON_DIR/csk-exclude.lock`. При завершении процесса ОС освобождает lock; replay и rollback транзакции объединяют с текущим файлом только записанный блок проекта. Не удаляйте lock-файл, пока csk работает. Старые exclude-блоки без ключа сохраняются как существующие правила; удаляйте устаревшие записи вручную.

**Синопсис:**

```bash
usage: csk init [-h] [--alias ALIAS] [--agents AGENTS] [--no-interactive]
                [path]
```

**Аргументы и флаги:**

* `path`: путь к директории проекта. По умолчанию используется текущий каталог.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--alias ALIAS`: определяет имя алиаса проекта в файле `config.json`.
* `--agents AGENTS`: список целевых агентов через запятую (`codex_cli`, `claude_code`, `cursor`, `gemini`, `opencode`, `windsurf`).
* `--no-interactive`: отключает интерактивные запросы при выполнении в скриптах.

**Пример использования:**

```bash
csk init --alias demo-app --agents codex_cli,claude_code
```

Ignore placement is project-local. In 0.21.x, a legacy top-level `ignore_mode` field continues to determine the effective mode until explicit migration removes it. Without that field, a managed CocoaSkill block in `.gitignore` selects `gitignore`; otherwise csk uses `$GIT_COMMON_DIR/info/exclude`. `show` names the source as a deprecated field, a managed block, or the default. Run `csk ignore-mode show` to inspect it, or `csk ignore-mode set exclude` / `csk ignore-mode set gitignore` to move the managed rules. User rules are preserved. The legacy top-level `ignore_mode` is input-only in schema 2/3: every load warns that other managers reject it, and ordinary Skillfile writers refuse with `skillfile_deprecated_form`. An explicit mode switch removes only that member without reformatting the Skillfile. Invalid legacy values still report `ignore_mode_invalid`; schema 1 cannot contain the field. A Skillfile is portable only after its deprecated forms have been migrated; 0.22 stops reading them. Outside a Git worktree, a switch refuses.

### csk ignore-mode

```bash
csk ignore-mode [show] [--project PATH] [--json]
csk ignore-mode set exclude [--project PATH]
csk ignore-mode set gitignore [--project PATH]
```

The default project is the current directory. `show` reports the effective mode
and its source, for example `Ignore mode: gitignore (deprecated field)`. In JSON,
`source` is `deprecated_field`, `block`, or `default`; `deprecated_ignore_mode`
retains the legacy value when present. Install, status, init and the ignore gates
use the same effective-mode function. Each `set` removes the legacy override and
sets the requested local policy; a fresh reload sees that policy. It holds the project
lock and shared-exclude OS lock, verifies the proposed rules with Git, and
publishes `.gitignore`, this project's exclude block, and any Skillfile migration
as one transaction. It refuses symlinked policy files, tracked owned paths,
ineffective rules and ambiguous edits before publication. Interrupted switches
restore all three preimages during recovery; keep the transaction journal until
recovery finishes. Other projects' shared-exclude blocks remain intact.

Migration deletes only the legacy member, preserving all other Skillfile bytes.
Duplicate keys or an unsafe layout refuse with `skillfile_migration_unsafe` and
repair guidance. No schema upgrade or new stored mode is introduced. If the
legacy Cursor selector is present too, this migration preserves it byte-for-byte;
run `csk mcp migrate` separately. Either migration may run first. Warnings go only
to stderr, once per form per command, including JSON commands. A warning alone
does not fail `status --check`.

### csk add

Добавляет новую запись скилла или обновляет существующую конфигурацию в манифесте `Skillfile.json`.

**Синопсис:**

```bash
usage: csk add [-h] [--git GIT] [--source SOURCE] (--tag TAG |
               --branch BRANCH | --revision REVISION) [--project PROJECT]
               name
```

**Аргументы и флаги:**

* `name`: имя добавляемого скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--git GIT`: URL git-репозитория источника.
* `--source SOURCE`: имя локальной директории источника в каталоге `skills_root`.
* `--tag TAG`: тег git-репозитория.
* `--branch BRANCH`: ветка git-репозитория.
* `--revision REVISION`: хеш коммита git-репозитория.
* `--project PROJECT`: алиас проекта, `.` или путь к проекту. По умолчанию выбирает текущий проект.

**Пример использования:**

```bash
csk add --git https://github.com/example/skill-tracker --tag v1.0.0 skill-tracker
```

Команда добавляет скилл `skill-tracker` с привязкой к тегу `v1.0.0` в текущий `Skillfile.json`.

### csk remove

Удаляет объявление скилла из манифеста `Skillfile.json`.

**Синопсис:**

```bash
usage: csk remove [-h] [--project PROJECT] name
```

**Аргументы и флаги:**

* `name`: имя удаляемого скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--project PROJECT`: алиас проекта, `.` или путь к проекту. По умолчанию выбирает текущий проект.

**Пример использования:**

```bash
csk remove skill-tracker
```

Команда удаляет запись `skill-tracker` из секции `skills` манифеста `Skillfile.json`.
Для schema 2/3 примените удаление командой `csk upgrade`: `csk install`
сохраняет отказ `source_lock_stale`, пока манифест расходится с lock.
Для schema 1 используйте `csk install`.

### csk status

Конфигурация машины схемы 1 использует режим `permissive`. В начале текстового отчёта csk показывает `security_posture`, затем `hook-trust`, `registry-policy`, `audit-mode` и `source-allowlist`. Последняя строка содержит число разрешённых источников. Рядом с каждым значением указан его источник: `profile` для значения по умолчанию, в том числе для незаблокированного значения из системного файла, `explicit` для настройки в машинном файле конфигурации, `lock` для заблокированной системной настройки и `shipped` для ревизии хука. Заблокированный объект `audit` закрепляет все свои поля, поэтому и `audit-mode`, и `registry-policy` получают `lock`, даже если системный файл задаёт только одно из них. В JSON каждый объект проекта содержит те же строки в массиве `security_posture_rows` с полями `gate`, `value` и `source`.

В конфигурации с поддержкой окружений (начиная со схемы 2) можно задать `security_posture` как `permissive` или `hardened`. Команды `status` и `env status` показывают одинаковые 13 параметров после заголовка режима. Среди них политика передачи переменных окружения, требование подписей источников и число разрешённых источников MCP. Под `hardened` проверка `--check` возвращает код 1, если список источников пуст, разрешена неограниченная передача переменных или установленный профиль содержит пакет MCP при пустом списке разрешённых источников MCP.

При действующем режиме `permissive` команды `status`, `env status`, `config show` и `audit` однократно выводят предупреждение `security_posture_permissive` в stderr. Если `audit` отклоняет аргументы или имя проекта до начала проверки, выводится только сообщение об ошибке. В машинном или системном файле схемы 1 поле `security_posture` даёт ошибку с именем поля, файла и требуемой схемы. Для схемы 1 можно настроить `audit.mode`, `audit.registry_policy` и `allowed_sources` по отдельности.

Для известных файлов окружения текстовый отчёт показывает путь, состояние доверия и автора записи. В JSON список `shell_hook_files` появляется при наличии таких записей или файлов. Неодобренный файл даёт предупреждение. Изменение или исчезновение одобренного файла даёт `shell_hook_env_changed` и код 1 у `status --check`. Если одобрения нельзя прочитать надёжно, строка файла получает состояние `shell_hook_env_unapproved` и поле `reason` с причиной; отчёт продолжается для остальных файлов и проектов. Фрагмент-ссылка, фрагмент в каталоге `.agents`, который сам является ссылкой, и нечитаемый фрагмент тоже дают одну строку с `reason`: без записи одобрения это предупреждение `shell_hook_env_unapproved`, с записью — `shell_hook_env_changed`. Каталог, FIFO или файл `.agents` вместо каталога хук не выбирает, поэтому строки для них нет.

Сравнивает объявленный манифест с фактически установленным состоянием файлов скиллов и project MCP configs schema 3.

**Синопсис:**

```bash
usage: csk status [-h] [--all] [--check] [--attest] [--json] [target]
```

**Аргументы и флаги:**

* `target`: алиас проекта, `.` или путь к проекту.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--all`: показывает статус для всех зарегистрированных проектов.
* `--check`: завершает выполнение с кодом 1 при неактуальном скилле, ошибке проекта или MCP-состоянии кроме `current`, `skipped: unsupported` и informational updates.
* `--attest` проверяет установленные скиллы через доверенные реестры аудита. Совместный вызов с `--json` или `--check` возвращает ошибку использования.
* `--json`: выводит данные в формате JSON вместо таблицы.

**Пример использования:**

```bash
csk status --check
```

Команда возвращает нулевой код, если все установленные файлы соответствуют манифесту.

Для Skillfile schema 2 команда показывает актуальность относительно лока `Skillfile.lock.json` и ничего не записывает.

**MCP в project Skillfile schema 3:**

Строки имеют формат `mcp <server> -> <agent> <project-relative path> (<state>)`. csk перечисляет объявленные и ещё owned пары server/agent: сначала по имени сервера, затем `claude_code`, `codex_cli`, `cursor` и unsupported ids по алфавиту. Skipped pairs use `mcp NAME -> AGENT path: unavailable (skipped: unsupported)`; JSON keeps path/code null. Например:

```text
mcp docs -> claude_code .mcp.json (current)
mcp docs -> codex_cli .codex/config.toml (current)
mcp docs -> cursor .cursor/mcp.json (current)
MCP authentication and connectivity: not checked.
```

| State | Значение |
| --- | --- |
| `unsupported` | Известное окружение, для которого запись не поддерживается; не влияет на `--check`. |
| `current` | Owned entry соответствует объявлению и установленному csk содержимому. |
| `missing` | Объявленная entry или native config отсутствует. |
| `outdated` | Объявление изменилось; owned entry ещё содержит прежний результат установки и будет обновлена install. |
| `drift` | Существующая owned entry изменена вручную. |
| `conflict` | Чужая запись с тем же именем, включая совпадающее содержимое. |
| `unapproved` | Для объявления нет требуемого consent. |
| `unreadable` | Native config нельзя безопасно прочитать или разобрать. |
| `orphaned` | Owned entry больше не объявлена для этой пары server/agent. |

Приоритет при совпадении условий: `unreadable` → `orphaned` → `conflict`/`drift` → `unapproved` → `outdated` → `missing` → `current`. Непроверяемый приватный ledger или consent store даёт `ERROR mcp_ownership_unknown` без MCP-строк; `--check` в этом случае возвращает 1.

Обычный `status` возвращает 0 даже при неактуальном MCP-состоянии или ошибке в отчёте проекта. `status --check` возвращает 0, только если все MCP-строки `current` или `unsupported` (либо их нет) и остальные проверки проекта успешны; иначе 1. Ошибки конфигурации или использования команды дают 2. `status` не исправляет конфигурации, не сохраняет consent, не запускает серверы и не проверяет auth/connectivity.

Для `csk status --json` (также с `--check`) каждый объект в массиве проектов получает массив `mcp`. У каждой строки поля `server`, `agent`, `path`, `state`; например, `{"server":"docs","agent":"codex_cli","path":".codex/config.toml","state":"current"}`. Для `unsupported` поле `path` равно `null`. `clean` учитывает MCP и остальные проверки; `unsupported` не делает проект неактуальным. При `mcp_ownership_unknown` поле `mcp` пустое, а ошибка находится в `errors`. Сообщение про auth/connectivity в JSON не выводится. Project schema 1/2 и global status сохраняют прежний формат без MCP-строк и поля `mcp`.

Полный Skillfile и пример перехода `outdated` → `current` приведены в [руководстве по project MCP](skill-authoring.md#project-mcp-schema-3).

### csk check

Проверяет Skillfile без установки. Команда принимает schema 2 без дополнительной настройки.

**Синопсис:**

```bash
usage: csk check [-h] [--all] [--canonical-urls] [--network] [target]
```

**Аргументы и флаги:**

* `target`: алиас проекта, `.` или путь к проекту.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--all`: проверяет все зарегистрированные проекты.
* `--canonical-urls`: без сетевых обращений проверяет, что каждый репозиторий объявлен ровно в одном написании URL во всех местах: в целевом Skillfile, в спецификациях зависимостей из клонов в `skills_root`, в Skillfile зарегистрированных проектов, в глобальном Skillfile и в hybrid-объявлениях (schema 1). При любом расхождении код завершения 1. С `--all` без зарегистрированных проектов команда проверяет глобальный Skillfile.
* `--network`: вместе с `--canonical-urls` отправляет на каждый объявленный HTTP(S) URL один запрос к `info/refs` и сообщает об URL, которые отвечают HTTP-перенаправлением (код завершения 1). Перенаправлением команда считает окончательный ответ объявленного сервера на запрос `info/refs` со статусом 3xx, даже если libcurl отклонил один из следующих заголовков; промежуточные ответы 1xx и ответ прокси на `CONNECT` не учитываются. Ответ прокси для URL `http://` и намеренно некорректные поля заголовков HTTP/2 от враждебного сервера могут дать ложный вердикт о перенаправлении; подробности в разделе [Канонические URL источников (Canonical source URLs)](reference.md#канонические-url-источников-canonical-source-urls). Если сервер перенаправляет на тот же репозиторий, команда называет каноническое написание. Запрос идёт без credential helper, запроса пароля, дополнительных заголовков и cookie. Git всегда разрешает libcurl читать `~/.netrc`, поэтому запись netrc может ответить на запрос аутентификации от того же хоста; тогда HTTP-запросов два.

**Пример использования:**

```bash
csk check
```

Schema 3 также проверяется: MCP declarations проходят тот же валидатор и коды отказа, что install; вывод содержит реальный номер schema.

Команда проверяет структуру Skillfile schema 2, строит планы сетевых источников по файлу `source-policy.json` без сетевых обращений и сверяет лок при его наличии. Код завершения 0 означает корректность. Код 1 означает сбой проверки объявлений, политики, плана или лока. Код 2 означает ошибку конфигурации или использования. Сюда входит Skillfile, который не разбирается, пока команда определяет проект по текущему каталогу или по пути (`csk check`, `csk check .`). Для зарегистрированного проекта, указанного алиасом, и для `--all` тот же сбой разбора даёт код 1: например, `source_name_conflict` завершает `csk check` без аргумента кодом 2, а `csk check` с алиасом проекта кодом 1. Вердикт `valid` подтверждает корректность объявлений и планов. Команда не загружает источники, поэтому `csk install` может отклонить Skillfile, прошедший проверку: например, установка не принимает унаследованные записи и корень источника `path`. Набор conformance-проверок закреплён на draft vectors curator-spec до выхода следующей редакции спецификации.

### csk list

Выводит список зарегистрированных проектов и объявленных скиллов.

**Синопсис:**

```bash
usage: csk list [-h] [--paths]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--paths`: выводит пути к проектам, чекаутам и манифестам.

**Пример использования:**

```bash
csk list --paths
```

Команда печатает список всех проектов из `config.json` с путями на диске.

### csk project add

Относительный путь сохраняется как абсолютный на момент регистрации.

Регистрирует путь к проекту в конфигурации `config.json` и создает `Skillfile.json`, если файл отсутствует.

**Синопсис:**

```bash
usage: csk project add [-h] alias path
```

**Аргументы и флаги:**

* `alias`: имя алиаса проекта.
* `path`: путь к директории проекта.
* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk project add demo-app /path/to/project
```

Команда связывает алиас `demo-app` с файловым путем проекта.

### csk project resolve

Выводит информацию о выбранном `Skillfile.json`, алиасе проекта и целевых директориях без выполнения установки.

**Синопсис:**

```bash
usage: csk project resolve [-h] [target]
```

**Аргументы и флаги:**

* `target`: алиас проекта, `.` или путь к проекту.
* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk project resolve .
```

Команда показывает пути файловых адаптеров и директории генерации шимов.

## Группа: Скиллы и зависимости

Команды группы скачивают источники скиллов, проверяют структуру и генерируют файлы адаптеров.

### csk install

Для проектов со схемой 2 или 3 установка сначала завершает сохранённые транзакции, а затем проверяет владельцев записей в `.agents/skills`. При незавершённой транзакции `--dry-run` возвращает `transaction_recovery_required` и сохраняет состояние на диске. Запустите обычную установку для восстановления. Файлы и каталоги с суффиксами `.desired` и `.rollback`, которые не принадлежат транзакции, проходят обычную проверку владельца.

Выполняет установку объявленных скиллов из `Skillfile.json` по локальным git-ссылкам и скачивает отсутствующие URL-источники.

Если при установке закрытого SSH-репозитория сборки не заданы ни флаги, ни переменные окружения, ни скоупы в конфигурации: на интерактивном терминале (TTY) открывается меню обнаруженных кандидатов (агент с числом загруженных ключей и публичные ключи `*.pub` из `~/.ssh`) ; выбор сохраняется в конфиг только после явного выбора скоупа. В неинтерактивном окружении (без TTY) установка прерывается с ошибкой `build_repository_ssh_credential_missing` и выводит готовые команды `csk config build-ssh add`, сформированные из найденных кандидатов.

**Синопсис:**

```bash
usage: csk install [-h] [--all] [--dry-run] [--verbose] [--fix-gitignore]
                   [--strict-tags] [--audit [{advisory,strict}]]
                   [--build-ssh-identity PATH] [--build-ssh-agent [SOCKET]]
                   [--build-ssh-known-hosts PATH]
                   [target]
```

**Аргументы и флаги:**

* `target`: алиас проекта, `.` или путь к проекту.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--all`: выполняет установку для всех зарегистрированных проектов.
* `--dry-run`: рассчитывает план действий без изменения файлов на диске.
* `--verbose`: выводит подробный ход выполнения.
* `--fix-gitignore`: устаревший флаг; в режиме `gitignore` дописывает недостающие правила как раньше. В режиме `exclude` ничего не меняет и сообщает `no-op in exclude mode`; `.gitignore` не записывается.
* `--strict-tags`: завершает работу ошибкой, если тег локально указывает на другой коммит. Для гибридного скилла команда сверяет тег с опубликованным маркером в гибридном хранилище. Без флага она выводит предупреждение и продолжает установку.
* `--audit [{advisory,strict}]`: запускает проверку аудита перед установкой (по умолчанию: `advisory`).
* `--build-ssh-identity PATH`: файл идентичности SSH для приватных репозиториев сборки; приватный ключ или соответствующий публичный ключ в сочетании с `--build-ssh-agent` (переменная: `CSK_BUILD_SSH_IDENTITY`).
* `--build-ssh-agent [SOCKET]`: сокет SSH-агента для приватных репозиториев сборки; голый флаг или `auto` берёт `SSH_AUTH_SOCK` на POSIX, а на Windows выбирает стандартный pipe службы OpenSSH и игнорирует `SSH_AUTH_SOCK` (переменная: `CSK_BUILD_SSH_AGENT`).
* `--build-ssh-known-hosts PATH`: путь к файлу known_hosts для проверки ключей хоста (по умолчанию: `~/.ssh/known_hosts`; переменная: `CSK_BUILD_SSH_KNOWN_HOSTS`).

**Пример использования:**

```bash
csk install --verbose
```

Команда проверяет гейт аудита и раскладывает файлы скиллов в `.agents/skills`.

Для Skillfile schema 2 команда выполняет начальную установку с разрешением источников при отсутствии лока и установку по локу при его наличии. Команда читает источники `path` с диска, а источники `git` и `repository` получает через ограниченный транспорт по файлу `source-policy.json`. Если сохранённого снимка нет, команда восстанавливает его из источника: для `path` читает текущие байты, для `git` и `repository` получает точный commit из лока. Совпадение идентичности и `content_sha256` продолжает установку. Несовпадение вызывает `source_snapshot_changed`. Недоступный источник вызывает `source_snapshot_unavailable` и указывается в сообщении. Восстановление не меняет лок и не разрешает теги или ветки. Руководство находится в `docs/skillfile-sources.md`.

Для schema 3 `csk check` также проверяет MCP declarations тем же валидатором и с теми же кодами, что install, и печатает `schema_version 3 valid` только после успешной проверки. Команда ничего не записывает и не обращается к сети.

`csk init` настраивает ignore для обычных generated paths. В режиме `exclude` install автоматически поддерживает локальный блок всех собственных путей. При установке MCP с `git_policy: "local"` install автоматически добавляет и сообщает точные ignore entries для создаваемых им MCP configs; deprecated `--fix-gitignore` не нужен. Dry-run показывает эти изменения без записи. Consent запрашивается после неинтерактивных preflight-проверок и сохраняется только вместе с успешной публикацией. Отказ проекта передаёт свой код в MCP-строки; если собственного кода нет, строки показывают `blocked by project_preflight_failed`.

Before consent, install checks existing output-parent readiness and asks Git to evaluate the proposed ignore hierarchy. A root negation is repaired effectively; a conflicting nested rule refuses with `gitignore_required` and unchanged native/ignore state. Runner/evaluator names in any `args` position refuse with `mcp_command_invalid`, including path/case/suffix aliases and tokens intended as data such as `--tool node`.

Staged ignore checks preserve the live `core.excludesFile` source (including relative paths), `.git/info/exclude` and default global excludes.

Pin and no-eval rules cover recognized runners/evaluators. Known evaluator-capable
commands (including awk/sed, interpreters, editors, debuggers and command-launching
OS tools) refuse even with plain script arguments. Within each argument, csk splits
on characters outside `[A-Za-z0-9_.+-]`, ignores case, strips path prefixes and
`.exe`/`.cmd`/`.bat`/`.ps1`/`.com`, and refuses recognized names as words.
Thus `a=npx pkg`, `system("npx pkg")`, `--exec=npx` and data containing the word
`node` refuse; `--node-id` and `my-server --port 1` remain valid. This intentionally
fails closed on false positives. Direct supported pinned `npx`/`uvx` remain valid.
Base-system OS programs cannot be MCP servers, except for two exact Apple
recipes: command `xcrun` with args `["mcpbridge"]`, and command `safaridriver`
with args `["--mcp"]`. Both require the selected executable's kernel-resolved
inode to match a regular base-directory file of that exact command name.
Missing candidates, opaque copies, evaluator aliases, extra arguments and
alternate executable spellings refuse; the exception never skips host identity.
Every other normalized name in the committed base-system inventory refuses as
command regardless of PATH. That inventory combines the dated macOS snapshot
with documented Linux base and Windows System32/Git for Windows families.
This portable name layer is best-effort across OS versions; the current POSIX
host base-directory inode check remains authoritative for unlisted names.
Thus `jq` is refused even if another installation is first in PATH. The existing
evaluator/runner table remains in force. Exec-capable base names, including
`apply`, `lockf`, `xcrun`, `dtrace`, `lockstat`, `sc_usage`, `parl`, `jjs`,
`ssh-keygen` and `xcodebuild`, also refuse as argument words and interpreters.
`check` and install observe PATH without normalizing its components. On POSIX,
kernel stat/access select the first regular executable. Any selected inode also present
in `/usr/bin`, `/bin`, `/usr/sbin` or `/sbin` refuses, including symlink and
hardlink aliases. On Windows, admission checks every distinct first PATH
candidate selected by the modeled libuv and Rust rules. In each directory,
libuv tries an extended name exactly, then appends `.com` and `.exe`; Rust
tries a dotted name exactly or appends only `.exe` to an extensionless name.
PATHEXT and POSIX execute-mode checks do not apply. Each dispatcher's quoted
PATH parsing is observed without normalizing directory components; quoted
SystemRoot is resolved before the containment comparison. A refusal from either
choice blocks admission. This does not reproduce implicit cwd, application or
system searches, or later agent environments.
Batch launchers refuse with `mcp_windows_batch_unsupported` before host header
admission when a supported native write target is selected. The selected candidate's final kernel path is
compared against the resolved `%SystemRoot%`, ignoring case and normalizing
separators with a component boundary; SystemRoot is never traversed. An unset
or unresolvable SystemRoot refuses stdio commands, including pinned runners and
missing PATH candidates. Known
evaluator identities in other PATH/default directories also refuse. A searchable
PATH directory that cannot be enumerated fails closed rather than guessing
incomplete versioned or case-sensitive spellings. No command is executed.
Only each selected candidate's first 1024 bytes may be read. An unreadable
selected header refuses. Windows requires `MZ` magic and never interprets a
shebang; this does not validate a full PE image. On macOS, native recognition
requires a complete thin Mach-O fixed header with executable file type and
consistent nonzero load-command counts, or a big-endian universal header with
1 through 16 complete, nonempty architecture records and aligned offsets.
Swapped universal headers refuse. On Linux, ELF class, byte order, version,
executable/shared-object type and fixed-header size must be consistent.
Other-platform formats refuse. These bounded observations do not validate
architecture support, load commands, segments or a complete kernel-loadable
image; they do not prove that PATH continuation is impossible. Empty files and
text without `#!` refuse. A script line must end with newline within the first
256 bytes, including the newline. The interpreter word uses strict UTF-8,
splits at horizontal whitespace without shell quoting or stripping CR,
and refuses if it contains `#`. A separate `# comment` argument is permitted.
An invalid/non-executable interpreter refuses. For an otherwise opaque
interpreter, only its first two bytes are read: a current-platform native prefix
is required, and `#!`, short, text, foreign and unreadable prefixes refuse.
Two bytes cannot distinguish all files sharing a prefix (including Java and
universal Mach-O), establish loader validity, or inspect a nested chain.
These conservative refusals do not emulate every OS's script parsing.
Errors use `mcp_command_invalid` and name the bare candidate; admission never
falls through a refused choice to a later PATH entry. A missing non-base candidate retains the
portable result. Supported exact-pin runners retain their interpreter substrate
after the base-system and selected-header checks on POSIX; Windows runners
require PE magic like other Windows candidates.
This is a point-in-time host check: concurrent directory/executable replacement
or another agent's later PATH can differ, and filesystem identities are not
frozen. A same-user attacker who can write PATH directories already controls the
agent and is outside this boundary. A third-party evaluator outside base dirs
remains opaque unless its name or inode matches the evaluator inventory; a copy
outside those dirs need not share an inventoried inode. This is no sandbox or
proof of what an opaque program runs. On a CLT-only host, `xcrun` can fall back to PATH
when its developer directory lacks `mcpbridge`; that downstream tool selection
is not checked. The exception verifies the base `xcrun` identity and exact argv,
not the executable it may subsequently choose.

Any remaining bare program runs as is: csk cannot verify what it runs. Consent shows
its exact command and argument array and states this limit. This is no sandbox or
proof about arbitrary programs; non-default evaluators outside the recognized
inventory and hidden execution semantics remain the documented limit.


For schema 3, an MCP declaration contains `server` and optional local `install` options. `server.environments` uses only `claude_code`, `codex_cli`, `opencode`, `pi`, `muse`. Absence selects every writable destination (Claude Code, Codex CLI and csk-local Cursor), independently of skill agents. Explicit selectors do not widen. Known ids without writers produce `skipped: unsupported`, `path: unavailable`, including alongside another refusal; status skips do not count as drift. Invalid selectors use `mcp_declaration_invalid`. New destinations require new authority; an old narrow grant cannot approve them.

### MCP local targets and migration

```bash
csk mcp local-target add cursor --server tools --project .
csk mcp local-target list cursor --project .
csk mcp local-target remove cursor --server tools --project .
csk mcp migrate --project .
csk mcp migrate --server tools --targets claude_code --project .
csk install
```

Local targets are keyed by canonical project identity in `<config-dir>/state/mcp/local-targets/`. Both manager configuration and local-target storage must be outside every repository, including the repository containing a nested project. Omitting `--server` selects all explicitly targeted servers in that project. Adding a target needs terminal consent for each local project/server target separately; unavailable or declined consent leaves files unchanged. Removing a target needs no consent or TTY because it only narrows authority: it revokes its own local grant, and the next `csk install` removes its owned native rows while preserving other targets. Status labels the effect `local: cursor` (JSON `local: true`), outside canonical adapter semantics. Invalid local ids or repository-local storage use `mcp_local_target_invalid`.

`mcp migrate` removes only legacy Cursor array members, preserving other bytes, and records local Cursor targets in the same recoverable transaction. Mixed lists retain their canonical subset. Cursor-only lists refuse unchanged without `--targets`: fully local declarations are unsupported before 0.22, so explicitly choose canonical targets. The other deprecated form, `ignore_mode`, is preserved for `csk ignore-mode set`; both migrations are exempt from the other form's writer gate. Every ordinary Skillfile writer refuses deprecated input with `skillfile_deprecated_form` and migration guidance. Warnings go once per form to stderr, including for JSON status, and do not alone fail `status --check`. Both forms must be migrated before claiming portability; 0.22 stops reading them. Existing inline, launcher and install-option interoperability limits remain.

An unfinished transaction makes a migration retry refuse with `transaction_recovery_required` before publishing anything. Complete recovery with `csk install`, or abandon an uncommitted publication with `csk recover --rollback ID`, then retry the migration. The retry reads fresh Skillfile and local-state preimages and checks them again under the publication locks. All Skillfile writers reject unknown, empty or duplicate environment selectors with `mcp_declaration_invalid` before writes.

During recovery, csk checks each journal under the manager-home lock. A failed journal retains its sidecars and reports its ID; independent journals can finish. A missing path does not prove that a project was deleted: a moved or renamed project, or one on an unmounted volume, looks the same. When both the recorded worktree and its Git common directory are missing, automatic recovery (run by `csk install` and the other writing commands) changes nothing, keeps the journal and its backups, and fails with `transaction_project_missing`. The diagnostic names the journal ID, the recorded project and its Git common directory. If the project was moved or renamed, or its volume is unmounted, restore or remount it at the recorded path and rerun `csk install`; recovery then finishes the interrupted publication or cleanup. Only after confirming that the project was deleted, run `csk recover --rollback TRANSACTION_ID`. Before commit it restores the recorded preimages of destinations outside the project; after commit it finishes cleanup outside the project and reports `Installation was already committed; cleanup finished.` Either way it discards the project's part of the journal without inspecting it and prints a warning naming the project. If that project still exists elsewhere, its files may hold published or partial bytes, and `.csk-txn-*` sidecars with the original bytes may remain in it. If the command stops after it gave the project up, for example on power loss, ordinary recovery reports `transaction_rollback_deferred` and changes nothing; rerun the same command to finish. From then on csk never inspects, deletes or adopts files below the given-up paths, even when the project returns. A shared Git common directory that still exists, a different directory at the recorded path, a link, or an unreadable ancestor is not a missing project. Both commands then refuse until the original directories are restored at the paths shown in the diagnostic. Preserve the journal and sidecars until recovery succeeds.

### csk update

Выполняет подтягивание git-источников для каждого репозитория скиллов в каталоге `skills_root`.

**Синопсис:**

```bash
usage: csk update [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk update
```

Команда обновляет локальные git-репозитории в каталоге источников без изменения проектов.

`csk update` выполняет только fetch и только для существующих клонов: для каждого клона верхнего уровня в `skills_root` (symlink на клон тоже считается) и для каждого объявленного пути источника с клоном, включая вложенные пути. До первого fetch команда читает Skillfile зарегистрированных проектов schema 1, применимые hybrid-объявления, глобальный Skillfile и спецификации зависимостей из клонов. Если объявленный URL `git` указывает на тот же репозиторий, что и сохранённый `origin` клона, `csk update` выполняет fetch по объявленному URL и после успеха сохраняет его как `origin`, например после добавления `.git`. Клон без объявления получает fetch через свой сохранённый `origin`. Относительные локальные пути `git` разрешаются от каталога объявляющего Skillfile; текущий каталог на результат не влияет.

Для объявленного источника без клона команда выводит `skipped <source>: ...` и не клонирует его; клон создают `csk install` и `csk upgrade`. Отказ относится к одному клону, команда выводит его в stderr как `update refused <source>: <reason>`. Причины отказа: другая идентичность репозитория, источник вне `allowed_sources`, несколько написаний URL одного репозитория, userinfo в HTTP(S) URL сохранённого `origin` или несколько URL у `origin` объявленного клона. Остальные клоны команда обновляет, код завершения 1. Повреждённый Skillfile зарегистрированного проекта, hybrid- или глобальный манифест отменяет весь запуск до первого fetch. Ошибка fetch по объявленному URL называет места, где этот URL объявлен (`declared in: ...`). Подробности в разделе 11 файла `docs/v0.4-design.md`.

Репозиторий с несколькими написаниями URL (например, `https://host/team/skill` в старом worktree и `https://host/team/skill.git` в текущей ветке) отклоняют `csk update`, `csk upgrade`, `csk global update` и `csk global upgrade`, а `csk install` не клонирует его. Сообщение называет каждое написание и каждое место, где оно объявлено. `csk update` выполняет fetch только по объявленному URL. Объявление, которое отвечает HTTP-перенаправлением, завершается ошибкой `declared URL '...' is not canonical`, даже если `origin` клона уже исправлен. Подробности в разделе [Канонические URL источников (Canonical source URLs)](reference.md#канонические-url-источников-canonical-source-urls) и в описании `csk check --canonical-urls`.

Чтобы подключаться по SSH и сохранить одно написание, объявите HTTPS URL во всех местах и сопоставьте его с SSH в своей конфигурации Git, например `git config --global url."git@host:".insteadOf "https://host/"`. csk сравнивает объявления до того, как Git их перепишет, поэтому правило не добавляет второе написание, а `origin` клона сохраняет объявленный HTTPS URL. SSH-форма в одном месте и HTTPS-форма в другом дают два написания, и команда отказывает.

### csk upgrade

Скачивает свежие коммиты источников для указанного проекта и сразу запускает процесс установки.

**Синопсис:**

```bash
usage: csk upgrade [-h] [--all] [--dry-run] [--verbose] [--fix-gitignore]
                   [--strict-tags] [--audit [{advisory,strict}]]
                   [--build-ssh-identity PATH] [--build-ssh-agent [SOCKET]]
                   [--build-ssh-known-hosts PATH]
                   [target]
```

**Аргументы и флаги:**

* `target`: алиас проекта, `.` или путь к проекту.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--all`: подтягивает обновления и обновляет все зарегистрированные проекты.
* `--dry-run`: рассчитывает план действий без изменения файлов на диске.
* `--verbose`: выводит подробный ход выполнения.
* `--fix-gitignore`: устаревший флаг; в режиме `gitignore` дописывает недостающие правила как раньше. В режиме `exclude` ничего не меняет и сообщает `no-op in exclude mode`; `.gitignore` не записывается.
* `--strict-tags`: завершает работу ошибкой, если тег локально указывает на другой коммит.
* `--audit [{advisory,strict}]`: запускает проверку аудита перед установкой (по умолчанию: `advisory`).
* `--build-ssh-identity PATH`: файл идентичности SSH для приватных репозиториев сборки; приватный ключ или соответствующий публичный ключ в сочетании с `--build-ssh-agent` (переменная: `CSK_BUILD_SSH_IDENTITY`).
* `--build-ssh-agent [SOCKET]`: сокет SSH-агента для приватных репозиториев сборки; голый флаг или `auto` берёт `SSH_AUTH_SOCK` на POSIX, а на Windows выбирает стандартный pipe службы OpenSSH и игнорирует `SSH_AUTH_SOCK` (переменная: `CSK_BUILD_SSH_AGENT`).
* `--build-ssh-known-hosts PATH`: путь к файлу known_hosts для проверки ключей хоста (по умолчанию: `~/.ssh/known_hosts`; переменная: `CSK_BUILD_SSH_KNOWN_HOSTS`).

**Пример использования:**

```bash
csk upgrade --all
```

Команда скачивает новые коммиты для всех проектов и пересобирает адаптеры.

Для Skillfile schema 2 команда выполняет явное обновление: единственную операцию, которая заменяет зафиксированные ссылки, байты и состав лока. Обновление охватывает источники `path`, `git` и `repository`; ссылки `tag` и `branch` команда разрешает заново.

### csk skill check

Проверяет структуру скилла, корректность манифеста, URL зависимостей и формат файла `SKILL.md` в указанном каталоге.

**Синопсис:**

```bash
usage: csk skill check [-h] [--locale LOCALE] [--network] [--json] path
```

**Аргументы и флаги:**

* `path`: путь к директории скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--locale LOCALE`: выбранная локаль для проверки правил.
* `--network`: отправляет один запрос обнаружения Git к `info/refs` для каждого уникального объявленного HTTP(S) URL в `dependencies.skills.*.git` и `build_repositories.*.git` и сообщает об URL, которые отвечают перенаправлением, как об ошибках (`skill.dependency_url_redirect`, код завершения 1) с указанием канонической формы, когда сервер её определяет. Запрос идёт без credential helper, запроса пароля, дополнительных заголовков и cookie; `libcurl` может ответить на запрос аутентификации того же хоста из `~/.netrc` (тогда HTTP-запросов два). Недоступный хост, сбой TLS или требование аутентификации команда сообщает как предупреждение (`skill.dependency_url_unverified`, код завершения 0, строка `: ok` не выводится).
* `--json`: выводит список найденных проблем в формате JSON.

Без `--network` команда работает автономно: она проверяет URL в `dependencies.skills.*.git` общими валидаторами (`skill.dependency_url_invalid`, код завершения 1) и находит конфликтующие написания одного репозитория среди `dependencies.skills.*.git` внутри манифеста (`skill.dependency_url_conflict`, код завершения 1); `build_repositories.*.git` проходят существующую проверку схемы манифеста и в сравнении написаний не участвуют. Если манифест объявляет хотя бы один HTTP(S) URL и флаг `--network` не передан, текстовый вывод добавляет одну строку `note:` с подсказкой запустить `csk skill check --network`; она не является ошибкой, не попадает в `--json` и не меняет код завершения.

**Примеры использования:**

Проверьте рабочую копию скилла локально или с сетевой проверкой перенаправлений:

```bash
csk skill check /path/to/skill
csk skill check --network .
```

Команда проверяет файлы скилла и объявленные URL и выводит список ошибок или предупреждений. При наличии хотя бы одной ошибки команда завершается с кодом 1.

Подробные требования к манифестам, каноническим URL, компилируемым утилитам и скрипт-командам описаны в документах [Канонические URL источников](reference.md#канонические-url-источников-canonical-source-urls), [Поставка CLI-утилит](authoring-cli-commands.md) и [Руководство по созданию скиллов](skill-authoring.md).

## Группа: Global и Hybrid

Команды группы управляют скиллами пользовательского уровня и правилами гибридного связывания.

### csk global init

Создает манифест глобальных скиллов `~/.cocoaskills/global/Skillfile.json`.

**Синопсис:**

```bash
usage: csk global init [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk global init
```

Команда инициализирует структуру глобальной конфигурации пользователя.

### csk global add

Добавляет объявление глобального скилла в манифест `~/.cocoaskills/global/Skillfile.json`.

**Синопсис:**

```bash
usage: csk global add [-h] [--git GIT] [--source SOURCE] (--tag TAG |
                      --branch BRANCH | --revision REVISION)
                      name
```

**Аргументы и флаги:**

* `name`: имя скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--git GIT`: URL git-репозитория источника.
* `--source SOURCE`: имя локальной директории в `skills_root`.
* `--tag TAG`: тег git-репозитория.
* `--branch BRANCH`: ветка git-репозитория.
* `--revision REVISION`: хеш коммита.

**Пример использования:**

```bash
csk global add --git https://github.com/example/skill-metrics --tag v1.0.0 skill-metrics
```

Команда записывает скилл `skill-metrics` в глобальный манифест.

### csk global remove

Удаляет объявление скилла из файла `~/.cocoaskills/global/Skillfile.json`.

**Синопсис:**

```bash
usage: csk global remove [-h] name
```

**Аргументы и флаги:**

* `name`: имя удаляемого глобального скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk global remove skill-metrics
```

Команда удаляет запись скилла из пользовательского манифеста.

### csk global list

Выводит список объявленных глобальных скиллов.

**Синопсис:**

```bash
usage: csk global list [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk global list
```

Команда выводит имена и источники всех глобальных скиллов пользователя.

### csk global status

Показывает статус установки глобальных скиллов и состояние сборок.

**Синопсис:**

```bash
usage: csk global status [-h] [--check] [--json]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--check`: завершает выполнение с ненулевым кодом при наличии неактуальных скиллов.
* `--json`: выводит данные в формате JSON.

**Пример использования:**

```bash
csk global status --check
```

Команда проверяет актуальность файлов в пользовательских каталогах агентов.

### csk global install

При `--only` ранее установленный явно объявленный провайдер сохраняет контекст и команды, даже если выбранный скилл требует его только в режиме `runtime`.

Устанавливает глобальные скиллы из `~/.cocoaskills/global/Skillfile.json` в пользовательский профиль.

Для закрытых SSH-репозиториев сборок команда аналогично выполняет предварительную проверку кредов: на интерактивном терминале (TTY) открывает меню кандидатов (выбор сохраняется в конфиг только после явного выбора скоупа), а без TTY завершается ошибкой `build_repository_ssh_credential_missing`.

**Синопсис:**

```bash
usage: csk global install [-h] [--dry-run] [--verbose] [--strict-tags]
                          [--audit [{advisory,strict}]] [--only NAME]
                          [--build-ssh-identity PATH]
                          [--build-ssh-agent [SOCKET]]
                          [--build-ssh-known-hosts PATH]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--dry-run`: рассчитывает план действий без изменения файлов на диске.
* `--verbose`: выводит подробный ход выполнения.
* `--strict-tags`: завершает работу ошибкой, если тег локально указывает на другой коммит.
* `--audit [{advisory,strict}]`: запускает проверку аудита перед установкой (по умолчанию: `advisory`).
* `--only NAME`: ограничивает операцию указанным глобальным скиллом (повторяемый флаг). Выбранный скилл затягивает свои обязательные зависимости в замыкание исполнения. Невыбранные декларации на диске остаются без изменений.
* `--build-ssh-identity PATH`: файл идентичности SSH для приватных репозиториев сборки; приватный ключ или соответствующий публичный ключ в сочетании с `--build-ssh-agent` (переменная: `CSK_BUILD_SSH_IDENTITY`).
* `--build-ssh-agent [SOCKET]`: сокет SSH-агента для приватных репозиториев сборки; голый флаг или `auto` берёт `SSH_AUTH_SOCK` на POSIX, а на Windows выбирает стандартный pipe службы OpenSSH и игнорирует `SSH_AUTH_SOCK` (переменная: `CSK_BUILD_SSH_AGENT`).
* `--build-ssh-known-hosts PATH`: путь к файлу known_hosts для проверки ключей хоста (по умолчанию: `~/.ssh/known_hosts`; переменная: `CSK_BUILD_SSH_KNOWN_HOSTS`).

**Пример использования:**

```bash
csk global install --only skill-metrics
```

Команда разворачивает файлы скилла `skill-metrics` в пользовательские директории. Если предпочтительный каталог команд в `PATH` или один из его компонентов занят обычным файлом либо недоступен, предупреждение указывает проблемный путь и причину пропуска. Если каталог форвардеров команд (`~/.local/bin`, `~/bin` или `CSK_GLOBAL_USER_BIN`) является символической ссылкой, csk пропускает его и выдаёт предупреждение, даже если выбран запасной каталог (задайте реальный каталог через `CSK_GLOBAL_USER_BIN`, добавьте `~/.cocoaskills/global/bin` в `PATH` или используйте `csk shell-init`); символическая ссылка вместо управляемого каталога `~/.cocoaskills/global/bin` отклоняется с ошибкой.

### csk global update

Выполняет подтягивание git-источников для глобальных скиллов.

**Синопсис:**

```bash
usage: csk global update [-h] [--only NAME]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--only NAME`: ограничивает операцию указанным скиллом (повторяемый флаг).

**Пример использования:**

```bash
csk global update
```

Команда обновляет данные git-репозиториев глобальных скиллов в `skills_root`.

### csk global upgrade

Подтягивает источники из remote-репозиториев и выполняет установку глобальных скиллов.

**Синопсис:**

```bash
usage: csk global upgrade [-h] [--dry-run] [--verbose] [--strict-tags]
                          [--audit [{advisory,strict}]] [--only NAME]
                          [--build-ssh-identity PATH]
                          [--build-ssh-agent [SOCKET]]
                          [--build-ssh-known-hosts PATH]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--dry-run`: рассчитывает план действий без изменения файлов на диске.
* `--verbose`: выводит подробный ход выполнения.
* `--strict-tags`: завершает работу ошибкой, если тег локально указывает на другой коммит.
* `--audit [{advisory,strict}]`: запускает проверку аудита перед установкой (по умолчанию: `advisory`).
* `--only NAME`: обновляет только один указанный скилл (повторяемый флаг).
* `--build-ssh-identity PATH`: файл идентичности SSH для приватных репозиториев сборки; приватный ключ или соответствующий публичный ключ в сочетании с `--build-ssh-agent` (переменная: `CSK_BUILD_SSH_IDENTITY`).
* `--build-ssh-agent [SOCKET]`: сокет SSH-агента для приватных репозиториев сборки; голый флаг или `auto` берёт `SSH_AUTH_SOCK` на POSIX, а на Windows выбирает стандартный pipe службы OpenSSH и игнорирует `SSH_AUTH_SOCK` (переменная: `CSK_BUILD_SSH_AGENT`).
* `--build-ssh-known-hosts PATH`: путь к файлу known_hosts для проверки ключей хоста (по умолчанию: `~/.ssh/known_hosts`; переменная: `CSK_BUILD_SSH_KNOWN_HOSTS`).

**Пример использования:**

```bash
csk global upgrade
```

Команда запрашивает изменения из репозиториев и пересобирает файлы глобального контекста.

### csk hybrid add

Точный путь с разделителем, например `team/app`, разрешается относительно текущего каталога в момент добавления и сохраняется как абсолютный. Значение `app` обозначает допустимый псевдоним проекта. Для одноимённого каталога укажите `./app`. Имена `My Project` и `.hidden` не являются допустимыми псевдонимами и разрешаются как точные пути. Шаблоны сопоставляются с полным путём проекта. Чтобы обновить старую запись с относительным путём, повторите `hybrid add` из каталога, относительно которого указан путь.

Добавляет объявление гибридного скилла с привязкой к целевым проектам по алиасу, пути или глоб-шаблону.

**Синопсис:**

```bash
usage: csk hybrid add [-h] [--git GIT] (--tag TAG | --branch BRANCH |
                      --revision REVISION) --target TARGET
                      name
```

**Аргументы и флаги:**

* `name`: имя скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--git GIT`: URL git-репозитория источника.
* `--tag TAG`: тег git-репозитория.
* `--branch BRANCH`: ветка git-репозитория.
* `--revision REVISION`: хеш коммита.
* `--target TARGET`: алиас проекта, абсолютный путь или глоб-шаблон (повторяемый флаг).

**Пример использования:**

```bash
csk hybrid add --git https://github.com/example/workflow-lint --tag v1.2.0 --target demo-ios workflow-lint
```

Команда привязывает скилл `workflow-lint` к проекту `demo-ios`.

### csk hybrid remove

Удаляет объявление гибридного скилла из манифеста `~/.cocoaskills/hybrid/Skillfile.json`.

**Синопсис:**

```bash
usage: csk hybrid remove [-h] name
```

**Аргументы и флаги:**

* `name`: имя удаляемого скилла.
* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk hybrid remove workflow-lint
```

Команда удаляет конфигурацию гибридного скилла из пользовательского файла.

### csk hybrid list

Выводит список гибридных скиллов и правил привязки к проектам.

**Синопсис:**

```bash
usage: csk hybrid list [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk hybrid list
```

Команда выводит имена скиллов, источники и их целевые шаблоны.

### csk hybrid status

Выводит текущее состояние объявлений гибридных скиллов и локального хранилища.

**Синопсис:**

```bash
usage: csk hybrid status [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk hybrid status
```

Команда показывает активность гибридных связей для текущих проектов.

## Группа: Сборки и аудит

Команды группы выполняют статический аудит безопасности и очищают временные файлы хранилища.

### csk audit

При `--all` ошибка одного зарегистрированного проекта или глобального манифеста сохраняется в результате. Остальные доступные отчёты возвращаются вместе с ненулевым кодом завершения. Аудит считает локальными скиллы без указанного Git-источника.

Запускает детерминированный статический аудит безопасности для объявленных скиллов.

**Синопсис:**

```bash
usage: csk audit [-h] [--all] [--global] [--json] [--allow CONTENT_SHA256]
                 [--reason REASON] [--publish RECORD] [--registry REGISTRY]
                 [--token-file PATH]
                 [target]
```

**Аргументы и флаги:**

* `target`: алиас проекта, `.` или путь к проекту.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--all`: выполняет аудит всех зарегистрированных проектов и глобальных скиллов.
* `--global`: выполняет аудит только для глобальных скиллов.
* `--json`: выводит результат в формате JSON.
* `--allow CONTENT_SHA256`: разрешает устаревший хеш содержимого для проверок схем v1/v2.
* `--reason REASON`: обязательное текстовое обоснование применения флага `--allow`.
* `--publish RECORD`: отправляет подписанный JSON-файл отчета в реестр аудита.
* `--registry REGISTRY`: URL реестра аудита для публикации отчета.
* `--token-file PATH`: обычный UTF-8 файл с токеном реестра размером не более 64 KiB; размер проверяется по открытому descriptor до чтения. На POSIX чтение для группы и остальных пользователей запрещено (например, права `0600`; `0620` также допустимы, поскольку запись для группы не даёт права чтения). Токен содержит только `A-Za-z0-9-._~+/=`; допускается один завершающий LF или CRLF. Пробелы и другие символы отклоняются, а не удаляются. Явно указанный файл имеет приоритет перед `CSK_REGISTRY_TOKEN`; непригодный или пустой файл приводит к отказу без перехода к переменной окружения.
* `CSK_REGISTRY_TOKEN`: источник токена реестра, когда `--token-file` не указан.
* `--token`: отклоняется с подсказкой использовать `CSK_REGISTRY_TOKEN` или `--token-file`; значение не выводится. Подробнее о том, что показывают ошибки usage, см. раздел «Коды возврата».

**Пример использования:**

```bash
csk audit --all --json
```

Команда сканирует декларации и выводит отчет безопасности в формате JSON.

### csk cache prune

`csk cache prune [--keep-last N] [--older-than D] [--dry-run] [--json]`
plans removal of commit-keyed snapshots. Reachable commits and snapshots published
within the last 24 hours are retained. The optional windows additionally retain
the N newest commits per source (including reachable commits) and snapshots whose
age is at most D. Use a duration such as `72h30m`, whole days such as `14`, or
`14d`. Age comparisons preserve nanoseconds. JSON reports the whole-second
portion of the age window. csk uses publication time for last use.

Snapshots referenced by registered consumers, global or hybrid installations,
source locks, current and retained generations of installed profiles, or an
in-flight transaction remain protected. For a profile, csk validates the
registration and its digest-pinned context lock, then retains snapshots matching
a Git member’s commit. Profile package stores stay outside the snapshot sweep. Unreadable reference
sources retain everything and produce exit 1. A dry run refuses pending transaction
recovery and preserves all state. A real invocation completes recovery before
pruning. Interrupted snapshot removals are cleaned only after reference discovery
succeeds. Destructive removal uses held directory descriptors on POSIX and native
directory handles on Windows. Without a supported mutation API, entries remain
intact and the command reports failure. JSON includes each entry’s reason and both allocated and logical sizes.
Hard links count once per entry. Filesystem clones may share their storage.
A real skill directory whose install marker is proven absent supplies no snapshot
reference. An unreadable marker or directory still prevents collection. If an
otherwise valid snapshot has unexpected siblings or encloses another referenced
snapshot, it counts towards the per-source window and byte totals. Its policy action can be `remove`, but a real run refuses
the unsafe removal, leaves `removed` false, warns and exits 1. A warning for a
foreign cache entry outside the managed layout does not itself fail the run.
Temporary snapshot publication directories have no recorded owner or lease. A
collector preserves them because another install may still be extracting there.

### csk gc

Удаляет неиспользуемые runtime-директории, snapshot-записи, просроченный кэш сборок (старше 24 часов) и устаревшие записи реестра клиентов.

**Синопсис:**

```bash
usage: csk gc [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk gc
```

Команда удаляет неиспользуемые файлы под блокировкой менеджера. Код 1 означает,
что очистка не удалась: при чтении хранилища snapshot или runtime либо при
удалении записи произошла ошибка. Записи, которые csk сохраняет намеренно, дают
предупреждение и код 0, как в 0.24.1: неполная проверка ссылок, недоказанная
граница кэша, посторонние файлы рядом со snapshot, изменённое дерево runtime.
`csk cache prune` по-прежнему возвращает код 1, если набор ссылок неопределён.
Файлы `.DS_Store` в каталогах runtime и скиллов и обычные файлы в каталоге скиллов,
например README, не мешают очистке. Если сохранённые записи runtime не позволяют
очистить snapshot, `gc` сообщает, что очистка snapshot пропущена.

## Группа: Сервисные

Команды группы управляют конфигурацией `csk` на уровне машины и настройкой оболочки shell.

### csk bootstrap

Необязательная команда сохраняет настройки машины в файле `~/.cocoaskills/config.json` или по пути из `CSK_CONFIG`. До первой записи csk использует настройки в памяти и учитывает системную конфигурацию. По умолчанию каталог скиллов — `skills` рядом с файлом конфигурации. Команды чтения оставляют файл отсутствующим. Повреждённая конфигурация приводит к ошибке.

В схеме 1 пользовательский файл обязан содержать `skills_root`. Если установка 0.24.1 читала старый файл без этого поля за счёт системной настройки, перенесите действующее значение из системной конфигурации в пользовательский файл. Первая запись на новой машине, включая `bootstrap`, сохраняет действующий каталог. Изменение системного каталога позже требует обновления пользовательского поля. Унаследованные необязательные настройки, например `preferred_locale`, продолжают поступать из системного файла после последующих операций записи.

csk публикует конфигурацию атомарно. После аварийного завершения перед публикацией в каталоге конфигурации может остаться временный файл `.config-*.tmp`. Он не используется при чтении. Проверив, что все процессы csk с этой конфигурацией завершены, можно удалить оставшийся временный файл.

**Синопсис:**

```bash
usage: csk bootstrap [-h] [--skills-root SKILLS_ROOT]
                     [--preferred-locale PREFERRED_LOCALE]
                     [--default-agents DEFAULT_AGENTS] [--non-interactive]
                     [--force | --if-missing]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `--skills-root SKILLS_ROOT`: каталог для хранения git-репозиториев скиллов.
* `--preferred-locale PREFERRED_LOCALE`: предпочитаемая локаль установки (например, `ru`).
* `--default-agents DEFAULT_AGENTS`: список агентов по умолчанию через запятую (`codex_cli`, `claude_code`, `cursor`, `gemini`, `opencode`, `windsurf`).
* `--non-interactive`: сохранён для совместимости. Команда всегда работает без вопросов.
* `--force`: перезаписывает действующий файл конфигурации без подтверждения.
* `--if-missing`: создает файл только при его отсутствии.

**Пример использования:**

```bash
csk bootstrap --non-interactive --if-missing
```

Команда генерирует базовый файл `config.json`.

### csk config show

Выводит путь к файлу конфигурации и его текущее JSON-содержимое.

**Синопсис:**

```bash
usage: csk config show [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

**Пример использования:**

```bash
csk config show
```

Команда выводит путь к `config.json` и структурированное дерево настроек.

### csk config build-ssh

Управляет скоупами SSH-кредов для внешних репозиториев сборки (`go-repository-v1`).

Скоуп является префиксом канонической идентичности репозитория (`host` или `host/namespace`). При выборе кредов побеждает самый длинный совпавший скоуп, причем сопоставление выполняется строго по границе сегмента `/`. Флаги `--build-ssh-*` и переменные окружения `CSK_BUILD_SSH_*` имеют приоритет над любой записью в конфигурационном файле.

**Синопсис:**

```bash
usage: csk config build-ssh [-h] {add,doctor,list,remove} ...
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `add`: добавляет или перезаписывает скоуп SSH-кредов.
* `doctor`: prints read-only local diagnostics and operator setup steps.
* `list`: выводит список настроенных скоупов SSH-кредов.
* `remove`: удаляет скоуп SSH-кредов.

Записи конфигурации сохраняются в файле `~/.cocoaskills/config.json` в секции `build_ssh`. Для добавления записи требуется указать минимум один из флагов `--agent` или `--identity`.

**Примеры использования:**

```bash
# Namespace scope: prefer a private identity with the operator agent
csk config build-ssh add gitlab.example.com/portals/infra \
    --agent auto --identity ~/.ssh/work

# Скоуп хоста: приватный ключ с диска без агента
csk config build-ssh add gitlab.example.com --identity ~/.ssh/personal

# Просмотр настроенных скоупов
csk config build-ssh list

# Удаление скоупа
csk config build-ssh remove gitlab.example.com/portals/infra
```

Команда управляет правилами аутентификации SSH в файле `~/.cocoaskills/config.json`.

### csk config build-ssh add

Добавляет или обновляет настройки SSH-аутентификации для указанного скоупа.

**Синопсис:**

```bash
usage: csk config build-ssh add [-h] [--agent [SOCKET]] [--identity PATH]
                                [--known-hosts PATH]
                                scope
```

**Аргументы и флаги:**

* `scope`: префикс канонической идентичности, например `gitlab.example.com/group`.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--agent [SOCKET]`: использовать сокет SSH-агента оператора. Голый флаг или значение `auto` подключают `SSH_AUTH_SOCK` на POSIX. На Windows они выбирают стандартный pipe службы OpenSSH и игнорируют `SSH_AUTH_SOCK`.
* `--identity PATH`: путь к файлу идентичности. Указание файла `.pub` при заданном `--agent` фиксирует (пинит) предъявляемый ключ агента; без `--agent` определяет путь к приватному ключу на диске.
* `--known-hosts PATH`: переопределение файла known_hosts для выбранного скоупа.

### csk config build-ssh doctor

Локальная проверка метаданных без изменения состояния и инструкции по настройке:

```text
csk config build-ssh doctor [scope-or-identity] [--identity PATH] [--agent SOCKET] [--all-os]
```

Doctor сообщает, когда файл конфигурации машины отсутствует, и использует
настройки по умолчанию с учётом системной конфигурации. При ошибке чтения или
некорректном конфиге диагностика сообщает об этом и использует явные флаги и
переменные окружения.
Команда не создаёт и не исправляет конфиг. При корректном конфиге выбирается
самый длинный подходящий скоуп; явные флаги и `CSK_BUILD_SSH_*` имеют приоритет.
`--agent auto` выбирает стандартный pipe службы OpenSSH на Windows и
`SSH_AUTH_SOCK` на POSIX, как и допуск сборки. На Windows значение `SSH_AUTH_SOCK`
из окружения игнорируется. Интерактивный выбор предлагает агент на Windows
только при наличии стандартного pipe; произвольный сокет из окружения не
становится запасным вариантом.
Без `--all-os` инструкции соответствуют текущей ОС. Команда не обращается к сети,
не показывает запросы ввода, не создаёт подписи, не обращается к токену и не
изменяет агент. Отсутствующие инструменты и неоднозначные метаданные дают
`unknown`, а не отказ из-за непригодного ключа. На POSIX проверка stat
устанавливает непригодные права, если файл принадлежит текущему пользователю
и допускает любые права для группы или остальных. Проверка не зависит от
отпечатка и соседнего публичного файла. При выбранном агенте такой отказ для
файла возможен только после подтверждения, что ключа нет в агенте. На Windows
состояние прав остаётся неизвестным. csk не меняет владельца и права. Для `.pub`
выводится пояснение: фиксация публичного ключа требует совпадающего ключа в
агенте; смена прав не превращает публичный ключ в приватный ключ для подписи.

Проверка `ssh-keygen -y -P ""` с пустой парольной фразой выполняется также для
контейнеров security key и старых PEM-файлов независимо от успешности получения
отпечатка. Она читает локальный контейнер без подписи и обращения к токену.
Однозначный признак парольной фразы вызывает отказ, если выбранный агент не
может предоставить ключ; недоступный агент или неоднозначный результат остаются
неизвестными. Совпадение ключа в агенте не доказывает возможность подписи.

Проверка провайдера выполняет `ssh -G -T -F <null-device>` с очищенным окружением.
Отсутствие провайдера устанавливается только по единственной необработанной
строке `securitykeyprovider none` или `securitykeyprovider $SSH_SK_PROVIDER`:
эта переменная не имеет значения ни в проверке, ни при SSH-загрузке. Варианты
пробелов, противоречивые строки, stderr и незнакомые метаданные дают неизвестный
результат. SK-ключ с доказанным отсутствием провайдера отклоняется даже при
наличии в агенте: Apple SSH теряет фиксацию такого ключа. Для зашифрованного
SK-контейнера без агента сначала сообщается о парольной фразе. Суффикс `.pub`
или сокет агента, похожий на macOS-путь, сами по себе не доказывают сбой.

Вывод содержит наличие терминала (запросы ввода всё равно отключены), число
ключей агента и наличие выбранного ключа, если они установлены. Причины
неизвестного состояния различаются для отсутствующего, необычного или
нераспознанного файла. Ошибка раскрытия домашнего каталога тоже даёт неизвестный
результат. Закрытый stdin или stderr отображается как `not attached`; doctor
продолжает работать. При заданном скоупе репозитория doctor проверяет наличие
локального ключа хоста через `ssh-keygen -F` и выбранный `known_hosts`, по
умолчанию `~/.ssh/known_hosts`; `CSK_BUILD_SSH_KNOWN_HOSTS` переопределяет файл.
Локальная запись не подтверждает отпечаток сервера; соединение с хостом не
выполняется.

Диагностика doctor и проверки перед сборкой экранирует управляющие символы
терминала во внешних данных, включая пути и вывод инструментов. Аргументы
предлагаемых команд настройки учётных данных заключаются в кавычки оболочки
для копирования в bash или zsh; значения JSON сохраняют исходное содержимое.

SSH-запросы ввода отключены. Доказанно непригодный выбор отклоняется локально с
`build_repository_ssh_credential_unusable` и классификацией `auth-unavailable`,
поэтому явно объявленный запасной транспорт остаётся допустимым. Предпочтителен
путь к приватному ключу вместе с агентом: SSH может использовать загруженный
ключ или файл. `.pub` только фиксирует ключ, уже доступный выбранному агенту.

Агентом и ключами управляет владелец компьютера, а не csk. Загружая ключ,
используйте `ssh-add -t 1h <private-key>` со временем жизни под задачу, не дольше
необходимого. Управление этим сроком — отдельная ответственность оператора.

На macOS системный агент не умеет подписывать USB security key; добавленный
ключ перекрывает файловый маршрут. Оператор может удалить его командой
`ssh-add -d <key>.pub`. Для аппаратных ключей используйте Homebrew OpenSSH и его
агент; ключ с PIN в агенте дополнительно требует настроенной владельцем
поддержки askpass/display. Doctor выводит команды и ограничения. На POSIX
произвольный агент, например 1Password, выбирается через
`--agent <socket> --identity <key>.pub`. На native Windows doctor не предлагает
эту POSIX-команду; `--all-os` показывает её с явной пометкой POSIX.

Все аппаратные маршруты остаются непроверенными на реальном токене; результаты
с программным посредником не доказывают совместимость оборудования. Локальные
проверки программных ключей и отказы протестированы на macOS, Linux и native
Windows OpenSSH. Windows-проверки используют пустой временный каталог системных
данных и нормализуют CRLF; системное доверие не наследуется, агент не изменяется.
Ограничения Windows ACL остаются неизвестными, их не выводят из POSIX mode bits.
Внешние сборки на Linux пока не поддерживаются. На Windows служба OpenSSH
поддерживается через `--agent auto`; предпочтителен `--identity <private-key>`.
Доказанно зашифрованный файл отклоняется до создания wrapper и сетевого обращения
на Windows и POSIX, если агент не выбран либо подтверждено отсутствие ключа в
выбранном агенте. Недоступный агент или неоднозначный результат остаются
неизвестными и не доказывают отсутствие ключа. Совпадающий загруженный ключ
разрешает маршрут через агент; подтверждённо пустой агент не разблокирует файл.
Doctor выводит команды настройки и выбора для владельца компьютера. Загрузки
через программные ключи и службу агента на native Windows проверены настоящими
Git/SSH; Windows hardware остаётся непроверенным, а произвольные pipe сторонних
агентов не поддерживаются.

### csk config build-ssh list

Выводит список всех зарегистрированных скоупов SSH-кредов.

**Синопсис:**

```bash
usage: csk config build-ssh list [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

### csk config build-ssh remove

Удаляет сохраненный скоуп SSH-кредов из конфигурации.

**Синопсис:**

```bash
usage: csk config build-ssh remove [-h] scope
```

**Аргументы и флаги:**

* `scope`: префикс канонической идентичности удаляемого скоупа.
* `-h`, `--help`: выводит краткое справочное сообщение.

### csk config build-https

Управляет скоупами HTTPS-токенов для внешних репозиториев сборки (`go-repository-v1`).

Скоупы используют ту же грамматику, что и `build-ssh`: префикс канонической идентичности, сопоставление по границам сегментов `/`, побеждает самый длинный совпавший скоуп. Конфигурация хранит источник токена, а не сам токен. Переменная окружения `CSK_BUILD_HTTPS_TOKEN` перекрывает любой скоуп на один запуск; переменная `CSK_BUILD_HTTPS_HOST` ограничивает это перекрытие одним хостом.

**Синопсис:**

```bash
usage: csk config build-https [-h] {add,login,list,remove} ...
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.
* `add`: добавляет или перезаписывает скоуп источника токена.
* `login`: сохраняет токен через Git credential helper оператора и выбирает его для скоупа.
* `list`: выводит список настроенных скоупов.
* `remove`: удаляет скоуп и связанную запись keyring.

**Примеры использования:**

```bash
# Использовать существующие HTTPS-креды Git для хоста
csk config build-https add gitlab.example.com/portals/infra --token-source git-credentials

# Сохранить personal access token через credential helper (скрытый ввод)
csk config build-https login gitlab.example.com/vendor

# Читать токен из переменной окружения (CI и headless)
csk config build-https add ci.example.com --token-env MY_CI_TOKEN

# Просмотр и удаление
csk config build-https list
csk config build-https remove gitlab.example.com/vendor
```

Команда управляет правилами в секции `build_https` файла `~/.cocoaskills/config.json`.

### csk config build-https add

Добавляет или обновляет источник токена для указанного скоупа.

**Синопсис:**

```bash
usage: csk config build-https add [-h] [--token-source {git-credentials,keyring}]
                                  [--token-env NAME] [--username NAME]
                                  scope
```

**Аргументы и флаги:**

* `scope`: префикс канонической идентичности, например `gitlab.example.com/group`.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--token-source {git-credentials,keyring}`: источник токена. `git-credentials` читает существующую HTTPS-запись оператора для хоста; `keyring` читает токен, сохраненный командой `login`.
* `--token-env NAME`: имя переменной окружения (`[A-Za-z_][A-Za-z0-9_]{0,127}`, полное совпадение), из которой токен читается на входе в процесс. Иное значение отклоняется без вывода самого значения. Ошибки установки называют только скоуп (`the environment variable configured for build_https scope '<scope>' is not set`), а не имя переменной; настроенное NAME показывает `csk config build-https list`.
* `--username NAME`: имя пользователя HTTPS (по умолчанию `token`).

Требуется ровно один из флагов `--token-source` или `--token-env`. Литеральный токен не принимается ни одним флагом. Старый `--token` отклоняется без вывода его значения.

### csk config build-https login

Сохраняет personal access token через Git credential helper оператора под неймспейснутым именем пользователя `csk-build-https:<scope>` и выбирает источник `keyring` для скоупа. Ввод скрытый; при отсутствии TTY токен читается из stdin. Запись проверяется обратным чтением: helper, который молча ничего не сохранил, приводит к ошибке с платформенной подсказкой.

**Синопсис:**

```bash
usage: csk config build-https login [-h] [--username NAME] scope
```

**Аргументы и флаги:**

* `scope`: префикс канонической идентичности.
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--username NAME`: имя пользователя HTTPS, предъявляемое при fetch (по умолчанию `token`).

### csk config build-https list

Выводит список всех настроенных скоупов; для источника `keyring` дополнительно показывает, сохранен ли токен (`stored=yes` или `stored=NO`).

**Синопсис:**

```bash
usage: csk config build-https list [-h]
```

**Аргументы и флаги:**

* `-h`, `--help`: выводит краткое справочное сообщение.

### csk config build-https remove

Удаляет скоуп из конфигурации и связанную запись keyring, если она существует.

**Синопсис:**

```bash
usage: csk config build-https remove [-h] scope
```

**Аргументы и флаги:**

* `scope`: префикс канонической идентичности удаляемого скоупа.
* `-h`, `--help`: выводит краткое справочное сообщение.

### csk shell-init

В ревизии `A-warning` проектные фрагменты `.agents/env.sh` и `.agents/env.ps1` исполняются с предупреждением, если их содержимое впервые увидено или изменилось после одобрения. Хук предупреждает об одном пути один раз за сеанс shell. После обновления csk заново выполните `csk shell-init --install`, если используете ранее сохранённую копию хука.

`csk hook approve <путь>` записывает SHA-256 прочитанного файла и время одобрения. `csk hook approvals` показывает состояние машины. `csk hook revoke <путь>` удаляет одобрение. csk хранит записи в `hook-approvals.json` рядом с машинной конфигурацией. При установке сгенерированных проектных фрагментов csk публикует их одобрения той же транзакцией. Для изменённого фрагмента требуется новое одобрение.

Одобрения доверяются только каталогу машины, который принадлежит пользователю, не доступен для записи группе и другим и не является ссылкой. Через стабильную ссылку `csk status` работает, но одобрения из неё не принимает. Если каталог небезопасен, `csk install` не записывает одобрения и выводит предупреждение `shell_hook_env_unapproved` с причиной, а `csk status` показывает фрагменты неодобренными с той же причиной. `csk hook approve` в таком каталоге отказывает. При сообщении `permits untrusted mutation` выполните `chmod go-w <каталог>`. При сообщении `unsafe shell-hook approval directory` проверьте назначение ссылки и укажите в `CSK_CONFIG` путь к `config.json` в проверенном физическом каталоге.

Генерирует код интеграции с оболочкой или устанавливает хук автоматического добавления `.agents/bin` в PATH.

Проектные `env.sh` и `env.ps1` добавляют `.agents/bin` в конец `PATH`, поэтому уже доступные команды имеют приоритет. Для обновления ранее созданных файлов окружения выполните `csk install`.

Хук `A-warning` проверяет дайджест выбранного проектного файла перед активацией.
Для нового или изменённого файла оболочка один раз за сеанс выводит путь и
команду `csk hook approve`. В этой ревизии активация продолжается: хук
подключает файл по его пути, как csk 0.24.1, одобрен файл или нет. Поэтому
`BASH_SOURCE[0]`, `%N` в zsh и `$MyInvocation` в PowerShell указывают на сам
файл, а фрагменты, созданные прежними версиями csk или изменённые вручную,
получают те же `CSK_PROJECT_ROOT` и `PATH`, что и раньше. Будущая ревизия
`B-enforcing` будет исполнять только проверенные байты. Чтобы пользовательский
фрагмент и тогда находил соседние файлы, используйте путь выбранного скрипта:
`env_dir=$(dirname -- "$CSK_ACTIVE_ENV")` в Bash и zsh или
`$envDir = Split-Path -LiteralPath $env:CSK_ACTIVE_ENV` в PowerShell. Кавычки
в POSIX-примере сохраняют пробелы в пути.

Если доверие к файлу нельзя установить (ссылка вместо файла или каталога
`.agents`, нечитаемый файл, каталог одобрений с правом записи для группы или
других, ссылка вместо каталога машины), хук считает файл неодобренным: один раз
за сеанс выводит `shell_hook_env_unapproved` и подключает файл. Если проверку не
удалось запустить совсем (например, интерпретатор удалён при обновлении
пакета), то же предупреждение дополнительно советует заново выполнить
`csk shell-init --install`. Проверку запускает интерпретатор
установки csk, которая создала хук. Для установки через Homebrew хук использует
путь через `opt`, а не каталог версии в `Cellar`, поэтому `brew upgrade` с
последующей очисткой его не ломает. После перемещения или удаления установки
заново выполните `csk shell-init --install` и подключите обновлённый хук; до
этого хук один раз предупреждает об этом и подключает файл.

**Синопсис:**

```bash
usage: csk shell-init [-h] [--no-global] [--install]
                      [{auto,zsh,bash,powershell}]
```

**Аргументы и флаги:**

* `{auto,zsh,bash,powershell}`: выбор синтаксиса оболочки (по умолчанию: `auto`).
* `-h`, `--help`: выводит краткое справочное сообщение.
* `--no-global`: отключает регистрацию глобального каталога бинарников CocoaSkills.
* `--install`: сохраняет хук в домашний каталог и выводит инструкцию подключения в профиль.

**Пример использования:**

```bash
csk shell-init --install zsh
```

Команда сохраняет скрипт активации и выводит строки для добавления в `~/.zshrc`.

## Коды возврата

Утилита `csk` использует следующие коды завершения процесса:

* `0`: операция выполнена успешно.
* `1`: произошла ошибка при обработке скилла или проекта.
* `2`: ошибка конфигурации или невалидный синтаксис аргументов.
* `3`: блокировка файлов хранилища занята другим процессом.

### Ошибки usage и значения из argv

Каждый парсер и подпарсер `csk` печатает ошибку usage по закрытому шаблону. Текст собирается из частей, которые задаёт сам парсер: строк опций, dest, metavar и объявленных вариантов `choices`. Любая часть, пришедшая из argv, заменяется на `<value not shown>`: неизвестные аргументы, значение вне `choices`, неприводимое типизированное значение, неоднозначный префикс опции. Например:

```text
csk audit: error: argument -h/--help: ignored explicit argument <value not shown>
csk: error: unrecognized arguments: <value not shown>
```

Сообщение, не подошедшее ни под один шаблон argparse, заменяется на `invalid usage (details not shown); run 'csk <command> --help'`. Код возврата остаётся `2`. Списка «опасных» написаний `--token*` нет: опечатки, похожие символы, сокращения и склеенные формы обрабатываются тем же механизмом, что и любой другой ввод.

Значения опций с учётными данными (`--token-file` PATH, `--token-env` NAME, `--token-source`) не выводятся ни в одной ошибке или диагностике. Успешный вывод `csk config build-https list` может показывать настроенное NAME.

**Граница:** позиционные аргументы являются данными команды. Значение, переданное позиционно, в том числе после `--`, может появиться в собственных ошибках этой команды (например, `error: Unknown project alias: …`). Ошибки usage значений argv не показывают.

#### Compatibility bounds for credential NAMEs and command data

`csk config build-https add --token-env NAME` accepts exactly an ASCII letter
or underscore followed by zero to 127 ASCII letters, digits or underscores
(full-string match; maximum 128 characters). Lower-case and mixed-case NAMEs
are accepted. An identifier-shaped secret such as `ghp_abcdef123456` also
matches; this grammar cannot distinguish a NAME from a pasted token.

Compared with the existing configuration loader's `str.isidentifier()` grammar
(maximum 4096 characters), the CLI now refuses non-ASCII identifiers such as
`ÜBER_TOKEN`, and otherwise valid identifiers of 129–4096 characters. Existing
configuration entries in those classes still load and work; this command cannot
recreate them. Empty strings, digit-first names, punctuation, whitespace,
newlines and leading dashes are also refused. A leading-dash separate value is
parsed as an option (missing NAME); `--token-env=VALUE` applies the NAME grammar
to the full attached value. Neither refusal echoes the supplied value.

The command-data bound includes **all positional arguments and all values of
non-credential options**, including values supplied after `--`, lookalike-dash
or leading-space spellings that argparse treats as positionals, and values
reused both as a credential and as command data. These values may appear in a
command's execution errors: for example an unknown project alias, a build-HTTPS
scope, or the audit record path supplied to `audit --publish PATH`. This bound
does not cover usage errors: those never show argv values. Credential-only
values (`--token-file`, `--token-env`, `--token-source`) remain absent from error
and diagnostic output; successful `config build-https list` may show NAME.

В проверках MCP-зависимостей запись Codex с `enabled = false` считается отключённой. При согласовании запуска через менеджер пакетов csk показывает аргументы и сообщает, что не может проверить запускаемую программу. Проверенные рецепты `npx` и `uvx` по-прежнему требуют согласия.

## Go toolchain selection

Both Go build drivers use an absolute launcher. An explicit `CSK_GO` executable or
`GOROOT` directory takes precedence and must pass the existing native executable,
Go family and toolchain fingerprint checks. If both variables are set they must identify
the same executable. Package content and the caller's PATH cannot select the launcher.

On macOS and Linux (amd64 and arm64), csk can download the official Go 1.27.4
archive after checking the explicit selection, the validated stored toolchain and
the compatible installation at each of these fixed roots in order:
`/opt/homebrew/opt/go/libexec`, `/usr/local/go`, `/usr/lib/go`, `/usr/local/opt/go/libexec`. It verifies
the entire archive digest before extraction. A download that receives no data for 30
seconds, or does not finish within an hour (enough for the archive at about 160 kbit/s),
refuses with `toolchain_download_timeout`; an archive larger than 256 MiB refuses with
`toolchain_provisioning_failed`. Nothing is published, and the next run starts the
download again. The manager publishes the toolchain at
`<csk-home>/tools/store/go/1.27.4/<os>-<arch>/go` alongside a private csk receipt.
`CSK_NO_AUTO_TOOLCHAIN` set to `1`, `true`, `yes` or `on` (case-insensitive, surrounding
blanks ignored) disables the download and still allows a validated stored installation or
a compatible fixed host root. Unset, empty, `0`, `false`, `no` and `off` allow it; any other
value refuses with `invalid_toolchain_opt_out`, naming the variable and the accepted values.
Status and dry runs only inspect existing selections. Windows uses an explicit installation.

A fixed root is used only when its launcher, its `bin` directory, the resolved root and
every ancestor directory up to `/`, on both the fixed path and the resolved target, are
owned by root or the current user and are not writable by other users. Group write is
accepted only for a root-equivalent group: gid 0 (root or wheel) on every POSIX host and,
on macOS, gid 80 (admin), whose members are administrators. Otherwise csk prints
`go-v1 go_root_skipped` with the root, the offending path and the reason, and continues
with the next root. A standard Homebrew prefix, owned by the installing user with group
admin, is therefore usable. A prefix shared through another group is skipped, and csk
downloads Go unless `CSK_GO` or `GOROOT` selects one, for example
`CSK_GO=/opt/homebrew/opt/go/libexec/bin/go`.

An explicit selection inside the csk home is accepted only when it is the verified stored
launcher itself, for example `GOROOT=~/.cocoaskills/tools/store/go/1.27.4/darwin-arm64/go`;
csk then treats it as the stored copy. Any other path inside the home, or a stored copy
that no longer verifies, refuses with `untrusted_go_executable` and says to unset `CSK_GO`
and `GOROOT` or to select a Go installation outside the home.

csk never uses, removes or overwrites a damaged stored entry (a changed receipt or
launcher, a lost private mode, an extra hard link, missing files). It keeps the entry for
inspection and continues with the fixed roots; when one of them serves the build, csk
prints `go-v1 go_store_unusable` naming the entry. Otherwise the build refuses with
`toolchain_provisioning_failed`, also with downloads disabled, and the message names the
exact entry, for example `<csk-home>/tools/store/go/1.27.4/darwin-arm64`. When all csk
processes using that home have stopped, move that directory out of the Go store and rerun
the command; it publishes a fresh verified copy. A store directory above the entry that
lost its owner-only `0700` mode is named the same way with the `chmod 700` repair.
A private `.csk-go-*` staging directory from an interrupted process can also be
removed after confirming that no install is running.

The stored toolchain takes about 230 MB on disk per platform (the archive is about
70 MB). csk never deletes it: neither `csk gc` nor `csk cache prune` touches
`<csk-home>/tools/`, and a csk release that pins a newer Go leaves the older
`<csk-home>/tools/store/go/<version>/` directory behind. To reclaim the space, stop
every csk process that uses the home, then delete the version directories you no
longer need, for example `rm -rf ~/.cocoaskills/tools/store/go/1.27.4`. The directories
are owner-writable, so no mode change is needed. Removing the version the running csk
pins makes the next Go build download and verify it again, unless an explicit or fixed
Go root serves it.
