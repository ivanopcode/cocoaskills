# Работа со шлюзом (`csk gateway`)

Сетевой шлюз позволяет запускать ИИ-агентов так, чтобы все запросы к моделям шли **только через сервер организации**, а корпоративные токены **никогда не попадали в файлы конфигурации, аргументы команд, переменные окружения или сам процесс агента**.

`csk` сам выполняет вход в шлюз, хранит токен в системном хранилище секретов и на время каждого сеанса поднимает эфемерный локальный прокси — без вечных фоновых демонов.

> Документ актуален для **CocoaSkills (`csk`) 0.26.0 и новее**.
> Связанные руководства: [Все руководства](./README.md), [Профили агентов](./profiles.md), [Реестр профилей](./profile-registry.md), [Реестр скиллов](./skill-registry.md), [Локальные модели](./local-models.md), а также технический справочник [`docs/network-gateway-and-models.md`](../../network-gateway-and-models.md).

---

## Быстрый старт (5 шагов)

Если шлюз ещё не раздан администратором через системную политику (MDM), подключите его и запустите агента так:

```bash
# 1. Зарегистрировать шлюз организации (секреты не передаются)
csk gateway add corp \
  --url https://llm.corp.example \
  --auth-mode oauth_device \
  --issuer https://id.corp.example \
  --client-id agents-cli \
  --scope openid --scope llm \
  --provider-prefix anthropic=/anthropic \
  --provider-prefix openai=/openai \
  --ca-bundle /etc/ssl/certs/corp-ca.pem

# 2. Пройти вход по OAuth 2.0 Device Flow (токен сохранится в системном Keychain)
csk gateway login corp

# 3. Проверить статус входа и доступность зоны
csk gateway status corp --online

# 4. Привязать проект к профилю, агенту и шлюзу
csk project add api ~/work/api
csk project set api --profile backend --harness claude --gateway corp

# 5. Проверить план офлайн и запустить агента из каталога проекта
csk run api --check
cd ~/work/api && csk run .
```

Если администратор уже раздал шлюз через системную конфигурацию (`/etc/cocoaskills/config.json`), **шаг 1 не нужен** — сразу выполняйте `csk gateway login` и `csk run .`.

---

## Как это устроено

Чтобы понимать, что происходит под капотом, достаточно знать пять сущностей:

1. **Шлюз (`gateway`)** — HTTPS-сервер организации перед API моделей. Его описание хранится в `network.gateways` файла `~/.cocoaskills/config.json` (или в системной политике MDM) и содержит адрес, способ входа, префиксы провайдеров и опциональный CONNECT-релей.
2. **Хранилище секретов и отзыв (`.epoch`)** — токены OAuth сохраняются только в системном хранилище (macOS Keychain через `Security.framework`, Windows Credential Manager, Linux `secret-tool`). Рядом в `~/.cocoaskills/state/gateways/<имя>.epoch` лежит несекретный файл-счётчик поколений: при `csk gateway logout` он увеличивается **до** удаления токена, поэтому все активные сеансы мгновенно обрываются.
3. **Префиксы провайдеров (`provider_prefixes`)** — отделяют API разных поставщиков на одном шлюзе (например, `/anthropic` для Anthropic и `/openai` для OpenAI).
4. **Эфемерный локальный прокси (`:p1`)** — при каждом `csk run` `csk` открывает временный HTTP/1.1-прокси на `127.0.0.1:<случайный порт>` и генерирует одноразовый 32-байтный ключ сеанса (`X-Csk-Cap`). Агент ходит только на этот локальный порт с ключом сеанса, а прокси проверяет ключ, добавляет корпоративный токен и пересылает запрос на шлюз. После выхода агента прокси закрывается.
5. **Маршрут (`route`)** — определяет, куда идёт трафик:
   - `direct` — напрямую к провайдеру;
   - `gateway` — через выбранный шлюз;
   - `local:<id>` (`--backend`) — на локальную модель (`csk local-model`).

---

## Настройка шлюза

### Добавление через `csk gateway add`

```bash
csk gateway add corp \
  --url https://llm.corp.example \
  --auth-mode oauth_device \
  --issuer https://id.corp.example \
  --client-id agents-cli \
  --scope openid --scope llm \
  --provider-prefix anthropic=/anthropic \
  --provider-prefix openai=/openai
```

Команда сохраняет описание и печатает `Configured gateway corp -> https://llm.corp.example`. Вход в сеть при этом не выполняется.

> **Внутренний HTTPS-сервер без OAuth:** если корпоративная модель (например, внутренний vLLM или LiteLLM) работает по HTTPS без OAuth Device Flow, укажите `--auth-mode none` — тогда `csk gateway login` не требуется, а провайдерские заголовки (`Authorization` / `X-Api-Key`) прокси пропустит насквозь.

#### Основные флаги `csk gateway add`

| Флаг | Назначение |
| --- | --- |
| `--url <https-адрес>` | Базовый HTTPS-адрес шлюза **без** `/` на конце, без параметров запроса и без учётных данных в URL. |
| `--auth-mode oauth_device\|none` | Способ аутентификации (`none` отключает OAuth-вход). |
| `--issuer <https-адрес>` | Издатель OAuth/OIDC (`csk` читает адреса через `/.well-known/openid-configuration`). |
| `--client-id <id>` | Публичный идентификатор клиента OAuth. |
| `--scope <scope>` | Запрашиваемый OAuth scope (флаг можно повторять). |
| `--device-endpoint`, `--token-endpoint` | Явные адреса эндпоинтов, если издатель не публикует discovery. |
| `--audience <значение>` | Аудитория OAuth-токена. |
| `--auth-header`, `--auth-prefix` | Имя заголовка и префикс для корпоративного токена. По умолчанию: **`x-gateway-token`** и **`Bearer `**. |
| `--provider-prefix <провайдер>=/<путь>` | Префикс API провайдера на шлюзе (можно повторять; пути должны быть уникальными и начинаться с `/`). |
| `--blocked-path-prefix /<путь>` | Путь на шлюзе, куда прокси не пустит агента (например, `/admin`). |
| `--extra-header <имя>=<значение>` | Дополнительный постоянный заголовок без секретов (например, `X-Corp-Zone=restricted`). |
| `--ca-bundle <путь>` | Абсолютный путь к PEM-файлу с корпоративными корневыми сертификатами. |
| `--upstream-proxy <адрес>` | HTTP(S)-прокси машины, через который `csk` добирается до шлюза. |
| `--alias <имя>` | Дополнительный алиас шлюза (можно повторять). |
| `--health-probe-path`, `--health-probe-field`, `--health-probe-zone` | Проверка сетевой зоны после входа (например, `/health`, поле `zone`, значение `restricted`). |
| `--set-default` | Сделать этот шлюз шлюзом по умолчанию (`network.gateway`). |
| `--from-file <путь>` | Загрузить полное описание шлюза из JSON-файла. |
| `--json` | Вывод результата в формате JSON. |

**Важные правила безопасности при настройке:**
- **Канонические имена провайдеров:** `anthropic`, `openai`, `chatgpt_codex`, `openrouter`, `gemini`.
- **Зарезервированные имена шлюзов:** `direct`, `inherit`, `auto`, `none`, `local` — использовать их как имя шлюза нельзя.
- **Запрещённые заголовки для `--auth-header` и `--extra-header`:** заголовки `Authorization`, `X-Api-Key`, `Chatgpt-Account-Id` зарезервированы под нативную авторизацию самих моделей и **запрещены** для корпоративного заголовка шлюза (отказ `gateway_config_invalid`). Поэтому по умолчанию используется `x-gateway-token`. Также запрещены `Host`, `Cookie`, `Origin`, `Referer`, `Proxy-*`, `X-Forwarded-*`, `X-Csk-*`, `Sec-Fetch-*`.
- **Никаких секретов в аргументах CLI:** флаги `--token`, `--access-token`, `--refresh-token`, `--secret`, `--password` отклоняются с кодом выхода `2`, а переданное значение не выводится в терминал.
- **Смена идентичности шлюза:** повторный `csk gateway add` с тем же именем обновляет описание. Если изменился `url`, `issuer`, `client_id` или `broker_url`, `csk` автоматически отзывает старую сессию (`credentials revoked due to identity change`) — потребуется новый `csk gateway login`.

### Описание шлюза в JSON (`--from-file`)

Для сложных конфигураций (особенно с CONNECT-релеем) удобнее хранить описание в JSON-файле и передавать его через `csk gateway add corp --from-file corp-gw.json`:

```json
{
  "url": "https://llm.corp.example",
  "auth": {
    "mode": "oauth_device",
    "issuer": "https://id.corp.example",
    "client_id": "agents-cli",
    "scopes": ["openid", "llm"],
    "inject_header": "x-gateway-token",
    "inject_prefix": "Bearer "
  },
  "provider_prefixes": {
    "anthropic": "/anthropic",
    "openai": "/openai"
  },
  "blocked_agent_path_prefixes": ["/admin", "/oauth2"],
  "health_probe": {
    "path": "/health",
    "field": "zone",
    "expected_zone": "restricted"
  }
}
```

| Поле JSON | Назначение |
| --- | --- |
| `url` | Базовый HTTPS-адрес шлюза. |
| `auth` | Параметры входа: `mode`, `issuer`, `client_id`, `scopes`, `audience`, `device_authorization_endpoint`, `token_endpoint`, `revocation_endpoint`, `inject_header`, `inject_prefix`, `expected_subject` (закрепляет конкретную учётную запись). |
| `provider_prefixes` | Соответствие провайдеров путям на шлюзе. |
| `provider_upstream_map` | Перенаправление внешних URL провайдеров из `agent-models.json` профиля на префиксы шлюза. |
| `blocked_agent_path_prefixes` | Запрещённые пути на шлюзе. |
| `extra_headers` | Постоянные заголовки без секретов. |
| `health_probe` | Проверка зоны: `path`, `field`, `expected_zone`, `timeout_seconds`. |
| `connect_relay` | Настройки CONNECT-релея (см. раздел ниже). |
| `ca_bundle_path` | Абсолютный путь к PEM-файлу корпоративного CA. |
| `upstream_proxy` | Внешний HTTP(S)-прокси до шлюза. |
| `aliases` | Локальные алиасы шлюза. |
| `stream_idle_timeout_seconds` | Таймаут простоя стрима ответа (по умолчанию `300` секунд). |
| `max_header_bytes` | Лимит размера блока заголовков (от `4096` до `65536` байт). |

### Шаблоны шлюзов из каталога

Команда может публиковать шаблон шлюза в разделе `gateway_templates` файла `catalog.json`. При установке профиля со слотом шлюза `csk` покажет все поля шаблона и его `sha256`-digest и создаст шлюз только с вашего явного согласия (подробности — в руководстве [Реестр профилей](./profile-registry.md)).

В целях безопасности шаблон каталога **не может** задавать локальные настройки доверия машины: `ca_bundle_path`, `upstream_proxy`, `aliases`, `keychain_namespace` и любые флаги отключения проверки TLS/редакции (отказ `catalog_gateway_template_invalid`).

---

## Вход, проверка статуса и выход

### Вход в шлюз (`csk gateway login`)

```bash
csk gateway login corp
```

1. `csk` выведет ссылку и код: `Open <ссылка> and enter code: <код>` (для headless-терминала можно добавить `--no-browser`, для ограничения ожидания — `--timeout <секунды>`).
2. Подтвердите код в браузере.
3. После успеха `csk` сохранит токен в системном хранилище, выполнит `health_probe` (если настроен) и напечатает:
   `Authenticated gateway corp as <учётная запись> (epoch=1, gen=1) zone=restricted`.

- Без имени шлюза команда использует шлюз по умолчанию (`network.gateway`).
- Команда требует интерактивного терминала (без TTY — отказ `non_interactive_required`).
- `csk` привязывает сессию к `(sub, issuer, audience, scopes)`. Если при обновлении токена сервер вернул другого пользователя или урезанные права, сеанс остановится с кодом `gateway_account_changed` — сделайте `csk gateway logout` и войдите заново.

### Проверка состояния (`csk gateway status`)

```bash
# Офлайн-проверка без выхода в сеть (читает только .epoch и метаданные хранилища)
csk gateway status

# Онлайн-проверка с запросом health_probe на шлюзе
csk gateway status corp --online
```

Пример вывода:
```text
corp: authenticated (epoch=1, gen=1, tier=os_keychain, slot=0e5ad9ae2d5c)
```

Возможные состояния: `authenticated`, `unauthenticated`, `expired`, `revoked`. Пометка `drift=yes` означает, что шаблон этого шлюза в каталоге обновился.

### Отзыв сессии (`csk gateway logout`)

```bash
csk gateway logout corp
```

`csk` сначала увеличивает счётчик `.epoch`, затем удаляет секрет из Keychain и сигнализирует активным прокси закрыть туннели и оборвать текущие стримы.

---

## Как `csk` выбирает маршрут запуска

Маршрут вычисляется по слоям — каждый следующий слой перекрывает предыдущий:

1. **Настройки машины** (`~/.cocoaskills/config.json`): `network.gateway` и `network.route`.
2. **Привязка слота профиля** (`csk profile install ... --bind-gateway`).
3. **Привязка проекта** (`csk project set <проект> --gateway <шлюз>` или `--backend local:<id>`).
4. **Флаг запуска** (`csk run --gateway <шлюз|direct>` или `--backend local:<id>`).

Над всеми четырьмя слоями стоит **системная политика (MDM)** в `/etc/cocoaskills/config.json`: если администратор закрепил `network.route` или `network.gateway` в списке `locked`, любая попытка обойти их (`--gateway direct`, локальная модель без разрешения и т.п.) отклоняется с кодом `policy_widening_forbidden` (код выхода `3`).

Примеры настройки маршрута:

```bash
# Сделать corp шлюзом по умолчанию на всей машине
csk config set network.gateway corp

# Закрепить шлюз за конкретным проектом (direct — прямой выход, inherit — снять привязку)
csk project add api ~/work/api
csk project set api --profile backend --harness claude --gateway corp
```

---

## Запуск агентов через шлюз

Перед первым запуском удобно проверить итоговый план **офлайн и без записи файлов**:

```bash
csk run api --check --json --harness claude
```

В ответе проверьте поля `route: "gateway"`, `gateway: "corp"` и `symbolic_binding` (`http://127.0.0.1:<p1>`).

Ежедневный запуск из каталога проекта (`csk run .` сам находит зарегистрированный проект по физическому пути):

```bash
cd ~/work/api
csk run .                   # использует профиль, агента и шлюз проекта
csk run . --harness codex   # параллельно в другом терминале — Codex через тот же шлюз
csk run . --no-defaults     # пропустить личные launch-defaults.json (MDM остаётся в силе)
```

- **Параллельные терминалы** работают без конфликтов: каждый запуск поднимает свой эфемерный `:p1` и получает свой `X-Csk-Cap`, разделяя единый вход в Keychain.
- **Скрипты и CI:** дефолтный агент из проекта и `defaults.harness` подставляется **только в интерактивном терминале**; в `--non-interactive` / CI всегда передавайте `--harness` явно (иначе отказ `missing_required_selector`).

### Защита внутри прокси `:p1`

Во время сеанса прокси автоматически:
- принимает только `GET`, `HEAD`, `POST` к путям из `provider_prefixes` с точным `X-Csk-Cap` (и отклоняет `blocked_agent_path_prefixes`, обходы путей `..`/`%2f`, `Origin`/`Referer`/`Upgrade`);
- отклоняет сжатые тела запросов (`guardrail_unreadable`) и любые HTTP-редиректы от шлюза (`gateway_redirect_refused`);
- собирает временный `0600` комбинированный CA-бандл (системные корни + `ca_bundle_path`) и передаёт его агенту (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `CODEX_CA_CERTIFICATE`, `NODE_EXTRA_CA_CERTS`);
- прогоняет заголовки и тело каждого ответа через потоковый KMP-редактор, чтобы утечка корпоративного токена никогда не дошла до агента;
- запрещает подмену переменных маршрута/прокси/CA через `csk run --env` (`env_reserved_name`).

### Матрица поддержки сред через шлюз

В прямом режиме (`direct`) работают все 6 сред. Через активный шлюз:

| Среда (`--harness`) | Канонический ID | Работа через шлюз | Особенности |
| --- | --- | --- | --- |
| `claude` | `claude_code` | Работает | Выставляет `CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST=1` и единый `--settings`; нативные `--settings` / `--setting-sources` блокируются. |
| `codex` | `codex_cli` | Работает | Передаёт `-c model_provider=csk_gateway`, `wire_api="responses"`, `env_http_headers`, `-p csk-mcp`; блокирует подмену `model_provider*` и `*_base_url`. |
| `opencode` | `opencode` | **Только сборка `1.18.30`** | Другие версии (включая `2.x`) отклоняются с `gateway_harness_build_unqualified`. Если `opencode.json` / `.opencode/opencode.json*` в проекте задаёт `provider`/`providers` — отказ `repo_provider_override_forbidden`. |
| `pi` | `pi` | Работает | Берёт эксклюзивную аренду `LOCK_EX` на managed home, атомарно пишет `models.json` и восстанавливает исходник при выходе; передаёт `--no-approve`. |
| `muse` | `muse` | Не поддерживается | Отказ `gateway_harness_unsupported` (работает только в `direct`). |
| `agy` | `antigravity` | По префиксу диалекта | Работает, только если шлюз явно объявил подходящий префикс; иначе `gateway_dialect_unsupported`. |

---

## CONNECT-релей и вход в вендорских агентов

Если агенту кроме API моделей нужен контролируемый HTTPS-доступ к внешним хостам (страницы вендорского OAuth-входа, корпоративный Git и т.п.), в описание шлюза добавляют раздел `connect_relay`. Тогда на время сеанса поднимается второй локальный прокси **`:p2`** (только `CONNECT <dns-хост>:443`, проверка TLS `ClientHello` SNI, проверка `Proxy-Authorization` и эха заголовка `zone_header`).

| Поле `connect_relay` | Назначение |
| --- | --- |
| `broker_url` | HTTPS-адрес корпоративного CONNECT-брокера. |
| `auth_username` | Нейтральное имя пользователя для брокера (по умолчанию `csk`). |
| `zone_header`, `zone_value` | Заголовок зоны для брокера. |
| `require_zone_echo` | Требовать точного возврата `zone_header` от брокера (по умолчанию `true`). |
| `run_allowed_hosts` | Хосты, идущие через брокер во время обычной работы. |
| `login_allowed_hosts` | Хосты, доступные изолированному браузеру только во время `csk env login --browser-proxy`. |
| `blocked_hosts` | Хосты, которые релей жёстко блокирует (`403`). |
| `gui_connect_allowed_hosts` | Отдельный список разрешённых хостов для управляемых Desktop GUI-приложений (не смешивается с CLI `blocked_hosts`). |
| `internal_no_proxy_suffixes` | Внутренние суффиксы доменов (`.corp.example`), идущие в обход прокси. |
| `unlisted_hosts` | Политика для остальных хостов: `upstream` (напрямую без корпоративных токенов, с защитой от SSRF) или `refuse` (строгий запрет; обязателен в `hardened`). |
| `login_window_ttl_seconds` | Время жизни браузерного прокси `:p2b` (по умолчанию `300` секунд). |

Правила хостов записываются точным DNS-именем (`api.openai.com`) или суффиксом с точкой (`.example.com`). IP-адреса, порты, голые TLD и публичные суффиксы (`.co.uk`) отклоняются; пересечение `run_allowed_hosts` и `blocked_hosts` даёт `gateway_config_invalid`.

### Вендорский вход через шлюз (`csk env login --browser-proxy`)

Если внутри управляемого home нужно авторизоваться в самом вендорском CLI через корпоративный релей:

```bash
# Claude Code или OpenCode (macOS / Linux): изолированный Chromium через временный прокси :p2b
csk env login --browser-proxy --gateway corp --profile backend claude_code
csk env login --browser-proxy --gateway corp --profile backend opencode

# Codex CLI (macOS / Linux / Windows): вход по коду устройства без запуска браузера
csk env login --browser-proxy --gateway corp --profile backend codex_cli
```

- Для `claude_code` и `opencode` `csk` поднимает временный прокси `:p2b` только для `login_allowed_hosts`, запускает изолированное окно Chromium и на уровне ядра ОС проверяет, что каждый сокет к `:p2b` принадлежит дереву процессов именно этого окна. Сразу после входа `:p2b` закрывается.
- **`pi` не поддерживает `csk env login`:** у `pi` нет CLI-подкоманды логина, поэтому `csk env login pi` осознанно отказывает (`gateway_browser_proxy_unsupported` / `environment_login_unsupported`). Авторизуйте `pi` интерактивно внутри сеанса командой `/login` или через API-ключ провайдера.

---

## Управляемые Desktop GUI-приложения через шлюз

На macOS и Linux `csk` умеет запускать через шлюз три графических клиента (`claude-desktop`, `codex-desktop`, `opencode-desktop` 1.18.30) командой `csk station up`.

- Для GUI поднимается отдельный `gateway_sidecar` с пометкой `tier1-cooperative-loopback-uid` (проверка UID сокета через ядро ОС) и изолированный каталог `0700 userData`.
- Требования для запуска GUI через шлюз: стандартная политика (в `security_posture: hardened` GUI-шлюз запрещён с кодом `gateway_gui_unsupported`), непустой `gui_connect_allowed_hosts[]`, квалифицированная зона брокера и квалифицированная сборка приложения.
- **Linux (`~/.pki/nssdb`):** если у шлюза задан `ca_bundle_path`, один раз импортируйте корпоративный корневой сертификат в пользовательский NSS для Chromium/Electron:
  ```bash
  mkdir -p "$HOME/.pki/nssdb"
  certutil -d "sql:$HOME/.pki/nssdb" -A -t "C,," -n "csk-gateway-ca" -i /etc/ssl/certs/corp-ca.pem
  ```
- На Windows управляемые GUI-станции пока отключены (`gui_host_platform_unsupported`).

---

## Синхронизация, алиасы и удаление

### Обновление описания шлюза (`csk gateway sync`)

`csk catalog update` никогда не меняет уже настроенный шлюз автоматически — он только сообщает о дрифте. Проверить изменения и применить их можно явно:

```bash
csk gateway show primary
csk gateway sync primary --dry-run
csk gateway sync primary --confirm-gateway-digest sha256:<новый-digest>
```

- Для ручного шлюза обновление подаётся через `--from-file <путь>`.
- Без имени шлюза `csk gateway sync` проверяет все незалоченные шлюзы.
- Без TTY и без `--confirm-gateway-digest` команда отказывает с кодом `gateway_consent_required`.
- Если в новом описании сменился `url`, `issuer`, `client_id` или `broker_url`, старый вход отзывается — нужен повторный `csk gateway login`.

### Алиасы (`csk gateway alias`)

Алиас привязывает второе имя (или имя слота профиля из каталога) к существующему шлюзу:

```bash
# Канонический синтаксис: csk gateway alias <шлюз> <алиас>
csk gateway alias corp primary

# Удалить алиас
csk gateway alias primary --remove
```

*(Обратный порядок `csk gateway alias <алиас> <шлюз>` тоже поддерживается для совместимости, если `<шлюз>` уже существует.)*

### Удаление (`csk gateway remove`)

```bash
csk gateway remove corp
# Если на шлюз ещё ссылаются проекты, профили или network.gateway:
csk gateway remove corp --force
```

Команда сначала увеличивает `.epoch`, удаляет токен из Keychain, затем удаляет описание и алиасы. Если на шлюз ещё есть ссылки, без `--force` вернётся отказ `gateway_in_use`. Системно закреплённый шлюз удалить нельзя (`policy_widening_forbidden`).

---

## Системная политика (MDM) и где лежат данные

Администратор распространяет файл политики в `/etc/cocoaskills/config.json` (macOS/Linux; каталог и файл обязаны принадлежать `root` без симлинков) или `C:\ProgramData\cocoaskills\config.json` (Windows). Ключи раздела `network`:

| Ключ | Действие |
| --- | --- |
| `gateways`, `gateway_aliases` | Корпоративные шлюзы и алиасы, доступные всем пользователям машины. |
| `gateway`, `route` | Шлюз и маршрут по умолчанию (`direct` или `gateway`). |
| `allowed_gateway_origins` | Белый список разрешённых HTTPS-адресов шлюзов. |
| `sensitive_egress` | `true` запрещает `direct` (`network_route_conflict`) и по умолчанию отключает локальные модели. |
| `allow_gateway_templates` | `false` запрещает создание шлюзов из шаблонов каталогов (по умолчанию в `hardened`). |
| `locked` (в корне политики) | Закрепляет перечисленные ключи (`network.route`, `network.gateway` и др.) — пользователь не может их ослабить. |

### Расположение файлов пользователя (`~/.cocoaskills/`)

| Путь | Что хранится |
| --- | --- |
| `config.json` → `network.gateways`, `gateway_aliases`, `gateway`, `route`, `gateway_bindings` | Описания шлюзов, алиасы, маршрут и привязки профилей. |
| `state/gateways/<шлюз>.epoch` | Несекретное состояние входа: счётчик отзыва `epoch` и поколение входа `gen`. |
| `state/catalog-bindings.json` | Привязки слотов профилей из каталогов. |
| Системный Keychain / CredMan / `secret-tool` | Сами токены OAuth (в Linux без Secret Service — `0600`-файл, запрещённый в `hardened`). |

---

## Диагностика и частые отказы

Все команды ниже работают **офлайн и ничего не меняют** (кроме `gateway status --online`):

```bash
csk doctor --all
csk config effective
csk gateway status
csk gateway show corp
csk run api --check --harness claude
```

| Код отказа | Причина | Что сделать |
| --- | --- | --- |
| `gateway_config_invalid` | Некорректное поле, запрещённый заголовок (например `Authorization` в `--auth-header`), пересечение списков хостов или URL вместо имени в `--gateway`. | Исправьте описание шлюза (для корпоративного заголовка используйте `x-gateway-token` или свой `X-*`) или передайте имя шлюза. |
| `gateway_login_required` | Нет активной сессии для этого шлюза. | Выполните `csk gateway login <шлюз>`. |
| `non_interactive_required` | `csk gateway login` запущен без интерактивного TTY. | Выполните вход в интерактивном терминале. |
| `gateway_consent_required` | Принятие или обновление шаблона требует подтверждения, а терминала нет. | Передайте `--confirm-gateway-digest sha256:<хеш>` из текста ошибки. |
| `gateway_keychain_locked` | Системный Keychain заблокирован. | Разблокируйте Keychain и повторите команду. |
| `gateway_health_probe_failed` | Шлюз вернул другую зону или ошибку на `health_probe`. | Проверьте сеть/VPN и значение `expected_zone`. |
| `gateway_account_changed` | При обновлении токена изменилась учётная запись или сузились права. | Выполните `csk gateway logout` и `csk gateway login`. |
| `gateway_in_use` | Попытка удалить шлюз, на который ссылаются проекты или профили. | Снимите привязки или повторите с `--force`. |
| `policy_widening_forbidden` | Команда пытается ослабить залоченную системную политику или использовать шлюз вне `allowed_gateway_origins`. | Используйте разрешённый политикой маршрут/шлюз. |
| `network_route_conflict` | Запрошен `direct` при `sensitive_egress: true`, либо не выбран шлюз при `network.route: gateway`. | Укажите разрешённый `--gateway <имя>`. |
| `missing_required_selector` | Неинтерактивный `csk run` запущен без `--harness`. | Передайте `--harness <claude\|codex\|opencode\|pi\|muse\|agy>`. |
| `gateway_harness_unsupported` / `gateway_dialect_unsupported` | Среда (`muse` или `agy` без нужного префикса) не работает через этот шлюз. | Выберите поддерживаемую среду или настройте префикс диалекта. |
| `gateway_harness_build_unqualified` | Неподтверждённая сборка OpenCode (нужна `1.18.30`) или GUI-приложения. | Установите квалифицированную сборку. |
| `repo_provider_override_forbidden` | `opencode.json*` в проекте переопределяет `provider`/`providers`. | Уберите блок `provider`/`providers` из конфига репозитория. |
| `gateway_browser_proxy_unsupported` | Неподдерживаемая ОС/среда (включая `pi`) или недоступна проверка PID браузера. | Для Codex используйте `codex_cli` (`--device-auth`), для `pi` — `/login` или API-ключ. |
| `gateway_gui_unsupported` | GUI-шлюз запрошен в `hardened` или не заданы `gui_connect_allowed_hosts[]` / зона брокера. | Переключите политику в стандартный режим (если разрешено) и добавьте `gui_connect_allowed_hosts`. |
| `env_reserved_name` | `--env` или `launch-defaults.json` пытается задать переменную прокси, CA, маршрута или `CLAUDE_*`. | Уберите переменную; управляйте маршрутом через `csk gateway`. |
