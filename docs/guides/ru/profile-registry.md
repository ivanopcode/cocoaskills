# Реестр профилей (`csk catalog`, `csk profile install`)

Реестр профилей позволяет команде публиковать проверенные роли агентов, надстройки (оверлеи) и шаблоны шлюзов в одном Git-каталоге, а разработчикам — устанавливать их одной короткой командой `<каталог>/<имя>` без копирования длинных Git-URL.

Реестр профилей живёт в том же файле `catalog.json`, что и реестр скиллов и локальных моделей.

> Документ актуален для **CocoaSkills (`csk`) 0.26.0 и новее**.
> Связанные руководства: [Все руководства](./README.md), [Профили агентов](./profiles.md), [Реестр скиллов](./skill-registry.md), [Работа со шлюзом](./gateway.md), [Локальные модели](./local-models.md).

---

## Быстрый старт (от подключения каталога до запуска)

```bash
# 1. Один раз подключить каталог команды (если MDM уже не раздал его)
csk catalog add team https://git.example.com/acme/agent-catalog.git
csk catalog show team

# 2. Установить профиль из каталога, привязав его слот шлюза к шлюзу машины
csk profile install team/backend-dev --as backend --bind-gateway primary=corp

# 3. Наложить командный оверлей поверх профиля и обновить управляемый home
csk profile compose backend add team/security-rules
csk env repair --harness claude --profile backend

# 4. Закрепить профиль за проектом и запускать из папки проекта
csk project add api ~/work/api
csk project set api --profile backend --harness claude
cd ~/work/api && csk run .
```

---

## Основные понятия

1. **Каталог и снимок** — Git-репозиторий с файлом `catalog.json` в корне. `csk catalog add` и `csk catalog update` скачивают и проверяют локальный снимок (`~/.cocoaskills/catalogs/<имя>/`); все команды просмотра и установки читают только этот проверенный снимок.
2. **Короткое имя `<каталог>/<запись>`** — первая часть совпадает с локальным именем каталога (`team`), вторая — с именем записи в `catalog.json` (`backend-dev`).
3. **Запись профиля (`profiles`)** — указывает корневой пакет профиля (либо в подкаталоге самого каталога через `path`, либо в отдельном Git-репозитории через `git`). После установки это обычный профиль с неизменяемым поколением и откатом.
4. **Запись надстройки (`overlays`)** — пакет контекста, который накладывается поверх установленного профиля (`csk profile compose`) и не меняет его корневой пакет.
5. **Слот шлюза (`gateway_slot`)** — абстрактное имя сетевого маршрута (например, `primary`), которое объявляет профиль. Разработчик привязывает слот к конкретному шлюзу своей машины (`--bind-gateway primary=corp`, алиасом `csk gateway alias corp primary` или с подтверждением шаблона из каталога). Так один и тот же профиль переносится между машинами с разными именами шлюзов и корпоративными CA.

---

## Формат записей в `catalog.json`

`csk 0.26.0` принимает как компактный формат `schema_version: 1` (показан ниже), так и канонический формат Curator v2 (`"type": "curator-catalog/2"`, `"schema_version": 2`).

### Записи профилей (`profiles`)

| Поле | Назначение |
| --- | --- |
| `path` | Относительный путь к пакету профиля **внутри репозитория каталога** (берётся из того же коммита; абсолютный путь и флаги версий запрещены). |
| `git` | Адрес отдельного Git-репозитория пакета (`https://`, `ssh://` или `git@host:path`). |
| `directory` (или `dir`) | Подкаталог внутри отдельного Git-репозитория (используется вместе с `git`). |
| `tag`, `branch`, `revision`, `range` | Ссылка на версию для `git` (не более одного поля; без ссылки берётся самый новый стабильный тег `v<SemVer>`). |
| `description` / `display_name` | Описание и отображаемое имя для `csk catalog show`. |
| `gateway_slot` | Имя слота сетевого шлюза (например, `primary`). |
| `gateway_mode` | Обязательность слота: `required` (по умолчанию) или `optional`. |
| `gateway_template` | Имя шаблона шлюза в разделе `gateway_templates` этого каталога (без поля ищется шаблон с именем слота). |
| `recommended_overlays` | Список рекомендуемых надстроек. |
| `recommended_launch_params` | Рекомендуемые безопасные параметры запуска (применяются только с `--apply-recommended-launch-params`). |

Запись обязана задавать **ровно один источник** (`path` или `git`).

### Записи надстроек (`overlays`)

Надстройка поддерживает те же поля источника (`path` или `git` + ссылка на версию), `description`/`display_name` и дополнительное поле:

| Поле | Назначение |
| --- | --- |
| `default_weight` | Вес надстройки по умолчанию, если пользователь не передал `--weight` (целое число от `-100000` до `100000`). |

Надстройка отвечает **только за контекст**: поля `gateway_slot`, `gateway_mode` и `gateway_template` в записи надстройки отклоняются с `catalog_manifest_invalid`, а в её пакете — с `profile_overlay_gateway_forbidden`.

### Пример структуры и `catalog.json`

```text
agent-catalog/
├── catalog.json
├── roles/
│   └── backend-dev/
│       ├── agent-context.json
│       └── context/
│           └── role.md
└── overlays/
    └── security-rules/
        ├── agent-context.json
        └── context/
            └── rules.md
```

```json
{
  "schema_version": 1,
  "id": "team",
  "description": "Каталог команды backend",
  "profiles": {
    "backend-dev": {
      "path": "roles/backend-dev",
      "gateway_slot": "primary",
      "gateway_mode": "required",
      "gateway_template": "llm-gateway",
      "description": "Бэкенд-разработчик (модели только через шлюз)"
    },
    "mobile-dev": {
      "git": "https://git.example.com/acme/mobile-dev-profile.git",
      "range": "^2.0.0",
      "description": "Мобильный разработчик"
    }
  },
  "overlays": {
    "security-rules": {
      "path": "overlays/security-rules",
      "default_weight": 200,
      "description": "Правила безопасности команды"
    }
  },
  "gateway_templates": {
    "llm-gateway": {
      "url": "https://llm.example.com",
      "auth": {
        "mode": "oauth_device",
        "issuer": "https://id.example.com",
        "client_id": "agents-cli",
        "scopes": ["openid", "llm"],
        "inject_header": "x-gateway-token",
        "inject_prefix": "Bearer "
      },
      "provider_prefixes": {
        "anthropic": "/anthropic",
        "openai": "/openai"
      }
    }
  }
}
```

---

## Установка профиля и надстроек из каталога

### Установка профиля (`csk profile install`)

```bash
csk profile install team/backend-dev --as backend --bind-gateway primary=corp
csk env repair --harness claude --profile backend
csk run --harness claude --profile backend
```

| Флаг | Назначение |
| --- | --- |
| `--as <имя>` | Локальное имя профиля (без флага берётся `name` из `agent-context.json`). |
| `--tag`, `--revision`, `--range` | Переопределение версии для `git`-записи (для `path`-записи — отказ `profile_install_ref_conflict`). |
| `--directory <путь>` | Переопределение подкаталога для `git`-записи. |
| `--bind-gateway <слот>=<шлюз>` | Явная привязка слота к шлюзу машины (флаг можно повторять; перекрывает прежнюю привязку). |
| `--confirm-gateway-digest sha256:<хеш>` | Неинтерактивное согласие на создание шлюза из шаблона каталога. |
| `--apply-recommended-launch-params` | Записать безопасные рекомендуемые параметры запуска профиля в `~/.cocoaskills/launch-defaults.json`. |
| `--dry-run` | Проверить установку, слот и digest шаблона без записи файлов. |
| `--json` | Вывод результата в формате JSON. |

**Как `csk` отличает короткое имя от пути:** строка вида `<имя1>/<имя2>` без `:`, `\` и без префиксов `/`, `./`, `../`, `~` читается как `<каталог>/<запись>`. Если каталога `<имя1>` нет, но на диске есть такая папка, `csk` установит из локальной папки (для однозначности локальные папки всегда лучше передавать абсолютным путём).

### Наложение надстроек (`csk profile compose`)

```bash
# Поддерживаются обе формы: `compose <профиль> add ...` и `compose add <профиль> ...`
csk profile compose backend add team/security-rules
csk profile compose backend add team/security-rules --weight 500
csk profile compose backend list
csk profile compose backend remove team/security-rules

# После изменения надстроек обновите управляемые home нужных сред
csk env repair --harness claude --profile backend
```

---

## Как работает слот шлюза (`gateway_slot`)

### Где объявляется слот

Слот объявляется либо в записи `catalog.json`, либо в `agent-context.json` корневого пакета (или в обоих сразу — тогда имена обязаны совпадать, иначе `gateway_slot_incompatible`; если `gateway_mode` различается, побеждает более строгое `required`):

```json
{
  "schema_version": 2,
  "name": "backend-dev",
  "version": "1.0.0",
  "context": {"modules": [{"path": "role.md"}]},
  "gateway_slot": "primary",
  "gateway_mode": "required"
}
```

Зарезервированные имена слотов: `direct`, `inherit`, `auto`, `none`, `local`.

### Порядок разрешения слота (Live-System-First)

При установке профиля `csk` ищет шлюз для слота строго по порядку и останавливается на первом совпадении:

1. **Системная политика (MDM):** если `network.gateway` закреплён системной конфигурацией, имя слота должно совпадать с именем закреплённого шлюза или его системным алиасом (иначе обязательный слот даёт `gateway_slot_incompatible`).
2. **Прежняя привязка** этого профиля к этому слоту в `state/catalog-bindings.json` (если шлюз ещё существует и не передан новый `--bind-gateway`).
3. **Явный выбор оператора:** флаг `--bind-gateway <слот>=<шлюз>` либо локальный алиас с именем слота, созданный командой `csk gateway alias <шлюз> <слот>` (например, `csk gateway alias corp primary`).
4. **Шаблон шлюза из каталога (`gateway_templates`):** если политика машины разрешает шаблоны (в `hardened` запрещены по умолчанию).
5. **Отказ или пропуск:** если шлюз не найден, для `required` — отказ `gateway_slot_unbound`, для `optional` — профиль ставится без шлюза.

> **Важно:** `csk` никогда не привязывает шлюз с таким же именем «по догадке» — нужен либо системный лок, либо `--bind-gateway`, либо алиас `csk gateway alias`.

### Создание шлюза из шаблона каталога

На шаге 4 `csk` показывает каждое поле будущего шлюза и его `sha256`-digest и спрашивает подтверждение:

```text
Admit gateway primary from template team/llm-gateway:
  digest: sha256:9ab3cb549b59a2e3e3f8edb3550e0d5f064c155fc5fea12cf106a13f0a2d6aff
  + auth.client_id: "agents-cli"
  + auth.inject_header: "x-gateway-token"
  + auth.inject_prefix: "Bearer "
  + auth.issuer: "https://id.example.com"
  + auth.mode: "oauth_device"
  + auth.scopes: ["openid", "llm"]
  + provider_prefixes.anthropic: "/anthropic"
  + provider_prefixes.openai: "/openai"
  + url: "https://llm.example.com"
```

- Новый шлюз получает имя слота (`primary`), а если оно занято — `<каталог>-<слот>`.
- Без интерактивного терминала `csk` откажет с `gateway_consent_required` и выведет digest. Проверьте план через `--dry-run` и подтвердите явно:
  ```bash
  csk profile install team/backend-dev --as backend --dry-run
  csk profile install team/backend-dev --as backend \
    --confirm-gateway-digest sha256:9ab3cb549b59a2e3e3f8edb3550e0d5f064c155fc5fea12cf106a13f0a2d6aff
  ```
- Если шаблон изменился после проверки, `csk` откажет с `gateway_template_drift`.
- После установки привязка сохраняется в `state/catalog-bindings.json` и `config.json` (`network.gateway_bindings`) и автоматически применяется при `csk run --profile backend` (привязка проекта `csk project set --gateway` и флаг `csk run --gateway` перекрывают её, если не залочено MDM).

---

## Рекомендуемые параметры запуска (`recommended_launch_params`)

Корневой пакет может предложить безопасные параметры запуска (`model`, `effort`, безопасные `env` и разрешённые `args`) — либо общие, либо отдельно по средам:

```json
{
  "schema_version": 2,
  "name": "reviewer",
  "version": "1.0.0",
  "context": {"modules": [{"path": "role.md"}]},
  "recommended_launch_params": {
    "claude": {"model": "opus", "effort": "high"},
    "codex": {"model": "gpt-5.4", "effort": "medium"}
  }
}
```

- По умолчанию `csk` **не применяет** рекомендации автоматически — только печатает их при установке.
- Флаг `--apply-recommended-launch-params` записывает их в `~/.cocoaskills/launch-defaults.json` для этого профиля (действуют только в интерактивном терминале).
- Любые попытки протащить через рекомендации расширение прав, `PROXY`/`CA_BUNDLE`/`BYPASS`/`CLAUDE_*` переменные или запрещённые флаги отклоняются при валидации пакета.

---

## Обновление, дрифт шаблонов и удаление

### Обновление профиля из каталога

`csk catalog update` обновляет **только локальный снимок каталога** и не меняет уже установленные профили и шлюзы. Чтобы перевести профиль на новую версию:

```bash
csk catalog update team
csk profile update backend
csk env repair --harness claude --profile backend
```

- Если новая версия пакета меняет `gateway_slot` или `gateway_mode`, обновление отказывает с `gateway_slot_mutation_forbidden` — переустановите профиль явно.
- Если в каталоге обновился шаблон шлюза, `csk catalog update` напечатает предупреждение о дрифте (`drift: gateway primary ...: run 'csk gateway sync primary'`). Применяйте изменения осознанно через `csk gateway sync primary --dry-run` → `csk gateway sync primary --confirm-gateway-digest ...`.

### Удаление профиля и каталога

`csk profile remove backend` удаляет профиль и его привязку слота (сам шлюз остаётся — при необходимости удаляйте его через `csk gateway remove`).

> **Порядок удаления для `path`-профилей:** профили, установленные из `path`-записи каталога, ссылаются на его снимок. Сначала удалите или переустановите такие профили, и только потом выполняйте `csk catalog remove team` (иначе команды профиля вернут `environment_store_untrusted`, пока каталог не будет подключён снова под тем же именем).

---

## Политика машины и частые отказы

Администратор в системном `/etc/cocoaskills/config.json` может ограничивать:
- `network.allow_gateway_templates: false` (или `catalogs.<имя>.allow_gateway_templates: false`, либо флаг `--no-gateway-templates`) — запрещает шаблоны шлюзов, но не мешает `--bind-gateway` и алиасам;
- `network.allowed_gateway_origins` — разрешённые HTTPS-адреса шлюзов (чужой адрес даёт `policy_widening_forbidden`);
- `network.gateway` в `locked` — жёстко закрепляет слоты всех профилей.

| Код отказа | Причина | Что сделать |
| --- | --- | --- |
| `catalog_manifest_invalid` | Неизвестное поле, два источника (`path` и `git`), версия у `path` или `gateway_*` в надстройке. | Исправьте `catalog.json`. |
| `catalog_entry_unknown` | В снимке нет такой записи. | Проверьте `csk catalog show <каталог>` или выполните `csk catalog update`. |
| `profile_install_ref_conflict` | Передан `--tag`/`--revision`/`--range` для `path`-записи. | Уберите флаг версии. |
| `gateway_slot_unbound` | Обязательный слот не привязан. | Передайте `--bind-gateway <слот>=<шлюз>`, задайте алиас `csk gateway alias` или подтвердите шаблон. |
| `gateway_consent_required` | Нужен явный digest шаблона в неинтерактивном режиме. | Посмотрите digest в `--dry-run` и передайте `--confirm-gateway-digest`. |
| `gateway_template_drift` | Шаблон изменился, digest не совпал. | Проверьте изменения в `--dry-run` и передайте новый digest. |
| `gateway_slot_incompatible` | Конфликт имени слота между каталогом, пакетом и/или системным шлюзом. | Согласуйте имя слота или системный алиас. |
| `gateway_slot_mutation_forbidden` | Обновление пакета пытается изменить `gateway_slot` или `gateway_mode`. | Переустановите профиль. |
| `profile_overlay_gateway_forbidden` | Надстройка или зависимость объявила `gateway_slot`. | Перенесите слот в корневой пакет. |
| `policy_widening_forbidden` | Привязка противоречит системной политике или `allowed_gateway_origins`. | Используйте шлюз, разрешённый политикой. |
| `environment_store_untrusted` | Удалён каталог, от которого зависит установленный `path`-профиль. | Подключите каталог снова под тем же именем и удалите профиль корректно. |
