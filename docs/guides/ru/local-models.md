# Локальные модели (`csk local-model`)

`csk` умеет подбирать локальные модели под железо вашей машины, безопасно скачивать и проверять веса по SHA-256 в единое хранилище, запускать локальный движок инференса (`llama.cpp`, `strata`, `mlx-lm`, `vllm`, `ollama`) и **шарить одну загруженную модель в VRAM одновременно между несколькими агентами** (`claude`, `codex`, `opencode`, `pi`).

При запуске с локальной моделью `csk` очищает облачные токены из окружения агента и пускает трафик агента через локальный защищённый прокси (`X-Csk-Cap`) прямо в локальный движок.

> Документ актуален для **CocoaSkills (`csk`) 0.26.0 и новее**.
> Связанные руководства: [Все руководства](./README.md), [Профили агентов](./profiles.md), [Реестр профилей](./profile-registry.md), [Реестр скиллов](./skill-registry.md), [Работа со шлюзом](./gateway.md), а также технический справочник [`docs/network-gateway-and-models.md`](../../network-gateway-and-models.md).

---

## Быстрый старт

### Сценарий 1: установить модель из каталога и шарить VRAM между агентами

```bash
# 1. Найти модель в подключённом каталоге и подобрать квантизацию под ваше железо (офлайн!)
csk local-model search qwen
csk local-model recommend team/qwen-coder

# 2. Скачать веса с проверкой SHA-256 и зарегистрировать общий движок
csk local-model install team/qwen-coder \
  --quant q4_k_m \
  --preset medium_ctx \
  --fetcher https \
  --engine llama.cpp \
  --lifecycle managed_shared \
  --as coder-local

# 3. Запустить общий движок (или он поднимется сам при первом csk run)
csk local-model start coder-local
csk local-model status coder-local

# 4. Закрепить за проектом и запускать разные харнессы поверх одной модели в VRAM
csk project set api --backend local:coder-local
csk run api --harness claude    # терминал 1
csk run api --harness codex     # терминал 2 (та же модель в VRAM)
csk run api --harness pi        # терминал 3 (та же модель в VRAM)
```

### Сценарий 2: подключить уже скачанные веса или запущенный локальный сервер

```bash
# Вариант А: свои .gguf веса + локальный llama-server (csk сам поднимет движок)
csk local-model add my-qwen \
  --engine llama.cpp \
  --weights /path/to/qwen-coder-q4_k_m.gguf \
  --executable /opt/homebrew/bin/llama-server \
  --lifecycle managed_shared \
  --served-model-id qwen-coder

# Вариант Б: уже работающий локальный сервер на 127.0.0.1 или Unix-сокете (Ollama / llama.cpp / SSH-туннель)
csk local-model add local-srv \
  --engine llama.cpp \
  --attached-url http://127.0.0.1:8080 \
  --dialect openai_responses --dialect anthropic \
  --served-model-id qwen-coder \
  --ack-attached

# Проверка и запуск
csk run --profile dev --harness codex --backend local:local-srv --check
csk run --profile dev --harness codex --backend local:local-srv
```

---

## Основные понятия

1. **Подбор под железо (`recommend`)** — полностью офлайн и без телеметрии определяет число ядер CPU, объём RAM и доступную видеопамять / unified memory, ранжирует квантизации (`q4_k_m`, `q8_0` и др.) и пресеты контекста как честные оценки потребления памяти.
2. **Контент-адресуемое хранилище (CAS)** — все проверенные файлы весов складываются в `~/.cocoaskills/models/blobs/sha256/<hex64>`. Если вы создадите два профиля с разными пресетами (например, `medium_ctx` и `max_context`) на одни и те же веса, `csk` **не будет скачивать их повторно**.
3. **Режимы жизненного цикла (`--lifecycle`)**:
   - `managed_shared` *(по умолчанию при `install`)* — один процесс движка на модель, держит веса в VRAM и обслуживает несколько параллельных сеансов `csk run` по аренде (`holder leases`).
   - `managed_per_session` — отдельный процесс движка поднимается на время одного запуска `csk run` и останавливается сразу после выхода.
   - `attached` — подключение к уже запущенному локальному серверу строго на `127.0.0.1:<порт>`, `[::1]:<порт>` или `unix:///...` (`csk` никогда не завершает чужой процесс `attached`).
4. **Движки (`--engine`)**: `llama.cpp`, `strata`, `mlx-lm`, `vllm`, `ollama` (для ручного `attached` также допускается `custom`).
5. **Закрытые пресеты запуска (`--preset`)**:
   - `low_mem` (`ctx_size=4096`, `batch=256`, `ubatch=128`, `cache_k/v=q8_0`),
   - `medium_ctx` (`ctx_size=16384`, `batch=512`, `ubatch=256`),
   - `max_context` (`ctx_size=32768`, `batch=512`, `ubatch=256`, `flash_attn=on`).
   Пресеты компилируются в строго проверенный список аргументов без вызова оболочки (`shell=False`).
6. **Честная граница изоляции (Tier 1):** локальные сеансы всегда помечаются строкой `"no cloud model fallback (cooperative)"`. Это означает, что `csk` очищает облачные ключи/прокси и перенаправляет агента в локальный прокси с `X-Csk-Cap`, но **не** включает сетевую изоляцию на уровне ядра ОС.

---

## Формат записей `models` в каталоге (`catalog.json`)

Локальные модели команды публикуются в разделе `models` того же файла `catalog.json`, что и скиллы/профили (подробности про каталоги см. в руководстве [Реестр скиллов](./skill-registry.md)). Пример:

```json
{
  "schema_version": 1,
  "id": "team",
  "description": "Каталог моделей команды",
  "models": {
    "qwen-coder": {
      "family": "qwen2.5",
      "description": "Qwen Coder 14B для локальной разработки",
      "params_billions": 14,
      "context_length": 32768,
      "engines": ["llama.cpp"],
      "tags": ["coding", "local"],
      "artifacts": [
        {
          "id": "q4_k_m-main",
          "quantization": "q4_k_m",
          "fetcher": "https",
          "url": "https://models.corp.example/qwen-coder-14b-q4_k_m.gguf",
          "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "size": 8988123456,
          "rel_path": "qwen-coder-14b-q4_k_m.gguf"
        }
      ],
      "launch_presets": {
        "low_mem": {"ctx_size": 4096, "batch_size": 256, "parallel": 1},
        "medium_ctx": {"ctx_size": 16384, "batch_size": 512, "parallel": 2},
        "max_context": {"ctx_size": 32768, "batch_size": 512, "parallel": 1}
      }
    }
  }
}
```

> В целях безопасности каталоги **не могут** задавать произвольный `executable` или произвольные `extra_args` — только закрытые числовые/перечислимые поля пресета.

### Ограниченные фетчеры (`--fetcher`)

При загрузке `csk` скачивает файлы во временный каталог `0700`, проверяет точный размер в байтах, SHA-256 каждого файла и манифест `curator-model-bundle-sha256/2`, и только потом атомарно переносит блобы в CAS:

| Фетчер | Как работает и чем ограничен |
| --- | --- |
| `https` | Поддерживает докачку (`Range`), проверяет белый список `network.allowed_model_hosts` и блокирует редиректы на приватные/loopback IP на каждом шаге (anti-SSRF). |
| `huggingface` | Требует закреплённый коммит репозитория (не ветку `main`!), при кросс-доменных редиректах удаляет заголовок `Authorization: Bearer`. |
| `local_file` | Копирует веса с локального диска строго внутри разрешённых корней `network.local_file_allowed_roots` с флагом `O_NOFOLLOW`. |
| `bittorrent` | Опциональный hardened-режим через `aria2c`: требует `https://`-трекер из `allowed_model_hosts`, отключает DHT/PEX/LPD/RPC/раздачу, отклоняет WebSeed (`ws`/`xs`/`as`/`url-list`) и **полностью запрещён при `sensitive_egress: true`**. |

---

## Справочник команд `csk local-model`

### Поиск и подбор под железо (офлайн, read-only)

```bash
csk local-model search [подстрока] [--catalog <имя>] [--json]
csk local-model recommend <каталог>/<модель> [--json]
```

### Установка из каталога (`install`)

```bash
csk local-model install <каталог>/<модель> \
  [--quant <квантизация>] \
  [--preset low_mem|medium_ctx|max_context] \
  [--fetcher https|huggingface|bittorrent|local_file] \
  [--engine llama.cpp|strata|mlx-lm|vllm|ollama] \
  [--executable <путь>] \
  [--lifecycle managed_shared|managed_per_session] \
  [--as <id>] [--json]
```

### Ручная регистрация (`add`)

```bash
csk local-model add <id> \
  --engine llama.cpp|strata|mlx-lm|vllm|ollama|custom \
  [--weights <путь>] \
  [--executable <путь>] \
  [--attached-url http://127.0.0.1:8080 | unix:///path/to/sock] \
  [--dialect anthropic|openai_responses|openai_chat|openai_completions|antigravity] \
  [--lifecycle managed_shared|managed_per_session|attached] \
  [--preset <имя>] \
  [--served-model-id <имя-модели>] \
  [--extra-arg <аргумент>] \
  [--ack-attached] [--json]
```

**Важные ограничения `add`:**
- `--attached-url` принимает **только** буквальные `127.0.0.1:<порт>`, `[::1]:<порт>` или `unix:///...` (DNS-имена и удалённые LAN-IP отклоняются с `local_model_endpoint_invalid`).
- Для `--attached-url` в неинтерактивном режиме обязательно явное подтверждение `--ack-attached` (в терминале `csk` спросит подтверждение).
- `--extra-arg` принимает только разрешённые безопасные флаги и **запрещён** в режиме `hardened` или при `sensitive_egress: true` (`local_model_arg_forbidden`).
- Зарезервированные имена профилей моделей: `direct`, `inherit`, `auto`, `none`, `default`, `system`, `_registry`, `_all`.

### Управление, статус и удаление

```bash
csk local-model list [--json]
csk local-model show <id> [--json]
csk local-model start <id> [--json]           # явно поднять managed_shared движок
csk local-model status [id] [--json]          # состояние, число активных сеансов и метка Tier 1
csk local-model stop <id> [--force] [--json]  # без --force отказывает, пока есть живые сеансы
csk local-model remove <id> [--purge-blobs] [--force] [--json]
```

- `csk local-model stop` при активных сеансах вернёт код выхода **`4`** (`local_model_holders_active`) и перечислит PID-ы активных процессов. Передайте `--force`, чтобы остановить немедленно.
- `csk local-model remove --purge-blobs` удаляет из CAS **только те блобы**, на которые не ссылается ни один из **5 корней сборщика мусора**: установленные профили моделей, активные аренды `managed_shared`, активные записи `managed_per_session`, незавершённый staging и журналы публикации.

---

## Запуск агентов с локальной моделью и совместимость диалектов

Передайте `--backend local:<id>` в `csk run` или закрепите его за проектом (`csk project set <проект> --backend local:<id>`):

```bash
# Проверка плана запуска офлайн
csk run api --backend local:coder-local --harness claude --check

# Запуск нескольких агентов на одном managed_shared движке
csk run api --backend local:coder-local --harness claude
csk run api --backend local:coder-local --harness codex
csk run api --backend local:coder-local --harness opencode
csk run api --backend local:coder-local --harness pi
```

### Совместимость сред и диалектов

| Среда | Поддержка `--backend local:<id>` | Требуемый диалект API |
| --- | --- | --- |
| `claude` (`claude_code`) | Поддерживается | `anthropic` (по умолчанию включён в дефолтные диалекты `llama.cpp` и др.) |
| `codex` (`codex_cli`) | Поддерживается | **Только `openai_responses`** (`openai_chat` без `openai_responses` отклоняется с `local_model_dialect_unsupported`) |
| `opencode` | Поддерживается | `openai_responses` / `openai_chat` / `anthropic` |
| `pi` | Поддерживается | `openai_responses` / `anthropic` |
| `muse` | Не поддерживается | Отказ `local_model_harness_unsupported` |
| `agy` (`antigravity`) | По диалекту | Только при объявленном диалекте `antigravity` |

---

## Защита движка, политика машины и хранение данных

### Как `csk` запускает `llama-server` (и другие управляемые движки)
- На macOS и Linux движок слушает **короткий `0700` Unix-сокет** (`<= 96` байт, например `~/.cocoaskills/r/<12hex>.sock`, либо owner-verified `/tmp/csk-r-<uid>/<12hex>.sock` при длинном `$HOME`); на Windows — `127.0.0.1:<случайный порт>`.
- `csk` автоматически добавляет в конец команды `--model`, `--host`, `--api-key-file` (`0600`), `--offline`, `--no-webui`, `--no-slots`, `--alias` и вычищает из окружения `LLAMA_ARG_*`, `LLAMA_API_KEY`, `DYLD_*`, `LD_*`.
- Перед движком для каждого сеанса поднимается локальный прокси с `X-Csk-Cap`, который сам подставляет ключ из `--api-key-file`, поэтому агент этот ключ никогда не видит.
- В режиме `security_posture: hardened` `csk` проверяет бинарь движка и копирует его вместе с замыканием динамических библиотек (Mach-O `@rpath`/dylib на macOS, ELF `DT_NEEDED`/`DT_RUNPATH` на Linux) в контент-адресуемую папку `~/.cocoaskills/models/closures/<sha256>/` перед запуском.

### Политика машины (MDM / `config.json`)

| Ключ (`network.*`) | Значение |
| --- | --- |
| `allow_local_models` | При `sensitive_egress: true` или залоченном `network.route = "gateway"` по умолчанию **`false`**. Включить можно только через системную политику (и тогда допускаются только admin-pinned движки; пользовательские `attached` и `custom` запрещаются с `policy_widening_forbidden`). |
| `allowed_model_fetchers` | Список разрешённых фетчеров (`https`, `huggingface`, `local_file`, `bittorrent`). |
| `allowed_model_hosts` | Белый список доменов для скачивания весов (`https` и `https://`-трекеры `bittorrent`). |
| `local_file_allowed_roots` | Разрешённые абсолютные каталоги для фетчера `local_file`. |

### Где `csk` хранит файлы локальных моделей (`~/.cocoaskills/`)

| Путь | Содержимое |
| --- | --- |
| `local-models.json` | Реестр зарегистрированных профилей локальных моделей. |
| `models/blobs/sha256/<hex64>` | Контент-адресуемые проверенные файлы весов (CAS). |
| `models/closures/<sha256>/` | Изолированные копии бинарей и библиотек движка (режим `hardened`). |
| `locks/local-models/<id>.lock` | Файлы блокировок и аренды держателей `managed_shared`. |
| `r/<12hex>.sock` | Короткие `0700` Unix-сокеты запущенных движков (POSIX). |

---

## Диагностика и частые отказы

```bash
csk doctor --all
csk local-model status
csk config effective
csk run api --backend local:coder-local --harness claude --check
```

| Код отказа | Выход | Причина | Что сделать |
| --- | ---: | --- | --- |
| `policy_widening_forbidden` | `3` | Локальные модели отключены политикой (`sensitive_egress: true` / залоченный шлюз) либо запрещён пользовательский `attached`/`custom`. | Обратитесь к администратору за разрешением `network.allow_local_models: true` или используйте шлюз. |
| `local_model_holders_active` | `4` | `csk local-model stop` вызван, пока к `managed_shared` подключены живые сеансы. | Закройте активные сеансы (PID указаны в ошибке) или передайте `--force`. |
| `local_model_dialect_unsupported` | `3` | Модель не поддерживает нужный агенту диалект (например, Codex требует `openai_responses`). | Добавьте `--dialect openai_responses` или выберите совместимую модель/среду. |
| `local_model_endpoint_invalid` | `3` | В `--attached-url` передан удалённый IP, DNS-имя или URL с секретами. | Используйте только `http(s)://127.0.0.1:<порт>`, `[::1]:<порт>` или `unix:///...`. |
| `local_model_arg_forbidden` | `3` | Передан запрещённый `--extra-arg`, либо `--extra-arg` использован при `hardened`/`sensitive_egress`. | Уберите `--extra-arg` и выберите закрытый `--preset` (`low_mem`, `medium_ctx`, `max_context`). |
| `local_model_executable_untrusted` | `3` | Бинарь движка или его динамические библиотеки не прошли проверку целостности/замыкания в `hardened`. | Укажите проверенный подписанный бинарь движка. |
| `model_fetcher_disallowed` / `model_fetcher_host_disallowed` / `model_fetcher_tracker_required` | `3` | Фетчер или домен запрещён политикой (например, `bittorrent` при `sensitive_egress: true` или без разрешённого `https://`-трекера). | Выберите разрешённый `--fetcher` или добавьте домен в `network.allowed_model_hosts`. |
| `model_digest_mismatch` | `3` | Скачанные веса не совпали с SHA-256 или `curator-model-bundle-sha256/2` в каталоге. | Проверьте источник/снимок каталога и повторите `install`. |
| `local_model_engine_unavailable` | `1` | Движок не запустился или не прошёл health-check. | Проверьте бинарь движка, свободную VRAM и вывод `csk local-model status`. |
