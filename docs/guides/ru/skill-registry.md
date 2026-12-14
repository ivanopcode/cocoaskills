# Реестр скиллов и единый каталог (`csk catalog`, `csk add`)

Реестр скиллов собирает проверенные скиллы команды в одном Git-каталоге, чтобы каждый разработчик подключал их по короткому имени (`team/skill-review`) вместо поиска URL и хешей вручную.

Каталог универсален: один и тот же файл `catalog.json` может содержать сразу пять разделов — **скиллы** (`skills`), **профили** (`profiles`), **надстройки** (`overlays`), **шаблоны шлюзов** (`gateway_templates`) и **локальные модели** (`models`). Этот документ описывает подключение каталога, публикацию реестра и установку скиллов.

> Документ актуален для **CocoaSkills (`csk`) 0.26.0 и новее**.
> Связанные руководства: [Все руководства](./README.md), [Реестр профилей](./profile-registry.md), [Профили агентов](./profiles.md), [Работа со шлюзом](./gateway.md), [Локальные модели](./local-models.md), а также технический справочник [`docs/network-gateway-and-models.md`](../../network-gateway-and-models.md).

---

## Быстрый старт (3 команды)

```bash
# 1. Один раз подключить каталог команды на машину (если MDM уже не раздал его)
csk catalog add team https://git.example.com/acme/agent-catalog.git
csk catalog show team

# 2. Добавить скилл в текущий проект по короткому имени и установить
cd ~/work/api
csk add team/skill-review
csk install
```

> **Почему проект остаётся переносимым:** `csk add team/skill-review` использует каталог как справочник и записывает в `Skillfile.json` реальный Git-адрес и тег/коммит скилла, а **не** ссылку на каталог. Поэтому `csk install` в этом проекте сработает даже на машине или в CI, где каталог `team` не подключён.

---

## Основные понятия

1. **Каталог (`catalog.json`)** — обычный Git-репозиторий с файлом `catalog.json` в корне.
2. **Короткое имя `<каталог>/<запись>`** — первая часть совпадает с локальным именем, под которым вы подключили каталог (`team`), вторая — с именем записи внутри `catalog.json` (`skill-review`).
3. **Локальный снимок** — `csk catalog add` и `csk catalog update` скачивают и валидируют копию каталога в `~/.cocoaskills/catalogs/<имя>/` через безопасный zero-hook Git. Все команды просмотра (`list`, `show`) и добавления (`csk add`) читают только локальный снимок и **не выходят в сеть**.

---

## Формат файла `catalog.json`

`csk 0.26.0` поддерживает компактный формат **`schema_version: 1`** (пример ниже) и канонический формат Curator v2 (**`"type": "curator-catalog/2"`, `"schema_version": 2`**).

### Поля верхнего уровня

| Поле | Обязательно | Назначение |
| --- | --- | --- |
| `schema_version` | да | `1` (или `2` совместно с `"type": "curator-catalog/2"` и `"catalog_id"`). |
| `id` или `name` | нет | Идентификатор каталога (без поля берётся локальное имя). |
| `description` | нет | Человекочитаемое описание каталога. |
| `skills` | нет | Записи скиллов (подробно ниже). |
| `profiles` | нет | Записи профилей (см. [Реестр профилей](./profile-registry.md)). |
| `overlays` | нет | Записи надстроек профилей (см. [Реестр профилей](./profile-registry.md)). |
| `gateway_templates` | нет | Шаблоны сетевых шлюзов (см. [Работа со шлюзом](./gateway.md)). |
| `models` | нет | Записи локальных моделей для `csk local-model search\|recommend\|install` (см. [Локальные модели](./local-models.md)). |

Неизвестные поля отклоняются с кодом `catalog_manifest_invalid`. Максимальный размер `catalog.json` — **4 МиБ**.

Имя любой записи должно начинаться с латинской буквы или цифры и состоять только из латинских букв, цифр, `.`, `-` и `_`.

### Записи скиллов (`skills`)

| Поле | Назначение |
| --- | --- |
| `git` | Адрес Git-репозитория скилла: `https://`, `ssh://` или `git@host:path` (адрес `file://` внутри `catalog.json` запрещён!). |
| `source` | Имя локального источника из `skills_root` конкретной машины (вместо `git`; не используйте в общих командных каталогах). |
| `directory` (или `dir`) | Подкаталог внутри репозитория, если в одном репозитории лежит несколько скиллов. |
| `tag`, `branch`, `revision` | Ссылка на версию (обязательно **ровно одно** поле). |
| `description` / `display_name` | Описание и отображаемое имя для `csk catalog show`. |

**Рекомендация:** в командном каталоге всегда закрепляйте **`tag`** или полный SHA **`revision`**, а не `branch` — ветка сдвигается, и проекты, добавившие скилл в разное время, получат разный код. Имя записи в `skills` лучше делать таким же, как `name` в `SKILL.md` скилла.

### Пример `catalog.json` со скиллами

```json
{
  "schema_version": 1,
  "id": "team",
  "description": "Единый каталог скиллов и профилей команды",
  "skills": {
    "skill-review": {
      "git": "https://git.example.com/acme/skill-review.git",
      "tag": "v1.2.0",
      "description": "Чек-лист и утилиты для код-ревью"
    },
    "skill-release": {
      "git": "git@git.example.com:acme/agent-skills.git",
      "directory": "skills/release",
      "revision": "4f2a9c1e7b3d5a8c0e6f1b2d3c4a5e6f7a8b9c0d",
      "description": "Подготовка и проверка релизов"
    }
  }
}
```

---

## Публикация и локальная проверка своего каталога

Перед публикацией на Git-сервер удобно проверить каталог локально:

1. Создайте Git-репозиторий, положите в корень `catalog.json` и **сделайте commit** в ветку `main` (`csk` читает каталог строго из Git-коммита — незакоммиченные файлы он не видит).
2. Подключите локальный репозиторий по абсолютному пути и проверьте записи:
   ```bash
   csk catalog add team /абсолютный/путь/agent-catalog
   csk catalog show team
   csk catalog show team/skill-review
   ```
3. Удалите тестовую локальную регистрацию (`csk catalog remove team`) и запушьте репозиторий на Git-сервер.
4. Для релизов каталога ставьте Git-теги — тогда пользователи смогут при желании закрепить каталог флагом `--ref v1.0.0`.

---

## Подключение и просмотр каталогов

```bash
# Подключить каталог (без --ref берётся ветка main, затем master)
csk catalog add team https://git.example.com/acme/agent-catalog.git

# Подключить на конкретном теге/коммите и без шаблонов шлюзов
csk catalog add team https://git.example.com/acme/agent-catalog.git \
  --ref v1.2.0 --no-gateway-templates

# Офлайн-просмотр (без выхода в сеть)
csk catalog list
csk catalog show team
csk catalog show team/skill-review
```

После `csk catalog add` `csk` печатает сводку снимка:
`Added catalog team (<адрес>) at <коммит> [profiles=2, overlays=1, skills=2, gateway_templates=1 (enabled), models=0]`.

- **Зарезервированные имена каталогов:** `direct`, `inherit`, `auto`, `none`, `local`, `default`, `system`, `_direct`, `_local`.
- **Локальные адреса в `csk catalog add`:** допускаются абсолютный путь и `file://` для локальной разработки (если это не запрещено политикой `allowed_sources` / `hardened`).

---

## Добавление скиллов из каталога

### 1. В проект (`Skillfile.json`)

```bash
csk add team/skill-review
csk install
```

- `csk add` (и синоним `csk skill add`) добавит в `Skillfile.json` запись с `git` и `tag`/`revision` из снимка; `csk install` установит скилл и проведёт стандартный аудит безопасности.
- Для другого проекта передайте `--project <алиас-или-путь>`.
- Переопределить версию из каталога можно флагами `--tag`, `--branch` или `--revision`:
  ```bash
  csk add team/skill-review --tag v1.3.0
  ```
- Совмещать короткое имя с `--git` или `--source` нельзя (отказ `invalid_argument`).

### 2. Глобально (на всю машину)

```bash
csk global add team/skill-review      # или: csk skill add team/skill-review --global
csk global install
```

> **Не пропускайте `csk global install`:** если оставить глобальный скилл объявленным, но не установленным, `csk profile install` откажет с кодом `environment_import_lossy`.

### 3. Гибридно (один раз объявить, включать выборочно в проектах)

```bash
csk hybrid add team/skill-review --target api
# Затем применить в целевом проекте:
csk install api
```

*(Гибридный режим требует `git`-запись; запись с локальным `source` отклоняется.)*

---

## Обновление и удаление каталога

### Обновление каталога и скиллов в проектах

`csk catalog update` обновляет **только локальные снимки каталогов** — проекты и профили при этом не меняются сами по себе:

```bash
# Обновить один каталог (или все подключённые, если имя не указано)
csk catalog update team

# Перевести проект на новую версию скилла из обновлённого снимка
csk add team/skill-review
csk install
```

### Удаление каталога

```bash
csk catalog remove team
```

- Скиллы, уже добавленные в `Skillfile.json`, **продолжат работать** без проблем — в них записаны прямые URL их репозиториев.
- **Важно для профилей:** если из этого каталога установлены `path`-профили, сначала удалите или переустановите их, и только потом удаляйте каталог (см. [Реестр профилей](./profile-registry.md)).

---

## Политика машины (MDM) и хранение данных

В системной конфигурации `/etc/cocoaskills/config.json` (Windows: `C:\ProgramData\cocoaskills\config.json`) администратор может задать:

| Ключ политики | Действие |
| --- | --- |
| `allowed_sources` | Белый список разрешённых Git-источников (применяется и к адресу каталога; обязателен для сетевых каталогов в `hardened`). |
| `environments.source_signers` | Доверенные подписи коммитов каталога. |
| `environments.require_source_signers` | Отказ (`context_source_signers_missing`), если для адреса каталога не заданы правила подписи. |
| `catalogs` | Преднастроенные корпоративные каталоги для всех пользователей машины (их снимок подтягивает `csk catalog update`, удалить их пользователь не может). |
| `locked` | Добавление `"catalogs"` запрещает пользователю подключать и удалять каталоги (`policy_widening_forbidden`). |

### Где `csk` хранит каталоги (`~/.cocoaskills/`)

| Путь | Содержимое |
| --- | --- |
| `config.json` → `catalogs.<имя>` | Адрес, `--ref`, коммит и хеш `catalog.json` текущего снимка. |
| `catalogs/<имя>/catalog.json` | Проверенный `catalog.json` из снимка. |
| `catalogs/<имя>/tree/` | Содержимое репозитория каталога из снимка. |
| `catalogs/<имя>/metadata.json` | Служебные метаданные снимка. |

Не изменяйте файлы в `catalogs/` вручную — при расхождении целостности `csk` откажет с кодом `catalog_store_untrusted`.

---

## Частые отказы

| Код | Причина | Что сделать |
| --- | --- | --- |
| `catalog_manifest_invalid` | Неизвестное поле, неверная `schema_version`, нет источника/версии или запрещённый `file://` в `git`. | Исправьте `catalog.json` по таблице полей. |
| `catalog_source_invalid` | Некорректный адрес каталога в `csk catalog add`. | Укажите `https://`, `ssh://`, `git@host:path` или абсолютный локальный путь. |
| `catalog_unknown` | Каталог с таким локальным именем не подключён. | Проверьте `csk catalog list` и подключите каталог. |
| `catalog_entry_unknown` | В снимке нет записи нужного вида с таким именем. | Проверьте `csk catalog show <каталог>` и при необходимости выполните `csk catalog update`. |
| `catalog_entry_ambiguous` | Одно имя встречается в нескольких разделах при `csk catalog show <кат>/<имя>`. | Дайте записям разных видов разные имена. |
| `invalid_argument` | Передано короткое имя вместе с `--git` или `--source`. | Уберите флаг источника. |
| `context_source_signers_missing` | Политика требует `source_signers`, но правило для этого адреса не настроено. | Добавьте правило подписи в `environments.source_signers`. |
| `policy_widening_forbidden` | Каталог закреплён системной конфигурацией или адрес вне `allowed_sources`. | Используйте разрешённый политикой каталог. |
| `catalog_store_untrusted` | Снимок изменён вручную или повреждён. | Удалите каталог (`csk catalog remove`) и подключите заново. |
