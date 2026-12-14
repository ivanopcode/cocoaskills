# Установка, доверие TLS и доступ к приватным репозиториям

Это руководство описывает способы установки CocoaSkills (`csk`), требования к версиям клиентов, настройку доверия TLS на macOS, Linux и Windows, первичную конфигурацию машины и подключение приватных репозиториев сборки.

## Способы установки

CocoaSkills работает на macOS, Linux и Windows и требует Python 3.11 или новее. На macOS рекомендуется установка через Homebrew.

### Homebrew (macOS и Linux)

```bash
brew tap ivanopcode/csk
brew install cocoaskills
```

### uv tool

```bash
UV_SYSTEM_CERTS=1 uv tool install cocoaskills
```

Нужен `uv` версии **0.13.4 или новее**. Переменная `UV_SYSTEM_CERTS=1` подключает системное хранилище сертификатов.

### pipx

```bash
pipx install cocoaskills
```

Shared venv внутри `pipx` должен содержать `pip` версии **26.2.2 или новее**. Проверить версию можно через `pipx environment --value PIPX_SHARED_LIBS` и запуск `<полученный путь>/bin/python -m pip --version` (команда `pipx runpip` этот shared venv не проверяет). Обновление: `pipx upgrade-shared`.

### mise

```bash
mise use -g pipx:cocoaskills@latest
```

### pip

```bash
python3 -m pip install --user cocoaskills
```

Нужен `pip` версии **26.2.2 или новее**. Обновление: `python3 -m pip install --upgrade pip` или `uv self update`.

### Скрипт быстрой установки (только macOS и Linux)

Скрипт `install.sh` предназначен только для POSIX shell на macOS и Linux. На Windows устанавливайте пакет через `uv`, `pipx` или `pip`.

На macOS загружайте скрипт актуальным Homebrew `curl` (при необходимости выполните `brew install curl`):

```bash
"$(brew --prefix)/opt/curl/bin/curl" -fsSL https://cocoaskills.org/install.sh | sh
```

На Linux используйте актуальный системный `curl`:

```bash
curl -fsSL https://cocoaskills.org/install.sh | sh
```

Скрипт проверяет версии и выбирает по очереди `uv 0.13.4+` (с `UV_SYSTEM_CERTS=1`), `pipx` (с shared `pip 26.2.2+`), затем `pip 26.2.2+`. Переменная `CSK_VERSION` фиксирует нужную версию пакета. Перед запуском проверяйте содержимое скрипта.

Проверьте установку командой:

```bash
csk --version
```

Команда выводит установленную версию CocoaSkills.

## Доверие хоста и сертификаты TLS

### macOS

Пока системный файл `/etc/ssl/cert.pem` на macOS не обновлён, `/usr/bin/curl` использует устаревший набор сертификатов. Обновите пакеты `curl` и `ca-certificates` в Homebrew и настройте Apple Git на обновлённый bundle:

```bash
git config --global http.sslCAInfo "$(brew --prefix)/etc/ca-certificates/cert.pem"
```

### Linux

Обновите системный пакет `ca-certificates` средствами дистрибутива. Системные `curl`, `git` и Python читают это хранилище. Go-бинарники, собранные без встроенного x509 blocklist, также полагаются на этот системный bundle.

### Windows

Git for Windows по умолчанию использует OpenSSL и собственный bundle сертификатов. Настройте Schannel, чтобы применялось системное хранилище Windows:

```bash
git config --global http.sslBackend schannel
```

Python с python.org использует хранилище Windows. Минимальные требования к `uv 0.13.4+` и `pip 26.2.2+` остаются теми же.

### Как `csk` проверяет CA bundle для Git

Изолированный fetch внутри `csk` не читает пользовательскую и системную конфигурацию Git, поэтому глобальные `http.sslCAInfo` и `http.sslBackend` в него не переносятся. Перед каждым запуском Git (включая SSH, локальные команды и URL rewrites, которые могут перейти на HTTPS) `csk` самостоятельно выбирает CA bundle:

- На macOS выбирается первый существующий файл из `/opt/homebrew/etc/ca-certificates/cert.pem`, `/usr/local/etc/ca-certificates/cert.pem`, `/etc/ssl/cert.pem`.
- На Linux выбирается первый существующий файл из `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, `/etc/ssl/ca-bundle.pem`, `/etc/ssl/cert.pem`.
- На Windows без явного переопределения используется `http.sslBackend=schannel`.

`csk` удаляет из выбранного файла сертификаты, попавшие во встроенный список отказа доверия, и передаёт Git приватную копию оставшихся PEM-блоков с правами `0600` на время операции. Если CA удалён, `csk` один раз за процесс выводит предупреждение `git_trust_anchor_distrusted` с именем CA и путём исходного файла. Пустой после фильтрации, повреждённый или нечитаемый файл останавливает команду с кодом `git_trust_anchor_invalid` до запуска Git и передачи токенов.

Задать собственный PEM-файл можно через переменную окружения `CSK_GIT_CA_BUNDLE` или поле `git.https_ca_bundle` в `~/.cocoaskills/config.json`.

## Первичная конфигурация машины (`csk bootstrap`)

Шаг с `csk bootstrap` необязателен. `csk` умеет инициализировать, устанавливать и проверять проекты до создания машинного `config.json`. По умолчанию скиллы кэшируются в `~/.cocoaskills/skills` (или в каталоге `skills` рядом с файлом, указанным в `CSK_CONFIG`). Системные настройки и заблокированные ключи действуют с первого запуска.

Чтобы заранее создать пользовательский `config.json` с собственным каталогом скиллов, выполните:

```bash
csk bootstrap --if-missing --skills-root ~/skills
```

Флаг `--if-missing` сохраняет существующий файл конфигурации. При первой записи настроек `csk` создаёт `config.json` и сохраняет действующий `skills_root` (включая значение из системного конфига). Чтобы сменить каталог на уже настроенной машине, измените `skills_root` в пользовательском файле.

При публикации глобальных команд (`csk global install`) `csk` предупреждает, если каталог `~/.local/bin` является символической ссылкой и был пропущен, даже если найден другой подходящий каталог в `PATH`.

## Доступ к приватным репозиториям сборки

Транспорт внешнего репозитория сборки задаёт объявленный в скилле URL (`https://` выбирает HTTPS, `ssh://` и форма scp выбирают SSH). Запись для той же идентичности в машинном файле `source-policy.json` (путь переопределяется через `CSK_SOURCE_POLICY`) заменяет объявленный URL своими точками входа и может сменить транспорт. Скоупы `build_ssh` и `build_https` только предоставляют учётные данные уже выбранному транспорту (подробности: [docs/skillfile-sources.md](skillfile-sources.md#машинная-транспортная-политика)).

### SSH-учётные данные

SSH является транспортом по умолчанию. Если нужный ключ уже загружен в ваш `ssh-agent`, закрепите его для скоупа:

```bash
csk config build-ssh add git.example.com/team --agent auto --identity ~/.ssh/build_key.pub
```

Для незашифрованного файла ключа на диске без `ssh-agent` используйте:

```bash
csk config build-ssh add git.example.com/team --identity ~/.ssh/build_key
```

Содержимым `ssh-agent` и временем жизни ключей управляет владелец машины; `csk` не запускает и не обслуживает `ssh-agent`. Если для SSH-репозитория выбор ещё не сохранён, `csk install` в интерактивном терминале показывает меню найденных кандидатов (Enter выбирает первый вариант, следующий Enter подтверждает скоуп по умолчанию). Без терминала отсутствие учётных данных завершается отказом с командами настройки. SSH-запросы passphrase и PIN отключены: ключ нужно загрузить и разблокировать заранее.

Проверить локальные SSH-настройки без выхода в сеть и без записи на диск можно командой:

```bash
csk config build-ssh doctor git.example.com/team
```

Полное руководство по ключам с passphrase, аппаратным ключам, 1Password и ограничениям ОС находится в [docs/ssh-key-setup.md](ssh-key-setup.md).

### HTTPS-учётные данные

Если доступ к приватному Git-хосту открыт по HTTPS, выберите источник токена для нужного скоупа. Чтобы повторно использовать HTTPS-учётные данные, которые ваш Git уже хранит для хоста, выполните:

```bash
csk config build-https add git.example.com/team --token-source git-credentials
```

Чтобы сохранить новый токен со скрытым вводом через Git credential helper:

```bash
csk config build-https login git.example.com/team
```

В CI можно указать имя переменной окружения:

```bash
csk config build-https add git.example.com/team --token-env CI_BUILD_TOKEN
```

Литеральные токены в аргументах CLI и файле конфигурации запрещены. Подробности источников токена и удаления скоупов описаны в [docs/cli.md](cli.md#csk-config-build-https) и [docs/external-build-repositories.md](external-build-repositories.md#private-https-build-repositories).
