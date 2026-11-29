# Установка

[← README](../README.md)

## Установка последнего релиза

Быстрая установка без вопросов, со значениями по умолчанию:

```bash
apt update && apt install -y curl ca-certificates
curl -fsSL https://github.com/ZyFun/Xray-VPS-Manager/releases/latest/download/bootstrap.sh | bash
```

При таком запуске через pipe установщик работает без интерактивного stdin и принимает значения по умолчанию.

Интерактивная установка с вопросами по базовым настройкам:

```bash
apt update && apt install -y curl ca-certificates
curl -fsSL -o /tmp/xray-bootstrap.sh https://github.com/ZyFun/Xray-VPS-Manager/releases/latest/download/bootstrap.sh
bash /tmp/xray-bootstrap.sh
```

Этот вариант запускает установщик в интерактивном режиме: `install.sh` увидит обычный терминальный ввод и сначала спросит `INITIAL_PROTOCOL`: `vless`, `trojan` или `both`. Для VLESS он задаст вопросы по `PORT`, `REALITY_SNI` и `REALITY_TRANSPORT`; для Trojan - по `TROJAN_DOMAIN`, локальному порту и `TROJAN_WS_PATH`. Общие вопросы: `CLIENT_NAME`, `SERVER_NAME`, `MANAGER_TIMEZONE` и `FINGERPRINT`.

После установки открой меню:

```bash
xray-menu
```

Для второго сервера, который должен быть только download endpoint для XHTTP `downloadSettings`, не запускай основной `install.sh`. Скопируй автономный Caddy-only установщик и меню из корня checkout или распакованного архива.

```bash
scp install-caddy-download-proxy.sh caddy-menu root@SERVER_HOST:/root/
```

Затем запусти установщик на целевом сервере.

```bash
cd /root
bash install-caddy-download-proxy.sh
```

Он устанавливает только Caddy и команду `caddy-menu`; Xray, `manager.db`, клиенты, Telegram bot и основной менеджер на такой сервер не ставятся. В `caddy-menu` настройки вводятся интерактивно: меню показывает, что именно будет проксироваться, текущие значения, описание каждого поля, ручной ввод `UPSTREAM_PORT` с дефолтом `443`, ручной ввод `XHTTP_PATH`, нумерованный выбор для `XHTTP_MODE`, `TLS_FINGERPRINT`, `TLS_ALPN` и `TLS_PROFILE`, preview Caddyfile и JSON для `downloadSettings`.

`install.sh` предназначен для новой установки менеджера на сервер. При запуске на уже настроенном сервере он создаёт новый Reality-конфиг, новые ключи, новый UUID и стартового клиента, поэтому для обновления установленного сервера нужно использовать меню: `xray-manager-update` обновляет сам менеджер, а `xray-update` обновляет Xray Core и geo assets.

`bootstrap.sh` - это первый вход для чистого сервера. Он ставит минимальные зависимости `curl`, `ca-certificates`, `tar` и `python3`, проверяет, что на сервере есть Python 3.12 или новее (см. [Python 3.12](#python-312)), скачивает release-архив `ZyFun/Xray-VPS-Manager`, переносит старую папку `/root/xray_server` в backup-папку при необходимости и запускает `install.sh`. Если на сервере уже есть `/usr/local/etc/xray/config.json` или `/usr/local/etc/xray/manager.db`, bootstrap останавливается и предлагает использовать `xray-manager-update`, чтобы не пересоздать рабочий конфиг.

Новая установка по умолчанию создаёт:

- VLESS Reality inbound;
- UUID стартового клиента `starter`;
- Reality private/public key и `shortId`;
- ссылку стартового клиента в `/root/xray-reality-client.txt`;
- основную SQLite-базу `/usr/local/etc/xray/manager.db`;
- systemd timers для синхронизации трафика и проверки сроков доступа;
- запрет BitTorrent-трафика через routing rule `protocol=bittorrent -> blocked`;
- локальные служебные команды в `/usr/local/sbin` с абсолютным путём к Python 3.12+ в первой строке;
- ключ `MANAGER_PYTHON` в `/usr/local/etc/xray/server.env` с путём к этому интерпретатору;
- Python-пакет менеджера в `/usr/local/lib/xray-vps-manager`.

Ключи Reality установщик разбирает из вывода `xray x25519` любой из известных версий Xray: метка с `Private` - приватный ключ, с `Public` или `Password` - публичный, строка `Hash32` пропускается, значение должно быть base64url из 43 символов. Если ключи не найдены, установка останавливается с `Failed to generate Xray credentials.`

В интерактивной установке можно выбрать начальный протокол:

- `vless` - режим по умолчанию и совместимость со старым install flow;
- `trojan` - создать стартовый Trojan WebSocket credential через Caddy/ACME без VLESS Reality inbound;
- `both` - создать одному стартовому клиенту два credentials: VLESS Reality и Trojan WebSocket через Caddy.

Файл `/root/xray-reality-client.txt` содержит `INITIAL_PROTOCOL`, однострочный `CLIENT_URI`, отдельные `VLESS_CLIENT_URI` и `TROJAN_CLIENT_URI` и метаданные установки. Неиспользуемое поле протокола пустое. При `both` основной `CLIENT_URI` содержит VLESS. Файл содержит секреты и записывается атомарно с правами `0600`.

При изменении параметров Reality в меню, transport и XHTTP через CLI, параметров Trojan WebSocket или домена связанного Trojan Caddy site менеджер обновляет существующий файл по исходным credentials, включая клиента с выбранным при установке именем. Исторический файл установщика с UUID можно обновить после сверки данных, если они однозначны и не расходятся. Если в самом файле отсутствуют и `INITIAL_PROTOCOL`, и UUID, менеджер сохраняет его и предупреждает, что исходного клиента подтвердить не удалось. Это относится и к случаю, когда URI совпадает с единственным действующим клиентом, а режим указан в `server.env`. Утраченные метаданные не восстанавливаются догадками. Установщик создаёт файл при установке. Последующие изменения обновляют существующий файл. Если данные неоднозначны или файл не удалось прочитать, восстановить или записать, менеджер сообщает об этом отдельно от результата изменения подключения и сохраняет прежний файл. Ссылку конкретного подключения можно получить командой `xray-client link ИМЯ --connection TAG`. При нестандартном `CLIENT_NAME` укажи выбранное имя. Имена `-h` и начинающиеся с `--` CLI разбирает как опции, поэтому для них просмотри стартовые ссылки в выводе установщика, в файле или через меню `Подключения и TLS → Стартовая ссылка`.

Если непустое поле `VLESS_CLIENT_URI` или `TROJAN_CLIENT_URI` противоречит `INITIAL_PROTOCOL` либо схема URI не соответствует имени поля, менеджер сохраняет файл и выводит предупреждение. Если в существующем файле явно задан `INITIAL_PROTOCOL`, непустой однострочный `CLIENT_URI` должен иметь схему `vless://` при `vless` или `both` и `trojan://` при `trojan`. При конфликте менеджер сохраняет файл и выводит предупреждение отдельно от результата применения подключения. Для исторического многострочного `CLIENT_URI`, распознанного по строкам продолжения, сохраняются проверка однозначности и сверка с сохранённым UUID.

При обновлении существующего файла после смены транспорта стартового VLESS менеджер заполняет параметры активного транспорта по актуальному URI. Если прежнее поле `TRANSPORT` в файле было заполнено и отличается от нового значения, неприменимые поля `GRPC_SERVICE_NAME`, `XHTTP_PATH` и `XHTTP_MODE` очищаются.

Если единственный стартовый VLESS credential перенесён с Reality на TLS/xHTTP, команда `move-connection` сама файл не обновляет. При следующем штатном обновлении в файл записываются тот же UUID и актуальный URI подключения, публичные `SERVER` и `PORT`, `SNI`, `SECURITY=TLS` и `TRANSPORT=xhttp`. Поля Reality `PUBLIC_KEY`, `SHORT_ID`, `DEST` и `FLOW` остаются пустыми. `INITIAL_PROTOCOL` по-прежнему обозначает режим установки.

Для записи стартовой ссылки Trojan-WS нужны публичный домен и порт из данных подключения. Если остался только локальный inbound и подтвердить публичный адрес или порт не удаётся, менеджер сохраняет прежний файл и выводит предупреждение отдельно от результата применения подключения.

При восстановлении файла в режиме `trojan` менеджер записывает UUID выбранного credential, если поле UUID пусто, а UUID этого credential известен. UUID другого credential не используется. После ротации Trojan-пароля файл не обновляется самой ротацией. При следующем обновлении подключения в режиме `trojan` credential может быть найден по сохранённому UUID. В режиме `both` UUID относится к VLESS, поэтому без однозначной связи с прежним Trojan credential файл не перезаписывается. При просмотре файла учитывай, что он может содержать прежнюю ссылку.

Для initial Trojan нужен реальный домен в `TROJAN_DOMAIN`, заранее направленный на сервер. Caddy занимает публичный `443`, выпускает TLS-сертификат и проксирует `TROJAN_WS_PATH` на локальный Xray inbound `127.0.0.1:TROJAN_LOCAL_PORT`. Если выбран `both`, VLESS `PORT` не должен быть `443`; интерактивный установщик предложит `8443`.

Если Caddy ещё не установлен, начальный Trojan, отдельный Caddy-only установщик и установка через меню менеджера используют пакет `caddy=2.11.9` из подписанного официального APT-репозитория Caddy Cloudsmith Stable. Версия закрепляется в `/etc/apt/preferences.d/xray-caddy.pref`, чтобы обычный `apt upgrade` её не заменил. При создании подключения менеджер сначала проверяет конфигурацию бинарником из того же загруженного пакета, который затем устанавливает. Уже установленный Caddy обычные сценарии не заменяют. Порядок перехода и проверки описан в [обновлении Caddy](updates.md#обновление-caddy).

Сохранённого `config.json` в репозитории нет: конфиг генерируется на сервере во время установки. Каскадный outbound также не хранится заранее и добавляется только после явной настройки.

По умолчанию Xray скачивается из официального источника Xray: XTLS/Xray-core GitHub Releases.
Используется последняя стабильная версия. Если доступен digest-файл, установщик проверяет SHA256.
Если архив не скачался после нескольких попыток, интерактивная установка покажет, сколько retry осталось, а затем предложит повторить попытку, ввести свой URL или использовать локальный zip-архив Xray.
После копирования папки установщик очищает служебные `._*` файлы, которые могут появиться при переносе проекта с некоторых desktop-систем.
Установщик вызывает `xray-vps-manager sqlite init --from-install` после подготовки конфига. Команда получает параметры установки через окружение, записывает выбранные подключения и первого клиента в SQLite и добавляет те же учётные данные в `config.json`.

Если на сервере уже была прежняя `manager.db`, установщик сохраняет её как `.bak.<timestamp>` и создаёт новую базу.

Перед установкой Xray можно изменить базовые параметры:

```text
PORT
REALITY_SNI
INITIAL_PROTOCOL
TROJAN_DOMAIN
TROJAN_LOCAL_PORT
TROJAN_WS_PATH
CLIENT_NAME
SERVER_NAME
FINGERPRINT
REALITY_TRANSPORT
MANAGER_TIMEZONE
```

Нажми Enter на любом вопросе, чтобы оставить значение по умолчанию.

Значения по умолчанию:

```text
PORT=443
REALITY_SNI=www.microsoft.com
INITIAL_PROTOCOL=vless
TROJAN_LOCAL_PORT=10100
TROJAN_WS_PATH=/trojan
CLIENT_NAME=starter
SERVER_NAME=Xray
FINGERPRINT=chrome
REALITY_TRANSPORT=tcp
MANAGER_TIMEZONE=server local time
```

`REALITY_DEST` создаётся автоматически из SNI и стандартного HTTPS-порта 443:

```text
REALITY_DEST=REALITY_SNI:443
```

`FINGERPRINT` задаёт маскировку браузера/uTLS в клиентской ссылке `vless://`.
Доступные варианты: `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `360`, `qq`, `random`, `randomized`.

`REALITY_TRANSPORT` задаёт transport первого VLESS Reality-подключения. По умолчанию используется `tcp` с Vision flow `xtls-rprx-vision`. Также доступны `grpc` и `xhttp`; для `grpc` используется `GRPC_SERVICE_NAME` (по умолчанию `vless-grpc`), для `xhttp` используются `XHTTP_PATH` (по умолчанию `/vless-xhttp`) и `XHTTP_MODE` (по умолчанию `auto`).
В интерактивной установке `XHTTP_MODE` выбирается из нумерованного списка: `auto`, `packet-up`, `stream-up`, `stream-one`.

`MANAGER_TIMEZONE` можно оставить пустым, тогда будет использоваться системное время сервера.
В интерактивной установке часовой пояс выбирается из списка, в котором доступен и `UTC`. Его также можно передать установщику как `MANAGER_TIMEZONE=UTC`. В обоих случаях в `server.env` сохраняется значение `UTC`. Для редкой зоны можно выбрать поиск по IANA-списку, например по слову `Moscow`, `Europe` или `Novosibirsk`.

Во время установки появится вопрос:

```text
Add cascade upstream VLESS link now? [y/N]:
```

Нажми Enter или введи `n`, чтобы продолжить без каскада.
Введи `y`, чтобы сразу вставить ссылку исходящего/root-сервера вида `vless://...`.

## Python 3.12

Команды менеджера в `/usr/local/sbin`, systemd-таймеры и Telegram poller работают на Python 3.12 или новее. Системный `python3` сервера не заменяется: установщик находит подходящий интерпретатор рядом с ним и записывает его абсолютный путь в первую строку (shebang) каждой команды `/usr/local/sbin/xray-*`, например `#!/usr/bin/python3.12`. Этот же путь сохраняется в `/usr/local/etc/xray/server.env` как `MANAGER_PYTHON`, а встроенные Python-шаги `install.sh` выполняются им же.

Интерпретатор выбирается в таком порядке:

1. `MANAGER_PYTHON` из окружения — абсолютный путь к исполняемому Python 3.12+ без пробелов и кавычек, не длиннее 125 байт. Если путь не подходит, установка останавливается с сообщением `MANAGER_PYTHON=… must be an absolute path to an executable Python >= 3.12 with the sqlite3, ssl, zlib, lzma and zoneinfo modules, without whitespace or quotes and at most 125 bytes long.`
2. `python3.13` из `PATH`.
3. `python3.12` из `PATH`.
4. Системный `python3`, если он сам 3.12 или новее. В shebang записывается его версионный путь, например `/usr/bin/python3.14`, а не ссылка `python3`.

Подходящим считается только интерпретатор, у которого импортируются модули `sqlite3`, `ssl`, `zlib`, `lzma` и `zoneinfo`. Python, собранный без dev-пакетов, пропускается, даже если версия подходит. Путь интерпретатора должен умещаться в первую строку команды: ядро Linux читает её ограниченным буфером, поэтому строка `#!<путь>` не длиннее 127 байт, а более длинный путь или путь с пробелами пропускается. Путь с кавычками `'` и `"` тоже пропускается: `server.env` не сохраняет их по краям значения. Другие символы в пути допустимы, например `@` в путях Homebrew (`python@3.12`).

Новая установка поддерживается на Ubuntu 24.04+ и Debian 13+: системный Python там уже 3.12 или 3.13, ставить ничего не нужно. На более старой ОС `bootstrap.sh` и `install.sh` останавливаются до вопросов установки и печатают инструкцию. Варианты:

- Ubuntu 22.04 — пакет `python3.12` из PPA deadsnakes:

```bash
apt-get install -y software-properties-common
add-apt-repository -y ppa:deadsnakes/ppa
apt-get install -y python3.12
```

- Debian 12 и 11 — сборка Python 3.12 из исходников с `make altinstall`: она ставит `/usr/local/bin/python3.12` и не создаёт `python3`. Без dev-пакетов собранный Python останется без модулей `sqlite3`, `ssl`, `zlib` и `lzma` и не будет выбран, поэтому их нужно поставить до сборки. Версию `3.12.X` возьми актуальную с python.org; сборка занимает 15–30 минут на 1–2 vCPU.

```bash
apt-get install -y build-essential libssl-dev zlib1g-dev libffi-dev libsqlite3-dev libbz2-dev liblzma-dev libreadline-dev
curl -fsSLO https://www.python.org/ftp/python/3.12.X/Python-3.12.X.tgz
tar -xzf Python-3.12.X.tgz
cd Python-3.12.X
./configure --enable-optimizations --with-lto
make -j"$(nproc)"
make altinstall
```

Перед повторным запуском установки проверь модули:

```bash
python3.12 -c "import sqlite3, zoneinfo, ssl, lzma, zlib; print(sqlite3.sqlite_version)"
```

Если интерпретатор лежит вне `PATH`, передай путь явно:

```bash
MANAGER_PYTHON=/opt/python3.12/bin/python3.12 bash install.sh
```

Для установки через `bootstrap.sh` переменная передаётся так же: `curl -fsSL …/bootstrap.sh | MANAGER_PYTHON=/opt/python3.12/bin/python3.12 bash`.

Системный `python3` подменять нельзя: не запускай `make install`, не меняй ссылку `/usr/bin/python3` и не переключай `update-alternatives` — системные утилиты Debian и Ubuntu рассчитаны на свой Python.

Текущий исходный код менеджера требует Python 3.12 или новее (`requires-python = ">=3.12"`). Перед обновлением старого сервера установи подходящий интерпретатор рядом с системным и переключи команды на него; прежняя совместимость с Python 3.9 относится к старым версиям. Подробнее: [Интерпретатор Python](updates.md#интерпретатор-python).

## Альтернативный Источник Xray

Свой URL:

```bash
XRAY_SOURCE=custom \
XRAY_ZIP_URL=https://DOWNLOAD_HOST/Xray-linux-64.zip \
XRAY_DGST_URL=https://DOWNLOAD_HOST/Xray-linux-64.zip.dgst \
bash install.sh
```

Локальный архив, заранее скопированный на сервер:

```bash
XRAY_SOURCE=local \
XRAY_LOCAL_ZIP=/root/xray_server/Xray-linux-64.zip \
XRAY_LOCAL_DGST=/root/xray_server/Xray-linux-64.zip.dgst \
bash install.sh
```

`XRAY_LOCAL_DGST` и `XRAY_DGST_URL` можно не указывать, если digest-файла нет.

### Канонические systemd units

Установщик вызывает `xray-vps-manager units sync --no-systemctl` после установки пакета и начальных данных. Затем проверяет конфиг Xray и включает службы/таймеры в прежнем порядке. Тексты units хранятся в Python-пакете; повторная установка для их обновления не нужна. Для действующего сервера см. [синхронизацию и первый переход](updates.md#синхронизация-systemd-units).
