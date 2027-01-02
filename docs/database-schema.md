# Схема базы данных

[← README](../README.md)

SQLite-база менеджера хранится на сервере здесь:

```text
/usr/local/etc/xray/manager.db
```

Текущая версия схемы:

```text
schema version = 8
```

Актуальное определение схемы находится в `xray_vps_manager/db/schema.py`.

## Общая схема

```mermaid
erDiagram
    schema_migrations {
        INTEGER version PK
        TEXT name
        TEXT applied_at
    }

    manager_metadata {
        TEXT key PK
        TEXT value
        TEXT updated_at
    }

    reality_connections {
        TEXT tag PK
        TEXT name
        INTEGER port
        TEXT sni
        TEXT dest
        TEXT fingerprint
        TEXT public_key
        TEXT short_id
        TEXT created_at
        TEXT extra_json
    }

    cascade_routes {
        TEXT tag PK
        TEXT country
        TEXT label
        TEXT created_at
        TEXT updated_at
        TEXT extra_json
    }

    bypass_routes {
        TEXT tag PK
        TEXT name
        TEXT region_code
        TEXT region_label
        TEXT label
        INTEGER enabled
        TEXT created_at
        TEXT updated_at
        TEXT extra_json
    }

    clients {
        TEXT name PK
        TEXT uuid UK
        TEXT email
        TEXT connection_tag FK
        TEXT created_at
        INTEGER enabled
        TEXT disabled_reason
        TEXT disabled_at
        TEXT expires_at
        INTEGER access_days
        TEXT expired_at
        TEXT payment_type
        TEXT selected_cascade_tag
        TEXT xray_client_json
        TEXT extra_json
    }

    client_traffic_limits {
        TEXT client_name PK,FK
        TEXT period
        INTEGER limit_bytes
        TEXT set_at
    }

    client_traffic_limit_state {
        TEXT client_name PK,FK
        TEXT exceeded_at
        TEXT exceeded_period
        INTEGER exceeded_bytes
        TEXT reset_at
    }

    traffic_totals {
        TEXT client_name PK,FK
        TEXT email
        INTEGER incoming_bytes
        INTEGER outgoing_bytes
        INTEGER last_runtime_uplink
        INTEGER last_runtime_downlink
        TEXT last_online_at
        TEXT last_online_source
        TEXT last_accepted_at
        TEXT updated_at
    }

    traffic_history {
        TEXT client_name PK,FK
        TEXT bucket_date PK
        INTEGER bucket_hour PK
        INTEGER incoming_bytes
        INTEGER outgoing_bytes
    }

    file_offsets {
        TEXT name PK
        TEXT path
        INTEGER inode
        INTEGER offset
        TEXT updated_at
    }

    activity_events {
        INTEGER id PK
        TEXT event_time
        TEXT client_name FK
        TEXT email
        TEXT connection_tag
        TEXT source
        TEXT status
        TEXT network
        TEXT target
        TEXT host
        INTEGER port
        TEXT inbound
        TEXT outbound
        TEXT raw_json
    }

    activity_event_risks {
        INTEGER event_id PK,FK
        TEXT risk PK
    }

    activity_capture_clients {
        TEXT client_name PK,FK
        TEXT created_at
    }

    activity_alert_events {
        INTEGER id PK
        TEXT event_time
        TEXT client_name FK
        TEXT connection_tag
        TEXT host
        INTEGER port
        TEXT outbound
        TEXT risk
        TEXT severity
        TEXT dedupe_key UK
        INTEGER event_count
        TEXT first_seen_at
        TEXT last_seen_at
        TEXT notified_admin_at
        INTEGER raw_ref_event_id FK
        TEXT extra_json
    }

    activity_client_counters {
        TEXT client_name PK,FK
        TEXT connection_tag PK
        TEXT bucket_type PK
        TEXT bucket_start PK
        INTEGER total_events
        INTEGER geoip_events
        INTEGER suspicious_events
        INTEGER blocked_events
        INTEGER unique_hosts
        INTEGER unique_ports
        TEXT risk_counts_json
    }

    activity_client_counter_uniques {
        TEXT client_name PK,FK
        TEXT connection_tag PK
        TEXT bucket_type PK
        TEXT bucket_start PK
        TEXT unique_kind PK
        TEXT value_hash PK
    }

    activity_exceptions {
        INTEGER id PK
        TEXT value UK
        TEXT kind
        TEXT source
        TEXT created_at
    }

    activity_blocklist {
        INTEGER id PK
        TEXT value UK
        TEXT kind
        TEXT source_client_name FK
        INTEGER source_event_id FK
        TEXT source
        TEXT comment
        TEXT created_at
        TEXT expires_at
        INTEGER enabled
    }

    activity_blocklist_hits {
        INTEGER blocklist_id PK,FK
        TEXT client_name PK,FK
        INTEGER hits
        TEXT first_seen_at
        TEXT last_seen_at
    }

    xray_error_events {
        INTEGER id PK
        TEXT event_time
        TEXT level
        TEXT source
        TEXT component
        TEXT message
        TEXT dedupe_key UK
        INTEGER event_count
        TEXT first_seen_at
        TEXT last_seen_at
        TEXT notified_admin_at
        TEXT raw_line
        TEXT extra_json
    }

    telegram_settings {
        TEXT key PK
        TEXT value
        TEXT updated_at
    }

    telegram_subscriptions {
        INTEGER id PK
        TEXT chat_id
        TEXT chat_label
        TEXT client_name FK
        TEXT client_uuid
        TEXT connection_tag
        TEXT link_signature_json
        INTEGER enabled
        INTEGER activity_notifications_enabled
        TEXT created_at
        TEXT updated_at
    }

    telegram_state {
        TEXT key PK
        TEXT value_json
        TEXT updated_at
    }

    payment_settings {
        TEXT key PK
        TEXT value
        TEXT updated_at
    }

    reality_connections ||--o{ clients : "connection_tag"
    clients ||--o| client_traffic_limits : "client_name"
    clients ||--o| client_traffic_limit_state : "client_name"
    clients ||--o| traffic_totals : "client_name"
    clients ||--o{ traffic_history : "client_name"
    clients ||--o{ activity_events : "client_name"
    activity_events ||--o{ activity_event_risks : "event_id"
    clients ||--o{ activity_capture_clients : "client_name"
    clients ||--o{ activity_alert_events : "client_name"
    activity_events ||--o{ activity_alert_events : "raw_ref_event_id"
    clients ||--o{ activity_client_counters : "client_name"
    clients ||--o{ activity_client_counter_uniques : "client_name"
    clients ||--o{ activity_blocklist : "source_client_name"
    activity_events ||--o{ activity_blocklist : "source_event_id"
    activity_blocklist ||--o{ activity_blocklist_hits : "blocklist_id"
    clients ||--o{ activity_blocklist_hits : "client_name"
    clients ||--o{ telegram_subscriptions : "client_name"
```

## Логические блоки

### Служебные таблицы

| Таблица | Назначение |
|---|---|
| `schema_migrations` | История применённых миграций схемы. |
| `manager_metadata` | Служебные флаги и метаданные менеджера: detailed mode, source metadata, короткое состояние `activity.alertWindows`, временная передача счётчиков `clients.trafficHandoff`, отложенное состояние `traffic.pendingAccessLog` и история `routing.cascadeHistory`. |
| `file_offsets` | Позиции чтения файлов, например access log offset для traffic/activity sync. |

Ключ `jsonImport.completed` сохраняется командой `sqlite init` только для совместимости со старым установщиком. Рабочие чтение, запись и диагностика не используют его как признак готовности базы.

`routing.cascadeHistory` хранит в `manager_metadata` список тегов каскадов в JSON, начиная с последнего активированного. Менеджер учитывает только каскады, которые есть в `config.json`. История используется при выборе замены общего каскада, восстановлении после WARP и настройке маршрута Telegram. Если история отстаёт от установленного `config.json`, менеджер после проверки кандидата и до замены файла сохраняет выбор общего каскада из исходного конфига. Каскад, который стал общим маршрутом после отключения или удаления WARP, записывается в историю после применения восстановленного конфига.

### Подключения и клиенты

В `clients.extra_json.cascadeSelectionMode` хранится режим `auto` или `manual`, а `clients.selected_cascade_tag` содержит выбранный либо вычисленный тег. Запись без режима и с существующим тегом считается ручной, без действующего тега — автоматической. Новые клиенты используют `auto`. Удаление выбранного каскада переводит клиента в `auto`. Схема остаётся версии 8. Массовая перезапись при обновлении не требуется. Просмотр списка не записывает изменения. Режим и тег входят в `manager.db` и сохраняются в backup/restore.

| Таблица | Назначение |
|---|---|
| `reality_connections` | Managed подключения. Имя таблицы осталось legacy-совместимым, поэтому оно не переименовывается без отдельной рискованной миграции. Для VLESS Reality хранятся порт, SNI, fingerprint, public key и short id; для TLS/XHTTP через Caddy дополнительные поля (`security`, `publicHost`, `publicPort`, `localPort`, `xhttpPath`, `xhttpMode`, `xhttpExtra`, TLS version) лежат в `extra_json`. Для Trojan через Caddy в `extra_json` хранятся `protocol=trojan`, `security=tls`, `transport=ws`, `publicHost`, `publicPort`, `localPort`, `wsPath`, TLS version и другие protocol-specific поля; legacy direct TLS/TCP может хранить `certFile` и `keyFile`. |
| `cascade_routes` | Метаданные cascade outbounds: tag, отображаемая страна, label и timestamps. |
| `bypass_routes` | Метаданные GeoIP bypass routes: tag `bypass-{name}`, имя, выбранный `region_code`, человекочитаемый `region_label`, label VLESS-ссылки, enabled state и timestamps. Необязательная тестовая цель для проверки маршрута хранится в `extra_json.testTarget`. Реальный outbound хранится в `config.json`. |
| `clients` | Клиенты как отдельная сущность: внутренний UUID менеджера, общий статус, срок доступа, платежный тип и выбранный cascade route. Legacy-поля `connection_tag` и `xray_client_json` сохраняются как primary credential для совместимости. |
| `client_credentials` | Protocol credentials клиента. Хранит `client_name`, `connection_tag`, credential UUID/password в `xray_client_json`, `protocol`, `security`, `transport`, enabled state, timestamps и link metadata. Один клиент может иметь несколько credentials разных протоколов. |

Основная связь:

```text
reality_connections.tag -> clients.connection_tag
clients.name + reality_connections.tag -> client_credentials(client_name, connection_tag)
```

Если подключение удаляется, менеджер удаляет credentials этого подключения. Клиент удаляется только если это был его последний credential. На уровне SQLite legacy-внешний ключ у `clients.connection_tag` настроен как `ON DELETE SET NULL`, а `client_credentials` удаляется каскадно.

### Трафик и лимиты

| Таблица | Назначение |
|---|---|
| `traffic_totals` | Постоянные суммарные IN/OUT счётчики клиента и online/last seen данные. |
| `traffic_history` | Почасовая история трафика по дням. |
| `credential_traffic_totals` | Постоянные IN/OUT счётчики и online/last seen данные конкретного credential. |
| `credential_traffic_history` | Почасовая история трафика конкретного credential. |
| `client_traffic_limits` | Настроенный daily/monthly лимит клиента. |
| `client_traffic_limit_state` | Состояние превышения лимита и момент сброса. |

Связи:

```text
clients.name -> traffic_totals.client_name
clients.name -> traffic_history.client_name
client_credentials(client_name, connection_tag) -> credential_traffic_totals(client_name, connection_tag)
client_credentials(client_name, connection_tag) -> credential_traffic_history(client_name, connection_tag)
clients.name -> client_traffic_limits.client_name
clients.name -> client_traffic_limit_state.client_name
```

`xray-traffic-sync` хранит историю за 6 месяцев по календарю `MANAGER_TIMEZONE`. Прогон точечно записывает дельты в затронутые часовые бакеты клиентов и credentials, включая часы исходных отложенных замеров и бакеты восстановления пропусков клиента. Бакеты старше границы хранения удаляются у всех клиентов, включая простаивающих. Вся история заново не переписывается. Итоги, `last`-счётчики, дельты истории, позиция журнала и отложенное состояние сохраняются одной транзакцией, поэтому прерванный ошибкой прогон не удваивает и не теряет трафик.

При создании credential, включая начальный credential чистой установки, строка `credential_traffic_totals` получает нулевые `last_runtime_uplink` и `last_runtime_downlink` до применения конфигурации. Первый замер записывается как прирост в итоги и историю credential и клиента. Для существующего credential с неизвестным `last` первый замер только устанавливает базу, чтобы избежать повторного учёта; база каждого направления проверяется независимо. Если текущее значение направления меньше последнего сохранённого, оно считается сброшенным и учитывается целиком; если оно равно сохранённому или больше, учитывается разница.

Если при добавлении credential у клиента существует только прежний общий счётчик, `traffic.pendingAccessLog` временно сохраняет его базу и список прежних credentials — кандидатов на владение. Трафик добавленного credential учитывается отдельно; после выбора владельца из его старой истории исключаются добавленные за это время дельты новых ключей. Если владелец ещё неоднозначен, затрагивающая его операция удаления ожидает дочитывания журнала. Эти данные используют существующее служебное состояние, версия схемы остаётся 8.

`traffic.pendingAccessLog` временно хранит границы непрочитанного журнала, отложенные замеры legacy-счётчиков, резервных владельцев этих счётчиков и ожидающие определения отметки онлайна. Для отметки онлайна ключа сохраняются ближайший ожидающий замер и наиболее свежий из более поздних. Это позволяет применять замеры по мере продвижения курсора при продолжающейся записи журнала. Резервный владелец фиксируется на первом отложенном замере и используется, если до его границы в журнале нет событий клиента. Для отложенных legacy-счётчиков также сохраняется интервал последнего прироста. Время из журнала заменяет время этого замера, когда событие того же ключа попало в его интервал. При переносе клиента временно сохраняется соответствие `email` прежнего ключа UUID клиента. Это работает и для клиентов, восстановленных из `config.json` без даты создания. Для сохранённых границ прежнего формата проверяется дата создания. При переносе отключённого клиента граница журнала и соответствие сохраняются в той же транзакции. Непрочитанные события до зафиксированной границы переноса обновляют общие отметки клиента, включая случаи с нулевой дельтой Stats API. Если предыдущая синхронизация ещё не создала строку общих итогов, первый успешный запуск создаёт её. Отметки прежнего ключа сохраняются в общих итогах по мере дочитывания журнала. После дочитывания соответствующих границ синхронизация применяет сохранённые замеры и удаляет больше не нужное состояние. Позиция чтения хранится отдельно в `file_offsets`.

При удалении клиента или подключения либо переносе активного credential менеджер временно сохраняет в `clients.trafficHandoff` данные для передачи последних счётчиков между записью SQLite и остановкой Xray. При успешном завершении операции или успешном откате эта запись удаляется. При переносе активного клиента `xray-traffic-sync` записывает последнюю доступную дельту старого credential в общие итоги клиента. При полном удалении клиента данные передачи включают ожидающие отметки онлайна и границы их замеров, в том числе замер при остановке Xray. Если клиент ранее сменил подключение, сохраняются также границы журнала для его прежних `email` и отметки, прочитанные по ним во время остановки. При откате трафик и прочитанные общие отметки возвращаются в итоги восстановленного клиента. Ожидающие отметки и границы снова поступают в `traffic.pendingAccessLog` для сверки с журналом. При успешном удалении связанное состояние удаляется. Если операция прервана и handoff ожидает выбора владельца legacy-счётчика, последующие прогоны продолжают дочитывать журнал и применяют отложенные замеры к сохранённому итогу после разрешения выбора. Новая таблица или версия схемы для этого не нужны. `xray-traffic-sync` вызывается также из `ExecStop`, не берёт `manager.lock` и не записывает таблицы клиентов и подключений.

### Журнал активности

| Таблица | Назначение |
|---|---|
| `activity_events` | Детальные metadata-события из Xray access log. |
| `activity_event_risks` | Риски события: GeoIP, admin-port, smtp-port и другие признаки. |
| `activity_capture_clients` | Список клиентов, для которых detailed log включён в режиме `selected`. |
| `activity_alert_events` | Отдельный alert-log для GeoIP/split-tunneling и других risk-событий; Telegram уведомления читаются отсюда. |
| `activity_client_counters` | Лёгкие счётчики событий по клиенту, подключению и bucket `hour/day`, независимые от detailed log. |
| `activity_client_counter_uniques` | Хэши уникальных host/port для точных счётчиков без хранения адресов в открытом виде. |
| `activity_exceptions` | Исключения для suspicious/GeoIP отчётов: домены, IP, CIDR, wildcard-маски. |
| `activity_blocklist` | Глобальные домены/IP/CIDR для блокировки через Xray `blocked`, включая источник-клиента, комментарий, срок и статус. |
| `activity_blocklist_hits` | Счётчики срабатываний blocklist по клиентам: hits, first_seen_at и last_seen_at. |
| `xray_error_events` | Нормализованные ошибки Xray и manager-компонентов с агрегацией по `dedupe_key`. |

Связи:

```text
clients.name -> activity_events.client_name
activity_events.id -> activity_event_risks.event_id
clients.name -> activity_capture_clients.client_name
clients.name -> activity_alert_events.client_name
activity_events.id -> activity_alert_events.raw_ref_event_id
clients.name -> activity_client_counters.client_name
clients.name -> activity_client_counter_uniques.client_name
clients.name -> activity_blocklist.source_client_name
activity_events.id -> activity_blocklist.source_event_id
activity_blocklist.id -> activity_blocklist_hits.blocklist_id
clients.name -> activity_blocklist_hits.client_name
```

При отборе и очистке подробных событий, предупреждений и ошибок Xray менеджер использует местные календарные дни с учётом переходов времени. Сохранённые моменты UTC и ранее записанные бакеты не переписываются.

`activity_events.raw_json` хранит исходное metadata-событие для внутренних отчётов и экспорта. Журнал активности не хранит содержимое HTTPS, сообщений, файлов или тела запросов.
`activity_alert_events` отделяет уведомления и security-события от detailed log: отключение detailed log не останавливает запись alert-log и клиентские GeoIP-уведомления.
Правила подозрительной активности `burst`, `unique-hosts` и `unique-ports` используют состояние окон в `activity.alertWindows` таблицы `manager_metadata`. В нём хранятся метки времени скользящего окна и хеши хостов и портов без полного списка адресов. Весь JSON хранится в одном ключе. При наличии новых завершённых строк `xray-activity sync` загружает состояние окон и сохраняет его при изменении в транзакции батча вместе с событиями, счётчиками, предупреждениями и байтовым offset `access.log`. При ошибке откатывается текущий батч, а ранее зафиксированные батчи и их offset сохраняются. Если тот же файл сохранился до повтора без ротации, следующий запуск продолжает с сохранённой позиции. При обнаруженном усечении того же файла начальная позиция сбрасывается до обработки батчей. Некорректные значения inode или offset сообщаются как ошибка чтения состояния без изменения записи. Формат состояния окон и версия схемы не меняются.

`activity.pendingEnable` в `manager_metadata` временно хранит путь к `access.log`, когда перед включением режима `all` подтверждена физическая замена файла и требуется дочитать очередь активности. Запись закрепляет решение начать с конца нового файла при повторе после сбоя пакета или сохранения `server.env`. Ключ удаляется в той же транзакции, что переключение режима и сохранение позиции. Старая версия менеджера не учитывает этот ключ.

При управляемом copytruncate `file_offsets.inode` хранит идентификатор логического поколения, а `offset` — байтовую позицию. Границы замеров и переносов остаются в `traffic.pendingAccessLog` и при необходимости в `clients.trafficHandoff` внутри SQLite. На диске `.generation`, `.rotation` и `.copy` хранят новое поколение и фазу операции. Отдельные жёсткие ссылки `.access.log.activity-*.indexed` и `.access.log.activity-*.index`, наряду со ссылками трафика, указывают на общие метку и индекс gzip. Активность сохраняет позицию и результаты каждого батча в одной транзакции. Переход к следующему поколению фиксируется до освобождения ссылки. Если активность завершилась первой, её `.index` сохраняется до очистки по сроку для защиты трафика. Новый gzip сохраняется до завершения обоих читателей и срока хранения. Старые архивы автоматически в очередь активности не добавляются. Формат записей и схема SQLite остаются прежними, версия схемы — 8.

`activity_client_counters` обновляется независимо от detailed log и нужен для статистики количества событий по клиентам. Обе таблицы счётчиков очищаются по независимому `ACTIVITY_COUNTER_RETENTION_DAYS` (90 дней по умолчанию). Сохраняются дневные и часовые записи за локальную календарную дату менеджера минус N дней и более новые дни. Очистка выполняется планово, при `cleanup`, `retention DAYS` и изменении срока счётчиков. Версия схемы остаётся 8.
`activity_blocklist` задаёт глобальные Xray routing rules, а не клиентские ограничения: `source_client_name` нужен для истории и сортировки, но блокировка применяется ко всему трафику. `activity_blocklist_hits.last_seen_at` используется для отображения времени последнего срабатывания.

### Telegram и оплата

| Таблица | Назначение |
|---|---|
| `telegram_settings` | Простые настройки бота: token, botName, routeMode и другие key/value. |
| `telegram_state` | Состояние фоновых уведомлений и подавления дублей. |
| `telegram_subscriptions` | Подписки Telegram-чатов на клиентские уведомления, включая флаг личной activity-рассылки. |
| `payment_settings` | Месячная аренда сервера, годовая аренда домена, валюта, способ перевода и правила округления оплаты. |

Связь:

```text
clients.name -> telegram_subscriptions.client_name
```

Подписка Telegram также хранит `client_uuid`, чтобы связь оставалась понятной даже при изменении отображаемых параметров. Поле `activity_notifications_enabled` по умолчанию равно `0`; клиент включает его сам через Telegram-кнопку.

Логические ключи `payment_settings`:

| Ключ | Назначение |
|---|---|
| `paymentAmount` | Старое совместимое поле отображаемой суммы. |
| `paymentTotalAmount` | Месячная аренда сервера до деления между платными клиентами. |
| `paymentDomainAnnualAmount` | Годовая аренда домена; в расчёте оплаты делится на 12 и прибавляется к месячной аренде сервера. |
| `paymentCurrency` | Валюта оплаты: `₽`, `$` или `€`. |
| `paymentRoundingMode` | Режим округления суммы на клиента: `none` или `step`. |
| `paymentRoundingStep` | Шаг округления, если включён режим `step`. |
| `paymentTransferMethod` | Способ перевода: `none`, `phone`, `card` или `bank-account`. |
| `paymentPhone` | Номер телефона для перевода, нормализованный для Telegram. |
| `paymentBank` | Банк для перевода по номеру телефона. |
| `paymentCard` | Номер карты, если выбран перевод по карте. |
| `paymentBankAccount` | Банковский счёт или реквизиты, если выбран перевод на счёт. |

Платёжные значения добавляются как key/value-записи в `payment_settings`; сама таблица не меняется при добавлении новых настроек оплаты.

## Индексы

Основные индексы нужны для быстрых списков клиентов, отчётов по трафику и фильтрации activity:

| Индекс | Таблица | Назначение |
|---|---|---|
| `idx_clients_connection` | `clients` | Клиенты по Reality-подключению. |
| `idx_clients_enabled` | `clients` | Фильтрация включённых/отключённых клиентов. |
| `idx_clients_expires_at` | `clients` | Поиск клиентов по сроку доступа. |
| `idx_clients_payment_type` | `clients` | Расчёт платных клиентов. |
| `idx_clients_selected_cascade` | `clients` | Поиск клиентов по выбранному cascade route. |
| `idx_client_credentials_client` | `client_credentials` | Быстрый список credentials клиента. |
| `idx_client_credentials_connection` | `client_credentials` | Поиск credentials по managed connection. |
| `idx_client_credentials_uuid` | `client_credentials` | Сопоставление VLESS credential UUID. |
| `idx_cascade_routes_country` | `cascade_routes` | Список cascade routes по отображаемой стране. |
| `idx_bypass_routes_region` | `bypass_routes` | Поиск bypass routes по GeoIP-региону. |
| `idx_bypass_routes_enabled` | `bypass_routes` | Фильтрация включённых bypass routes. |
| `idx_bypass_routes_active_region` | `bypass_routes` | Уникальность одного активного bypass route на GeoIP-регион. |
| `idx_traffic_history_date` | `traffic_history` | Отчёты по дням. |
| `idx_traffic_history_client_date` | `traffic_history` | Отчёты по клиенту и периоду. |
| `idx_credential_traffic_history_client_date` | `credential_traffic_history` | Отчёты по credential и периоду. |
| `idx_activity_events_time` | `activity_events` | Activity-отчёты по периоду. |
| `idx_activity_events_client_time` | `activity_events` | Activity-отчёты по клиенту и периоду. |
| `idx_activity_events_host` | `activity_events` | Поиск и агрегация по host. |
| `idx_activity_events_outbound` | `activity_events` | GeoIP/split-tunneling отчёты по outbound. |
| `idx_activity_events_port` | `activity_events` | Анализ портов. |
| `idx_activity_event_risks_risk` | `activity_event_risks` | Поиск событий по типу риска. |
| `idx_activity_alert_events_client_time` | `activity_alert_events` | Alert-log по клиенту и периоду. |
| `idx_activity_alert_events_raw_ref_event` | `activity_alert_events` | Быстрая очистка ссылок на удаляемые detailed activity-события при retention pruning. |
| `idx_activity_alert_events_risk` | `activity_alert_events` | Фильтрация alert-log по типу риска. |
| `idx_activity_client_counters_client_bucket` | `activity_client_counters` | Лёгкая статистика по клиенту и bucket. |
| `idx_xray_error_events_time` | `xray_error_events` | Список ошибок по времени. |
| `idx_activity_exceptions_kind` | `activity_exceptions` | Фильтрация исключений по типу. |
| `idx_activity_blocklist_source_event` | `activity_blocklist` | Быстрая очистка ссылок на source activity-события при retention pruning. |
| `idx_telegram_subscriptions_chat` | `telegram_subscriptions` | Поиск подписок по Telegram-чату. |
| `idx_telegram_subscriptions_client` | `telegram_subscriptions` | Поиск подписок по клиенту. |
| `idx_telegram_subscriptions_uuid` | `telegram_subscriptions` | Поиск подписок по UUID клиента. |
| `idx_telegram_subscriptions_enabled` | `telegram_subscriptions` | Отправка уведомлений только активным подпискам. |
| `idx_telegram_subscriptions_activity` | `telegram_subscriptions` | Поиск клиентских подписок с включённой activity-рассылкой. |

## Что остаётся вне SQLite

Эти файлы остаются внешними runtime-конфигами:

| Файл | Почему остаётся отдельно |
|---|---|
| `/usr/local/etc/xray/config.json` | Его читает сам Xray. |
| `/usr/local/etc/xray/server.env` | Простые настройки окружения менеджера и systemd-совместимость. |
| `/root/xray-reality-client.txt` | Стартовая ссылка и памятка установки. |
| `/var/log/xray/access.log` | Raw-источник metadata-событий Xray; хранится и ротируется отдельно от SQLite. |
| `/var/log/xray/error.log` | Raw-журнал ошибок Xray; нормализованные ошибки агрегируются в `xray_error_events`. |

Состояние менеджера хранится в `/usr/local/etc/xray/manager.db`. Старые JSON/JSONL-файлы состояния больше не используются runtime-кодом менеджера. Raw `access.log` и `error.log` по умолчанию хранятся 180 дней и управляются настройками `XRAY_ACCESS_LOG_RETENTION_DAYS`, `XRAY_ERROR_LOG_RETENTION_DAYS` и `XRAY_RAW_LOG_ROTATE_TIME`.

## Проверка состояния

Проверить базу на сервере:

```bash
xray-vps-manager sqlite status
```

Команда показывает путь к базе, версию схемы, результат `PRAGMA quick_check` и количество строк во всех пользовательских таблицах по их фактическим именам, в алфавитном порядке. В штатной схеме версии 8 — 28 таблиц. Например, используются имена `reality_connections` и `traffic_totals`. Дополнительные пользовательские таблицы также выводятся. Управляющие символы и обратный слеш в именах, путях и диагностических значениях экранируются, поэтому каждое значение занимает одну строку. Отдельные сообщения об ошибках могут выводиться на разных строках. Служебные таблицы SQLite с префиксом `sqlite_` исключены.

Если `quick_check` вернул `ok`, а сторонняя таблица не допускает подсчёт строк, например виртуальная таблица без полного просмотра, вместо счётчика может выводиться `unavailable`. Отчёт сохраняет размеры и остальные счётчики, команда возвращает код 0. Ошибка чтения обязательной таблицы остаётся фатальной.

Если `quick_check` выявил ошибку, но счётчики прочитаны, отчёт содержит результат проверки, а команда возвращает код 1. Если после ошибки проверки не удалось прочитать счётчик, в stderr выводятся и причина ошибки подсчёта, и результат `quick_check`.

До открытия базы команда измеряет в байтах размер `manager.db` и существующих файлов `manager.db-wal`, `manager.db-shm`, `manager.db-journal`.

Если база отсутствует, выводится `Status: missing`, команда возвращает код 1 и не создаёт её. Для версии 0 в stderr выводится ошибка о неинициализированной базе. Если в базе с поддерживаемой версией схемы отсутствуют обязательные таблицы, команда возвращает код 1 и выводит в stderr ошибку `SQLite schema VERSION is missing tables: …` с их именами. Для исправления или восстановления рабочей базы требуется отдельное действие.

Любая неизвестная версия схемы считается неподдерживаемой независимо от состава таблиц. Команда возвращает код 1 и выводит в stderr `Unsupported SQLite schema version VERSION` с рекомендацией использовать совместимую версию менеджера. Обратная миграция несовместимой схемы не поддерживается. Для отката такого обновления нужны прежняя версия менеджера и проверенная резервная копия до обновления. При восстановлении данные вернутся к состоянию на момент создания копии.
