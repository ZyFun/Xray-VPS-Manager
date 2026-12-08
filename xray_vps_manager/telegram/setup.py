"""Telegram bot setup and route configuration."""

from __future__ import annotations

import re
from contextlib import closing
from datetime import datetime, timezone

from xray_vps_manager.activity import repository as activity_repository
from xray_vps_manager.core.compensation import compensate
from xray_vps_manager.core.errors import ConflictError
from xray_vps_manager.xray import apply as xray_apply
from xray_vps_manager.core.locks import manager_lock, telegram_poller_lock
from xray_vps_manager.core.paths import CONFIG_PATH
from xray_vps_manager.db import database
from xray_vps_manager.db.repositories import cascades as sqlite_cascades
from xray_vps_manager.db.repositories import telegram as sqlite_telegram
from xray_vps_manager.telegram import api, bot_commands, poller, settings
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray.config import ensure_api_rule_first, read_config_snapshot
from xray_vps_manager.xray.config import load_config as load_xray_config

TELEGRAM_SOCKS_TAG = cascade_config.TELEGRAM_SOCKS_TAG
TELEGRAM_SOCKS_HOST = api.TELEGRAM_SOCKS_HOST
TELEGRAM_SOCKS_PORT = api.TELEGRAM_SOCKS_PORT
MANAGER_LOCK_TIMEOUT = 60
OWNER_POLL_LOCK_TIMEOUT = 60


def utc_stamp():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_config():
    return load_xray_config(CONFIG_PATH)


def apply_config(config):
    with manager_lock(purpose="Telegram config"):
        ensure_api_rule_first(config)
        return xray_apply.apply_config(config).backup


def rule_values(rule, key):
    value = rule.get(key, [])
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return value
    return []


def routing_rules(config):
    routing = config.setdefault("routing", {})
    routing.setdefault("domainStrategy", "IPIfNonMatch")
    return routing.setdefault("rules", [])


def remove_telegram_proxy_config(config):
    old_inbounds = config.get("inbounds", [])
    config["inbounds"] = [item for item in old_inbounds if item.get("tag") != TELEGRAM_SOCKS_TAG]
    rules = routing_rules(config)
    config["routing"]["rules"] = [rule for rule in rules if TELEGRAM_SOCKS_TAG not in rule_values(rule, "inboundTag")]
    return len(config["inbounds"]) != len(old_inbounds) or len(config["routing"]["rules"]) != len(rules)


def telegram_proxy_configured(config):
    has_inbound = any(item.get("tag") == TELEGRAM_SOCKS_TAG for item in config.get("inbounds", []))
    has_route = any(TELEGRAM_SOCKS_TAG in rule_values(rule, "inboundTag") for rule in routing_rules(config))
    return has_inbound and has_route


def ensure_telegram_proxy_config(config, *, history: tuple[str, ...] = ()):
    cascade_tag = cascade_config.selected_cascade_tag(config, history)
    if not cascade_tag:
        raise RuntimeError("Cascade outbound is not configured. Add cascade first or use direct Telegram route mode.")

    remove_telegram_proxy_config(config)
    config.setdefault("inbounds", []).append(
        {
            "tag": TELEGRAM_SOCKS_TAG,
            "listen": TELEGRAM_SOCKS_HOST,
            "port": TELEGRAM_SOCKS_PORT,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
        }
    )
    routing_rules(config).insert(
        1,
        {
            "type": "field",
            "inboundTag": [TELEGRAM_SOCKS_TAG],
            "outboundTag": cascade_tag,
        },
    )
    return cascade_tag


def apply_route_mode(mode):
    if mode not in ("direct", "cascade"):
        raise ValueError("Route mode must be direct or cascade.")
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose=f"mode {mode}"):
        original, config = read_config_snapshot(CONFIG_PATH)
        db = settings.load_db_sql()
        previous_mode = db.get("routeMode", "direct")
        history = ()
        if mode == "cascade" and not cascade_config.active_cascade_tag(config):
            with database.report_errors(), closing(database.connect(read_only=True)) as connection:
                record = sqlite_cascades.activation_history_record(connection)
                history = sqlite_cascades.activation_history_tags(record)
        cascade_tag = ensure_telegram_proxy_config(config, history=history) if mode == "cascade" else ""
        changed = True if mode == "cascade" else remove_telegram_proxy_config(config)
        changed = ensure_api_rule_first(config) or changed
        xray_apply.check_current_config(CONFIG_PATH, original)
        try:
            db["routeMode"] = mode
            settings.save_db_sections(db, ("routeMode",))
            if changed:
                applied = xray_apply.apply_config(config, expected_original=original)
            else:
                xray_apply.check_current_config(CONFIG_PATH, original)
                applied = xray_apply.ApplyResult(False)
        except BaseException as error:
            # Только routeMode: привязка owner, token и текущие offsets не меняются.
            compensate(error, [("Маршрут Telegram", lambda: settings.save_db_sections(
                {"routeMode": previous_mode}, ("routeMode",)))])
        return cascade_tag, changed, applied


def set_route_mode(mode):
    cascade_tag, changed, applied = apply_route_mode(mode)
    backup = applied.backup
    if mode == "cascade":
        print(f"Telegram Bot API traffic will use {cascade_tag} through SOCKS {TELEGRAM_SOCKS_HOST}:{TELEGRAM_SOCKS_PORT}.")
        print(f"Backup: {backup}")
    elif changed:
        print("Telegram Bot API traffic will use direct server internet route.")
        print(f"Backup: {backup}")
    else:
        print("Telegram Bot API traffic already uses direct server internet route.")


def private_chats_from_updates(updates):
    rows = []
    seen = set()
    for update in updates:
        message = update.get("message") or update.get("edited_message") or {}
        chat = message.get("chat") or {}
        if chat.get("type") != "private" or "id" not in chat:
            continue
        chat_id = str(chat["id"])
        if chat_id in seen:
            continue
        seen.add(chat_id)
        rows.append({"id": chat_id, "label": poller.chat_label(chat)})
    return rows


def choose_private_chat(db):
    print("Теперь отправь любое сообщение новому боту в Telegram, например /start.")
    print("После этого нажми Enter здесь, чтобы сервер увидел твой chat_id.")
    while True:
        input("Enter после отправки /start боту: ")
        data = api.curl_json(db, "getUpdates", {"allowed_updates": ["message"], "timeout": 2}, timeout=15)
        chats = private_chats_from_updates(data.get("result", []))
        if not chats:
            print("Личные чаты не найдены. Проверь, что ты написал именно этому боту, и попробуй ещё раз.")
            continue
        print("Найденные личные чаты:")
        for index, row in enumerate(chats, start=1):
            print(f"{index}. {row['label']} ({row['id']})")
        choice = input("Выбери чат для уведомлений [1]: ").strip() or "1"
        if re.fullmatch(r"[0-9]+", choice):
            index = int(choice, 10)
            if 1 <= index <= len(chats):
                return chats[index - 1]
        print("Неизвестный выбор.")


def initialize_geoip_offsets(db):
    state = db.setdefault("geoipState", {})
    try:
        _events, last_id = activity_repository.geoip_events_after_for_read()
    except Exception:
        last_id = 0
    state.pop("files", None)
    state["sqliteLastEventId"] = int(last_id or 0)
    state["sentIds"] = []
    state["updated"] = utc_stamp()


def pending_owner_updates(db, polled_at):
    return poller.fetch_user_updates(db, 1, polled_at, api.curl_json, 10)


def ask_token_if_missing(db):
    if db.get("token"):
        return db
    print("Token Telegram-бота не настроен.")
    print("Возьми token у @BotFather и вставь его сюда.")
    token = input("BOT_TOKEN: ").strip()
    if not token or ":" not in token:
        raise ValueError("BOT_TOKEN выглядит некорректно.")
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="owner"):
        db = settings.load_db_sql()
        db["token"] = token
        settings.save_db_sections(db, ("token",))
    return db


def maybe_adopt_existing_cascade_route(db):
    if db.get("routeMode") == "cascade":
        return db
    try:
        config = load_config()
    except Exception:
        return db
    if not telegram_proxy_configured(config):
        return db
    print("Найден уже настроенный Telegram SOCKS для cascade в Xray config.")
    print("Похоже, первичная настройка оборвалась после применения маршрута, но до выбора владельца бота.")
    answer = input("Использовать cascade для привязки владельца? [Y/n]: ").strip().lower()
    if answer in ("", "y", "yes", "д", "да"):
        with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="owner"):
            # The answer was given for the config read before the prompt; the SOCKS route must still exist.
            try:
                still_configured = telegram_proxy_configured(load_config())
            except Exception:
                still_configured = False
            if not still_configured:
                raise ConflictError(
                    "Telegram SOCKS для cascade удалён другой операцией во время вопроса о маршруте.",
                    hint="Запусти xray-telegram owner ещё раз.",
                )
            db = settings.load_db_sql()
            db["routeMode"] = "cascade"
            settings.save_db_sections(db, ("routeMode",))
    return db


def configure_bot_commands():
    db = settings.load_db_sql()
    if not db.get("token"):
        raise ValueError("Telegram bot token is not configured.")
    updated, failures = bot_commands.sync_all_command_menus(db)
    print(f"Telegram command menu updated. Subscriber chats: {updated}.")
    for failure in failures:
        print("WARN: failed to update Telegram command menu for " + failure)


def owner_settings_for_token(token):
    db = settings.load_db_sql()
    if db.get("token", "") != token:
        raise ConflictError(
            "Token Telegram-бота изменён другой операцией во время привязки владельца.",
            hint="Запусти xray-telegram owner ещё раз.",
        )
    return db


def configure_owner(send_test=True):
    db = ask_token_if_missing(settings.load_db_sql())
    db = maybe_adopt_existing_cascade_route(db)
    token = db.get("token", "")
    me = api.curl_json(db, "getMe")
    bot = me.get("result", {})
    bot_username = settings.normalize_bot_username(bot.get("username", ""))
    print(f"Бот найден: @{bot_username or bot.get('username', 'unknown')}")
    chat = choose_private_chat(db)
    with telegram_poller_lock(OWNER_POLL_LOCK_TIMEOUT, purpose="owner"):
        while True:
            db = owner_settings_for_token(token)
            cursor_snapshot = db.get("clientSubscriptionState", {})
            polled_at = utc_stamp()
            updates = pending_owner_updates(db, polled_at)
            with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="owner"):
                db = owner_settings_for_token(token)
                db["botUsername"] = bot_username
                db["chatId"] = chat["id"]
                db["chatLabel"] = chat["label"]
                db["enabled"] = True
                initialize_geoip_offsets(db)
                if settings.save_owner_binding(db, cursor_snapshot, updates, polled_at):
                    break
            # За время запроса сменилась последовательность. Перед привязкой перечитываем очередь.
    configure_bot_commands()
    if send_test:
        api.send_message(db, "Xray VPS Manager: Telegram-уведомления подключены. GeoIP-уведомления будут отправляться только в этот чат.")
    print("Telegram bot owner/chat configured.")
    print(f"Chat: {db['chatLabel']} ({db['chatId']})")
    print(f"Route mode: {db['routeMode']}")


def setup():
    load_config()
    print("Нужен токен Telegram-бота от @BotFather.")
    print("1. Открой Telegram и найди @BotFather.")
    print("2. Создай бота командой /newbot.")
    print("3. Скопируй token вида 123456:ABC-DEF...")
    token = input("BOT_TOKEN: ").strip()
    if not token or ":" not in token:
        raise ValueError("BOT_TOKEN выглядит некорректно.")
    with database.report_errors(), closing(database.connect(database.database_path(), read_only=True)) as connection:
        current_bot_name = settings.bot_name({"botName": sqlite_telegram.get_setting(connection, "botName")})

    print()
    print("BOT_NAME: имя бота в сообщениях пользователям.")
    print("Например: Vireika. Если нажать Enter, останется текущее значение.")
    value = input(f"BOT_NAME [{current_bot_name}]: ").strip()
    bot_name = settings.normalize_display_name(value or current_bot_name, settings.DEFAULT_BOT_NAME, "BOT_NAME")

    print()
    print("Как боту выходить в интернет?")
    print("1. direct: напрямую с этого сервера")
    print("2. cascade: через активный исходящий сервер cascade-*")
    mode_choice = input("Route mode [1-direct]: ").strip() or "1"
    mode = "cascade" if mode_choice == "2" else "direct"
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="setup"):
        load_config()
        db = settings.load_db_sql()
        db["token"] = token
        db["botName"] = bot_name
        settings.save_db_sections(db, ("token", "botName"))
    if mode == "cascade":
        print()
        print("Сейчас будет применён cascade-маршрут для Telegram Bot API.")
        print("Если SSH-сессия оборвётся на перезапуске Xray, подключись заново и запусти:")
        print("  xray-telegram owner")
        print("или в меню: Telegram бот -> Донастроить владельца/чат")
    set_route_mode(mode)
    configure_owner(send_test=True)


def set_enabled(value):
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="enable" if value else "disable"):
        db = settings.load_db_sql()
        db["enabled"] = bool(value)
        sections = ("enabled",)
        if value:
            initialize_geoip_offsets(db)
            sections += ("geoipState",)
        settings.save_db_sections(db, sections)
    print("Telegram notifications enabled." if value else "Telegram notifications disabled.")


def set_bot_name(value):
    bot_name = settings.normalize_display_name(value, settings.DEFAULT_BOT_NAME, "BOT_NAME")
    with manager_lock(MANAGER_LOCK_TIMEOUT, purpose="bot-name"):
        db = settings.load_db_sql()
        db["botName"] = bot_name
        settings.save_db_sections(db, ("botName",))
    print(f"Bot name: {db['botName']}")


def test_message():
    db = settings.load_db_sql()
    api.send_message(db, "Xray VPS Manager: тестовое сообщение Telegram-бота.")
    print("Test message sent.")
