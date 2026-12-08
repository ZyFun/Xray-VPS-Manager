"""Чистая проверка инвариантов менеджера без исправления кандидата."""

from collections import Counter
import json

from xray_vps_manager.core.errors import ConfigInvariantError
from xray_vps_manager.xray import cascade
from xray_vps_manager.xray.config import (
    dns_source_tags, effective_routing_field, effective_slice_values, is_api_rule, json_field, json_string_field, json_string_list,
    managed_connection_inbounds, probe_balancers, probe_outbounds,
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ConfigInvariantError(message, stage="invariants")


def _objects(value: object, label: str) -> list[dict]:
    _require(isinstance(value, list) and all(isinstance(item, dict) for item in value),
             f"{label}: ожидается список объектов.")
    return value


def _tags(items: list[dict], label: str) -> set[str]:
    # Xray допускает анонимные объекты; уникальны именно заданные теги.
    _require(all(value is None or isinstance(value, str)
                 for item in items for key, value in item.items() if key.casefold() == "tag"),
             f"{label}: теги должны быть строками.")
    tags = [tag for item in items if (tag := json_string_field(item, "tag"))]
    _require(all(isinstance(tag, str) and tag.strip() for tag in tags),
             f"{label}: теги должны быть непустыми строками.")
    _require(len(tags) == len(set(tags)), f"{label}: теги должны быть уникальны.")
    return set(tags)


def _preserves_restricted_api(rules: list[dict], api_tag: str, previous: dict | None) -> bool:
    # Существующий конфиг может намеренно ограничивать доступ к API условием.
    # Сохраняем первое правило, только если полного правила не было и не появилось.
    old = effective_routing_field(previous or {}, "rules") or ()
    return bool(
        old and rules and json.dumps(rules[0]) == json.dumps(old[0])
        and json_string_field(rules[0], "outboundTag") == api_tag
        and json_string_list(json_field(rules[0], "inboundTag")) == (api_tag,)
        and not any(is_api_rule(rule, api_tag) for rule in (*rules, *old))
    )


def _routing_sources(config: dict) -> set[str]:
    # Реальные теги учитывают регистр имён полей и накопление слотов Go при повторе списка.
    physical = effective_slice_values((config,), "inbounds", "",
                                      lambda item, old: json_string_field(item, "tag", old))
    loopbacks = {json_string_field(json_field(outbound, "settings"), "inboundTag")
                 for outbound in probe_outbounds(config) if json_string_field(outbound, "protocol") == "loopback"}
    return (set(physical) | dns_source_tags(config, include_default=True) | loopbacks) - {""}


def validate_inbound_references(config: dict, previous_config: dict | None) -> None:
    rules = _objects(effective_routing_field(config, "rules", []), "routing.rules")
    sources = _routing_sources(config)
    previous_rules = None
    previous_sources: set[str] = set()
    for rule in rules:
        value = json_field(rule, "inboundTag")
        if value is None:
            continue
        _require(isinstance(value, str) or isinstance(value, list) and all(isinstance(tag, str) for tag in value),
                 "Фильтр inboundTag должен быть строкой или списком строк.")
        missing = set(json_string_list(value)) - sources
        if not missing:
            continue
        if previous_rules is None:
            previous = previous_config or {}
            previous_sources = _routing_sources(previous)
            # Порядок ключей может менять назначение при повторе полей в другом регистре.
            previous_rules = Counter(json.dumps(item, ensure_ascii=False) for item in
                                     (effective_routing_field(previous, "rules") or ()))
        signature = json.dumps(rule, ensure_ascii=False)
        _require(not missing.intersection(previous_sources) and previous_rules[signature] > 0,
                 "Правило ссылается на неизвестный inbound.")
        previous_rules[signature] -= 1


def validate(config: dict, *, previous_config: dict | None = None) -> None:
    """Проверить пять групп инвариантов; не читать БД и не нормализовать config.

    Email проверяется только на непустую строку у управляемых подключений.
    Разбор формата и метаданных остаётся у владельца email (VIREI-123).
    """
    _require(isinstance(config, dict), "Конфигурация должна быть объектом.")
    inbounds = _objects(config.get("inbounds", []), "inbounds")
    outbounds = _objects(config.get("outbounds", []), "outbounds")
    routing = config.get("routing", {})
    _require(isinstance(routing, dict), "routing должен быть объектом.")
    rules = _objects(effective_routing_field(config, "rules", []), "routing.rules")
    _objects(effective_routing_field(config, "balancers", []), "routing.balancers")
    balancers = probe_balancers(config)

    # 1. Неявный маршрут всегда direct; blocked нужен управляемым запретам.
    _require(bool(outbounds) and json_string_field(outbounds[0], "tag") == "direct",
             "Первый outbound должен иметь тег direct.")
    _tags(inbounds, "inbounds")
    outbound_tags = _tags(outbounds, "outbounds")
    balancer_tags = _tags(balancers, "routing.balancers")
    _require("blocked" in outbound_tags, "Отсутствует outbound blocked.")

    # 2. Допускается отсутствие catch-all (неявный direct), но не два маршрута.
    catchalls = [rule for rule in rules if cascade.is_managed_catchall_rule(rule)]
    _require(len(catchalls) <= 1, "Допускается не более одного управляемого catch-all.")
    active_cascade = cascade.effective_cascade_tag(config)

    # 3. API — виртуальный outbound Xray; остальные ссылки должны разрешаться.
    api = config.get("api", {})
    _require(isinstance(api, dict), "api должен быть объектом.")
    api_tag = api.get("tag")
    _require(isinstance(api_tag, str) and bool(api_tag.strip()), "Отсутствует тег api.")
    _require(bool(rules) and (is_api_rule(rules[0], api_tag) or _preserves_restricted_api(rules, api_tag, previous_config)),
             "Правило api должно быть первым.")
    validate_inbound_references(config, previous_config)
    for rule in rules:
        if tag := json_string_field(rule, "outboundTag"):
            _require(isinstance(tag, str) and tag in outbound_tags | {api_tag},
                     "Правило ссылается на неизвестный outbound.")
        elif tag := json_string_field(rule, "balancerTag"):
            _require(isinstance(tag, str) and tag in balancer_tags,
                     "Правило ссылается на неизвестный балансер.")
            if tag.startswith("client-route-"):
                _require(bool(active_cascade),
                         "Клиентские маршруты разрешены только при каскадном catch-all.")
    for balancer in balancers:
        if str(balancer.get("tag", "")).startswith("client-route-"):
            selectors = balancer.get("selector")
            _require(isinstance(selectors, list) and bool(selectors)
                     and all(isinstance(tag, str) and tag in outbound_tags for tag in selectors),
                     "Клиентский балансер должен ссылаться на существующие outbounds.")
            _require(bool(active_cascade),
                     "Клиентский балансер разрешён только при каскадном catch-all.")

    # 4. Включённые запреты должны срабатывать раньше GeoIP-предупреждений.
    warning_indices = [index for index, rule in enumerate(rules)
                       if str(rule.get("outboundTag", "")).startswith("geoip-warning-")]
    if warning_indices:
        first_warning = min(warning_indices)
        for index, rule in enumerate(rules):
            if rule.get("outboundTag") == "blocked" and (
                "bittorrent" in cascade.rule_values(rule, "protocol")
                or "geoip:private" in cascade.rule_values(rule, "ip")
            ):
                _require(index < first_warning,
                         "Правила BitTorrent/private должны находиться выше GeoIP warning.")

    # 5. Не запрещаем старые email без метаданных и не переписываем их.
    for inbound in managed_connection_inbounds(config):
        settings = inbound.get("settings", {})
        _require(isinstance(settings, dict), "settings подключения должен быть объектом.")
        clients = _objects(settings.get("clients", settings.get("users", [])), "Клиенты подключения")
        for client in clients:
            email = client.get("email")
            _require(isinstance(email, str) and bool(email.strip()),
                     "Email клиента управляемого подключения должен быть непустой строкой.")
