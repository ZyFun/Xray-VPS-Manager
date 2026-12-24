"""Per-client cascade route helpers."""

from __future__ import annotations

import re
from typing import Any

from xray_vps_manager.core.errors import ValidationError
from xray_vps_manager.xray import cascade as cascade_config
from xray_vps_manager.xray.config import (
    effective_routing_field, effective_struct_sections, json_field, json_string_field, json_string_list,
    probe_balancers, probe_outbounds, routing_member,
)

ROUTING_SERVICE = "RoutingService"
CLIENT_BALANCER_PREFIX = "client-route-"
XRAY_API_SERVER = "127.0.0.1:10085"
COUNTRY_MAX_LENGTH = 64


def normalize_country(value: str | None) -> str:
    country = str(value or "").strip()
    if any(char in country for char in "\r\n\t"):
        raise ValueError("Cascade country must not contain control characters.")
    if len(country) > COUNTRY_MAX_LENGTH:
        raise ValueError(f"Cascade country must be {COUNTRY_MAX_LENGTH} characters or shorter.")
    return country


def route_label(record: dict[str, Any] | None, tag: str = "") -> str:
    record = record if isinstance(record, dict) else {}
    country = str(record.get("country") or "").strip()
    label = str(record.get("label") or "").strip()
    if country:
        return country
    if label:
        return label
    if tag:
        return cascade_config.cascade_name_from_tag(tag) or tag
    return "-"


def selected_route_tag(entry: dict[str, Any] | None) -> str:
    if not isinstance(entry, dict):
        return ""
    return str(entry.get("selectedCascadeTag") or "").strip()


def manual_route_tag(entry: dict[str, Any] | None) -> str:
    """До появления режима сохранённый тег мог быть ручным, даже если совпадает с общим."""
    if not entry or entry.get("cascadeSelectionMode") == "auto":
        return ""
    return selected_route_tag(entry)


def sync_client_selection(entry: dict[str, Any], active: str, configured: set[str]) -> bool:
    """Сохранить закрепление или обновить вычисленный тег, не превращая его в закрепление."""
    selected = selected_route_tag(entry)
    # При WARP и direct запоминаем последний доступный каскад до восстановления правил.
    if selected in configured and (not active or manual_route_tag(entry)):
        return False
    # Старая запись без тега уже означает авто. Не нужна запись ради одного поля.
    if not active and not selected and "cascadeSelectionMode" not in entry:
        return False
    if selected == active and entry.get("cascadeSelectionMode") == "auto":
        return False
    entry.update(cascadeSelectionMode="auto", selectedCascadeTag=active)
    return True


def client_balancer_tag(name: str, entry: dict[str, Any]) -> str:
    uuid = re.sub(r"[^A-Za-z0-9]+", "", str(entry.get("id") or ""))
    if uuid:
        return CLIENT_BALANCER_PREFIX + uuid[:24].lower()
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_") or "client"
    return (CLIENT_BALANCER_PREFIX + safe_name)[:63]


def is_client_balancer_tag(tag: str | None) -> bool:
    return str(tag or "").startswith(CLIENT_BALANCER_PREFIX)


def ensure_routing_service(config: dict[str, Any]) -> bool:
    api = config.setdefault("api", {})
    services = api.setdefault("services", [])
    if ROUTING_SERVICE in services:
        return False
    services.append(ROUTING_SERVICE)
    return True


def rule_balancer_tag(rule: dict) -> str:
    """При явном выходе Xray не использует балансер из того же правила."""
    return "" if json_string_field(rule, "outboundTag") else json_string_field(rule, "balancerTag")


def routing_balancers(config: dict[str, Any]) -> list[dict[str, Any]]:
    # Повторные непустые массивы наследуют объекты по позиции. Удаление позиции
    # может перенести настройки соседнего балансера даже при прежнем теге.
    previous_has_slots = False
    has_slots = False
    for section in effective_struct_sections(config, "routing"):
        for name, value in section.items():
            if name.casefold() == "balancers":
                previous_has_slots, has_slots = has_slots, bool(value)
    # Пустой последний массив тоже нельзя заполнять на месте: исчезнет сам сброс.
    if previous_has_slots:
        raise ValidationError("Cannot safely edit overlapping routing balancers. Merge the balancer arrays before changing routes.")
    routing, key = routing_member(config, "balancers")
    if routing.get(key) is None:
        routing[key] = []
    return routing[key]


def upsert_balancer(config: dict[str, Any], balancer_tag: str, selected_tag: str) -> None:
    balancers = routing_balancers(config)
    selected = None
    for balancer in balancers:
        if json_string_field(balancer, "tag") == balancer_tag:
            selected = balancer
            break
    if selected is None:
        selected = {"tag": balancer_tag}
        balancers.append(selected)
    # Keep the persisted config deterministic: the balancer has a single
    # selected candidate, while xray api bo can override it at runtime.
    for key in tuple(selected):
        if key.casefold() in {"selector", "fallbacktag", "strategy"}:
            del selected[key]
    selected["selector"] = [selected_tag]


def client_routes_allowed(config: dict[str, Any]) -> bool:
    """Client rules sit above the catch-all, so they may only refine a cascade catch-all.

    With catch-all warp-out they would send clients past WARP (XR-REV-055), without a catch-all
    (`xray-set-cascade --disable`) past direct. selectedCascadeTag stays in manager.db and
    restores the rules once a cascade is the catch-all again.
    """
    return bool(cascade_config.effective_cascade_tag(config))


def client_route_rule_count(config: dict[str, Any]) -> int:
    rules = effective_routing_field(config, "rules") or ()
    return sum(1 for rule in rules if is_client_balancer_tag(rule_balancer_tag(rule)))


def validate_client_selectors(config: dict, targets: dict[str, str], *, allow_unchanged: bool = False) -> None:
    """Xray читает selector как префикс. У клиентского маршрута должен быть один выход."""
    if not targets:
        return
    previous = {b["tag"]: b["selector"] for b in probe_balancers(config)} if allow_unchanged else {}
    selected = {tag for owner, tag in targets.items() if tag and previous.get(owner) != [tag]}
    if not selected:
        return
    tags = [node.get("tag", "") for node in probe_outbounds(config)]
    for target in sorted(selected):
        for other in tags:
            if other != target and other.startswith(target):
                raise ValidationError(
                    f"Селектор {target} также выбирает {other}. "
                    "Выбери каскад с однозначным тегом или устрани совпадение префиксов."
                )


def client_route_matches(config: dict, balancer_tag: str, emails: list[str], target: str) -> bool:
    """Проверить маршрут до общего правила. API меняет только цель существующего балансера."""
    balancers = effective_routing_field(config, "balancers") or ()
    balancer = next((b for b in balancers if json_string_field(b, "tag") == balancer_tag), None)
    missing = set(emails)
    inconsistent = "Клиентские правила Xray требуют синхронизации. Выполни xray-client sync-routes."
    for rule in effective_routing_field(config, "rules") or ():
        if cascade_config.is_xray_catchall_rule(rule):
            break
        owner = rule_balancer_tag(rule)
        if not is_client_balancer_tag(owner):
            continue
        users = json_string_list(json_field(rule, "user"))
        if missing.isdisjoint(users):
            continue
        if owner != balancer_tag or not cascade_config.is_xray_catchall_rule({"network": "tcp,udp", **rule, "user": []}):
            raise ValidationError(inconsistent)
        missing.difference_update(users)

    # До первой синхронизации клиент без индивидуального правила идёт через общий каскад.
    if balancer is None and missing == set(emails) and target == cascade_config.effective_cascade_tag(config):
        return True
    if balancer is None or missing:
        raise ValidationError(inconsistent)
    return json_string_list(json_field(balancer, "selector")) == (target,)


def remove_client_route_config(config: dict[str, Any], balancer_tag: str) -> bool:
    rules = cascade_config.routing_rules(config)
    balancers = routing_balancers(config)
    counts = len(rules), len(balancers)
    rules[:] = [rule for rule in rules if rule_balancer_tag(rule) != balancer_tag]
    balancers[:] = [balancer for balancer in balancers if json_string_field(balancer, "tag") != balancer_tag]
    return counts != (len(rules), len(balancers))


def insert_client_rule_before_catchall(config: dict[str, Any], emails: list[str], balancer_tag: str) -> None:
    rules = cascade_config.routing_rules(config)
    index = next((i for i, rule in enumerate(rules) if cascade_config.is_xray_catchall_rule(rule)), len(rules))
    rules.insert(index, {"type": "field", "user": emails, "balancerTag": balancer_tag})


def repair_client_route_after_cascade_removal(config: dict, balancer_tag: str, selected: str, emails: list[str]) -> bool:
    """Восстановить покрытие credentials до общего маршрута, сохраняя независимые правила и их порядок."""
    changed = ensure_routing_service(config)
    balancer = next((item for item in routing_balancers(config) if json_string_field(item, "tag") == balancer_tag), None)
    if balancer is None:
        upsert_balancer(config, balancer_tag, selected)
        changed = True
    elif json_string_list(json_field(balancer, "selector")) != (selected,):
        for key in tuple(balancer):
            if key.casefold() == "selector":
                del balancer[key]
        balancer["selector"] = [selected]
        changed = True
    rules = cascade_config.routing_rules(config)
    kept = []
    missing = set(emails)
    before_common = True
    for rule in rules:
        if before_common and cascade_config.is_xray_catchall_rule(rule):
            if missing:
                kept.append({"type": "field", "user": [email for email in emails if email in missing], "balancerTag": balancer_tag})
            before_common = False
        users = cascade_config.rule_values(rule, "user")
        if (rule_balancer_tag(rule) == balancer_tag and users
                and cascade_config.is_xray_catchall_rule({"network": "tcp,udp", **rule, "user": []})):
            retain = [user for user in users if user not in emails or (before_common and user in missing)]
            missing.difference_update(retain)
            if not retain:
                continue
            if retain != users:
                rule = {**rule, "user": retain}
        kept.append(rule)
    if kept != rules:
        rules[:] = kept
        changed = True
    return changed


def prepare_client_route_config(
    config: dict[str, Any], name: str, entry: dict[str, Any], selected_tag: str | None = None,
) -> bool | tuple[str, str, str]:
    """Подготовить правило; bool означает завершённое удаление или пропуск.

    Email разрешаются сценарием после этой фазы, как и до разделения модуля.
    Снимок нужен для прежнего результата changed, включая подготовительные изменения.
    """
    active = cascade_config.effective_cascade_tag(config)
    if not active:
        return remove_client_route_config(config, client_balancer_tag(name, entry))
    if not selected_tag:
        sync_client_selection(entry, active, set(cascade_config.cascade_tags(config)))
    selected = selected_tag or selected_route_tag(entry)
    if not selected or not cascade_config.cascade_outbound(config, selected):
        return False
    before = repr(config.get("api", {})) + repr(tuple(effective_struct_sections(config, "routing")))
    ensure_routing_service(config)
    balancer_tag = client_balancer_tag(name, entry)
    rules = cascade_config.routing_rules(config)
    rules[:] = [rule for rule in rules if rule_balancer_tag(rule) != balancer_tag]
    upsert_balancer(config, balancer_tag, selected)
    return before, balancer_tag, selected


def complete_client_route_config(
    config: dict[str, Any], entry: dict[str, Any], prepared: tuple[str, str, str], emails: list[str]
) -> bool:
    """Завершить чистое преобразование с email, переданными сценарием."""
    before, balancer_tag, selected = prepared
    insert_client_rule_before_catchall(config, emails, balancer_tag)
    entry["selectedCascadeTag"] = selected
    after = repr(config.get("api", {})) + repr(tuple(effective_struct_sections(config, "routing")))
    return before != after


def ensure_client_route_config(
    config: dict[str, Any], name: str, entry: dict[str, Any], selected_tag: str | None = None,
    *, emails: list[str],
) -> bool:
    """Построить правило только по переданным данным, без разрешения credentials."""
    prepared = prepare_client_route_config(config, name, entry, selected_tag)
    if isinstance(prepared, bool):
        return prepared
    return complete_client_route_config(config, entry, prepared, emails)


def remove_stale_client_route_config(config: dict[str, Any], expected_balancers: set[str]) -> bool:
    before = repr(tuple(effective_struct_sections(config, "routing")))
    rules = cascade_config.routing_rules(config)
    rules[:] = [
        rule
        for rule in rules
        if not (
            is_client_balancer_tag(rule_balancer_tag(rule))
            and rule_balancer_tag(rule) not in expected_balancers
        )
    ]
    balancers = routing_balancers(config)
    balancers[:] = [
        balancer
        for balancer in balancers
        if not (
            is_client_balancer_tag(json_string_field(balancer, "tag"))
            and json_string_field(balancer, "tag") not in expected_balancers
        )
    ]
    return before != repr(tuple(effective_struct_sections(config, "routing")))


def remove_all_client_route_config(config: dict[str, Any]) -> bool:
    before = repr(tuple(effective_struct_sections(config, "routing")))
    rules = cascade_config.routing_rules(config)
    rules[:] = [
        rule
        for rule in rules
        if not is_client_balancer_tag(rule_balancer_tag(rule))
    ]
    balancers = routing_balancers(config)
    balancers[:] = [
        balancer
        for balancer in balancers
        if not is_client_balancer_tag(json_string_field(balancer, "tag"))
    ]
    # Вместе с основными маршрутами удаляем их региональные балансеры и копии.
    from xray_vps_manager.xray import geoip
    cleared = geoip.sync_client_markers(config, {}, None)
    return cleared or before != repr(tuple(effective_struct_sections(config, "routing")))


def remove_unavailable_client_route_config(config: dict[str, Any], *, removed_tag: str | None = None) -> bool:
    configured = set(cascade_config.cascade_tags(config))
    before = repr(tuple(effective_struct_sections(config, "routing")))
    kept_balancer_tags = set()
    kept_balancers = []
    for balancer in routing_balancers(config):
        tag = json_string_field(balancer, "tag")
        if not is_client_balancer_tag(tag):
            kept_balancers.append(balancer)
            continue
        selector = [
            item for item in json_string_list(json_field(balancer, "selector")) if item in configured
        ]
        if not selector:
            continue
        removed_fallback = removed_tag and json_string_field(balancer, "fallbackTag") == removed_tag
        next_balancer = {
            key: value for key, value in balancer.items()
            if key.casefold() != "selector" and not (removed_fallback and key.casefold() == "fallbacktag")
        }
        next_balancer["selector"] = selector
        kept_balancer_tags.add(tag)
        kept_balancers.append(next_balancer)
    routing_balancers(config)[:] = kept_balancers
    rules = cascade_config.routing_rules(config)
    rules[:] = [
        rule
        for rule in rules
        if not (
            is_client_balancer_tag(rule_balancer_tag(rule))
            and rule_balancer_tag(rule) not in kept_balancer_tags
        )
    ]
    return before != repr(tuple(effective_struct_sections(config, "routing")))
